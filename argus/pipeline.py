import json
import os
import time
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from argus.config import OUTPUT_DIR, YARA_RULES_DIR, GHIDRA_ENABLED, LARGE_FILE_THRESHOLD, LARGE_FILE_ENTROPY_GATE, PIPELINE_PARALLEL, PIPELINE_MAX_WORKERS
from argus.analyzers.static import run_static_analysis
from argus.analyzers.yara_scanner import run_yara_scan, merge_yara_results
from argus.analyzers.unpacker import is_packed
from argus.analyzers.ghidra import run_ghidra_extraction
from argus.analyzers.graph import process_ghidra_json
from argus.analyzers.llm import generate_full_report
from argus.analyzers.packer_analyzer import analyze_packed_binary
from argus.reporting.report import generate_final_report


console = Console()


class MalwarePipeline:
    def __init__(self, output_dir=None, yara_rules_dir=None, skip_ghidra=False, skip_llm=False):
        self.output_dir = Path(output_dir or OUTPUT_DIR)
        self.yara_rules_dir = Path(yara_rules_dir or YARA_RULES_DIR)
        self.skip_ghidra = skip_ghidra
        self.skip_llm = skip_llm
        self.results = {}

    def run(self, sample_path):
        sample_path = Path(sample_path)
        if not sample_path.exists():
            console.print(f"[bold red]Error:[/bold red] Sample not found: {sample_path}")
            return None

        console.print(Panel.fit(
            f"[bold]argus.ai v2.0 - Malware Intelligence Pipeline[/bold]\n"
            f"Sample: [cyan]{sample_path.name}[/cyan]\n"
            f"Size:   [cyan]{sample_path.stat().st_size / 1024:.1f} KB[/cyan]",
            border_style="blue"
        ))

        self.results = {"sample_path": str(sample_path)}
        start_time = time.time()

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:

            ghidra_output_dir = str(self.output_dir / "ghidra_json")
            dossier_output_dir = str(self.output_dir / "dossiers")
            file_size_mb = sample_path.stat().st_size / (1024 * 1024)
            is_large_file = file_size_mb >= LARGE_FILE_THRESHOLD

            # Phase 1: Static + YARA (parallel or sequential)
            if PIPELINE_PARALLEL:
                task = progress.add_task("[cyan]Static + YARA (parallel)...", total=None)
                from concurrent.futures import ThreadPoolExecutor

                executor = ThreadPoolExecutor(max_workers=min(3, PIPELINE_MAX_WORKERS))
                future_static = executor.submit(run_static_analysis, str(sample_path))
                future_yara = executor.submit(run_yara_scan, str(sample_path), self.yara_rules_dir)

                self.results["static"] = future_static.result()
                progress.update(task, description="[green]Static + YARA... DONE[/green]")
            else:
                task = progress.add_task("[cyan]Step 1/7: Static Analysis...", total=None)
                self.results["static"] = run_static_analysis(str(sample_path))
                progress.update(task, description="[green]Step 1/7: Static Analysis... DONE[/green]")

                task = progress.add_task("[cyan]Step 2/7: YARA Scanning...", total=None)
                self.results["yara"] = run_yara_scan(str(sample_path), self.yara_rules_dir)
                progress.update(task, description="[green]Step 2/7: YARA Scanning... DONE[/green]")

            # Phase 2: Early packer detection + UPX decompression (Optimization A)
            # Only needs Static results — don't wait for Ghidra/YARA
            packed = is_packed(self.results.get("static", {}))
            self.results["is_packed"] = packed
            ghidra_target = str(sample_path)

            if packed:
                console.print("[yellow]Step 3/7: Packed binary detected. Checking UPX...[/yellow]")
                from argus.analyzers.packer_analyzer import check_and_decompress_upx
                upx_result = check_and_decompress_upx(str(sample_path))
                if upx_result and upx_result.get("decompressed"):
                    decompressed_path = upx_result["decompressed_path"]
                    self.results["upx_decompressed"] = True
                    self.results["upx_result"] = upx_result
                    self.results["is_packed"] = False
                    packed = False
                    ghidra_target = decompressed_path
                    console.print(f"[green]  UPX decompressed -> {os.path.basename(decompressed_path)}[/green]")
                    console.print("[cyan]  Re-scanning decompressed binary with YARA...[/cyan]")
                    decompressed_yara = run_yara_scan(decompressed_path, self.yara_rules_dir)
                    self.results["yara"] = merge_yara_results(
                        self.results.get("yara", {}), decompressed_yara)
                    new_matches = self.results["yara"]["summary"].get("decompressed_only_matches", 0)
                    console.print(f"[green]  YARA re-scan done: {new_matches} new match(es) from decompressed binary[/green]")
                else:
                    console.print("[yellow]  Not UPX or decompression failed -- analyzing as packed[/yellow]")
            else:
                console.print("[green]Step 3/7: Binary not packed.[/green]")

            # Entropy gate check (on original or decompressed file)
            ghidra_json_path = None
            self.results["ghidra_available"] = False

            file_entropy = self.results.get("static", {}).get("entropy", 0.0)
            skip_ghidra_entropy = is_large_file and file_entropy > LARGE_FILE_ENTROPY_GATE

            if ghidra_target != str(sample_path):
                from argus.analyzers.static import compute_entropy as _compute_entropy
                decomp_size_mb = os.path.getsize(ghidra_target) / (1024 * 1024)
                decomp_large = decomp_size_mb >= LARGE_FILE_THRESHOLD
                decomp_entropy = _compute_entropy(ghidra_target)
                skip_ghidra_entropy = decomp_large and decomp_entropy > LARGE_FILE_ENTROPY_GATE
                is_large_file = decomp_large

            if skip_ghidra_entropy and not self.skip_ghidra:
                self.results["ghidra_skip_reason"] = "entropy_gate"
                console.print(f"[yellow]Step 4/7: Ghidra SKIPPED -- entropy > {LARGE_FILE_ENTROPY_GATE} (likely custom packer)[/yellow]")

            # Phase 3: Ghidra on the correct target (packed or decompressed)
            if PIPELINE_PARALLEL:
                future_ghidra = None
                if not self.skip_ghidra and not skip_ghidra_entropy:
                    task = progress.add_task("[cyan]Step 4/7: Ghidra Decompilation...", total=None)
                    future_ghidra = executor.submit(
                        run_ghidra_extraction, ghidra_target, ghidra_output_dir,
                        large_file_mode=is_large_file
                    )
                executor.shutdown()

                self.results["yara"] = future_yara.result()

                if self.results.get("upx_decompressed"):
                    console.print("[cyan]  Re-scanning decompressed binary with YARA...[/cyan]")
                    decompressed_yara = run_yara_scan(self.results["upx_result"]["decompressed_path"], self.yara_rules_dir)
                    self.results["yara"] = merge_yara_results(
                        self.results.get("yara", {}), decompressed_yara)
                    new_matches = self.results["yara"]["summary"].get("decompressed_only_matches", 0)
                    console.print(f"[green]  YARA re-scan done: {new_matches} new match(es) from decompressed binary[/green]")

                if self.results.get("static", {}).get("is_likely_legitimate"):
                    yara_matches = self.results.get("yara", {}).get("matches", [])
                    critical_hits = [m for m in yara_matches if m.get("meta", {}).get("severity", "").lower() == "critical"]
                    family_hits = [m for m in yara_matches if "Family" in m.get("tags", [])]
                    if critical_hits or family_hits:
                        self.results["static"]["is_likely_legitimate"] = False
                        self.results["static"]["legitimacy_reasons"] = []

                if future_ghidra is not None:
                    ghidra_json_path, cached = future_ghidra.result()
                    if ghidra_json_path:
                        self.results["ghidra_available"] = True
                        self.results["ghidra_json_path"] = ghidra_json_path
                        status = "(cached)" if cached else "(fresh)"
                        progress.update(task, description=f"[green]Step 4/7: Ghidra Decompilation... DONE {status}[/green]")
                    else:
                        progress.update(task, description="[yellow]Step 4/7: Ghidra Decompilation... SKIPPED[/yellow]")
            else:
                if not self.skip_ghidra and not skip_ghidra_entropy:
                    task = progress.add_task("[cyan]Step 4/7: Ghidra Decompilation...", total=None)
                    ghidra_json_path, cached = run_ghidra_extraction(
                        ghidra_target, ghidra_output_dir,
                        large_file_mode=is_large_file
                    )
                    if ghidra_json_path:
                        self.results["ghidra_available"] = True
                        self.results["ghidra_json_path"] = ghidra_json_path
                        status = "(cached)" if cached else "(fresh)"
                        progress.update(task, description=f"[green]Step 4/7: Ghidra Decompilation... DONE {status}[/green]")
                    else:
                        progress.update(task, description="[yellow]Step 4/7: Ghidra Decompilation... SKIPPED[/yellow]")
                elif self.skip_ghidra:
                    console.print("[yellow]Step 4/7: Ghidra Decompilation... SKIPPED (by user)[/yellow]")

            # Phase 4+5: Function naming -> parallel graph + YARA gen (Optimization B)
            dossier_path = None
            if ghidra_json_path:
                task = progress.add_task("[cyan]Step 5/7: Function Naming...", total=None)
                from argus.analyzers.function_namer import name_functions
                naming_stats = name_functions(ghidra_json_path, skip_llm=self.skip_llm)
                self.results["function_naming"] = naming_stats
                progress.update(task, description="[green]Step 5/7: Function Naming... DONE[/green]")

                task = progress.add_task("[cyan]Step 5/7: Graph Processing...", total=None)
                dossier_path = process_ghidra_json(ghidra_json_path, dossier_output_dir)

                self.results["dossier_path"] = dossier_path

                if dossier_path:
                    progress.update(task, description=f"[green]Step 5/7: Graph Processing... DONE[/green]")
                else:
                    progress.update(task, description="[yellow]Step 5/7: Graph Processing... No dossier produced[/yellow]")
            else:
                task = progress.add_task("[cyan]Step 5/7: Graph Processing...", total=None)
                progress.update(task, description="[yellow]Step 5/7: Graph Processing... SKIPPED (no Ghidra data)[/yellow]")

            # Phase 6: Packer analysis (Optimization C: skipped if early UPX succeeded)
            if packed:
                task = progress.add_task("[cyan]Step 6/7: Packed Binary Enhancement...", total=None)
                packer_result = analyze_packed_binary(
                    sample_path=str(sample_path),
                    static_results=self.results.get("static", {}),
                    yara_results=self.results.get("yara", {}),
                    dossier_path=dossier_path
                )
                self.results["packer_analysis_data"] = packer_result

                if packer_result.get("needs_ghidra_rerun") and packer_result.get("upx_decompressed"):
                    decompressed_path = packer_result["upx_decompressed"]
                    self.results["upx_decompressed"] = True
                    self.results["upx_result"] = packer_result.get("upx_result")

                    if not self.skip_ghidra:
                        from argus.analyzers.static import compute_entropy as _compute_entropy
                        decomp_size_mb = os.path.getsize(decompressed_path) / (1024 * 1024)
                        decomp_large = decomp_size_mb >= LARGE_FILE_THRESHOLD
                        decomp_entropy = _compute_entropy(decompressed_path)
                        decomp_skip = decomp_large and decomp_entropy > LARGE_FILE_ENTROPY_GATE

                        if decomp_skip:
                            self.results["ghidra_skip_reason"] = "entropy_gate_post_upx"
                            console.print(f"[yellow]  UPX decompressed but entropy still high ({decomp_entropy}) -- skipping Ghidra[/yellow]")
                        else:
                            console.print("[cyan]  Re-running Ghidra on UPX-decompressed file...[/cyan]")
                            ghidra_json_path2, cached2 = run_ghidra_extraction(
                                decompressed_path, ghidra_output_dir,
                                large_file_mode=decomp_large
                            )
                            if ghidra_json_path2:
                                name_functions(ghidra_json_path2, skip_llm=self.skip_llm)
                                dossier_path2 = process_ghidra_json(ghidra_json_path2, dossier_output_dir)
                                if dossier_path2:
                                    dossier_path = dossier_path2
                                    self.results["dossier_path"] = dossier_path
                                    self.results["ghidra_json_path"] = ghidra_json_path2
                                    self.results["ghidra_available"] = True
                                    self.results["is_packed"] = False
                                    self.results.pop("ghidra_skip_reason", None)
                                    console.print("[green]  UPX decompressed -> full Ghidra analysis available[/green]")
                                else:
                                    console.print("[yellow]  UPX decompressed but Ghidra produced no dossier[/yellow]")
                            else:
                                console.print("[yellow]  UPX decompressed but Ghidra failed on decompressed file[/yellow]")

                    if packer_result.get("xor_results"):
                        self.results["xor_results"] = packer_result["xor_results"]

                    progress.update(task, description="[green]Step 6/7: UPX Decompressed + Re-analyzed[/green]")

                else:
                    if packer_result.get("xor_results"):
                        self.results["xor_results"] = packer_result["xor_results"]
                    progress.update(task, description="[green]Step 6/7: XOR Brute-Force + Packer Analysis... DONE[/green]")

            else:
                if self.results.get("upx_decompressed"):
                    console.print("[green]Step 6/7: UPX decompressed -- packer analysis skipped[/green]")
                else:
                    console.print("[green]Step 6/7: Packed Binary Enhancement... SKIPPED (not packed)[/green]")

            if not self.skip_llm:
                task = progress.add_task("[cyan]Step 7/7: LLM Report Generation...", total=None)
                dossier_text = None
                if dossier_path and os.path.exists(dossier_path):
                    with open(dossier_path, 'r') as f:
                        dossier_text = f.read()

                packer_analysis = None
                if packed and self.results.get("packer_analysis_data", {}).get("packer_analysis"):
                    packer_analysis = self.results["packer_analysis_data"]["packer_analysis"]

                llm_result = generate_full_report(
                    analysis_data=self.results,
                    dossier_text=dossier_text,
                    packer_analysis=packer_analysis,
                    is_packed=self.results.get("is_packed", False)
                )
                self.results["llm"] = llm_result

                if llm_result.get("report"):
                    self.results["report_source"] = "llm"
                    progress.update(task, description=f"[green]Step 7/7: LLM Report Generation... DONE ({llm_result.get('model', '?')})[/green]")
                else:
                    self.results["report_source"] = "static_fallback"
                    progress.update(task, description=f"[yellow]Step 7/7: LLM failed ({llm_result.get('error', '?')[:50]}), using static fallback[/yellow]")
            else:
                self.results["report_source"] = "static_fallback"
                console.print("[yellow]Step 7/7: LLM skipped, using static-only report[/yellow]")

            task = progress.add_task("[cyan]Generating Report Files...", total=None)
            report_output_dir = str(self.output_dir / "reports")
            json_path, text_path = generate_final_report(self.results, report_output_dir)
            progress.update(task, description="[green]Generating Report Files... DONE[/green]")

        elapsed = time.time() - start_time
        self._print_summary(elapsed, json_path, text_path)

        return self.results

    def _print_summary(self, elapsed, json_path, text_path):
        console.print()
        console.print(Panel.fit(
            f"[bold green]Pipeline Complete[/bold green] ({elapsed:.1f}s)\n\n"
            f"JSON Report:  [cyan]{json_path}[/cyan]\n"
            f"Text Report:  [cyan]{text_path}[/cyan]",
            border_style="green"
        ))

        static = self.results.get("static", {})
        hashes = static.get("hashes", {})

        table = Table(title="Quick Summary", show_header=True, header_style="bold cyan")
        table.add_column("Property", style="cyan")
        table.add_column("Value")
        table.add_row("File", static.get("file_name", "N/A"))
        table.add_row("SHA256", hashes.get("sha256", "N/A")[:40] + "...")
        table.add_row("Entropy", str(static.get("entropy", "N/A")))
        table.add_row("Type", static.get("file_type", {}).get("file_type", "N/A"))
        table.add_row("Report Source", self.results.get("report_source", "unknown"))

        if self.results.get("is_packed"):
            table.add_row("Packed", "[bold red]Yes[/bold red]")
        if self.results.get("upx_decompressed"):
            table.add_row("UPX", "[green]Decompressed[/green]")

        xor = self.results.get("xor_results", {})
        if xor and xor.get("total_decrypted", 0) > 0:
            table.add_row("XOR Decrypted", str(xor["total_decrypted"]))

        llm = self.results.get("llm", {})
        llm_report = llm.get("report")
        if llm_report:
            table.add_row("LLM Model", llm.get("model", "N/A"))
            table.add_row("LLM Family", llm_report.get("malware_family", "N/A"))
            table.add_row("LLM TTPs", str(len(llm_report.get("ttps", []))))
        else:
            table.add_row("Report", "Static-only (LLM unavailable)")

        console.print(table)
