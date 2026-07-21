import os
import sys
from pathlib import Path

import click
from rich.console import Console

console = Console()


@click.group()
@click.version_option(version="2.0.0", prog_name="argus.ai")
def cli():
    """argus.ai v2.0 - Malware Intelligence Pipeline

    A local malware analysis pipeline powered by LLM intelligence.
    """
    pass


@cli.command()
@click.argument("sample", type=click.Path(exists=True))
@click.option("--output", "-o", default="./output", help="Output directory")
@click.option("--yara-rules", "-y", default="./yara_rules", help="YARA rules directory")
@click.option("--skip-ghidra", is_flag=True, help="Skip Ghidra decompilation step")
@click.option("--skip-llm", is_flag=True, help="Skip LLM analysis step")
@click.option("--llm-key", envvar="GLM_API_KEY", help="LLM API key (or set GLM_API_KEY env var)")
@click.option("--llm-base-url", envvar="LLM_BASE_URL", default=None, help="LLM base URL")
@click.option("--llm-model", envvar="LLM_MODEL", default=None, help="LLM model name")
def analyze(sample, output, yara_rules, skip_ghidra, skip_llm, llm_key, llm_base_url, llm_model):
    """Analyze a malware sample through the full pipeline."""
    if llm_key:
        os.environ["GLM_API_KEY"] = llm_key
    if llm_base_url:
        os.environ["LLM_BASE_URL"] = llm_base_url
    if llm_model:
        os.environ["LLM_MODEL"] = llm_model

    from argus.pipeline import MalwarePipeline

    pipeline = MalwarePipeline(
        output_dir=output,
        yara_rules_dir=yara_rules,
        skip_ghidra=skip_ghidra,
        skip_llm=skip_llm,
    )
    result = pipeline.run(sample)
    if result is None:
        sys.exit(1)


@cli.command()
@click.argument("sample", type=click.Path(exists=True))
@click.option("--output", "-o", default="./output", help="Output directory")
def static(sample, output):
    """Run only static analysis (hashes, PE, strings, entropy)."""
    from argus.analyzers.static import run_static_analysis
    import json

    os.makedirs(output, exist_ok=True)
    result = run_static_analysis(sample)

    out_path = os.path.join(output, f"{os.path.basename(sample)}_static.json")
    with open(out_path, 'w') as f:
        json.dump(result, f, indent=4, default=str)

    console.print(f"[green]Static analysis saved to:[/green] {out_path}")
    console.print(f"  SHA256:  {result['hashes']['sha256']}")
    console.print(f"  Entropy: {result['entropy']}")
    console.print(f"  Type:    {result['file_type']['file_type']}")
    console.print(f"  Indicators: {len(result.get('indicators', []))}")


@cli.command()
@click.argument("sample", type=click.Path(exists=True))
@click.option("--rules-dir", "-y", default="./yara_rules", help="YARA rules directory")
def yara(sample, rules_dir):
    """Scan a sample with YARA rules."""
    from argus.analyzers.yara_scanner import run_yara_scan

    result = run_yara_scan(sample, rules_dir)
    matches = result.get("matches", [])

    if matches:
        console.print(f"[green]Found {len(matches)} YARA matches:[/green]")
        for m in matches:
            severity = m.get("meta", {}).get("severity", "unknown")
            console.print(f"  [{severity}] {m['rule']}")
            if m.get("tags"):
                console.print(f"       Tags: {', '.join(m['tags'])}")
    else:
        console.print("[yellow]No YARA matches found.[/yellow]")


@cli.command()
@click.argument("sample", type=click.Path(exists=True))
@click.option("--output", "-o", default="./output", help="Output directory")
@click.option("--llm-key", envvar="GLM_API_KEY", help="LLM API key")
@click.option("--llm-base-url", envvar="LLM_BASE_URL", default=None)
@click.option("--llm-model", envvar="LLM_MODEL", default=None)
def llm(sample, output, llm_key, llm_base_url, llm_model):
    """Run only LLM threat assessment (requires prior static analysis)."""
    if llm_key:
        os.environ["GLM_API_KEY"] = llm_key
    if llm_base_url:
        os.environ["LLM_BASE_URL"] = llm_base_url
    if llm_model:
        os.environ["LLM_MODEL"] = llm_model

    from argus.analyzers.static import run_static_analysis
    from argus.analyzers.llm import generate_threat_report
    import json

    console.print("[cyan]Running quick static analysis for LLM context...[/cyan]")
    static_result = run_static_analysis(sample)
    analysis_data = {"static": static_result}

    console.print("[cyan]Querying LLM...[/cyan]")
    result = generate_threat_report(analysis_data)

    if result.get("error"):
        console.print(f"[red]LLM Error:[/red] {result['error']}")
        sys.exit(1)

    report = result["report"]
    os.makedirs(output, exist_ok=True)
    out_path = os.path.join(output, f"{os.path.basename(sample)}_llm_report.json")
    with open(out_path, 'w') as f:
        json.dump(report, f, indent=4)

    console.print(f"[green]LLM report saved to:[/green] {out_path}")
    console.print(f"  Family: {report.get('malware_family', 'N/A')}")
    console.print(f"  Summary: {report.get('executive_summary', 'N/A')[:100]}...")


@cli.command()
def check():
    """Check pipeline dependencies and configuration."""
        console.print("[bold]argus.ai Dependency Check[/bold]\n")

    checks = [
        ("pefile", lambda: __import__("pefile")),
        ("networkx", lambda: __import__("networkx")),
        ("yara-python", lambda: __import__("yara")),
        ("python-magic", lambda: __import__("magic")),
        ("openai", lambda: __import__("openai")),
        ("pydantic", lambda: __import__("pydantic")),
        ("rich", lambda: __import__("rich")),
        ("click", lambda: __import__("click")),
    ]

    all_ok = True
    for name, check_fn in checks:
        try:
            check_fn()
            console.print(f"  [green]OK[/green]  {name}")
        except ImportError:
            console.print(f"  [red]MISSING[/red]  {name}")
            all_ok = False

    console.print()
    api_key = os.environ.get("GLM_API_KEY", os.environ.get("OPENAI_API_KEY", ""))
    console.print(f"  LLM API Key:  {'[green]Set[/green]' if api_key else '[yellow]Not set[/yellow]'}")
    console.print(f"  LLM Base URL: {os.environ.get('LLM_BASE_URL', 'default')}")
    console.print(f"  LLM Model:    {os.environ.get('LLM_MODEL', 'default')}")

    ghidra_dir = os.environ.get("GHIDRA_INSTALL_DIR", "")
    console.print(f"  Ghidra:       {'[green]Set[/green]' if ghidra_dir else '[yellow]Not configured[/yellow]'}")

    yara_dir = "./yara_rules"
    yara_count = len(list(Path(yara_dir).glob("*.yar"))) if Path(yara_dir).exists() else 0
    console.print(f"  YARA Rules:   {yara_count} rules in {yara_dir}")

    if all_ok:
        console.print("\n[bold green]All core dependencies satisfied![/bold green]")
    else:
        console.print("\n[bold red]Some dependencies missing. Install with:[/bold red]")
        console.print("  pip install pefile networkx yara-python python-magic openai pydantic rich click")


@cli.command()
def sample_rules():
    """Generate sample YARA rules for common malware behaviors."""
    rules = []

    rules.append("""rule Behavior_ProcessInjection : Behavior Injection
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects process injection pattern"
        severity = "high"

    strings:
        $api1 = "VirtualAllocEx" wide ascii
        $api2 = "WriteProcessMemory" wide ascii
        $api3 = "CreateRemoteThread" wide ascii
        $api4 = "OpenProcess" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        all of ($api1, $api2, $api3)
}""")

    rules.append("""rule Behavior_RegistryPersistence : Behavior Persistence
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects registry-based persistence"
        severity = "high"

    strings:
        $run1 = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run" wide
        $run2 = "Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\RunOnce" wide
        $reg_set = "RegSetValueEx" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (any of ($run*)) and
        $reg_set
}""")

    rules.append("""rule Behavior_Keylogger : Behavior Keylogger
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects keylogging behavior"
        severity = "high"

    strings:
        $api1 = "GetAsyncKeyState" wide ascii
        $api2 = "SetWindowsHookEx" wide ascii
        $api3 = "GetKeyState" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        2 of ($api*)
}""")

    rules.append("""rule Packed_HighEntropy : Packed Obfuscated
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects packed binaries via entropy analysis"
        severity = "medium"

    condition:
        uint16(0) == 0x5A4D and
        math.entropy(0, filesize) > 7.0
}""")

    rules.append("""rule AntiAnalysis_VM_Detection : AntiAnalysis VM
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects VM/sandbox evasion strings"
        severity = "medium"

    strings:
        $vm1 = "VMware" wide ascii nocase
        $vm2 = "VBOX" wide ascii nocase
        $vm3 = "sandbox" wide ascii nocase
        $vm4 = "qemu" wide ascii nocase
        $api1 = "IsDebuggerPresent" wide ascii
        $api2 = "CheckRemoteDebuggerPresent" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        (any of ($vm*) or 2 of ($api*))
}""")

    rules.append("""rule C2_HttpBeacon : C2 Network
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects HTTP-based C2 beacon patterns"
        severity = "high"

    strings:
        $api1 = "InternetConnectA" wide ascii
        $api2 = "HttpOpenRequestA" wide ascii
        $api3 = "HttpSendRequestA" wide ascii
        $api4 = "InternetReadFile" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        all of ($api*)
}""")

    rules.append("""rule ATM_XFS_Malware : ATM XFS Banking
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects ATM malware using XFS middleware"
        severity = "critical"

    strings:
        $xfs1 = "WFSStartUp" wide ascii
        $xfs2 = "WFSOpen" wide ascii
        $xfs3 = "WFSExecute" wide ascii
        $xfs4 = "WFSGetInfo" wide ascii
        $xfs5 = "WFSClose" wide ascii

    condition:
        uint16(0) == 0x5A4D and
        3 of ($xfs*)
}""")

    rules.append("""rule Ransomware_Encryption : Ransomware Impact
{
    meta:
        author = "argus.ai Pipeline"
        description = "Detects file encryption behavior consistent with ransomware"
        severity = "critical"

    strings:
        $enc1 = "CryptEncrypt" wide ascii
        $enc2 = "BCryptEncrypt" wide ascii
        $ext1 = ".encrypted" wide ascii nocase
        $ext2 = ".locked" wide ascii nocase
        $ransom1 = "DECRYPT" wide ascii nocase
        $ransom2 = "YOUR FILES" wide ascii nocase
        $vss1 = "vssadmin" wide ascii nocase
        $vss2 = "delete shadows" wide ascii nocase

    condition:
        uint16(0) == 0x5A4D and
        (1 of ($enc*) or 1 of ($ext*)) and
        (1 of ($ransom*) or 1 of ($vss*))
}""")

    output_path = "./yara_rules/argus_default_rules.yar"
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w') as f:
        f.write("\n\n".join(rules))

    console.print(f"[green]Generated {len(rules)} sample YARA rules:[/green] {output_path}")


if __name__ == "__main__":
    cli()
