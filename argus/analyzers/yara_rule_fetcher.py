"""
YARA Rule Fetcher — downloads and manages community YARA rules from trusted sources.

Usage:
    python -m argus.analyzers.yara_rule_fetcher --update
    python -m argus.analyzers.yara_rule_fetcher --update --source signature-base
    python -m argus.analyzers.yara_rule_fetcher --validate
    python -m argus.analyzers.yara_rule_fetcher --dedup
    python -m argus.analyzers.yara_rule_fetcher --list
    python -m argus.analyzers.yara_rule_fetcher --update --validate --dedup
    python -m argus.analyzers.yara_rule_fetcher --prune
"""

import argparse
import io
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

try:
    import requests
except ImportError:
    requests = None

try:
    import yara
except ImportError:
    yara = None

try:
    from argus.config import COMMUNITY_RULES_DIR
except ImportError:
    COMMUNITY_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "yara_rules" / "community"


SOURCES = {
    "yara-rules": {
        "url": "https://github.com/Yara-Rules/rules.git",
        "type": "git",
        "description": "Community YARA rules: anti-debug, exploit kits, maldocs, malware, packers, webshells",
    },
    "signature-base": {
        "url": "https://github.com/Neo23x0/signature-base.git",
        "type": "git",
        "description": "Neo23x0 signature base: APT rules, generic malware detection, threat hunting",
    },
    "yara-forge-core": {
        "url": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip",
        "type": "zip",
        "description": "YARA Forge Core: low-FP rules from Elastic, ESET, Malpedia, McAfee, etc.",
    },
    "yara-forge-full": {
        "url": "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-full.zip",
        "type": "zip",
        "description": "YARA Forge Full: all functional rules for maximum coverage",
    },
    "reversinglabs": {
        "url": "https://github.com/reversinglabs/reversinglabs-yara-rules.git",
        "type": "git",
        "description": "ReversingLabs: zero-FP rules tested against 422B+ samples",
    },
}


def log(msg):
    print(f"[+] {msg}")


def warn(msg):
    print(f"[!] {msg}")


def err(msg):
    print(f"[-] {msg}")


def _run_git_clone_or_pull(dest_dir, repo_url):
    if dest_dir.exists():
        try:
            result = subprocess.run(
                ["git", "-C", str(dest_dir), "pull", "--ff-only"],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0:
                log(f"Updated {dest_dir.name} ({result.stdout.count('Updating')} files changed)")
                return True
            else:
                warn(f"Git pull failed for {dest_dir.name}: {result.stderr[:200]}")
                return False
        except Exception as e:
            warn(f"Git pull error for {dest_dir.name}: {e}")
            return False
    else:
        try:
            dest_dir.parent.mkdir(parents=True, exist_ok=True)
            result = subprocess.run(
                ["git", "clone", "--depth=1", repo_url, str(dest_dir)],
                capture_output=True, text=True, timeout=300,
            )
            if result.returncode == 0:
                log(f"Cloned {dest_dir.name} from {repo_url}")
                return True
            else:
                err(f"Git clone failed for {dest_dir.name}: {result.stderr[:200]}")
                return False
        except Exception as e:
            err(f"Git clone error for {dest_dir.name}: {e}")
            return False


def _download_and_extract_zip(dest_dir, zip_url):
    if requests is None:
        err("requests library required for ZIP downloads. Install with: pip install requests")
        return False

    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        log(f"Downloading {dest_dir.name} from {zip_url}...")
        resp = requests.get(zip_url, timeout=300, stream=True)
        resp.raise_for_status()

        z = zipfile.ZipFile(io.BytesIO(resp.content))
        z.extractall(dest_dir)
        log(f"Extracted {len(z.namelist())} files to {dest_dir}")
        return True
    except Exception as e:
        err(f"ZIP download/extract failed for {dest_dir.name}: {e}")
        return False


def update_source(name, config):
    dest = COMMUNITY_RULES_DIR / name
    if config["type"] == "git":
        return _run_git_clone_or_pull(dest, config["url"])
    elif config["type"] == "zip":
        return _download_and_extract_zip(dest, config["url"])
    return False


def cmd_update(sources=None):
    targets = {k: v for k, v in SOURCES.items() if sources is None or k in sources}
    if not targets:
        err("No matching sources found")
        return

    log(f"Updating {len(targets)} sources...")
    success_count = 0
    for name, config in targets.items():
        log(f"Source: {name} — {config['description']}")
        if update_source(name, config):
            success_count += 1

    log(f"Done. {success_count}/{len(targets)} sources updated.")
    if success_count > 0:
        log(f"Rules stored in: {COMMUNITY_RULES_DIR}")


def _find_yar_files():
    if not COMMUNITY_RULES_DIR.exists():
        return []
    files = []
    for subdir in COMMUNITY_RULES_DIR.iterdir():
        if subdir.is_dir():
            files.extend(subdir.rglob("*.yar"))
            files.extend(subdir.rglob("*.yara"))
    return files


def cmd_validate():
    yar_files = _find_yar_files()
    if not yar_files:
        warn("No community rule files found. Run --update first.")
        return

    if yara is None:
        err("yara-python not installed. Cannot validate.")
        return

    log(f"Validating {len(yar_files)} rule files...")
    valid = 0
    invalid = 0
    invalid_files = []

    for f in yar_files:
        try:
            yara.compile(filepath=str(f))
            valid += 1
        except Exception as e:
            invalid += 1
            invalid_files.append((str(f), str(e)[:100]))

    log(f"Valid: {valid}, Invalid: {invalid}")
    for path, reason in invalid_files:
        warn(f"  {path}: {reason}")


def cmd_dedup():
    yar_files = _find_yar_files()
    if not yar_files:
        warn("No community rule files found. Run --update first.")
        return

    log(f"Checking {len(yar_files)} files for duplicate rules...")
    seen_rules = set()
    total_removed = 0

    for f in yar_files:
        content = f.read_text(encoding="utf-8", errors="replace")
        lines = content.split("\n")
        new_lines = []
        current_rule = None
        in_rule = False
        removed = 0

        for line in lines:
            stripped = line.strip()
            if stripped.startswith("rule ") and "{" in stripped:
                rule_name = stripped.split("rule ")[1].split(":")[0].split("{")[0].strip()
                current_rule = rule_name
                if rule_name in seen_rules:
                    removed += 1
                    total_removed += 1
                    current_rule = None
                    in_rule = False
                    continue
                else:
                    seen_rules.add(rule_name)
                    new_lines.append(line)
                    in_rule = True
            elif in_rule:
                if stripped == "}":
                    in_rule = False
                new_lines.append(line)
            else:
                if current_rule is None or current_rule not in seen_rules:
                    new_lines.append(line)
                elif current_rule and stripped:
                    pass
                else:
                    new_lines.append(line)

        if removed > 0:
            f.write_text("\n".join(new_lines), encoding="utf-8")
            log(f"  {f.name}: removed {removed} duplicate(s)")

    log(f"Total duplicates removed: {total_removed}")


def cmd_list():
    if not COMMUNITY_RULES_DIR.exists():
        warn("Community rules directory does not exist.")
        return

    log(f"Community rules in: {COMMUNITY_RULES_DIR}\n")
    log(f"{'Source':<25} {'Rules':>8} {'Last Updated':>20} {'Size':>10}")
    log("-" * 65)

    total_rules = 0
    for subdir in sorted(COMMUNITY_RULES_DIR.iterdir()):
        if not subdir.is_dir():
            continue
        yar_files = list(subdir.rglob("*.yar")) + list(subdir.rglob("*.yara"))
        rule_count = len(yar_files)

        last_mod = "—"
        if yar_files:
            mtimes = [os.path.getmtime(f) for f in yar_files]
            last_mod = time.strftime("%Y-%m-%d", time.gmtime(max(mtimes)))

        total_size = sum(f.stat().st_size for f in yar_files) / (1024 * 1024)

        log(f"{subdir.name:<25} {rule_count:>8} {last_mod:>20} {total_size:>8.1f} MB")
        total_rules += rule_count

    log("-" * 65)
    log(f"{'TOTAL':<25} {total_rules:>8}")


def cmd_prune():
    if not COMMUNITY_RULES_DIR.exists():
        return
    valid_names = set(SOURCES.keys())
    for subdir in COMMUNITY_RULES_DIR.iterdir():
        if subdir.is_dir() and subdir.name not in valid_names:
            shutil.rmtree(subdir)
            log(f"Removed unknown source: {subdir.name}")


def main():
    parser = argparse.ArgumentParser(description="YARA Rule Fetcher — download and manage community YARA rules")
    parser.add_argument("--update", action="store_true", help="Download/update all community rule sources")
    parser.add_argument("--source", nargs="+", help="Limit update to specific source(s)")
    parser.add_argument("--validate", action="store_true", help="Validate syntax of all community rule files")
    parser.add_argument("--dedup", action="store_true", help="Remove duplicate rules across sources")
    parser.add_argument("--list", action="store_true", help="List installed sources with rule counts")
    parser.add_argument("--prune", action="store_true", help="Remove directories for unknown/removed sources")

    args = parser.parse_args()

    if args.list:
        cmd_list()
    elif args.prune:
        cmd_prune()
    else:
        if args.update:
            cmd_update(args.source)
        if args.validate:
            cmd_validate()
        if args.dedup:
            cmd_dedup()

    if not any([args.update, args.validate, args.dedup, args.list, args.prune]):
        parser.print_help()


if __name__ == "__main__":
    main()