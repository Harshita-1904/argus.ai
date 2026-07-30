import hashlib
import logging
import os
import re
import subprocess
import threading
from pathlib import Path

from argus.config import YARA_RULES_DIR, COMMUNITY_RULES_DIR, ENABLE_COMMUNITY_RULES, OUTPUT_DIR

logger = logging.getLogger(__name__)

_compiled_cache = None
_compile_lock = threading.Lock()
_rule_string_counts = {}

YARA_CACHE_DIR = OUTPUT_DIR / "yara_cache"
YARA_CACHE_FILE = YARA_CACHE_DIR / "compiled.yarac"
YARA_HASH_FILE = YARA_CACHE_DIR / "source_hash.txt"

SKIP_DIRS = {'.git', 'yara-forge-core'}


def _is_index_file(filepath):
    try:
        with open(filepath, 'r', errors='ignore') as f:
            head = f.read(500)
        stripped = head.lstrip()
        if stripped.startswith('/*'):
            end = head.find('*/')
            if end != -1:
                stripped = head[end + 2:].lstrip()
        return 'include "' in stripped[:300]
    except Exception:
        return False


def _strip_comments(source):
    source = re.sub(r'/\*.*?\*/', '', source, flags=re.DOTALL)
    lines = source.split('\n')
    cleaned = []
    for line in lines:
        in_string = False
        i = 0
        while i < len(line):
            if line[i] == '"' and (i == 0 or line[i - 1] != '\\'):
                in_string = not in_string
            elif not in_string and i + 1 < len(line) and line[i] == '/' and line[i + 1] == '/':
                line = line[:i]
                break
            i += 1
        cleaned.append(line)
    return '\n'.join(cleaned)


def _find_rule_boundaries(source):
    rules = []
    pattern = re.compile(
        r'((?:private|global)\s+)?rule\s+(\w+)\s*(?::\s*[\w\s,]+)?\s*\{',
        re.IGNORECASE,
    )

    for match in pattern.finditer(source):
        rule_name = match.group(2)
        rule_start = match.start()
        brace_open_end = match.end()

        depth = 1
        pos = brace_open_end
        in_string = False

        while pos < len(source) and depth > 0:
            ch = source[pos]
            if in_string:
                if ch == '"' and source[pos - 1] != '\\':
                    in_string = False
            else:
                if ch == '"':
                    in_string = True
                elif ch == '{':
                    depth += 1
                elif ch == '}':
                    depth -= 1
            pos += 1

        rule_end = pos
        rules.append((rule_name, rule_start, rule_end, brace_open_end))

    return rules


def _extract_rule_fingerprint(body):
    strings = []
    string_pattern = re.compile(
        r'(\$[A-Za-z_]\w*)\s*=\s*'
        r'("(?:[^"\\]|\\.)*")'
        r'|(\{[^}]*\})'
        r'|(/[^\n]*/[a-z\s]*)',
        re.MULTILINE,
    )

    has_short = False
    for sm in string_pattern.finditer(body):
        if sm.group(2):
            val = sm.group(2)
            inner = val[1:-1] if len(val) >= 2 and val[0] == '"' and val[-1] == '"' else val
            if len(inner) < 4:
                has_short = True
            strings.append(('text', val))
        elif sm.group(3):
            val = sm.group(3)
            hex_chars = re.sub(r'[^A-Fa-f0-9?]', '', val)
            if len(hex_chars) < 8:
                has_short = True
            strings.append(('hex', val))
        elif sm.group(4):
            strings.append(('regex', sm.group(4).strip()))

    strings.sort()

    cond_match = re.search(r'(?:^|\n)\s*condition:\s*(.+)', body, re.DOTALL | re.IGNORECASE)
    condition = cond_match.group(1).strip() if cond_match else ''

    fingerprint = hash((tuple(strings), condition))
    return fingerprint, has_short, len(strings)


def _parse_rule_string_counts(yar_files):
    counts = {}
    for f in yar_files:
        try:
            source = f.read_text(errors='ignore')
            cleaned = _strip_comments(source)
            rule_bounds = _find_rule_boundaries(cleaned)
            for rule_name, rule_start, rule_end, brace_start in rule_bounds:
                if rule_name in counts:
                    continue
                body = cleaned[brace_start:rule_end - 1]
                _, _, str_count = _extract_rule_fingerprint(body)
                counts[rule_name] = str_count
        except Exception:
            continue
    return counts


def _deduplicate_yara_source(source_text, seen_names, seen_fingerprints):
    stats = {
        'total': 0,
        'skipped_dup_name': 0,
        'skipped_dup_content': 0,
        'skipped_short_string': 0,
        'kept': 0,
    }

    try:
        cleaned = _strip_comments(source_text)
        rule_bounds = _find_rule_boundaries(cleaned)

        if not rule_bounds:
            return source_text, stats

        first_rule_start = rule_bounds[0][1]
        preamble = cleaned[:first_rule_start]

        kept_rules = []

        for rule_name, rule_start, rule_end, brace_start in rule_bounds:
            stats['total'] += 1

            rule_text = cleaned[rule_start:rule_end]
            body = cleaned[brace_start:rule_end - 1]

            if rule_name in seen_names:
                stats['skipped_dup_name'] += 1
                continue

            fingerprint, has_short, _ = _extract_rule_fingerprint(body)

            if has_short:
                stats['skipped_short_string'] += 1
                continue

            if fingerprint in seen_fingerprints:
                stats['skipped_dup_content'] += 1
                continue

            seen_names.add(rule_name)
            seen_fingerprints.add(fingerprint)
            kept_rules.append(rule_text)
            stats['kept'] += 1

        result = preamble
        if kept_rules:
            result += '\n\n' + '\n\n'.join(kept_rules) + '\n'

        return result, stats

    except Exception as e:
        logger.debug("Dedup parsing failed, using source as-is: %s", str(e)[:80])
        return source_text, stats


def _compute_source_hash(yar_files):
    hasher = hashlib.md5()
    for f in sorted(yar_files):
        hasher.update(str(f).encode())
        try:
            hasher.update(f.read_bytes())
        except Exception:
            hasher.update(b'ERROR')
    return hasher.hexdigest()


def _try_load_disk_cache(source_hash):
    try:
        if YARA_CACHE_FILE.exists() and YARA_HASH_FILE.exists():
            cached_hash = YARA_HASH_FILE.read_text().strip()
            if cached_hash == source_hash:
                import yara
                rules = yara.load(str(YARA_CACHE_FILE))
                logger.info("Loaded YARA rules from disk cache (hash=%s)", source_hash[:8])
                return rules
    except Exception as e:
        logger.debug("Disk cache load failed: %s", str(e)[:80])
    return None


def _save_disk_cache(rules, source_hash):
    try:
        YARA_CACHE_DIR.mkdir(parents=True, exist_ok=True)
        rules.save(str(YARA_CACHE_FILE))
        YARA_HASH_FILE.write_text(source_hash)
        logger.info("Saved YARA rules to disk cache (hash=%s)", source_hash[:8])
    except Exception as e:
        logger.warning("Failed to save YARA disk cache: %s", str(e)[:80])


def _compile_yara_rules(rules_dir=None):
    global _compiled_cache

    use_cache = rules_dir is None

    if _compiled_cache is not None and use_cache:
        return _compiled_cache

    with _compile_lock:
        if _compiled_cache is not None and use_cache:
            return _compiled_cache

        rules_dir = rules_dir or YARA_RULES_DIR
        yar_files = list(Path(rules_dir).glob("*.yar")) + list(Path(rules_dir).glob("*.yara"))

        if ENABLE_COMMUNITY_RULES and COMMUNITY_RULES_DIR.exists():
            yar_files.extend(COMMUNITY_RULES_DIR.rglob("*.yar"))
            yar_files.extend(COMMUNITY_RULES_DIR.rglob("*.yara"))

        yar_files = [
            f for f in yar_files
            if not any(d in f.parts for d in SKIP_DIRS)
        ]

        if not yar_files:
            return None

        global _rule_string_counts
        _rule_string_counts = _parse_rule_string_counts(yar_files)

        try:
            import yara
        except ImportError:
            logger.error("yara-python module not installed")
            return None

        if use_cache:
            source_hash = _compute_source_hash(yar_files)
            cached = _try_load_disk_cache(source_hash)
            if cached is not None:
                _compiled_cache = [cached]
                return _compiled_cache

        seen_names = set()
        seen_fingerprints = set()
        total_stats = {
            'total': 0, 'skipped_dup_name': 0, 'skipped_dup_content': 0,
            'skipped_short_string': 0, 'kept': 0,
        }
        good_sources = {}
        skipped_index = 0
        skipped_broken = 0

        for f in yar_files:
            if _is_index_file(f):
                skipped_index += 1
                continue
            try:
                source = f.read_text(errors='ignore')

                deduped_source, stats = _deduplicate_yara_source(
                    source, seen_names, seen_fingerprints
                )
                for k in total_stats:
                    total_stats[k] += stats[k]

                compiled_source = None
                if re.search(r'\brule\s+\w+', deduped_source, re.IGNORECASE):
                    try:
                        yara.compile(source=deduped_source)
                        compiled_source = deduped_source
                    except Exception:
                        pass

                if compiled_source is None and re.search(r'\brule\s+\w+', source, re.IGNORECASE):
                    try:
                        yara.compile(source=source)
                        compiled_source = source
                    except Exception as e2:
                        skipped_broken += 1
                        logger.warning("Skipping YARA rule file %s: %s", f.name, str(e2)[:120])
                        continue

                if compiled_source is not None:
                    good_sources[str(f)] = compiled_source
            except Exception as e:
                skipped_broken += 1
                logger.warning("Skipping YARA rule file %s: %s", f.name, str(e)[:120])
                continue

        if not good_sources:
            logger.error("No YARA rules could be compiled from %d files", len(yar_files))
            return None

        try:
            merged = yara.compile(sources=good_sources)
            compiled_rules = [merged]
        except Exception as e:
            logger.warning("Merged compilation failed (%s), falling back to individual rule sets", str(e)[:80])
            compiled_rules = []
            for name, source in good_sources.items():
                try:
                    compiled_rules.append(yara.compile(source=source))
                except Exception:
                    continue

        if not compiled_rules:
            logger.error("No YARA rules could be compiled from %d files", len(yar_files))
            return None

        logger.info(
            "YARA rules: %d total -> %d kept "
            "(dup_name=%d, dup_content=%d, short_string=%d, index=%d, broken=%d, files=%d)",
            total_stats['total'], total_stats['kept'],
            total_stats['skipped_dup_name'], total_stats['skipped_dup_content'],
            total_stats['skipped_short_string'], skipped_index, skipped_broken,
            len(good_sources),
        )

        if use_cache:
            _save_disk_cache(compiled_rules[0], source_hash)
            _compiled_cache = compiled_rules

        return compiled_rules


def scan_with_yara_python(file_path, rules_dir=None):
    rules_list = _compile_yara_rules(rules_dir)
    if rules_list is None:
        return {"matches": [], "error": "No YARA rules found or compilation failed"}

    try:
        results = []
        for rules in rules_list:
            matches = rules.match(str(file_path))
            for match in matches:
                if any(r["rule"] == match.rule for r in results):
                    continue
                strings_found = []
                unique_identifiers = set()
                for string in match.strings:
                    unique_identifiers.add(string.identifier)
                    for instance in string.instances:
                        if len(strings_found) >= 200:
                            break
                        strings_found.append({
                            "identifier": string.identifier,
                            "offset": hex(instance.offset),
                            "matched_data": instance.matched_data.decode("utf-8", errors="replace")[:100] if instance.matched_data else ""
                        })
                    if len(strings_found) >= 200:
                        break
                total_strings = _rule_string_counts.get(match.rule, 0)
                if total_strings > 0:
                    match_pct = round(len(unique_identifiers) / total_strings * 100)
                else:
                    match_pct = 100
                results.append({
                    "rule": match.rule,
                    "tags": match.tags,
                    "meta": match.meta,
                    "strings": strings_found,
                    "match_percentage": match_pct,
                    "total_strings": total_strings,
                })
        return {"matches": results, "error": None}
    except Exception as e:
        return {"matches": [], "error": str(e)}


def scan_with_yara_cli(file_path, rules_dir=None):
    rules_dir = rules_dir or YARA_RULES_DIR
    yar_files = list(Path(rules_dir).glob("*.yar")) + list(Path(rules_dir).glob("*.yara"))
    if not yar_files:
        return {"matches": [], "error": "No YARA rules found"}

    global _rule_string_counts
    if not _rule_string_counts:
        _rule_string_counts = _parse_rule_string_counts(yar_files)

    results = []
    for yar_file in yar_files:
        try:
            proc = subprocess.run(
                ["yara", "-m", str(yar_file), str(file_path)],
                capture_output=True, text=True, timeout=30
            )
            if proc.returncode == 0 and proc.stdout.strip():
                for line in proc.stdout.strip().split("\n"):
                    parts = line.split(" ", 1)
                    rule_name = parts[0] if parts else ""
                    target = parts[1] if len(parts) > 1 else ""
                    meta = {}
                    meta_lines = []
                    if "[" in line:
                        meta_section = line[line.index("["):line.rindex("]")+1]
                        try:
                            import json
                            meta = json.loads(meta_section)
                        except Exception:
                            pass
                    results.append({"rule": rule_name, "tags": [], "meta": meta, "strings": [], "match_percentage": None, "total_strings": _rule_string_counts.get(rule_name, 0)})
        except Exception:
            continue

    return {"matches": results, "error": None}


def run_yara_scan(file_path, rules_dir=None):
    result = scan_with_yara_python(file_path, rules_dir)
    if result["error"] and "No YARA rules" not in result["error"]:
        result = scan_with_yara_cli(file_path, rules_dir)

    match_count = len(result.get("matches", []))
    high_severity = [
        m for m in result.get("matches", [])
        if m.get("meta", {}).get("severity", "").lower() in ("critical", "high")
    ]

    result["summary"] = {
        "total_matches": match_count,
        "high_severity_matches": len(high_severity),
        "rules_dir": str(rules_dir or YARA_RULES_DIR),
    }
    return result


def merge_yara_results(binary_results, decompressed_results):
    binary_matches = binary_results.get("matches", []) if binary_results else []
    decomp_matches = decompressed_results.get("matches", []) if decompressed_results else []

    binary_by_rule = {m["rule"]: m for m in binary_matches}
    decomp_by_rule = {m["rule"]: m for m in decomp_matches}

    all_rule_names = set(binary_by_rule.keys()) | set(decomp_by_rule.keys())

    merged = []
    for rule_name in all_rule_names:
        b_match = binary_by_rule.get(rule_name)
        d_match = decomp_by_rule.get(rule_name)

        if b_match and d_match:
            merged_strings = b_match.get("strings", []) + d_match.get("strings", [])
            unique_ids = set(s["identifier"] for s in merged_strings)
            total = _rule_string_counts.get(rule_name, 0)
            if total > 0:
                pct = round(len(unique_ids) / total * 100)
            else:
                pct = 100
            merged.append({
                "rule": rule_name,
                "tags": b_match.get("tags", []),
                "meta": b_match.get("meta", {}),
                "strings": merged_strings,
                "source": "both",
                "match_percentage": pct,
                "total_strings": total,
            })
        elif b_match:
            m = dict(b_match)
            m["source"] = "binary"
            merged.append(m)
        else:
            m = dict(d_match)
            m["source"] = "decompressed"
            merged.append(m)

    high_severity = [
        m for m in merged
        if m.get("meta", {}).get("severity", "").lower() in ("critical", "high")
    ]

    binary_only = sum(1 for m in merged if m.get("source") == "binary")
    decomp_only = sum(1 for m in merged if m.get("source") == "decompressed")
    both = sum(1 for m in merged if m.get("source") == "both")

    rules_dir = (binary_results or {}).get("summary", {}).get("rules_dir", str(YARA_RULES_DIR))

    return {
        "matches": merged,
        "error": None,
        "summary": {
            "total_matches": len(merged),
            "high_severity_matches": len(high_severity),
            "binary_only_matches": binary_only,
            "decompressed_only_matches": decomp_only,
            "both_matches": both,
            "rules_dir": rules_dir,
        },
    }
