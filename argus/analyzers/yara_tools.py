import hashlib
import json
import logging
import os
import re
from pathlib import Path

from argus.config import YARA_RULES_DIR, OUTPUT_DIR

logger = logging.getLogger(__name__)

UPLOADS_DIR = OUTPUT_DIR / "uploads"

YARA_TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "get_yara_matches",
            "description": "Get YARA rule matches from the analyzed sample's report. Returns rule names, severity, tags, and matched strings with byte offsets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "severity_filter": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "all"],
                        "description": "Filter matches by severity level. Default: all",
                    },
                    "tag_filter": {
                        "type": "string",
                        "description": "Filter by rule tag (e.g., 'Family', 'Behavior', 'C2', 'Packed', 'ATM')",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_rule_details",
            "description": "Get detailed information about a specific YARA rule that matched the sample, including all matched strings and their byte offsets.",
            "parameters": {
                "type": "object",
                "properties": {
                    "rule_name": {
                        "type": "string",
                        "description": "The YARA rule name (e.g., 'Family_CobaltStrike', 'Behavior_ProcessInjection')",
                    },
                },
                "required": ["rule_name"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "list_yara_rules",
            "description": "List available YARA detection rules in the argus.ai custom ruleset. Useful for understanding what detection capabilities are available. Returns rule names, categories, severity, and descriptions.",
            "parameters": {
                "type": "object",
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": ["family", "behavior", "packed", "c2", "atm", "profile", "all"],
                        "description": "Filter rules by category. Default: all",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "rescan_yara",
            "description": "Re-run YARA scan on the original sample file. Use this when the user wants to re-check or if rules were updated since the original analysis. Returns fresh match results.",
            "parameters": {
                "type": "object",
                "properties": {
                    "severity_filter": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "all"],
                        "description": "Only return matches of this severity or higher. Default: all",
                    },
                },
            },
        },
    },
]

_CATEGORY_PREFIXES = {
    "family": "Family_",
    "behavior": "Behavior_",
    "packed": "Packed_",
    "c2": "C2_",
    "atm": "ATM_",
    "profile": "Profile_",
}

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _infer_category(rule_name, tags):
    name_lower = rule_name.lower()
    for cat, prefix in _CATEGORY_PREFIXES.items():
        if name_lower.startswith(prefix.lower()):
            return cat
    for tag in tags or []:
        tag_lower = tag.lower()
        for cat, prefix in _CATEGORY_PREFIXES.items():
            if tag_lower == cat or tag_lower.startswith(prefix.lower()):
                return cat
    return "other"


def execute_yara_tool(tool_name, arguments, report):
    """Execute a YARA tool and return the result as a JSON string."""
    try:
        if tool_name == "get_yara_matches":
            return _tool_get_yara_matches(report, **arguments)
        elif tool_name == "get_rule_details":
            return _tool_get_rule_details(report, **arguments)
        elif tool_name == "list_yara_rules":
            return _tool_list_yara_rules(**arguments)
        elif tool_name == "rescan_yara":
            return _tool_rescan_yara(report, **arguments)
        return json.dumps({"error": f"Unknown tool: {tool_name}"})
    except Exception as e:
        logger.warning("YARA tool '%s' failed: %s", tool_name, str(e)[:120])
        return json.dumps({"error": f"Tool execution failed: {str(e)[:200]}"})


def _tool_get_yara_matches(report, severity_filter="all", tag_filter=None):
    yara_data = report.get("yara_scan", {})
    matches = yara_data.get("matches", [])

    if not matches:
        return json.dumps({
            "total": 0,
            "matches": [],
            "message": "No YARA rule matches were found for this sample.",
        })

    filtered = []
    for m in matches:
        meta = m.get("meta", {})
        severity = meta.get("severity", "unknown").lower()

        if severity_filter and severity_filter != "all":
            filter_level = _SEVERITY_ORDER.get(severity_filter, 0)
            match_level = _SEVERITY_ORDER.get(severity, 0)
            if match_level < filter_level:
                continue

        tags = m.get("tags", [])
        if tag_filter:
            if not any(tag_filter.lower() in t.lower() for t in tags):
                continue

        filtered.append({
            "rule": m.get("rule", "?"),
            "severity": severity,
            "tags": tags,
            "description": meta.get("description", ""),
            "mitre": meta.get("mitre", ""),
            "reference": meta.get("reference", ""),
            "matched_string_count": len(m.get("strings", [])),
        })

    return json.dumps({
        "total": len(filtered),
        "matches": filtered,
    }, default=str)


def _tool_get_rule_details(report, rule_name):
    yara_data = report.get("yara_scan", {})
    matches = yara_data.get("matches", [])

    rule_name_lower = rule_name.lower().strip()
    for m in matches:
        if m.get("rule", "").lower() == rule_name_lower:
            meta = m.get("meta", {})
            strings = m.get("strings", [])
            formatted_strings = []
            for s in strings:
                formatted_strings.append({
                    "identifier": s.get("identifier", "?"),
                    "offset": s.get("offset", "?"),
                    "matched_data": s.get("matched_data", ""),
                })
            return json.dumps({
                "rule": m.get("rule", "?"),
                "meta": meta,
                "tags": m.get("tags", []),
                "strings": formatted_strings,
                "total_strings_matched": len(formatted_strings),
            }, default=str)

    return json.dumps({
        "error": f"Rule '{rule_name}' was not found in the matches for this sample.",
        "available_rules": [m.get("rule", "?") for m in matches],
    })


def _tool_list_yara_rules(category="all"):
    rules = []
    yar_files = list(Path(YARA_RULES_DIR).glob("*.yar")) + list(Path(YARA_RULES_DIR).glob("*.yara"))

    for yar_file in yar_files:
        try:
            source = yar_file.read_text(errors="ignore")
            file_rules = _parse_rule_names(source, yar_file.name)
            rules.extend(file_rules)
        except Exception as e:
            logger.debug("Could not parse %s: %s", yar_file.name, str(e)[:80])

    cat_lower = category.lower() if category and category != "all" else None
    if cat_lower:
        rules = [r for r in rules if r["category"] == cat_lower]

    return json.dumps({
        "total": len(rules),
        "rules": rules,
        "ruleset": "argus.ai custom rules",
        "note": "Community rules (37K+) are also loaded at runtime but not listed individually.",
    }, default=str)


def _parse_rule_names(source, source_file):
    rules = []
    pattern = re.compile(
        r'(?:(private|global)\s+)?rule\s+(\w+)\s*(?::\s*([\w\s,]+))?\s*\{',
        re.IGNORECASE,
    )

    for match in pattern.finditer(source):
        rule_name = match.group(2)
        tags_str = match.group(3) or ""
        tags = [t.strip() for t in tags_str.split(",") if t.strip()]

        body_start = match.end()
        meta = _extract_meta(source, body_start)
        category = _infer_category(rule_name, tags)

        rules.append({
            "name": rule_name,
            "category": category,
            "severity": meta.get("severity", "unknown"),
            "description": meta.get("description", ""),
            "tags": tags,
            "mitre": meta.get("mitre", ""),
            "source_file": source_file,
        })

    return rules


def _extract_meta(source, body_start):
    meta = {}
    meta_section = re.search(r'meta\s*:', source[body_start:body_start + 2000], re.IGNORECASE)
    if not meta_section:
        return meta

    meta_start = body_start + meta_section.end()
    brace_depth = 1
    pos = meta_start
    in_string = False

    while pos < len(source) and pos < meta_start + 3000:
        ch = source[pos]
        if in_string:
            if ch == '"' and source[pos - 1] != '\\':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == '{':
                brace_depth += 1
            elif ch == '}':
                brace_depth -= 1
                if brace_depth == 0:
                    break
        pos += 1

    meta_text = source[meta_start:pos]

    for m in re.finditer(r'(\w+)\s*=\s*"([^"]*)"', meta_text):
        meta[m.group(1).lower()] = m.group(2)
    for m in re.finditer(r'(\w+)\s*=\s*(\S+)', meta_text):
        key = m.group(1).lower()
        if key not in meta:
            val = m.group(2).rstrip(',').strip()
            if val and val != '"':
                meta[key] = val

    return meta


def _tool_rescan_yara(report, severity_filter="all"):
    sha256 = report.get("file_information", {}).get("hashes", {}).get("sha256", "")
    if not sha256:
        return json.dumps({"error": "No SHA256 hash found in report. Cannot locate original sample file."})

    sample_path = _find_sample_by_sha256(sha256)
    if not sample_path:
        return json.dumps({
            "error": f"Original sample file not found for SHA256: {sha256[:16]}...",
            "hint": "The uploaded sample may have been cleaned up. Re-upload the file to enable re-scanning.",
        })

    from argus.analyzers.yara_scanner import run_yara_scan
    result = run_yara_scan(sample_path)
    matches = result.get("matches", [])

    if severity_filter and severity_filter != "all":
        filter_level = _SEVERITY_ORDER.get(severity_filter, 0)
        matches = [
            m for m in matches
            if _SEVERITY_ORDER.get(m.get("meta", {}).get("severity", "").lower(), 0) >= filter_level
        ]

    formatted = []
    for m in matches:
        meta = m.get("meta", {})
        formatted.append({
            "rule": m.get("rule", "?"),
            "severity": meta.get("severity", "unknown"),
            "tags": m.get("tags", []),
            "description": meta.get("description", ""),
            "mitre": meta.get("mitre", ""),
            "matched_string_count": len(m.get("strings", [])),
        })

    return json.dumps({
        "total": len(formatted),
        "matches": formatted,
        "scan_stats": result.get("scan_stats", {}),
        "sample_sha256": sha256,
    }, default=str)


def _find_sample_by_sha256(sha256):
    if not UPLOADS_DIR.exists():
        return None

    sha_lower = sha256.lower()
    for f in UPLOADS_DIR.iterdir():
        if not f.is_file():
            continue
        if sha_lower in f.name.lower():
            return str(f)
        try:
            h = hashlib.sha256()
            with open(f, 'rb') as fh:
                for chunk in iter(lambda: fh.read(65536), b''):
                    h.update(chunk)
            if h.hexdigest().lower() == sha_lower:
                return str(f)
        except Exception:
            continue

    return None
