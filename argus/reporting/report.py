import json
import os
from datetime import datetime

from argus.config import OUTPUT_DIR


def _resolve_ghidra_path(stored_path):
    if stored_path and os.path.exists(stored_path):
        return stored_path
    if not stored_path:
        return None
    filename = os.path.basename(stored_path)
    candidate = OUTPUT_DIR / "ghidra_json" / filename
    if candidate.exists():
        return str(candidate)
    return None


def _resolve_dossier_path(stored_path):
    if stored_path and os.path.exists(stored_path):
        return stored_path
    if not stored_path:
        return None
    filename = os.path.basename(stored_path)
    candidate = OUTPUT_DIR / "dossiers" / filename
    if candidate.exists():
        return str(candidate)
    return None


def _yara_overrides_benign(yara_data):
    yara_matches = yara_data.get("matches", []) if yara_data else []
    if not yara_matches:
        return False
    critical_hits = [
        m for m in yara_matches
        if m.get("meta", {}).get("severity", "").lower() == "critical"
    ]
    family_hits = [
        m for m in yara_matches
        if "Family" in m.get("tags", [])
    ]
    return bool(critical_hits or family_hits)


def _build_file_information(static, original_filename=None):
    file_type = static.get("file_type", {}).get("file_type", "N/A")
    binary = static.get("binary_analysis") or static.get("pe_analysis", {})
    bt = binary.get("binary_type", "")
    if file_type in ("PE", "ELF", "Mach-O") and (not bt or bt == "unknown"):
        file_type = f"{file_type} (invalid/corrupted)"
    return {
        "file_name": original_filename or static.get("file_name", "N/A"),
        "file_size": static.get("file_size_human", "N/A"),
        "file_type": file_type,
        "hashes": static.get("hashes", {}),
        "entropy": static.get("entropy", 0),
        "high_entropy": static.get("high_entropy", False),
    }


def generate_final_report(analysis_data, output_dir):
    os.makedirs(output_dir, exist_ok=True)

    file_name = analysis_data.get("original_filename") or analysis_data.get("static", {}).get("file_name", "unknown_sample")
    safe_name = file_name.replace(".", "_").replace(" ", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_filename = f"{safe_name}_report_{timestamp}.json"
    report_path = os.path.join(output_dir, report_filename)

    report_source = analysis_data.get("report_source", "llm")

    if report_source == "static_fallback":
        report = _build_static_fallback_report(analysis_data)
    else:
        report = _build_llm_primary_report(analysis_data)

    with open(report_path, 'w') as f:
        json.dump(report, f, indent=4, default=str)

    text_report_path = os.path.join(output_dir, f"{safe_name}_report_{timestamp}.txt")
    text_report = _format_text_report(report)
    with open(text_report_path, 'w') as f:
        f.write(text_report)

    return report_path, text_report_path


def _build_llm_primary_report(analysis_data):
    static = analysis_data.get("static", {})
    yara = analysis_data.get("yara", {})
    llm = analysis_data.get("llm", {})
    llm_report = llm.get("report", {})
    xor_results = analysis_data.get("xor_results")
    packer_data = analysis_data.get("packer_analysis_data", {})
    upx_result = analysis_data.get("upx_result")
    original_filename = analysis_data.get("original_filename")

    is_benign = bool(static.get("is_likely_legitimate", False))
    benign_reasons = static.get("legitimacy_reasons", [])
    if is_benign and _yara_overrides_benign(yara):
        is_benign = False
        benign_reasons = []
    ghidra_available = analysis_data.get("ghidra_available", False)
    analysis_confidence = "full" if ghidra_available else "limited"

    llm_iocs = llm_report.get("iocs", {}) if llm_report else {}

    iocs_and_artifacts = {}
    if llm_iocs.get("urls"):
        iocs_and_artifacts["urls"] = llm_iocs["urls"]
    if llm_iocs.get("ips"):
        iocs_and_artifacts["ips"] = llm_iocs["ips"]
    if llm_iocs.get("registry_keys"):
        iocs_and_artifacts["registry_operations"] = llm_iocs["registry_keys"]
    if llm_iocs.get("dlls"):
        iocs_and_artifacts["loaded_dlls"] = llm_iocs["dlls"]
    if llm_iocs.get("suspicious_apis"):
        iocs_and_artifacts["suspicious_apis"] = llm_iocs["suspicious_apis"]
    if llm_iocs.get("emails"):
        iocs_and_artifacts["emails"] = llm_iocs["emails"]
    if llm_iocs.get("domains"):
        iocs_and_artifacts["domains"] = llm_iocs["domains"]

    packer_section = None
    pa = packer_data.get("packer_analysis")
    if pa:
        packer_section = {
            "packer_identified": pa.get("packer_identified"),
            "packer_type": pa.get("packer_type"),
            "confidence": pa.get("confidence"),
            "evidence": pa.get("evidence", []),
            "mechanism": pa.get("mechanism_explanation"),
            "inferred_apis": pa.get("inferred_apis", []),
            "inferred_capabilities": pa.get("inferred_capabilities", []),
            "c2_indicators": pa.get("c2_indicators", []),
            "what_is_visible": pa.get("what_is_visible"),
            "what_is_hidden": pa.get("what_is_hidden"),
            "recommended_approach": pa.get("recommended_approach"),
            "source": pa.get("source", "llm"),
        }

    xor_section = None
    if xor_results and xor_results.get("total_decrypted", 0) > 0:
        xor_section = {
            "total_decrypted": xor_results.get("total_decrypted", 0),
            "apis_found": xor_results.get("apis_found", []),
            "dlls_found": xor_results.get("dlls_found", []),
            "urls_found": xor_results.get("urls_found", []),
            "ips_found": xor_results.get("ips_found", []),
            "registry_found": xor_results.get("registry_found", []),
            "scan_time_seconds": xor_results.get("scan_time_seconds", 0),
        }

    report = {
        "report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "tool": "argus.ai v2.0",
            "sample_file": original_filename or static.get("file_name", "unknown_sample"),
            "report_source": "llm",
            "llm_model": llm.get("model"),
            "timing": analysis_data.get("timing", {}),
            "llm_time_seconds": llm.get("llm_time_seconds"),
        },
        "malware_family": (_family := llm_report.get("malware_family", "Unknown")),
        "malware_category": llm_report.get("malware_category", "Unknown"),
        "family_match_confidence": "0%" if "unknown" in _family.strip().lower() else llm_report.get("family_confidence", "0%"),
        "family_description": llm_report.get("family_description", "N/A"),
        "executive_summary": llm_report.get("executive_summary", ""),
        "obfuscation_detected": llm_report.get("obfuscation_detected", "No"),
        "obfuscation_type": llm_report.get("obfuscation_type"),
        "obfuscation_details": _extract_obfuscation_from_ghidra(analysis_data),
        "file_information": _build_file_information(static, original_filename),
        "binary_analysis": static.get("binary_analysis", static.get("pe_analysis", {})),
        "pe_analysis": static.get("pe_analysis", static.get("binary_analysis", {})),
        "ttps": [] if is_benign else llm_report.get("ttps", []),
        "kill_chain_analysis": {} if is_benign else llm_report.get("kill_chain", {}),
        "capabilities": [] if is_benign else llm_report.get("capabilities", []),
        "iocs_and_artifacts": {} if is_benign else iocs_and_artifacts,
        "yara_scan": {
            "matches": yara.get("matches", []),
            "summary": yara.get("summary", {}),
        },
        "static_indicators": static.get("indicators", []),
        "llm_analysis": llm_report,
        "llm_model": llm.get("model"),
        "is_benign": is_benign,
        "benign_reasons": benign_reasons,
        "analysis_confidence": analysis_confidence,
        "ghidra_analysis": {
            "available": analysis_data.get("ghidra_available", False),
            "skip_reason": analysis_data.get("ghidra_skip_reason"),
            "ghidra_json_path": _resolve_ghidra_path(analysis_data.get("ghidra_json_path")),
            "dossier_path": _resolve_dossier_path(analysis_data.get("dossier_path")),
        },
        "is_packed": analysis_data.get("is_packed", False),
        "upx_decompressed": analysis_data.get("upx_decompressed", False),
        "upx_result": upx_result,
        "packer_analysis": packer_section,
        "xor_analysis": xor_section,
        "analysis_limitation": llm_report.get("analysis_limitation"),
        "dynamic_analysis_recommendation": None,
        "recommendations": llm_report.get("recommendations", ""),
    }

    if not is_benign and report.get("ttps"):
        from argus.utils.mitre_cache import enrich_ttps
        report["ttps"] = enrich_ttps(report["ttps"])

    if analysis_data.get("is_packed") and not analysis_data.get("upx_decompressed"):
        report["dynamic_analysis_recommendation"] = "This packed binary requires dynamic analysis (sandbox execution, runtime unpacking) for full behavioral assessment. Static analysis alone cannot reveal the true payload or complete TTP mapping."

    return report


def _collect_all_apis_for_fallback(analysis_data):
    """Collect all APIs found across all analysis stages: imports, XOR results, packer inference."""
    api_set = set()

    static = analysis_data.get("static", {})
    pe = static.get("binary_analysis") or static.get("pe_analysis", {})
    imports = pe.get("imports", {})
    for dll_apis in imports.values():
        if isinstance(dll_apis, list):
            api_set.update(dll_apis)

    xor_results = analysis_data.get("xor_results")
    if xor_results and xor_results.get("apis_found"):
        api_set.update(xor_results["apis_found"])

    packer_data = analysis_data.get("packer_analysis_data", {})
    pa = packer_data.get("packer_analysis")
    if pa:
        inferred = pa.get("inferred_apis", [])
        if inferred:
            api_set.update(inferred)

    return api_set


def _compute_static_assessment(analysis_data):
    """Compute structured threat assessment from static analysis data.

    Uses the same databases as the LLM prompt builder (API_TTP_MAP,
    MALICIOUS_BEHAVIOR_PATTERNS, MALWARE_CATEGORY_PROFILES,
    MALWARE_FAMILY_SIGNATURES) but returns structured data instead of text.

    Used as fallback when LLM analysis is unavailable.
    """
    from argus.config import (
        API_TTP_MAP, MITRE_TTP_DB, MALICIOUS_BEHAVIOR_PATTERNS,
        MALWARE_CATEGORY_PROFILES, MALWARE_FAMILY_SIGNATURES,
    )

    all_apis = _collect_all_apis_for_fallback(analysis_data)

    static = analysis_data.get("static", {})
    raw_strings = static.get("suspicious_strings", [])
    all_strings = [s.get("value", "") if isinstance(s, dict) else str(s) for s in raw_strings]
    string_set = set(s.lower() for s in all_strings)

    xor_results = analysis_data.get("xor_results")
    if xor_results:
        for key in ("urls_found", "ips_found", "registry_found", "suspicious_found", "executables_found"):
            for s in xor_results.get(key, []):
                string_set.add(str(s).lower())

    yara_matches = analysis_data.get("yara", {}).get("matches", [])
    for m in yara_matches:
        string_set.add(m.get("rule", "").lower())
        for meta_val in m.get("meta", {}).values():
            if isinstance(meta_val, str):
                string_set.add(meta_val.lower())

    # --- TTP mapping from API_TTP_MAP ---
    ttp_to_apis = {}
    for api in sorted(all_apis):
        ttp_id = API_TTP_MAP.get(api)
        if ttp_id:
            ttp_to_apis.setdefault(ttp_id, []).append(api)

    ttps = []
    for ttp_id in sorted(ttp_to_apis.keys()):
        ttp_info = MITRE_TTP_DB.get(ttp_id, {})
        mapped_apis = ttp_to_apis[ttp_id]
        ttps.append({
            "ttp_id": ttp_id,
            "ttp_name": ttp_info.get("name", "Unknown"),
            "tactic": ttp_info.get("tactic", "Unknown"),
            "confidence": "Medium",
            "evidence": f"APIs detected: {', '.join(mapped_apis)}",
        })

    # --- Behavioral patterns from MALICIOUS_BEHAVIOR_PATTERNS ---
    matched_patterns = []
    capabilities = []
    for pattern_name, pattern in MALICIOUS_BEHAVIOR_PATTERNS.items():
        pattern_apis = pattern.get("apis", [])
        pattern_strings = pattern.get("strings", [])
        min_matches = pattern.get("min_matches", 1)

        api_hits = [a for a in pattern_apis if a in all_apis]
        string_hits = [s for s in pattern_strings if s.lower() in string_set]

        total_hits = len(api_hits) + len(string_hits)
        if total_hits >= min_matches and (api_hits or string_hits):
            required_apis = pattern.get("required_apis", pattern_apis)
            required_matched = [a for a in required_apis if a in all_apis]
            required_ratio = len(required_matched) / len(required_apis) if required_apis else 0

            if required_ratio >= 0.75:
                confidence = "High"
            elif required_ratio >= 0.5:
                confidence = "Medium"
            else:
                confidence = "Low"

            technique = pattern.get("technique", "?")
            tactic = pattern.get("tactic", "?")
            desc = pattern.get("description", "")

            matched_patterns.append({
                "name": pattern_name,
                "confidence": confidence,
                "technique": technique,
                "tactic": tactic,
                "description": desc,
                "api_hits": api_hits,
                "string_hits": string_hits,
            })
            capabilities.append(f"{pattern_name} ({confidence})")

    # Elevate TTP confidence if behavioral patterns confirm
    pattern_techniques = set(p["technique"] for p in matched_patterns if p["technique"] != "?")
    for ttp in ttps:
        if ttp["ttp_id"] in pattern_techniques:
            ttp["confidence"] = "High"

    # --- Category prediction from MALWARE_CATEGORY_PROFILES ---
    category_scores = {}
    for cat_name, profile in MALWARE_CATEGORY_PROFILES.items():
        cat_apis = set(profile.get("typical_apis", []))
        cat_behaviors = set(profile.get("typical_behaviors", []))

        api_overlap = len(all_apis & cat_apis)
        behavior_overlap = sum(1 for p in matched_patterns if p["name"].lower() in " ".join(cat_behaviors).lower())

        score = api_overlap + behavior_overlap * 2
        if score > 0:
            category_scores[cat_name] = (score, api_overlap, behavior_overlap, profile)

    malware_category = "Unknown"
    if category_scores:
        best_cat = sorted(category_scores.items(), key=lambda x: -x[1][0])[0]
        malware_category = best_cat[0]

    # --- Family signature matching from MALWARE_FAMILY_SIGNATURES ---
    search_text = " ".join(sorted(all_apis))
    for s in all_strings:
        search_text += " " + s
    for m in yara_matches:
        search_text += " " + m.get("rule", "")

    packer_data = analysis_data.get("packer_analysis_data", {})
    pa = packer_data.get("packer_analysis")
    if pa:
        for key in ("inferred_apis", "c2_indicators", "evidence"):
            vals = pa.get(key)
            if vals:
                search_text += " " + " ".join(str(v) for v in vals)

    family_matches = []
    for family, sig in MALWARE_FAMILY_SIGNATURES.items():
        indicators = sig.get("indicators", [])
        if not indicators:
            continue
        hits = [ind for ind in indicators if ind in search_text]
        if hits:
            match_pct = len(hits) / len(indicators) * 100
            family_matches.append((family, match_pct, hits, sig.get("description", "")))

    family_matches.sort(key=lambda x: x[1], reverse=True)

    malware_family = "Unknown"
    family_confidence = "0%"
    family_description = "N/A"

    if family_matches:
        best_family, pct, hits, desc = family_matches[0]
        if pct >= 50:
            malware_family = best_family
            family_confidence = f"{pct:.0f}%"
            family_description = desc
        else:
            family_confidence = f"{pct:.0f}%"
            family_description = f"Partial match: {desc}"

    # Check YARA rule names for family hints
    if malware_family == "Unknown":
        for m in yara_matches:
            rule_name = m.get("rule", "")
            for family in MALWARE_FAMILY_SIGNATURES:
                if family.lower() in rule_name.lower():
                    malware_family = family
                    family_confidence = "Medium"
                    break
            if malware_family != "Unknown":
                break

    # --- Kill chain analysis (group TTPs by tactic) ---
    kill_chain = {}
    for ttp in ttps:
        tactic = ttp.get("tactic", "")
        ttp_id = ttp.get("ttp_id", "")
        phase_key = tactic.lower().replace(" ", "_") if tactic else "unknown"
        if phase_key not in kill_chain:
            kill_chain[phase_key] = {
                "technique": ttp_id,
                "evidence": ttp.get("evidence", ""),
                "confidence": ttp.get("confidence", "Medium"),
            }
        else:
            existing = kill_chain[phase_key]
            existing["technique"] = f"{existing['technique']}, {ttp_id}"
            existing["evidence"] = f"{existing['evidence']}; {ttp.get('evidence', '')}"
            if ttp.get("confidence") == "High":
                existing["confidence"] = "High"

    # --- Executive summary (auto-generated) ---
    summary_parts = []
    if ttps:
        summary_parts.append(f"Static analysis detected {len(ttps)} MITRE ATT&CK TTP(s)")
    if matched_patterns:
        high_conf = [p for p in matched_patterns if p["confidence"] == "High"]
        if high_conf:
            summary_parts.append(f"{len(high_conf)} high-confidence behavioral pattern(s)")
        summary_parts.append(f"{len(matched_patterns)} total behavioral pattern(s) matched")
    if malware_category != "Unknown":
        summary_parts.append(f"predicted category: {malware_category}")
    if malware_family != "Unknown":
        summary_parts.append(f"family: {malware_family}")

    if not summary_parts:
        if not all_apis:
            executive_summary = (
                "Static analysis found no notable Windows API imports. "
                "The binary may be packed, use dynamic API resolution, or be a non-PE file. "
                "Limited behavioral assessment possible without decompiled code or dynamic analysis."
            )
        else:
            executive_summary = (
                f"Static analysis found {len(all_apis)} API(s) but no matches in the threat database. "
                "No TTPs or behavioral patterns were triggered. The binary may be benign or use "
                "techniques not covered by current signature databases."
            )
    else:
        executive_summary = ". ".join(summary_parts) + "."

    reasoning = (
        "LLM analysis unavailable (API timeout or error). "
        "This assessment was generated from static API-to-TTP mapping, "
        "behavioral pattern matching, YARA signature analysis, and "
        "malware family signature databases. "
        "No natural language reasoning was applied. "
        "TTP confidence levels are based on API-to-pattern overlap ratios, "
        "not contextual code analysis."
    )

    return {
        "ttps": ttps,
        "capabilities": capabilities,
        "kill_chain_analysis": kill_chain,
        "malware_category": malware_category,
        "malware_family": malware_family,
        "family_match_confidence": family_confidence,
        "family_description": family_description,
        "executive_summary": executive_summary,
        "reasoning": reasoning,
        "api_count": len(all_apis),
        "pattern_count": len(matched_patterns),
    }


def _build_static_fallback_report(analysis_data):
    static = analysis_data.get("static", {})
    yara = analysis_data.get("yara", {})
    xor_results = analysis_data.get("xor_results")
    packer_data = analysis_data.get("packer_analysis_data", {})
    original_filename = analysis_data.get("original_filename")

    is_benign = bool(static.get("is_likely_legitimate", False))
    benign_reasons = static.get("legitimacy_reasons", [])
    if is_benign and _yara_overrides_benign(yara):
        is_benign = False
        benign_reasons = []
    ghidra_available = analysis_data.get("ghidra_available", False)
    analysis_confidence = "full" if ghidra_available else "limited"

    assessment = _compute_static_assessment(analysis_data)
    has_assessment = bool(assessment["ttps"] or assessment["capabilities"])
    report_source = "static_fallback_enhanced" if has_assessment else "static_fallback"

    report = {
        "report_metadata": {
            "generated_at": datetime.now().isoformat(),
            "tool": "argus.ai v2.0",
            "sample_file": original_filename or static.get("file_name", "unknown_sample"),
            "report_source": report_source,
            "timing": analysis_data.get("timing", {}),
        },
        "malware_family": assessment["malware_family"],
        "malware_category": assessment["malware_category"],
        "family_match_confidence": assessment["family_match_confidence"],
        "family_description": assessment["family_description"],
        "executive_summary": assessment["executive_summary"],
        "reasoning": assessment["reasoning"],
        "obfuscation_detected": "No",
        "obfuscation_details": _extract_obfuscation_from_ghidra(analysis_data),
        "file_information": _build_file_information(static, original_filename),
        "binary_analysis": static.get("binary_analysis", static.get("pe_analysis", {})),
        "pe_analysis": static.get("pe_analysis", static.get("binary_analysis", {})),
        "ttps": [] if is_benign else assessment["ttps"],
        "kill_chain_analysis": {} if is_benign else assessment["kill_chain_analysis"],
        "capabilities": [] if is_benign else assessment["capabilities"],
        "iocs_and_artifacts": {},
        "yara_scan": {
            "matches": yara.get("matches", []),
            "summary": yara.get("summary", {}),
        },
        "static_indicators": static.get("indicators", []),
        "suspicious_strings": static.get("suspicious_strings", []),
        "llm_analysis": None,
        "llm_model": None,
        "is_benign": is_benign,
        "benign_reasons": benign_reasons,
        "analysis_confidence": analysis_confidence,
        "ghidra_analysis": {
            "available": analysis_data.get("ghidra_available", False),
            "skip_reason": analysis_data.get("ghidra_skip_reason"),
            "ghidra_json_path": _resolve_ghidra_path(analysis_data.get("ghidra_json_path")),
            "dossier_path": _resolve_dossier_path(analysis_data.get("dossier_path")),
        },
        "is_packed": analysis_data.get("is_packed", False),
        "upx_decompressed": analysis_data.get("upx_decompressed", False),
        "xor_analysis": None,
        "packer_analysis": None,
        "dynamic_analysis_recommendation": None,
    }

    if not is_benign and report.get("ttps"):
        from argus.utils.mitre_cache import enrich_ttps
        report["ttps"] = enrich_ttps(report["ttps"])

    if analysis_data.get("is_packed") and not analysis_data.get("upx_decompressed"):
        report["dynamic_analysis_recommendation"] = "This packed binary requires dynamic analysis (sandbox execution, runtime unpacking) for full behavioral assessment. Static analysis alone cannot reveal the true payload or complete TTP mapping."

    if xor_results and xor_results.get("total_decrypted", 0) > 0:
        report["xor_analysis"] = {
            "total_decrypted": xor_results.get("total_decrypted", 0),
            "apis_found": xor_results.get("apis_found", []),
            "dlls_found": xor_results.get("dlls_found", []),
            "urls_found": xor_results.get("urls_found", []),
            "ips_found": xor_results.get("ips_found", []),
        }

    pa = packer_data.get("packer_analysis")
    if pa:
        report["packer_analysis"] = {
            "packer_identified": pa.get("packer_identified"),
            "packer_type": pa.get("packer_type"),
            "confidence": pa.get("confidence"),
            "mechanism": pa.get("mechanism_explanation"),
            "inferred_apis": pa.get("inferred_apis", []),
            "inferred_capabilities": pa.get("inferred_capabilities", []),
            "source": pa.get("source", "offline"),
        }

    return report


def _extract_obfuscation_from_ghidra(analysis_data):
    ghidra_json_path = _resolve_ghidra_path(analysis_data.get("ghidra_json_path"))
    if not ghidra_json_path:
        return {}

    try:
        with open(ghidra_json_path, 'r') as f:
            ghidra_data = json.load(f)
    except (json.JSONDecodeError, OSError):
        return {}

    nodes = ghidra_data.get("nodes", [])
    if not nodes:
        return {}

    total_functions = len(nodes)
    readable = 0
    packed = 0

    for node in nodes:
        code = node.get("code", "") or ""
        stripped = code.strip()
        if len(stripped) < 50:
            packed += 1
        elif stripped.count("\\x") > 20 or stripped.count("0x") > len(stripped) / 10:
            packed += 1
        else:
            readable += 1

    ratio = f"{(packed / total_functions * 100):.0f}%" if total_functions > 0 else "0%"

    return {
        "packed_functions": packed,
        "readable_functions": readable,
        "total_functions": total_functions,
        "obfuscation_ratio": ratio,
    }


def _format_text_report(report):
    lines = []
    w = 72

    lines.append("=" * w)
    lines.append("  argus.ai v2.0 - MALWARE INTELLIGENCE PIPELINE - THREAT REPORT")
    lines.append("=" * w)

    meta = report.get("report_metadata", {})
    lines.append(f"\n  Generated: {meta.get('generated_at', 'N/A')}")
    lines.append(f"  Source:     {meta.get('report_source', 'N/A').upper()}")
    if meta.get("llm_model"):
        lines.append(f"  LLM Model:  {meta['llm_model']}")
    lines.append(f"  Sample:    {meta.get('sample_file', 'N/A')}")

    rs = meta.get("report_source", "")
    if rs == "static_fallback_enhanced":
        lines.append(f"\n{'─' * w}")
        lines.append("  *** PARTIAL ANALYSIS — LLM UNAVAILABLE ***")
        lines.append(f"{'─' * w}")
        lines.append("  LLM analysis failed (API timeout or error).")
        lines.append("  Report generated from static API-to-TTP mapping, behavioral pattern")
        lines.append("  matching, and YARA signature analysis. No natural language reasoning applied.")
    elif rs == "static_fallback":
        lines.append(f"\n{'─' * w}")
        lines.append("  *** MINIMAL ANALYSIS — LLM UNAVAILABLE ***")
        lines.append(f"{'─' * w}")
        lines.append("  LLM analysis failed and no behavioral patterns were detected.")
        lines.append("  Report contains only file metadata, YARA matches, and static indicators.")

    fi = report.get("file_information", {})
    lines.append(f"\n{'─' * w}")
    lines.append("  FILE INFORMATION")
    lines.append(f"{'─' * w}")
    lines.append(f"  File:      {fi.get('file_name', 'N/A')}")
    lines.append(f"  Size:      {fi.get('file_size', 'N/A')}")
    lines.append(f"  Type:      {fi.get('file_type', 'N/A')}")
    hashes = fi.get("hashes", {})
    lines.append(f"  MD5:       {hashes.get('md5', 'N/A')}")
    lines.append(f"  SHA1:      {hashes.get('sha1', 'N/A')}")
    lines.append(f"  SHA256:    {hashes.get('sha256', 'N/A')}")
    entropy = fi.get("entropy", 0)
    ent_flag = " [HIGH - likely packed/encrypted]" if fi.get("high_entropy") else ""
    lines.append(f"  Entropy:   {entropy}{ent_flag}")

    pe = report.get("binary_analysis") or report.get("pe_analysis", {})
    bt = pe.get("binary_type", "")
    if bt and bt != "unknown":
        lines.append(f"  {bt:10s} sections={pe.get('sections_count', len(pe.get('sections', [])))}, imphash={pe.get('imphash', 'N/A')}")
        if pe.get("is_64bit"):
            lines.append(f"  64-bit:    Yes")
        sections = pe.get("sections", [])
        if sections:
            lines.append(f"\n  Sections:")
            for sec in sections:
                ent_flag = " *** HIGH ENTROPY ***" if sec.get("suspicious") else ""
                lines.append(f"    {sec.get('name', '?'):10s}  entropy={sec.get('entropy', 0):.2f}{ent_flag}")

    lines.append(f"\n{'─' * w}")
    lines.append("  MALWARE FAMILY IDENTIFICATION")
    lines.append(f"{'─' * w}")
    lines.append(f"  malware_family:           {report.get('malware_family', 'Unknown')}")
    lines.append(f"  family_match_confidence:  {report.get('family_match_confidence', '0%')}")
    lines.append(f"  family_description:       {report.get('family_description', 'N/A')}")

    lines.append(f"\n{'─' * w}")
    lines.append("  EXECUTIVE SUMMARY")
    lines.append(f"{'─' * w}")
    summary = report.get("executive_summary", "N/A")
    _wrap_text(lines, f"  {summary}", w)

    if report.get("reasoning") and not report.get("llm_analysis"):
        lines.append(f"\n  Assessment Methodology:")
        _wrap_text(lines, f"  {report['reasoning']}", w)

    if report.get("is_benign"):
        lines.append(f"\n{'─' * w}")
        lines.append("  *** BENIGN SOFTWARE DETECTED ***")
        lines.append(f"{'─' * w}")
        lines.append("  This file has been identified as LEGITIMATE SOFTWARE, not malware.")
        reasons = report.get("benign_reasons", [])
        if reasons:
            lines.append("  Evidence of legitimacy:")
            for reason in reasons:
                lines.append(f"    - {reason}")
        lines.append("  No TTPs, capabilities, or IOCs are reported for this file.")

    if report.get("is_packed"):
        lines.append(f"\n{'─' * w}")
        lines.append("  *** PACKED BINARY DETECTED ***")
        lines.append(f"{'─' * w}")
        if report.get("upx_decompressed"):
            lines.append("  UPX decompression: SUCCESS — full analysis available")
        else:
            _wrap_text(lines, f"  RECOMMENDATION: {report.get('dynamic_analysis_recommendation', 'Dynamic analysis recommended.')}", w)

    packer = report.get("packer_analysis")
    if packer:
        lines.append(f"\n{'─' * w}")
        lines.append("  PACKER ANALYSIS")
        lines.append(f"{'─' * w}")
        lines.append(f"  Packer:       {packer.get('packer_identified', 'Unknown')}")
        lines.append(f"  Type:         {packer.get('packer_type', 'Unknown')}")
        lines.append(f"  Confidence:   {packer.get('confidence', 'Unknown')}")
        if packer.get("mechanism"):
            _wrap_text(lines, f"  Mechanism:    {packer['mechanism']}", w)
        if packer.get("inferred_apis"):
            lines.append(f"  Inferred APIs: {', '.join(packer['inferred_apis'][:15])}")
        if packer.get("inferred_capabilities"):
            lines.append(f"  Inferred capabilities:")
            for cap in packer["inferred_capabilities"][:10]:
                lines.append(f"    - {cap}")
        if packer.get("what_is_visible"):
            _wrap_text(lines, f"  Visible: {packer['what_is_visible']}", w)
        if packer.get("what_is_hidden"):
            _wrap_text(lines, f"  Hidden: {packer['what_is_hidden']}", w)

    xor = report.get("xor_analysis")
    if xor and xor.get("total_decrypted", 0) > 0:
        lines.append(f"\n{'─' * w}")
        lines.append(f"  XOR BRUTE-FORCE RESULTS ({xor.get('total_decrypted', 0)} strings decrypted)")
        lines.append(f"{'─' * w}")
        if xor.get("apis_found"):
            lines.append(f"  APIs: {', '.join(xor['apis_found'][:15])}")
        if xor.get("urls_found"):
            lines.append(f"  URLs: {', '.join(xor['urls_found'][:10])}")
        if xor.get("ips_found"):
            lines.append(f"  IPs: {', '.join(xor['ips_found'][:10])}")

    lines.append(f"\n{'─' * w}")
    lines.append("  OBFUSCATION")
    lines.append(f"{'─' * w}")
    lines.append(f"  obfuscation_detected:     {report.get('obfuscation_detected', 'No')}")
    if report.get("obfuscation_type"):
        lines.append(f"  obfuscation_type:         {report.get('obfuscation_type')}")
    obf = report.get("obfuscation_details", {})
    if obf:
        lines.append(f"  packed_functions:         {obf.get('packed_functions', 0)}")
        lines.append(f"  readable_functions:       {obf.get('readable_functions', 0)}")
        lines.append(f"  total_functions:          {obf.get('total_functions', 0)}")
        lines.append(f"  obfuscation_ratio:        {obf.get('obfuscation_ratio', '0%')}")

    if not report.get("is_benign"):
        if report.get("analysis_confidence") == "limited" and not report.get("ghidra_analysis", {}).get("available"):
            lines.append(f"\n{'─' * w}")
            lines.append("  *** LIMITED ANALYSIS WARNING ***")
            lines.append(f"{'─' * w}")
            lines.append("  Ghidra decompilation was NOT available for this sample.")
            lines.append("  TTPs are inferred from the static import table only — NOT from confirmed code behavior.")
            lines.append("  Confidence levels may be overstated. Treat TTP assessments as preliminary.")

        ttps = report.get("ttps", [])
        if ttps:
            lines.append(f"\n{'─' * w}")
            lines.append("  MITRE ATT&CK TTPs")
            lines.append(f"{'─' * w}")
            for i, ttp in enumerate(ttps):
                conf = ttp.get("confidence", "?")
                marker = {"High": "[H]", "Medium": "[M]", "Low": "[L]"}.get(conf, "[?]")
                ttp_id = ttp.get("ttp_id", "?")
                ttp_name = ttp.get("ttp_name", "?")
                tactic = ttp.get("tactic", "")
                lines.append(f"  {i}\t{marker} {ttp_id}\t{ttp_name}")
                if tactic:
                    lines.append(f"  \t\tTactic: {tactic}")
                evidence = ttp.get("evidence", "")
                if isinstance(evidence, list):
                    for j, ev in enumerate(evidence[:3]):
                        lines.append(f"  \t\t{j}\t{ev}")
                elif evidence:
                    lines.append(f"  \t\tEvidence: {evidence}")

        kill_chain = report.get("kill_chain_analysis", {})
        if kill_chain:
            lines.append(f"\n{'─' * w}")
            lines.append("  KILL CHAIN ANALYSIS")
            lines.append(f"{'─' * w}")
            for phase_key, info in kill_chain.items():
                if isinstance(info, dict):
                    phase_name = phase_key.split("_", 1)[1].replace("_", " ") if "_" in phase_key else phase_key
                    lines.append(f"  {phase_name}:")
                    lines.append(f"    technique:  {info.get('technique', 'N/A')}")
                    lines.append(f"    evidence:   {info.get('evidence', 'N/A')}")
                    lines.append(f"    confidence: {info.get('confidence', 'N/A')}")

        capabilities = report.get("capabilities", [])
        if capabilities:
            lines.append(f"\n{'─' * w}")
            lines.append("  CAPABILITIES")
            lines.append(f"{'─' * w}")
            for cap in capabilities:
                lines.append(f"  - {cap}")

        iocs = report.get("iocs_and_artifacts", {})
        if iocs:
            lines.append(f"\n{'─' * w}")
            lines.append("  IOCs AND ARTIFACTS")
            lines.append(f"{'─' * w}")
            for key, val in iocs.items():
                if val:
                    if isinstance(val, list):
                        lines.append(f"  {key}:")
                        for item in val[:15]:
                            lines.append(f"    - {item}")
                    elif isinstance(val, dict):
                        lines.append(f"  {key}:")
                        for k, v in val.items():
                            lines.append(f"    {k}: {v}")
                    else:
                        lines.append(f"  {key}: {val}")

    yara_matches = report.get("yara_scan", {}).get("matches", [])
    if yara_matches:
        lines.append(f"\n{'─' * w}")
        lines.append("  YARA RULE MATCHES")
        lines.append(f"{'─' * w}")
        for m in yara_matches:
            severity = m.get("meta", {}).get("severity", "unknown")
            lines.append(f"  [{severity.upper():8s}] {m['rule']}")

    llm_report = report.get("llm_analysis")
    if llm_report:
        lines.append(f"\n{'─' * w}")
        lines.append("  LLM THREAT ASSESSMENT")
        lines.append(f"{'─' * w}")
        lines.append(f"  Model: {report.get('llm_model', 'N/A')}")
        lines.append(f"  Category: {llm_report.get('malware_category', 'N/A')}")
        _wrap_text(lines, f"  Summary: {llm_report.get('executive_summary', 'N/A')}", w)
        if llm_report.get("recommendations"):
            _wrap_text(lines, f"  Recommendations: {llm_report['recommendations']}", w)

    if report.get("analysis_limitation"):
        lines.append(f"\n{'─' * w}")
        lines.append("  ANALYSIS LIMITATIONS")
        lines.append(f"{'─' * w}")
        _wrap_text(lines, f"  {report['analysis_limitation']}", w)

    if report.get("recommendations"):
        lines.append(f"\n{'─' * w}")
        lines.append("  RECOMMENDATIONS")
        lines.append(f"{'─' * w}")
        _wrap_text(lines, f"  {report['recommendations']}", w)

    static_inds = report.get("static_indicators", [])
    if static_inds:
        lines.append(f"\n{'─' * w}")
        lines.append("  STATIC INDICATORS")
        lines.append(f"{'─' * w}")
        for ind in static_inds:
            sev = ind.get("severity", "?").upper()
            lines.append(f"  [{sev:6s}] {ind.get('detail', '')}")

    lines.append(f"\n{'=' * w}")
    lines.append("  END OF REPORT")
    lines.append(f"{'=' * w}\n")
    return "\n".join(lines)


def _wrap_text(lines, text, width, indent="  "):
    while len(text) > width:
        split_at = text[:width].rfind(" ")
        if split_at == -1:
            split_at = width
        lines.append(text[:split_at])
        text = indent + text[split_at:].lstrip()
    lines.append(text)
