import json
import logging
import os
import re
import time
import httpx

from argus.config import (
    LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, LLM_MAX_CHARS, LLM_VERIFY_SSL,
    MALWARE_FAMILY_SIGNATURES, MALWARE_CATEGORY_PROFILES,
    API_TTP_MAP, API_TTP_ENTRIES, MALICIOUS_BEHAVIOR_PATTERNS, MITRE_TTP_DB,
)
from argus.utils.json_extractor import extract_json

logger = logging.getLogger(__name__)


def _safe_join(separator, items):
    """Join items into a string, converting each to str defensively.
    Prevents TypeError when items contain non-string values (tuples, ints, None).
    """
    return separator.join(str(item) for item in items)


def _make_openai_client(api_key, base_url):
    return __import__("openai").OpenAI(
        api_key=api_key,
        base_url=base_url,
        http_client=httpx.Client(verify=LLM_VERIFY_SSL, timeout=300),
        max_retries=1,
    )


def stream_chat_completion(client, model, messages, temperature=0, max_tokens=8192):
    """Stream a chat completion, collecting content and reasoning_content.

    Streaming keeps the connection alive during the model's thinking phase,
    avoiding 502 Bad Gateway errors from proxy timeouts.

    Returns (content_str, reasoning_str) tuple.
    """
    stream = client.chat.completions.create(
        model=model,
        messages=messages,
        temperature=temperature,
        max_tokens=max_tokens,
        stream=True,
    )
    content_parts = []
    reasoning_parts = []
    for chunk in stream:
        if chunk.choices:
            delta = chunk.choices[0].delta
            if delta:
                if delta.content:
                    content_parts.append(delta.content)
                rc = getattr(delta, "reasoning_content", None)
                if rc:
                    reasoning_parts.append(rc)
    return "".join(content_parts), "".join(reasoning_parts)


def generate_full_report(analysis_data, dossier_text=None, packer_analysis=None, is_packed=False):
    api_key = os.environ.get("GLM_API_KEY", os.environ.get("OPENAI_API_KEY", LLM_API_KEY))
    if not api_key:
        return {"error": "No LLM API key set.", "report": None, "source": "none"}

    prompt_context = _build_full_prompt_context(analysis_data, dossier_text, packer_analysis, is_packed)

    try:
        from openai import OpenAI
    except ImportError:
        return {"error": "openai package not installed.", "report": None, "source": "none"}

    base_url = os.environ.get("LLM_BASE_URL", LLM_BASE_URL)
    client = _make_openai_client(api_key, base_url)

    system_prompt = """You are an expert malware reverse engineer and threat intelligence analyst. You produce comprehensive, professional threat intelligence reports from static analysis data.

ANALYSIS METHODOLOGY (follow these steps IN ORDER):
1. CAPABILITY MAPPING: For each API found, map to a TTP using the PRE-COMPUTED BEHAVIORAL ANALYSIS section. This section was computed by cross-referencing discovered APIs against a curated knowledge base. Use it as your PRIMARY reference — do NOT invent mappings not supported by the data.
2. BEHAVIOR DETECTION: Identify API combinations that form behavioral patterns. Cross-reference with the BEHAVIORAL PATTERNS MATCHED section. Note the confidence level (HIGH/MEDIUM/LOW) already computed — use it as your baseline.
3. CATEGORY DETERMINATION: Determine the malware_category from the behavioral evidence, APIs, and capabilities observed. The MALWARE CATEGORY PROFILES section provides reference examples with API overlap scores — use them as input, but you are NOT constrained to only those categories. If the evidence points to a category not in the profiles (e.g., Botnet, Worm, Rootkit, Fileless, Adware/PUP, HackTool), determine it yourself. Always provide a category — never use 'Unknown' for malware_category.
4. FAMILY PREDICTION:
   a. If MALWARE FAMILY SIGNATURE MATCHES show a match >50%, use that family name.
   b. If no match >50%, use the matched category profile's common_families list and distinguishing_factors as reference to narrow to a specific family.
   c. If no family can be determined, set malware_family to "Unknown" — but still provide the malware_category.
5. KILL CHAIN CONSTRUCTION: Map detected behaviors to MITRE ATT&CK tactics in chronological execution order. Use the kill_chain_hint from the matched category profile as a template if applicable. Only fill stages where you have evidence — set unevidenced stages to null.
6. CONFIDENCE ASSESSMENT:
   - High: Decompiled code confirms the behavior AND family match >50% OR behavioral pattern match is HIGH with required APIs present.
   - Medium: APIs + strings suggest the behavior but no code-level confirmation, OR family match 25-50%, OR behavioral pattern match is MEDIUM.
   - Low: Only imports available (no decompiled code), no family match, OR behavioral pattern match is LOW.
7. REASONING: Before filling any other fields, write your step-by-step reasoning in the "reasoning" field. Explain which APIs triggered which TTPs, which behavioral patterns matched, why you chose the malware_category and malware_family, and how you assessed confidence. This field is MANDATORY.

CRITICAL RULES:
1. Code may be OOV-sanitized: `<ADDR>` = memory address, `<IMM>` = constant.
2. If you see `[PACKED/VIRTUALIZED STUB]`, map the obfuscation technique (T1027) but do NOT guess the payload.
3. Only map MITRE ATT&CK TTPs that you can clearly see in the data or that were identified in the PRE-COMPUTED BEHAVIORAL ANALYSIS. Do not hallucinate TTPs.
4. Provide concrete evidence for each TTP — cite the specific API, string, or code snippet.
5. If the binary is packed, clearly state what is visible and what remains hidden.
6. Write the executive summary as a human analyst would — not as a template.
7. Always respond with valid JSON only. No markdown, no explanations outside JSON.
8. If NO decompiled code dossier is provided, TTPs are inferred from imports only — set ALL confidence to 'Low' and note this in analysis_limitation."""

    prompt = f"""Generate a comprehensive threat intelligence report from the following analysis data.

Respond with a JSON object matching this exact schema:
{{
  "reasoning": "string - MANDATORY: your step-by-step analysis chain. Explain: (1) which APIs triggered which TTPs, (2) which behavioral patterns matched and at what confidence, (3) why you chose the malware_category and malware_family, (4) how you assessed overall confidence. Write this BEFORE filling other fields.",
  "malware_category": "string - the malware category you determine from the behavioral evidence. You are NOT limited to the reference profiles provided — if the evidence points to a category not listed in the profiles (e.g., Botnet, Worm, Rootkit, Fileless, Adware/PUP, HackTool), determine it yourself. Justify your choice in the reasoning field. Never use 'Unknown' for this field — always provide a category based on observed capabilities and behaviors.",
  "malware_family": "string - predicted family name, or 'Unknown' if no family can be determined",
  "family_confidence": "string - percentage reflecting confidence in the malware_family label above. MUST be '0%' if malware_family is 'Unknown'",
  "family_description": "string - brief description of the malware family or category",
  "executive_summary": "string - 3-5 sentence professional summary of what the malware does",
  "ttps": [
    {{
      "ttp_id": "string - MITRE ATT&CK ID like T1055.001",
      "ttp_name": "string - technique name",
      "tactic": "string - tactic category (Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, C2, Exfiltration, Impact)",
      "confidence": "string - High, Medium, or Low",
      "evidence": "string - brief evidence from analysis (cite specific APIs, strings, or code)",
      "evidence_count": "integer"
    }}
  ],
  "kill_chain": {{
    "1_Initial_Access": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "2_Execution": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "3_Persistence": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "4_Privilege_Escalation": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "5_Defense_Evasion": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "6_Credential_Access": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "7_Discovery": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "8_Lateral_Movement": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "9_Collection": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "10_Command_and_Control": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "11_Exfiltration": {{"technique": "string", "evidence": "string", "confidence": "string"}},
    "12_Impact": {{"technique": "string", "evidence": "string", "confidence": "string"}}
  }},
  "obfuscation_detected": "string - Yes or No",
  "obfuscation_type": "string - packing, virtualization, api_hashing, mutation, or None",
  "capabilities": ["string - list of malicious capabilities detected"],
  "iocs": {{
    "urls": ["string"],
    "ips": ["string"],
    "registry_keys": ["string"],
    "dlls": ["string"],
    "suspicious_apis": ["string"],
    "emails": ["string"],
    "domains": ["string"]
  }},
  "packer_analysis": {{
    "packer_identified": "string or null",
    "packer_type": "string or null",
    "mechanism": "string or null",
    "what_is_visible": "string",
    "what_is_hidden": "string"
  }},
  "analysis_limitation": "string - what this static analysis cannot reveal, or null if fully analyzed",
  "recommendations": "string - defensive recommendations and next steps"
}}

=== ANALYSIS DATA START ===
{prompt_context}
=== ANALYSIS DATA END ===

CRITICAL: Output ONLY the JSON object. Do not include any text, reasoning, or commentary before or after the JSON. Do not wrap the JSON in markdown code fences. The response must start with {{ and end with }}. Do NOT include a "reasoning" field in the JSON — put all analysis directly into the structured fields.
"""

    max_attempts = 2
    last_raw = ""
    for attempt in range(1, max_attempts + 1):
        try:
            t0 = time.time()
            content, reasoning = stream_chat_completion(
                client,
                os.environ.get("LLM_MODEL", LLM_MODEL),
                [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt}
                ],
                temperature=0,
                max_tokens=16384,
            )
            llm_elapsed = round(time.time() - t0, 2)

            raw_response = content if content else None
            if raw_response is None:
                if reasoning:
                    raw_response = reasoning
                else:
                    logger.error("LLM returned empty response (content=None, no reasoning_content)")
                    if attempt < max_attempts:
                        logger.warning("LLM attempt %d returned empty response, retrying...", attempt)
                        continue
                    return {"error": "LLM returned empty response (content=None)", "report": None, "source": "llm"}
            raw_response = raw_response.strip()
            last_raw = raw_response

            report_data, parse_error = extract_json(raw_response)
            if report_data is not None:
                return {"error": None, "report": report_data, "model": os.environ.get("LLM_MODEL", LLM_MODEL), "source": "llm", "llm_time_seconds": llm_elapsed}

            logger.warning("LLM attempt %d JSON extraction failed: %s", attempt, parse_error)
            if attempt < max_attempts:
                logger.warning("Retrying LLM call (attempt %d/%d)...", attempt + 1, max_attempts)
                continue

            logger.error("LLM JSON parse failed after %d attempts: %s | Raw (first 500): %s", max_attempts, parse_error, raw_response[:500])
            return {"error": f"JSON parse error: {parse_error}", "report": None, "raw": raw_response[:500], "source": "llm"}

        except Exception as e:
            logger.error("LLM analysis failed (attempt %d): %s", attempt, e, exc_info=True)
            if attempt < max_attempts:
                logger.warning("Retrying LLM call (attempt %d/%d)...", attempt + 1, max_attempts)
                continue
            return {"error": f"LLM Error: {e}", "report": None, "source": "llm"}


def generate_threat_report(analysis_data, dossier_text=None):
    return generate_full_report(analysis_data, dossier_text, packer_analysis=None, is_packed=False)


def _collect_all_apis(analysis_data, packer_analysis=None):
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

    if packer_analysis:
        inferred = packer_analysis.get("inferred_apis", [])
        if inferred:
            api_set.update(inferred)

    return api_set


def _compute_behavioral_analysis(analysis_data, packer_analysis=None):
    """Layer 1: Run found APIs against API_TTP_MAP and MALICIOUS_BEHAVIOR_PATTERNS.

    Returns a structured text block for the LLM prompt containing:
    - All found APIs with their TTP mappings
    - Matched behavioral patterns with confidence levels
    - API sequences detected
    - Category predictions based on API profile
    """
    all_apis = _collect_all_apis(analysis_data, packer_analysis)
    if not all_apis:
        return None

    static = analysis_data.get("static", {})
    raw_strings = static.get("suspicious_strings", [])
    all_strings = [s.get("value", "") if isinstance(s, dict) else str(s) for s in raw_strings]
    string_set = set(s.lower() for s in all_strings)

    xor_results = analysis_data.get("xor_results")
    if xor_results:
        for key in ("urls_found", "ips_found", "registry_found", "suspicious_found", "executables_found"):
            for s in xor_results.get(key, []):
                string_set.add(str(s).lower())

    lines = []
    lines.append(f"Total APIs discovered: {len(all_apis)} (from imports + XOR decryption + packer inference)")
    lines.append(f"APIs: {_safe_join(', ', sorted(all_apis)[:80])}")

    # --- TTP mapping from API_TTP_MAP ---
    lines.append("\nTTP MAPPINGS (from API_TTP_MAP database):")
    ttp_to_apis = {}
    for api in sorted(all_apis):
        ttp_id = API_TTP_MAP.get(api)
        if ttp_id:
            ttp_to_apis.setdefault(ttp_id, []).append(api)

    if ttp_to_apis:
        for ttp_id in sorted(ttp_to_apis.keys()):
            mapped_apis = ttp_to_apis[ttp_id]
            ttp_info = MITRE_TTP_DB.get(ttp_id, {})
            ttp_name = ttp_info.get("name", "Unknown")
            ttp_tactic = ttp_info.get("tactic", "Unknown")
            lines.append(f"  {ttp_id} ({ttp_name}) [{ttp_tactic}]")
            lines.append(f"    Triggered by: {_safe_join(', ', mapped_apis)}")
    else:
        lines.append("  No APIs matched the TTP database.")

    # --- API_TTP_ENTRIES (detailed group descriptions) ---
    lines.append("\nDETAILED API GROUP ANALYSIS:")
    for entry in API_TTP_ENTRIES:
        entry_apis = entry.get("apis", [])
        matched = [a for a in entry_apis if a in all_apis]
        if matched:
            severity = entry.get("severity", "unknown")
            technique = entry.get("technique", "?")
            name = entry.get("name", "?")
            desc = entry.get("description", "")
            tactic = entry.get("tactic", "?")
            lines.append(f"  [{severity.upper()}] {name} ({technique}) [{tactic}]")
            lines.append(f"    Matched: {len(matched)}/{len(entry_apis)} APIs — {_safe_join(', ', matched)}")
            lines.append(f"    Description: {desc}")

    # --- MALICIOUS_BEHAVIOR_PATTERNS ---
    lines.append("\nBEHAVIORAL PATTERNS MATCHED:")
    matched_patterns = []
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
                confidence = "HIGH"
            elif required_ratio >= 0.5:
                confidence = "MEDIUM"
            else:
                confidence = "LOW"

            technique = pattern.get("technique", "?")
            tactic = pattern.get("tactic", "?")
            desc = pattern.get("description", "")
            api_sequence = pattern.get("api_sequence", "")
            notes = pattern.get("notes", "")

            matched_patterns.append((pattern_name, confidence, technique, desc))
            lines.append(f"  [{confidence}] {pattern_name} ({technique}) [{tactic}]")
            lines.append(f"    Description: {desc}")
            if api_hits:
                lines.append(f"    API hits: {_safe_join(', ', api_hits)} ({len(api_hits)}/{len(pattern_apis)})")
            if string_hits:
                lines.append(f"    String hits: {_safe_join(', ', string_hits)}")
            if required_apis and required_matched:
                lines.append(f"    Required APIs matched: {len(required_matched)}/{len(required_apis)}")
            if api_sequence:
                lines.append(f"    Expected sequence: {api_sequence}")
            if notes:
                lines.append(f"    Notes: {notes}")

    if not matched_patterns:
        lines.append("  No behavioral patterns matched.")

    # --- Category prediction based on API + pattern profile ---
    lines.append("\nCATEGORY PREDICTION (from API profile):")
    category_scores = {}
    for cat_name, profile in MALWARE_CATEGORY_PROFILES.items():
        cat_apis = set(profile.get("typical_apis", []))
        cat_behaviors = set(profile.get("typical_behaviors", []))

        api_overlap = len(all_apis & cat_apis)
        behavior_overlap = sum(1 for p_name, _, _, _ in matched_patterns if p_name.lower() in " ".join(cat_behaviors).lower())

        score = api_overlap + behavior_overlap * 2
        if score > 0:
            category_scores[cat_name] = (score, api_overlap, behavior_overlap, profile)

    if category_scores:
        for cat_name, (score, api_ov, beh_ov, profile) in sorted(category_scores.items(), key=lambda x: -x[1][0])[:3]:
            lines.append(f"  {cat_name}: score={score} (API overlap: {api_ov}, behavior overlap: {beh_ov})")
            lines.append(f"    Description: {profile.get('description', '')}")
            families = profile.get("common_families", [])
            if families:
                lines.append(f"    Common families: {_safe_join(', ', families)}")
            kill_chain = profile.get("kill_chain_hint", "")
            if kill_chain:
                lines.append(f"    Expected kill chain: {kill_chain}")
    else:
        lines.append("  No category profiles matched the API set.")

    return "\n".join(lines)


def _build_full_prompt_context(analysis_data, dossier_text=None, packer_analysis=None, is_packed=False):
    context_parts = []

    static = analysis_data.get("static", {})
    context_parts.append(f"FILE: {static.get('file_name', 'unknown')}")
    context_parts.append(f"SHA256: {static.get('hashes', {}).get('sha256', 'N/A')}")
    context_parts.append(f"ENTROPY: {static.get('entropy', 'N/A')}")
    context_parts.append(f"FILE TYPE: {static.get('file_type', {}).get('file_type', 'N/A')}")
    context_parts.append(f"PACKED: {is_packed}")

    pe = static.get("binary_analysis") or static.get("pe_analysis", {})
    bt = pe.get("binary_type", "")
    if bt and bt != "unknown":
        context_parts.append(f"{bt}: sections={pe.get('sections_count', len(pe.get('sections', [])))}, imphash={pe.get('imphash', 'N/A')}")
        sections = pe.get("sections", [])
        if sections:
            context_parts.append("SECTIONS:")
            for sec in sections:
                ent_flag = " [HIGH ENTROPY]" if sec.get("suspicious") else ""
                context_parts.append(f"  {sec.get('name', '?')}: entropy={sec.get('entropy', 0):.2f}{ent_flag}")

        imports = pe.get("imports", {})
        if imports:
            context_parts.append("IMPORTS:")
            for dll, apis in imports.items():
                context_parts.append(f"  {dll}: {_safe_join(', ', apis[:20])}")
        else:
            context_parts.append("IMPORTS: NONE (import table empty — typical of packed/API-hashing binaries)")

    indicators = static.get("indicators", [])
    if indicators:
        context_parts.append("INDICATORS:")
        for ind in indicators:
            context_parts.append(f"  [{ind.get('severity', '?')}] {ind.get('detail', '')}")

    yara = analysis_data.get("yara", {})
    yara_matches = yara.get("matches", []) if yara else []

    is_legitimate = static.get("is_likely_legitimate", False)
    legit_reasons = static.get("legitimacy_reasons", [])
    if is_legitimate or (not yara_matches and (static.get("binary_analysis") or static.get("pe_analysis", {})).get("has_digital_signature")):
        context_parts.append("\n=== LEGITIMACY ASSESSMENT ===")
        context_parts.append("This binary appears to be LEGITIMATE SOFTWARE, not malware.")
        if legit_reasons:
            context_parts.append(f"Evidence: {_safe_join('; ', legit_reasons)}")
        context_parts.append("This is legitimate software — do NOT report TTPs, capabilities, or IOCs.")
        context_parts.append("Return EMPTY arrays for ttps, capabilities, and iocs, and an EMPTY object for kill_chain.")
        context_parts.append("TTPs mapped from imports alone are NOT sufficient — legitimate software uses the same Windows APIs for normal functionality.")
        context_parts.append("Set malware_family to the software name (e.g., 'VLC Media Player (Legitimate)') and family_confidence appropriately.")

    if yara.get("matches"):
        context_parts.append("YARA MATCHES:")
        for m in yara["matches"]:
            context_parts.append(f"  Rule: {m['rule']} | Tags: {m.get('tags', [])} | Meta: {m.get('meta', {})}")

    if packer_analysis:
        context_parts.append("\n=== PACKER ANALYSIS ===")
        pa = packer_analysis
        context_parts.append(f"Packer identified: {pa.get('packer_identified', 'Unknown')}")
        context_parts.append(f"Packer type: {pa.get('packer_type', 'Unknown')}")
        context_parts.append(f"Confidence: {pa.get('confidence', 'Unknown')}")
        if pa.get("signature_match"):
            sm = pa["signature_match"]
            context_parts.append(f"Signature match: {sm.get('name', 'Unknown')} (method: {sm.get('method')}, confidence: {sm.get('confidence')})")
        if pa.get("evidence"):
            context_parts.append("Evidence:")
            for e in pa["evidence"][:10]:
                context_parts.append(f"  - {e}")
        if pa.get("mechanism_explanation"):
            context_parts.append(f"Mechanism: {pa['mechanism_explanation']}")
        if pa.get("inferred_apis"):
            context_parts.append(f"Inferred APIs: {_safe_join(', ', pa['inferred_apis'][:20])}")
        if pa.get("inferred_capabilities"):
            context_parts.append(f"Inferred capabilities: {_safe_join(', ', pa['inferred_capabilities'][:10])}")
        if pa.get("c2_indicators"):
            context_parts.append(f"C2 indicators: {_safe_join(', ', pa['c2_indicators'][:10])}")
        if pa.get("what_is_visible"):
            context_parts.append(f"Visible: {pa['what_is_visible']}")
        if pa.get("what_is_hidden"):
            context_parts.append(f"Hidden: {pa['what_is_hidden']}")

    xor_results = analysis_data.get("xor_results")
    if xor_results:
        total = xor_results.get("total_decrypted", 0)
        if total > 0:
            context_parts.append("\n=== XOR DECRYPTED STRINGS ===")
            context_parts.append(f"Total decrypted: {total}")
            context_parts.append(f"Methods used: {_safe_join(', ', xor_results.get('methods_tried', []))}")
            context_parts.append(f"Scan time: {xor_results.get('scan_time_seconds', 0)}s")
            if xor_results.get("apis_found"):
                context_parts.append(f"Decrypted APIs: {_safe_join(', ', xor_results['apis_found'][:30])}")
            if xor_results.get("dlls_found"):
                context_parts.append(f"Decrypted DLLs: {_safe_join(', ', xor_results['dlls_found'][:15])}")
            if xor_results.get("urls_found"):
                context_parts.append(f"Decrypted URLs: {_safe_join(', ', xor_results['urls_found'][:10])}")
            if xor_results.get("ips_found"):
                context_parts.append(f"Decrypted IPs: {_safe_join(', ', xor_results['ips_found'][:10])}")
            if xor_results.get("registry_found"):
                context_parts.append(f"Decrypted registry: {_safe_join(', ', xor_results['registry_found'][:10])}")
            if xor_results.get("executables_found"):
                context_parts.append(f"Decrypted executables: {_safe_join(', ', xor_results['executables_found'][:10])}")
            if xor_results.get("suspicious_found"):
                context_parts.append(f"Decrypted suspicious: {_safe_join(', ', xor_results['suspicious_found'][:10])}")
        else:
            context_parts.append("\n=== XOR ANALYSIS ===")
            context_parts.append("XOR brute-force found no valid decryption keys. The binary likely uses non-XOR encryption (AES, RC4, custom cipher, or API hashing). This is common in professionally packed malware.")

    upx_result = analysis_data.get("upx_result")
    if upx_result:
        context_parts.append("\n=== UPX DECOMPRESSION ===")
        if upx_result.get("decompressed"):
            context_parts.append("UPX SUCCESSFULLY DECOMPRESSED — full analysis is available on the decompressed binary.")
            context_parts.append(f"Original size: {upx_result.get('original_size', 'N/A')} bytes")
            context_parts.append(f"Decompressed size: {upx_result.get('decompressed_size', 'N/A')} bytes ({upx_result.get('size_ratio', 'N/A')}x)")
            if upx_result.get("summary"):
                context_parts.append(f"Transformation: {upx_result['summary']}")
            if upx_result.get("imports_before") is not None and upx_result.get("imports_after") is not None:
                context_parts.append(f"Import recovery: {upx_result['imports_before']} imports → {upx_result['imports_after']} imports from {upx_result.get('dlls_after', 0)} DLLs")
            if upx_result.get("sections_before") and upx_result.get("sections_after"):
                context_parts.append(f"Sections before: {_safe_join(', ', upx_result['sections_before'])}")
                context_parts.append(f"Sections after: {_safe_join(', ', upx_result['sections_after'])}")
            if upx_result.get("entropy_before_avg") and upx_result.get("entropy_after_avg"):
                context_parts.append(f"Average entropy: {upx_result['entropy_before_avg']} → {upx_result['entropy_after_avg']}")
        else:
            context_parts.append("UPX detected but decompression FAILED — analysis limited to the packed binary.")
            context_parts.append(f"Reason: {upx_result.get('method', 'unknown')}")
            context_parts.append("The import table and real code remain hidden. Dynamic analysis is required.")

    raw_strings = static.get("suspicious_strings", [])
    all_strings = []
    for s in raw_strings:
        value = s.get("value", "") if isinstance(s, dict) else s
        all_strings.append(str(value))
    search_text = " ".join(all_strings)
    if dossier_text:
        search_text += " " + dossier_text[:50000]
    if packer_analysis:
        for key in ("inferred_apis", "c2_indicators", "evidence"):
            vals = packer_analysis.get(key)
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

    context_parts.append("\n=== MALWARE FAMILY SIGNATURE MATCHES ===")
    if family_matches:
        for family, pct, hits, desc in family_matches[:3]:
            total_indicators = len(MALWARE_FAMILY_SIGNATURES[family]["indicators"])
            context_parts.append(f"  {family}: {pct:.0f}% match ({len(hits)}/{total_indicators} indicators)")
            context_parts.append(f"    Matched indicators: {_safe_join(', ', hits[:10])}")
            context_parts.append(f"    Description: {desc}")
        context_parts.append("Use these signature matches as the primary basis for malware_family prediction. If a match is above 50%, use that family name.")
    else:
        context_parts.append("No known family signatures matched this sample.")

    behavioral_analysis = _compute_behavioral_analysis(analysis_data, packer_analysis)
    if behavioral_analysis:
        context_parts.append("\n=== PRE-COMPUTED BEHAVIORAL ANALYSIS (database-driven) ===")
        context_parts.append("This analysis was computed by cross-referencing discovered APIs against the argus.ai knowledge base.")
        context_parts.append("Use this as your PRIMARY reasoning foundation for TTP mapping and capability assessment.")
        context_parts.append(behavioral_analysis)

    all_apis = _collect_all_apis(analysis_data, packer_analysis)
    context_parts.append("\n=== MALWARE CATEGORY REFERENCE PROFILES ===")
    context_parts.append("These are REFERENCE category profiles with API overlap scores. Use them as INPUT to help determine the malware_category.")
    context_parts.append("You are NOT limited to these categories — if the evidence points to a category not listed here (e.g., Botnet, Worm, Rootkit, Fileless, Adware/PUP, HackTool), determine it yourself and justify in the reasoning field.")
    context_parts.append("Always provide a malware_category — never leave it as 'Unknown'.")
    for cat_name, profile in MALWARE_CATEGORY_PROFILES.items():
        cat_apis = set(profile.get("typical_apis", []))
        api_overlap = len(cat_apis & all_apis) if cat_apis else 0
        if api_overlap > 0:
            context_parts.append(f"\n  {cat_name} [API overlap: {api_overlap}]:")
            context_parts.append(f"    {profile['description']}")
            families = profile.get("common_families", [])
            if families:
                context_parts.append(f"    Common families: {_safe_join(', ', families)}")
            for fam, factor in profile.get("distinguishing_factors", {}).items():
                context_parts.append(f"    - {fam}: {factor}")
            kill_chain = profile.get("kill_chain_hint", "")
            if kill_chain:
                context_parts.append(f"    Kill chain: {kill_chain}")

    if dossier_text:
        context_parts.append("\n=== DECOMPILED CODE DOSSIER ===")
        context_parts.append(dossier_text[:8000])
    else:
        context_parts.append("\n=== ANALYSIS LIMITATION: NO DECOMPILED CODE ===")
        context_parts.append("Ghidra decompilation is NOT available for this sample.")
        context_parts.append("TTPs can only be inferred from the static import table and strings — NOT from actual code behavior.")
        context_parts.append("This is unreliable: legitimate software imports the same Windows APIs as malware.")
        context_parts.append("Set ALL TTP confidence values to 'Low' since they are import-based guesses, not confirmed behavior.")
        context_parts.append("Set analysis_limitation to explain that decompiled code was unavailable and TTPs are inferred from imports only.")

    return "\n".join(context_parts)[:LLM_MAX_CHARS]
