import json
import logging
import time

from argus.config import (
    API_TTP_MAP,
    MALICIOUS_BEHAVIOR_PATTERNS,
    LLM_API_KEY,
    LLM_BASE_URL,
    LLM_MODEL,
    LLM_FUNCTION_MAX_FUNCS,
    LLM_VERIFY_SSL,
)
from argus.utils.json_extractor import extract_json
from argus.analyzers.llm import stream_chat_completion

logger = logging.getLogger(__name__)

BEHAVIOR_CATEGORIES = [
    "ProcessInjection", "ProcessHollowing", "ShellcodeExecution",
    "SectionInjection", "RegistryPersistence", "ServicePersistence",
    "TokenImpersonation", "WinHttpC2", "DNSResolution", "NamedPipeC2",
    "ClipboardTheft", "ScreenCapture", "AntiDebugging", "ExecutionDelay",
    "EventLogClearing", "CredentialDumping", "FileExfiltration",
    "ProcessEnumeration", "ShadowCopyDeletion", "FileEncryption",
    "AccountCreation", "CommandExecution", "APIResolution",
    "StringDecoding", "Benign", "Unknown",
]


def _extract_apis_from_code(code):
    if not code or len(code) < 10:
        return []
    found = []
    for api_key in API_TTP_MAP:
        if api_key in code:
            found.append(api_key)
    return found


def _match_static_patterns(found_apis):
    if not found_apis:
        return None

    found_set = set(found_apis)
    best_name = None
    best_score = 0
    threshold = 3

    for pattern_name, info in MALICIOUS_BEHAVIOR_PATTERNS.items():
        required = set(info.get("required_apis", info.get("apis", [])))
        supporting = set(info.get("supporting_apis", []))

        matched_required = len(required & found_set)
        matched_supporting = len(supporting & found_set)
        score = matched_required * 2 + matched_supporting

        if score > best_score:
            best_score = score
            best_name = pattern_name

    if best_score >= threshold:
        return best_name
    return None


def _classify_with_llm(functions):
    if not functions:
        return {}

    api_key = LLM_API_KEY
    if not api_key:
        return {}

    try:
        import httpx
        from openai import OpenAI
    except ImportError:
        logger.warning("openai/httpx not installed, skipping LLM function naming")
        return {}

    payload = []
    for func in functions[:LLM_FUNCTION_MAX_FUNCS]:
        payload.append({"id": func["id"], "apis": func["apis"]})

    system_prompt = """You are an expert malware reverse engineer specializing in function behavior analysis.

You receive a JSON array of decompiled functions. For each function you get:
- id: function address
- apis: Windows APIs found in the decompiled code

Classify each function's behavior using one of these PascalCase labels:
  ProcessInjection, ProcessHollowing, ShellcodeExecution, SectionInjection
  RegistryPersistence, ServicePersistence, TokenImpersonation
  WinHttpC2, DNSResolution, NamedPipeC2, ClipboardTheft, ScreenCapture
  AntiDebugging, ExecutionDelay, EventLogClearing, CredentialDumping
  FileExfiltration, ProcessEnumeration, ShadowCopyDeletion, FileEncryption
  AccountCreation, CommandExecution, APIResolution, StringDecoding
  Benign (CRT/runtime/error handling), Unknown (cannot determine)

Rules:
1. Classify based on API calls, not function names.
2. Use "Benign" for clearly non-malicious functions.
3. Use "Unknown" if behavior cannot be determined.
4. Confidence: "high", "medium", or "low".

Respond with JSON only:
{"classifications": [{"id": "...", "behavior": "...", "confidence": "..."}]}"""

    user_prompt = json.dumps(payload)

    try:
        client = OpenAI(
            api_key=api_key,
            base_url=LLM_BASE_URL,
            http_client=httpx.Client(verify=LLM_VERIFY_SSL, timeout=300),
            max_retries=1,
        )
        content, reasoning = stream_chat_completion(
            client,
            LLM_MODEL,
            [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            temperature=0,
            max_tokens=16384,
        )

        raw = content if content else None
        if raw is None:
            raw = reasoning if reasoning else None
        if not raw:
            return {}

        raw = raw.strip()

        result, parse_error = extract_json(raw)
        if result is None:
            logger.warning("LLM function classification JSON extraction failed: %s", parse_error)
            return {}

        classifications = {}

        for item in result.get("classifications", []):
            func_id = item.get("id", "")
            behavior = item.get("behavior", "Unknown")
            confidence = item.get("confidence", "low")
            classifications[func_id] = (behavior, confidence)

        return classifications

    except Exception as e:
        logger.warning("LLM function classification failed: %s", e)
        return {}


def name_functions(ghidra_json_path, skip_llm=False):
    """Post-process Ghidra JSON: rename FUN_ functions with behavioral names.

    Layer 1: Static pattern matching against MALICIOUS_BEHAVIOR_PATTERNS (<0.3s)
    Layer 2: Single LLM call for unmatched functions (2-5s)

    Returns stats dict.
    """
    start = time.time()

    try:
        with open(ghidra_json_path, "r") as f:
            data = json.load(f)
    except Exception as e:
        logger.warning("Failed to read Ghidra JSON for naming: %s", e)
        return {"error": str(e)}

    nodes = data.get("nodes", [])
    if not nodes:
        return {"total_functions": 0}

    total = len(nodes)
    already_named = 0
    static_named = 0
    llm_named = 0
    unnamed = 0
    patterns_matched = {}
    llm_calls = 0
    llm_time = 0.0

    unmatched_for_llm = []

    for node in nodes:
        name = node.get("name", "")
        node_id = node.get("id", "")

        if not name.startswith("FUN_") and not name.startswith("FUN."):
            already_named += 1
            continue

        code = node.get("code", "")
        found_apis = _extract_apis_from_code(code)

        match = _match_static_patterns(found_apis)
        if match:
            new_name = f"sub_{match}_{node_id}"
            node["name"] = new_name
            static_named += 1
            patterns_matched[match] = patterns_matched.get(match, 0) + 1
        else:
            if found_apis:
                unmatched_for_llm.append({"id": node_id, "apis": found_apis})
            unnamed += 1

    if not skip_llm and unmatched_for_llm:
        llm_start = time.time()
        llm_calls = 1

        classifications = _classify_with_llm(unmatched_for_llm)
        llm_time = time.time() - llm_start

        if classifications:
            for node in nodes:
                name = node.get("name", "")
                if not name.startswith("FUN_") and not name.startswith("FUN."):
                    continue
                if name.startswith("sub_"):
                    continue

                node_id = node.get("id", "")
                if node_id in classifications:
                    behavior, confidence = classifications[node_id]
                    if behavior not in ("Unknown", "Benign", ""):
                        prefix = "sub"
                        if confidence == "low":
                            prefix = "sub_maybe"
                        new_name = f"{prefix}_{behavior}_{node_id}"
                        node["name"] = new_name
                        llm_named += 1
                        unnamed -= 1

    try:
        with open(ghidra_json_path, "w") as f:
            json.dump(data, f, indent=4)
    except Exception as e:
        logger.warning("Failed to write updated Ghidra JSON: %s", e)

    elapsed = time.time() - start

    stats = {
        "total_functions": total,
        "already_named": already_named,
        "static_named": static_named,
        "llm_named": llm_named,
        "unnamed": unnamed,
        "patterns_matched": patterns_matched,
        "llm_calls": llm_calls,
        "llm_time_seconds": round(llm_time, 1),
        "total_time_seconds": round(elapsed, 1),
    }

    logger.info(
        "Function naming: %d total, %d static, %d LLM, %d unnamed (%.1fs)",
        total, static_named, llm_named, unnamed, elapsed,
    )

    return stats
