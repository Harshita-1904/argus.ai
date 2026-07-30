import json
import logging
import re
import httpx
import argus.config as dconfig

from argus.config import  LLM_BASE_URL, CHAT_MODEL, LLM_MAX_CHARS, LLM_VERIFY_SSL
from argus.analyzers.llm import stream_chat_completion
from argus.analyzers.yara_tools import YARA_TOOLS, execute_yara_tool

logger = logging.getLogger(__name__)

MAX_TOOL_ITERATIONS = 5

MAX_HISTORY = 20

_report_cache = {}


def _safe_join(separator, items):
    """Join items into a string, converting each to str defensively."""
    return separator.join(str(item) for item in items)


def chat_about_report(filename, user_message, user_id=None, history=None):
    report = _load_report(filename)
    if not report:
        return {"error": "Report not found.", "response": None}

    api_key = dconfig.LLM_API_KEY
    if api_key:
        return _chat_with_llm(filename, user_message, report, api_key, user_id=user_id)

    return _chat_offline(filename, user_message, report, user_id=user_id)


def _chat_offline(filename, user_message, report, user_id=None):
    msg = user_message.lower().strip()

    response = _answer_from_report(msg, report)

    _save_chat_messages(filename, user_id, user_message, response)

    history_len = _get_history_length(filename, user_id)

    return {
        "error": None,
        "response": response,
        "model": "offline-rules",
        "history_length": history_len
    }


def _chat_with_llm(filename, user_message, report, api_key, user_id=None):
    report_context = _build_context_string(report)

    history = _load_chat_history(filename, user_id)
    messages = _build_messages(report_context, user_message, history)

    try:
        from openai import OpenAI
    except ImportError:
        return _chat_offline(filename, user_message, report, user_id=user_id)

    client = OpenAI(
        api_key=api_key, base_url=LLM_BASE_URL,
        http_client=httpx.Client(verify=LLM_VERIFY_SSL, timeout=300),
        max_retries=1,
    )

    try:
        assistant_message = _run_tool_loop(client, messages, report)

        if not assistant_message:
            return _chat_offline(filename, user_message, report, user_id=user_id)

        _save_chat_messages(filename, user_id, user_message, assistant_message)
        history_len = _get_history_length(filename, user_id)

        return {
            "error": None,
            "response": assistant_message,
            "model": CHAT_MODEL,
            "history_length": history_len
        }

    except Exception as e:
        logger.warning("LLM chat failed, falling back to offline: %s", str(e)[:200])
        return _chat_offline(filename, user_message, report, user_id=user_id)


def _stream_chat_with_tools(client, model, messages, tools=None, temperature=0.3, max_tokens=4096):
    """Stream a chat completion with tool-calling support.

    Streaming keeps the connection alive during the model's thinking phase,
    avoiding 502 Bad Gateway errors from proxy timeouts.

    Returns (content_str, tool_calls_list) where tool_calls_list is a list of
    dicts with keys: id, type, function.name, function.arguments.
    """
    kwargs = dict(
        model=model,
        messages=messages,
        temperature=temperature,
        max_tokens=max_tokens,
        stream=True,
    )
    if tools:
        kwargs['tools'] = tools
        kwargs['tool_choice'] = "auto"

    stream = client.chat.completions.create(**kwargs)

    content_parts = []
    reasoning_parts = []
    tool_calls_acc = {}

    for chunk in stream:
        if chunk.choices:
            delta = chunk.choices[0].delta
            if delta:
                if delta.content:
                    content_parts.append(delta.content)
                rc = getattr(delta, "reasoning_content", None)
                if rc:
                    reasoning_parts.append(rc)
                if delta.tool_calls:
                    for tc in delta.tool_calls:
                        idx = tc.index
                        if idx not in tool_calls_acc:
                            tool_calls_acc[idx] = {"id": "", "name": "", "arguments": ""}
                        if tc.id:
                            tool_calls_acc[idx]["id"] = tc.id
                        if tc.function:
                            if tc.function.name:
                                tool_calls_acc[idx]["name"] += tc.function.name
                            if tc.function.arguments:
                                tool_calls_acc[idx]["arguments"] += tc.function.arguments

    content = "".join(content_parts)
    if not content and reasoning_parts:
        content = "".join(reasoning_parts)

    tool_calls = []
    for idx in sorted(tool_calls_acc.keys()):
        tc = tool_calls_acc[idx]
        if tc["name"]:
            tool_calls.append({
                "id": tc["id"],
                "type": "function",
                "function": {
                    "name": tc["name"],
                    "arguments": tc["arguments"],
                }
            })

    return content, tool_calls


def _run_tool_loop(client, messages, report):
    """Run the LLM with tool-calling support, up to MAX_TOOL_ITERATIONS rounds.

    On each iteration, if the LLM returns tool_calls, we execute them and feed
    the results back. When the LLM returns a normal content response (no tool
    calls), we return that as the final answer.
    """
    for iteration in range(MAX_TOOL_ITERATIONS):
        content, tool_calls = _stream_chat_with_tools(
            client, CHAT_MODEL, messages,
            tools=YARA_TOOLS,
            temperature=0.3,
            max_tokens=4096,
        )

        if tool_calls:
            messages.append({
                "role": "assistant",
                "content": content or None,
                "tool_calls": tool_calls,
            })

            for tool_call in tool_calls:
                func_name = tool_call["function"]["name"]
                try:
                    func_args = json.loads(tool_call["function"]["arguments"] or "{}")
                except json.JSONDecodeError:
                    func_args = {}

                logger.info("Tool call [%d/%d]: %s(%s)", iteration + 1, MAX_TOOL_ITERATIONS, func_name, func_args)
                tool_result = execute_yara_tool(func_name, func_args, report)

                messages.append({
                    "role": "tool",
                    "tool_call_id": tool_call["id"],
                    "content": tool_result,
                })

            continue

        return (content or "").strip()

    messages.append({
        "role": "user",
        "content": "Please provide your final answer based on the information gathered so far.",
    })

    content, _ = _stream_chat_with_tools(
        client, CHAT_MODEL, messages,
        tools=None,
        temperature=0.3,
        max_tokens=4096,
    )

    return (content or "").strip()


def _load_report(filename):
    if filename in _report_cache:
        return _report_cache[filename]

    from argus.config import OUTPUT_DIR
    report_path = OUTPUT_DIR / 'reports' / filename
    if not report_path.exists():
        return None

    try:
        with open(report_path) as f:
            report = json.load(f)
        _report_cache[filename] = report
        return report
    except Exception:
        return None


def _save_chat_messages(filename, user_id, user_message, assistant_message):
    try:
        from argus.web.db import add_chat_message
        add_chat_message(filename, user_id, 'user', user_message)
        add_chat_message(filename, user_id, 'assistant', assistant_message)
    except Exception:
        pass


def _load_chat_history(filename, user_id):
    try:
        from argus.web.db import get_chat_history
        return get_chat_history(filename, user_id, limit=MAX_HISTORY)
    except Exception:
        return []


def _get_history_length(filename, user_id):
    try:
        from argus.web.db import get_chat_history
        history = get_chat_history(filename, user_id, limit=MAX_HISTORY)
        return len(history) // 2
    except Exception:
        return 0


def _build_context_string(report):
    parts = []
    fi = report.get('file_information', {})
    parts.append(f"File: {fi.get('file_name', 'N/A')}")
    parts.append(f"SHA256: {fi.get('hashes', {}).get('sha256', 'N/A')}")
    parts.append(f"Size: {fi.get('file_size', 'N/A')}")
    parts.append(f"Type: {fi.get('file_type', 'N/A')}")
    parts.append(f"Entropy: {fi.get('entropy', 'N/A')}")

    parts.append(f"\nMalware Family: {report.get('malware_family', 'Unknown')}")
    parts.append(f"Family Confidence: {report.get('family_match_confidence', 'N/A')}")
    parts.append(f"Obfuscation: {report.get('obfuscation_detected', 'N/A')}")

    summary = report.get('executive_summary', '')
    if summary:
        parts.append(f"\nExecutive Summary: {summary}")

    ttps = report.get('ttps', [])
    if ttps:
        parts.append(f"\nTTPs ({len(ttps)}):")
        for ttp in ttps:
            parts.append(f"  {ttp.get('ttp_id', '?')} - {ttp.get('ttp_name', '?')} [{ttp.get('confidence', '?')}]")

    iocs = report.get('iocs_and_artifacts', {})
    if iocs:
        parts.append("\nIOCs:")
        for key, val in iocs.items():
            if val:
                parts.append(f"  {key}: {val}")

    pe = report.get('binary_analysis') or report.get('pe_analysis', {})
    bt = pe.get('binary_type', '')
    if bt and bt != 'unknown':
        parts.append(f"\n{bt}: imphash={pe.get('imphash', 'N/A')}, sections={pe.get('sections_count', len(pe.get('sections', [])))}")
        imports = pe.get('imports', {})
        if imports:
            dlls = list(imports.keys())[:10]
            parts.append(f"  Imported libs: {_safe_join(', ', dlls)}")

    yara = report.get('yara_scan', {})
    if yara.get('matches'):
        parts.append(f"\nYARA Matches ({len(yara['matches'])}):")
        for m in yara['matches'][:5]:
            parts.append(f"  {m.get('rule', '?')}")

    llm = report.get('llm_analysis', {})
    if llm:
        if llm.get('capabilities'):
            parts.append(f"\nCapabilities: {_safe_join(', ', llm['capabilities'][:10])}")
        if llm.get('recommendations'):
            parts.append(f"Recommendations: {llm['recommendations'][:300]}")

    is_packed = report.get('is_packed', False)
    if is_packed:
        parts.append("\n[PACKED BINARY DETECTED]")
        pa = report.get('packer_analysis', {})
        if pa:
            parts.append(f"Packer: {pa.get('packer_identified', 'Unknown')} (type: {pa.get('packer_type', 'Unknown')}, confidence: {pa.get('confidence', 'Unknown')})")
            if pa.get('inferred_apis'):
                parts.append(f"Inferred APIs: {_safe_join(', ', pa['inferred_apis'][:10])}")
            if pa.get('inferred_capabilities'):
                parts.append(f"Inferred capabilities: {_safe_join(', ', pa['inferred_capabilities'][:5])}")
            if pa.get('what_is_visible'):
                parts.append(f"Visible: {pa['what_is_visible']}")
            if pa.get('what_is_hidden'):
                parts.append(f"Hidden: {pa['what_is_hidden']}")

        upx = report.get('upx_result') or {}
        if upx:
            if upx.get('decompressed'):
                parts.append(f"UPX: Decompressed ({upx.get('imports_before', 0)} → {upx.get('imports_after', '?')} imports, full analysis available)")
            else:
                parts.append("UPX: Detected but not decompressed")

        xor = report.get('xor_analysis') or {}
        if xor and xor.get('total_decrypted', 0) > 0:
            parts.append(f"XOR: {xor['total_decrypted']} strings decrypted (APIs: {len(xor.get('apis_found', []))}, URLs: {len(xor.get('urls_found', []))}, IPs: {len(xor.get('ips_found', []))})")
        elif is_packed:
            parts.append("XOR: No strings decrypted (data uses non-XOR encryption)")

        if report.get('dynamic_analysis_recommendation'):
            parts.append(f"Recommendation: {report['dynamic_analysis_recommendation'][:200]}")

    return '\n'.join(parts)[:LLM_MAX_CHARS]


def _build_messages(report_context, user_message, history):
    system_prompt = f"""You are a malware analysis assistant chatbot for the argus.ai (Automated Reverse Engineering Intelligence) tool. You help users understand malware analysis reports.

You have access to the following analysis report data:

{report_context}

You also have access to YARA tool functions that let you query detailed YARA detection data. Use them when the user asks about YARA rules, detections, or when you need more detail about a specific match:
- get_yara_matches: Get YARA matches from the report (filter by severity or tag)
- get_rule_details: Get full details of a specific matched rule (strings, offsets, meta)
- list_yara_rules: List all available custom YARA detection rules by category
- rescan_yara: Re-run YARA scan on the original sample file

Rules:
1. Answer questions based on the report data and tool results.
2. If asked about something not in the report, say so clearly.
3. Be concise but informative.
4. When referencing TTPs, include the MITRE ATT&CK ID.
5. You can explain what TTPs mean in plain language.
6. You can suggest defensive measures based on the detected capabilities.
7. Do not hallucinate or make up data not in the report.
8. Keep responses focused and practical.
9. When answering YARA-related questions, use the appropriate tool to get accurate data rather than relying solely on the summary in the report context."""

    messages = [{"role": "system", "content": system_prompt}]

    for msg in history[-MAX_HISTORY * 2:]:
        messages.append(msg)

    messages.append({"role": "user", "content": user_message})

    return messages


TTP_DESCRIPTIONS = {
    "T1059": "Command and Scripting Interpreter — the malware executes commands or scripts (cmd.exe, powershell, etc.) to control the system.",
    "T1055": "Process Injection — the malware injects code into another running process to hide itself or gain privileges.",
    "T1112": "Modify Registry — the malware modifies Windows Registry keys, often for persistence or configuration.",
    "T1547": "Boot or Logon Autostart Execution — the malware configures itself to run automatically when the system starts or a user logs in.",
    "T1070": "Indicator Removal — the malware deletes logs, files, or other artifacts to cover its tracks.",
    "T1027": "Obfuscated Files or Information — the malware uses packing, encryption, or encoding to hide its true code.",
    "T1140": "Deobfuscate/Decode Files or Information — the malware decrypts or decodes data at runtime.",
    "T1056": "Input Capture — the malware captures user input, such as keystrokes.",
    "T1041": "Exfiltration Over C2 Channel — the malware sends stolen data back through its command-and-control channel.",
    "T1490": "Inhibit System Recovery — the malware deletes backups or shadow copies to prevent recovery (common in ransomware).",
    "T1569": "System Services — the malware creates or manipulates system services.",
    "T1202": "Indirect Command Execution — the malware uses indirect methods (like COM objects) to execute commands.",
    "T1134": "Access Token Manipulation — the malware manipulates access tokens to escalate privileges.",
    "T1620": "Reflective Code Loading — the malware loads code directly into memory without writing to disk.",
    "T1106": "Native API — the malware calls low-level Windows APIs directly.",
    "T1489": "System Shutdown/Reboot — the malware shuts down or reboots the system.",
    "T1036": "Masquerading — the malware disguises itself as a legitimate file or process.",
    "T1083": "File and Directory Discovery — the malware searches the filesystem for files or directories of interest.",
    "T1078": "Valid Accounts — the malware uses stolen or default credentials to gain access.",
    "T1133": "External Remote Services — the malware uses remote services (VPN, RDP, etc.) for access.",
    "T1052": "Exfiltration Over Physical Medium — the malware uses physical media (USB, etc.) for data exfiltration.",
    "T1486": "Data Encrypted for Impact — the malware encrypts data to cause damage (ransomware behavior).",
    "T1071": "Application Layer Protocol — the malware uses HTTP/HTTPS or other app-layer protocols for C2.",
    "T1105": "Ingress Tool Transfer — the malware downloads additional tools or payloads from a remote server.",
    "T1543": "Create or Modify System Process — the malware creates or modifies system processes for persistence.",
    "T1003": "OS Credential Dumping — the malware extracts credentials from the OS (e.g., Mimikatz against LSASS).",
    "T1046": "Network Service Discovery — the malware scans the network to discover services.",
    "T1005": "Data from Local System — the malware collects data from the local system.",
    "T1113": "Screen Capture — the malware takes screenshots of the victim's desktop.",
    "T1123": "Audio Capture — the malware captures audio from the microphone.",
    "T1573": "Encrypted Channel — the malware uses encryption (SSL/TLS/AES) for C2 communication.",
    "T1095": "Non-Application Layer Protocol — the malware uses raw TCP/UDP sockets for communication.",
    "T1132": "Data Encoding — the malware encodes data (Base64, etc.) for transmission.",
    "T1129": "Shared Modules — the malware loads and executes shared libraries (DLLs).",
    "T1055.001": "DLL Injection — the malware injects a DLL into another process's memory space.",
    "T1055.012": "Process Hollowing — the malware creates a process in suspended state, replaces its code, and resumes it.",
    "T1547.001": "Registry Run Keys — the malware adds entries to Registry Run keys for auto-start persistence.",
    "T1056.001": "Keylogging — the malware captures keystrokes to steal passwords and other sensitive input.",
    "T1027.002": "Software Packing — the malware uses a packer (UPX, Themida, VMProtect) to compress/encrypt its code.",
    "T1027.007": "Dynamic API Resolution — the malware resolves API addresses at runtime to evade static analysis.",
    "T1070.004": "File Deletion — the malware deletes files to remove evidence or clean up after itself.",
    "T1071.001": "Web Protocols — the malware uses HTTP/HTTPS for C2 communication.",
    "T1134.001": "Token Impersonation/Theft — the malware duplicates or impersonates access tokens for privilege escalation.",
    "T1543.003": "Windows Service — the malware creates or modifies a Windows service for persistence.",
    "T1204": "User Execution — the malware relies on user execution of a malicious file or link.",
    "T1566": "Phishing — the malware gains initial access via phishing emails with malicious attachments or links.",
    "T1566.001": "Spearphishing Attachment — the malware arrives as a malicious email attachment.",
    "T1136": "Create Account — the malware creates new accounts for persistence or privilege escalation.",
    "T1068": "Exploitation for Privilege Escalation — the malware exploits software vulnerabilities to escalate privileges.",
    "T1210": "Exploitation of Remote Services — the malware exploits remote services for lateral movement.",
    "T1048": "Exfiltration Over Alternative Protocol — the malware exfiltrates data using non-standard protocols (FTP, SCP, etc.).",
    "T1498": "Network Denial of Service — the malware performs network-based denial of service attacks.",
    "T1059.001": "PowerShell — the malware uses PowerShell for execution.",
    "T1059.003": "Windows Command Shell — the malware uses cmd.exe for execution.",
    "T1548": "Abuse Elevation Control Mechanism — the malware abuses UAC or other elevation mechanisms.",
    "T1548.002": "Bypass User Account Control — the malware bypasses UAC to gain elevated privileges.",
    "T1082": "System Information Discovery — the malware gathers system information (hostname, OS version, etc.).",
}


def _answer_from_report(msg, report):
    if re.search(r'\b(what|describe|tell me|explain).*\b(malware|sample|file|this)\b.*(do|does|about)', msg):
        return _answer_what_does_it_do(report)

    if re.search(r'\b(what|which|list|show).*\b(ttp|technique|mitre|attack)', msg):
        return _answer_ttps(report)

    if re.search(r'\b(explain|describe|what is|tell me about)\b.*\b(t[0-9]{4})', msg):
        match = re.search(r'(t[0-9]{4}(?:\.[0-9]{3})?)', msg)
        if match:
            ttp_id = match.group(1).upper()
            return _answer_explain_ttp(ttp_id, report)
        return _answer_ttps(report)

    if re.search(r'\b(what|which|list|show).*\b(ioc|indicator|artifact)', msg):
        return _answer_iocs(report)

    if re.search(r'\b(family|identify|classification|named|called)\b', msg):
        return _answer_family(report)

    if re.search(r'\b(danger|dangerous|risk|threat|severity|serious|bad)\b', msg):
        return _answer_danger(report)

    if re.search(r'\b(defend|defense|protect|mitigat|prevent|recommend|remediat)\b', msg):
        return _answer_defense(report)

    if re.search(r'\b(pack|obfus|encrypt|compress|virtual|stub)\b', msg) or 'packed' in msg:
        return _answer_packing(report)

    if re.search(r'\b(import|dll|api|function|call)\b', msg):
        return _answer_imports(report)

    if re.search(r'\b(yara|rule|signat|match|detect)\b', msg):
        return _answer_yara(report)

    if re.search(r'\b(capability|can it|able to|feature|ability|what can)\b', msg):
        return _answer_capabilities(report)

    if re.search(r'\b(summary|overview|brief|quick|short)\b', msg):
        return _answer_summary(report)

    if re.search(r'\b(hash|sha|md5|checksum|fingerprint)\b', msg) or 'hashes' in msg or msg in ('hash', 'hashes'):
        return _answer_hashes(report)

    if re.search(r'\b(help|how|what can|usage|command)\b', msg):
        return _answer_help()

    return _answer_default(report)


def _answer_what_does_it_do(report):
    family = report.get('malware_family', 'Unknown')
    summary = report.get('executive_summary', 'No summary available.')
    ttps = report.get('ttps', [])
    ttp_ids = [t.get('ttp_id', '?') for t in ttps[:5]]

    lines = [
        f"Malware Family: {family}",
        "",
        summary,
    ]
    if ttp_ids:
        lines.append("")
        lines.append(f"Key techniques: {_safe_join(', ', ttp_ids)}")
    if report.get('is_packed'):
        lines.append("")
        lines.append("Note: This is a packed binary. Full behavior requires dynamic analysis.")

    return '\n'.join(lines)


def _answer_ttps(report):
    ttps = report.get('ttps', [])
    if not ttps:
        return "No TTPs were detected in this sample."

    lines = [f"Detected MITRE ATT&CK TTPs ({len(ttps)}):\n"]
    for ttp in ttps:
        tid = ttp.get('ttp_id', '?')
        tname = ttp.get('ttp_name', '?')
        conf = ttp.get('confidence', '?')
        evidence = ttp.get('evidence', [])
        ev_str = ''
        if isinstance(evidence, list) and evidence:
            ev_str = f" — {evidence[0]}"
        elif isinstance(evidence, str):
            ev_str = f" — {evidence[:80]}"
        lines.append(f"  {tid} — {tname} [{conf}]{ev_str}")

    return '\n'.join(lines)


def _answer_explain_ttp(ttp_id, report):
    desc = TTP_DESCRIPTIONS.get(ttp_id, None)

    ttps = report.get('ttps', [])
    found = [t for t in ttps if t.get('ttp_id', '').upper() == ttp_id.upper()]

    lines = []
    if desc:
        lines.append(f"{ttp_id}: {desc}")
    else:
        lines.append(f"{ttp_id}: I don't have a detailed explanation for this technique. Check https://attack.mitre.org/techniques/{ttp_id.replace('.', '/')}/ for more info.")

    if found:
        lines.append("")
        lines.append(f"This technique WAS detected in the current sample:")
        for t in found:
            evidence = t.get('evidence', [])
            if isinstance(evidence, list):
                for e in evidence[:3]:
                    lines.append(f"  - {e}")
            elif isinstance(evidence, str):
                lines.append(f"  - {evidence}")
    else:
        lines.append("")
        lines.append(f"This technique was NOT detected in the current sample.")

    return '\n'.join(lines)


def _answer_iocs(report):
    iocs = report.get('iocs_and_artifacts', {})
    if not iocs:
        return "No IOCs or artifacts were found in this sample."

    lines = ["IOCs and Artifacts:\n"]
    for key, val in iocs.items():
        if val:
            if isinstance(val, list):
                lines.append(f"{key}:")
                for v in val[:10]:
                    lines.append(f"  - {v}")
            elif isinstance(val, dict):
                lines.append(f"{key}:")
                for k, v in list(val.items())[:10]:
                    lines.append(f"  - {k}: {v}")
            else:
                lines.append(f"{key}: {val}")

    if not any(lines[2:]):
        return "No IOCs or artifacts were found in this sample."

    return '\n'.join(lines)


def _answer_family(report):
    family = report.get('malware_family', 'Unknown')
    confidence = report.get('family_match_confidence', 'N/A')
    desc = report.get('family_description', 'No description available.')

    lines = [
        f"Identified Family: {family}",
        f"Match Confidence: {confidence}",
        "",
        desc,
    ]
    return '\n'.join(lines)


def _answer_danger(report):
    family = report.get('malware_family', 'Unknown')
    ttps = report.get('ttps', [])
    high_ttps = [t for t in ttps if t.get('confidence') == 'High']
    is_packed = report.get('is_packed', False)
    obf = report.get('obfuscation_detected', 'No')

    lines = ["Threat Assessment:\n"]

    if high_ttps:
        lines.append(f"HIGH confidence TTPs detected ({len(high_ttps)}):")
        for t in high_ttps:
            lines.append(f"  - {t.get('ttp_id', '?')} {t.get('ttp_name', '?')}")
    else:
        lines.append("No high-confidence TTPs detected.")

    lines.append("")
    if obf == 'Yes' or is_packed:
        lines.append("WARNING: Obfuscation/packing detected — true threat may be higher than static analysis reveals.")

    lines.append("")
    lines.append(f"Total TTPs: {len(ttps)} | High: {len(high_ttps)} | Family: {family}")

    return '\n'.join(lines)


def _answer_defense(report):
    ttps = report.get('ttps', [])
    ttp_ids = [t.get('ttp_id', '') for t in ttps]
    lines = ["Defensive Recommendations:\n"]

    defenses = []
    if any('T1056' in t or 'T1056.001' in t for t in ttp_ids):
        defenses.append("- Keylogging detected: Use endpoint detection, virtual keyboards for sensitive input")
    if any('T1055' in t for t in ttp_ids):
        defenses.append("- Process injection detected: Enable DEP/ASLR, monitor for cross-process memory writes")
    if any('T1112' in t or 'T1547' in t or 'T1547.001' in t for t in ttp_ids):
        defenses.append("- Registry persistence detected: Monitor Registry Run keys, use autoruns analysis")
    if any('T1071' in t or 'T1071.001' in t for t in ttp_ids):
        defenses.append("- C2 communication detected: Monitor outbound HTTP/HTTPS, use network IDS/IPS")
    if any('T1486' in t for t in ttp_ids):
        defenses.append("- Ransomware behavior detected: Maintain offline backups, monitor for mass file encryption")
    if any('T1490' in t for t in ttp_ids):
        defenses.append("- System recovery inhibited: Monitor vssadmin/wbadmin usage, maintain offline backups")
    if any('T1134' in t for t in ttp_ids):
        defenses.append("- Privilege escalation detected: Implement least privilege, monitor token manipulation APIs")
    if any('T1027' in t for t in ttp_ids):
        defenses.append("- Obfuscation detected: Use sandbox analysis, entropy-based detection")
    if any('T1003' in t for t in ttp_ids):
        defenses.append("- Credential dumping detected: Enable Credential Guard, monitor LSASS access")
    if any('T1105' in t for t in ttp_ids):
        defenses.append("- Tool transfer detected: Block unauthorized downloads, monitor URLDownloadToFile calls")

    if defenses:
        lines.extend(defenses)
    else:
        lines.append("- Monitor the sample in a sandbox environment")
        lines.append("- Block detected IOCs at the network perimeter")
        lines.append("- Keep endpoint detection signatures updated")

    if report.get('is_packed'):
        lines.append("")
        lines.append("- Packed binary: Dynamic analysis recommended for complete defense planning")

    return '\n'.join(lines)


def _answer_packing(report):
    obf = report.get('obfuscation_detected', 'No')
    is_packed = report.get('is_packed', False)
    obf_details = report.get('obfuscation_details', {})

    lines = [
        f"Obfuscation Detected: {obf}",
        f"Packed Binary: {'Yes' if is_packed else 'No'}",
    ]

    if obf_details:
        lines.append(f"Packed Functions: {obf_details.get('packed_functions', 'N/A')}")
        lines.append(f"Readable Functions: {obf_details.get('readable_functions', 'N/A')}")
        lines.append(f"Obfuscation Ratio: {obf_details.get('obfuscation_ratio', 'N/A')}")

    if not is_packed:
        return '\n'.join(lines)

    lines.append("")

    pa = report.get('packer_analysis', {})
    if pa:
        lines.append(f"Packer Identified: {pa.get('packer_identified', 'Unknown')}")
        lines.append(f"Packer Type: {pa.get('packer_type', 'Unknown')}")
        lines.append(f"Confidence: {pa.get('confidence', 'Unknown')}")
        if pa.get('evidence'):
            lines.append("Evidence:")
            for e in pa['evidence'][:5]:
                lines.append(f"  - {e}")
        if pa.get('mechanism'):
            lines.append(f"Mechanism: {pa['mechanism']}")
        if pa.get('inferred_apis'):
            lines.append(f"Inferred APIs: {_safe_join(', ', pa['inferred_apis'][:10])}")
        if pa.get('inferred_capabilities'):
            lines.append("Inferred capabilities:")
            for c in pa['inferred_capabilities'][:5]:
                lines.append(f"  - {c}")
        if pa.get('what_is_visible'):
            lines.append(f"Visible: {pa['what_is_visible']}")
        if pa.get('what_is_hidden'):
            lines.append(f"Hidden: {pa['what_is_hidden']}")
    else:
        lines.append("Packer analysis: Not available (LLM or offline analysis not run)")

    upx = report.get('upx_result') or {}
    if upx:
        lines.append("")
        if upx.get('decompressed'):
            lines.append("UPX DECOMPRESSION: SUCCESS")
            lines.append(f"  Size: {upx.get('original_size', '?')} → {upx.get('decompressed_size', '?')} bytes")
            if upx.get('imports_before') is not None and upx.get('imports_after') is not None:
                lines.append(f"  Import recovery: {upx['imports_before']} → {upx['imports_after']} imports from {upx.get('dlls_after', '?')} DLLs")
            if upx.get('summary'):
                lines.append(f"  {upx['summary']}")
            lines.append("  Full analysis is available — the decompressed binary was re-analyzed with Ghidra.")
        else:
            lines.append("UPX DECOMPRESSION: FAILED")
            lines.append(f"  Reason: {upx.get('method', 'unknown')}")
            lines.append("  The import table and real code remain hidden.")

    xor = report.get('xor_analysis') or {}
    lines.append("")
    if xor and xor.get('total_decrypted', 0) > 0:
        lines.append(f"XOR DECRYPTION: {xor['total_decrypted']} strings decrypted")
        if xor.get('apis_found'):
            lines.append(f"  APIs: {_safe_join(', ', xor['apis_found'][:8])}")
        if xor.get('urls_found'):
            lines.append(f"  URLs: {_safe_join(', ', xor['urls_found'][:5])}")
        if xor.get('ips_found'):
            lines.append(f"  IPs: {_safe_join(', ', xor['ips_found'][:5])}")
    else:
        lines.append("XOR DECRYPTION: No valid keys found")
        lines.append("  The binary likely uses non-XOR encryption (AES, RC4, custom cipher, or API hashing).")

    if report.get('dynamic_analysis_recommendation'):
        lines.append("")
        lines.append(f"RECOMMENDATION: {report['dynamic_analysis_recommendation'][:200]}")

    return '\n'.join(lines)


def _answer_imports(report):
    pe = report.get('binary_analysis') or report.get('pe_analysis', {})
    bt = pe.get('binary_type', '')
    if not bt or bt == 'unknown':
        return "No binary import analysis available for this sample."

    imports = pe.get('imports', {})
    if not imports:
        return "No imports found."

    lines = [f"Imported libraries ({len(imports)}):\n"]
    for dll, apis in list(imports.items())[:15]:
        lines.append(f"{dll} ({len(apis)} APIs):")
        for api in apis[:8]:
            lines.append(f"  - {api}")
        if len(apis) > 8:
            lines.append(f"  ... and {len(apis) - 8} more")

    return '\n'.join(lines)


def _answer_yara(report):
    yara = report.get('yara_scan', {})
    matches = yara.get('matches', [])
    if not matches:
        return "No YARA rule matches found for this sample."

    lines = [f"YARA Rule Matches ({len(matches)}):\n"]
    for m in matches:
        rule = m.get('rule', '?')
        meta = m.get('meta', {})
        desc = meta.get('description', '')
        severity = meta.get('severity', '')
        tags = m.get('tags', [])
        tag_str = f" [tags: {_safe_join(', ', tags)}]" if tags else ""
        sev_str = f" [{severity}]" if severity else ""
        lines.append(f"- {rule}{sev_str}{tag_str}")
        if desc:
            lines.append(f"  {desc}")

    return '\n'.join(lines)


def _answer_capabilities(report):
    llm = report.get('llm_analysis', {})
    caps = llm.get('capabilities', [])

    ttps = report.get('ttps', [])
    ttp_ids = [t.get('ttp_id', '') for t in ttps]

    inferred = []
    if any('T1055' in t for t in ttp_ids):
        inferred.append("Process injection")
    if any('T1056' in t or 'T1056.001' in t for t in ttp_ids):
        inferred.append("Keystroke capture")
    if any('T1071' in t or 'T1041' in t for t in ttp_ids):
        inferred.append("C2 communication")
    if any('T1112' in t or 'T1547' in t for t in ttp_ids):
        inferred.append("Persistence mechanism")
    if any('T1134' in t for t in ttp_ids):
        inferred.append("Privilege escalation")
    if any('T1486' in t for t in ttp_ids):
        inferred.append("File encryption (ransomware)")
    if any('T1490' in t for t in ttp_ids):
        inferred.append("Anti-recovery (backup deletion)")
    if any('T1036' in t for t in ttp_ids):
        inferred.append("Masquerading/disguise")

    lines = ["Detected Capabilities:\n"]
    if caps:
        lines.extend([f"- {c}" for c in caps])
    if inferred:
        if caps:
            lines.append("")
            lines.append("Inferred from TTPs:")
        lines.extend([f"- {c}" for c in inferred])

    if not caps and not inferred:
        lines.append("- No specific capabilities detected from static analysis")

    return '\n'.join(lines)


def _answer_summary(report):
    family = report.get('malware_family', 'Unknown')
    summary = report.get('executive_summary', 'No summary available.')
    ttps = report.get('ttps', [])
    is_packed = report.get('is_packed', False)

    lines = [
        f"Family: {family} | TTPs: {len(ttps)} | Packed: {'Yes' if is_packed else 'No'}",
        "",
        summary,
    ]
    return '\n'.join(lines)


def _answer_hashes(report):
    fi = report.get('file_information', {})
    hashes = fi.get('hashes', {})
    if not hashes:
        return "No hash information available."

    lines = ["File Hashes:\n"]
    for algo, h in hashes.items():
        lines.append(f"{algo.upper()}: {h}")

    lines.append(f"\nFile: {fi.get('file_name', 'N/A')}")
    lines.append(f"Size: {fi.get('file_size', 'N/A')}")
    lines.append(f"Type: {fi.get('file_type', 'N/A')}")
    lines.append(f"Entropy: {fi.get('entropy', 'N/A')}")

    return '\n'.join(lines)


def _answer_help():
    return """I can answer questions about this malware report. Try asking:

- "What does this malware do?" — Overview of the sample
- "What TTPs were detected?" — List MITRE ATT&CK techniques
- "Explain T1055" — Get details about a specific TTP
- "What IOCs were found?" — Indicators of compromise
- "What family is this?" — Malware family identification
- "How dangerous is this?" — Threat severity assessment
- "How to defend against this?" — Defensive recommendations
- "Is this packed/obfuscated?" — Packing and obfuscation info
- "What DLLs/APIs are imported?" — Import analysis
- "What YARA rules matched?" — YARA scan results
- "What can this malware do?" — Detected capabilities
- "What are the hashes?" — File hash values

Note: Running in offline mode. Set GLM_API_KEY for smarter AI-powered responses."""


def _answer_default(report):
    family = report.get('malware_family', 'Unknown')
    ttps = report.get('ttps', [])
    return f"I'm not sure how to answer that. This sample is identified as {family} with {len(ttps)} TTPs detected.\n\nTry asking: \"what does this malware do?\", \"what TTPs were detected?\", or type \"help\" for more options."


def clear_chat_history(filename, user_id=None):
    try:
        from argus.web.db import clear_chat_history as _db_clear
        _db_clear(filename, user_id)
    except Exception:
        pass
    if filename in _report_cache:
        del _report_cache[filename]
    return True
