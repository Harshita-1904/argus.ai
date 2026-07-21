import hashlib #used to calculate the hashes of binary code file 
import math
import os
import re
import struct
from collections import Counter #count frequency of each element
from pathlib import Path

import pefile
import magic
import lief

from argus.config import (
    API_TTP_MAP,
    SECTION_ENTROPY_SAMPLE_SIZE,
    STRING_EXTRACT_MAX,
    STRING_EXTRACT_CHUNK_SIZE,
    MAX_STRING_LENGTH,
    PIPELINE_PARALLEL,
    PIPELINE_MAX_WORKERS,
)


def compute_hashes(file_path):
    h_md5 = hashlib.md5()
    h_sha1 = hashlib.sha1()
    h_sha256 = hashlib.sha256()
    with open(file_path, "rb") as f: #read binary code 
        for chunk in iter(lambda: f.read(8192), b""): # take only 8kb files at once..  1024*8
            h_md5.update(chunk)
            h_sha1.update(chunk)
            h_sha256.update(chunk)
    return {"md5": h_md5.hexdigest(), "sha1": h_sha1.hexdigest(), "sha256": h_sha256.hexdigest()}


def compute_entropy(file_path):
    counter = Counter()
    total = 0
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            counter.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    entropy = -sum((c / total) * math.log2(c / total) for c in counter.values()) #using shanon entropy formula= -sum(probability * log2(probability))
    return round(entropy, 4)


def compute_section_entropy(section_data):
    if not section_data:
        return 0.0
    counter = Counter(section_data)
    length = len(section_data)
    if length == 0:
        return 0.0
    entropy = -sum((c / length) * math.log2(c / length) for c in counter.values())
    return round(entropy, 4)


MACHO_MAGICS = {
    b"\xfe\xed\xfa\xce": "Mach-O",
    b"\xfe\xed\xfa\xcf": "Mach-O",
    b"\xcf\xfa\xed\xfe": "Mach-O",
    b"\xce\xfa\xed\xfe": "Mach-O",
}


def detect_file_type(file_path):
    try:
        m = magic.Magic(mime=True)
        mime_type = m.from_file(file_path)
    except Exception:
        mime_type = "unknown"
    ext = Path(file_path).suffix.lower()
    with open(file_path, "rb") as f:
        header = f.read(4)
    magic_hex = header.hex() if header else ""
    file_type = "unknown"
    if len(header) >= 2 and header[:2] == b"MZ":
        file_type = "PE"
    elif len(header) >= 4 and header[:4] == b"\x7fELF":
        file_type = "ELF"
    elif len(header) >= 4 and header[:4] in MACHO_MAGICS:
        file_type = "Mach-O"
    return {"mime": mime_type, "extension": ext, "magic_hex": magic_hex, "file_type": file_type}
 

def extract_strings(file_path, min_length=4):  #extract meaning full strings with minimum length=4, length<4 might  create confusion and pollution.
    ascii_strings = []
    wide_strings = []
    ascii_pattern = re.compile(rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}")
    wide_pattern = re.compile(rb"(?:[\x20-\x7e]\x00){" + str(min_length).encode() + rb",}")

    MAX_STRINGS = STRING_EXTRACT_MAX
    CHUNK_SIZE = STRING_EXTRACT_CHUNK_SIZE
    OVERLAP = 1024

    with open(file_path, "rb") as f:
        prev_tail = b""
        offset_base = 0
        for chunk in iter(lambda: f.read(CHUNK_SIZE), b""):
            data = prev_tail + chunk
            if len(ascii_strings) < MAX_STRINGS:
                for match in ascii_pattern.finditer(data):
                    if len(ascii_strings) >= MAX_STRINGS:
                        break
                    ascii_strings.append({
                        "string": match.group()[:MAX_STRING_LENGTH].decode("ascii", errors="ignore"),
                        "offset": hex(offset_base + match.start() - len(prev_tail)),
                        "type": "ascii",
                    })
            if len(wide_strings) < MAX_STRINGS:
                for match in wide_pattern.finditer(data):
                    if len(wide_strings) >= MAX_STRINGS:
                        break
                    try:
                        s = match.group()[:MAX_STRING_LENGTH * 2].decode("utf-16-le", errors="ignore")
                    except Exception:
                        continue
                    wide_strings.append({
                        "string": s,
                        "offset": hex(offset_base + match.start() - len(prev_tail)),
                        "type": "wide",
                    })
            if len(ascii_strings) >= MAX_STRINGS and len(wide_strings) >= MAX_STRINGS:
                break
            prev_tail = data[-OVERLAP:]
            offset_base += len(chunk)

    return {"ascii": ascii_strings, "wide": wide_strings}


def extract_suspicious_strings(strings_data):
    suspicious = []
    all_strings = strings_data["ascii"] + strings_data["wide"]
    url_pattern = re.compile(r"https?://[^\s\"'\)\]>]+")
    ip_pattern = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
    email_pattern = re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}")
    reg_pattern = re.compile(r"HKEY_[A-Z_]+\\[A-Za-z\\]+")
    dll_pattern = re.compile(r"\b\w+\.dll\b", re.IGNORECASE)
    exe_pattern = re.compile(r"\b\w+\.exe\b", re.IGNORECASE)
    cmd_pattern = re.compile(r"(?:cmd|powershell|wscript|cscript)\.(?:exe|bat|ps1|vbs)", re.IGNORECASE)

    for entry in all_strings:
        s = entry["string"]
        if len(s) > MAX_STRING_LENGTH:
            continue
        for url in url_pattern.findall(s):
            suspicious.append({"type": "url", "value": url, "offset": entry["offset"]})
        for ip in ip_pattern.findall(s):
            if not ip.startswith("0.") and not ip.startswith("255."):
                suspicious.append({"type": "ip", "value": ip, "offset": entry["offset"]})
        for email in email_pattern.findall(s):
            suspicious.append({"type": "email", "value": email, "offset": entry["offset"]})
        for reg in reg_pattern.findall(s):
            suspicious.append({"type": "registry", "value": reg, "offset": entry["offset"]})
        for dll in dll_pattern.findall(s):
            suspicious.append({"type": "dll", "value": dll, "offset": entry["offset"]})
        for exe in exe_pattern.findall(s):
            suspicious.append({"type": "executable", "value": exe, "offset": entry["offset"]})
        for cmd in cmd_pattern.findall(s):
            suspicious.append({"type": "command", "value": cmd, "offset": entry["offset"]})

    return suspicious


def _check_digital_signature(pe):
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_SECURITY']]
        return sec_dir.VirtualAddress != 0 and sec_dir.Size > 0
    except Exception:
        return False


def _extract_company_name(pe):
    try:
        if hasattr(pe, "FileInfo"):
            for info in pe.FileInfo:
                for entry in info:
                    if hasattr(entry, "StringTable"):
                        for st in entry.StringTable:
                            for k, v in st.entries.items():
                                if k.decode().lower() == "companyname":
                                    return v.decode()
    except Exception:
        pass
    return None


KNOWN_LEGITIMATE_COMPANIES = [
    "microsoft", "adobe", "google", "mozilla", "oracle", "intel",
    "nvidia", "apple", "symantec", "mcafee", "kaspersky", "videolan",
    "the videoLAN project", "digiarty software", "coral reef", "gretech",
    "jetbrains", "python software foundation", "electron framework",
    "github", "git", "docker", "vmware", "citrix", "teamviewer",
    "anydesk", "obs project", "audacity", "blender foundation",
    "7-zip", "izarc", "winrar", " Eugene Roshal", "rarlab",
]

KNOWN_LEGITIMATE_FILENAMES = [
    "vlc", "notepad", "calc", "explorer", "firefox", "chrome", "thunderbird",
    "7zip", "7-zip", "winrar", "obs", "audacity", "blender", "git",
    "python", "node", "npm", "docker", "vmware", "putty", "winscp",
    "filezilla", "wireshark", "vscode", "intellij", "pycharm", "eclipse",
    "steam", "discord", "zoom", "teams", "slack", "skype", "spotify",
    "handbrake", "ffmpeg", " imagemagick", "gimp", "inkscape", "libreoffice",
    "openoffice", "ccleaner", "malwarebytes", "defender", "procmon",
    "procexp", "autoruns", "tcpview",
]


def _assess_legitimacy(binary_analysis, suspicious_strings, file_name=None, yara_matches=None):
    reasons = []
    strong_indicators = 0

    if yara_matches:
        critical_hits = [
            m for m in yara_matches
            if m.get("meta", {}).get("severity", "").lower() == "critical"
        ]
        family_hits = [
            m for m in yara_matches
            if "Family" in m.get("tags", [])
        ]
        if critical_hits or family_hits:
            rule_names = [m["rule"] for m in (critical_hits + family_hits)]
            return False, []

    bt = binary_analysis.get("binary_type", "")

    if binary_analysis.get("has_digital_signature"):
        if bt == "PE":
            reasons.append("has valid Authenticode digital signature")
        elif bt == "Mach-O":
            reasons.append("has valid macOS code signature")
        else:
            reasons.append("has digital signature")
        strong_indicators += 1

    company = binary_analysis.get("version_info_company", "")
    if company:
        company_lower = company.lower()
        for known in KNOWN_LEGITIMATE_COMPANIES:
            if known in company_lower:
                reasons.append(f"signed by known vendor: {company}")
                strong_indicators += 1
                break

    if file_name:
        fname_lower = file_name.lower()
        for known in KNOWN_LEGITIMATE_FILENAMES:
            if known in fname_lower:
                reasons.append(f"filename matches known legitimate software: {file_name}")
                break

    if binary_analysis.get("debug_info"):
        reasons.append("contains debug information")

    if yara_matches is not None and len(yara_matches) == 0:
        reasons.append("no YARA rule matches")

    shell_cmds = [s for s in suspicious_strings if s.get("type") == "command"]
    if not shell_cmds:
        reasons.append("no shell command strings found")

    is_legitimate = strong_indicators >= 2

    return is_legitimate, reasons


def analyze_pe(file_path):
    try:
        pe = pefile.PE(file_path)
    except Exception as e:
        return {"error": f"Failed to parse PE: {e}", "binary_type": "PE"}

    result = {"binary_type": "PE"}

    try:
        result["machine"] = hex(pe.FILE_HEADER.Machine)
        result["compile_time"] = pe.FILE_HEADER.TimeDateStamp
        result["sections_count"] = pe.FILE_HEADER.NumberOfSections
        result["subsystem"] = pe.OPTIONAL_HEADER.Subsystem
        result["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        result["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        result["is_dll"] = bool(pe.FILE_HEADER.Characteristics & pefile.IMAGE_FILE_DLL)
        result["is_64bit"] = pe.OPTIONAL_HEADER.Magic == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS
    except Exception:
        pass

    sections = []
    for section in pe.sections:
        try:
            name = section.Name.decode("utf-8", errors="ignore").strip("\x00")
            raw_data = section.get_data()
            if len(raw_data) > SECTION_ENTROPY_SAMPLE_SIZE:
                raw_data = raw_data[:SECTION_ENTROPY_SAMPLE_SIZE]
            entropy = compute_section_entropy(raw_data)
            sections.append({
                "name": name,
                "virtual_size": hex(section.Misc_VirtualSize),
                "raw_size": hex(section.SizeOfRawData),
                "entropy": entropy,
                "suspicious": entropy > 7.0,
            })
        except Exception:
            continue
    result["sections"] = sections

    imports = {}
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode("utf-8", errors="ignore")
                apis = []
                for imp in entry.imports:
                    if imp.name:
                        apis.append(imp.name.decode("utf-8", errors="ignore"))
                imports[dll_name] = apis
    except Exception:
        pass
    result["imports"] = imports

    exports = []
    try:
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    exports.append(exp.name.decode("utf-8", errors="ignore"))
    except Exception:
        pass
    result["exports"] = exports

    try:
        result["imphash"] = pe.get_imphash()
    except Exception:
        result["imphash"] = "N/A"

    try:
        if hasattr(pe, "VS_VERSIONINFO"):
            for info in pe.FileInfo:
                for entry in info:
                    if hasattr(entry, "StringTable"):
                        for st in entry.StringTable:
                            result["version_info"] = {k.decode(): v.decode() for k, v in st.entries.items()}
    except Exception:
        pass

    try:
        result["debug_info"] = bool(hasattr(pe, "DIRECTORY_ENTRY_DEBUG"))
    except Exception:
        result["debug_info"] = False

    result["has_digital_signature"] = _check_digital_signature(pe)
    result["version_info_company"] = _extract_company_name(pe)

    all_imported_apis = []
    for dll, apis in imports.items():
        all_imported_apis.extend(apis)

    mapped_ttps = {}
    for api in all_imported_apis:
        for known_api, ttp in API_TTP_MAP.items():
            if known_api.lower() in api.lower():
                mapped_ttps[ttp] = mapped_ttps.get(ttp, []) + [api]

    result["mapped_ttps_from_imports"] = mapped_ttps
    result["suspicious_imports"] = [
        api for api in all_imported_apis
        if any(k.lower() in api.lower() for k in API_TTP_MAP.keys())
    ]

    pe.close()
    return result


def _map_imports_to_ttps(all_imported_apis):
    mapped_ttps = {}
    for api in all_imported_apis:
        for known_api, ttp in API_TTP_MAP.items():
            if known_api.lower() in api.lower():
                mapped_ttps[ttp] = mapped_ttps.get(ttp, []) + [api]
    suspicious_imports = [
        api for api in all_imported_apis
        if any(k.lower() in api.lower() for k in API_TTP_MAP.keys())
    ]
    return mapped_ttps, suspicious_imports


def analyze_elf(file_path):
    try:
        binary = lief.ELF.parse(file_path)
        if binary is None:
            return {"error": "Failed to parse ELF: LIEF returned None", "binary_type": "ELF"}
    except Exception as e:
        return {"error": f"Failed to parse ELF: {e}", "binary_type": "ELF"}

    result = {"binary_type": "ELF"}

    try:
        result["elf_type"] = str(binary.header.file_type).split(".")[-1]
        result["machine"] = str(binary.header.machine_type).split(".")[-1]
        result["is_64bit"] = binary.header.identity_class == lief.ELF.Header.CLASS.ELF64
        result["entry_point"] = hex(binary.entrypoint)
        result["sections_count"] = len(binary.sections)
    except Exception:
        pass

    sections = []
    for sec in binary.sections:
        try:
            name = sec.name
            if not name:
                continue
            raw_data = bytes(sec.content)
            if len(raw_data) > SECTION_ENTROPY_SAMPLE_SIZE:
                raw_data = raw_data[:SECTION_ENTROPY_SAMPLE_SIZE]
            entropy = compute_section_entropy(raw_data)
            sections.append({
                "name": name,
                "virtual_size": hex(sec.virtual_address + sec.size),
                "raw_size": hex(sec.size),
                "entropy": entropy,
                "suspicious": entropy > 7.0,
            })
        except Exception:
            continue
    result["sections"] = sections

    try:
        result["libraries"] = list(binary.libraries)
    except Exception:
        result["libraries"] = []

    imports = {}
    try:
        for sym in binary.dynamic_symbols:
            if sym.imported and sym.name:
                lib_name = "unknown"
                if hasattr(sym, "symbol_version") and sym.symbol_version:
                    sv = sym.symbol_version
                    if hasattr(sv, "symbol_version_auxiliary") and sv.symbol_version_auxiliary:
                        lib_name = sv.symbol_version_auxiliary.name
                imports.setdefault(lib_name, []).append(sym.name)
    except Exception:
        pass
    result["imports"] = imports

    exports = []
    try:
        for exp in binary.exported_functions:
            if exp.name:
                exports.append(exp.name)
    except Exception:
        pass
    result["exports"] = exports

    try:
        has_symtab = any(s.type == lief.ELF.Section.TYPE.SYMTAB for s in binary.sections)
        result["is_stripped"] = not has_symtab
        result["debug_info"] = not result["is_stripped"]
    except Exception:
        result["is_stripped"] = True
        result["debug_info"] = False

    result["has_digital_signature"] = False

    all_imported_apis = []
    for soname, apis in imports.items():
        all_imported_apis.extend(apis)

    mapped_ttps, suspicious_imports = _map_imports_to_ttps(all_imported_apis)
    result["mapped_ttps_from_imports"] = mapped_ttps
    result["suspicious_imports"] = suspicious_imports

    return result


def analyze_macho(file_path):
    try:
        fat = lief.MachO.parse(file_path)
        if fat is None or len(fat) == 0:
            return {"error": "Failed to parse Mach-O: LIEF returned None", "binary_type": "Mach-O"}
        binary = fat[0]
    except Exception as e:
        return {"error": f"Failed to parse Mach-O: {e}", "binary_type": "Mach-O"}

    result = {"binary_type": "Mach-O"}

    try:
        result["macho_type"] = str(binary.header.file_type).split(".")[-1]
        result["machine"] = str(binary.header.cpu_type).split(".")[-1]
        result["is_64bit"] = binary.header.cpu_type == lief.MachO.Header.CPU_TYPE.X86_64
        result["entry_point"] = hex(binary.entrypoint)
        result["sections_count"] = len(binary.sections)
    except Exception:
        pass

    sections = []
    for sec in binary.sections:
        try:
            name = sec.name
            if not name:
                continue
            raw_data = bytes(sec.content)
            if len(raw_data) > SECTION_ENTROPY_SAMPLE_SIZE:
                raw_data = raw_data[:SECTION_ENTROPY_SAMPLE_SIZE]
            entropy = compute_section_entropy(raw_data)
            sections.append({
                "name": name,
                "virtual_size": hex(sec.virtual_address + sec.size),
                "raw_size": hex(sec.size),
                "entropy": entropy,
                "suspicious": entropy > 7.0,
            })
        except Exception:
            continue
    result["sections"] = sections

    try:
        result["libraries"] = list(binary.libraries)
    except Exception:
        result["libraries"] = []

    imports = {}
    try:
        for imp in binary.imported_functions:
            if imp.name:
                lib_name = "unknown"
                if hasattr(imp, "binding") and imp.binding:
                    try:
                        lib = imp.binding.library
                        if lib and hasattr(lib, "name"):
                            lib_name = lib.name
                    except Exception:
                        pass
                imports.setdefault(lib_name, []).append(imp.name)
    except Exception:
        pass
    result["imports"] = imports

    exports = []
    try:
        for exp in binary.exported_functions:
            if exp.name:
                exports.append(exp.name)
    except Exception:
        pass
    result["exports"] = exports

    try:
        result["has_code_signature"] = binary.has_code_signature
        result["has_digital_signature"] = bool(binary.has_code_signature)
    except Exception:
        result["has_code_signature"] = False
        result["has_digital_signature"] = False

    try:
        result["is_stripped"] = not bool(list(binary.symbols))
    except Exception:
        result["is_stripped"] = True

    result["debug_info"] = not result.get("is_stripped", True)

    all_imported_apis = []
    for dylib, apis in imports.items():
        all_imported_apis.extend(apis)

    mapped_ttps, suspicious_imports = _map_imports_to_ttps(all_imported_apis)
    result["mapped_ttps_from_imports"] = mapped_ttps
    result["suspicious_imports"] = suspicious_imports

    return result


def run_static_analysis(file_path):
    file_path = str(file_path)
    file_size = os.path.getsize(file_path)
    results = {
        "file_path": file_path,
        "file_name": os.path.basename(file_path),
        "file_size": file_size,
        "file_size_human": f"{file_size / 1024:.1f} KB" if file_size < 1024 * 1024 else f"{file_size / (1024*1024):.2f} MB",
    }

    console = None
    try:
        from rich.console import Console
        console = Console()
    except Exception:
        pass

    log = lambda msg: print(msg) if not console else console.print(msg)

    if PIPELINE_PARALLEL:
        log("[bold cyan][*][/bold cyan] Running static analysis (parallel)...")
        from concurrent.futures import ThreadPoolExecutor

        with ThreadPoolExecutor(max_workers=min(4, PIPELINE_MAX_WORKERS)) as executor:
            future_hashes = executor.submit(compute_hashes, file_path)
            future_type = executor.submit(detect_file_type, file_path)
            future_entropy = executor.submit(compute_entropy, file_path)
            future_strings = executor.submit(extract_strings, file_path)

        results["hashes"] = future_hashes.result()
        results["file_type"] = future_type.result()
        results["entropy"] = future_entropy.result()
        results["high_entropy"] = results["entropy"] > 7.0
        strings_data = future_strings.result()
    else:
        log("[bold cyan][1/5][/bold cyan] Computing hashes...")
        results["hashes"] = compute_hashes(file_path)

        log("[bold cyan][2/5][/bold cyan] Detecting file type and entropy...")
        results["file_type"] = detect_file_type(file_path)
        results["entropy"] = compute_entropy(file_path)
        results["high_entropy"] = results["entropy"] > 7.0

        log("[bold cyan][3/5][/bold cyan] Extracting strings...")
        strings_data = extract_strings(file_path)

    results["strings_count"] = len(strings_data["ascii"]) + len(strings_data["wide"])
    results["suspicious_strings"] = extract_suspicious_strings(strings_data)
    results["strings_sample"] = {
        "ascii": [s["string"] for s in strings_data["ascii"][:50]],
        "wide": [s["string"] for s in strings_data["wide"][:50]],
    }

    ft = results["file_type"]["file_type"]
    if ft == "PE":
        log("[bold cyan][4/5][/bold cyan] Analyzing PE structure...")
        results["binary_analysis"] = analyze_pe(file_path)
    elif ft == "ELF":
        log("[bold cyan][4/5][/bold cyan] Analyzing ELF structure...")
        results["binary_analysis"] = analyze_elf(file_path)
    elif ft == "Mach-O":
        log("[bold cyan][4/5][/bold cyan] Analyzing Mach-O structure...")
        results["binary_analysis"] = analyze_macho(file_path)
    else:
        log("[bold yellow][4/5][/bold yellow] Unsupported binary format, skipping analysis...")
        results["binary_analysis"] = {"binary_type": "unknown", "note": "No supported binary format"}

    results["pe_analysis"] = results["binary_analysis"]

    log("[bold cyan][5/5][/bold cyan] Generating indicators...")
    results["indicators"] = _generate_indicators(results)

    return results


def _generate_indicators(results):
    indicators = []
    if results.get("high_entropy"):
        indicators.append({"type": "high_entropy", "severity": "high", "detail": f"File entropy {results['entropy']} > 7.0 (likely packed/encrypted)"})

    binary = results.get("binary_analysis") or results.get("pe_analysis", {})
    bt = binary.get("binary_type", "")
    if bt and bt != "unknown":
        for section in binary.get("sections", []):
            if section.get("suspicious"):
                indicators.append({
                    "type": "high_entropy_section",
                    "severity": "medium",
                    "detail": f"Section '{section['name']}' has entropy {section['entropy']} (likely packed/encrypted)"
                })

        if binary.get("is_dll"):
            indicators.append({"type": "dll_file", "severity": "info", "detail": "File is a DLL (may be sideloaded)"})

        if not binary.get("debug_info", True):
            indicators.append({"type": "no_debug", "severity": "low", "detail": "No debug info (stripped binary)"})

        is_legitimate, legit_reasons = _assess_legitimacy(binary, results.get("suspicious_strings", []), results.get("file_name"))
        results["is_likely_legitimate"] = is_legitimate
        results["legitimacy_reasons"] = legit_reasons

        if is_legitimate:
            indicators.append({
                "type": "legitimate_software",
                "severity": "info",
                "detail": f"Likely legitimate software ({'; '.join(str(r) for r in legit_reasons)})"
            })

        suspicious = binary.get("suspicious_imports", [])
        if len(suspicious) >= 3:
            api_severity = "low" if is_legitimate else "high"
            indicators.append({
                "type": "suspicious_apis",
                "severity": api_severity,
                "detail": f"Imports {len(suspicious)} suspicious APIs: {', '.join(str(s) for s in suspicious[:10])}"
            })

        mapped = binary.get("mapped_ttps_from_imports", {})
        if mapped:
            ttp_list = ", ".join(f"{k} ({len(v)} APIs)" for k, v in mapped.items())
            ttp_severity = "info" if is_legitimate else "high"
            ttp_detail = f"TTPs from imports (benign APIs in legitimate software)" if is_legitimate else f"TTPs from imports: {ttp_list}"
            indicators.append({"type": "ttp_mapped_apis", "severity": ttp_severity, "detail": ttp_detail})

    for s in results.get("suspicious_strings", []):
        if s["type"] == "url":
            indicators.append({"type": "url_found", "severity": "medium", "detail": f"URL: {s['value']}"})
        elif s["type"] == "registry":
            indicators.append({"type": "registry_key", "severity": "medium", "detail": f"Registry key: {s['value']}"})
        elif s["type"] == "command":
            indicators.append({"type": "shell_command", "severity": "high", "detail": f"Shell command: {s['value']}"})

    return indicators
