import json
import logging
import os
import re
import struct
import time
import math
import httpx

from argus.config import LLM_API_KEY, LLM_BASE_URL, LLM_MODEL, LLM_MAX_CHARS, LLM_VERIFY_SSL
from argus.utils.json_extractor import extract_json
from argus.analyzers.llm import stream_chat_completion

logger = logging.getLogger(__name__)


def _safe_join(separator, items):
    """Join items into a string, converting each to str defensively."""
    return separator.join(str(item) for item in items)

KNOWN_API_NAMES = {
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "VirtualFree", "VirtualQuery", "CreateThread", "CreateRemoteThread",
    "CreateProcess", "CreateProcessA", "CreateProcessW",
    "OpenProcess", "OpenThread", "OpenEvent",
    "WriteProcessMemory", "ReadProcessMemory",
    "GetModuleHandleA", "GetModuleHandleW",
    "GetProcAddress", "LoadLibraryA", "LoadLibraryW", "FreeLibrary",
    "GetLastError", "SetLastError",
    "GetCurrentProcess", "GetCurrentThread", "GetCurrentProcessId",
    "ExitProcess", "ExitThread", "TerminateProcess", "TerminateThread",
    "Sleep", "SleepEx", "GetTickCount", "QueryPerformanceCounter",
    "HeapAlloc", "HeapCreate", "HeapFree", "HeapDestroy", "GetProcessHeap",
    "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "CloseHandle",
    "GetSystemInfo", "IsProcessorFeaturePresent", "GetVersion",
    "FlushInstructionCache", "GetWindowsDirectory",
    "ShellExecuteA", "ShellExecuteW", "WinExec",
    "RegOpenKeyExA", "RegOpenKeyExW", "RegSetValueExA", "RegSetValueExW",
    "RegDeleteValueA", "RegDeleteValueW", "RegCreateKeyExA", "RegCreateKeyExW",
    "RegCloseKey", "RegQueryValueExA", "RegQueryValueExW",
    "GetAsyncKeyState", "SetWindowsHookExA", "SetWindowsHookExW",
    "GetKeyState", "MapVirtualKey",
    "InternetOpenA", "InternetOpenW", "InternetConnectA", "InternetConnectW",
    "HttpOpenRequestA", "HttpOpenRequestW", "HttpSendRequestA", "HttpSendRequestW",
    "InternetReadFile", "InternetCloseHandle",
    "URLDownloadToFileA", "URLDownloadToFileW",
    "WinHttpOpen", "WinHttpConnect", "WinHttpSendRequest",
    "CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt",
    "SetFileAttributesA", "SetFileAttributesW", "DeleteFileA", "DeleteFileW",
    "AdjustTokenPrivileges", "OpenProcessToken", "LookupPrivilegeValueA",
    "CreateServiceA", "CreateServiceW", "StartServiceA", "StartServiceW",
    "CoCreateInstance", "CoInitialize", "CoUninitialize",
    "GetDC", "BitBlt", "StretchBlt",
    "WSAStartup", "socket", "connect", "send", "recv", "bind", "listen",
    "CreateMutexA", "CreateMutexW", "OpenMutexA", "OpenMutexW",
    "GetComputerNameA", "GetComputerNameW", "GetUserNameA", "GetUserNameW",
    "FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW",
    "SHGetFolderPathA", "SHGetFolderPathW", "SHGetSpecialFolderPath",
    "MoveFileA", "MoveFileW", "CopyFileA", "CopyFileW",
    "CreateToolhelp32Snapshot", "Process32First", "Process32Next",
    "Module32First", "Module32Next",
    "NtCreateFile", "NtReadFile", "NtWriteFile", "RtlInitUnicodeString",
    "_beginthreadex", "CreateRemoteThreadEx",
}

KNOWN_DLL_NAMES = {
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll",
    "gdi32.dll", "ws2_32.dll", "wininet.dll", "winhttp.dll",
    "crypt32.dll", "bcrypt.dll", "shell32.dll", "ole32.dll",
    "oleaut32.dll", "msvcrt.dll", "msvcrtd.dll", "msvcp140.dll",
    "shlwapi.dll", "urlmon.dll", "netapi32.dll", "iphlpapi.dll",
    "psapi.dll", "dbghelp.dll", "version.dll", "wintrust.dll",
}

COMMON_XOR_KEYS = [
    0xDEADBEEF, 0x41414141, 0xCAFEBABE, 0x0BADF00D,
    0xBAADF00D, 0x12345678, 0xFFFFFFFF, 0x55555555,
    0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC, 0xDDDDDDDD,
    0xEEEEEEEE, 0x87654321, 0xA5A5A5A5, 0x5A5A5A5A,
]

HIGH_VALUE_APIS = [
    "VirtualAlloc", "VirtualProtect", "VirtualAllocEx",
    "WriteProcessMemory", "CreateRemoteThread", "CreateThread",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress",
    "CreateProcessA", "CreateProcessW", "ShellExecuteA",
    "InternetConnectA", "HttpSendRequestA", "WinHttpSendRequest",
    "URLDownloadToFileA", "GetAsyncKeyState", "SetWindowsHookExA",
    "RegSetValueExA", "RegCreateKeyExA", "RegOpenKeyExA",
    "CreateFileA", "CreateFileW", "ReadFile", "WriteFile",
    "CloseHandle", "GetModuleHandleA", "GetCurrentProcess",
    "AdjustTokenPrivileges", "OpenProcessToken",
    "CreateServiceA", "StartServiceA",
    "WSAStartup", "InternetOpenA", "InternetOpenW",
]

HIGH_VALUE_DLLS = [
    "kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll",
    "wininet.dll", "ws2_32.dll", "shell32.dll",
]

HIGH_VALUE_STRINGS = HIGH_VALUE_APIS + [d.replace(".dll", "") for d in HIGH_VALUE_DLLS]

PACKER_SIGNATURES = {
    "UPX": {
        "section_names": [{".upx0", ".upx1"}, {"UPX0", "UPX1"}, {".upx0", ".upx1", ".upx2"}],
        "ep_bytes": [b"\x60\xbe", b"\x60\x56", b"\x60\xe8\x00\x00\x00\x00", b"\x9c\x60\xe8"],
        "tool_test": "upx",
    },
    "Themida": {
        "section_names": [{".winlicense"}, {".themida"}],
        "ep_bytes": [b"\x9c\x60\xe8\x00\x00\x00\x00"],
        "section_chars": ["winlicense", "themida", "oreans"],
    },
    "VMProtect": {
        "section_names": [{".vmp0", ".vmp1"}, {".vmp0"}],
        "ep_bytes": [],
        "section_chars": ["vmp", "vmprotect"],
    },
    "ASPack": {
        "section_names": [{".aspack"}, {".adata"}],
        "ep_bytes": [b"\x60\xe8\x03\x00\x00\x00\xe9\xeb"],
        "section_chars": ["aspack", "adata"],
    },
    "PECompact": {
        "section_names": [{".pec"}, {".pec1"}],
        "ep_bytes": [b"\xb8\x00\x00\x00\x00\x50\x64\xff\x35"],
        "section_chars": ["pec", "pecompact"],
    },
    "MPRESS": {
        "section_names": [{".MPRESS1", ".MPRESS2"}, {".MPRESS1"}],
        "ep_bytes": [b"\x9c\x60\xe8\x00\x00\x00\x00\x5d"],
        "section_chars": ["mpress"],
    },
    "NSPack": {
        "section_names": [{".nsp0", ".nsp1"}, {".nsp0"}],
        "ep_bytes": [b"\x60\xe8\x00\x00\x00\x00\x5d\x81"],
        "section_chars": ["nsp", "nspack"],
    },
    "Enigma": {
        "section_names": [{".enigma1", ".enigma2"}, {".enigma1"}],
        "ep_bytes": [],
        "section_chars": ["enigma"],
    },
    "Obsidium": {
        "section_names": [],
        "ep_bytes": [],
        "section_chars": ["obsidium"],
    },
}


def analyze_packed_binary(sample_path, static_results, yara_results, dossier_path):
    upx_result = check_and_decompress_upx(sample_path)
    if upx_result and upx_result.get("decompressed"):
        return {
            "upx_decompressed": upx_result["decompressed_path"],
            "upx_result": upx_result,
            "xor_results": None,
            "packer_analysis": None,
            "needs_ghidra_rerun": True,
            "packer_type": "upx",
        }

    packer_sig = identify_packer(sample_path, static_results)

    xor_results = xor_brute_force(sample_path, static_results)

    packer_analysis = _offline_packer_analysis(xor_results, static_results, packer_sig)

    return {
        "upx_decompressed": None,
        "upx_result": None,
        "xor_results": xor_results,
        "packer_analysis": packer_analysis,
        "needs_ghidra_rerun": False,
        "packer_type": packer_sig.get("name", "other").lower() if packer_sig else "other",
    }


# ═══════════════════════════════════════════════════════════════
#  PACKER IDENTIFICATION (MULTI-VENDOR)
# ═══════════════════════════════════════════════════════════════

def identify_packer(exe_path, static_results):
    try:
        import pefile
    except ImportError:
        return None

    try:
        pe = pefile.PE(exe_path, fast_load=True)
    except Exception:
        return None

    section_names = set()
    for s in pe.sections:
        name = s.Name.decode("utf-8", errors="replace").strip("\x00").strip()
        if name:
            section_names.add(name.lower())

    ep_offset = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    try:
        ep_data = pe.get_data(ep_offset, 32)
    except Exception:
        ep_data = b""

    pe.close()

    for packer_name, sig in PACKER_SIGNATURES.items():
        if packer_name == "UPX":
            continue

        for pattern_set in sig.get("section_names", []):
            if isinstance(pattern_set, set):
                lowered = {n.lower() for n in pattern_set}
                if lowered.issubset(section_names):
                    return {"name": packer_name, "method": "section_names", "confidence": "High"}

        for stub in sig.get("ep_bytes", []):
            if ep_data.startswith(stub):
                return {"name": packer_name, "method": "ep_bytes", "confidence": "High"}

        for kw in sig.get("section_chars", []):
            if any(kw in sn for sn in section_names):
                return {"name": packer_name, "method": "section_keyword", "confidence": "Medium"}

    if _detect_api_hashing(static_results, pe=None):
        return {"name": "API Hashing", "method": "heuristic", "confidence": "Medium"}

    if _detect_custom_packer(static_results, section_names):
        return {"name": "Custom Packer", "method": "heuristic", "confidence": "Low"}

    return None


def _detect_api_hashing(static_results, pe=None):
    pe_data = static_results.get("binary_analysis") or static_results.get("pe_analysis", {})
    imports = pe_data.get("imports", {})
    total_imports = sum(len(apis) for apis in imports.values())
    sections = pe_data.get("sections", [])
    max_entropy = max((s.get("entropy", 0) for s in sections), default=0)

    if total_imports == 0 and len(sections) > 2:
        return True
    if total_imports <= 2 and max_entropy > 7.0:
        return True
    return False


def _detect_custom_packer(static_results, section_names):
    pe_data = static_results.get("binary_analysis") or static_results.get("pe_analysis", {})
    sections = pe_data.get("sections", [])
    imports = pe_data.get("imports", {})
    total_imports = sum(len(apis) for apis in imports.values())
    max_entropy = max((s.get("entropy", 0) for s in sections), default=0)

    if total_imports < 5 and max_entropy > 7.0 and len(sections) <= 4:
        return True
    high_ent = sum(1 for s in sections if s.get("entropy", 0) > 7.0)
    if high_ent >= 2 and total_imports < 10:
        return True
    return False


# ═══════════════════════════════════════════════════════════════
#  UPX DETECTION + DECOMPRESSION
# ═══════════════════════════════════════════════════════════════

def check_and_decompress_upx(exe_path):
    try:
        import pefile
    except ImportError:
        return None

    if not _is_upx_by_sections(exe_path):
        if not _is_upx_by_ep_bytes(exe_path):
            if not _is_upx_by_tool(exe_path):
                return None

    return _upx_decompress(exe_path)


def _is_upx_by_sections(exe_path):
    try:
        import pefile
    except ImportError:
        return False

    try:
        pe = pefile.PE(exe_path, fast_load=True)
    except Exception:
        return False

    upx_section_patterns = [
        {".upx0", ".upx1", ".upx2"},
        {"UPX0", "UPX1", "UPX2"},
        {".upx0", ".upx1"},
        {"UPX0", "UPX1"},
    ]

    section_names = set()
    for s in pe.sections:
        name = s.Name.decode("utf-8", errors="replace").strip("\x00").strip()
        if name:
            section_names.add(name)

    pe.close()

    for pattern in upx_section_patterns:
        if pattern.issubset(section_names):
            logger.info("UPX detected by section names: %s", pattern)
            return True

    return False


def _is_upx_by_ep_bytes(exe_path):
    try:
        import pefile
    except ImportError:
        return False

    try:
        pe = pefile.PE(exe_path, fast_load=True)
    except Exception:
        return False

    ep_offset = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    try:
        ep_data = pe.get_data(ep_offset, 32)
    except Exception:
        pe.close()
        return False

    pe.close()

    upx_stubs = [
        b"\x60\xbe",
        b"\x60\x56",
        b"\x60\xe8\x00\x00\x00\x00",
        b"\x9c\x60\xe8",
    ]

    for stub in upx_stubs:
        if ep_data.startswith(stub):
            logger.info("UPX detected by EP bytes: %s", stub.hex())
            return True

    return False


def _is_upx_by_tool(exe_path):
    upx_bin = _find_upx_binary()
    if not upx_bin:
        return False

    import subprocess
    try:
        result = subprocess.run(
            [upx_bin, "-t", exe_path],
            capture_output=True, text=True, timeout=10
        )
        if "not packed" in result.stdout.lower() or "not packed" in result.stderr.lower():
            return False
        if "tested ok" in result.stdout.lower() or "tested ok" in result.stderr.lower():
            logger.info("UPX detected by upx -t")
            return True
    except Exception:
        pass

    return False


def _find_upx_binary():
    for path in ["upx", "/usr/bin/upx", "/usr/local/bin/upx",
                 os.path.expanduser("~/bin/upx"),
                 os.path.expanduser("~/Downloads/upx")]:
        try:
            import subprocess
            result = subprocess.run([path, "-V"], capture_output=True, timeout=5)
            if result.returncode == 0:
                return path
        except Exception:
            continue
    return None


def _upx_decompress(exe_path):
    upx_bin = _find_upx_binary()
    if not upx_bin:
        logger.warning("UPX detected but upx binary not installed. Cannot decompress.")
        return _upx_result_no_decompress(exe_path)

    output_dir = os.path.dirname(exe_path)
    exe_name = os.path.basename(exe_path)
    decompressed_path = os.path.join(output_dir, f"{exe_name}_upx_decompressed.exe")

    if os.path.exists(decompressed_path) and os.path.getsize(decompressed_path) > 0:
        try:
            import pefile
            pe = pefile.PE(decompressed_path, fast_load=True)
            has_imports = bool(getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []))
            pe.close()
            if has_imports:
                logger.info("Using cached UPX decompressed file: %s", decompressed_path)
                return _build_upx_result(exe_path, decompressed_path, True)
        except Exception:
            pass

    import subprocess
    try:
        result = subprocess.run(
            [upx_bin, "-d", exe_path, "-o", decompressed_path],
            capture_output=True, text=True, timeout=30
        )

        if not os.path.exists(decompressed_path) or os.path.getsize(decompressed_path) == 0:
            logger.warning("UPX decompression produced no output")
            return _upx_result_no_decompress(exe_path)

        try:
            import pefile
            pe = pefile.PE(decompressed_path, fast_load=True)
            num_sections = len(pe.sections)
            has_imports = bool(getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []))
            pe.close()

            if num_sections < 2:
                logger.warning("UPX decompressed file has too few sections")
                return _upx_result_no_decompress(exe_path)

        except Exception:
            logger.warning("UPX decompressed file is not a valid PE")
            return _upx_result_no_decompress(exe_path)

        logger.info("UPX decompression succeeded: %s", decompressed_path)
        return _build_upx_result(exe_path, decompressed_path, True)

    except subprocess.TimeoutExpired:
        logger.warning("UPX decompression timed out")
        return _upx_result_no_decompress(exe_path)
    except Exception as e:
        logger.warning("UPX decompression failed: %s", e)
        return _upx_result_no_decompress(exe_path)


def _build_upx_result(exe_path, decompressed_path, success):
    orig_size = os.path.getsize(exe_path) if os.path.exists(exe_path) else 0
    decomp_size = os.path.getsize(decompressed_path) if os.path.exists(decompressed_path) else 0

    sections_before = []
    sections_after = []
    imports_before = 0
    imports_after = 0
    dlls_before = 0
    dlls_after = 0
    entropy_before = []
    entropy_after = []
    section_details_before = []
    section_details_after = []

    try:
        import pefile
        pe = pefile.PE(exe_path, fast_load=True)
        for s in pe.sections:
            name = s.Name.decode("utf-8", errors="replace").strip("\x00")
            ent = s.get_entropy()
            sections_before.append(name)
            entropy_before.append(ent)
            section_details_before.append({"name": name, "entropy": round(ent, 2), "size": s.SizeOfRawData})
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            dlls_before = len(pe.DIRECTORY_ENTRY_IMPORT)
            imports_before = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)
        pe.close()
    except Exception:
        pass

    try:
        import pefile
        pe = pefile.PE(decompressed_path, fast_load=True)
        for s in pe.sections:
            name = s.Name.decode("utf-8", errors="replace").strip("\x00")
            ent = s.get_entropy()
            sections_after.append(name)
            entropy_after.append(ent)
            section_details_after.append({"name": name, "entropy": round(ent, 2), "size": s.SizeOfRawData})
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            dlls_after = len(pe.DIRECTORY_ENTRY_IMPORT)
            imports_after = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)
        pe.close()
    except Exception:
        pass

    size_change = decomp_size - orig_size
    size_ratio = decomp_size / orig_size if orig_size > 0 else 0

    summary = ""
    if success:
        parts = [f"UPX decompressed: {len(sections_before)} sections → {len(sections_after)} sections"]
        if imports_before == 0 and imports_after > 0:
            parts.append(f"0 imports → {imports_after} imports from {dlls_after} DLLs revealed")
        elif imports_after > imports_before:
            parts.append(f"{imports_before} imports → {imports_after} imports revealed")
        if size_ratio > 1:
            parts.append(f"size {orig_size} → {decomp_size} ({size_ratio:.1f}x)")
        if len(sections_after) > len(sections_before):
            parts.append(f"section names: {_safe_join(', ', sections_before)} → {_safe_join(', ', sections_after)}")
        summary = ". ".join(parts)

    return {
        "is_upx": True,
        "decompressed": success,
        "original_path": exe_path,
        "decompressed_path": decompressed_path if success else None,
        "original_size": orig_size,
        "decompressed_size": decomp_size,
        "size_change": size_change,
        "size_ratio": round(size_ratio, 2),
        "sections_before": sections_before,
        "sections_after": sections_after,
        "section_details_before": section_details_before,
        "section_details_after": section_details_after,
        "imports_before": imports_before,
        "imports_after": imports_after,
        "dlls_before": dlls_before,
        "dlls_after": dlls_after,
        "entropy_before_avg": round(sum(entropy_before) / len(entropy_before), 2) if entropy_before else 0,
        "entropy_after_avg": round(sum(entropy_after) / len(entropy_after), 2) if entropy_after else 0,
        "method": "upx -d (static decompression)",
        "summary": summary,
    }


def _upx_result_no_decompress(exe_path):
    return {
        "is_upx": True,
        "decompressed": False,
        "original_path": exe_path,
        "decompressed_path": None,
        "original_size": os.path.getsize(exe_path) if os.path.exists(exe_path) else 0,
        "decompressed_size": 0,
        "method": "upx -d (not available — upx binary not installed or decompression failed)",
    }


# ═══════════════════════════════════════════════════════════════
#  XOR BRUTE-FORCE STRING DECRYPTION (OPTIMIZED)
# ═══════════════════════════════════════════════════════════════

_ENTROPY_CACHE = {}

def _shannon_entropy(data):
    if not data:
        return 0.0
    key = id(data) if len(data) < 1024 else hash(data[:256])
    if key in _ENTROPY_CACHE:
        return _ENTROPY_CACHE[key]
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    ent = 0.0
    for f in freq:
        if f > 0:
            p = f / length
            ent -= p * math.log2(p)
    if len(_ENTROPY_CACHE) > 1000:
        _ENTROPY_CACHE.clear()
    _ENTROPY_CACHE[key] = ent
    return ent


def xor_brute_force(exe_path, static_results=None, cancel_event=None):
    start_time = time.time()

    try:
        import pefile
    except ImportError:
        return _empty_xor_result("pefile not installed")

    try:
        pe = pefile.PE(exe_path)
    except Exception as e:
        return _empty_xor_result(f"Cannot parse PE: {e}")

    all_results = []
    keys_with_hits = set()

    for section in pe.sections:
        if cancel_event and cancel_event.is_set():
            logger.info("XOR brute-force cancelled by user")
            break

        data = section.get_data()
        section_name = section.Name.decode("utf-8", errors="replace").strip("\x00")
        if not data or len(data) < 4:
            continue

        section_entropy = _shannon_entropy(data[:8192])
        if section_entropy < 4.5:
            continue

        chunk = data[:512 * 1024]

        reverse_key = _reverse_xor_find_keys(chunk)
        if reverse_key is not None:
            logger.info("API-dictionary reverse XOR found key 0x%02x for section %s", reverse_key, section_name)
            decrypted = bytes(b ^ reverse_key for b in chunk)
            strings = _extract_ascii(decrypted, min_len=5)
            for s in strings:
                classified = _classify_string(s)
                if classified["value"] >= 1:
                    all_results.append({
                        "string": s,
                        "type": classified["type"],
                        "section": section_name,
                        "method": f"xor_0x{reverse_key:02x}",
                        "confidence": "high",
                    })
            keys_with_hits.add(reverse_key)

            high_value_count = sum(1 for r in all_results if r.get("confidence") == "high" and r.get("section") == section_name)
            if high_value_count >= 10:
                logger.info("Section %s: reverse_xor found %d high-value strings, skipping remaining methods", section_name, high_value_count)
                continue

        xor_viable = _check_xor_viability(chunk, section_entropy)

        if not xor_viable:
            logger.info("Section %s: encryption is not simple XOR (entropy stable), skipping brute-force", section_name)
            continue

        logger.info("Section %s: XOR viable, running entropy-guided brute-force", section_name)

        for key in range(1, 256):
            if key % 32 == 0 and cancel_event and cancel_event.is_set():
                logger.info("XOR brute-force cancelled by user at key %d", key)
                break
            if key in keys_with_hits:
                continue

            sample_dec = bytes(b ^ key for b in chunk[:8192])
            dec_entropy = _shannon_entropy(sample_dec[:4096])
            entropy_drop = section_entropy - dec_entropy

            if entropy_drop < 0.5:
                continue

            strings = _extract_ascii(sample_dec, min_len=5)
            high_value = [s for s in strings if _classify_string(s)["value"] >= 2]
            if not high_value:
                continue

            keys_with_hits.add(key)
            full_decrypted = bytes(b ^ key for b in chunk)
            full_strings = _extract_ascii(full_decrypted, min_len=5)
            for s in full_strings:
                classified = _classify_string(s)
                if classified["value"] >= 1:
                    all_results.append({
                        "string": s,
                        "type": classified["type"],
                        "section": section_name,
                        "method": f"xor_0x{key:02x}",
                        "confidence": "high" if entropy_drop >= 1.5 else "medium",
                    })

        for key in COMMON_XOR_KEYS:
            if cancel_event and cancel_event.is_set():
                break
            sample_dec = _xor_multi(chunk[:8192], key)
            dec_entropy = _shannon_entropy(sample_dec[:4096])
            entropy_drop = section_entropy - dec_entropy

            if entropy_drop < 0.5:
                continue

            strings = _extract_ascii(sample_dec, min_len=5)
            high_value = [s for s in strings if _classify_string(s)["value"] >= 2]
            if not high_value:
                continue

            full_decrypted = _xor_multi(chunk, key)
            full_strings = _extract_ascii(full_decrypted, min_len=5)
            for s in full_strings:
                classified = _classify_string(s)
                if classified["value"] >= 1:
                    all_results.append({
                        "string": s,
                        "type": classified["type"],
                        "section": section_name,
                        "method": f"xor_{key:#010x}",
                        "confidence": "high" if entropy_drop >= 2.0 else "medium",
                    })

    pe.close()

    elapsed = time.time() - start_time
    return _deduplicate_and_rank(all_results, elapsed)


def _check_xor_viability(data, original_entropy):
    if original_entropy < 5.0:
        return True
    if original_entropy > 7.5:
        return True

    sample_keys = [0x00, 0x37, 0x55, 0x78, 0x99, 0xAA, 0xCC, 0xFF]
    drops = []
    for key in sample_keys:
        dec = bytes(b ^ key for b in data[:4096])
        dec_ent = _shannon_entropy(dec)
        drops.append(original_entropy - dec_ent)

    max_drop = max(drops)
    avg_drop = sum(drops) / len(drops)

    if max_drop >= 1.0:
        return True
    if avg_drop >= 0.3:
        return True

    return False


def _reverse_xor_find_keys(data):
    sample = data[:8192] if len(data) > 8192 else data
    for target in HIGH_VALUE_STRINGS:
        target_bytes = target.encode("ascii")
        if len(target_bytes) < 4:
            continue
        for offset in range(len(sample) - len(target_bytes)):
            candidate_key = sample[offset] ^ target_bytes[0]
            match = True
            for i in range(1, len(target_bytes)):
                if (sample[offset + i] ^ target_bytes[i]) != candidate_key:
                    match = False
                    break
            if match:
                return candidate_key

            candidate_key_w = sample[offset] ^ target_bytes[0]
            candidate_key_w2 = sample[offset + 1] ^ 0x00 if offset + 1 < len(sample) else -1
            if candidate_key_w2 == candidate_key:
                wide_match = True
                for i in range(len(target_bytes)):
                    w_offset = offset + (i * 2)
                    if w_offset >= len(sample):
                        wide_match = False
                        break
                    if (sample[w_offset] ^ target_bytes[i]) != candidate_key:
                        wide_match = False
                        break
                    if w_offset + 1 < len(sample) and (sample[w_offset + 1] ^ 0x00) != candidate_key:
                        wide_match = False
                        break
                if wide_match:
                    return candidate_key

    return None


def _extract_ascii(data, min_len=4):
    strings = []
    current = []
    for b in data:
        if 0x20 <= b <= 0x7E:
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                strings.append("".join(current))
            current = []
    if len(current) >= min_len:
        strings.append("".join(current))
    return strings


def _classify_string(s):
    s_lower = s.lower().strip()

    if s_lower in KNOWN_API_NAMES:
        return {"type": "api", "value": 5}
    if s_lower in KNOWN_DLL_NAMES:
        return {"type": "dll", "value": 5}
    if re.match(r'https?://[a-z0-9]', s_lower):
        return {"type": "url", "value": 5}
    if re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', s) and not s.startswith("0."):
        parts = s.split(".")
        if all(0 <= int(p) <= 255 for p in parts):
            return {"type": "ip", "value": 5}
    if re.search(r'(currentversion\\run|runonce|winlogon|software\\\\microsoft)', s_lower):
        return {"type": "registry", "value": 4}
    if re.search(r'\.(exe|dll|bat|ps1|vbs|js|sys|ocx)$', s_lower) and len(s) < 60:
        return {"type": "executable", "value": 3}
    if re.search(r'(virtual|process|thread|memory|inject|hook|keylog|beacon|shell|cmd\.exe|powershell|encrypt|decrypt|download|upload|connect|socket|spawn|execute)', s_lower):
        if len(s) >= 5:
            return {"type": "suspicious", "value": 3}
    if len(s) >= 10 and re.match(r'^[A-Za-z_][A-Za-z0-9_]+$', s):
        if not re.match(r'^[a-z]{1,5}$', s_lower):
            return {"type": "string", "value": 1}
    elif len(s) >= 12:
        return {"type": "string", "value": 1}
    return {"type": "junk", "value": 0}


def _xor_multi(data, key):
    key_bytes = struct.pack("<I", key)
    result = bytearray(len(data))
    for i in range(len(data)):
        result[i] = data[i] ^ key_bytes[i % 4]
    return bytes(result)


def _rol(byte, count):
    count = count % 8
    return ((byte << count) | (byte >> (8 - count))) & 0xFF


def _deduplicate_and_rank(results, elapsed):
    seen = {}
    for r in results:
        key = r["string"].lower().strip()
        if not key:
            continue
        existing = seen.get(key)
        if existing is None:
            seen[key] = r
        else:
            new_val = _classify_string(r["string"])["value"]
            old_val = _classify_string(existing["string"])["value"]
            if new_val > old_val:
                seen[key] = r
            elif new_val == old_val and r.get("confidence") == "high":
                seen[key] = r

    ranked = sorted(seen.values(), key=lambda x: (
        _classify_string(x["string"])["value"],
        1 if x.get("confidence") == "high" else 0
    ), reverse=True)

    high_value = [r for r in ranked if _classify_string(r["string"])["value"] >= 3]
    medium_value = [r for r in ranked if _classify_string(r["string"])["value"] == 2]
    low_value = [r for r in ranked if _classify_string(r["string"])["value"] == 1]

    capped = high_value[:200] + medium_value[:50] + low_value[:50]

    apis = [r["string"] for r in capped if r["type"] == "api"]
    dlls = [r["string"] for r in capped if r["type"] == "dll"]
    urls = [r["string"] for r in capped if r["type"] == "url"]
    ips = [r["string"] for r in capped if r["type"] == "ip"]
    registry = [r["string"] for r in capped if r["type"] == "registry"]
    executables = [r["string"] for r in capped if r["type"] == "executable"]
    suspicious = [r["string"] for r in capped if r["type"] == "suspicious"]

    return {
        "total_decrypted": len(capped),
        "total_raw": len(results),
        "apis_found": apis[:50],
        "dlls_found": dlls[:20],
        "urls_found": urls[:20],
        "ips_found": ips[:20],
        "registry_found": registry[:20],
        "executables_found": executables[:20],
        "suspicious_found": suspicious[:20],
        "all_strings": capped[:100],
        "methods_tried": ["reverse_xor", "entropy_guided_xor", "xor_multi"],
        "scan_time_seconds": round(elapsed, 2),
    }


def _empty_xor_result(reason):
    return {
        "total_decrypted": 0,
        "total_raw": 0,
        "apis_found": [],
        "dlls_found": [],
        "urls_found": [],
        "ips_found": [],
        "registry_found": [],
        "executables_found": [],
        "suspicious_found": [],
        "all_strings": [],
        "methods_tried": [],
        "scan_time_seconds": 0,
        "error": reason,
    }


# ═══════════════════════════════════════════════════════════════
#  LLM PACKER CODE ANALYSIS SKILL
# ═══════════════════════════════════════════════════════════════

PACKER_ANALYSIS_SYSTEM_PROMPT = """You are a malware reverse engineer specializing in packer identification and code obfuscation analysis. You analyze packed/obfuscated binaries using static analysis data.

You must respond with valid JSON only. No markdown, no explanations outside JSON."""

PACKER_ANALYSIS_PROMPT_TEMPLATE = """Analyze the following PACKED binary data and identify the packer technique, infer hidden behavior, and assess what remains unknown.

=== PACKED BINARY FEATURES ===
File: {file_name}
Architecture: {architecture}
Sections: {section_info}
Import table: {import_count} DLLs, {api_count} APIs
Entry point: {entry_point}
Max entropy: {max_entropy}
Has exports: {has_exports}
Has resources: {has_resources}
Has TLS: {has_tls}

=== PACKER SIGNATURE DETECTION ===
{packer_signature}

=== DECOMPILED READABLE FUNCTIONS (from Ghidra) ===
{readable_functions}

=== XOR DECRYPTED STRINGS ===
APIs found: {xor_apis}
DLLs found: {xor_dlls}
URLs found: {xor_urls}
IPs found: {xor_ips}
Registry: {xor_registry}
Executables: {xor_executables}
Suspicious: {xor_suspicious}

=== YARA MATCHES ===
{yara_matches}

=== STATIC INDICATORS ===
{static_indicators}

Respond with JSON matching this schema:
{{
  "packer_identified": "string - packer name or Unknown",
  "packer_type": "api_hashing|compression|virtualization|mutation|hybrid|unknown",
  "confidence": "High|Medium|Low",
  "evidence": ["list of features that led to this identification"],
  "mechanism_explanation": "string - how the packer/obfuscation works",
  "inferred_apis": ["list of Windows APIs the malware likely uses at runtime"],
  "inferred_capabilities": ["list of malicious capabilities the malware likely has"],
  "c2_indicators": ["C2 communication hints if detected"],
  "what_is_visible": "string - what static analysis CAN see",
  "what_is_hidden": "string - what static analysis CANNOT see",
  "recommended_approach": "string - how to get full analysis"
}}"""


def llm_packer_analysis(dossier_path, xor_results, static_results, yara_results, packer_sig=None):
    api_key = LLM_API_KEY
    if not api_key:
        return _offline_packer_analysis(xor_results, static_results, packer_sig)

    input_data = _prepare_packer_input(dossier_path, xor_results, static_results, yara_results, packer_sig)
    prompt = PACKER_ANALYSIS_PROMPT_TEMPLATE.format(**input_data)

    try:
        from openai import OpenAI
    except ImportError:
        return _offline_packer_analysis(xor_results, static_results, packer_sig)

    client = __import__("openai").OpenAI(
        api_key=api_key, base_url=LLM_BASE_URL,
        http_client=httpx.Client(verify=LLM_VERIFY_SSL, timeout=300),
        max_retries=1,
    )

    try:
        content, reasoning = stream_chat_completion(
            client,
            LLM_MODEL,
            [
                {"role": "system", "content": PACKER_ANALYSIS_SYSTEM_PROMPT},
                {"role": "user", "content": prompt[:LLM_MAX_CHARS]}
            ],
            temperature=0,
            max_tokens=4096,
        )

        raw = content if content else None
        if raw is None:
            if reasoning:
                raw = reasoning
            else:
                return _offline_packer_analysis(xor_results, static_results, packer_sig)
        raw = raw.strip()

        analysis, parse_error = extract_json(raw)
        if analysis is None:
            logger.warning("LLM packer analysis JSON extraction failed: %s", parse_error)
            return _offline_packer_analysis(xor_results, static_results, packer_sig)

        analysis["model"] = LLM_MODEL
        analysis["source"] = "llm"
        if packer_sig:
            analysis["signature_match"] = packer_sig
        return analysis

    except Exception as e:
        logger.warning("LLM packer analysis failed: %s", e)
        return _offline_packer_analysis(xor_results, static_results, packer_sig)


def _prepare_packer_input(dossier_path, xor_results, static_results, yara_results, packer_sig=None):
    pe = static_results.get("binary_analysis") or static_results.get("pe_analysis", {})
    imports = pe.get("imports", {})
    sections = pe.get("sections", [])
    total_imports = sum(len(apis) for apis in imports.values())

    section_info = "; ".join(
        f"{s.get('name', '?')}(ent={s.get('entropy', 0):.1f})"
        for s in sections
    )

    packer_sig_str = "No packer signature detected"
    if packer_sig:
        packer_sig_str = f"Detected: {packer_sig['name']} (method: {packer_sig['method']}, confidence: {packer_sig['confidence']})"

    readable_functions = "No readable functions"
    if dossier_path and os.path.exists(dossier_path):
        with open(dossier_path, 'r') as f:
            dossier_text = f.read()

        functions = re.findall(
            r'// --- Function: (.+?) ---\n(.*?)(?=\n// --- Function:|$)',
            dossier_text, re.DOTALL
        )

        readable_parts = []
        for name, code in functions:
            if "PACKED/VIRTUALIZED STUB" not in code:
                readable_parts.append(f"Function: {name}\n{code[:600]}")
            if len(readable_parts) >= 15:
                break

        if readable_parts:
            readable_functions = "\n---\n".join(readable_parts)

    xor = xor_results or {}
    yara_matches_str = "No YARA matches"
    if yara_results and yara_results.get("matches"):
        parts = []
        for m in yara_results["matches"][:5]:
            parts.append(f"{m['rule']} (tags: {m.get('tags', [])})")
        yara_matches_str = "; ".join(parts)

    indicators = static_results.get("indicators", [])
    indicators_str = "; ".join(f"[{i.get('severity', '?')}] {i.get('detail', '')}" for i in indicators[:10]) or "None"

    return {
        "file_name": static_results.get("file_name", "unknown"),
        "architecture": "x86-64" if pe.get("is_64bit") else "x86",
        "section_info": section_info,
        "import_count": len(imports),
        "api_count": total_imports,
        "entry_point": pe.get("entry_point", "0x0") if isinstance(pe.get("entry_point"), str) else hex(pe.get("entry_point", 0)),
        "max_entropy": max((s.get("entropy", 0) for s in sections), default=0),
        "has_exports": bool(pe.get("binary_type") and pe.get("binary_type") != "unknown") and bool(pe.get("exports", {})),
        "has_resources": bool(pe.get("resources", [])),
        "has_tls": bool(pe.get("tls", None)),
        "packer_signature": packer_sig_str,
        "readable_functions": readable_functions,
        "xor_apis": _safe_join(", ", xor.get("apis_found", [])[:20]) or "None",
        "xor_dlls": _safe_join(", ", xor.get("dlls_found", [])[:10]) or "None",
        "xor_urls": _safe_join(", ", xor.get("urls_found", [])[:10]) or "None",
        "xor_ips": _safe_join(", ", xor.get("ips_found", [])[:10]) or "None",
        "xor_registry": _safe_join(", ", xor.get("registry_found", [])[:10]) or "None",
        "xor_executables": _safe_join(", ", xor.get("executables_found", [])[:10]) or "None",
        "xor_suspicious": _safe_join(", ", xor.get("suspicious_found", [])[:10]) or "None",
        "yara_matches": yara_matches_str,
        "static_indicators": indicators_str,
    }


def _offline_packer_analysis(xor_results, static_results, packer_sig=None):
    pe = static_results.get("binary_analysis") or static_results.get("pe_analysis", {})
    imports = pe.get("imports", {})
    total_imports = sum(len(apis) for apis in imports.values())
    sections = pe.get("sections", [])
    entropy = max((s.get("entropy", 0) for s in sections), default=0)
    xor = xor_results or {}

    packer_type = "unknown"
    evidence = []
    inferred_apis = xor.get("apis_found", [])
    inferred_capabilities = []

    if packer_sig:
        evidence.append(f"Signature match: {packer_sig['name']} ({packer_sig['method']})")
        if packer_sig["name"] == "API Hashing":
            packer_type = "api_hashing"
        elif packer_sig["name"] in ("Themida", "VMProtect"):
            packer_type = "virtualization"
        elif packer_sig["name"] in ("UPX", "ASPack", "PECompact", "MPRESS", "NSPack"):
            packer_type = "compression"
        elif packer_sig["name"] == "Custom Packer":
            packer_type = "hybrid"

    if total_imports == 0 and len(sections) > 0 and not packer_sig:
        packer_type = "api_hashing"
        evidence.append("0 imports in PE header — APIs resolved at runtime")
    elif total_imports < 5 and entropy > 7.0 and not packer_sig:
        packer_type = "compression"
        evidence.append(f"Only {total_imports} imports with high entropy ({entropy:.1f})")
    elif entropy > 7.5 and not packer_sig:
        packer_type = "virtualization"
        evidence.append(f"Very high entropy ({entropy:.1f}) suggests code virtualization")

    upx_names = [".upx0", ".upx1", ".upx2", "UPX0", "UPX1", "UPX2"]
    section_names = [s.get("name", "").strip() for s in sections]
    if any(n in upx_names for n in section_names):
        packer_type = "compression"
        evidence.append("UPX section names detected")

    xor_apis = xor.get("apis_found", [])
    if "VirtualAlloc" in xor_apis and "VirtualProtect" in xor_apis:
        inferred_capabilities.append("Process injection (VirtualAlloc + VirtualProtect)")
    if any("Internet" in a or "Http" in a or "WinHttp" in a for a in xor_apis):
        inferred_capabilities.append("Network/C2 communication")
    if "GetAsyncKeyState" in xor_apis or "SetWindowsHookEx" in xor_apis:
        inferred_capabilities.append("Keylogging")
    if xor.get("urls_found"):
        inferred_capabilities.append("C2 beaconing (URLs found in encrypted strings)")
    if xor.get("ips_found"):
        inferred_capabilities.append("Network communication (IPs found in encrypted strings)")
    if "LoadLibrary" in xor_apis and "GetProcAddress" in xor_apis:
        inferred_capabilities.append("Dynamic API resolution (anti-analysis)")

    c2_indicators = []
    if xor.get("urls_found"):
        c2_indicators.extend([f"URL: {u}" for u in xor["urls_found"][:5]])
    if xor.get("ips_found"):
        c2_indicators.extend([f"IP: {i}" for i in xor["ips_found"][:5]])
    for s in xor.get("suspicious_found", []):
        if any(kw in s.lower() for kw in ["beacon", "post", "user-agent", "connect", "c2"]):
            c2_indicators.append(s)

    packer_name = packer_sig["name"] if packer_sig else "Unknown (offline analysis)"
    confidence = packer_sig.get("confidence", "Low") if packer_sig else "Low"

    return {
        "packer_identified": packer_name,
        "packer_type": packer_type,
        "confidence": confidence,
        "evidence": evidence[:10],
        "mechanism_explanation": f"Packer type inferred as {packer_type} based on {'signature + ' if packer_sig else ''}static heuristics. Full analysis requires LLM or dynamic analysis.",
        "inferred_apis": inferred_apis[:20],
        "inferred_capabilities": inferred_capabilities[:10],
        "c2_indicators": c2_indicators[:10],
        "what_is_visible": "PE structure, section entropy, any decrypted strings from XOR brute-force",
        "what_is_hidden": "True import table, original code logic, full API call mapping, C2 protocol details",
        "recommended_approach": "Set LLM API key for intelligent packer analysis, or perform dynamic analysis in a sandbox",
        "source": "offline",
        "model": None,
    }
