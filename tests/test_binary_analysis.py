import os
import struct
import tempfile
from pathlib import Path

import pytest

from argus.analyzers.static import (
    detect_file_type,
    analyze_pe,
    analyze_elf,
    analyze_macho,
    run_static_analysis,
)
from argus.config import API_TTP_MAP, API_TTP_ENTRIES, MALICIOUS_BEHAVIOR_PATTERNS


# ─── Fixtures ───

PE_SAMPLE = "/home/ubuntu/caution-malware/chayanika/malware/repo_samples_1L/ee04eafa85294f5a54eaef88b51c73e5"
ELF_SAMPLE = "/bin/ls"


@pytest.fixture
def macho_sample(tmp_path):
    header = struct.pack("<IIIIIII", 0xFEEDFACF, 0x01000007, 0x03, 2, 0, 0, 0)
    header += struct.pack("<I", 0)
    p = tmp_path / "test.macho"
    p.write_bytes(header)
    return str(p)


# ─── detect_file_type ───

class TestDetectFileType:

    def test_detect_pe(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        result = detect_file_type(PE_SAMPLE)
        assert result["file_type"] == "PE"

    def test_detect_elf(self):
        result = detect_file_type(ELF_SAMPLE)
        assert result["file_type"] == "ELF"

    def test_detect_macho_be_32(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\xfe\xed\xfa\xce" + b"\x00" * 100)
            path = f.name
        try:
            result = detect_file_type(path)
            assert result["file_type"] == "Mach-O"
        finally:
            os.unlink(path)

    def test_detect_macho_be_64(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\xfe\xed\xfa\xcf" + b"\x00" * 100)
            path = f.name
        try:
            result = detect_file_type(path)
            assert result["file_type"] == "Mach-O"
        finally:
            os.unlink(path)

    def test_detect_macho_le_64(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\xcf\xfa\xed\xfe" + b"\x00" * 100)
            path = f.name
        try:
            result = detect_file_type(path)
            assert result["file_type"] == "Mach-O"
        finally:
            os.unlink(path)

    def test_detect_macho_le_32(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"\xce\xfa\xed\xfe" + b"\x00" * 100)
            path = f.name
        try:
            result = detect_file_type(path)
            assert result["file_type"] == "Mach-O"
        finally:
            os.unlink(path)

    def test_detect_unknown(self):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"NOTABINARY" + b"\x00" * 100)
            path = f.name
        try:
            result = detect_file_type(path)
            assert result["file_type"] == "unknown"
        finally:
            os.unlink(path)


# ─── analyze_elf ───

class TestAnalyzeElf:

    def test_returns_binary_type(self):
        result = analyze_elf(ELF_SAMPLE)
        assert result["binary_type"] == "ELF"
        assert "is_pe" not in result

    def test_has_sections(self):
        result = analyze_elf(ELF_SAMPLE)
        assert len(result["sections"]) > 0
        for sec in result["sections"]:
            assert "name" in sec
            assert "entropy" in sec
            assert "suspicious" in sec

    def test_has_imports(self):
        result = analyze_elf(ELF_SAMPLE)
        assert len(result["imports"]) > 0
        total = sum(len(v) for v in result["imports"].values())
        assert total > 0

    def test_has_libraries(self):
        result = analyze_elf(ELF_SAMPLE)
        assert "libc" in " ".join(result["libraries"])

    def test_mapped_ttps(self):
        result = analyze_elf(ELF_SAMPLE)
        assert len(result["mapped_ttps_from_imports"]) > 0

    def test_suspicious_imports(self):
        result = analyze_elf(ELF_SAMPLE)
        assert len(result["suspicious_imports"]) > 0

    def test_stripped_flag(self):
        result = analyze_elf(ELF_SAMPLE)
        assert "is_stripped" in result

    def test_no_digital_signature(self):
        result = analyze_elf(ELF_SAMPLE)
        assert result["has_digital_signature"] is False

    def test_error_handling(self, tmp_path):
        p = tmp_path / "not_elf.bin"
        p.write_bytes(b"NOTELF")
        result = analyze_elf(str(p))
        assert "error" in result
        assert result["binary_type"] == "ELF"


# ─── analyze_macho ───

class TestAnalyzeMacho:

    def test_returns_binary_type(self, macho_sample):
        result = analyze_macho(macho_sample)
        assert result["binary_type"] == "Mach-O"
        assert "is_pe" not in result

    def test_has_machine(self, macho_sample):
        result = analyze_macho(macho_sample)
        assert "machine" in result

    def test_no_code_signature(self, macho_sample):
        result = analyze_macho(macho_sample)
        assert result["has_code_signature"] is False

    def test_empty_imports(self, macho_sample):
        result = analyze_macho(macho_sample)
        assert result["imports"] == {}

    def test_error_handling(self, tmp_path):
        p = tmp_path / "not_macho.bin"
        p.write_bytes(b"NOTMACHO")
        result = analyze_macho(str(p))
        assert "error" in result
        assert result["binary_type"] == "Mach-O"


# ─── analyze_pe (backward compat) ───

class TestAnalyzePE:

    def test_returns_binary_type(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        result = analyze_pe(PE_SAMPLE)
        assert result["binary_type"] == "PE"
        assert "is_pe" not in result

    def test_has_sections(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        result = analyze_pe(PE_SAMPLE)
        assert len(result["sections"]) > 0

    def test_has_imports(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        result = analyze_pe(PE_SAMPLE)
        assert len(result["imports"]) > 0

    def test_mapped_ttps(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        result = analyze_pe(PE_SAMPLE)
        assert len(result["mapped_ttps_from_imports"]) > 0


# ─── run_static_analysis integration ───

class TestRunStaticAnalysis:

    def test_elf_full_pipeline(self):
        results = run_static_analysis(ELF_SAMPLE)
        assert results["file_type"]["file_type"] == "ELF"
        assert results["binary_analysis"]["binary_type"] == "ELF"
        assert results["pe_analysis"] == results["binary_analysis"]
        assert len(results["indicators"]) > 0

    def test_pe_full_pipeline(self):
        if not os.path.exists(PE_SAMPLE):
            pytest.skip("PE sample not available")
        results = run_static_analysis(PE_SAMPLE)
        assert results["file_type"]["file_type"] == "PE"
        assert results["binary_analysis"]["binary_type"] == "PE"
        assert results["pe_analysis"] == results["binary_analysis"]

    def test_pe_analysis_alias(self):
        results = run_static_analysis(ELF_SAMPLE)
        assert results["pe_analysis"] is results["binary_analysis"]

    def test_indicators_generated(self):
        results = run_static_analysis(ELF_SAMPLE)
        assert isinstance(results["indicators"], list)


# ─── Config: POSIX API mappings ───

class TestPOSIXAPIConfig:

    def test_api_ttp_map_has_posix_apis(self):
        posix_apis = [
            "ptrace", "dlopen", "dlsym", "execve", "system",
            "fork", "vfork", "posix_spawn", "unlink", "rename",
            "getspnam", "setuid", "uname", "getpid", "getifaddrs",
            "usleep", "pipe", "shmget", "init_module", "kill",
            "prctl", "symlink", "getgrnam",
        ]
        for api in posix_apis:
            assert api in API_TTP_MAP, f"{api} missing from API_TTP_MAP"

    def test_api_ttp_map_has_macos_apis(self):
        macos_apis = [
            "task_for_pid", "mach_msg", "vm_allocate", "vm_write",
            "vm_protect", "CGEventTapCreate", "CGEventTapEnable",
            "IORegistryEntryCreateCFProperty",
        ]
        for api in macos_apis:
            assert api in API_TTP_MAP, f"{api} missing from API_TTP_MAP"

    def test_api_ttp_entries_has_42_new_entries(self):
        ids = {e["id"] for e in API_TTP_ENTRIES}
        for i in range(45, 87):
            assert i in ids, f"Entry ID {i} missing from API_TTP_ENTRIES"

    def test_fork_maps_to_t1106(self):
        assert API_TTP_MAP["fork"] == "T1106"
        assert API_TTP_MAP["vfork"] == "T1106"

    def test_dlopen_maps_to_t1129(self):
        assert API_TTP_MAP["dlopen"] == "T1129"

    def test_ptrace_maps_to_t1055(self):
        assert API_TTP_MAP["ptrace"] == "T1055"

    def test_getspnam_maps_to_t1003_008(self):
        assert API_TTP_MAP["getspnam"] == "T1003.008"

    def test_getifaddrs_maps_to_t1016(self):
        assert API_TTP_MAP["getifaddrs"] == "T1016"

    def test_rename_maps_to_t1486(self):
        assert API_TTP_MAP["rename"] == "T1486"

    def test_posix_behavioral_patterns(self):
        expected = [
            "LinuxProcessInjection",
            "LinuxCredentialDumping",
            "LinuxRootkitLKM",
            "LinuxPrivilegeEscalation",
            "MacOSKeylogging",
            "MacOSProcessInjection",
            "LinuxAntiForensics",
            "SharedLibraryLoading",
        ]
        for name in expected:
            assert name in MALICIOUS_BEHAVIOR_PATTERNS, f"{name} missing"
            pattern = MALICIOUS_BEHAVIOR_PATTERNS[name]
            assert "apis" in pattern
            assert "min_matches" in pattern
            assert len(pattern["apis"]) > 0
