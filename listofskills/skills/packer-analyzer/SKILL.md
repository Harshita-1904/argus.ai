---
name: packer-analyzer
description: Use when analyzing packed, obfuscated, or compressed PE binaries, when the user mentions UPX, XOR encryption, packing, API hashing, string decryption, obfuscation, Themida, VMProtect, ASPack, or packer identification. Covers multi-vendor packer signatures, entropy-guided XOR decryption, API-dictionary reverse XOR, and LLM-assisted packer code analysis for the AMIP malware analysis pipeline.
---

# Packed Binary Analysis for Malware Pipeline (v2)

## Overview

The packer analyzer (`amip/analyzers/packer_analyzer.py`) provides four capabilities for analyzing packed/obfuscated binaries within the AMIP v3.0 pipeline:

1. **Multi-Vendor Packer Identification** — Signature-based detection of 8+ packer families
2. **UPX Detection + Decompression** — Identify UPX-packed binaries and statically decompress them
3. **Entropy-Guided XOR String Decryption** — Smart extraction of hidden strings with false-positive elimination
4. **LLM Packer Code Analysis** — Use LLM to identify packer type and infer hidden capabilities

## Key Improvements Over v1

| Feature | v1 | v2 |
|---------|----|----|
| Packer identification | UPX only | 8+ families (Themida, VMProtect, ASPack, MPRESS, NSPack, PECompact, Enigma, API Hashing) |
| XOR strategy | Brute-force all 255 keys on all sections | Entropy-guided: skip non-XOR-encrypted data, API-dictionary reverse XOR first |
| False positives | 70,000+ junk results typical | 0 for non-XOR data, <200 for XOR-encrypted data |
| Scan time | 10-60s | 0.1-2s for non-XOR, 0.5-5s for XOR-encrypted |
| String classification | 4-value scale, loose matching | 5-value scale, strict IP validation, context-aware suspicious detection |
| Result capping | Top 100 uncategorized | Tiered: 200 high-value + 50 medium + 50 low = 300 max |

## Master Entry Point

```python
from amip.analyzers.packer_analyzer import analyze_packed_binary

result = analyze_packed_binary(
    sample_path="/path/to/malware.exe",
    static_results=static_analysis_dict,
    yara_results=yara_scan_dict,
    dossier_path="/path/to/dossier.txt"
)
```

Returns a dict with:
- `upx_decompressed`: path to decompressed file (if UPX) or None
- `upx_result`: UPX decompression details or None
- `xor_results`: XOR brute-force results or None
- `packer_analysis`: LLM/offline packer analysis or None
- `needs_ghidra_rerun`: True if UPX decompressed (pipeline should re-run Ghidra)
- `packer_type`: "upx", "api_hashing", "themida", "vmprotect", etc.

## Pipeline Integration

In AMIP v3.0, packed binary analysis is **Step 6** of the 7-step pipeline:

```
Step 1: Static Analysis
Step 2: YARA Scanning
Step 3: Pack Detection (is_packed check)
Step 4: Ghidra Decompilation
Step 5: Graph Processing (dossier generation)
Step 6: Packed Binary Enhancement  ← THIS MODULE
Step 7: LLM Report Generation (or NLP fallback)
```

### Flow Decision Logic

```
if UPX detected:
    decompress → re-run Ghidra on decompressed file → full analysis possible
    (XOR not needed — decompression reveals real code)

if NOT UPX (other packer):
    identify_packer() → xor_brute_force() → llm_packer_analysis() → partial analysis
    (Ghidra re-run NOT triggered — original code still obfuscated)
```

## 1. Multi-Vendor Packer Identification

### Supported Packer Signatures

| Packer | Detection Methods | Confidence |
|--------|-------------------|------------|
| **UPX** | Section names, EP bytes, `upx -t` | High |
| **Themida** | `.winlicense`/`.themida` sections, EP bytes | High/Medium |
| **VMProtect** | `.vmp0`/`.vmp1` sections | High |
| **ASPack** | `.aspack`/`.adata` sections, EP bytes | High |
| **PECompact** | `.pec`/`.pec1` sections, EP bytes | High |
| **MPRESS** | `.MPRESS1`/`.MPRESS2` sections, EP bytes | High |
| **NSPack** | `.nsp0`/`.nsp1` sections, EP bytes | High |
| **Enigma** | `.enigma1`/`.enigma2` sections | Medium |
| **API Hashing** | Heuristic: 0 imports + >2 sections | Medium |
| **Custom Packer** | Heuristic: <5 imports + high entropy | Low |

### Heuristic Detection

When no signature matches, the analyzer applies heuristics:

- **API Hashing**: 0 imports in PE header with >2 sections, or ≤2 imports with entropy >7.0
- **Custom Packer**: <5 imports with entropy >7.0 and ≤4 sections, or 2+ high-entropy sections with <10 imports

### Output

```python
{"name": "API Hashing", "method": "heuristic", "confidence": "Medium"}
```

This is passed to both the LLM prompt and the offline fallback for better analysis.

## 2. UPX Detection + Decompression

(Unchanged from v1 — see previous documentation)

Detection: section names → EP bytes → `upx -t` tool test.
Decompression: `upx -d` with validation and caching.

## 3. Entropy-Guided XOR String Decryption

### Strategy: Three-Pass Approach

```
Pass 1: API-Dictionary Reverse XOR (O(n × dictionary))
  → Search for known API/DLL names in encrypted data
  → If "VirtualAlloc" found at offset with consistent XOR key → key found instantly
  → Cost: milliseconds, Confidence: HIGH

Pass 2: Entropy-Guided Brute-Force (O(255 × sections))
  → Only run on sections where XOR is viable
  → For each key: decrypt 8KB sample, compute entropy drop
  → Skip key if entropy drop < 0.5 (not a valid decryption)
  → Only keep keys that produce high-value strings
  → Cost: 0.5-5s, Confidence: MEDIUM/HIGH

Pass 3: Extended Methods (ROL+XOR, NOT+XOR)
  → Only run on high-entropy sections (>7.0)
  → Sampled key space (every 16th key)
  → Only keep high-value results
  → Cost: 1-3s, Confidence: LOW
```

### XOR Viability Check

Before brute-forcing, `_check_xor_viability()` tests whether the section uses simple XOR:

```python
# Test 8 sample keys and measure entropy drops
sample_keys = [0x00, 0x37, 0x55, 0x78, 0x99, 0xAA, 0xCC, 0xFF]
max_drop = max(original_entropy - entropy_after_xor for each key)

# If XOR'ing changes entropy significantly → XOR encryption is likely
if max_drop >= 1.0: viable = True
if avg_drop >= 0.3: viable = True
```

**Critical insight**: When data is encrypted with AES/RC4/custom cipher (not XOR), XOR'ing with any key produces equally random data — entropy barely changes. This eliminates false positives for API-hashing packers like imp.exe.

### API-Dictionary Reverse XOR

Instead of brute-forcing all keys, compute the key from known plaintext:

```python
# If we know "VirtualAlloc" is somewhere in the data:
target = "VirtualAlloc"  # 13 bytes
for offset in data:
    candidate_key = data[offset] ^ ord('V')  # First char
    # Check if all remaining chars produce the same key
    if all(data[offset+i] ^ ord(target[i]) == candidate_key for i in range(len(target))):
        return candidate_key  # Found the key!
```

Also checks for UTF-16LE (wide) encoding: `V\x00i\x00r\x00t\x00...`

**Dictionary size**: 35 high-value APIs + 7 DLL stems = 42 target strings

### Entropy-Drop Key Scoring

For each candidate key during brute-force:

```
entropy_drop = original_section_entropy - decrypted_sample_entropy

drop >= 2.0 → "high" confidence (strong decryption signal)
drop >= 0.5 → "medium" confidence (moderate signal)
drop < 0.5  → SKIP (likely false positive)
```

### String Classification (v2)

Decrypted strings are classified with a 5-value scale:

| Type | Value | Matching Criteria |
|------|-------|-------------------|
| `api` | 5 | Matches `KNOWN_API_NAMES` (120+ Windows APIs) |
| `dll` | 5 | Matches `KNOWN_DLL_NAMES` (24 common DLLs) |
| `url` | 5 | Starts with `http://` or `https://` + valid domain char |
| `ip` | 5 | IPv4 with valid octets (0-255), not `0.x.x.x` |
| `registry` | 4 | Contains registry paths (Run, RunOnce, Winlogon, etc.) |
| `executable` | 3 | Ends with `.exe`, `.dll`, etc. + length < 60 |
| `suspicious` | 3 | Contains keywords + length ≥ 5 (stricter) |
| `string` | 1 | Length ≥ 10, alphanumeric or ≥ 12 any printable |
| `junk` | 0 | Everything else (filtered out) |

**v2 improvements**:
- IP validation: must have valid octets (0-255), not starting with `0.`
- URL validation: must start with `http://` or `https://` followed by domain char
- Suspicious: requires length ≥ 5, uses word boundary-aware matching (`cmd\.exe` not just `cmd`)
- Strings: raised minimum length from 8 to 10 for alphanumeric, 12 for mixed

### Result Capping

Results are tiered and capped to prevent noise:

```
high_value (api/dll/url/ip/registry, value ≥ 4): 200 max
medium_value (executable/suspicious, value 2-3): 50 max
low_value (string, value 1): 50 max
Total: 300 max (vs. unlimited in v1)
```

### Output Structure (v2)

```python
{
    "total_decrypted": 129,           # after dedup + capping
    "total_raw": 1785,                # before dedup (for debugging)
    "apis_found": ["VirtualAlloc", ...],       # top 50
    "dlls_found": ["kernel32.dll", ...],       # top 20
    "urls_found": ["http://evil.com/...", ...], # top 20
    "ips_found": ["192.168.1.1", ...],         # top 20
    "registry_found": ["Software\\Microsoft\\...", ...], # top 20
    "executables_found": ["svch0st.exe", ...], # top 20
    "suspicious_found": ["VirtualAllocEx", ...], # top 20
    "all_strings": [{...}],                     # top 100
    "methods_tried": ["reverse_xor", "entropy_guided_xor", "xor_multi", "rol_xor", "not_xor"],
    "scan_time_seconds": 0.58
}
```

### Performance Comparison

| Sample Type | v1 Time | v1 Results | v2 Time | v2 Results |
|-------------|---------|------------|---------|------------|
| API Hashing (imp.exe) | 20-60s | 71,754 (mostly junk) | 0.1s | 0 (correctly skipped) |
| XOR-encrypted PE | 10-30s | ~1,000+ | 0.5-2s | 50-200 (high quality) |
| Non-packed PE | 5-15s | ~100+ | 0.1s | 0 (correctly skipped) |

## 4. LLM Packer Code Analysis

### Enhancements (v2)

The LLM prompt now includes:
- **Packer signature detection result** — If a packer was identified by signature, the LLM gets this hint
- **XOR viability assessment** — Whether XOR was viable or skipped
- **Enriched static indicators** — Import gap analysis, entropy patterns

### Offline Fallback (v2)

When no API key is available, `_offline_packer_analysis()` uses both heuristics and signature results:

| Condition | Packer Type |
|-----------|-------------|
| Signature: API Hashing | `api_hashing` |
| Signature: Themida/VMProtect | `virtualization` |
| Signature: UPX/ASPack/PECompact/MPRESS/NSPack | `compression` |
| Signature: Custom Packer | `hybrid` |
| 0 imports (no signature) | `api_hashing` |
| < 5 imports + entropy > 7.0 | `compression` |
| entropy > 7.5 | `virtualization` |

## Configuration

All settings come from `amip/config.py`:

| Setting | Default | Description |
|---------|---------|-------------|
| `LLM_API_KEY` | `sk-B3Hzcf...` | API key for LLM (OpenAI-compatible) |
| `LLM_BASE_URL` | `https://api.ai.oac/v1` | LLM API endpoint |
| `LLM_MODEL` | `DeepSeek` | Model for report generation |
| `CHAT_MODEL` | `GLM5` | Model for chatbot |
| `LLM_MAX_CHARS` | 15000 | Max prompt length in characters |

## Key Files

| File | Role |
|------|------|
| `amip/analyzers/packer_analyzer.py` | All four capabilities (signatures, UPX, XOR, LLM) |
| `amip/analyzers/unpacker.py` | `is_packed()` detection (used by pipeline Step 3) |
| `amip/analyzers/llm.py` | `generate_full_report()` uses packer_analysis as input |
| `amip/pipeline.py` | Step 6 orchestration, UPX re-run logic |
| `amip/reporting/report.py` | Includes packer_analysis and xor_results in final report |

## LLM & Chatbot Integration

Packer analysis results flow through three components. Here's what data each receives:

### Data Flow

```
packer_analyzer.py
  ├── upx_result (UPX decompression details)
  ├── xor_results (XOR decrypted strings)
  └── packer_analysis (packer ID + inference)
         │
         ▼
      pipeline.py (Step 6 → Step 7)
         │
         ├──→ llm.py (_build_full_prompt_context)
         │      Receives: upx_result, xor_results, packer_analysis
         │      Produces: Rich LLM prompt with before/after metrics
         │
         └──→ report.py (final report JSON)
                │
                └──→ chat.py (_build_context_string + _answer_packing)
                       Receives: Full report with packer_analysis, xor_analysis, upx_result
                       Produces: Chat answers with packer details
```

### LLM Prompt Context (llm.py)

When `is_packed=True`, the LLM receives:

**PACKER ANALYSIS section:**
- `packer_identified`, `packer_type`, `confidence`
- `signature_match` (from identify_packer — name, method, confidence)
- `evidence` list
- `mechanism_explanation`
- `inferred_apis`, `inferred_capabilities`
- `c2_indicators`
- `what_is_visible`, `what_is_hidden`

**XOR ANALYSIS section (two variants):**
- If strings found: total count, APIs, DLLs, URLs, IPs, registry, executables, suspicious strings, methods used, scan time
- If no strings found: "XOR brute-force found no valid decryption keys. The binary likely uses non-XOR encryption (AES, RC4, custom cipher, or API hashing)."

**UPX DECOMPRESSION section (two variants):**
- If decompressed: "UPX SUCCESSFULLY DECOMPRESSED — full analysis available", original→decompressed size, size ratio, transformation summary, import recovery (0 → N imports from M DLLs), sections before/after, average entropy before/after
- If failed: "UPX detected but decompression FAILED", reason, "The import table and real code remain hidden. Dynamic analysis is required."

### Chatbot Offline Answers (chat.py)

`_answer_packing()` now provides:

**For packed binaries:**
1. Obfuscation status + packed flag
2. Packer analysis details (identifier, type, confidence, evidence, mechanism, inferred APIs/capabilities, visible/hidden)
3. UPX decompression status (SUCCESS with import recovery metrics, or FAILED with reason)
4. XOR decryption results (decrypted count + APIs/URLs/IPs, or "no valid keys found" with explanation)
5. Dynamic analysis recommendation

**For non-packed binaries:** Simple "Packed: No" response

**Chat LLM context** (`_build_context_string()`) now includes:
- Packer analysis summary (identifier, type, confidence, inferred APIs/capabilities, visible/hidden)
- UPX result (decompressed status, import recovery)
- XOR analysis (decrypted counts by category)
- Dynamic analysis recommendation

### UPX Decompression Result (enriched)

`_build_upx_result()` now returns:

```python
{
    "is_upx": True,
    "decompressed": True,
    "original_path": "...",
    "decompressed_path": "...",
    "original_size": 51200,
    "decompressed_size": 153600,
    "size_change": 102400,
    "size_ratio": 3.0,
    "sections_before": [".upx0", ".upx1"],
    "sections_after": [".text", ".rdata", ".data", ".rsrc", ".reloc"],
    "section_details_before": [{"name": ".upx0", "entropy": 7.8, "size": 45056}, ...],
    "section_details_after": [{"name": ".text", "entropy": 6.1, "size": 65536}, ...],
    "imports_before": 0,
    "imports_after": 47,
    "dlls_before": 0,
    "dlls_after": 8,
    "entropy_before_avg": 7.5,
    "entropy_after_avg": 4.2,
    "method": "upx -d (static decompression)",
    "summary": "UPX decompressed: 2 sections → 5 sections. 0 imports → 47 imports from 8 DLLs revealed. size 51200 → 153600 (3.0x). section names: .upx0, .upx1 → .text, .rdata, .data, .rsrc, .reloc"
}
```

## Testing

### Test API Hashing packed sample
```bash
python3 -c "from amip.pipeline import MalwarePipeline; MalwarePipeline().run('output/uploads/imp.exe')"
# Expected: 0s XOR, packer_type=api_hashing, LLM identifies T1027.007
```

### Test XOR-encrypted sample
```bash
# Create test: XOR a PE section with a known key
python3 -c "
import shutil; shutil.copy2('output/uploads/Backdoor.MSIL.Tyupkin.a.ViR', '/tmp/xor_test.exe')
import pefile; pe = pefile.PE('/tmp/xor_test.exe', fast_load=False)
# ... XOR a section ...
"
# Expected: key found via reverse XOR or entropy-guided brute-force
```

### Test non-packed sample
```bash
python3 -c "from amip.pipeline import MalwarePipeline; MalwarePipeline().run('output/uploads/Backdoor.MSIL.Tyupkin.a.ViR')"
# Expected: Step 6 SKIPPED (not packed)
```

## Limitations

- UPX decompression requires the `upx` binary installed on the system
- XOR viability check may miss XOR encryption with very weak entropy change (rare edge case)
- API-dictionary reverse XOR only covers 42 high-value target strings — custom/niche APIs not covered
- ROL+XOR and NOT+XOR are sampled (every 16th key) for performance — some keys may be missed
- Packer signatures cover 8+ families; unknown/custom packers rely on heuristics (lower confidence)
- LLM analysis requires an API key; without it, only heuristic-based offline analysis is available
- Packer identification by LLM depends on visible code quality; heavily virtualized packers may return "Unknown"
