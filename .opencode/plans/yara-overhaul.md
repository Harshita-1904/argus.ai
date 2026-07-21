# YARA Rule Preprocessing Overhaul

## Problem
The current `_deduplicate_yara_source()` pipeline modifies third-party YARA rule source text
before YARA sees it, using two fragile functions:

1. `_find_rule_boundaries()` — manual brace-depth counter that misinterprets `{`/`}` inside
   string literals (e.g., `\\.\pipe`, regex patterns), causing rules to be silently merged/truncated
2. `_extract_rule_fingerprint()` — drops entire rules if ANY string is <4 chars or hex <8 chars,
   regardless of how strong the condition is

Both operate silently — pipeline reports "23,000 rules compiled, 0 errors" while rules were
secretly removed. This is a detection integrity problem.

## Solution: YARA-Native Validation + Name-Only Dedup

### Change 1: Replace Custom Parser with YARA-Native Validation

**Remove** (4 functions from `yara_scanner.py`):
- `_strip_comments()` (line 37)
- `_find_rule_boundaries()` (line 55)
- `_extract_rule_fingerprint()` (line 91)
- `_deduplicate_yara_source()` (line 127)

**New `_compile_yara_rules()` flow:**

```
Phase 1: Validate each file with YARA's own C parser
  For each .yar/.yara file:
    - Skip index files (existing _is_index_file() — keep)
    - yara.compile(filepath=str(f))   ← YARA's own parser, handles all edge cases
      ├── Valid → extract rule names via {r.identifier for r in compiled}
      └── Invalid → log error + copy to output/yara_quarantine/ + continue

Phase 2: Name-based dedup (safe, no source modification)
  seen_names = set()
  merge_sources = {}       # files with no conflicts → merged compile
  individual_compiled = [] # files with conflicts → compiled separately (no data loss)

  for file, compiled, rule_names in valid_files:
      conflicts = rule_names & seen_names
      if conflicts:
          individual_compiled.append(compiled)  # scanned separately, NOT dropped
      else:
          seen_names.update(rule_names)
          merge_sources[str(file)] = file.read_text()

Phase 3: Compile
  merged = yara.compile(sources=merge_sources)  # bulk of rules
  compiled_rules = [merged] + individual_compiled  # scan code already iterates this list
```

**Why safe:**
- YARA's C parser handles all string/brace/regex edge cases correctly
- No source text is ever modified before YARA sees it
- Conflicting files aren't dropped — compiled individually, scanned separately
- Short strings never filtered — YARA compiler is the authority on validity

### Change 2: Eliminate Short-String Filtering
Automatically solved by Change 1. The `_extract_rule_fingerprint()` function (which contained
the short-string filter) is removed entirely. Rules with short strings like `$a = "MZ"` will
now reach YARA's compiler.

### Change 3: Compile at Startup (Background Thread)

In `create_app()` (app.py, after process_pool setup ~line 153):
```python
def _warm_yara_cache():
    try:
        from argus.analyzers.yara_scanner import _compile_yara_rules
        _compile_yara_rules()
        logger.info("YARA rules pre-compiled at startup")
    except Exception as e:
        logger.warning("YARA startup compilation failed: %s", e)

threading.Thread(target=_warm_yara_cache, daemon=True).start()
```
- Non-blocking — app starts immediately
- `_compiled_cache` set when done; first scan uses it instantly
- If first scan arrives before compilation finishes, existing `_compile_lock` handles it

### Change 4: Rule Health Metrics

**New module-level `_compilation_stats` dict** in `yara_scanner.py`:
```python
_compilation_stats = {
    "rules_discovered": 0,
    "rules_valid": 0,
    "rules_invalid": 0,
    "files_discovered": 0,
    "files_valid": 0,
    "files_invalid": 0,
    "files_skipped_index": 0,
    "rules_duplicate_name": 0,
    "files_individual": 0,
    "rules_compiled": 0,
    "compilation_time_ms": 0,
    "cache_hit": False,
    "last_compiled": None,
    "invalid_files": [],
}
```

**Exposed via:**
1. `/health` endpoint — enriched with YARA status (ready, rules_compiled, last_compiled)
2. New `/api/yara/stats` endpoint — full stats dict, `@login_required`
3. `/yara` page — "Rule Health" card with key stats

**Scan metrics** added to `run_yara_scan()` return:
```python
result["scan_stats"] = {
    "scan_time_ms": ...,
    "rules_evaluated": ...,
    "matches_found": ...,
}
```

### Disk Cache Update
- `compiled.yarac` — merged ruleset (same as now)
- `source_hash.txt` — hash of all source files (same as now)
- `individual_files.json` — NEW: list of file paths compiled individually
- `stats.json` — NEW: compilation stats for cache-hit reporting

On cache hit: load merged from disk + recompile individual files (fast, typically <10 small files).

### Quarantine
Invalid files copied to `output/yara_quarantine/`. Original files untouched.

## Files to Modify

| File | Changes |
|------|---------|
| `argus/analyzers/yara_scanner.py` | Remove 4 parser functions; rewrite `_compile_yara_rules()`; add `_compilation_stats`, `get_compilation_stats()`, `_quarantine_file()`; update disk cache; add scan metrics |
| `argus/web/app.py` | Add startup compilation thread; enrich `/health`; add `/api/yara/stats`; pass stats to `/yara` page |
| `argus/web/templates/yara.html` | Add "Rule Health" section |
| `tests/test_yara_scanner.py` (new) | Test: short-string rules not dropped; braces in strings handled; invalid files quarantined; stats populated; name conflicts handled |

## Test Plan
- Short-string rules (e.g., `$a = "MZ"`) are NOT dropped
- Rules with braces in strings (e.g., `$a = "{malware}"`) are parsed correctly
- Invalid files are quarantined (copied, not moved)
- Stats are populated correctly
- Name conflicts result in individual compilation, not rule loss
- All 66 existing tests still pass
