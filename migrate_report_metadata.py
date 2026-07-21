#!/usr/bin/env python3
"""One-time migration: backfill report metadata into the reports table.

Reads all JSON report files in output/reports/ and updates the corresponding
reports table rows with malware_family, family_match_confidence, etc.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from drishti.config import OUTPUT_DIR
from drishti.web.db import get_db, init_db


def extract_metadata(data):
    raw_conf = data.get("family_match_confidence", "0%")
    conf_map = {"High": "90%", "Medium": "50%", "Low": "20%"}
    normalized_conf = conf_map.get(raw_conf, raw_conf) if not raw_conf.strip().endswith("%") else raw_conf
    return {
        "malware_family": data.get("malware_family", "Unknown"),
        "family_match_confidence": normalized_conf,
        "obfuscation_detected": data.get("obfuscation_detected", "No"),
        "ghidra_available": int(data.get("ghidra_analysis", {}).get("available", False)),
        "ttps_count": len(data.get("ttps", [])),
        "is_benign": int(data.get("is_benign", False)),
        "analysis_confidence": data.get("analysis_confidence", "full"),
        "generated_at": data.get("report_metadata", {}).get("generated_at"),
    }


def main():
    init_db()

    reports_dir = OUTPUT_DIR / "reports"
    if not reports_dir.exists():
        print(f"Reports directory not found: {reports_dir}")
        return

    json_files = sorted(reports_dir.glob("*.json"))
    print(f"Found {len(json_files)} report JSON files")

    updated = 0
    skipped = 0
    errors = 0

    with get_db() as conn:
        for f in json_files:
            row = conn.execute(
                "SELECT id, malware_family FROM reports WHERE filename = ?",
                (f.name,),
            ).fetchone()

            if not row:
                print(f"  SKIP (not in DB): {f.name}")
                skipped += 1
                continue

            if row["malware_family"] and row["malware_family"] != "Unknown":
                skipped += 1
                continue

            try:
                with open(f) as fp:
                    data = json.load(fp)
                meta = extract_metadata(data)
                conn.execute(
                    """UPDATE reports SET
                       malware_family = ?,
                       family_match_confidence = ?,
                       obfuscation_detected = ?,
                       ghidra_available = ?,
                       ttps_count = ?,
                       is_benign = ?,
                       analysis_confidence = ?,
                       generated_at = ?
                       WHERE id = ?""",
                    (meta["malware_family"], meta["family_match_confidence"],
                     meta["obfuscation_detected"], meta["ghidra_available"],
                     meta["ttps_count"], meta["is_benign"],
                     meta["analysis_confidence"], meta["generated_at"],
                     row["id"]),
                )
                updated += 1
            except Exception as e:
                print(f"  ERROR: {f.name}: {e}")
                errors += 1

    print(f"\nDone: {updated} updated, {skipped} skipped, {errors} errors")


if __name__ == "__main__":
    main()
