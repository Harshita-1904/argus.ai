"""CLI tool to refresh the MITRE ATT&CK cache.

Usage:
    python3 -m argus.utils.update_mitre
"""

import sys
from argus.utils.mitre_cache import download_mitre_cache, CACHE_FILE


def main():
    print("Refreshing MITRE ATT&CK cache...")
    print(f"  Source: MITRE ATT&CK STIX 2.1 (GitHub)")
    print(f"  Cache:  {CACHE_FILE}")
    print()

    try:
        cache = download_mitre_cache()
    except Exception as e:
        print(f"ERROR: Failed to download MITRE cache: {e}")
        sys.exit(1)

    print(f"Success! {len(cache)} Windows techniques cached.")
    print()

    tactics = {}
    for info in cache.values():
        t = info.get("tactic", "Unknown")
        tactics[t] = tactics.get(t, 0) + 1

    print("Techniques by tactic:")
    for tactic in sorted(tactics, key=tactics.get, reverse=True):
        print(f"  {tactic:30s} {tactics[tactic]:>4d}")

    subtechs = sum(1 for v in cache.values() if v.get("is_subtechnique"))
    print()
    print(f"  Total:     {len(cache)}")
    print(f"  Techniques:     {len(cache) - subtechs}")
    print(f"  Sub-techniques: {subtechs}")
    print(f"  Cache file:     {CACHE_FILE}")


if __name__ == "__main__":
    main()
