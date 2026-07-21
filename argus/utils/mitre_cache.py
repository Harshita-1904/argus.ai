import json
import logging
import os
from pathlib import Path

logger = logging.getLogger(__name__)

MITRE_STIX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"

CACHE_DIR = Path(os.environ.get("ARGUS_DATA_DIR", str(Path(__file__).parent.parent.parent / "data")))
CACHE_FILE = CACHE_DIR / "mitre_attack_cache.json"

_cache = None


def download_mitre_cache():
    """Download MITRE ATT&CK STIX JSON, extract Windows techniques, save to cache file.

    Returns dict: {ttp_id: {name, tactic, description, detection, ...}}
    """
    import urllib.request

    logger.info("Downloading MITRE ATT&CK STIX data from %s", MITRE_STIX_URL)

    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    req = urllib.request.Request(MITRE_STIX_URL, headers={"User-Agent": "Argus-Malware-Pipeline"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        stix_data = json.load(resp)

    objects = stix_data.get("objects", [])
    logger.info("STIX bundle loaded: %d total objects", len(objects))

    cache = {}
    skipped_revoked = 0
    skipped_non_windows = 0

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue

        if obj.get("revoked", False) or obj.get("x_mitre_deprecated", False):
            skipped_revoked += 1
            continue

        platforms = obj.get("x_mitre_platforms", [])
        if platforms and "Windows" not in platforms:
            skipped_non_windows += 1
            continue

        ext_refs = obj.get("external_references", [])
        ttp_id = None
        url = None
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack":
                ttp_id = ref.get("external_id")
                url = ref.get("url")
                break

        if not ttp_id:
            continue

        kill_chain = obj.get("kill_chain_phases", [])
        tactic = kill_chain[0]["phase_name"].replace("-", " ").title() if kill_chain else "Unknown"

        entry = {
            "name": obj.get("name", ""),
            "tactic": tactic,
            "description": obj.get("description", ""),
            "detection": obj.get("x_mitre_detection", ""),
            "platforms": platforms,
            "permissions_required": obj.get("x_mitre_permissions_required", []),
            "is_subtechnique": obj.get("x_mitre_is_subtechnique", False),
            "url": url or f"https://attack.mitre.org/techniques/{ttp_id.replace('.', '/')}",
        }

        cache[ttp_id] = entry

    logger.info(
        "Cache built: %d techniques (skipped %d revoked, %d non-Windows)",
        len(cache), skipped_revoked, skipped_non_windows,
    )

    with open(CACHE_FILE, "w") as f:
        json.dump(cache, f, indent=2)

    logger.info("Cache saved to %s", CACHE_FILE)
    return cache


def load_cache():
    """Load MITRE cache from local file. Downloads if missing.

    Returns dict: {ttp_id: {name, tactic, description, ...}}
    """
    global _cache
    if _cache is not None:
        return _cache

    if not CACHE_FILE.exists():
        logger.info("MITRE cache not found, downloading...")
        try:
            _cache = download_mitre_cache()
            return _cache
        except Exception as e:
            logger.warning("Failed to download MITRE cache: %s", e)
            _cache = {}
            return _cache

    try:
        with open(CACHE_FILE) as f:
            _cache = json.load(f)
        logger.info("MITRE cache loaded: %d techniques", len(_cache))
    except Exception as e:
        logger.warning("Failed to load MITRE cache: %s", e)
        _cache = {}

    return _cache


def get_ttp_info(ttp_id):
    """Get info for a single TTP ID.

    Returns dict or None if not found.
    """
    cache = load_cache()
    return cache.get(ttp_id)


def validate_ttp(ttp_id):
    """Check if a TTP ID exists in the official MITRE ATT&CK cache.

    Returns True/False.
    """
    cache = load_cache()
    return ttp_id in cache


def enrich_ttps(ttps_list):
    """Enrich LLM-generated TTP list with official MITRE data.

    For each TTP in the list, adds:
    - official_name: MITRE's authoritative name
    - official_description: MITRE's technique description
    - detection_guidance: from x_mitre_detection
    - ttp_id_valid: True/False (catches LLM hallucinations)

    Returns the enriched list. If cache unavailable, returns list unchanged.
    """
    cache = load_cache()
    if not cache:
        return ttps_list

    for ttp in ttps_list:
        ttp_id = ttp.get("ttp_id", "")
        info = cache.get(ttp_id)

        if info:
            ttp["ttp_id_valid"] = True
            ttp["official_name"] = info["name"]
            ttp["official_description"] = info["description"]
            ttp["detection_guidance"] = info.get("detection", "")

            if not ttp.get("ttp_name"):
                ttp["ttp_name"] = info["name"]
            if not ttp.get("tactic") or ttp.get("tactic", "").lower() == "unknown":
                ttp["tactic"] = info["tactic"]
        else:
            ttp["ttp_id_valid"] = False
            if not ttp.get("ttp_name"):
                ttp["ttp_name"] = "Unknown"
            if not ttp.get("tactic"):
                ttp["tactic"] = "Unknown"

    return ttps_list
