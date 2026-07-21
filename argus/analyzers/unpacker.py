import logging

logger = logging.getLogger(__name__)


def is_packed(static_results):
    pe = static_results.get("binary_analysis") or static_results.get("pe_analysis", {})
    if not pe.get("binary_type") or pe.get("binary_type") == "unknown":
        return False

    imports = pe.get("imports", {})
    total_imports = sum(len(apis) for apis in imports.values())
    num_dlls = len(imports)
    entropy = static_results.get("entropy", 0)
    sections = pe.get("sections", [])
    high_entropy_sections = [s for s in sections if s.get("suspicious")]

    if num_dlls == 0 and entropy > 5.0:
        return True

    if total_imports < 3 and entropy > 6.5:
        return True

    text_section = None
    for s in sections:
        name = s.get("name", "").strip()
        if name == ".text":
            text_section = s
            break

    if text_section and text_section.get("suspicious") and num_dlls <= 2:
        return True

    if len(high_entropy_sections) >= 2 and num_dlls <= 2:
        return True

    return False
