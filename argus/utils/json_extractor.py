import json
import re
import logging

logger = logging.getLogger(__name__)


def extract_json(raw_text):
    """Extract a JSON object from LLM response text.

    Handles three response patterns:
    1. Clean JSON — the entire text is valid JSON
    2. Fenced code block — JSON inside ```json ... ``` or ``` ... ```
    3. Embedded JSON — JSON preceded by reasoning/commentary text

    Returns:
        (parsed_dict, None) on success
        (None, error_message) on failure
    """
    if not raw_text:
        return None, "Empty response"

    raw_text = raw_text.strip()

    # Strategy 1: Direct parse
    try:
        return json.loads(raw_text), None
    except json.JSONDecodeError:
        pass

    # Strategy 2: Extract from fenced code block
    # Matches ```json\n...\n``` or ```\n...\n```
    code_block_pattern = re.compile(
        r'```(?:json)?\s*\n(.*?)```',
        re.DOTALL
    )
    matches = code_block_pattern.findall(raw_text)
    for match in matches:
        try:
            return json.loads(match.strip()), None
        except json.JSONDecodeError:
            continue

    # Strategy 3: Brace extraction — find first { and last }
    first_brace = raw_text.find('{')
    last_brace = raw_text.rfind('}')
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        candidate = raw_text[first_brace:last_brace + 1]
        try:
            return json.loads(candidate), None
        except json.JSONDecodeError:
            pass

    return None, "No valid JSON found in response"
