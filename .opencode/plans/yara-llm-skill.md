# LLM Function-Calling Skill for YARA in Chat

## Overview
Give the LLM (Basic_no_think, confirmed supports function calling) a set of YARA-related
tools it can invoke during chat conversations. When a user asks "What YARA rules matched?",
"Tell me about the CobaltStrike detection", or "Re-scan with only critical rules", the LLM
calls the appropriate tool and formats the result into a natural language response.

## Verified Prerequisites
- **Model**: `Basic_no_think` at `https://api.ai.oac/v1` — **CONFIRMED** supports `tools` and
  `tool_choice` parameters (tested: returned proper `tool_calls` response)
- **OpenAI client**: v2.43.0 — supports `tools`/`tool_choice` in `chat.completions.create()`
- **Chat endpoint**: `/api/chat/<filename>` in `app.py:863` — currently sends single message,
  gets single response. Needs multi-turn tool dispatch loop.
- **Report data**: YARA results stored in `report["yara_scan"]["matches"]` with rule name,
  tags, meta, and matched strings (offsets + data)
- **Sample files**: Stored in `output/uploads/{job_id}{ext}`. Reports store `sha256` but not
  upload path. Re-scan tool will need SHA256-based file lookup.

## Tools to Expose

### Tool 1: `get_yara_matches`
Get YARA rule matches from the current report (no re-scan needed — reads existing data).

```json
{
  "name": "get_yara_matches",
  "description": "Get YARA rule matches from the analyzed sample's report. Returns rule names, severity, tags, and matched strings.",
  "parameters": {
    "type": "object",
    "properties": {
      "severity_filter": {
        "type": "string",
        "enum": ["critical", "high", "medium", "low", "all"],
        "description": "Filter matches by severity level. Default: all"
      },
      "tag_filter": {
        "type": "string",
        "description": "Filter by rule tag (e.g., 'Family', 'Behavior', 'C2', 'Packed')"
      }
    }
  }
}
```

**Returns**: JSON array of matches, each with:
- `rule`: Rule name
- `severity`: From meta
- `tags`: Rule tags
- `description`: From meta
- `mitre`: MITRE TTP ID from meta (if present)
- `matched_strings`: Array of {identifier, offset, matched_data}

### Tool 2: `get_rule_details`
Get full details of a specific YARA rule (useful when user asks about a specific detection).

```json
{
  "name": "get_rule_details",
  "description": "Get detailed information about a specific YARA rule that matched the sample, including all matched strings and their byte offsets.",
  "parameters": {
    "type": "object",
    "properties": {
      "rule_name": {
        "type": "string",
        "description": "The YARA rule name (e.g., 'Family_CobaltStrike')"
      }
    },
    "required": ["rule_name"]
  }
}
```

**Returns**: JSON object with:
- `rule`: Rule name
- `meta`: Full metadata dict (author, description, severity, reference, mitre)
- `tags`: All tags
- `strings`: All matched string instances with offsets and matched data (full, not truncated)
- `condition_hint`: "See rule source for full condition" (we don't parse conditions)

### Tool 3: `list_yara_rules`
List available YARA rules in the ruleset (useful when user asks "what rules do we have?").

```json
{
  "name": "list_yara_rules",
  "description": "List available YARA detection rules in the ARGUS.AI ruleset. Useful for understanding what detection capabilities are available.",
  "parameters": {
    "type": "object",
    "properties": {
      "category": {
        "type": "string",
        "enum": ["family", "behavior", "packed", "c2", "atm", "profile", "all"],
        "description": "Filter rules by category. Default: all"
      }
    }
  }
}
```

**Returns**: JSON array of rules, each with:
- `name`: Rule name
- `category`: Derived from rule name prefix or tags
- `severity`: From meta
- `description`: From meta
- `tags`: Rule tags

### Tool 4: `rescan_yara` (optional, lower priority)
Re-scan the sample file with YARA rules. Needs file lookup by SHA256.

```json
{
  "name": "rescan_yara",
  "description": "Re-run YARA scan on the original sample file. Use this when the user wants to re-check or if they suspect rules were updated since the original analysis.",
  "parameters": {
    "type": "object",
    "properties": {
      "severity_filter": {
        "type": "string",
        "enum": ["critical", "high", "medium", "low", "all"],
        "description": "Only return matches of this severity or higher. Default: all"
      }
    }
  }
}
```

**Returns**: Same format as `get_yara_matches`, but with fresh scan results.

**File lookup strategy**:
1. Get SHA256 from `report["file_information"]["hashes"]["sha256"]`
2. Search `output/uploads/` for a file matching that SHA256
3. If not found, return error: "Original sample file not available for re-scan"
4. If found, call `run_yara_scan(file_path)` and return results

## Implementation

### File 1: `argus/analyzers/yara_tools.py` (NEW)
Tool definitions and execution functions.

```python
# Tool schema definitions (OpenAI function format)
YARA_TOOLS = [
    { "type": "function", "function": { ... } },  # get_yara_matches
    { "type": "function", "function": { ... } },  # get_rule_details
    { "type": "function", "function": { ... } },  # list_yara_rules
    { "type": "function", "function": { ... } },  # rescan_yara
]

def execute_yara_tool(tool_name, arguments, report):
    """Execute a YARA tool and return the result as a JSON string."""
    if tool_name == "get_yara_matches":
        return _tool_get_yara_matches(report, **arguments)
    elif tool_name == "get_rule_details":
        return _tool_get_rule_details(report, **arguments)
    elif tool_name == "list_yara_rules":
        return _tool_list_yara_rules(**arguments)
    elif tool_name == "rescan_yara":
        return _tool_rescan_yara(report, **arguments)
    return json.dumps({"error": f"Unknown tool: {tool_name}"})
```

### File 2: `argus/analyzers/chat.py` (MODIFY)
Add tool-use loop to `_chat_with_llm()`.

**Current flow** (line 48-89):
```
messages = build_messages(report, user_message, history)
content = stream_chat_completion(client, model, messages)
return response
```

**New flow**:
```
messages = build_messages(report, user_message, history)
messages.append tools to system prompt (tool descriptions)

max_iterations = 5  # prevent infinite loops
for i in range(max_iterations):
    response = client.chat.completions.create(
        model=CHAT_MODEL,
        messages=messages,
        tools=YARA_TOOLS,
        tool_choice="auto",
        temperature=0.3,
        max_tokens=1024,
    )
    msg = response.choices[0].message

    # If LLM returns content (no tool calls), we're done
    if not msg.tool_calls:
        return msg.content

    # LLM wants to call tools — execute each and append results
    messages.append(msg)  # assistant message with tool_calls

    for tool_call in msg.tool_calls:
        args = json.loads(tool_call.function.arguments)
        result = execute_yara_tool(
            tool_call.function.name, args, report
        )
        messages.append({
            "role": "tool",
            "tool_call_id": tool_call.id,
            "content": result,
        })

# If we hit max_iterations, return whatever content we have
return msg.content or "I was unable to complete that request."
```

**Key changes to `_build_messages()`**:
- Add tool descriptions to system prompt so LLM knows what it can do
- Keep existing report context (tools supplement, not replace it)

**Streaming consideration**: `stream_chat_completion()` currently returns (content, reasoning).
Tool calls need non-streaming access to `message.tool_calls`. Two options:
1. Use non-streaming `client.chat.completions.create()` for tool-enabled calls
2. Extend `stream_chat_completion()` to also return `tool_calls`

Option 1 is simpler. Tool-use calls are multi-turn anyway, so streaming is less critical
(the user sees the final formatted response, not intermediate tool calls).

### File 3: `argus/web/templates/report.html` (MODIFY)
Add suggestion chips for YARA-related questions.

**Current suggestion chips** (around line 928):
```javascript
const suggestions = [
    {q: "What does this malware do?", label: "What does it do?"},
    {q: "What TTPs were detected?", label: "TTPs"},
    ...
];
```

**Add**:
```javascript
{suggestions: [
    ...existing,
    {q: "What YARA rules matched?", label: "YARA matches"},
    {q: "Show me critical YARA detections", label: "Critical detections"},
    {q: "What YARA rules are available?", label: "Available rules"},
]}
```

### File 4: `tests/test_yara_tools.py` (NEW)
Test tool execution functions (no LLM needed):
- `get_yara_matches` with no filter returns all matches
- `get_yara_matches` with severity_filter returns only matching severity
- `get_rule_details` returns full match data for a named rule
- `get_rule_details` with unknown rule returns error
- `list_yara_rules` returns rules from the ruleset
- `list_yara_rules` with category filter
- `rescan_yara` returns fresh results when file is available
- `rescan_yara` returns error when file is not found

## Tool Dispatch Flow (User Perspective)

```
User: "What YARA rules matched?"
  │
  ▼
LLM decides: call get_yara_matches(severity_filter="all")
  │
  ▼
Backend: reads report["yara_scan"]["matches"], returns JSON
  │
  ▼
LLM receives tool result, formats natural language:
  "3 YARA rules matched this sample:
   1. Family_WannaCry [critical] — WannaCry ransomware
   2. Behavior_ProcessInjection [critical] — Process injection detected
   3. Packed_UPX_Sections [medium] — UPX packing detected
   
   The most critical finding is WannaCry ransomware..."
  │
  ▼
User sees formatted response in chat
```

## Offline Mode Consideration
When no API key is set, `_chat_offline()` is used (regex-based responses). The existing
`_answer_yara()` function (line 639) already handles YARA questions in offline mode. No
changes needed — offline mode continues to work as-is.

## Error Handling
- **Tool execution fails**: Return `{"error": "..."}` as tool result. LLM will see the error
  and inform the user.
- **LLM doesn't call tools**: If LLM responds with content directly (no tool_calls), that's
  fine — the response is returned as-is. The LLM has the report context in the system prompt
  and can answer some questions without tools.
- **Max iterations**: If LLM keeps calling tools without converging on a final response
  after 5 iterations, return whatever content we have or a fallback message.
- **Invalid tool arguments**: If LLM passes bad arguments, the tool function catches the
  exception and returns an error result. LLM can retry or inform the user.

## Files Summary

| File | Action | Changes |
|------|--------|---------|
| `argus/analyzers/yara_tools.py` | NEW | Tool schemas + execution functions |
| `argus/analyzers/chat.py` | MODIFY | Add tool-use loop to `_chat_with_llm()`, add tool descriptions to system prompt |
| `argus/web/templates/report.html` | MODIFY | Add YARA suggestion chips |
| `tests/test_yara_tools.py` | NEW | Test tool execution functions |

## Test Plan
- Tool schemas are valid OpenAI function format
- `get_yara_matches` returns correct filtered results
- `get_rule_details` returns full match data
- `list_yara_rules` lists rules with categories
- `rescan_yara` finds file by SHA256 and re-scans
- Chat with LLM: tool is called when user asks YARA questions
- Chat offline mode: existing regex responses still work
- All 66 existing tests pass
