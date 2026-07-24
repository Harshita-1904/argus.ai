import json
from unittest.mock import patch, MagicMock

from argus.analyzers import yara_tools


SAMPLE_REPORT = {
    "yara_scan": {
        "matches": [
            {
                "rule": "Family_WannaCry",
                "tags": ["Family", "Ransomware"],
                "meta": {
                    "severity": "critical",
                    "description": "WannaCry ransomware",
                    "mitre": "S0366",
                    "reference": "https://attack.mitre.org/softwares/S0366",
                },
                "strings": [
                    {"identifier": "$wcry1", "offset": "0x4f2a", "matched_data": "WNCRY"},
                    {"identifier": "$btc_addr", "offset": "0x5100", "matched_data": "1BTC..."},
                ],
            },
            {
                "rule": "Behavior_ProcessInjection",
                "tags": ["Behavior", "Injection"],
                "meta": {"severity": "high", "description": "Process injection", "mitre": "T1055"},
                "strings": [
                    {"identifier": "$va", "offset": "0x3000", "matched_data": "VirtualAlloc"},
                ],
            },
            {
                "rule": "Packed_UPX_Sections",
                "tags": ["Packed"],
                "meta": {"severity": "medium", "description": "UPX packing detected"},
                "strings": [],
            },
        ],
    },
    "file_information": {
        "hashes": {"sha256": "abc123def456"},
    },
}


class TestToolSchemas:

    def test_four_tools_defined(self):
        assert len(yara_tools.YARA_TOOLS) == 4

    def test_tool_names(self):
        names = [t["function"]["name"] for t in yara_tools.YARA_TOOLS]
        assert "get_yara_matches" in names
        assert "get_rule_details" in names
        assert "list_yara_rules" in names
        assert "rescan_yara" in names

    def test_tool_schema_structure(self):
        for tool in yara_tools.YARA_TOOLS:
            assert tool["type"] == "function"
            assert "name" in tool["function"]
            assert "description" in tool["function"]
            assert "parameters" in tool["function"]
            assert tool["function"]["parameters"]["type"] == "object"

    def test_get_rule_details_requires_rule_name(self):
        tool = next(t for t in yara_tools.YARA_TOOLS if t["function"]["name"] == "get_rule_details")
        assert "rule_name" in tool["function"]["parameters"]["required"]


class TestGetYaraMatches:

    def test_all_matches(self):
        result = json.loads(yara_tools.execute_yara_tool("get_yara_matches", {}, SAMPLE_REPORT))
        assert result["total"] == 3
        names = [m["rule"] for m in result["matches"]]
        assert "Family_WannaCry" in names
        assert "Behavior_ProcessInjection" in names
        assert "Packed_UPX_Sections" in names

    def test_severity_filter_critical(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_yara_matches", {"severity_filter": "critical"}, SAMPLE_REPORT))
        assert result["total"] == 1
        assert result["matches"][0]["rule"] == "Family_WannaCry"

    def test_severity_filter_high_includes_higher(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_yara_matches", {"severity_filter": "high"}, SAMPLE_REPORT))
        assert result["total"] == 2
        severities = [m["severity"] for m in result["matches"]]
        assert "critical" in severities
        assert "high" in severities

    def test_tag_filter(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_yara_matches", {"tag_filter": "Family"}, SAMPLE_REPORT))
        assert result["total"] == 1
        assert result["matches"][0]["rule"] == "Family_WannaCry"

    def test_tag_filter_case_insensitive(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_yara_matches", {"tag_filter": "family"}, SAMPLE_REPORT))
        assert result["total"] == 1

    def test_no_matches(self):
        report = {"yara_scan": {"matches": []}}
        result = json.loads(yara_tools.execute_yara_tool("get_yara_matches", {}, report))
        assert result["total"] == 0
        assert "No YARA" in result["message"]

    def test_no_yara_scan_key(self):
        report = {}
        result = json.loads(yara_tools.execute_yara_tool("get_yara_matches", {}, report))
        assert result["total"] == 0

    def test_match_includes_matched_string_count(self):
        result = json.loads(yara_tools.execute_yara_tool("get_yara_matches", {}, SAMPLE_REPORT))
        wcry = next(m for m in result["matches"] if m["rule"] == "Family_WannaCry")
        assert wcry["matched_string_count"] == 2


class TestGetRuleDetails:

    def test_existing_rule(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_rule_details", {"rule_name": "Family_WannaCry"}, SAMPLE_REPORT))
        assert result["rule"] == "Family_WannaCry"
        assert result["meta"]["severity"] == "critical"
        assert result["total_strings_matched"] == 2
        assert result["strings"][0]["identifier"] == "$wcry1"

    def test_case_insensitive(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_rule_details", {"rule_name": "family_wannacry"}, SAMPLE_REPORT))
        assert result["rule"] == "Family_WannaCry"

    def test_nonexistent_rule(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_rule_details", {"rule_name": "NonExistent"}, SAMPLE_REPORT))
        assert "error" in result
        assert "Family_WannaCry" in result["available_rules"]

    def test_rule_with_no_strings(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_rule_details", {"rule_name": "Packed_UPX_Sections"}, SAMPLE_REPORT))
        assert result["total_strings_matched"] == 0
        assert result["strings"] == []


class TestListYaraRules:

    def test_list_all(self):
        result = json.loads(yara_tools.execute_yara_tool("list_yara_rules", {}, {}))
        assert result["total"] > 0
        assert "rules" in result
        assert "ruleset" in result

    def test_filter_by_family(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "list_yara_rules", {"category": "family"}, {}))
        assert result["total"] > 0
        for rule in result["rules"]:
            assert rule["category"] == "family"

    def test_filter_by_behavior(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "list_yara_rules", {"category": "behavior"}, {}))
        assert result["total"] > 0
        for rule in result["rules"]:
            assert rule["category"] == "behavior"

    def test_rule_has_required_fields(self):
        result = json.loads(yara_tools.execute_yara_tool("list_yara_rules", {}, {}))
        rule = result["rules"][0]
        assert "name" in rule
        assert "category" in rule
        assert "severity" in rule
        assert "description" in rule
        assert "source_file" in rule


class TestRescanYara:

    def test_no_sha256(self):
        report = {"file_information": {}}
        result = json.loads(yara_tools.execute_yara_tool("rescan_yara", {}, report))
        assert "error" in result
        assert "SHA256" in result["error"]

    def test_file_not_found(self):
        report = {"file_information": {"hashes": {"sha256": "nonexistent_hash_12345"}}}
        result = json.loads(yara_tools.execute_yara_tool("rescan_yara", {}, report))
        assert "error" in result
        assert "not found" in result["error"]

    @patch("argus.analyzers.yara_tools._find_sample_by_sha256")
    @patch("argus.analyzers.yara_scanner.run_yara_scan")
    def test_successful_rescan(self, mock_scan, mock_find):
        mock_find.return_value = "/fake/path/sample.exe"
        mock_scan.return_value = {
            "matches": [
                {"rule": "Family_Test", "tags": ["Family"], "meta": {"severity": "critical"}, "strings": []},
            ],
            "scan_stats": {"total_rules": 100, "matched_rules": 1},
        }

        report = {"file_information": {"hashes": {"sha256": "abc123"}}}
        result = json.loads(yara_tools.execute_yara_tool("rescan_yara", {}, report))
        assert result["total"] == 1
        assert result["matches"][0]["rule"] == "Family_Test"
        assert result["scan_stats"]["total_rules"] == 100

    @patch("argus.analyzers.yara_tools._find_sample_by_sha256")
    @patch("argus.analyzers.yara_scanner.run_yara_scan")
    def test_rescan_with_severity_filter(self, mock_scan, mock_find):
        mock_find.return_value = "/fake/path/sample.exe"
        mock_scan.return_value = {
            "matches": [
                {"rule": "Family_Critical", "tags": [], "meta": {"severity": "critical"}, "strings": []},
                {"rule": "Behavior_Low", "tags": [], "meta": {"severity": "low"}, "strings": []},
            ],
            "scan_stats": {},
        }

        report = {"file_information": {"hashes": {"sha256": "abc123"}}}
        result = json.loads(yara_tools.execute_yara_tool(
            "rescan_yara", {"severity_filter": "high"}, report))
        assert result["total"] == 1
        assert result["matches"][0]["rule"] == "Family_Critical"


class TestExecuteYaraTool:

    def test_unknown_tool(self):
        result = json.loads(yara_tools.execute_yara_tool("unknown_tool", {}, {}))
        assert "error" in result
        assert "Unknown tool" in result["error"]

    def test_exception_handled(self):
        result = json.loads(yara_tools.execute_yara_tool(
            "get_rule_details", {"rule_name": None}, {"yara_scan": {"matches": []}}))
        assert "error" in result


class TestInferCategory:

    def test_family_prefix(self):
        assert yara_tools._infer_category("Family_WannaCry", []) == "family"

    def test_behavior_prefix(self):
        assert yara_tools._infer_category("Behavior_Injection", []) == "behavior"

    def test_packed_prefix(self):
        assert yara_tools._infer_category("Packed_UPX", []) == "packed"

    def test_c2_prefix(self):
        assert yara_tools._infer_category("C2_NamedPipe", []) == "c2"

    def test_atm_prefix(self):
        assert yara_tools._infer_category("ATM_CashDispenser", []) == "atm"

    def test_profile_prefix(self):
        assert yara_tools._infer_category("Profile_Suspicious", []) == "profile"

    def test_no_match(self):
        assert yara_tools._infer_category("SomeRandomRule", []) == "other"

    def test_tag_fallback(self):
        assert yara_tools._infer_category("CustomRule", ["Family"]) == "family"


class TestChatToolLoop:

    def test_tool_loop_with_no_tool_calls(self):
        from argus.analyzers import chat

        mock_client = MagicMock()
        mock_msg = MagicMock()
        mock_msg.content = "This is a direct answer."
        mock_msg.tool_calls = None
        mock_msg.model_dump.return_value = {"role": "assistant", "content": "This is a direct answer."}
        mock_client.chat.completions.create.return_value.choices = [MagicMock(message=mock_msg)]

        messages = [{"role": "user", "content": "hello"}]
        result = chat._run_tool_loop(mock_client, messages, SAMPLE_REPORT)
        assert result == "This is a direct answer."
        assert mock_client.chat.completions.create.call_count == 1

    def test_tool_loop_with_tool_call_then_answer(self):
        from argus.analyzers import chat

        mock_client = MagicMock()

        mock_msg1 = MagicMock()
        mock_msg1.content = None
        mock_msg1.tool_calls = [MagicMock(
            id="call_1",
            function=MagicMock(
                name="get_yara_matches",
                arguments='{}',
            ),
        )]
        mock_msg1.model_dump.return_value = {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "function": {"name": "get_yara_matches", "arguments": "{}"}}]}

        mock_msg2 = MagicMock()
        mock_msg2.content = "Found 3 YARA matches including WannaCry."
        mock_msg2.tool_calls = None
        mock_msg2.model_dump.return_value = {"role": "assistant", "content": "Found 3 YARA matches."}

        mock_client.chat.completions.create.side_effect = [
            MagicMock(choices=[MagicMock(message=mock_msg1)]),
            MagicMock(choices=[MagicMock(message=mock_msg2)]),
        ]

        messages = [{"role": "user", "content": "what yara matches?"}]
        result = chat._run_tool_loop(mock_client, messages, SAMPLE_REPORT)
        assert result == "Found 3 YARA matches including WannaCry."
        assert mock_client.chat.completions.create.call_count == 2

    def test_tool_loop_max_iterations(self):
        from argus.analyzers import chat

        mock_client = MagicMock()

        tool_msg = MagicMock()
        tool_msg.content = None
        tool_msg.tool_calls = [MagicMock(
            id="call_1",
            function=MagicMock(name="get_yara_matches", arguments='{}'),
        )]
        tool_msg.model_dump.return_value = {"role": "assistant", "content": None}

        final_msg = MagicMock()
        final_msg.content = "Final answer after max iterations."
        final_msg.tool_calls = None
        final_msg.model_dump.return_value = {"role": "assistant", "content": "Final answer."}

        mock_client.chat.completions.create.side_effect = [
            MagicMock(choices=[MagicMock(message=tool_msg)])
        ] * chat.MAX_TOOL_ITERATIONS + [
            MagicMock(choices=[MagicMock(message=final_msg)])
        ]

        messages = [{"role": "user", "content": "keep calling tools"}]
        result = chat._run_tool_loop(mock_client, messages, SAMPLE_REPORT)
        assert "Final answer" in result
        assert mock_client.chat.completions.create.call_count == chat.MAX_TOOL_ITERATIONS + 1


class TestMergeYaraResults:

    def _make_match(self, rule, severity="medium", strings=None, tags=None):
        return {
            "rule": rule,
            "tags": tags or [],
            "meta": {"severity": severity, "description": f"Test rule {rule}"},
            "strings": strings or [],
        }

    def test_binary_only_matches_get_source_binary(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        binary = {"matches": [self._make_match("Rule_A", strings=[{"identifier": "$a", "offset": "0x100", "matched_data": "test"}])], "summary": {"rules_dir": "/tmp/rules"}}
        decomp = {"matches": [], "summary": {}}
        result = merge_yara_results(binary, decomp)
        assert len(result["matches"]) == 1
        assert result["matches"][0]["source"] == "binary"
        assert result["summary"]["binary_only_matches"] == 1
        assert result["summary"]["decompressed_only_matches"] == 0
        assert result["summary"]["both_matches"] == 0

    def test_decompressed_only_matches_get_source_decompressed(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        binary = {"matches": [], "summary": {"rules_dir": "/tmp/rules"}}
        decomp = {"matches": [self._make_match("Rule_Hidden", severity="high", strings=[{"identifier": "$b", "offset": "0x200", "matched_data": "secret"}])], "summary": {}}
        result = merge_yara_results(binary, decomp)
        assert len(result["matches"]) == 1
        assert result["matches"][0]["source"] == "decompressed"
        assert result["matches"][0]["rule"] == "Rule_Hidden"
        assert result["summary"]["decompressed_only_matches"] == 1

    def test_both_sources_merge_strings_and_tags(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        binary = {"matches": [self._make_match("Rule_Both", strings=[{"identifier": "$a", "offset": "0x100", "matched_data": "data1"}], tags=["Family"])], "summary": {"rules_dir": "/tmp/rules"}}
        decomp = {"matches": [self._make_match("Rule_Both", strings=[{"identifier": "$b", "offset": "0x200", "matched_data": "data2"}], tags=["Family"])], "summary": {}}
        result = merge_yara_results(binary, decomp)
        assert len(result["matches"]) == 1
        m = result["matches"][0]
        assert m["source"] == "both"
        assert len(m["strings"]) == 2
        assert m["tags"] == ["Family"]
        assert result["summary"]["both_matches"] == 1

    def test_high_severity_count_after_merge(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        binary = {"matches": [self._make_match("Rule_Crit", severity="critical")], "summary": {"rules_dir": "/tmp/rules"}}
        decomp = {"matches": [self._make_match("Rule_High", severity="high"), self._make_match("Rule_Low", severity="low")], "summary": {}}
        result = merge_yara_results(binary, decomp)
        assert result["summary"]["total_matches"] == 3
        assert result["summary"]["high_severity_matches"] == 2

    def test_empty_inputs(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        result = merge_yara_results(None, None)
        assert result["matches"] == []
        assert result["summary"]["total_matches"] == 0

    def test_summary_counts_add_up(self):
        from argus.analyzers.yara_scanner import merge_yara_results
        binary = {"matches": [self._make_match("Rule_A"), self._make_match("Rule_B")], "summary": {"rules_dir": "/tmp/rules"}}
        decomp = {"matches": [self._make_match("Rule_B"), self._make_match("Rule_C")], "summary": {}}
        result = merge_yara_results(binary, decomp)
        s = result["summary"]
        assert s["binary_only_matches"] == 1
        assert s["decompressed_only_matches"] == 1
        assert s["both_matches"] == 1
        assert s["total_matches"] == 3
