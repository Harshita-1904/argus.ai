import json
from unittest.mock import patch, MagicMock
from pathlib import Path

from argus.analyzers import chat


SAMPLE_REPORT = {
    "malware_family": "Emotet",
    "family_match_confidence": "High",
    "executive_summary": "This is Emotet, a banking trojan.",
    "obfuscation_detected": "No",
    "is_packed": False,
    "ttps": [
        {"ttp_id": "T1055", "ttp_name": "Process Injection", "confidence": "High", "evidence": ["VirtualAlloc"]},
        {"ttp_id": "T1059", "ttp_name": "Command and Scripting", "confidence": "Medium", "evidence": ["cmd.exe"]},
    ],
    "iocs_and_artifacts": {
        "urls": ["http://evil.com/c2"],
        "ips": ["192.168.1.1"],
    },
    "file_information": {
        "file_name": "sample.exe",
        "hashes": {"sha256": "abc123", "md5": "def456"},
        "file_size": "24576 bytes",
        "file_type": "PE32 executable",
        "entropy": 5.2,
    },
    "pe_analysis": {
        "binary_type": "PE",
        "imphash": "abc",
        "sections_count": 4,
        "imports": {
            "kernel32.dll": ["VirtualAlloc", "CreateThread"],
            "ws2_32.dll": ["WSAStartup", "socket"],
        },
    },
    "yara_scan": {
        "matches": [
            {"rule": "Emotet_Banking_Trojan", "meta": {"description": "Emotet", "severity": "critical"}, "tags": ["Family"]},
        ],
    },
    "llm_analysis": {
        "capabilities": ["Process injection", "C2 communication"],
        "recommendations": "Block C2 domains",
    },
}


class TestAnswerFromReport:

    def test_what_does_it_do(self):
        result = chat._answer_from_report("what does this malware do", SAMPLE_REPORT)
        assert "Emotet" in result
        assert "banking trojan" in result

    def test_ttps_query(self):
        result = chat._answer_from_report("what ttps were detected", SAMPLE_REPORT)
        assert "T1055" in result
        assert "Process Injection" in result

    def test_explain_specific_ttp(self):
        result = chat._answer_from_report("explain t1055", SAMPLE_REPORT)
        assert "T1055" in result
        assert "Process Injection" in result
        assert "WAS detected" in result

    def test_explain_ttp_not_detected(self):
        result = chat._answer_from_report("explain t1486", SAMPLE_REPORT)
        assert "T1486" in result
        assert "NOT detected" in result

    def test_iocs_query(self):
        result = chat._answer_from_report("what iocs were found", SAMPLE_REPORT)
        assert "evil.com" in result

    def test_family_query(self):
        result = chat._answer_from_report("what family is this", SAMPLE_REPORT)
        assert "Emotet" in result
        assert "High" in result

    def test_danger_query(self):
        result = chat._answer_from_report("how dangerous is this", SAMPLE_REPORT)
        assert "Threat Assessment" in result
        assert "HIGH" in result

    def test_defense_query(self):
        result = chat._answer_from_report("how to defend against this", SAMPLE_REPORT)
        assert "Defensive" in result
        assert "Process injection" in result

    def test_imports_query(self):
        result = chat._answer_from_report("what dll imports are there", SAMPLE_REPORT)
        assert "kernel32.dll" in result
        assert "ws2_32.dll" in result

    def test_yara_query(self):
        result = chat._answer_from_report("what yara rules matched", SAMPLE_REPORT)
        assert "Emotet_Banking_Trojan" in result

    def test_capabilities_query(self):
        result = chat._answer_from_report("what can it do", SAMPLE_REPORT)
        assert "Process injection" in result

    def test_summary_query(self):
        result = chat._answer_from_report("give me a summary", SAMPLE_REPORT)
        assert "Emotet" in result

    def test_hashes_query(self):
        result = chat._answer_from_report("what are the hashes", SAMPLE_REPORT)
        assert "abc123" in result
        assert "SHA256" in result

    def test_help_query(self):
        result = chat._answer_from_report("help", SAMPLE_REPORT)
        assert "malware do" in result

    def test_default_fallback(self):
        result = chat._answer_from_report("random question about nothing", SAMPLE_REPORT)
        assert "Emotet" in result


class TestBuildContextString:

    def test_includes_file_info(self):
        ctx = chat._build_context_string(SAMPLE_REPORT)
        assert "sample.exe" in ctx
        assert "abc123" in ctx

    def test_includes_family(self):
        ctx = chat._build_context_string(SAMPLE_REPORT)
        assert "Emotet" in ctx

    def test_includes_ttps(self):
        ctx = chat._build_context_string(SAMPLE_REPORT)
        assert "T1055" in ctx

    def test_includes_yara(self):
        ctx = chat._build_context_string(SAMPLE_REPORT)
        assert "Emotet_Banking_Trojan" in ctx

    def test_includes_capabilities(self):
        ctx = chat._build_context_string(SAMPLE_REPORT)
        assert "Process injection" in ctx

    def test_truncates_to_max_chars(self):
        big_report = dict(SAMPLE_REPORT)
        big_report["executive_summary"] = "A" * 100000
        ctx = chat._build_context_string(big_report)
        assert len(ctx) <= 20000


class TestBuildMessages:

    def test_includes_system_prompt(self):
        ctx = "test context"
        messages = chat._build_messages(ctx, "hello", [])
        assert messages[0]["role"] == "system"
        assert "malware analysis assistant" in messages[0]["content"]
        assert "test context" in messages[0]["content"]

    def test_includes_user_message(self):
        messages = chat._build_messages("ctx", "what is this?", [])
        last = messages[-1]
        assert last["role"] == "user"
        assert last["content"] == "what is this?"

    def test_includes_history(self):
        history = [
            {"role": "user", "content": "previous question"},
            {"role": "assistant", "content": "previous answer"},
        ]
        messages = chat._build_messages("ctx", "new question", history)
        assert len(messages) == 4
        assert messages[1]["content"] == "previous question"
        assert messages[2]["content"] == "previous answer"


class TestChatOffline:

    def test_offline_returns_response(self, db, monkeypatch, tmp_path):
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = reports_dir / "test_report.json"
        report_path.write_text(json.dumps(SAMPLE_REPORT))

        import argus.config as config
        monkeypatch.setattr(config, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(chat, "_report_cache", {})

        db.create_user("user1", "pass123")

        monkeypatch.setattr(config, "LLM_API_KEY", "")

        result = chat.chat_about_report("test_report.json", "what does this do", user_id=1)
        assert result["error"] is None
        assert "Emotet" in result["response"]
        assert result["model"] == "offline-rules"

    def test_offline_saves_to_db(self, db, monkeypatch, tmp_path):
        reports_dir = tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        report_path = reports_dir / "test_report.json"
        report_path.write_text(json.dumps(SAMPLE_REPORT))

        import argus.config as config
        monkeypatch.setattr(config, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(chat, "_report_cache", {})

        db.create_user("user1", "pass123")
        monkeypatch.setattr(config, "LLM_API_KEY", "")

        chat.chat_about_report("test_report.json", "what TTPs", user_id=1)
        history = db.get_chat_history("test_report.json", 1)
        assert len(history) == 2
        assert history[0]["role"] == "user"
        assert history[1]["role"] == "assistant"


class TestReportNotFound:

    def test_chat_report_not_found(self, monkeypatch, tmp_path):
        import argus.config as config
        monkeypatch.setattr(config, "OUTPUT_DIR", tmp_path)
        monkeypatch.setattr(chat, "_report_cache", {})

        result = chat.chat_about_report("nonexistent.json", "hello", user_id=1)
        assert result["error"] == "Report not found."
        assert result["response"] is None
