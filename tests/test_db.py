import os
from datetime import datetime


class TestUserManagement:

    def test_create_user(self, db):
        assert db.create_user("user1", "pass123") is True

    def test_create_duplicate_user(self, db):
        db.create_user("user1", "pass123")
        assert db.create_user("user1", "other") is False

    def test_create_user_with_role(self, db):
        db.create_user("admin1", "pass123", role="admin")
        user = db.verify_user("admin1", "pass123")
        assert user["role"] == "admin"

    def test_verify_user_correct_password(self, db):
        db.create_user("user1", "pass123")
        user = db.verify_user("user1", "pass123")
        assert user is not None
        assert user["username"] == "user1"

    def test_verify_user_wrong_password(self, db):
        db.create_user("user1", "pass123")
        assert db.verify_user("user1", "wrong") is None

    def test_verify_nonexistent_user(self, db):
        assert db.verify_user("ghost", "pass123") is None

    def test_verify_user_updates_last_login(self, db):
        db.create_user("user1", "pass123")
        db.verify_user("user1", "pass123")
        user = db.get_user(1)
        assert user["last_login"] is not None

    def test_get_user(self, db):
        db.create_user("user1", "pass123")
        user = db.get_user(1)
        assert user["username"] == "user1"
        assert user["role"] == "analyst"

    def test_get_nonexistent_user(self, db):
        assert db.get_user(9999) is None

    def test_get_all_users(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        users = db.get_all_users()
        assert len(users) == 2

    def test_delete_user(self, db):
        db.create_user("user1", "pass123")
        db.delete_user(1)
        assert db.get_user(1) is None

    def test_delete_user_cascades_reports(self, db):
        db.create_user("user1", "pass123")
        db.add_report("report1.json", 1)
        db.delete_user(1)
        assert db.get_report_owner("report1.json") is None

    def test_delete_user_cascades_chat(self, db):
        db.create_user("user1", "pass123")
        db.add_chat_message("report.json", 1, "user", "hello")
        db.delete_user(1)
        history = db.get_chat_history("report.json", 1)
        assert len(history) == 0

    def test_delete_user_cascades_jobs(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        db.delete_user(1)
        assert db.get_job("job1") is None

    def test_update_user_role(self, db):
        db.create_user("user1", "pass123")
        db.update_user_role(1, "admin")
        user = db.get_user(1)
        assert user["role"] == "admin"

    def test_update_password(self, db):
        db.create_user("user1", "pass123")
        user = db.verify_user("user1", "pass123")
        db.update_password(user["id"], "newpass456")
        assert db.verify_user("user1", "pass123") is None
        updated = db.verify_user("user1", "newpass456")
        assert updated is not None
        assert updated["username"] == "user1"


class TestDefaultAdmin:

    def test_create_default_admin(self, db, monkeypatch):
        monkeypatch.setenv("ADMIN_USERNAME", "superadmin")
        monkeypatch.setenv("ADMIN_PASSWORD", "supersecret")
        db._create_default_admin()
        user = db.verify_user("superadmin", "supersecret")
        assert user is not None
        assert user["role"] == "admin"

    def test_skip_default_admin_no_password(self, db, monkeypatch):
        monkeypatch.setenv("ADMIN_PASSWORD", "")
        db._create_default_admin()
        users = db.get_all_users()
        assert len(users) == 0

    def test_no_duplicate_default_admin(self, db, monkeypatch):
        monkeypatch.setenv("ADMIN_USERNAME", "admin")
        monkeypatch.setenv("ADMIN_PASSWORD", "pass123")
        db._create_default_admin()
        db._create_default_admin()
        users = db.get_all_users()
        assert len(users) == 1


class TestReports:

    def test_add_report(self, db):
        db.create_user("user1", "pass123")
        db.add_report("report1.json", 1, sha256="abc123", original_filename="sample.exe")
        owner = db.get_report_owner("report1.json")
        assert owner == 1

    def test_get_report_owner_nonexistent(self, db):
        assert db.get_report_owner("nonexistent.json") is None

    def test_get_reports_for_user(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.add_report("report1.json", 1)
        db.add_report("report2.json", 1)
        db.add_report("report3.json", 2)

        user1_reports = db.get_reports_for_user(1)
        assert len(user1_reports) == 2
        assert all(r["owner_id"] == 1 for r in user1_reports)

    def test_get_reports_for_admin(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.add_report("report1.json", 1)
        db.add_report("report2.json", 2)

        all_reports = db.get_reports_for_user(1, include_admin=True)
        assert len(all_reports) == 2

    def test_delete_report_record(self, db):
        db.create_user("user1", "pass123")
        db.add_report("report1.json", 1)
        db.add_chat_message("report1.json", 1, "user", "hello")
        db.delete_report_record("report1.json")
        assert db.get_report_owner("report1.json") is None
        assert len(db.get_chat_history("report1.json", 1)) == 0


class TestChatHistory:

    def test_add_chat_message(self, db):
        db.create_user("user1", "pass123")
        db.add_chat_message("report.json", 1, "user", "hello")
        history = db.get_chat_history("report.json", 1)
        assert len(history) == 1
        assert history[0]["content"] == "hello"
        assert history[0]["role"] == "user"

    def test_chat_history_ordering(self, db):
        db.create_user("user1", "pass123")
        db.add_chat_message("report.json", 1, "user", "first")
        db.add_chat_message("report.json", 1, "assistant", "second")
        history = db.get_chat_history("report.json", 1)
        assert len(history) == 2
        assert history[0]["content"] == "first"
        assert history[1]["content"] == "second"

    def test_chat_history_user_isolation(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.add_chat_message("report.json", 1, "user", "user1 message")
        db.add_chat_message("report.json", 2, "user", "user2 message")

        h1 = db.get_chat_history("report.json", 1)
        h2 = db.get_chat_history("report.json", 2)
        assert len(h1) == 1
        assert len(h2) == 1
        assert h1[0]["content"] == "user1 message"
        assert h2[0]["content"] == "user2 message"

    def test_clear_chat_history(self, db):
        db.create_user("user1", "pass123")
        db.add_chat_message("report.json", 1, "user", "hello")
        db.clear_chat_history("report.json", 1)
        assert len(db.get_chat_history("report.json", 1)) == 0

    def test_clear_chat_history_only_one_user(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.add_chat_message("report.json", 1, "user", "user1 msg")
        db.add_chat_message("report.json", 2, "user", "user2 msg")
        db.clear_chat_history("report.json", 1)
        assert len(db.get_chat_history("report.json", 1)) == 0
        assert len(db.get_chat_history("report.json", 2)) == 1


class TestJobs:

    def test_create_job(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        job = db.get_job("job1")
        assert job is not None
        assert job["filename"] == "sample.exe"
        assert job["status"] == "running"
        assert job["progress"] == 0

    def test_get_nonexistent_job(self, db):
        assert db.get_job("nonexistent") is None

    def test_update_job_status(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        db.update_job("job1", status="completed", progress=100, step="Complete")
        job = db.get_job("job1")
        assert job["status"] == "completed"
        assert job["progress"] == 100
        assert job["step"] == "Complete"

    def test_update_job_error(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        db.update_job("job1", status="error", error="something failed")
        job = db.get_job("job1")
        assert job["status"] == "error"
        assert job["error"] == "something failed"

    def test_get_jobs_for_user(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.create_job("job1", 1, "sample1.exe")
        db.create_job("job2", 1, "sample2.exe")
        db.create_job("job3", 2, "sample3.exe")

        user1_jobs = db.get_jobs_for_user(1)
        assert len(user1_jobs) == 2
        assert all(j["user_id"] == 1 for j in user1_jobs)

    def test_get_jobs_for_admin(self, db):
        db.create_user("user1", "pass123")
        db.create_user("user2", "pass123")
        db.create_job("job1", 1, "sample1.exe")
        db.create_job("job2", 2, "sample2.exe")

        all_jobs = db.get_jobs_for_user(1, include_admin=True)
        assert len(all_jobs) == 2

    def test_mark_stale_jobs_interrupted(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        db.create_job("job2", 1, "sample2.exe")
        db.update_job("job2", status="paused")

        db.mark_stale_jobs_interrupted()

        j1 = db.get_job("job1")
        j2 = db.get_job("job2")
        assert j1["status"] == "interrupted"
        assert j2["status"] == "interrupted"

    def test_mark_stale_jobs_preserves_completed(self, db):
        db.create_user("user1", "pass123")
        db.create_job("job1", 1, "sample.exe")
        db.update_job("job1", status="completed", progress=100)

        db.mark_stale_jobs_interrupted()

        job = db.get_job("job1")
        assert job["status"] == "completed"
