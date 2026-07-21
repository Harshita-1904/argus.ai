class TestPublicRoutes:

    def test_health_no_auth(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert b"ok" in resp.data

    def test_dashboard_redirects_when_not_authed(self, client):
        resp = client.get("/")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_login_get(self, client):
        resp = client.get("/login")
        assert resp.status_code == 200

    def test_login_post_valid(self, client, db):
        db.create_user("user1", "pass123")
        resp = client.post("/login", data={"username": "user1", "password": "pass123"})
        assert resp.status_code == 302
        assert "/login" not in resp.headers["Location"]

    def test_login_post_invalid(self, client):
        resp = client.post("/login", data={"username": "nobody", "password": "wrong"})
        assert resp.status_code == 200
        assert b"Invalid" in resp.data

    def test_register_get(self, client):
        resp = client.get("/register")
        assert resp.status_code == 200

    def test_register_post_creates_user(self, client, db):
        resp = client.post("/register", data={
            "username": "newuser",
            "password": "pass123",
            "confirm_password": "pass123",
        })
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]
        assert db.verify_user("newuser", "pass123") is not None

    def test_register_password_mismatch(self, client):
        resp = client.post("/register", data={
            "username": "newuser",
            "password": "pass123",
            "confirm_password": "different",
        })
        assert resp.status_code == 200
        assert b"do not match" in resp.data

    def test_register_short_username(self, client):
        resp = client.post("/register", data={
            "username": "ab",
            "password": "pass123",
            "confirm_password": "pass123",
        })
        assert resp.status_code == 200
        assert b"at least 3" in resp.data

    def test_register_short_password(self, client):
        resp = client.post("/register", data={
            "username": "validuser",
            "password": "short",
            "confirm_password": "short",
        })
        assert resp.status_code == 200
        assert b"at least 6" in resp.data

    def test_logout_clears_session(self, auth_client):
        resp = auth_client.post("/logout", follow_redirects=False)
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]


class TestProtectedRoutes:

    def test_dashboard_accessible_when_authed(self, auth_client):
        resp = auth_client.get("/")
        assert resp.status_code == 200

    def test_reports_page_requires_auth(self, client):
        resp = client.get("/reports")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_reports_page_accessible_when_authed(self, auth_client):
        resp = auth_client.get("/reports")
        assert resp.status_code == 200

    def test_analyze_page_requires_auth(self, client):
        resp = client.get("/analyze")
        assert resp.status_code == 302

    def test_analyze_page_accessible_when_authed(self, auth_client):
        resp = auth_client.get("/analyze")
        assert resp.status_code == 200

    def test_yara_page_requires_auth(self, client):
        resp = client.get("/yara")
        assert resp.status_code == 302

    def test_settings_page_requires_auth(self, client):
        resp = client.get("/settings")
        assert resp.status_code == 302

    def test_api_job_status_404(self, auth_client):
        resp = auth_client.get("/api/job/nonexistent")
        assert resp.status_code == 404


class TestAdminRoutes:

    def test_admin_users_requires_admin(self, auth_client):
        resp = auth_client.get("/admin/users")
        assert resp.status_code == 403

    def test_admin_users_accessible_by_admin(self, admin_client):
        resp = admin_client.get("/admin/users")
        assert resp.status_code == 200

    def test_admin_delete_user(self, admin_client, db):
        db.create_user("to_delete", "pass123")
        user = db.verify_user("to_delete", "pass123")
        resp = admin_client.post(f"/admin/users/{user['id']}/delete")
        assert resp.status_code == 302
        assert db.get_user(user["id"]) is None

    def test_admin_cannot_delete_self(self, admin_client, db):
        with admin_client.session_transaction() as sess:
            admin_id = sess["user_id"]
        resp = admin_client.post(f"/admin/users/{admin_id}/delete")
        assert resp.status_code == 302
        assert db.get_user(admin_id) is not None

    def test_admin_reset_password(self, admin_client, db):
        db.create_user("to_reset", "pass123")
        user = db.verify_user("to_reset", "pass123")
        resp = admin_client.post(
            f"/admin/users/{user['id']}/reset-password",
            data={"password": "newpass456"},
        )
        assert resp.status_code == 302
        assert db.verify_user("to_reset", "pass123") is None
        assert db.verify_user("to_reset", "newpass456") is not None

    def test_admin_reset_password_too_short(self, admin_client, db):
        db.create_user("to_reset2", "pass123")
        user = db.verify_user("to_reset2", "pass123")
        resp = admin_client.post(
            f"/admin/users/{user['id']}/reset-password",
            data={"password": "short"},
        )
        assert resp.status_code == 302
        assert db.verify_user("to_reset2", "pass123") is not None


class TestPathTraversal:

    def test_report_view_blocks_traversal(self, auth_client):
        resp = auth_client.get("/report/../../etc/passwd")
        assert resp.status_code == 404

    def test_report_download_blocks_traversal(self, auth_client):
        resp = auth_client.get("/report/../../etc/passwd/download/json")
        assert resp.status_code == 404

    def test_graph_blocks_traversal(self, auth_client):
        resp = auth_client.get("/api/graph/../../etc/passwd")
        assert resp.status_code == 404


class TestJobStatusFallback:

    def test_job_status_returns_db_job(self, auth_client, db, analyst_user):
        uid = analyst_user["id"]
        db.create_job("testjob123", uid, "sample.exe")
        db.update_job("testjob123", status="completed", progress=100)
        resp = auth_client.get("/api/job/testjob123")
        assert resp.status_code == 200
        import json
        data = json.loads(resp.data)
        assert data["status"] == "completed"
        assert data["progress"] == 100
