from flask import Flask

from argus.web.auth import login_required, admin_required, current_user, login_user, logout_user


def make_test_app():
    app = Flask(__name__)
    app.config["SECRET_KEY"] = "test-secret"
    app.config["TESTING"] = True

    @app.route("/login")
    def login_page():
        return "login"

    @app.route("/protected")
    @login_required
    def protected():
        return "ok"

    @app.route("/admin-only")
    @admin_required
    def admin_only():
        return "admin ok"

    @app.route("/api/protected")
    @login_required
    def api_protected():
        return "api ok"

    return app


class TestLoginRequired:

    def test_redirects_unauthenticated(self):
        app = make_test_app()
        client = app.test_client()
        resp = client.get("/protected")
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]

    def test_returns_401_for_api(self):
        app = make_test_app()
        client = app.test_client()
        resp = client.get("/api/protected")
        assert resp.status_code == 401

    def test_allows_authenticated(self):
        app = make_test_app()
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["username"] = "testuser"
            sess["role"] = "analyst"
        resp = client.get("/protected")
        assert resp.status_code == 200


class TestAdminRequired:

    def test_redirects_unauthenticated(self):
        app = make_test_app()
        client = app.test_client()
        resp = client.get("/admin-only")
        assert resp.status_code == 302

    def test_forbidden_for_analyst(self):
        app = make_test_app()
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["username"] = "analyst1"
            sess["role"] = "analyst"
        resp = client.get("/admin-only")
        assert resp.status_code == 403

    def test_allows_admin(self):
        app = make_test_app()
        client = app.test_client()
        with client.session_transaction() as sess:
            sess["user_id"] = 1
            sess["username"] = "admin1"
            sess["role"] = "admin"
        resp = client.get("/admin-only")
        assert resp.status_code == 200


class TestSessionManagement:

    def test_login_user_sets_session(self):
        app = make_test_app()
        client = app.test_client()
        with app.test_request_context():
            login_user({"id": 1, "username": "testuser", "role": "analyst"})
            from flask import session
            assert session["user_id"] == 1
            assert session["username"] == "testuser"
            assert session["role"] == "analyst"

    def test_logout_user_clears_session(self):
        app = make_test_app()
        with app.test_request_context():
            from flask import session
            session["user_id"] = 1
            session["username"] = "testuser"
            logout_user()
            assert "user_id" not in session


class TestCurrentUser:

    def test_returns_none_when_not_logged_in(self):
        app = make_test_app()
        with app.test_request_context():
            assert current_user() is None

    def test_returns_none_when_no_session(self):
        app = make_test_app()
        with app.test_request_context():
            from flask import session
            assert "user_id" not in session
            assert current_user() is None
