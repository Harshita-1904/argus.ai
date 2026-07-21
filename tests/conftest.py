import os
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture
def tmp_db_path(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "test_argus.db"

    import argus.config as config
    import argus.web.db as db_module

    monkeypatch.setattr(config, "DATA_DIR", data_dir)
    monkeypatch.setattr(config, "DB_PATH", db_path)
    monkeypatch.setattr(db_module, "DATA_DIR", data_dir)
    monkeypatch.setattr(db_module, "DB_PATH", db_path)
    monkeypatch.setattr(db_module, "_initialized", False)

    return db_path


@pytest.fixture
def db(tmp_db_path):
    import argus.web.db as db_module
    db_module.init_db()
    return db_module


@pytest.fixture
def app(tmp_db_path, monkeypatch):
    monkeypatch.setenv("FLASK_SECRET_KEY", "test-secret-key-for-testing")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "admin123")
    monkeypatch.setenv("ARGUS_TESTING", "1")

    import argus.web.db as db_module
    db_module._initialized = False
    db_module.init_db()

    from argus.web.app import create_app
    flask_app = create_app()
    flask_app.config["TESTING"] = True
    flask_app.config["WTF_CSRF_ENABLED"] = False
    return flask_app


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def analyst_user(db):
    db.create_user("analyst1", "password123", role="analyst")
    return db.verify_user("analyst1", "password123")


@pytest.fixture
def admin_user(db):
    db.create_user("admin1", "password123", role="admin")
    return db.verify_user("admin1", "password123")


@pytest.fixture
def auth_client(client, analyst_user):
    with client.session_transaction() as sess:
        sess["user_id"] = analyst_user["id"]
        sess["username"] = analyst_user["username"]
        sess["role"] = analyst_user["role"]
    return client


@pytest.fixture
def admin_client(client, admin_user):
    with client.session_transaction() as sess:
        sess["user_id"] = admin_user["id"]
        sess["username"] = admin_user["username"]
        sess["role"] = admin_user["role"]
    return client
