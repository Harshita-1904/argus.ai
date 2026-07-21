import logging
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime

from werkzeug.security import generate_password_hash, check_password_hash

from argus.config import DB_PATH, DATA_DIR

logger = logging.getLogger(__name__)

_initialized = False


def _get_connection():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def get_db():
    conn = _get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    global _initialized
    if _initialized:
        return

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    with get_db() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'analyst',
                created_at TEXT DEFAULT (datetime('now')),
                last_login TEXT
            );

            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                owner_id INTEGER NOT NULL,
                sha256 TEXT,
                original_filename TEXT,
                malware_family TEXT DEFAULT 'Unknown',
                family_match_confidence TEXT DEFAULT '0%',
                obfuscation_detected TEXT DEFAULT 'No',
                ghidra_available INTEGER DEFAULT 0,
                ttps_count INTEGER DEFAULT 0,
                is_benign INTEGER DEFAULT 0,
                analysis_confidence TEXT DEFAULT 'full',
                generated_at TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (owner_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS chat_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_filename TEXT NOT NULL,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE TABLE IF NOT EXISTS jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                job_id TEXT UNIQUE NOT NULL,
                user_id INTEGER NOT NULL,
                filename TEXT,
                status TEXT DEFAULT 'running',
                progress INTEGER DEFAULT 0,
                step TEXT DEFAULT 'Starting...',
                started TEXT,
                completed TEXT,
                report_path TEXT,
                error TEXT,
                is_large_file INTEGER DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );

            CREATE INDEX IF NOT EXISTS idx_reports_owner ON reports(owner_id);
            CREATE INDEX IF NOT EXISTS idx_reports_filename ON reports(filename);
            CREATE INDEX IF NOT EXISTS idx_chat_user_report ON chat_history(user_id, report_filename);
            CREATE INDEX IF NOT EXISTS idx_jobs_user ON jobs(user_id);
            CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);
        """)

        _migrate_report_columns(conn)

    _create_default_admin()
    _initialized = True
    logger.info("Database initialized at %s", DB_PATH)


def _migrate_report_columns(conn):
    existing = {row["name"] for row in conn.execute("PRAGMA table_info(reports)").fetchall()}
    new_cols = {
        "malware_family": "TEXT DEFAULT 'Unknown'",
        "family_match_confidence": "TEXT DEFAULT '0%'",
        "obfuscation_detected": "TEXT DEFAULT 'No'",
        "ghidra_available": "INTEGER DEFAULT 0",
        "ttps_count": "INTEGER DEFAULT 0",
        "is_benign": "INTEGER DEFAULT 0",
        "analysis_confidence": "TEXT DEFAULT 'full'",
        "generated_at": "TEXT",
    }
    for col, typedef in new_cols.items():
        if col not in existing:
            conn.execute(f"ALTER TABLE reports ADD COLUMN {col} {typedef}")
            logger.info("Added column %s to reports table", col)


def _create_default_admin():
    admin_username = os.environ.get("ADMIN_USERNAME", "admin")
    admin_password = os.environ.get("ADMIN_PASSWORD", "")

    if not admin_password:
        logger.warning("ADMIN_PASSWORD not set — skipping default admin creation")
        return

    with get_db() as conn:
        existing = conn.execute("SELECT id FROM users WHERE username = ?", (admin_username,)).fetchone()
        if existing:
            return

        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'admin')",
            (admin_username, generate_password_hash(admin_password)),
        )
        logger.info("Created default admin user: %s", admin_username)


def create_user(username, password, role="analyst"):
    with get_db() as conn:
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                (username, generate_password_hash(password), role),
            )
            return True
        except sqlite3.IntegrityError:
            return False


def verify_user(username, password):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()

    if row and check_password_hash(row["password_hash"], password):
        with get_db() as conn:
            conn.execute(
                "UPDATE users SET last_login = ? WHERE id = ?",
                (datetime.now().isoformat(), row["id"]),
            )
        return {
            "id": row["id"],
            "username": row["username"],
            "role": row["role"],
        }
    return None


def get_user(user_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at, last_login FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
    if row:
        return dict(row)
    return None


def get_all_users():
    with get_db() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at, last_login FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def delete_user(user_id):
    with get_db() as conn:
        conn.execute("DELETE FROM chat_history WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM reports WHERE owner_id = ?", (user_id,))
        conn.execute("DELETE FROM jobs WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))


def update_user_role(user_id, role):
    with get_db() as conn:
        conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))


def update_password(user_id, new_password):
    with get_db() as conn:
        conn.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user_id),
        )


def add_report(filename, owner_id, sha256=None, original_filename=None,
               malware_family='Unknown', family_match_confidence='0%',
               obfuscation_detected='No', ghidra_available=False,
               ttps_count=0, is_benign=False, analysis_confidence='full',
               generated_at=None):
    with get_db() as conn:
        conn.execute(
            """INSERT INTO reports
               (filename, owner_id, sha256, original_filename,
                malware_family, family_match_confidence, obfuscation_detected,
                ghidra_available, ttps_count, is_benign, analysis_confidence,
                generated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (filename, owner_id, sha256, original_filename,
             malware_family, family_match_confidence, obfuscation_detected,
             int(ghidra_available), ttps_count, int(is_benign),
             analysis_confidence, generated_at),
        )


def get_reports_for_user(user_id, include_admin=False):
    with get_db() as conn:
        if include_admin:
            rows = conn.execute(
                "SELECT filename, owner_id, sha256, original_filename, created_at FROM reports ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT filename, owner_id, sha256, original_filename, created_at FROM reports WHERE owner_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_reports_with_metadata(user_id, include_admin=False):
    cols = ("filename, owner_id, sha256, original_filename, "
            "malware_family, family_match_confidence, obfuscation_detected, "
            "ghidra_available, ttps_count, is_benign, analysis_confidence, "
            "generated_at, created_at")
    with get_db() as conn:
        if include_admin:
            rows = conn.execute(
                f"SELECT {cols} FROM reports ORDER BY created_at DESC"
            ).fetchall()
        else:
            rows = conn.execute(
                f"SELECT {cols} FROM reports WHERE owner_id = ? ORDER BY created_at DESC",
                (user_id,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_report_owner(filename):
    with get_db() as conn:
        row = conn.execute(
            "SELECT owner_id FROM reports WHERE filename = ?",
            (filename,),
        ).fetchone()
    return row["owner_id"] if row else None


def delete_report_record(filename):
    with get_db() as conn:
        conn.execute("DELETE FROM reports WHERE filename = ?", (filename,))
        conn.execute("DELETE FROM chat_history WHERE report_filename = ?", (filename,))


def add_chat_message(report_filename, user_id, role, content):
    with get_db() as conn:
        conn.execute(
            "INSERT INTO chat_history (report_filename, user_id, role, content) VALUES (?, ?, ?, ?)",
            (report_filename, user_id, role, content),
        )


def get_chat_history(report_filename, user_id, limit=20):
    with get_db() as conn:
        rows = conn.execute(
            "SELECT role, content FROM chat_history WHERE report_filename = ? AND user_id = ? ORDER BY id DESC LIMIT ?",
            (report_filename, user_id, limit * 2),
        ).fetchall()
    return list(reversed([dict(r) for r in rows]))


def clear_chat_history(report_filename, user_id):
    with get_db() as conn:
        conn.execute(
            "DELETE FROM chat_history WHERE report_filename = ? AND user_id = ?",
            (report_filename, user_id),
        )


def create_job(job_id, user_id, filename, is_large_file=False):
    with get_db() as conn:
        conn.execute(
            """INSERT INTO jobs (job_id, user_id, filename, status, progress, step, started, is_large_file)
               VALUES (?, ?, ?, 'running', 0, 'Starting...', ?, ?)""",
            (job_id, user_id, filename, datetime.now().isoformat(), int(is_large_file)),
        )


def update_job(job_id, **fields):
    if not fields:
        return
    allowed = {'status', 'progress', 'step', 'completed', 'report_path', 'error'}
    updates = {k: v for k, v in fields.items() if k in allowed}
    if not updates:
        return
    set_clause = ", ".join(f"{k} = ?" for k in updates)
    params = list(updates.values()) + [job_id]
    with get_db() as conn:
        conn.execute(f"UPDATE jobs SET {set_clause} WHERE job_id = ?", params)


def get_job(job_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT job_id, user_id, filename, status, progress, step, started, completed, report_path, error, is_large_file FROM jobs WHERE job_id = ?",
            (job_id,),
        ).fetchone()
    return dict(row) if row else None


def get_jobs_for_user(user_id, include_admin=False, limit=50):
    with get_db() as conn:
        if include_admin:
            rows = conn.execute(
                "SELECT job_id, user_id, filename, status, progress, step, started, completed, report_path, error, is_large_file FROM jobs ORDER BY started DESC LIMIT ?",
                (limit,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT job_id, user_id, filename, status, progress, step, started, completed, report_path, error, is_large_file FROM jobs WHERE user_id = ? ORDER BY started DESC LIMIT ?",
                (user_id, limit),
            ).fetchall()
    return [dict(r) for r in rows]


def mark_stale_jobs_interrupted():
    with get_db() as conn:
        conn.execute(
            "UPDATE jobs SET status = 'interrupted', step = 'Server restarted' WHERE status IN ('running', 'paused', 'stopping', 'queued')"
        )


def get_active_jobs_for_user(user_id, include_admin=False):
    with get_db() as conn:
        if include_admin:
            rows = conn.execute(
                "SELECT job_id, user_id, filename, status, progress, step, started FROM jobs "
                "WHERE status IN ('running', 'queued', 'paused') ORDER BY started ASC"
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT job_id, user_id, filename, status, progress, step, started FROM jobs "
                "WHERE status IN ('running', 'queued', 'paused') AND user_id = ? ORDER BY started ASC",
                (user_id,),
            ).fetchall()
    return [dict(r) for r in rows]


def get_queue_position(job_id, started_ts, user_id):
    with get_db() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS pos FROM jobs WHERE status = 'queued' AND started < ? AND user_id = ?",
            (started_ts, user_id),
        ).fetchone()
    return row['pos'] if row else 0


def import_legacy_reports(reports_dir):
    """Scan output/reports/*.json and insert DB records for any not yet tracked.

    Assigns owner_id to the admin user (or first user by id if no admin exists).
    Extracts sha256 and original_filename from the JSON content.
    """
    import json
    from pathlib import Path

    reports_path = Path(reports_dir)
    if not reports_path.exists():
        return

    with get_db() as conn:
        admin_row = conn.execute(
            "SELECT id FROM users WHERE role = 'admin' ORDER BY id LIMIT 1"
        ).fetchone()
        if admin_row:
            owner_id = admin_row["id"]
        else:
            first_user = conn.execute(
                "SELECT id FROM users ORDER BY id LIMIT 1"
            ).fetchone()
            if first_user:
                owner_id = first_user["id"]
            else:
                logger.warning("No users found — skipping legacy report import")
                return

        existing = {row["filename"] for row in conn.execute("SELECT filename FROM reports").fetchall()}

        imported = 0
        for f in sorted(reports_path.glob("*.json"), key=lambda x: x.stat().st_mtime):
            if f.name in existing:
                continue
            try:
                with open(f) as fp:
                    data = json.load(fp)
                sha256 = data.get("file_information", {}).get("hashes", {}).get("sha256")
                original_filename = (
                    data.get("report_metadata", {}).get("sample_file")
                    or data.get("file_information", {}).get("file_name")
                )
                raw_conf = data.get("family_match_confidence", "0%")
                conf_map = {"High": "90%", "Medium": "50%", "Low": "20%"}
                normalized_conf = conf_map.get(raw_conf, raw_conf) if not raw_conf.strip().endswith("%") else raw_conf
                conn.execute(
                    """INSERT INTO reports
                       (filename, owner_id, sha256, original_filename,
                        malware_family, family_match_confidence, obfuscation_detected,
                        ghidra_available, ttps_count, is_benign, analysis_confidence,
                        generated_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (f.name, owner_id, sha256, original_filename,
                     data.get("malware_family", "Unknown"),
                     normalized_conf,
                     data.get("obfuscation_detected", "No"),
                     int(data.get("ghidra_analysis", {}).get("available", False)),
                     len(data.get("ttps", [])),
                     int(data.get("is_benign", False)),
                     data.get("analysis_confidence", "full"),
                     data.get("report_metadata", {}).get("generated_at")),
                )
                imported += 1
            except Exception:
                continue

        if imported:
            logger.info("Imported %d legacy reports (owner_id=%d)", imported, owner_id)
