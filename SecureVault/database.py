"""
SecureVault - Database Module
==============================
Manages all SQLite persistence with the following security controls:

  * Parameterized queries everywhere – no string interpolation in SQL
  * Field-level encryption for secrets (TOTP keys) via Fernet
  * Whitelisted column updates to prevent mass-assignment attacks
  * WAL journal mode for integrity on crash
  * Foreign-key enforcement

SSDLC Phase: Implementation (Phase 4)
"""

import sqlite3
import os
import secrets
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

from cryptography.fernet import Fernet

from config import DATABASE_PATH, DATABASE_KEY_PATH, KEY_DIR

logger = logging.getLogger("securevault.database")


# ---------------------------------------------------------------------------
# Field-level encryption helpers
# ---------------------------------------------------------------------------

def _load_or_create_db_key() -> bytes:
    """
    Load the Fernet key used for field-level encryption, or create it on first
    run.  The key file is restricted to owner-read-only on POSIX systems.
    Storing the key separately from the database means an attacker who steals
    only the database file cannot decrypt sensitive fields.
    """
    if DATABASE_KEY_PATH.exists():
        with open(DATABASE_KEY_PATH, "rb") as fh:
            return fh.read()

    key = Fernet.generate_key()
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    with open(DATABASE_KEY_PATH, "wb") as fh:
        fh.write(key)
    # Restrict permissions on POSIX (no-op on Windows)
    try:
        os.chmod(DATABASE_KEY_PATH, 0o600)
    except (AttributeError, OSError):
        pass
    return key


_DB_KEY = _load_or_create_db_key()
_CIPHER = Fernet(_DB_KEY)


def encrypt_field(plaintext: str) -> str:
    """Encrypt a sensitive field value before storing it in the database."""
    return _CIPHER.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_field(ciphertext: str) -> str:
    """Decrypt a field value retrieved from the database."""
    return _CIPHER.decrypt(ciphertext.encode("ascii")).decode("utf-8")


# ---------------------------------------------------------------------------
# Database class
# ---------------------------------------------------------------------------

class Database:
    """
    Central database access object for SecureVault.

    Every public method uses parameterized queries exclusively.
    No raw SQL string formatting is performed with user-supplied data.
    """

    def __init__(self) -> None:
        """Initialize the database and ensure all tables exist."""
        self._db_path = str(DATABASE_PATH)
        self._init_schema()

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """
        Return a connection with security-oriented PRAGMAs applied.
        WAL mode prevents data loss on unclean shutdown.
        Foreign keys must be enabled per connection in SQLite.
        """
        conn = sqlite3.connect(self._db_path, detect_types=sqlite3.PARSE_DECLTYPES)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _init_schema(self) -> None:
        """Create tables and indexes if they do not already exist."""
        ddl = """
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        TEXT    NOT NULL UNIQUE,
            password_hash   TEXT    NOT NULL,
            role            TEXT    NOT NULL DEFAULT 'user',
            totp_secret     TEXT,
            totp_enabled    INTEGER NOT NULL DEFAULT 0,
            is_active       INTEGER NOT NULL DEFAULT 1,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            lockout_until   TEXT,
            created_at      TEXT    NOT NULL,
            last_login      TEXT
        );

        CREATE TABLE IF NOT EXISTS sessions (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id        INTEGER NOT NULL,
            session_token  TEXT    NOT NULL UNIQUE,
            created_at     TEXT    NOT NULL,
            last_activity  TEXT    NOT NULL,
            is_active      INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp   TEXT    NOT NULL,
            user_id     INTEGER,
            username    TEXT,
            action      TEXT    NOT NULL,
            details     TEXT,
            ip_address  TEXT,
            success     INTEGER NOT NULL DEFAULT 1,
            FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_username    ON users(username);
        CREATE INDEX IF NOT EXISTS idx_sessions_token    ON sessions(session_token);
        CREATE INDEX IF NOT EXISTS idx_sessions_user     ON sessions(user_id);
        CREATE INDEX IF NOT EXISTS idx_audit_timestamp   ON audit_logs(timestamp);
        CREATE INDEX IF NOT EXISTS idx_audit_user        ON audit_logs(user_id);
        """
        with self._connect() as conn:
            conn.executescript(ddl)

    # ------------------------------------------------------------------
    # User operations
    # ------------------------------------------------------------------

    def create_user(
        self, username: str, password_hash: str, role: str = "user"
    ) -> Optional[int]:
        """
        Insert a new user row.  Returns the new row ID, or None if the
        username already exists (unique constraint violation).
        """
        try:
            with self._connect() as conn:
                cur = conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at)"
                    " VALUES (?, ?, ?, ?)",
                    (username, password_hash, role, datetime.now(timezone.utc).replace(tzinfo=None).isoformat()),
                )
                return cur.lastrowid
        except sqlite3.IntegrityError:
            logger.warning("create_user: duplicate username '%s'", username)
            return None
        except Exception as exc:
            logger.error("create_user error: %s", exc)
            return None

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        """Return the user row for *username*, or None if not found."""
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM users WHERE username = ?", (username,)
                ).fetchone()
                return dict(row) if row else None
        except Exception as exc:
            logger.error("get_user_by_username error: %s", exc)
            return None

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Return the user row for *user_id*, or None if not found."""
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM users WHERE id = ?", (user_id,)
                ).fetchone()
                return dict(row) if row else None
        except Exception as exc:
            logger.error("get_user_by_id error: %s", exc)
            return None

    def get_all_users(self) -> List[Dict[str, Any]]:
        """
        Return a list of all user rows, excluding the password hash.
        Intended for admin user-management view only.
        """
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT id, username, role, is_active, failed_attempts,"
                    "       lockout_until, created_at, last_login"
                    " FROM users ORDER BY username"
                ).fetchall()
                return [dict(r) for r in rows]
        except Exception as exc:
            logger.error("get_all_users error: %s", exc)
            return []

    def update_user_field(self, user_id: int, field: str, value: Any) -> bool:
        """
        Update a single column for a user.

        Only columns in the explicit whitelist are accepted.
        This prevents an attacker-controlled field name from being used
        to overwrite arbitrary columns (mass-assignment protection).
        """
        _allowed = {
            "password_hash", "totp_secret", "totp_enabled",
            "is_active", "failed_attempts", "lockout_until", "last_login",
        }
        if field not in _allowed:
            logger.warning("update_user_field: rejected non-whitelisted field '%s'", field)
            return False
        try:
            with self._connect() as conn:
                conn.execute(
                    f"UPDATE users SET {field} = ? WHERE id = ?",  # noqa: S608 – field whitelisted above
                    (value, user_id),
                )
                return True
        except Exception as exc:
            logger.error("update_user_field error: %s", exc)
            return False

    def increment_failed_attempts(self, username: str) -> int:
        """Increment and return the failed-login counter for *username*."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE users SET failed_attempts = failed_attempts + 1"
                    " WHERE username = ?",
                    (username,),
                )
                row = conn.execute(
                    "SELECT failed_attempts FROM users WHERE username = ?",
                    (username,),
                ).fetchone()
                return row["failed_attempts"] if row else 0
        except Exception as exc:
            logger.error("increment_failed_attempts error: %s", exc)
            return 0

    def reset_failed_attempts(self, username: str) -> bool:
        """Reset the failed-login counter and clear any lockout timestamp."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE users SET failed_attempts = 0, lockout_until = NULL"
                    " WHERE username = ?",
                    (username,),
                )
                return True
        except Exception as exc:
            logger.error("reset_failed_attempts error: %s", exc)
            return False

    def set_lockout(self, username: str, lockout_until: str) -> bool:
        """Set the lockout expiry ISO timestamp for *username*."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE users SET lockout_until = ? WHERE username = ?",
                    (lockout_until, username),
                )
                return True
        except Exception as exc:
            logger.error("set_lockout error: %s", exc)
            return False

    # TOTP helpers ---------------------------------------------------------

    def set_totp_secret(self, user_id: int, secret: str) -> bool:
        """Encrypt and persist the TOTP secret for *user_id*."""
        return self.update_user_field(user_id, "totp_secret", encrypt_field(secret))

    def get_totp_secret(self, user_id: int) -> Optional[str]:
        """Retrieve and decrypt the TOTP secret for *user_id*."""
        user = self.get_user_by_id(user_id)
        if not user or not user.get("totp_secret"):
            return None
        try:
            return decrypt_field(user["totp_secret"])
        except Exception:
            return None

    def enable_totp(self, user_id: int) -> bool:
        """Mark TOTP as enabled for *user_id*."""
        return self.update_user_field(user_id, "totp_enabled", 1)

    def set_user_active(self, user_id: int, active: bool) -> bool:
        """Enable or disable a user account (admin action)."""
        return self.update_user_field(user_id, "is_active", 1 if active else 0)

    # ------------------------------------------------------------------
    # Session operations
    # ------------------------------------------------------------------

    def create_session(self, user_id: int) -> str:
        """
        Invalidate any existing sessions for *user_id*, then create a new
        one.  Returns the opaque 64-hex-character session token.

        Using secrets.token_hex(32) produces a 256-bit random value,
        which is computationally infeasible to guess or brute-force.
        """
        token = secrets.token_hex(32)
        now = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE sessions SET is_active = 0 WHERE user_id = ?",
                    (user_id,),
                )
                conn.execute(
                    "INSERT INTO sessions"
                    " (user_id, session_token, created_at, last_activity, is_active)"
                    " VALUES (?, ?, ?, ?, 1)",
                    (user_id, token, now, now),
                )
        except Exception as exc:
            logger.error("create_session error: %s", exc)
        return token

    def get_session(self, token: str) -> Optional[Dict[str, Any]]:
        """Return the active session row for *token*, or None."""
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM sessions WHERE session_token = ? AND is_active = 1",
                    (token,),
                ).fetchone()
                return dict(row) if row else None
        except Exception as exc:
            logger.error("get_session error: %s", exc)
            return None

    def update_session_activity(self, token: str) -> bool:
        """Refresh the last-activity timestamp to extend the session window."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE sessions SET last_activity = ? WHERE session_token = ?",
                    (datetime.now(timezone.utc).replace(tzinfo=None).isoformat(), token),
                )
                return True
        except Exception as exc:
            logger.error("update_session_activity error: %s", exc)
            return False

    def invalidate_session(self, token: str) -> bool:
        """Mark a single session as inactive (logout)."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE sessions SET is_active = 0 WHERE session_token = ?",
                    (token,),
                )
                return True
        except Exception as exc:
            logger.error("invalidate_session error: %s", exc)
            return False

    def invalidate_user_sessions(self, user_id: int) -> bool:
        """Force-logout all sessions for *user_id* (admin / lockout action)."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "UPDATE sessions SET is_active = 0 WHERE user_id = ?",
                    (user_id,),
                )
                return True
        except Exception as exc:
            logger.error("invalidate_user_sessions error: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Audit log operations
    # ------------------------------------------------------------------

    def log_event(
        self,
        action: str,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        details: Optional[str] = None,
        ip_address: Optional[str] = None,
        success: bool = True,
    ) -> bool:
        """Insert a security event row into audit_logs."""
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO audit_logs"
                    " (timestamp, user_id, username, action, details, ip_address, success)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
                        user_id,
                        username,
                        action,
                        details,
                        ip_address,
                        1 if success else 0,
                    ),
                )
                return True
        except Exception as exc:
            logger.error("log_event error: %s", exc)
            return False

    def get_audit_logs(
        self, limit: int = 200, user_id: Optional[int] = None
    ) -> List[Dict[str, Any]]:
        """
        Return audit log rows in reverse-chronological order.
        When *user_id* is supplied, results are filtered to that user;
        otherwise all rows are returned (admin view).
        """
        try:
            with self._connect() as conn:
                if user_id is not None:
                    rows = conn.execute(
                        "SELECT * FROM audit_logs WHERE user_id = ?"
                        " ORDER BY timestamp DESC LIMIT ?",
                        (user_id, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                        (limit,),
                    ).fetchall()
                return [dict(r) for r in rows]
        except Exception as exc:
            logger.error("get_audit_logs error: %s", exc)
            return []
