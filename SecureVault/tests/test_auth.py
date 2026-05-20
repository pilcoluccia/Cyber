"""
SecureVault – Authentication Test Suite
=========================================
Covers:
  * User registration (valid, duplicate, policy violations)
  * Login (success, wrong password, user enumeration timing)
  * Account lockout after MAX_LOGIN_ATTEMPTS failures
  * TOTP setup and verification
  * RBAC permission checks
  * Session creation, validation, and inactivity timeout

SSDLC Phase: Verification & Validation (Phase 5)
"""

import sys
import os
import time
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

# ---------------------------------------------------------------------------
# Path setup: add the project root so imports resolve correctly
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).parent.parent))

# Redirect all data/log/key paths to a temporary directory so tests do not
# pollute the real application data.
_TMP_DIR = Path(tempfile.mkdtemp(prefix="sv_test_"))

import config
config.DATA_DIR = _TMP_DIR / "data"
config.LOG_DIR  = _TMP_DIR / "logs"
config.KEY_DIR  = _TMP_DIR / "keys"
config.DATABASE_PATH     = config.DATA_DIR / "test.db"
config.DATABASE_KEY_PATH = config.KEY_DIR  / "db.key"
config.LOG_FILE_PATH     = config.LOG_DIR  / "test.log"
config.AUDIT_LOG_PATH    = config.LOG_DIR  / "audit.log"

for d in (config.DATA_DIR, config.LOG_DIR, config.KEY_DIR):
    d.mkdir(parents=True, exist_ok=True)

# Now import modules that depend on config
import auth
from auth import (
    register_user, login, validate_session, logout,
    has_permission, require_permission,
    generate_totp_secret, confirm_totp_setup, verify_totp,
    validate_username, validate_password,
)
from database import Database
import pyotp


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_COUNTER = 0

def _unique(prefix: str = "user") -> str:
    """Return a unique username for each test."""
    global _COUNTER
    _COUNTER += 1
    return f"{prefix}_{_COUNTER}"


def _register_and_login(username: str, password: str, role: str = "user"):
    """Convenience: register a user and return a successful login AuthResult."""
    register_user(username, password, role)
    return login(username, password)


STRONG_PW = "Secure@Pass123!"


# ---------------------------------------------------------------------------
# Registration tests
# ---------------------------------------------------------------------------

class TestRegistration(unittest.TestCase):

    def test_successful_registration(self):
        username = _unique()
        result = register_user(username, STRONG_PW)
        self.assertTrue(result.success)
        self.assertIsNotNone(result.user_id)

    def test_duplicate_username_rejected(self):
        username = _unique()
        register_user(username, STRONG_PW)
        result = register_user(username, STRONG_PW)
        self.assertFalse(result.success)
        self.assertIn("already exists", result.message.lower())

    def test_weak_password_too_short(self):
        result = register_user(_unique(), "Short1!")
        self.assertFalse(result.success)

    def test_weak_password_no_uppercase(self):
        result = register_user(_unique(), "secure@pass123!")
        self.assertFalse(result.success)

    def test_weak_password_no_digit(self):
        result = register_user(_unique(), "Secure@Password!")
        self.assertFalse(result.success)

    def test_weak_password_no_special_char(self):
        result = register_user(_unique(), "SecurePassword123")
        self.assertFalse(result.success)

    def test_invalid_username_too_short(self):
        result = register_user("ab", STRONG_PW)
        self.assertFalse(result.success)

    def test_invalid_username_special_chars(self):
        result = register_user("user<script>", STRONG_PW)
        self.assertFalse(result.success)

    def test_invalid_username_sql_injection(self):
        # SQL injection in username should be rejected by username validator
        result = register_user("' OR '1'='1", STRONG_PW)
        self.assertFalse(result.success)

    def test_invalid_role_rejected(self):
        result = register_user(_unique(), STRONG_PW, role="superuser")
        self.assertFalse(result.success)

    def test_admin_role_creation(self):
        username = _unique("admin")
        result = register_user(username, STRONG_PW, role="admin")
        self.assertTrue(result.success)
        db = Database()
        user = db.get_user_by_username(username)
        self.assertEqual(user["role"], "admin")


# ---------------------------------------------------------------------------
# Login tests
# ---------------------------------------------------------------------------

class TestLogin(unittest.TestCase):

    def test_successful_login(self):
        username = _unique()
        register_user(username, STRONG_PW)
        result = login(username, STRONG_PW)
        self.assertTrue(result.success)
        self.assertIsNotNone(result.session_token)

    def test_wrong_password(self):
        username = _unique()
        register_user(username, STRONG_PW)
        result = login(username, "WrongPassword1!")
        self.assertFalse(result.success)

    def test_nonexistent_user(self):
        result = login("ghost_user_xyz", STRONG_PW)
        self.assertFalse(result.success)

    def test_user_enumeration_resistance(self):
        """
        Error messages must not reveal whether the username or password
        was wrong (prevents user enumeration attacks).
        """
        username = _unique()
        register_user(username, STRONG_PW)
        bad_user_msg = login("no_such_user_xyz", STRONG_PW).message
        bad_pass_msg = login(username, "WrongPass1!XYZ").message
        # Both messages should be identical or at least not distinguish user/pw
        self.assertEqual(bad_user_msg, bad_pass_msg)

    def test_disabled_account_blocked(self):
        username = _unique()
        result = register_user(username, STRONG_PW)
        db = Database()
        db.set_user_active(result.user_id, False)
        login_result = login(username, STRONG_PW)
        self.assertFalse(login_result.success)
        self.assertIn("disabled", login_result.message.lower())

    def test_empty_credentials_rejected(self):
        r1 = login("", STRONG_PW)
        r2 = login(_unique(), "")
        self.assertFalse(r1.success)
        self.assertFalse(r2.success)


# ---------------------------------------------------------------------------
# Account lockout tests
# ---------------------------------------------------------------------------

class TestAccountLockout(unittest.TestCase):

    def test_lockout_after_max_attempts(self):
        username = _unique()
        register_user(username, STRONG_PW)
        max_att = config.MAX_LOGIN_ATTEMPTS
        for _ in range(max_att):
            login(username, "WrongPass1!")
        # Next attempt should indicate lockout
        result = login(username, STRONG_PW)
        self.assertFalse(result.success)
        self.assertTrue(
            "locked" in result.message.lower() or "too many" in result.message.lower()
        )

    def test_counter_resets_on_success(self):
        username = _unique()
        register_user(username, STRONG_PW)
        # Fail twice then succeed
        login(username, "WrongPass1!")
        login(username, "WrongPass1!")
        login(username, STRONG_PW)  # success
        db = Database()
        user = db.get_user_by_username(username)
        self.assertEqual(user["failed_attempts"], 0)

    def test_lockout_does_not_expire_immediately(self):
        """Locked account should remain locked before the lockout window elapses."""
        username = _unique()
        register_user(username, STRONG_PW)
        for _ in range(config.MAX_LOGIN_ATTEMPTS):
            login(username, "WrongPass1!")
        result = login(username, STRONG_PW)
        self.assertFalse(result.success)


# ---------------------------------------------------------------------------
# TOTP / 2FA tests
# ---------------------------------------------------------------------------

class TestTOTP(unittest.TestCase):

    def setUp(self):
        self.username = _unique("totp_user")
        result = register_user(self.username, STRONG_PW)
        self.user_id = result.user_id

    def test_totp_setup_and_confirm(self):
        secret, uri = generate_totp_secret(self.user_id, self.username)
        self.assertIsNotNone(secret)
        self.assertIn("otpauth://", uri)
        totp = pyotp.TOTP(secret)
        confirmed = confirm_totp_setup(self.user_id, self.username, totp.now())
        self.assertTrue(confirmed)

    def test_invalid_totp_code_rejected(self):
        generate_totp_secret(self.user_id, self.username)
        confirmed = confirm_totp_setup(self.user_id, self.username, "000000")
        self.assertFalse(confirmed)

    def test_totp_login_flow(self):
        secret, _ = generate_totp_secret(self.user_id, self.username)
        totp = pyotp.TOTP(secret)
        confirm_totp_setup(self.user_id, self.username, totp.now())

        # Login with password should indicate 2FA required
        result = login(self.username, STRONG_PW)
        self.assertTrue(result.success)
        self.assertTrue(result.requires_2fa)

        # Complete login with TOTP
        final = verify_totp(self.user_id, self.username, totp.now())
        self.assertTrue(final.success)
        self.assertIsNotNone(final.session_token)

    def test_wrong_totp_code_at_login(self):
        secret, _ = generate_totp_secret(self.user_id, self.username)
        totp = pyotp.TOTP(secret)
        confirm_totp_setup(self.user_id, self.username, totp.now())

        result = verify_totp(self.user_id, self.username, "111111")
        self.assertFalse(result.success)


# ---------------------------------------------------------------------------
# RBAC tests
# ---------------------------------------------------------------------------

class TestRBAC(unittest.TestCase):

    def _get_session(self, role: str):
        username = _unique(role)
        register_user(username, STRONG_PW, role=role)
        result = login(username, STRONG_PW)
        return validate_session(result.session_token)

    def test_user_has_encrypt_decrypt(self):
        session = self._get_session("user")
        self.assertTrue(has_permission(session, "encrypt"))
        self.assertTrue(has_permission(session, "decrypt"))

    def test_user_lacks_manage_users(self):
        session = self._get_session("user")
        self.assertFalse(has_permission(session, "manage_users"))

    def test_admin_has_all_permissions(self):
        session = self._get_session("admin")
        for perm in config.ROLES["admin"]["permissions"]:
            self.assertTrue(has_permission(session, perm))

    def test_require_permission_raises_for_user(self):
        session = self._get_session("user")
        with self.assertRaises(PermissionError):
            require_permission(session, "manage_users")

    def test_require_permission_passes_for_admin(self):
        session = self._get_session("admin")
        # Should not raise
        require_permission(session, "manage_users")


# ---------------------------------------------------------------------------
# Session tests
# ---------------------------------------------------------------------------

class TestSessionManagement(unittest.TestCase):

    def test_session_created_on_login(self):
        username = _unique()
        register_user(username, STRONG_PW)
        result = login(username, STRONG_PW)
        session = validate_session(result.session_token)
        self.assertIsNotNone(session)
        self.assertEqual(session.username, username)

    def test_invalid_token_returns_none(self):
        session = validate_session("totally_invalid_token_xyz")
        self.assertIsNone(session)

    def test_logout_invalidates_session(self):
        username = _unique()
        register_user(username, STRONG_PW)
        result = login(username, STRONG_PW)
        logout(result.session_token, username)
        session = validate_session(result.session_token)
        self.assertIsNone(session)

    def test_session_timeout(self):
        """Sessions older than SESSION_TIMEOUT_SECONDS must be rejected."""
        username = _unique()
        register_user(username, STRONG_PW)
        result = login(username, STRONG_PW)

        db = Database()
        # Back-date last_activity by more than timeout
        from datetime import datetime, timedelta, timezone
        expired_time = (
            datetime.now(timezone.utc).replace(tzinfo=None)
            - timedelta(seconds=config.SESSION_TIMEOUT_SECONDS + 10)
        ).isoformat()
        with db._connect() as conn:
            conn.execute(
                "UPDATE sessions SET last_activity = ? WHERE session_token = ?",
                (expired_time, result.session_token),
            )

        session = validate_session(result.session_token)
        self.assertIsNone(session)

    def test_disabled_user_session_rejected(self):
        username = _unique()
        result_reg = register_user(username, STRONG_PW)
        result_login = login(username, STRONG_PW)
        token = result_login.session_token

        db = Database()
        db.set_user_active(result_reg.user_id, False)

        session = validate_session(token)
        self.assertIsNone(session)


# ---------------------------------------------------------------------------
# Input validation tests
# ---------------------------------------------------------------------------

class TestInputValidation(unittest.TestCase):

    def test_username_empty(self):
        ok, _ = validate_username("")
        self.assertFalse(ok)

    def test_username_too_long(self):
        ok, _ = validate_username("a" * (config.MAX_USERNAME_LENGTH + 1))
        self.assertFalse(ok)

    def test_username_valid(self):
        ok, _ = validate_username("valid_user.123")
        self.assertTrue(ok)

    def test_password_too_short(self):
        ok, _ = validate_password("Short1!")
        self.assertFalse(ok)

    def test_password_meets_policy(self):
        ok, _ = validate_password(STRONG_PW)
        self.assertTrue(ok)

    def test_empty_password(self):
        ok, _ = validate_password("")
        self.assertFalse(ok)


if __name__ == "__main__":
    unittest.main()
