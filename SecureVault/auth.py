"""
SecureVault - Authentication Module
=====================================
Implements the full authentication stack:

  * Password hashing with bcrypt (cost factor 12)
  * Registration with server-side password policy enforcement
  * Login with brute-force protection (account lockout)
  * Two-Factor Authentication via TOTP (RFC 6238) using pyotp
  * QR code generation for authenticator app enrollment
  * Role-Based Access Control (RBAC) permission checks
  * Session management with inactivity timeout

Security design notes
---------------------
- bcrypt's built-in salt means identical passwords produce different hashes.
- Account lockout uses server-side timestamps, not client-side flags, so a
  client cannot bypass it by clearing a cookie.
- Session tokens are 256-bit random values (secrets.token_hex(32)).
- TOTP window=1 allows ±30 s clock skew without enlarging the attack window
  further.
- Python str objects are immutable and may be interned by the interpreter,
  so in-memory clearing of str values is not reliably possible. Sensitive
  data is passed as bytes only at the bcrypt boundary, and references are
  dropped as early as possible to shorten the GC window.

SSDLC Phase: Implementation (Phase 4)
"""

import re
import secrets
import socket
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple

import bcrypt
import pyotp
import qrcode
from PIL import Image

from config import (
    ALLOWED_USERNAME_CHARS,
    KEY_LENGTH,
    LOCKOUT_DURATION_SECONDS,
    MAX_LOGIN_ATTEMPTS,
    MAX_USERNAME_LENGTH,
    MIN_PASSWORD_LENGTH,
    MIN_USERNAME_LENGTH,
    PASSWORD_REQUIRE_DIGITS,
    PASSWORD_REQUIRE_LOWERCASE,
    PASSWORD_REQUIRE_SPECIAL,
    PASSWORD_REQUIRE_UPPERCASE,
    ROLES,
    SESSION_TIMEOUT_SECONDS,
    SPECIAL_CHARS,
    TOTP_ISSUER,
)
from database import Database
from security_logger import get_logger

_logger = get_logger()
_db = Database()


# ---------------------------------------------------------------------------
# Data transfer objects
# ---------------------------------------------------------------------------

@dataclass
class AuthResult:
    """Encapsulates the outcome of an authentication operation."""
    success: bool
    message: str
    user_id: Optional[int] = None
    username: Optional[str] = None
    role: Optional[str] = None
    requires_2fa: bool = False
    session_token: Optional[str] = None


@dataclass
class Session:
    """Represents an authenticated user session."""
    user_id: int
    username: str
    role: str
    token: str
    created_at: datetime
    last_activity: datetime
    permissions: list = field(default_factory=list)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def validate_username(username: str) -> Tuple[bool, str]:
    """
    Enforce username policy.
    Returns (valid: bool, reason: str).
    Strict whitelist of allowed characters prevents injection payloads.
    """
    if not username or not isinstance(username, str):
        return False, "Username must be a non-empty string."
    if len(username) < MIN_USERNAME_LENGTH:
        return False, f"Username must be at least {MIN_USERNAME_LENGTH} characters."
    if len(username) > MAX_USERNAME_LENGTH:
        return False, f"Username must not exceed {MAX_USERNAME_LENGTH} characters."
    for ch in username:
        if ch not in ALLOWED_USERNAME_CHARS:
            return False, "Username contains disallowed characters."
    return True, ""


def validate_password(password: str) -> Tuple[bool, str]:
    """
    Enforce password complexity policy.
    Returns (valid: bool, reason: str).
    Policy is configurable via config.py without code changes.
    """
    if not password or not isinstance(password, str):
        return False, "Password must be a non-empty string."
    if len(password) < MIN_PASSWORD_LENGTH:
        return False, f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if PASSWORD_REQUIRE_UPPERCASE and not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if PASSWORD_REQUIRE_LOWERCASE and not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if PASSWORD_REQUIRE_DIGITS and not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if PASSWORD_REQUIRE_SPECIAL and not any(ch in SPECIAL_CHARS for ch in password):
        return False, f"Password must contain at least one special character ({SPECIAL_CHARS})."
    return True, ""


def _sanitize_input(value: str, max_length: int = 256) -> str:
    """Strip leading/trailing whitespace and truncate to *max_length*."""
    return value.strip()[:max_length] if isinstance(value, str) else ""


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

def hash_password(password: str) -> str:
    """
    Hash *password* using bcrypt with cost factor 12.
    bcrypt automatically generates and embeds a unique salt, so calling this
    twice with the same password yields different hashes.
    Cost factor 12 requires ~250 ms per hash on modern hardware, making
    offline dictionary attacks impractical.
    """
    return bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt(rounds=12)
    ).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    """
    Verify a plaintext password against a stored bcrypt hash.
    Uses constant-time comparison internally (bcrypt library behaviour).
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except Exception:
        return False




# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_user(
    username: str, password: str, role: str = "user"
) -> AuthResult:
    """
    Register a new user account.

    Steps:
      1. Validate username and password against policy.
      2. Verify the role exists in the RBAC configuration.
      3. Hash the password with bcrypt.
      4. Persist the user record.
      5. Audit the event.
    """
    username = _sanitize_input(username)
    role     = _sanitize_input(role)

    # Validate inputs
    ok, msg = validate_username(username)
    if not ok:
        _logger.log_input_validation_failure(None, "username", msg)
        return AuthResult(success=False, message=msg)

    ok, msg = validate_password(password)
    if not ok:
        _logger.log_input_validation_failure(username, "password", msg)
        return AuthResult(success=False, message=msg)

    # Role must exist
    if role not in ROLES:
        return AuthResult(success=False, message="Invalid role specified.")

    # Hash and store; password reference dropped immediately after this line
    pwd_hash = hash_password(password)
    user_id = _db.create_user(username, pwd_hash, role)
    if user_id is None:
        return AuthResult(success=False, message="Username already exists.")

    _db.log_event("REGISTER", user_id=user_id, username=username, success=True)
    _logger.log_security_event("REGISTER", username, "new account created")
    return AuthResult(success=True, message="Account created successfully.", user_id=user_id)


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------

def login(username: str, password: str) -> AuthResult:
    """
    Authenticate a user with username and password.

    Brute-force protection:
      * Failed attempts are counted per user.
      * After MAX_LOGIN_ATTEMPTS failures the account is locked for
        LOCKOUT_DURATION_SECONDS seconds.
      * Lockout state is stored in the database so it survives restarts.

    The error message deliberately does NOT distinguish between
    "user not found" and "wrong password" to prevent user enumeration.
    """
    username = _sanitize_input(username)
    hostname = _get_hostname()

    user = _db.get_user_by_username(username)

    # Unknown user – still consume bcrypt time to prevent timing attacks
    if user is None:
        dummy_hash = hash_password("dummy_timing_protection")
        verify_password(password, dummy_hash)
        _db.log_event("LOGIN_FAIL", username=username, ip_address=hostname, success=False)
        _logger.log_login_attempt(username, False, "user not found")
        return AuthResult(success=False, message="Invalid username or password.")

    # Account disabled
    if not user["is_active"]:
        _logger.log_login_attempt(username, False, "account disabled")
        return AuthResult(success=False, message="Account is disabled. Contact an administrator.")

    # Check lockout
    lockout_result = _check_lockout(user, username)
    if lockout_result is not None:
        return lockout_result

    # Verify password
    if not verify_password(password, user["password_hash"]):
        attempts = _db.increment_failed_attempts(username)
        _db.log_event("LOGIN_FAIL", user_id=user["id"], username=username,
                      ip_address=hostname, success=False)
        _logger.log_login_attempt(username, False, f"bad password (attempt {attempts})")

        if attempts >= MAX_LOGIN_ATTEMPTS:
            _lock_account(username, user["id"])
            return AuthResult(
                success=False,
                message="Too many failed attempts. Account locked for 15 minutes.",
            )

        # Returning identical messages for "user not found" vs "wrong password"
        # prevents user enumeration: an attacker cannot tell whether the account
        # exists by observing different error text.  The remaining-attempts count
        # is logged internally but never exposed to the caller.
        return AuthResult(
            success=False,
            message="Invalid username or password.",
        )

    # Password correct – clear failed attempts
    _db.reset_failed_attempts(username)
    _db.update_user_field(user["id"], "last_login", datetime.now(timezone.utc).replace(tzinfo=None).isoformat())

    _logger.log_login_attempt(username, True)

    # Check if 2FA is required
    if user.get("totp_enabled"):
        return AuthResult(
            success=True,
            message="Password accepted. TOTP verification required.",
            user_id=user["id"],
            username=username,
            role=user["role"],
            requires_2fa=True,
        )

    # Issue session
    token = _db.create_session(user["id"])
    _db.log_event("LOGIN_SUCCESS", user_id=user["id"], username=username,
                  ip_address=hostname, success=True)
    return AuthResult(
        success=True,
        message="Login successful.",
        user_id=user["id"],
        username=username,
        role=user["role"],
        requires_2fa=False,
        session_token=token,
    )


def _check_lockout(user: dict, username: str) -> Optional[AuthResult]:
    """
    Return an AuthResult if the account is currently locked, else None.
    """
    lockout_until = user.get("lockout_until")
    if lockout_until:
        try:
            unlock_time = datetime.fromisoformat(lockout_until)
            if datetime.now(timezone.utc).replace(tzinfo=None) < unlock_time:
                remaining = int((unlock_time - datetime.now(timezone.utc).replace(tzinfo=None)).total_seconds())
                _logger.log_login_attempt(username, False, "account locked")
                return AuthResult(
                    success=False,
                    message=f"Account is locked. Try again in {remaining} seconds.",
                )
            # Lock has expired – reset counter
            _db.reset_failed_attempts(username)
        except ValueError:
            _db.reset_failed_attempts(username)
    return None


def _lock_account(username: str, user_id: int) -> None:
    """Apply lockout timestamp and invalidate all sessions."""
    until = (
        datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(seconds=LOCKOUT_DURATION_SECONDS)
    ).isoformat()
    _db.set_lockout(username, until)
    _db.invalidate_user_sessions(user_id)
    _logger.log_account_lockout(username)
    _db.log_event("ACCOUNT_LOCKOUT", user_id=user_id, username=username, success=False)


# ---------------------------------------------------------------------------
# Two-Factor Authentication (TOTP)
# ---------------------------------------------------------------------------

def generate_totp_secret(user_id: int, username: str) -> Tuple[str, str]:
    """
    Generate a new TOTP secret, persist it (encrypted), and return
    (secret, otpauth_uri) so the caller can render a QR code.
    The secret is NOT yet marked as enabled; that happens after the user
    verifies the first code in confirm_totp_setup().
    """
    secret = pyotp.random_base32()
    totp   = pyotp.TOTP(secret)
    uri    = totp.provisioning_uri(name=username, issuer_name=TOTP_ISSUER)

    _db.set_totp_secret(user_id, secret)
    _logger.log_2fa_event(username, "SETUP_INITIATED", True)
    return secret, uri


def generate_totp_qr_image(uri: str) -> Image.Image:
    """
    Generate a QR code PIL Image from an otpauth:// URI.
    The image is returned to the GUI layer for display; it is never written
    to disk to avoid leaving the secret in temporary files.
    """
    qr = qrcode.QRCode(
        version=1,
        error_correction=qrcode.constants.ERROR_CORRECT_L,
        box_size=10,
        border=4,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def confirm_totp_setup(user_id: int, username: str, code: str) -> bool:
    """
    Verify the first TOTP code entered by the user to confirm that their
    authenticator app is correctly enrolled.  On success, mark TOTP as
    enabled for the account.
    """
    secret = _db.get_totp_secret(user_id)
    if not secret:
        return False
    totp = pyotp.TOTP(secret)
    # window=1 allows ±30 s clock skew between client and server
    if totp.verify(code, valid_window=1):
        _db.enable_totp(user_id)
        _logger.log_2fa_event(username, "SETUP_CONFIRMED", True)
        _db.log_event("2FA_ENABLED", user_id=user_id, username=username)
        return True
    _logger.log_2fa_event(username, "SETUP_CONFIRM_FAIL", False)
    return False


def verify_totp(user_id: int, username: str, code: str) -> AuthResult:
    """
    Verify a TOTP code during login.
    On success, issues a new session token and returns a complete AuthResult.
    """
    code = _sanitize_input(code, max_length=8)

    secret = _db.get_totp_secret(user_id)
    if not secret:
        _logger.log_2fa_event(username, "VERIFY_NO_SECRET", False)
        return AuthResult(success=False, message="2FA configuration error.")

    totp = pyotp.TOTP(secret)
    if not totp.verify(code, valid_window=1):
        _logger.log_2fa_event(username, "VERIFY_FAIL", False)
        _db.log_event("2FA_FAIL", user_id=user_id, username=username, success=False)
        return AuthResult(success=False, message="Invalid authentication code.")

    user = _db.get_user_by_id(user_id)
    token = _db.create_session(user_id)
    _logger.log_2fa_event(username, "VERIFY_SUCCESS", True)
    _db.log_event("LOGIN_SUCCESS_2FA", user_id=user_id, username=username, success=True)

    return AuthResult(
        success=True,
        message="Authentication successful.",
        user_id=user_id,
        username=username,
        role=user["role"],
        requires_2fa=False,
        session_token=token,
    )


# ---------------------------------------------------------------------------
# Session management
# ---------------------------------------------------------------------------

def validate_session(token: str) -> Optional[Session]:
    """
    Validate a session token and return a Session object, or None if the
    session is expired, invalid, or the user account is disabled.

    Inactivity timeout is enforced here: if last_activity is older than
    SESSION_TIMEOUT_SECONDS the session is invalidated.
    """
    if not token:
        return None

    session_row = _db.get_session(token)
    if not session_row:
        return None

    # Check inactivity timeout
    try:
        last_activity = datetime.fromisoformat(session_row["last_activity"])
    except ValueError:
        _db.invalidate_session(token)
        return None

    if (datetime.now(timezone.utc).replace(tzinfo=None) - last_activity).total_seconds() > SESSION_TIMEOUT_SECONDS:
        _db.invalidate_session(token)
        user_row = _db.get_user_by_id(session_row["user_id"])
        uname = user_row["username"] if user_row else "unknown"
        _logger.log_session_timeout(uname)
        return None

    # Verify the owning account is still active
    user = _db.get_user_by_id(session_row["user_id"])
    if not user or not user["is_active"]:
        _db.invalidate_session(token)
        return None

    # Refresh activity timestamp (sliding window)
    _db.update_session_activity(token)

    permissions = ROLES.get(user["role"], {}).get("permissions", [])
    return Session(
        user_id=user["id"],
        username=user["username"],
        role=user["role"],
        token=token,
        created_at=datetime.fromisoformat(session_row["created_at"]),
        last_activity=datetime.now(timezone.utc).replace(tzinfo=None),
        permissions=permissions,
    )


def logout(token: str, username: str) -> None:
    """Invalidate the session and log the logout event."""
    _db.invalidate_session(token)
    _logger.log_logout(username)
    _db.log_event("LOGOUT", username=username)


# ---------------------------------------------------------------------------
# RBAC
# ---------------------------------------------------------------------------

def has_permission(session: Session, permission: str) -> bool:
    """Return True if *session* includes *permission*."""
    return permission in session.permissions


def require_permission(session: Session, permission: str) -> None:
    """
    Raise PermissionError if *session* lacks *permission*.
    Used as a guard at the start of privileged operations.
    """
    if not has_permission(session, permission):
        _logger.log_security_event(
            "PERMISSION_DENIED",
            session.username,
            f"required={permission} role={session.role}",
            success=False,
            level="warning",
        )
        raise PermissionError(
            f"Your account does not have '{permission}' permission."
        )


# ---------------------------------------------------------------------------
# Admin helpers
# ---------------------------------------------------------------------------

def admin_set_user_active(
    admin_session: Session, target_username: str, active: bool
) -> bool:
    """
    Enable or disable a user account.  Requires admin role.
    """
    require_permission(admin_session, "manage_users")

    user = _db.get_user_by_username(target_username)
    if not user:
        return False

    result = _db.set_user_active(user["id"], active)
    if result:
        action = "ENABLE_USER" if active else "DISABLE_USER"
        _logger.log_admin_action(admin_session.username, action, target_username)
        _db.log_event(
            action,
            user_id=admin_session.user_id,
            username=admin_session.username,
            details=f"target={target_username}",
        )
        if not active:
            _db.invalidate_user_sessions(user["id"])
    return result


def admin_get_all_users(admin_session: Session) -> list:
    """Return all user records.  Requires admin role."""
    require_permission(admin_session, "manage_users")
    return _db.get_all_users()


# ---------------------------------------------------------------------------
# Utilities
# ---------------------------------------------------------------------------

def _get_hostname() -> str:
    """Return the machine hostname for audit log enrichment."""
    try:
        return socket.gethostname()
    except Exception:
        return "unknown"
