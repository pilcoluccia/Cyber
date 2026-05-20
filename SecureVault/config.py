"""
SecureVault - Security Configuration Module
============================================
All security-sensitive parameters are centralized here so they can be
audited, reviewed, and adjusted in a single location.
Environment variables override defaults for deployment flexibility.

SSDLC Phase: Design & Architecture (Phase 2)
"""

import os
from pathlib import Path

# ---------------------------------------------------------------------------
# Application directories
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).parent.resolve()
DATA_DIR = BASE_DIR / "data"
LOG_DIR  = BASE_DIR / "logs"
KEY_DIR  = BASE_DIR / "keys"

# Create required directories on import (fail-safe initialization)
for _dir in (DATA_DIR, LOG_DIR, KEY_DIR):
    _dir.mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
DATABASE_PATH     = DATA_DIR / "securevault.db"
DATABASE_KEY_PATH = KEY_DIR  / "db.key"

# ---------------------------------------------------------------------------
# Session management
# Auto-lock after inactivity to limit exposure from unattended sessions.
# ---------------------------------------------------------------------------
SESSION_TIMEOUT_SECONDS  = int(os.environ.get("SV_SESSION_TIMEOUT",  "300"))  # 5 min
MAX_LOGIN_ATTEMPTS       = int(os.environ.get("SV_MAX_LOGIN_ATTEMPTS", "5"))
LOCKOUT_DURATION_SECONDS = int(os.environ.get("SV_LOCKOUT_DURATION",  "900"))  # 15 min

# ---------------------------------------------------------------------------
# Key derivation (PBKDF2-HMAC-SHA256)
# 100 000 iterations is the NIST SP 800-132 recommended minimum for SHA-256.
# Increase this value as hardware improves to maintain brute-force resistance.
# ---------------------------------------------------------------------------
PBKDF2_ITERATIONS = int(os.environ.get("SV_PBKDF2_ITERATIONS", "100000"))
PBKDF2_HASH       = "sha256"
KEY_LENGTH        = 32  # 256-bit key

# ---------------------------------------------------------------------------
# AES-256-GCM parameters
# GCM provides both confidentiality and authenticity (AEAD).
# 96-bit nonce is the recommended size for GCM per NIST SP 800-38D.
# ---------------------------------------------------------------------------
AES_KEY_SIZE   = 32  # 256 bits
GCM_NONCE_SIZE = 12  # 96 bits
SALT_SIZE      = 16  # 128-bit random salt per file

# ---------------------------------------------------------------------------
# File encryption
# ---------------------------------------------------------------------------
ENCRYPTED_FILE_EXTENSION = ".vault"
# Three-pass overwrite before deletion reduces forensic recovery risk.
SECURE_DELETE_PASSES = 3

# ---------------------------------------------------------------------------
# Logging
# Rotating handler prevents unbounded disk consumption.
# ---------------------------------------------------------------------------
LOG_FILE_PATH     = LOG_DIR / "securevault.log"
AUDIT_LOG_PATH    = LOG_DIR / "audit.log"
MAX_LOG_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB per log file
LOG_BACKUP_COUNT  = 5                   # keep 5 rotated files

# ---------------------------------------------------------------------------
# TOTP (RFC 6238 – Time-based One-Time Password)
# ---------------------------------------------------------------------------
TOTP_ISSUER   = "SecureVault"
TOTP_DIGITS   = 6
TOTP_INTERVAL = 30  # seconds

# ---------------------------------------------------------------------------
# Role-Based Access Control
# Principle of least privilege: users get the minimum permissions required.
# ---------------------------------------------------------------------------
ROLES: dict = {
    "admin": {
        "level": 2,
        "permissions": ["encrypt", "decrypt", "manage_users", "view_audit"],
    },
    "user": {
        "level": 1,
        "permissions": ["encrypt", "decrypt"],
    },
}

# ---------------------------------------------------------------------------
# Password policy
# Strong defaults to prevent weak credentials entering the system.
# ---------------------------------------------------------------------------
MIN_PASSWORD_LENGTH        = 12
PASSWORD_REQUIRE_UPPERCASE = True
PASSWORD_REQUIRE_LOWERCASE = True
PASSWORD_REQUIRE_DIGITS    = True
PASSWORD_REQUIRE_SPECIAL   = True
SPECIAL_CHARS              = "!@#$%^&*()_+-=[]{}|;:,.<>?"

# ---------------------------------------------------------------------------
# Input validation limits
# Hard caps on user-supplied strings prevent buffer-abuse and DoS.
# ---------------------------------------------------------------------------
MAX_USERNAME_LENGTH   = 64
MIN_USERNAME_LENGTH   = 3
MAX_FILE_PATH_LENGTH  = 4096
ALLOWED_USERNAME_CHARS = (
    "abcdefghijklmnopqrstuvwxyz"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "0123456789_-."
)
