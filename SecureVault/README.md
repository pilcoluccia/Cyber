# SecureVault – Secure File Encryption Tool

A production-grade desktop application for encrypting and decrypting files,
built as a complete demonstration of the **Secure Software Development
Lifecycle (SSDLC)** across all seven phases.

---

## Features

| Security Control | Implementation |
|---|---|
| **AES-256-GCM encryption** | `cryptography` library (AEAD – no unauthenticated modes) |
| **Key derivation** | PBKDF2-HMAC-SHA256, 100 000 iterations, per-file random salt |
| **File integrity** | HMAC-SHA256 over salt ‖ nonce ‖ ciphertext (defence-in-depth) |
| **Password hashing** | bcrypt, cost factor 12 (adaptive, brute-force resistant) |
| **Two-Factor Authentication** | TOTP (RFC 6238) via pyotp + QR enrollment |
| **Role-Based Access Control** | Roles: `admin` (manage users, view all logs) / `user` (encrypt/decrypt) |
| **Brute-force protection** | Account lockout after 5 failed attempts (15-minute window) |
| **Session management** | 256-bit random tokens, 5-minute inactivity timeout |
| **SQL injection prevention** | Parameterised queries only; no string interpolation in SQL |
| **Path traversal prevention** | `Path.resolve()` + length limits on all file paths |
| **Input validation** | Strict whitelist for usernames; password complexity policy enforced |
| **Secure deletion** | 3-pass random overwrite before `unlink` |
| **Encrypted DB fields** | TOTP secrets encrypted with Fernet before storage |
| **Audit logging** | Every security event timestamped, user-attributed, and log-rotated |
| **Principle of least privilege** | Users cannot access admin panel or view other users' logs |
| **Fail-secure errors** | Generic user-facing messages; details only in log file |

---

## SSDLC Phases

| Phase | Activity | Artefact |
|---|---|---|
| 1 – Requirements | Security requirements elicited | This README, inline comments |
| 2 – Design | Threat model, RBAC design, crypto algorithm selection | `config.py` |
| 3 – Architecture | Module separation, DB schema, file format spec | Module docstrings |
| 4 – Implementation | Secure coding (parameterised queries, input validation, AEAD) | All `.py` files |
| 5 – Verification | Unit tests for auth, crypto, and security properties | `tests/` |
| 6 – Deployment | Dependency checks on startup, first-run admin setup | `main.py` |
| 7 – Maintenance | Rotating log files, configurable parameters via env vars | `config.py`, `security_logger.py` |

---

## Project Structure

```
SecureVault/
├── main.py              – Entry point; dependency checks + first-run setup
├── config.py            – All security parameters (single source of truth)
├── auth.py              – Registration, login, 2FA, RBAC, session management
├── crypto_engine.py     – AES-256-GCM encrypt/decrypt, secure deletion
├── database.py          – SQLite with parameterised queries + field encryption
├── security_logger.py   – Rotating structured security event logger
├── gui.py               – Tkinter GUI (login, register, 2FA, dashboard, admin)
├── requirements.txt     – Pinned dependencies
└── tests/
    ├── test_auth.py     – Authentication, lockout, TOTP, RBAC, session tests
    ├── test_crypto.py   – Encryption, decryption, integrity, secure delete tests
    └── test_security.py – SQL injection, XSS, path traversal, session forgery tests
```

---

## Installation

### Prerequisites

- Python 3.9 or newer
- pip

### Steps

```bash
# 1. Clone or extract the project
cd SecureVault

# 2. (Recommended) Create a virtual environment
python -m venv .venv
source .venv/bin/activate      # Linux / macOS
.venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install -r requirements.txt
```

---

## Running the Application

```bash
python main.py
```

On first run you will be prompted in the terminal to create an **admin account**.
The GUI opens after that.

### Environment variable overrides

| Variable | Default | Description |
|---|---|---|
| `SV_SESSION_TIMEOUT` | `300` | Session inactivity timeout (seconds) |
| `SV_MAX_LOGIN_ATTEMPTS` | `5` | Failed attempts before lockout |
| `SV_LOCKOUT_DURATION` | `900` | Lockout duration (seconds) |
| `SV_PBKDF2_ITERATIONS` | `100000` | PBKDF2 iteration count |

Example:
```bash
SV_PBKDF2_ITERATIONS=200000 python main.py
```

---

## Usage Guide

### Encrypting a file

1. Log in.
2. Click **Encrypt File**.
3. Select any file.
4. Enter an encryption password (this is separate from your login password).
5. A `.vault` file is created in the same directory.

### Decrypting a file

1. Log in.
2. Click **Decrypt File**.
3. Select a `.vault` file.
4. Enter the same password used to encrypt it.
5. The original file is restored.

### Setting up Two-Factor Authentication

1. Log in.
2. Click **Setup 2FA**.
3. Scan the QR code with Google Authenticator, Authy, or any TOTP app.
4. Enter the 6-digit code to confirm.

### Admin panel

Admin accounts see an **Admin Panel** button that allows:
- Viewing all user accounts
- Enabling / disabling accounts
- Viewing the full audit log

---

## Running Tests

```bash
# Run all tests
python -m pytest tests/ -v

# Run with coverage report
python -m pytest tests/ --cov=. --cov-report=term-missing

# Run a single suite
python -m pytest tests/test_crypto.py -v
```

---

## Encrypted File Format

```
┌─────────────────────────────────────────────────────┐
│ MAGIC       4 bytes   b"SVLT"                       │
│ VERSION     1 byte    0x01                          │
│ SALT       16 bytes   random per file               │
│ NONCE      12 bytes   random per encryption         │
│ HMAC       32 bytes   HMAC-SHA256(salt‖nonce‖ct)    │
│ CIPHERTEXT  N bytes   AES-256-GCM output + 16b tag  │
└─────────────────────────────────────────────────────┘
```

---

## Security Notes

- **Encryption passwords** are not stored anywhere. If you forget the password
  used to encrypt a file, the file cannot be recovered.
- **Login passwords** are stored as bcrypt hashes only.
- The database encryption key is stored in `keys/db.key`. Back this up; if it
  is lost, the TOTP secrets in the database cannot be decrypted.
- On SSDs, `secure_delete` overwrites the logical file three times. Due to
  wear-levelling, the physical cells may not be overwritten. Full-disk
  encryption is the recommended complement.
- Log files in `logs/` contain usernames and actions but never passwords or
  file contents.

---

## Dependencies

| Package | Version | Purpose |
|---|---|---|
| `cryptography` | ≥ 42.0 | AES-256-GCM, PBKDF2, Fernet |
| `bcrypt` | ≥ 4.1 | Password hashing |
| `pyotp` | ≥ 2.9 | TOTP generation and verification |
| `qrcode[pil]` | ≥ 7.4 | QR code image generation |
| `Pillow` | ≥ 10.2 | Image handling for QR display |
| `tkinter` | stdlib | GUI (no external GUI library) |
| `sqlite3` | stdlib | Database |

---

## Licence

For educational use — University Cybersecurity Assessment.
