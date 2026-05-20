# SecureVault — Setup Guide

---

## Prerequisites

- Python 3.9 or higher → [python.org](https://python.org)
- Git → [git-scm.com](https://git-scm.com)

Verify both are installed:

```bash
python --version
git --version
```

---

## 1. Clone the repository

```bash
git clone https://github.com/pilcoluccia/Cyber.git
cd Cyber/SecureVault
```

---

## 2. Create virtual environment

```bash
# Create
python -m venv .venv

# Activate on Windows
.venv\Scripts\activate

# Activate on macOS / Linux
source .venv/bin/activate
```

> You will know it is active because `(.venv)` appears at the start of the terminal prompt.

---

## 3. Install dependencies

```bash
pip install -r requirements.txt
```

Installs these security libraries:

| Library | Purpose |
|---|---|
| `cryptography` | AES-256-GCM encryption and PBKDF2 key derivation |
| `bcrypt` | Secure password hashing |
| `pyotp` | Generate and verify 2FA codes (TOTP) |
| `qrcode` + `Pillow` | Display the QR code for the authenticator app |

---

## 4. Run the application

```bash
python main.py
```

---

## 5. What happens the first time?

The application **does not open the window yet**. It first asks you to create an admin account directly in the terminal:

```
============================================================
  SecureVault – First Run Setup
  No admin account found. Please create one now.
============================================================
Admin username: admin
Admin password:
Confirm password:

[+] Admin account 'admin' created successfully.
    You can now log in via the GUI.
```

The password must have at least 12 characters, uppercase, lowercase, a digit, and a special character.
Valid example: `Admin@Secure123!`

After creating the admin, **the graphical window opens** and you can log in.

> This terminal prompt only appears **once**. On subsequent runs the app opens the GUI directly.

---

## 6. Subsequent runs

```bash
python main.py   # opens the GUI directly, no terminal step
```

---

## 7. Run the tests

```bash
python -m pytest tests/ -v
```

### What are the tests for?

The tests **do not test the visual interface** — they verify that the security controls work correctly in an automated way:

| Test file | What it verifies |
|---|---|
| `tests/test_auth.py` | Login, registration, lockout after 5 attempts, 2FA, roles, sessions |
| `tests/test_crypto.py` | Encryption and decryption correctness, wrong password rejection, tampered file detection |
| `tests/test_security.py` | SQL injection, XSS, and path traversal all fail |

### Expected result

```
96 passed, 36 subtests passed in ~34 seconds
```

If you see that result, **all security logic is working correctly**.

---

## 8. CI/CD Pipeline (GitHub Actions)

Every `git push` to the repository automatically triggers 3 security checks on GitHub:

| Job | Tool | What it does |
|---|---|---|
| `security-tests` | pytest | Runs all 96 automated tests |
| `sast-bandit` | Bandit | Scans the code for security vulnerabilities |
| `dependency-check` | pip-audit | Audits dependencies against known CVEs |

View results: repository on GitHub → **Actions** tab → green = all good, red = something failed.

---

## Project structure

```
SecureVault/
├── main.py              ← Entry point — run this
├── config.py            ← Security parameters
├── auth.py              ← Login, 2FA, roles, sessions
├── crypto_engine.py     ← AES-256-GCM encryption
├── database.py          ← SQLite database
├── security_logger.py   ← Event logging
├── gui.py               ← Graphical interface (Tkinter)
├── requirements.txt     ← Dependencies
├── tests/               ← Automated tests
├── data/                ← Created on first run (database)
├── logs/                ← Created on first run (logs)
└── keys/                ← Created on first run (encryption keys)
```

> The `data/`, `logs/`, and `keys/` folders are created automatically on first run.

---

## Quick start in 4 commands

```bash
git clone https://github.com/pilcoluccia/Cyber.git
cd Cyber/SecureVault
pip install -r requirements.txt
python main.py
```
