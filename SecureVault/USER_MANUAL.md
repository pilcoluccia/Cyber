# User Manual — SecureVault
### Secure File Encryption Tool

---

## Table of Contents

1. [What is SecureVault?](#1-what-is-securevault)
2. [System requirements](#2-system-requirements)
3. [Installation](#3-installation)
4. [First run](#4-first-run)
5. [Login screen](#5-login-screen)
6. [Registration screen](#6-registration-screen)
7. [Setting up Two-Factor Authentication (2FA)](#7-setting-up-two-factor-authentication-2fa)
8. [Main dashboard](#8-main-dashboard)
9. [Encrypting a file](#9-encrypting-a-file)
10. [Decrypting a file](#10-decrypting-a-file)
11. [Administration panel](#11-administration-panel)
12. [Logout and session timeout](#12-logout-and-session-timeout)
13. [Running the automated tests](#13-running-the-automated-tests)
14. [Environment variables (advanced configuration)](#14-environment-variables-advanced-configuration)
15. [Generated file structure](#15-generated-file-structure)
16. [Frequently asked questions and common errors](#16-frequently-asked-questions-and-common-errors)
17. [Security controls summary](#17-security-controls-summary)
18. [CI/CD Pipeline (GitHub Actions)](#18-cicd-pipeline-github-actions)

---

## 1. What is SecureVault?

SecureVault is a desktop application that allows you to **encrypt and decrypt any type of file** securely using industry-standard cryptography (AES-256-GCM). Only someone with the correct password can recover the original content.

It includes a complete user management system with:
- Password authentication (hashed with bcrypt)
- Two-factor authentication (2FA/TOTP)
- Roles: `admin` and `user`
- Audit log of all actions
- Automatic brute-force protection

---

## 2. System requirements

| Requirement | Minimum version |
|---|---|
| Python | 3.9 or higher |
| Operating system | Windows 10/11, macOS 12+, Ubuntu 20.04+ |
| Disk space | 50 MB |
| Internet connection | Not required |

---

## 3. Installation

### Step 1 — Verify Python

Open a terminal (CMD, PowerShell, or Terminal) and run:

```bash
python --version
```

It should display `Python 3.9.x` or higher. If not installed, download it from [python.org](https://python.org).

---

### Step 2 — Navigate to the project folder

```bash
cd path/to/SecureVault
```

For example on Windows:
```bash
cd D:\Proyectos\Lucia\Cyber\SecureVault
```

---

### Step 3 — Create a virtual environment (recommended)

```bash
# Create environment
python -m venv .venv

# Activate on Windows
.venv\Scripts\activate

# Activate on macOS / Linux
source .venv/bin/activate
```

> When the environment is active you will see `(.venv)` at the start of the terminal prompt.

---

### Step 4 — Install dependencies

```bash
pip install -r requirements.txt
```

Expected output:
```
Successfully installed bcrypt-4.x cryptography-42.x pyotp-2.x qrcode-7.x Pillow-10.x
```

---

## 4. First run

Run the application with:

```bash
python main.py
```

### On first launch

Since no administrator account exists, the program requests one **in the terminal** before opening the graphical window:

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

> **Note:** The password is not displayed while typing (normal and secure behavior).

### Mandatory password policy

The administrator password must meet:

- Minimum **12 characters**
- At least **1 uppercase letter**
- At least **1 lowercase letter**
- At least **1 digit**
- At least **1 special character** (`!@#$%^&*()_+-=[]{}|;:,.<>?`)

Example of a valid password: `Admin@Secure123!`

---

## 5. Login screen

After creating the administrator (or on subsequent runs), the graphical window opens:

```
┌─────────────────────────────────────┐
│          SecureVault                │
│     Secure File Encryption          │
│                                     │
│  Username: [________________]       │
│  Password: [················]       │
│  □ Show password                    │
│                                     │
│       [      Login      ]           │
│       [  Create Account ]           │
└─────────────────────────────────────┘
```

### Fields

| Field | Description |
|---|---|
| **Username** | Registered username |
| **Password** | Account password |
| **Show password** | Checkbox to show/hide the password on screen |

### Security behavior

- If the username or password are incorrect: `"Invalid username or password."`
- The message is **identical** whether the user does not exist or the password is wrong (prevents an attacker from discovering which accounts exist)
- After **5 failed attempts** the account is automatically locked for **15 minutes**
- You can also press **Enter** on the password field to log in

---

## 6. Registration screen

Accessible from the **Create Account** button on the Login screen.

```
┌─────────────────────────────────────┐
│         Create Account              │
│                                     │
│  Username: [________________]       │
│  Password: [················]       │
│  ✔ At least 12 characters           │
│  ✔ Uppercase letter                 │
│  ✘ Digit                            │
│  ✘ Special character                │
│                                     │
│  Confirm Password: [·············]  │
│  Role: [user ▼]                     │
│                                     │
│       [     Register    ]           │
│       [  Back to Login  ]           │
└─────────────────────────────────────┘
```

### Fields

| Field | Description |
|---|---|
| **Username** | Between 3 and 64 characters. Only letters, numbers, `_`, `-`, `.` |
| **Password** | Must comply with the security policy |
| **Policy indicator** | Updates in real time as the password is typed |
| **Confirm Password** | Must match the previous field exactly |
| **Role** | `user` (file operations) or `admin` (management + audit) |

### Available roles

| Role | Can do |
|---|---|
| `user` | Encrypt files, decrypt files |
| `admin` | All of the above + view all users + view complete audit log + enable/disable accounts |

---

## 7. Setting up Two-Factor Authentication (2FA)

Two-factor authentication adds a second layer of security. In addition to the password, a 6-digit code that changes every 30 seconds is required.

### Initial setup

1. Log in to the application
2. On the Dashboard, click **Setup 2FA**
3. The setup screen opens:

```
┌─────────────────────────────────────────┐
│              Set Up 2FA                 │
│                                         │
│  Scan this QR code with your            │
│  authenticator app                      │
│                                         │
│       ┌─────────────────┐               │
│       │  ▓▓  ▓  ▓▓▓▓▓  │               │
│       │  ▓  ▓▓▓  ▓  ▓  │               │
│       │  ▓▓▓  ▓▓▓  ▓▓  │               │
│       └─────────────────┘               │
│                                         │
│  Manual key: JBSWY3DPEHPK3PXP           │
│                                         │
│  Enter the 6-digit code to confirm:     │
│  [        ]                             │
│                                         │
│   [ Confirm & Enable 2FA ]              │
│   [ Skip (not recommended)]             │
└─────────────────────────────────────────┘
```

4. Scan the QR code with an authenticator app:
   - **Google Authenticator** (Android / iOS)
   - **Authy** (Android / iOS / Desktop)
   - **Microsoft Authenticator**
5. The authenticator app will show a 6-digit code
6. Type that code in the field and click **Confirm & Enable 2FA**

> If you cannot scan the QR code, you can enter the **manual key** directly in the authenticator app.

### Login with 2FA enabled

Once configured, the login process has two steps:

```
Step 1: Username + Password  →  correct
             ↓
Step 2: 6-digit code from authenticator  →  correct
             ↓
         Access granted
```

The code changes every **30 seconds** and is only valid in that interval.

---

## 8. Main dashboard

Main screen after logging in successfully.

```
┌──────────────────────────────────────────────────────────┐
│ SecureVault    lucia | Role: USER              Session: 287s│
├──────────────────────────────────────────────────────────┤
│                                                          │
│  [Encrypt File] [Decrypt File] [Setup 2FA] [Logout]      │
│                                                          │
│  Activity Log                                            │
│ ┌──────────────────────────────────────────────────────┐ │
│ │ [2026-05-19T10:32:01]  LOGIN_SUCCESS      [OK]       │ │
│ │ [2026-05-19T10:33:15]  FILE_ENCRYPT       [OK]  ...  │ │
│ │ [2026-05-19T10:34:02]  FILE_DECRYPT       [OK]  ...  │ │
│ └──────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────┘
```

### Dashboard elements

| Element | Description |
|---|---|
| **Top bar** | Shows username, role, and remaining session time countdown |
| **Session counter** | Countdown in seconds. When it reaches 0 the session is closed automatically |
| **Encrypt File** | Opens the dialog to select and encrypt a file |
| **Decrypt File** | Opens the dialog to select and decrypt a `.vault` file |
| **Setup 2FA** | Configures or reconfigures two-factor authentication |
| **Admin Panel** | Visible only for accounts with `admin` role |
| **Logout** | Closes the session and returns to Login |
| **Activity Log** | Shows the last 50 user actions with date, time, and result |

---

## 9. Encrypting a file

### Step by step

**1.** Click **Encrypt File**

**2.** The file browser opens. Select any file (`.txt`, `.pdf`, `.jpg`, `.docx`, `.zip`, etc.)

**3.** The password dialog opens:

```
┌──────────────────────────────┐
│     Encryption password      │
│                              │
│  [____________________]      │
│                              │
│     [  OK  ]  [ Cancel ]     │
└──────────────────────────────┘
```

> **Important:** This password is **independent** from the login password. It is the key that will be used to encrypt the file. If forgotten, the file **cannot be recovered**.

**4.** After successful encryption, the question appears:

```
┌──────────────────────────────────────────────────────┐
│             Encryption successful                     │
│                                                       │
│  File encrypted successfully:                         │
│  D:\...\document.pdf.vault                            │
│                                                       │
│  Do you want to SECURELY DELETE the original file?    │
│                                                       │
│  Yes → original is overwritten 3 times then deleted   │
│  No  → original file is kept as-is                    │
│                                                       │
│              [ Yes ]  [ No ]                          │
└──────────────────────────────────────────────────────┘
```

| Answer | Result |
|---|---|
| **Yes** | The original file is overwritten 3 times with random data and then deleted. Only the `.vault` remains. |
| **No** | The original file remains intact alongside the `.vault`. Useful to verify the encryption is correct before deleting. |

### Result on disk

```
Before:   document.pdf
After:    document.pdf.vault   ← encrypted file (unreadable without password)
          document.pdf         ← deleted if "Yes" was answered
```

### How it works internally

1. A random **128-bit salt** is generated, unique to this file
2. A 256-bit key is derived from your password + the salt (100,000 PBKDF2 iterations)
3. The file is encrypted with **AES-256-GCM** (encryption + integrity verification)
4. An **HMAC-SHA256** of the result is computed (second integrity layer)
5. Everything is packaged into the `.vault` file

---

## 10. Decrypting a file

### Step by step

**1.** Click **Decrypt File**

**2.** The file browser opens showing only `.vault` files. Select the file to decrypt.

**3.** Enter the password that was used when encrypting

**4.** If the password is correct, the original file is recovered and the question appears:

```
┌──────────────────────────────────────────────────────┐
│             Decryption successful                     │
│                                                       │
│  File decrypted successfully:                         │
│  D:\...\document.pdf                                  │
│                                                       │
│  Do you want to SECURELY DELETE the encrypted         │
│  .vault file?                                         │
│                                                       │
│  Yes → .vault is overwritten 3 times then deleted     │
│  No  → .vault file is kept as-is                      │
│                                                       │
│              [ Yes ]  [ No ]                          │
└──────────────────────────────────────────────────────┘
```

| Answer | Result |
|---|---|
| **Yes** | The `.vault` file is securely deleted. Only the recovered original file remains. |
| **No** | Both files remain on disk. |

### Possible errors when decrypting

| Error shown | Cause |
|---|---|
| `"Wrong password or the file has been tampered with."` | The password is incorrect **or** someone modified the `.vault` file |
| `"Could not decrypt the file."` | The file is corrupted or is not a valid SecureVault file |

> **Security note:** It is not possible to distinguish between "wrong password" and "tampered file" — both cases show the same error to avoid giving clues to an attacker.

---

## 11. Administration panel

Only accessible to users with `admin` role. Accessed from the **Admin Panel** button on the Dashboard.

```
┌────────────────────────────────────────────────────────────────┐
│  Admin Panel                          [ Back to Dashboard ]     │
├────────────────────────────────────────────────────────────────┤
│  ID │ Username │ Role  │ Active │ Failed Attempts │ Last Login  │
│  1  │ admin    │ admin │ Yes    │ 0               │ 2026-05-19  │
│  2  │ lucia    │ user  │ Yes    │ 0               │ 2026-05-19  │
│  3  │ test01   │ user  │ No     │ 5               │ Never       │
├────────────────────────────────────────────────────────────────┤
│  [ Enable Selected ]  [ Disable Selected ]  [ Refresh ]        │
├────────────────────────────────────────────────────────────────┤
│  Audit Log (all users)                                          │
│  [2026-05-19T10:31:00]  admin    LOGIN_SUCCESS        [OK]      │
│  [2026-05-19T10:31:45]  lucia    FILE_ENCRYPT         [OK]      │
│  [2026-05-19T10:32:10]  test01   LOGIN_FAIL            [FAIL]   │
└────────────────────────────────────────────────────────────────┘
```

### User table

| Column | Description |
|---|---|
| **ID** | Unique user identifier |
| **Username** | Username |
| **Role** | `admin` or `user` |
| **Active** | `Yes` = active account / `No` = disabled account |
| **Failed Attempts** | Number of failed login attempts since last success |
| **Last Login** | Date and time of last successful login |

### Available actions

| Button | Action |
|---|---|
| **Enable Selected** | Enables the selected account (if it was disabled) |
| **Disable Selected** | Disables the account. The user will not be able to log in. All their active sessions are invalidated immediately. |
| **Refresh** | Reloads the table with updated data |

> An administrator **cannot disable themselves** — the application prevents this.

### Full audit log

The bottom section shows the last 200 events from **all users** with:
- Exact date and time (ISO format)
- Username
- Action type
- Result (`OK` or `FAIL`)

---

## 12. Logout and session timeout

### Manual logout

Click the **Logout** button on the Dashboard. The session is immediately invalidated and returns to the Login screen.

### Automatic inactivity timeout

If no action is performed for **5 minutes**, the application closes the session automatically:

```
┌────────────────────────────────┐
│         Session Expired        │
│                                │
│  Your session has expired due  │
│  to inactivity. Please log in  │
│  again.                        │
│                                │
│             [ OK ]             │
└────────────────────────────────┘
```

The session counter in the top bar shows the remaining time in seconds. You can watch it count down in real time.

---

## 13. Running the automated tests

The tests automatically verify that all security controls work correctly.

### Run all tests

```bash
python -m pytest tests/ -v
```

### Run by module

```bash
# Authentication tests only
python -m pytest tests/test_auth.py -v

# Cryptographic tests only
python -m pytest tests/test_crypto.py -v

# Security tests only
python -m pytest tests/test_security.py -v
```

### Run with coverage report

```bash
python -m pytest tests/ --cov=. --cov-report=term-missing
```

### Expected result

```
96 passed, 36 subtests passed in ~34 seconds
```

### What each file tests

| File | What it verifies |
|---|---|
| `test_auth.py` | Registration, login, account lockout, TOTP, RBAC, session expiration |
| `test_crypto.py` | Encryption, decryption, tampered file detection, secure deletion |
| `test_security.py` | SQL injection (8 payloads), XSS, null bytes, path traversal, session forgery |

---

## 14. Environment variables (advanced configuration)

Security behavior can be adjusted without modifying the code:

```bash
# Windows PowerShell
$env:SV_SESSION_TIMEOUT = "600"      # Session timeout in seconds (default: 300)
$env:SV_MAX_LOGIN_ATTEMPTS = "3"     # Attempts before lockout (default: 5)
$env:SV_LOCKOUT_DURATION = "1800"    # Lockout duration in seconds (default: 900)
$env:SV_PBKDF2_ITERATIONS = "200000" # Key derivation iterations (default: 100000)

python main.py
```

```bash
# macOS / Linux
SV_SESSION_TIMEOUT=600 SV_MAX_LOGIN_ATTEMPTS=3 python main.py
```

| Variable | Default | Description |
|---|---|---|
| `SV_SESSION_TIMEOUT` | `300` | Seconds of inactivity before closing session |
| `SV_MAX_LOGIN_ATTEMPTS` | `5` | Failed attempts before locking the account |
| `SV_LOCKOUT_DURATION` | `900` | Seconds the account lockout lasts |
| `SV_PBKDF2_ITERATIONS` | `100000` | Iterations to derive the encryption key. More = more secure but slower |

---

## 15. Generated file structure

After using the application, the project folder contains:

```
SecureVault/
│
├── main.py                  ← Entry point
├── auth.py                  ← Authentication module
├── crypto_engine.py         ← Cryptographic engine
├── gui.py                   ← Graphical interface
├── database.py              ← Database
├── security_logger.py       ← Logging system
├── config.py                ← Security configuration
│
├── data/
│   └── securevault.db       ← SQLite database (users, sessions, logs)
│
├── keys/
│   └── db.key               ← Encryption key for sensitive database fields
│                              ⚠️ NEVER share or delete this file
│
├── logs/
│   ├── securevault.log      ← General application log
│   └── securevault.log.1    ← Automatic rotation copies
│
├── tests/
│   ├── test_auth.py
│   ├── test_crypto.py
│   └── test_security.py
│
└── requirements.txt
```

### Critical files

| File | Importance | What happens if lost? |
|---|---|---|
| `data/securevault.db` | High | All users and audit log are lost |
| `keys/db.key` | Critical | TOTP secrets stored in the DB cannot be decrypted |
| `.vault` files | High | Without them there is nothing to decrypt |

> **Warning:** The encryption password for each file **is not stored anywhere**. If forgotten, the encrypted file is unrecoverable.

---

## 16. Frequently asked questions and common errors

### "Invalid username or password" on login
- Verify the user exists (created during registration or first run)
- The password is case-sensitive
- If there were 5 failed attempts, wait 15 minutes or adjust `SV_LOCKOUT_DURATION`

### "Account is disabled"
- An administrator has disabled the account
- Contact the admin to enable it from the Admin Panel

### "Wrong password or the file has been tampered with"
- The entered password does not match the one used when encrypting
- The `.vault` file was modified or corrupted after encryption
- Verify the file has not been renamed, copied, or modified

### "Could not encrypt/decrypt the file"
- The source file does not exist or was moved
- No write permissions in the destination folder
- See `logs/securevault.log` for the technical error detail

### Window does not open / dependency error
```bash
# Reinstall dependencies
pip install -r requirements.txt --force-reinstall
```

### 2FA QR code does not appear correctly
- Verify Pillow is installed: `pip install Pillow`
- On Linux may be needed: `sudo apt install python3-tk`

### Error running on macOS
```bash
# If tkinter is not available
brew install python-tk
```

---

## 17. Security controls summary

| Control | Implementation | Standard |
|---|---|---|
| File encryption | AES-256-GCM | NIST SP 800-38D |
| Key derivation | PBKDF2-HMAC-SHA256, 100,000 iter. | NIST SP 800-132 |
| Password hashing | bcrypt, cost factor 12 | OWASP Password Storage |
| File integrity | HMAC-SHA256 | RFC 2104 |
| 2FA authentication | TOTP RFC 6238 | RFC 6238 |
| Session tokens | 256 random bits | OWASP Session Management |
| SQL Injection prevention | Parameterized queries | OWASP Top 10 A03 |
| Access control | RBAC (admin/user) | NIST SP 800-162 |
| Brute-force protection | Lockout after 5 attempts | OWASP Authentication |
| Audit logs | Automatic rotation, structured | ISO 27001 A.12.4 |
| Secure deletion | 3-pass overwrite | DoD 5220.22-M |

---

## 18. CI/CD Pipeline (GitHub Actions)

The repository includes a continuous integration pipeline that runs automatically on GitHub every time new code is pushed. No manual action is required.

### What triggers the pipeline?

- Any `git push` to the `main` or `master` branches
- Any Pull Request targeting those branches

### The 3 pipeline jobs

#### Job 1 — Automated tests (pytest)

Installs Python 3.12, project dependencies, and runs all 96 automated tests. If any test fails, the pipeline is marked red and the team is notified.

```
✅ Run Security Test Suite
   96 passed, 36 subtests passed in ~34s
```

#### Job 2 — Static security analysis (Bandit)

Bandit analyzes the Python code looking for unsafe patterns without executing it:
- Hardcoded passwords or keys in source code
- Use of weak cryptographic functions
- SQL queries without parameterization
- Insecure temporary file handling

Only reports medium and high severity issues (`-ll -ii`). Results are saved to `bandit-report.json`.

#### Job 3 — Dependency audit (pip-audit)

Queries the CVE vulnerability database and checks if any library in `requirements.txt` has known vulnerabilities. Results are saved to `pip-audit-report.json`.

### Where to see the results

1. Go to the repository on GitHub
2. Click the **Actions** tab
3. Each run shows the 3 jobs with visual indicators:
   - ✅ Green = all checks passed
   - ❌ Red = some job failed
4. Click on any job to see the full log

### Why does this matter?

The pipeline implements the **CI/CD phase of the SSDLC**. It guarantees that:
- No change that breaks a test can reach the main branch
- Code is always scanned for vulnerabilities before being integrated
- Dependencies are automatically audited with every change

> **Note:** In the CI environment, `SV_PBKDF2_ITERATIONS` is reduced to 10,000 iterations to speed up tests. In local production the value is 100,000.

---

*SecureVault — Developed as a university Cybersecurity assessment project*
*Implements all phases of the Secure Software Development Lifecycle (SSDLC)*
