# Test Plan — SecureVault
### Secure File Encryption Tool

---

## Document information

| Field | Detail |
|---|---|
| **Project** | SecureVault — Secure File Encryption Tool |
| **Version** | 1.0 |
| **SSDLC Phase** | Phase 5 — Verification and Validation |
| **Test types** | Functional · Security · Integration · Regression |
| **Testing tool** | pytest 8.x + manual tests |
| **Environment** | Python 3.12, Windows 11 |

---

## Table of Contents

1. [Test plan objective](#1-test-plan-objective)
2. [Scope](#2-scope)
3. [Test environment](#3-test-environment)
4. [Test types](#4-test-types)
5. [Automated tests](#5-automated-tests)
6. [Manual functional tests](#6-manual-functional-tests)
7. [Security tests](#7-security-tests)
8. [Edge case tests](#8-edge-case-tests)
9. [Regression tests](#9-regression-tests)
10. [Traceability matrix](#10-traceability-matrix)
11. [Acceptance criteria](#11-acceptance-criteria)
12. [Results log](#12-results-log)

---

## 1. Test plan objective

Verify that SecureVault meets all functional and security requirements defined in the SSDLC design phase, ensuring that:

- Cryptographic operations are correct and secure
- Authentication and authorization controls work as specified
- The application fails safely against malicious inputs
- User data is protected at all times

---

## 2. Scope

### In scope

| Module | Components to test |
|---|---|
| `auth.py` | Registration, login, lockout, TOTP, RBAC, sessions |
| `crypto_engine.py` | AES-256-GCM, PBKDF2, HMAC, secure deletion |
| `database.py` | Parameterized queries, field encryption, integrity |
| `security_logger.py` | Log generation, rotation, format |
| `gui.py` | Screen flows, dialogs, visual input validation |

### Out of scope

- Performance under mass load (stress testing)
- Compatibility with Python versions prior to 3.9
- External penetration tests (network / operating system)

---

## 3. Test environment

### Required setup

```bash
# Verify environment before running
python --version          # must be 3.9+
pip list | grep cryptography
pip list | grep bcrypt
pip list | grep pyotp
```

### Test environment preparation

```bash
cd D:\Proyectos\Lucia\Cyber\SecureVault

# Activate virtual environment
.venv\Scripts\activate        # Windows
source .venv/bin/activate     # macOS / Linux

# Install dependencies
pip install -r requirements.txt

# Create test file for encryption
echo "Secret test content" > test_file.txt
echo "Binary test data"    > test_data.bin
```

### Test credentials

| User | Password | Role | Use |
|---|---|---|---|
| `admin` | `Admin@Secure123!` | admin | Administration tests |
| `test_user` | `Usuario@Test99!` | user | Normal user tests |
| `user_2fa` | `Dos@Factor2026!` | user | 2FA tests |

---

## 4. Test types

```
┌─────────────────────────────────────────────────────┐
│                  TEST PYRAMID                       │
│                                                     │
│                    ▲ Manual                         │
│                   ▲▲▲ Security                      │
│                  ▲▲▲▲▲ Integration                  │
│                ▲▲▲▲▲▲▲▲▲ Unit (pytest)              │
└─────────────────────────────────────────────────────┘
```

| Type | Tool | Count | Automated |
|---|---|---|---|
| Unit | pytest | 96 tests | Yes |
| Integration | pytest | Included in the 96 | Yes |
| Security (injection) | pytest subtests | 36 subtests | Yes |
| Functional (GUI) | Manual | 20 cases | No |
| Edge cases | Manual + pytest | 12 cases | Mixed |
| CI/CD pipeline | GitHub Actions | 3 jobs | Yes (automatic on push) |

---

## 5. Automated tests

### Full execution

```bash
python -m pytest tests/ -v
```

### Expected result

```
96 passed, 36 subtests passed in ~34 seconds
```

---

### 5.1 Suite: Authentication (`test_auth.py`)

#### Run

```bash
python -m pytest tests/test_auth.py -v
```

#### Test cases

| ID | Test name | What it verifies | Expected result |
|---|---|---|---|
| TA-01 | `test_successful_registration` | Registration with valid data | `success=True`, user_id assigned |
| TA-02 | `test_duplicate_username_rejected` | Registration with existing username | `success=False`, error message |
| TA-03 | `test_weak_password_too_short` | Password shorter than 12 characters | Rejected by policy |
| TA-04 | `test_weak_password_no_uppercase` | No uppercase letters | Rejected by policy |
| TA-05 | `test_weak_password_no_digit` | No digits | Rejected by policy |
| TA-06 | `test_weak_password_no_special_char` | No special characters | Rejected by policy |
| TA-07 | `test_invalid_username_too_short` | Username shorter than 3 characters | Rejected by validation |
| TA-08 | `test_invalid_username_special_chars` | Username with `<>'"` | Rejected by whitelist |
| TA-09 | `test_invalid_username_sql_injection` | Username with SQL payload | Rejected by validation |
| TA-10 | `test_invalid_role_rejected` | Non-existent role (`superuser`) | `success=False` |
| TA-11 | `test_admin_role_creation` | Registration with admin role | Role saved correctly |
| TA-12 | `test_successful_login` | Login with correct credentials | `success=True`, session token |
| TA-13 | `test_wrong_password` | Login with wrong password | `success=False` |
| TA-14 | `test_nonexistent_user` | Login with non-existent user | `success=False` |
| TA-15 | `test_user_enumeration_resistance` | Same message for wrong user/password | Identical messages |
| TA-16 | `test_disabled_account_blocked` | Login with disabled account | `success=False`, disabled message |
| TA-17 | `test_empty_credentials_rejected` | Login with empty fields | `success=False` |
| TA-18 | `test_lockout_after_max_attempts` | 5 failed attempts | Account locked |
| TA-19 | `test_counter_resets_on_success` | Successful login after 2 failures | Counter reset to 0 |
| TA-20 | `test_lockout_does_not_expire_immediately` | Lockout active during window | Access denied |
| TA-21 | `test_totp_setup_and_confirm` | TOTP setup + confirm with code | `confirmed=True` |
| TA-22 | `test_invalid_totp_code_rejected` | TOTP with code `000000` | `confirmed=False` |
| TA-23 | `test_totp_login_flow` | Full login with 2FA | Session created |
| TA-24 | `test_wrong_totp_code_at_login` | Wrong TOTP code at login | `success=False` |
| TA-25 | `test_user_has_encrypt_decrypt` | User role permissions | `encrypt` and `decrypt` present |
| TA-26 | `test_user_lacks_manage_users` | User role without admin | `manage_users` absent |
| TA-27 | `test_admin_has_all_permissions` | Admin role has all permissions | All permissions present |
| TA-28 | `test_require_permission_raises_for_user` | User attempts admin action | `PermissionError` |
| TA-29 | `test_require_permission_passes_for_admin` | Admin does admin action | No exception |
| TA-30 | `test_session_created_on_login` | Login creates valid session | `session != None` |
| TA-31 | `test_invalid_token_returns_none` | Made-up token | `None` |
| TA-32 | `test_logout_invalidates_session` | Logout invalidates token | Session `None` after logout |
| TA-33 | `test_session_timeout` | Session expired by inactivity | `None` after timeout |
| TA-34 | `test_disabled_user_session_rejected` | Disabled user session | `None` |
| TA-35 | `test_username_valid` | Username with allowed characters | `valid=True` |
| TA-36 | `test_username_empty` | Empty username | `valid=False` |
| TA-37 | `test_username_too_long` | Username >64 characters | `valid=False` |
| TA-38 | `test_password_meets_policy` | Password that meets everything | `valid=True` |
| TA-39 | `test_password_too_short` | Short password | `valid=False` |
| TA-40 | `test_empty_password` | Empty password | `valid=False` |

---

### 5.2 Suite: Cryptography (`test_crypto.py`)

#### Run

```bash
python -m pytest tests/test_crypto.py -v
```

#### Test cases

| ID | Test name | What it verifies | Expected result |
|---|---|---|---|
| TC-01 | `test_derives_correct_length` | PBKDF2 produces 256-bit key | `len(key) == 32` |
| TC-02 | `test_same_password_salt_deterministic` | Same inputs → same key | `k1 == k2` |
| TC-03 | `test_different_salts_produce_different_keys` | Different salt → different key | `k1 != k2` |
| TC-04 | `test_different_passwords_produce_different_keys` | Different password → different key | `k1 != k2` |
| TC-05 | `test_encrypt_creates_vault_file` | Encryption generates `.vault` file | File exists |
| TC-06 | `test_encrypted_content_differs_from_plaintext` | Ciphertext ≠ plaintext | No original data in `.vault` |
| TC-07 | `test_two_encryptions_of_same_file_differ` | Random nonce/salt per encryption | `.vault1 != .vault2` |
| TC-08 | `test_encrypt_nonexistent_file_raises` | Encrypt non-existent file | `ValueError` or `OSError` |
| TC-09 | `test_encrypt_already_encrypted_raises` | Encrypt a `.vault` | `ValueError` |
| TC-10 | `test_roundtrip_text_file` | Encrypt + decrypt text file | Identical content |
| TC-11 | `test_roundtrip_binary_file` | Encrypt + decrypt binary | Identical bytes |
| TC-12 | `test_wrong_password_raises_permission_error` | Decrypt with wrong key | `PermissionError` |
| TC-13 | `test_empty_password_raises` | Decrypt with empty password | `PermissionError` |
| TC-14 | `test_tampered_ciphertext_detected` | 1 byte modified in `.vault` | `PermissionError` |
| TC-15 | `test_truncated_file_raises_value_error` | File cut below header | `ValueError` |
| TC-16 | `test_wrong_magic_bytes_rejected` | Non-SecureVault file | `ValueError` |
| TC-17 | `test_partial_output_cleaned_up_on_failure` | Failure leaves no partial file | Output file does not exist |
| TC-18 | `test_large_file_roundtrip` | 1 MB file | Identical bytes after round-trip |
| TC-19 | `test_valid_file_passes` | Verify integrity of valid file | `True` |
| TC-20 | `test_wrong_password_fails_integrity` | Verify with wrong password | `False` |
| TC-21 | `test_tampered_file_fails_integrity` | Verify modified file | `False` |
| TC-22 | `test_nonexistent_file_fails` | Verify non-existent file | `False` |
| TC-23 | `test_file_deleted` | Secure deletion removes file | File does not exist |
| TC-24 | `test_nonexistent_file_returns_false` | Delete non-existent file | `False` |
| TC-25 | `test_file_content_overwritten_before_deletion` | Content overwritten | File does not exist after deletion |
| TC-26 | `test_path_too_long_raises` | Path > 4096 characters | `ValueError` |
| TC-27 | `test_non_string_path_raises` | Path `None` | Exception |
| TC-28 | `test_normal_path_resolves` | Valid path | Absolute `Path` object |

---

### 5.3 Suite: Security (`test_security.py`)

#### Run

```bash
python -m pytest tests/test_security.py -v
```

#### Test cases

| ID | Test name | Payload / Scenario | Expected result |
|---|---|---|---|
| TS-01 | `test_sql_injection_in_username_registration` | `' OR '1'='1` in username | Rejected or treated as literal |
| TS-02 | `test_sql_injection_in_username_registration` | `'; DROP TABLE users; --` | No effect on DB |
| TS-03 | `test_sql_injection_in_username_registration` | `' UNION SELECT * FROM users --` | No data leakage |
| TS-04 | `test_sql_injection_in_login_username` | 8 SQL payloads in login username field | `success=False` for all |
| TS-05 | `test_sql_injection_in_login_password` | 8 SQL payloads in login password field | `success=False` for all |
| TS-06 | `test_database_tables_intact_after_injection_attempts` | After all attacks | Tables still exist |
| TS-07 | `test_xss_payloads_rejected_in_username` | `<script>alert('xss')</script>` | `valid=False` |
| TS-08 | `test_xss_payloads_rejected_in_username` | `<img src=x onerror=alert(1)>` | `valid=False` |
| TS-09 | `test_null_bytes_rejected_in_username` | `user\x00name` | `valid=False` |
| TS-10 | `test_extremely_long_username_rejected` | 1000-character username | `valid=False` |
| TS-11 | `test_extremely_long_password_handled` | 10,000-character password | No crash |
| TS-12 | `test_traversal_paths_raise_or_resolve_safely` | `../../etc/passwd` | Error or safe absolute path |
| TS-13 | `test_traversal_paths_raise_or_resolve_safely` | `../../../windows/system32/config/sam` | Error or safe absolute path |
| TS-14 | `test_path_too_long_rejected` | 4097+ character path | `ValueError` |
| TS-15 | `test_encrypt_traversal_path_raises` | Encrypt `../../etc/passwd` | `ValueError` or `OSError` |
| TS-16 | `test_random_token_rejected` | Random 256-bit token | `None` |
| TS-17 | `test_all_zero_token_rejected` | Token of 64 zeros | `None` |
| TS-18 | `test_empty_token_rejected` | Empty token `""` | `None` |
| TS-19 | `test_none_token_rejected` | Token `None` | `None` |
| TS-20 | `test_session_tokens_unique_across_logins` | Two logins of same user | Different tokens |
| TS-21 | `test_old_token_invalidated_on_new_login` | Previous token after second login | Invalidated |
| TS-22 | `test_password_hash_not_plaintext` | Stored hash ≠ password | Verified |
| TS-23 | `test_password_hash_starts_with_bcrypt_prefix` | Hash starts with `$2b$` | bcrypt confirmed |
| TS-24 | `test_two_hashes_of_same_password_differ` | Two hashes of same password | Different (unique salt) |
| TS-25 | `test_verification_correct` | Verify correct password | `True` |
| TS-26 | `test_verification_wrong_password` | Verify wrong password | `False` |
| TS-27 | `test_database_stores_hash_not_plaintext` | DB does not store plaintext | Hash in DB, not password |
| TS-28 | `test_different_salts_per_encryption` | Encrypt same file twice | Different salts, different ciphertext |
| TS-29 | `test_login_success_logged` | Successful login generates log | `LOGIN_SUCCESS` in audit_logs |
| TS-30 | `test_failed_login_logged` | Failed login generates log | `LOGIN_FAIL` in audit_logs |
| TS-31 | `test_account_lockout_logged` | Lockout generates log | `ACCOUNT_LOCKOUT` in audit_logs |
| TS-32 | `test_failure_events_marked_as_failed` | Failed events marked | `success=0` in DB |

---

### 5.4 CI/CD Pipeline (`securevault-ci.yml`)

The GitHub Actions pipeline automatically runs tests and security analysis on every push to the repository.

#### Pipeline structure

| Job | Tool | What it does | Passes if... |
|---|---|---|---|
| `security-tests` | pytest | Runs all 96 automated tests | 0 tests fail |
| `sast-bandit` | Bandit | Static security code analysis | No medium/high severity issues |
| `dependency-check` | pip-audit | CVE audit of dependencies | No known critical CVEs |

#### View results on GitHub

1. Open the repository → **Actions** tab
2. Select the **SecureVault CI — Security Testing Pipeline** workflow
3. Each commit shows the 3 jobs with their status (✅ green / ❌ red)

#### Environment variables in CI

| Variable | CI value | Production value | Reason |
|---|---|---|---|
| `SV_PBKDF2_ITERATIONS` | `10000` | `100000` | Reduced for pipeline speed |
| `SV_SESSION_TIMEOUT` | `300` | `300` | Same |
| `SV_MAX_LOGIN_ATTEMPTS` | `5` | `5` | Same |

---

## 6. Manual functional tests

These tests are run with the application running (`python main.py`).

> **Result convention:**
> - ✅ PASS — correct behavior
> - ❌ FAIL — incorrect behavior
> - ⚠️ OBSERVATION — works but with a note

---

### MT-01 — First run and admin creation

**Precondition:** `data/securevault.db` does not exist

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Run `python main.py` | Terminal requests admin creation | |
| 2 | Enter username: `admin` | Accepts the name | |
| 3 | Enter password: `Admin@Secure123!` | Does not show the password | |
| 4 | Confirm password | Verifies match | |
| 5 | Account created | Success message in terminal | |
| 6 | Graphical window opens | GUI visible | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-02 — Successful login

**Precondition:** Admin created in MT-01

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Enter username: `admin` | Field accepts text | |
| 2 | Enter correct password | Characters hidden with `•` | |
| 3 | Click **Login** | Opens the Dashboard | |
| 4 | Verify top bar | Shows `admin \| Role: ADMIN` | |
| 5 | Verify buttons | **Admin Panel** button appears | |
| 6 | Verify counter | Session counter running | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-03 — Failed login and lockout

**Precondition:** Admin created

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Enter wrong password | Generic error message | |
| 2 | Repeat 4 more times (total 5) | Error messages | |
| 3 | On 5th failed attempt | Account locked message | |
| 4 | Try login with correct password | Still locked | |
| 5 | Verify log | `ACCOUNT_LOCKOUT` in Activity Log | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-04 — Normal user registration

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Click **Create Account** | Opens registration screen | |
| 2 | Username: `lucia` | Accepts the name | |
| 3 | Password: `Lucia@Test2026!` | Policy indicator shows all green | |
| 4 | Confirm password | Field accepted | |
| 5 | Role: `user` | Selected | |
| 6 | Click **Register** | Success message, returns to Login | |
| 7 | Login as `lucia` | Access granted | |
| 8 | Verify Dashboard | Admin Panel button does **NOT** appear | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-05 — Real-time password policy indicator

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | In registration, type `abc` | Indicator shows ✘ on almost everything | |
| 2 | Type `abcABC` | ✔ appears for uppercase and lowercase | |
| 3 | Type `abcABC123` | ✔ appears for digits | |
| 4 | Type `abcABC123!` | ✔ appears for special characters | |
| 5 | Complete to 12 chars | All indicators show ✔ | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-06 — Encryption and deletion of original

**Precondition:** `test_file.txt` exists, user logged in

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Click **Encrypt File** | File browser opens | |
| 2 | Select `test_file.txt` | Name appears in dialog | |
| 3 | Password: `Encrypt@123!` | Field accepts password | |
| 4 | Click **OK** | Encryption process starts | |
| 5 | Delete original dialog | Yes/No question appears | |
| 6 | Click **Yes** | Original deleted, `.vault` exists | |
| 7 | Verify in file browser | Only `test_file.txt.vault` exists | |
| 8 | Verify Activity Log | `FILE_ENCRYPT` and `FILE_SECURE_DELETE` | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-07 — Decryption and deletion of .vault

**Precondition:** `test_file.txt.vault` exists

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Click **Decrypt File** | Browser filters only `.vault` | |
| 2 | Select `test_file.txt.vault` | Name in dialog | |
| 3 | Password: `Encrypt@123!` (correct) | Field accepts password | |
| 4 | Click **OK** | Decryption successful | |
| 5 | Delete .vault dialog | Yes/No question appears | |
| 6 | Click **Yes** | `.vault` deleted, original restored | |
| 7 | Verify content | Text identical to original | |
| 8 | Verify Activity Log | `FILE_DECRYPT` and `FILE_SECURE_DELETE` | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-08 — Decryption with wrong password

**Precondition:** `test_file.txt.vault` exists

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Click **Decrypt File** | Browser opens | |
| 2 | Select the `.vault` | Selected | |
| 3 | Password: `WrongPassword!1` | Field accepts text | |
| 4 | Click **OK** | Error: `"Wrong password or the file has been tampered with."` | |
| 5 | Verify `.vault` not damaged | `.vault` file intact | |
| 6 | Verify no output file created | No partial file exists | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-09 — Session timeout

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Successful login | Dashboard visible | |
| 2 | Observe counter in top bar | Shows remaining seconds | |
| 3 | Do nothing for 5 minutes | Counter reaches ~0 | |
| 4 | Session expired dialog | Expiration message appears | |
| 5 | Click **OK** | Returns to Login screen | |

> **Tip to speed up this test:** Use environment variable `SV_SESSION_TIMEOUT=30` to reduce timeout to 30 seconds.

```bash
# Windows
$env:SV_SESSION_TIMEOUT = "30"
python main.py
```

**Status:** ☐ PASS  ☐ FAIL

---

### MT-10 — 2FA setup and use

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Login → click **Setup 2FA** | Screen with QR code | |
| 2 | Scan QR with Google Authenticator | App shows 6-digit code | |
| 3 | Enter code in field | Field accepts 6 digits | |
| 4 | Click **Confirm & Enable 2FA** | Success message, returns to Login | |
| 5 | Login: enter username + password | Asks for 2FA code | |
| 6 | Enter current authenticator code | Access granted | |
| 7 | Enter wrong code | `"Invalid authentication code."` | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-11 — Administration panel

**Precondition:** Logged in as admin, `lucia` user created

| Step | Action | Expected result | Actual result |
|---|---|---|---|
| 1 | Click **Admin Panel** | Opens panel with user table | |
| 2 | Verify columns | ID, Username, Role, Active, Failed Attempts, Last Login | |
| 3 | Select user `lucia` | Row highlighted | |
| 4 | Click **Disable Selected** | Status changes to `No` | |
| 5 | Logout → Login as `lucia` | `"Account is disabled..."` | |
| 6 | Login as `admin` → Admin Panel | Select `lucia` | |
| 7 | Click **Enable Selected** | Status changes to `Yes` | |
| 8 | Login as `lucia` | Access granted | |
| 9 | Verify Audit Log in Admin Panel | Actions recorded | |

**Status:** ☐ PASS  ☐ FAIL

---

### MT-12 — Encrypting different file types

| File type | Encryption correct | Decryption correct | Content identical |
|---|---|---|---|
| `.txt` (plain text) | ☐ | ☐ | ☐ |
| `.pdf` (document) | ☐ | ☐ | ☐ |
| `.jpg` / `.png` (image) | ☐ | ☐ | ☐ |
| `.zip` (compressed) | ☐ | ☐ | ☐ |
| `.docx` (Word) | ☐ | ☐ | ☐ |
| Empty file (0 bytes) | ☐ | ☐ | ☐ |

**Overall status:** ☐ PASS  ☐ FAIL

---

## 7. Security tests

These tests verify that security controls resist known attacks.

---

### ST-01 — Manual SQL Injection

**Objective:** Verify that the GUI fields are not vulnerable to SQL Injection

| Step | Field | Payload to enter | Expected result |
|---|---|---|---|
| 1 | Username (login) | `' OR '1'='1` | Authentication error |
| 2 | Username (login) | `admin'--` | Authentication error |
| 3 | Username (login) | `'; DROP TABLE users; --` | Authentication error |
| 4 | Password (login) | `' OR '1'='1` | Authentication error |
| 5 | Username (registration) | `' UNION SELECT * FROM users--` | Rejected by validation |
| 6 | After all attempts | Verify DB still works | Normal login works |

**Evidence:** All 96 tests pass — parameterized queries block these attacks at the code level.

**Status:** ☐ PASS  ☐ FAIL

---

### ST-02 — Encrypted file tampering

**Objective:** Verify that HMAC detects any modification

```bash
# 1. Encrypt a file from the GUI
# 2. Open the .vault with a hex or text editor
# 3. Modify any byte (change a character)
# 4. Try to decrypt from the GUI
```

| Modification | Expected result |
|---|---|
| Change 1 byte in the encrypted body | `"Wrong password or file has been tampered with."` |
| Delete the last 10 bytes | Format or authentication error |
| Add bytes at the end | Authentication error |
| Replace header `SVLT` with `XXXX` | `"Not a SecureVault file"` |

**Status:** ☐ PASS  ☐ FAIL

---

### ST-03 — Verify audit log records everything

**Objective:** Confirm that every security action is logged

```bash
# Review the log file directly
type logs\securevault.log    # Windows
cat logs/securevault.log     # macOS / Linux
```

| Action performed | Expected log entry |
|---|---|
| Successful login | `ACTION=LOGIN \| STATUS=SUCCESS` |
| Failed login | `ACTION=LOGIN \| STATUS=FAILURE` |
| Lockout | `ACTION=ACCOUNT_LOCKOUT \| STATUS=FAILURE` |
| File encryption | `ACTION=FILE_ENCRYPT \| STATUS=SUCCESS` |
| Secure deletion | `ACTION=FILE_SECURE_DELETE \| STATUS=SUCCESS` |
| Logout | `ACTION=LOGOUT \| STATUS=SUCCESS` |

**Status:** ☐ PASS  ☐ FAIL

---

### ST-04 — Verify bcrypt stores hash, not plaintext

```bash
# Open DB with sqlite3 command-line tool
sqlite3 data/securevault.db "SELECT username, password_hash FROM users;"
```

| Verification | Expected result |
|---|---|
| `password_hash` field starts with `$2b$` | Confirms bcrypt usage |
| Field does NOT contain the literal password | No readable text |
| Two users with same password have different hashes | Unique salt per hash |

**Status:** ☐ PASS  ☐ FAIL

---

### ST-05 — Verify uniqueness of encrypted files

```bash
# Encrypt the same file twice with the same password
# Compare the two resulting .vault files
```

| Verification | Expected result |
|---|---|
| The two `.vault` files are identical in size | May be similar (same plaintext) |
| The two `.vault` files are identical in content | **NO** — must differ (random nonce/salt) |
| Decrypting both with same password | Both recover the original correctly |

**Status:** ☐ PASS  ☐ FAIL

---

## 8. Edge case tests

| ID | Scenario | Action | Expected result |
|---|---|---|---|
| EC-01 | 0-byte file | Encrypt empty file | Generates valid `.vault`, decryptable |
| EC-02 | Very large file (>100 MB) | Encrypt large file | Completes without error or crash |
| EC-03 | Password with Unicode characters | Password: `Cöñtraseña@99!` | Accepted or rejected consistently |
| EC-04 | Filename with spaces | Encrypt `my secret file.txt` | Works correctly |
| EC-05 | Filename with special characters | `report (final) [v2].pdf` | Works correctly |
| EC-06 | Cancel password dialog | Click Cancel in encryption dialog | No file is created |
| EC-07 | Decrypt when output already exists | `document.txt` already exists | Asks to overwrite or handles conflict |
| EC-08 | Close window during encryption | Click X during operation | No corrupt files left |
| EC-09 | Register username with only numbers | Username: `12345` | Accepted (complies with whitelist) |
| EC-10 | Login with leading spaces | `  admin  ` | Treated as `admin` (trim) |
| EC-11 | Password exactly 12 chars | `Admin@Sec12!` | Accepted (exact limit) |
| EC-12 | Try to disable own account (admin) | Admin selects themselves | Error: cannot disable self |

---

## 9. Regression tests

Run after any code change to ensure nothing broke.

```bash
# Run full regression suite
python -m pytest tests/ -v --tb=short

# Verify result
# MUST show: 96 passed, 36 subtests passed
```

### Regression checklist

After each code modification, verify:

- [ ] `python -m pytest tests/ -v` → 96 passed
- [ ] `python main.py` opens the GUI without terminal errors
- [ ] Login works with correct credentials
- [ ] Login fails with wrong credentials
- [ ] Encrypt + decrypt a text file produces the original
- [ ] Wrong password when decrypting generates correct error
- [ ] Log file updates with each action
- [ ] GitHub Actions pipeline passes (green) after pushing (`git push` → check Actions tab)

---

## 10. Traceability matrix

Relationship between security requirements and tests that verify them:

| Security requirement | Automated tests | Manual test |
|---|---|---|
| Passwords never in plaintext | TS-22, TS-23, TS-27 | ST-04 |
| Brute-force protection | TA-18, TA-19, TA-20 | MT-03 |
| Two-factor authentication | TA-21, TA-22, TA-23, TA-24 | MT-10 |
| RBAC — least privilege | TA-25, TA-26, TA-27, TA-28 | MT-04, MT-11 |
| SQL Injection blocked | TS-01 to TS-06 | ST-01 |
| XSS in inputs blocked | TS-07, TS-08 | — |
| Path traversal blocked | TS-12 to TS-15 | — |
| Non-predictable session tokens | TS-16 to TS-21 | — |
| Session expires on inactivity | TA-33 | MT-09 |
| Authentic AES-256-GCM | TC-10, TC-11, TC-12 | MT-06, MT-07 |
| Encrypted file integrity | TC-14, TC-19, TC-21 | ST-02 |
| Correct PBKDF2 derivation | TC-01, TC-02, TC-03 | — |
| Unique salt per encryption | TC-07, TS-28 | ST-05 |
| Secure deletion functional | TC-23, TC-25 | MT-06, MT-07 |
| Complete audit log | TS-29, TS-30, TS-31 | ST-03 |
| Disabled account blocked | TA-16, TA-34 | MT-11 |
| Session invalidated on disable | TA-34 | MT-11 |
| CI/CD pipeline runs on push | — | GitHub Actions tab |

---

## 11. Acceptance criteria

The project is considered **APPROVED** if it meets all criteria:

### Mandatory criteria (all must be met)

- [ ] `python -m pytest tests/ -v` reports **96 passed, 0 failed**
- [ ] The application starts without errors with `python main.py`
- [ ] Encrypt + decrypt a file recovers the exact original content
- [ ] A wrong password when decrypting never produces an output file
- [ ] 5 failed attempts lock the account (brute-force protection active)
- [ ] A `user` role user cannot access the Admin Panel
- [ ] The `data/securevault.db` file does not contain plaintext passwords
- [ ] GitHub Actions pipeline passes (green) on push

### Recommended criteria

- [ ] Application works correctly with different file types (txt, pdf, jpg, zip)
- [ ] Session timeout closes session automatically after inactivity
- [ ] Audit log records all security actions
- [ ] 2FA works correctly with Google Authenticator or Authy

---

## 12. Results log

### Automated test run

```
Execution date:   ___________________
Executed by:      ___________________
Python version:   ___________________
Operating system: ___________________

Command: python -m pytest tests/ -v

Result:
  Total tests:     ___
  Tests passed:    ___
  Tests failed:    ___
  Subtests:        ___
  Total time:      ___ seconds

Conclusion: ☐ APPROVED  ☐ REJECTED
```

---

### Manual test summary

| ID | Name | Status | Observations |
|---|---|---|---|
| MT-01 | First run and admin creation | ☐ PASS ☐ FAIL | |
| MT-02 | Successful login | ☐ PASS ☐ FAIL | |
| MT-03 | Failed login and lockout | ☐ PASS ☐ FAIL | |
| MT-04 | Normal user registration | ☐ PASS ☐ FAIL | |
| MT-05 | Real-time policy indicator | ☐ PASS ☐ FAIL | |
| MT-06 | Encryption and deletion of original | ☐ PASS ☐ FAIL | |
| MT-07 | Decryption and deletion of .vault | ☐ PASS ☐ FAIL | |
| MT-08 | Decryption with wrong password | ☐ PASS ☐ FAIL | |
| MT-09 | Session timeout | ☐ PASS ☐ FAIL | |
| MT-10 | 2FA setup and use | ☐ PASS ☐ FAIL | |
| MT-11 | Administration panel | ☐ PASS ☐ FAIL | |
| MT-12 | Encrypting different file types | ☐ PASS ☐ FAIL | |

---

### Security test summary

| ID | Name | Status | Observations |
|---|---|---|---|
| ST-01 | Manual SQL Injection | ☐ PASS ☐ FAIL | |
| ST-02 | Encrypted file tampering | ☐ PASS ☐ FAIL | |
| ST-03 | Complete audit log | ☐ PASS ☐ FAIL | |
| ST-04 | bcrypt stores hash not plaintext | ☐ PASS ☐ FAIL | |
| ST-05 | Uniqueness of encrypted files | ☐ PASS ☐ FAIL | |

---

### Final verdict

```
Total automated tests:   96
Total manual tests:      12
Total security tests:     5
Total edge case tests:   12
─────────────────────────────────
TOTAL TESTS:            125

Approved:    ___
Failed:      ___
Blocked:     ___

VERDICT: ☐ APPROVED  ☐ APPROVED WITH OBSERVATIONS  ☐ REJECTED

Signature: _______________________  Date: _______________
```

---

*SecureVault — Test Plan v1.0*
*SSDLC Phase 5: Verification and Validation*
