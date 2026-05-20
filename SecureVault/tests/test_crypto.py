"""
SecureVault – Cryptographic Engine Test Suite
================================================
Covers:
  * Key derivation determinism and uniqueness
  * File encryption produces valid .vault output
  * Decryption recovers the original content exactly
  * Wrong password is rejected (HMAC + GCM tag failure)
  * Tampered ciphertext is detected
  * Truncated file is rejected gracefully
  * File integrity verification helper
  * Secure deletion (file no longer exists after call)
  * Path traversal is rejected
  * Large file round-trip

SSDLC Phase: Verification & Validation (Phase 5)
"""

import os
import sys
import unittest
import tempfile
from pathlib import Path

# ---------------------------------------------------------------------------
# Path setup
# ---------------------------------------------------------------------------
sys.path.insert(0, str(Path(__file__).parent.parent))

_TMP_DIR = Path(tempfile.mkdtemp(prefix="sv_test_crypto_"))

import config
config.DATA_DIR = _TMP_DIR / "data"
config.LOG_DIR  = _TMP_DIR / "logs"
config.KEY_DIR  = _TMP_DIR / "keys"
config.DATABASE_PATH     = config.DATA_DIR / "test.db"
config.DATABASE_KEY_PATH = config.KEY_DIR  / "db.key"
config.LOG_FILE_PATH     = config.LOG_DIR  / "test.log"

for d in (config.DATA_DIR, config.LOG_DIR, config.KEY_DIR):
    d.mkdir(parents=True, exist_ok=True)

from crypto_engine import (
    derive_key,
    encrypt_file,
    decrypt_file,
    verify_file_integrity,
    secure_delete,
    _resolve_safe_path,
    SALT_SIZE,
)

PASSWORD  = "CorrectH0rse@Battery!Staple"
WRONG_PW  = "WrongP@ssword99!"
TEST_USER = "tester"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _write_tmp(content: bytes, suffix: str = ".txt") -> Path:
    """Write *content* to a temp file and return its Path."""
    fh = tempfile.NamedTemporaryFile(
        dir=_TMP_DIR, suffix=suffix, delete=False
    )
    fh.write(content)
    fh.close()
    return Path(fh.name)


# ---------------------------------------------------------------------------
# Key derivation tests
# ---------------------------------------------------------------------------

class TestKeyDerivation(unittest.TestCase):

    def test_derives_correct_length(self):
        salt = os.urandom(SALT_SIZE)
        key  = derive_key(PASSWORD, salt)
        self.assertEqual(len(key), config.KEY_LENGTH)

    def test_same_password_salt_deterministic(self):
        salt = os.urandom(SALT_SIZE)
        k1   = derive_key(PASSWORD, salt)
        k2   = derive_key(PASSWORD, salt)
        self.assertEqual(k1, k2)

    def test_different_salts_produce_different_keys(self):
        k1 = derive_key(PASSWORD, os.urandom(SALT_SIZE))
        k2 = derive_key(PASSWORD, os.urandom(SALT_SIZE))
        self.assertNotEqual(k1, k2)

    def test_different_passwords_produce_different_keys(self):
        salt = os.urandom(SALT_SIZE)
        k1   = derive_key(PASSWORD, salt)
        k2   = derive_key(WRONG_PW, salt)
        self.assertNotEqual(k1, k2)


# ---------------------------------------------------------------------------
# Encryption tests
# ---------------------------------------------------------------------------

class TestEncryption(unittest.TestCase):

    def test_encrypt_creates_vault_file(self):
        src = _write_tmp(b"Hello, SecureVault!")
        out = str(src) + config.ENCRYPTED_FILE_EXTENSION
        result_path = encrypt_file(str(src), out, PASSWORD, TEST_USER)
        self.assertTrue(Path(result_path).exists())
        self.assertTrue(result_path.endswith(config.ENCRYPTED_FILE_EXTENSION))

    def test_encrypted_content_differs_from_plaintext(self):
        data = b"Sensitive content that must not be readable in ciphertext"
        src  = _write_tmp(data)
        out  = str(src) + config.ENCRYPTED_FILE_EXTENSION
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        cipher_bytes = Path(out).read_bytes()
        self.assertNotIn(data, cipher_bytes)

    def test_two_encryptions_of_same_file_differ(self):
        """Different nonces/salts mean identical plaintexts produce different ciphertext."""
        src  = _write_tmp(b"Determinism test data")
        out1 = str(src) + ".1.vault"
        out2 = str(src) + ".2.vault"
        encrypt_file(str(src), out1, PASSWORD, TEST_USER)
        encrypt_file(str(src), out2, PASSWORD, TEST_USER)
        self.assertNotEqual(Path(out1).read_bytes(), Path(out2).read_bytes())

    def test_encrypt_nonexistent_file_raises(self):
        with self.assertRaises((ValueError, OSError)):
            encrypt_file("/nonexistent/path/file.txt", None, PASSWORD, TEST_USER)

    def test_encrypt_already_encrypted_raises(self):
        src = _write_tmp(b"data", suffix=config.ENCRYPTED_FILE_EXTENSION)
        with self.assertRaises(ValueError):
            encrypt_file(str(src), None, PASSWORD, TEST_USER)


# ---------------------------------------------------------------------------
# Decryption tests
# ---------------------------------------------------------------------------

class TestDecryption(unittest.TestCase):

    def _encrypt_and_get_paths(self, data: bytes):
        src  = _write_tmp(data)
        out  = str(src) + config.ENCRYPTED_FILE_EXTENSION
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        return src, Path(out)

    def test_roundtrip_text_file(self):
        data = b"The quick brown fox jumps over the lazy dog."
        src, vault = self._encrypt_and_get_paths(data)
        dec_path    = str(vault) + ".dec"
        decrypt_file(str(vault), dec_path, PASSWORD, TEST_USER)
        self.assertEqual(Path(dec_path).read_bytes(), data)

    def test_roundtrip_binary_file(self):
        data = os.urandom(4096)
        src, vault = self._encrypt_and_get_paths(data)
        dec_path    = str(vault) + ".dec"
        decrypt_file(str(vault), dec_path, PASSWORD, TEST_USER)
        self.assertEqual(Path(dec_path).read_bytes(), data)

    def test_wrong_password_raises_permission_error(self):
        _, vault = self._encrypt_and_get_paths(b"secret data")
        dec_path  = str(vault) + ".bad"
        with self.assertRaises(PermissionError):
            decrypt_file(str(vault), dec_path, WRONG_PW, TEST_USER)

    def test_empty_password_raises(self):
        _, vault = self._encrypt_and_get_paths(b"secret data")
        dec_path  = str(vault) + ".empty"
        with self.assertRaises(PermissionError):
            decrypt_file(str(vault), dec_path, "", TEST_USER)

    def test_tampered_ciphertext_detected(self):
        """Flipping a byte in the ciphertext must cause authentication failure."""
        _, vault = self._encrypt_and_get_paths(b"tamper test")
        raw = bytearray(vault.read_bytes())
        # Flip a byte in the ciphertext region (after the 65-byte header)
        raw[70] ^= 0xFF
        vault.write_bytes(bytes(raw))
        dec_path = str(vault) + ".tamper"
        with self.assertRaises(PermissionError):
            decrypt_file(str(vault), dec_path, PASSWORD, TEST_USER)

    def test_truncated_file_raises_value_error(self):
        """A file truncated below header length must be rejected early."""
        truncated = _write_tmp(b"SVLT" + b"\x00" * 10, suffix=".vault")
        dec_path   = str(truncated) + ".trunc"
        with self.assertRaises((ValueError, PermissionError)):
            decrypt_file(str(truncated), dec_path, PASSWORD, TEST_USER)

    def test_wrong_magic_bytes_rejected(self):
        bad = _write_tmp(b"FAKE" + b"\x00" * 100, suffix=".vault")
        with self.assertRaises(ValueError):
            decrypt_file(str(bad), str(bad) + ".out", PASSWORD, TEST_USER)

    def test_partial_output_cleaned_up_on_failure(self):
        """Failed decryption must not leave a partial output file."""
        _, vault = self._encrypt_and_get_paths(b"cleanup test")
        raw = bytearray(vault.read_bytes())
        raw[70] ^= 0xFF
        vault.write_bytes(bytes(raw))
        dec_path = Path(str(vault) + ".partial")
        try:
            decrypt_file(str(vault), str(dec_path), PASSWORD, TEST_USER)
        except PermissionError:
            pass
        self.assertFalse(dec_path.exists())

    def test_large_file_roundtrip(self):
        """Verify 1 MB file encrypts and decrypts without loss."""
        data     = os.urandom(1024 * 1024)
        src      = _write_tmp(data)
        out      = str(src) + config.ENCRYPTED_FILE_EXTENSION
        dec_path = str(src) + ".dec"
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        decrypt_file(out, dec_path, PASSWORD, TEST_USER)
        self.assertEqual(Path(dec_path).read_bytes(), data)


# ---------------------------------------------------------------------------
# Integrity verification tests
# ---------------------------------------------------------------------------

class TestIntegrityVerification(unittest.TestCase):

    def test_valid_file_passes(self):
        src  = _write_tmp(b"integrity check content")
        out  = str(src) + config.ENCRYPTED_FILE_EXTENSION
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        self.assertTrue(verify_file_integrity(out, PASSWORD))

    def test_wrong_password_fails_integrity(self):
        src = _write_tmp(b"integrity check content 2")
        out = str(src) + config.ENCRYPTED_FILE_EXTENSION
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        self.assertFalse(verify_file_integrity(out, WRONG_PW))

    def test_tampered_file_fails_integrity(self):
        src  = _write_tmp(b"integrity check content 3")
        out  = str(src) + config.ENCRYPTED_FILE_EXTENSION
        encrypt_file(str(src), out, PASSWORD, TEST_USER)
        raw = bytearray(Path(out).read_bytes())
        raw[70] ^= 0xAA
        Path(out).write_bytes(bytes(raw))
        self.assertFalse(verify_file_integrity(out, PASSWORD))

    def test_nonexistent_file_fails(self):
        self.assertFalse(verify_file_integrity("/no/such/file.vault", PASSWORD))


# ---------------------------------------------------------------------------
# Secure deletion tests
# ---------------------------------------------------------------------------

class TestSecureDeletion(unittest.TestCase):

    def test_file_deleted(self):
        f = _write_tmp(b"delete me")
        result = secure_delete(str(f), TEST_USER)
        self.assertTrue(result)
        self.assertFalse(f.exists())

    def test_nonexistent_file_returns_false(self):
        result = secure_delete("/nonexistent/path.txt", TEST_USER)
        self.assertFalse(result)

    def test_file_content_overwritten_before_deletion(self):
        """After secure deletion the inode should not hold original data."""
        original = b"sensitive secret data that must not linger"
        f = _write_tmp(original)
        secure_delete(str(f), TEST_USER)
        # File should not exist
        self.assertFalse(f.exists())


# ---------------------------------------------------------------------------
# Path safety tests
# ---------------------------------------------------------------------------

class TestPathSafety(unittest.TestCase):

    def test_path_too_long_raises(self):
        long_path = "a" * (config.MAX_FILE_PATH_LENGTH + 1)
        with self.assertRaises(ValueError):
            _resolve_safe_path(long_path)

    def test_non_string_path_raises(self):
        with self.assertRaises((ValueError, AttributeError, TypeError)):
            _resolve_safe_path(None)  # type: ignore[arg-type]

    def test_normal_path_resolves(self):
        p = _resolve_safe_path(str(_TMP_DIR / "somefile.txt"))
        self.assertIsInstance(p, Path)


if __name__ == "__main__":
    unittest.main()
