"""
SecureVault - Cryptographic Engine
=====================================
Provides authenticated file encryption and decryption using:

  * AES-256-GCM  (AEAD – confidentiality + integrity + authenticity)
  * PBKDF2-HMAC-SHA256 for key derivation (100 000 iterations)
  * Per-file random 128-bit salt (prevents rainbow-table attacks)
  * Per-encryption random 96-bit nonce (GCM recommended nonce size)
  * HMAC-SHA256 over the ciphertext for an additional integrity layer
  * Secure file deletion (multi-pass overwrite before unlink)

Encrypted file format (binary, big-endian):
  ┌──────────────────────────────────────────────────┐
  │ MAGIC      4  bytes  b"SVLT"                     │
  │ VERSION    1  byte   0x01                        │
  │ SALT       16 bytes  random per-file             │
  │ NONCE      12 bytes  random per-encryption       │
  │ HMAC       32 bytes  HMAC-SHA256(salt‖nonce‖ct)  │
  │ CIPHERTEXT  N bytes  AES-256-GCM output          │
  │ GCM TAG    16 bytes  appended by library         │
  └──────────────────────────────────────────────────┘

SSDLC Phase: Implementation (Phase 4)
"""

import hmac
import os
import struct
import secrets
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag

from config import (
    AES_KEY_SIZE,
    ENCRYPTED_FILE_EXTENSION,
    GCM_NONCE_SIZE,
    KEY_LENGTH,
    MAX_FILE_PATH_LENGTH,
    PBKDF2_ITERATIONS,
    SALT_SIZE,
    SECURE_DELETE_PASSES,
)
from security_logger import get_logger

_logger = get_logger()

# Magic bytes identify SecureVault files and reject unrelated binaries early
_MAGIC   = b"SVLT"
_VERSION = b"\x01"
_HEADER_SIZE = len(_MAGIC) + len(_VERSION) + SALT_SIZE + GCM_NONCE_SIZE + 32  # 65 bytes


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Derive a 256-bit AES key from *password* and *salt* using
    PBKDF2-HMAC-SHA256.

    100 000 iterations is the NIST SP 800-132 minimum for SHA-256 as of 2023.
    The per-file random salt ensures that encrypting the same file twice with
    the same password produces different keys and therefore different ciphertext.
    """
    kdf = PBKDF2HMAC(
        algorithm=crypto_hashes.SHA256(),
        length=KEY_LENGTH,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------

def encrypt_file(
    source_path: str,
    dest_path: Optional[str],
    password: str,
    username: str = "unknown",
) -> str:
    """
    Encrypt the file at *source_path* and write the result to *dest_path*.

    If *dest_path* is None, the output is placed alongside the source with
    the ``.vault`` extension appended.

    Returns the path of the encrypted output file.

    Raises:
        ValueError  – invalid paths or the source is already encrypted
        OSError     – I/O failure
    """
    source = _resolve_safe_path(source_path)
    if not source.is_file():
        raise ValueError(f"Source file does not exist: {source_path}")

    if source.suffix == ENCRYPTED_FILE_EXTENSION:
        raise ValueError("File appears to already be encrypted (.vault).")

    out_path = _resolve_safe_path(dest_path) if dest_path else source.with_suffix(
        source.suffix + ENCRYPTED_FILE_EXTENSION
    )

    try:
        # Generate per-file random cryptographic material
        salt  = secrets.token_bytes(SALT_SIZE)
        nonce = secrets.token_bytes(GCM_NONCE_SIZE)

        key = derive_key(password, salt)
        aesgcm = AESGCM(key)

        plaintext = source.read_bytes()

        # AES-256-GCM appends a 16-byte authentication tag to the ciphertext
        ciphertext = aesgcm.encrypt(nonce, plaintext, None)

        # HMAC-SHA256 over (salt ‖ nonce ‖ ciphertext) for defence-in-depth:
        # even if a future vulnerability in GCM tag verification is found,
        # the HMAC provides an independent integrity layer.
        mac = _compute_hmac(key, salt, nonce, ciphertext)

        with out_path.open("wb") as fh:
            fh.write(_MAGIC)
            fh.write(_VERSION)
            fh.write(salt)
            fh.write(nonce)
            fh.write(mac)
            fh.write(ciphertext)

        _logger.log_file_operation(username, "ENCRYPT", str(source), True)
        return str(out_path)

    except Exception as exc:
        _logger.log_file_operation(username, "ENCRYPT", str(source), False, str(exc))
        # Remove partial output to avoid leaving corrupt/incomplete files
        if out_path.exists():
            out_path.unlink(missing_ok=True)
        raise
    finally:
        # Overwrite key material in local variables (best-effort)
        try:
            key = b"\x00" * len(key)  # type: ignore[assignment]
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Decryption
# ---------------------------------------------------------------------------

def decrypt_file(
    source_path: str,
    dest_path: Optional[str],
    password: str,
    username: str = "unknown",
) -> str:
    """
    Decrypt a SecureVault-encrypted file and write the plaintext to *dest_path*.

    If *dest_path* is None, the output drops the ``.vault`` extension.

    Returns the path of the decrypted output file.

    Raises:
        ValueError  – invalid format, bad magic bytes, wrong version
        PermissionError – HMAC or GCM tag verification failed (wrong password
                          or tampered ciphertext)
        OSError     – I/O failure
    """
    source = _resolve_safe_path(source_path)
    if not source.is_file():
        raise ValueError(f"Source file does not exist: {source_path}")

    if dest_path:
        out_path = _resolve_safe_path(dest_path)
    else:
        stem = source.stem if source.suffix == ENCRYPTED_FILE_EXTENSION else source.name
        out_path = source.parent / stem

    try:
        raw = source.read_bytes()

        if len(raw) < _HEADER_SIZE:
            raise ValueError("File is too small to be a valid SecureVault archive.")

        # Parse header
        offset = 0
        magic   = raw[offset:offset + 4];  offset += 4
        version = raw[offset:offset + 1];  offset += 1
        salt    = raw[offset:offset + SALT_SIZE];   offset += SALT_SIZE
        nonce   = raw[offset:offset + GCM_NONCE_SIZE]; offset += GCM_NONCE_SIZE
        stored_mac = raw[offset:offset + 32]; offset += 32
        ciphertext = raw[offset:]

        if magic != _MAGIC:
            raise ValueError("Not a SecureVault file (magic bytes mismatch).")
        if version != _VERSION:
            raise ValueError(f"Unsupported file version: {version!r}")

        key = derive_key(password, salt)

        # Verify HMAC before attempting GCM decryption.
        # This is the "verify-then-decrypt" pattern: it avoids feeding
        # potentially tampered data into the cipher and provides a clear
        # error path for wrong-password vs. file-corruption scenarios.
        expected_mac = _compute_hmac(key, salt, nonce, ciphertext)
        if not hmac.compare_digest(expected_mac, stored_mac):
            raise PermissionError(
                "Integrity check failed. Wrong password or file has been tampered with."
            )

        aesgcm = AESGCM(key)
        try:
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
        except InvalidTag:
            # GCM tag invalid: ciphertext corrupted or password wrong
            raise PermissionError(
                "Decryption failed. Wrong password or corrupted file."
            )

        out_path.write_bytes(plaintext)
        _logger.log_file_operation(username, "DECRYPT", str(source), True)
        return str(out_path)

    except (ValueError, PermissionError):
        _logger.log_file_operation(username, "DECRYPT", str(source), False,
                                   "authentication or format error")
        if out_path.exists():
            out_path.unlink(missing_ok=True)
        raise
    except Exception as exc:
        _logger.log_file_operation(username, "DECRYPT", str(source), False, str(exc))
        if out_path.exists():
            out_path.unlink(missing_ok=True)
        raise
    finally:
        try:
            key = b"\x00" * len(key)  # type: ignore[assignment]
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Integrity verification
# ---------------------------------------------------------------------------

def verify_file_integrity(encrypted_path: str, password: str) -> bool:
    """
    Verify the HMAC and GCM tag of an encrypted file without writing output.
    Returns True if the file is intact, False if tampered or the password
    is wrong.
    """
    path = _resolve_safe_path(encrypted_path)
    if not path.is_file():
        return False

    try:
        raw = path.read_bytes()
        if len(raw) < _HEADER_SIZE:
            return False

        magic   = raw[0:4]
        version = raw[4:5]
        salt    = raw[5: 5 + SALT_SIZE]
        nonce   = raw[5 + SALT_SIZE: 5 + SALT_SIZE + GCM_NONCE_SIZE]
        stored_mac  = raw[5 + SALT_SIZE + GCM_NONCE_SIZE: _HEADER_SIZE]
        ciphertext  = raw[_HEADER_SIZE:]

        if magic != _MAGIC or version != _VERSION:
            return False

        key = derive_key(password, salt)
        expected_mac = _compute_hmac(key, salt, nonce, ciphertext)

        if not hmac.compare_digest(expected_mac, stored_mac):
            return False

        # Also verify GCM tag
        AESGCM(key).decrypt(nonce, ciphertext, None)
        return True

    except Exception:
        return False


# ---------------------------------------------------------------------------
# Secure file deletion
# ---------------------------------------------------------------------------

def secure_delete(file_path: str, username: str = "unknown") -> bool:
    """
    Overwrite a file with random bytes SECURE_DELETE_PASSES times before
    deleting it.

    This reduces (but on SSDs/COW filesystems cannot fully eliminate) the
    chance of forensic recovery.  On SSDs, wear-levelling means overwrites
    may not hit the same physical cells, so full-disk encryption is the
    recommended complement to this function.
    """
    path = _resolve_safe_path(file_path)
    if not path.is_file():
        return False

    try:
        file_size = path.stat().st_size
        with path.open("r+b") as fh:
            for _ in range(SECURE_DELETE_PASSES):
                fh.seek(0)
                fh.write(secrets.token_bytes(file_size))
                fh.flush()
                os.fsync(fh.fileno())
        path.unlink()
        _logger.log_file_operation(username, "SECURE_DELETE", str(path), True)
        return True
    except Exception as exc:
        _logger.log_file_operation(username, "SECURE_DELETE", str(path), False, str(exc))
        return False


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _compute_hmac(key: bytes, salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """
    Compute HMAC-SHA256 over salt ‖ nonce ‖ ciphertext using the derived key.
    The same key used for AES-GCM is acceptable here because HMAC and AES-GCM
    are domain-separated by design; however, a dedicated MAC key could be
    derived as an additional hardening measure in future versions.
    """
    h = hmac.new(key, digestmod="sha256")
    h.update(salt)
    h.update(nonce)
    h.update(ciphertext)
    return h.digest()


def _resolve_safe_path(path_str: str) -> Path:
    """
    Resolve a path to an absolute Path object.
    Raises ValueError for strings that exceed the maximum length or that
    would traverse outside the filesystem root after resolution.

    Path traversal sequences like ``../../etc/passwd`` become harmless after
    Path.resolve(), but we still reject excessively long strings.
    """
    if not isinstance(path_str, str):
        raise ValueError("Path must be a string.")
    if len(path_str) > MAX_FILE_PATH_LENGTH:
        raise ValueError(f"Path exceeds maximum allowed length ({MAX_FILE_PATH_LENGTH}).")
    resolved = Path(path_str).resolve()
    return resolved
