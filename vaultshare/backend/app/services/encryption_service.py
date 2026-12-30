"""AES-256-GCM authenticated file encryption and key management service."""

import os
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import settings

MAGIC_HEADER = b"VSG1"
NONCE_SIZE = 12
WRAPPED_KEY_SIZE = 48  # 32-byte FEK + 16-byte GCM auth tag


def secure_key_management() -> bytes:
    """Retrieve the 256-bit external master key from protected configuration."""
    master_key = settings.master_key
    if len(master_key) != 32:
        raise ValueError("Master key must be 32 bytes (256 bits)")
    return master_key


def generate_encryption_key() -> bytes:
    """Generate a cryptographically secure random 256-bit File Encryption Key (FEK)."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_file(
    plaintext: bytes,
    encryption_key: Optional[bytes] = None,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Encrypt file bytes using AES-256-GCM with per-file key wrapping."""
    master_key = secure_key_management()
    fek = encryption_key or generate_encryption_key()

    wrap_nonce = os.urandom(NONCE_SIZE)
    wrapped_fek = AESGCM(master_key).encrypt(wrap_nonce, fek, associated_data)

    file_nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(fek).encrypt(file_nonce, plaintext, associated_data)

    return MAGIC_HEADER + wrap_nonce + wrapped_fek + file_nonce + ciphertext


def _parse_blob(encrypted_blob: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    min_len = len(MAGIC_HEADER) + NONCE_SIZE + WRAPPED_KEY_SIZE + NONCE_SIZE + 16
    if len(encrypted_blob) < min_len or not encrypted_blob.startswith(MAGIC_HEADER):
        raise ValueError("Invalid encrypted file format")

    pos = len(MAGIC_HEADER)
    wrap_nonce = encrypted_blob[pos : pos + NONCE_SIZE]
    pos += NONCE_SIZE
    wrapped_fek = encrypted_blob[pos : pos + WRAPPED_KEY_SIZE]
    pos += WRAPPED_KEY_SIZE
    file_nonce = encrypted_blob[pos : pos + NONCE_SIZE]
    pos += NONCE_SIZE
    ciphertext = encrypted_blob[pos:]
    return wrap_nonce, wrapped_fek, file_nonce, ciphertext


def decrypt_file(
    encrypted_blob: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Verify authentication tags and decrypt AES-256-GCM encrypted file bytes."""
    master_key = secure_key_management()
    wrap_nonce, wrapped_fek, file_nonce, ciphertext = _parse_blob(encrypted_blob)

    try:
        fek = AESGCM(master_key).decrypt(wrap_nonce, wrapped_fek, associated_data)
        return AESGCM(fek).decrypt(file_nonce, ciphertext, associated_data)
    except InvalidTag as exc:
        raise ValueError("File integrity verification failed: tampered or corrupted data") from exc


def verify_file_integrity(
    encrypted_blob: bytes,
    associated_data: Optional[bytes] = None,
) -> bool:
    """Verify AES-GCM authentication tag without releasing plaintext."""
    try:
        decrypt_file(encrypted_blob, associated_data=associated_data)
        return True
    except (ValueError, InvalidTag):
        return False
