"""LicenseGuard's self-hosted envelope-encryption and Ed25519 key manager.

The master key must be supplied out-of-band through LICENSEGUARD_KMS_MASTER_KEY
(base64-encoded 32-byte value). Only wrapped key material is persisted.
"""
import base64
import os
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import db


class KmsError(RuntimeError):
    """Raised for KMS configuration, key lookup, or cryptographic failures."""


def _b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _b64d(value: str) -> bytes:
    """Decode canonical URL-safe base64 and reject malformed persisted data."""
    try:
        raw = value.encode("ascii")
        decoded = base64.b64decode(raw, altchars=b"-_", validate=True)
        if _b64e(decoded) != value:
            raise ValueError("non-canonical base64")
        return decoded
    except Exception as exc:
        raise KmsError("Malformed base64-encoded KMS data") from exc


def _master_key(encoded: str) -> bytes:
    try:
        key = base64.b64decode(encoded.strip(), validate=True)
    except Exception as exc:
        raise KmsError("LICENSEGUARD_KMS_MASTER_KEY must be valid base64") from exc
    if len(key) != 32:
        raise KmsError("LICENSEGUARD_KMS_MASTER_KEY must decode to exactly 32 bytes")
    return key


def generate_master_key() -> str:
    """Generate a base64 master key once; store it only in a secret manager."""
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _aad(key_id: str, key_type: str) -> bytes:
    return f"LicenseGuard-KMS:v1:{key_id}:{key_type}".encode("utf-8")


def _wrap(master: bytes, key_id: str, key_type: str, material: bytes) -> str:
    nonce = os.urandom(12)
    encrypted = AESGCM(master).encrypt(nonce, material, _aad(key_id, key_type))
    return _b64e(nonce + encrypted)


def _unwrap(master: bytes, record: dict) -> bytes:
    try:
        packed = _b64d(record["wrapped_private_key"])
        if len(packed) < 12 + 16:
            raise ValueError("truncated wrapped key")
        return AESGCM(master).decrypt(
            packed[:12], packed[12:], _aad(record["key_id"], record["key_type"])
        )
    except Exception as exc:
        raise KmsError("KMS key could not be unwrapped") from exc


class LicenseGuardKMS:
    """Database-backed key vault with AES-256-GCM envelope protection."""

    def __init__(self, master_key: str):
        self._master = _master_key(master_key)
        db.initialize_kms_schema()

    def create_symmetric_key(self) -> str:
        key_id = "lgk_" + uuid.uuid4().hex
        material = AESGCM.generate_key(bit_length=256)
        db.kms_insert_key(
            key_id, "AES-256-GCM",
            _wrap(self._master, key_id, "AES-256-GCM", material),
            None, int(time.time()),
        )
        return key_id

    def create_signing_key(self) -> tuple[str, str]:
        key_id = "lgk_" + uuid.uuid4().hex
        private_key = Ed25519PrivateKey.generate()
        raw_private = private_key.private_bytes_raw()
        public_raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        db.kms_insert_key(
            key_id, "ED25519",
            _wrap(self._master, key_id, "ED25519", raw_private),
            _b64e(public_raw), int(time.time()),
        )
        public_pem = private_key.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        return key_id, public_pem

    def encrypt(self, key_id: str, plaintext: bytes, associated_data: bytes = b"") -> str:
        record = db.kms_get_key(key_id)
        if not record or record["status"] != "active" or record["key_type"] != "AES-256-GCM":
            raise KmsError("Active symmetric KMS key not found")
        key = _unwrap(self._master, record)
        nonce = os.urandom(12)
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, associated_data)
        return "lgkms1." + _b64e(nonce + ciphertext)

    def decrypt(self, key_id: str, envelope: str, associated_data: bytes = b"") -> bytes:
        record = db.kms_get_key(key_id)
        if not record or record["status"] == "disabled" or record["key_type"] != "AES-256-GCM":
            raise KmsError("Usable symmetric KMS key not found")
        try:
            if not envelope.startswith("lgkms1."):
                raise ValueError("unsupported envelope version")
            packed = _b64d(envelope[7:])
            if len(packed) < 28:
                raise ValueError("truncated envelope")
            key = _unwrap(self._master, record)
            return AESGCM(key).decrypt(packed[:12], packed[12:], associated_data)
        except KmsError:
            raise
        except Exception as exc:
            raise KmsError("Ciphertext authentication failed") from exc

    def get_signer(self, key_id: str):
        record = db.kms_get_key(key_id)
        if not record or record["status"] != "active" or record["key_type"] != "ED25519":
            raise KmsError("Active Ed25519 signing key not found")
        raw_private = _unwrap(self._master, record)
        private_key = Ed25519PrivateKey.from_private_bytes(raw_private)
        expected_public = _b64d(record["public_key"])
        actual_public = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        if not __import__("hmac").compare_digest(expected_public, actual_public):
            raise KmsError("KMS signing key integrity check failed")
        return _KmsEd25519Signer(private_key)

    def list_keys(self) -> list[dict]:
        return db.kms_list_keys()

    def set_key_status(self, key_id: str, status: str) -> bool:
        if status not in {"active", "verify_only", "disabled"}:
            raise KmsError("Invalid KMS key status")
        record = db.kms_get_key(key_id)
        if not record:
            return False
        current = record["status"]
        allowed = {
            "active": {"active", "verify_only", "disabled"},
            "verify_only": {"verify_only", "disabled"},
            "disabled": {"disabled"},
        }
        if status not in allowed.get(current, set()):
            raise KmsError("KMS key status transition is not permitted")
        if status == current:
            return True
        retired_at = int(time.time()) if status in {"verify_only", "disabled"} else None
        return db.kms_set_key_status(key_id, status, retired_at, expected_status=current)


class _KmsEd25519Signer:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key
        self.public_key = private_key.public_key()

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)
