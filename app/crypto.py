import base64
import json
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key


class LicenseTokenError(ValueError):
    pass


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_private_key(pem: str) -> Ed25519PrivateKey:
    if not pem.strip():
        raise RuntimeError("LICENSE_SIGNING_PRIVATE_KEY is not configured")
    key = load_pem_private_key(pem.encode(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise RuntimeError("Signing key must be Ed25519")
    return key


def load_public_key(pem: str) -> Ed25519PublicKey:
    if not pem.strip():
        raise RuntimeError("LICENSE_VERIFY_PUBLIC_KEY is not configured")
    key = load_pem_public_key(pem.encode())
    if not isinstance(key, Ed25519PublicKey):
        raise RuntimeError("Verification key must be Ed25519")
    return key


def sign_claims(claims: dict, private_key: Ed25519PrivateKey) -> str:
    header = {"alg": "EdDSA", "typ": "LGT", "v": 1}
    signing_input = f"{_b64e(_canonical_json(header))}.{_b64e(_canonical_json(claims))}"
    signature = private_key.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64e(signature)}"


def verify_token(token: str, public_key: Ed25519PublicKey) -> dict:
    try:
        header_part, claims_part, signature_part = token.split(".")
        signing_input = f"{header_part}.{claims_part}".encode("ascii")
        header = json.loads(_b64d(header_part))
        claims = json.loads(_b64d(claims_part))
        if header != {"alg": "EdDSA", "typ": "LGT", "v": 1}:
            raise LicenseTokenError("Unsupported token header")
        if not isinstance(claims, dict):
            raise LicenseTokenError("Invalid claims")
        public_key.verify(_b64d(signature_part), signing_input)
        return claims
    except LicenseTokenError:
        raise
    except Exception as exc:
        raise LicenseTokenError("Malformed token or invalid signature") from exc



def verify_installation_proof(public_key_b64: str, signature_b64: str, message: str) -> bool:
    """Verify an Ed25519 proof from the installation key; inputs use base64url."""
    try:
        public_bytes = _b64d(public_key_b64)
        signature = _b64d(signature_b64)
        if len(public_bytes) != 32 or len(signature) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, message.encode("utf-8"))
        return True
    except Exception:
        return False
