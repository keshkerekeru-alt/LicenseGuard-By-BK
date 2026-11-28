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


def _sign_typed_claims(claims: dict, private_key: Ed25519PrivateKey, token_type: str) -> str:
    header = {"alg": "EdDSA", "typ": token_type, "v": 1}
    signing_input = f"{_b64e(_canonical_json(header))}.{_b64e(_canonical_json(claims))}"
    signature = private_key.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64e(signature)}"


def _verify_typed_token(token: str, public_key: Ed25519PublicKey, token_type: str) -> dict:
    try:
        header_part, claims_part, signature_part = token.split(".")
        signing_input = f"{header_part}.{claims_part}".encode("ascii")
        header = json.loads(_b64d(header_part))
        claims = json.loads(_b64d(claims_part))
        if header != {"alg": "EdDSA", "typ": token_type, "v": 1}:
            raise LicenseTokenError("Unsupported token header")
        if not isinstance(claims, dict):
            raise LicenseTokenError("Invalid claims")
        public_key.verify(_b64d(signature_part), signing_input)
        return claims
    except LicenseTokenError:
        raise
    except Exception as exc:
        raise LicenseTokenError("Malformed token or invalid signature") from exc


def sign_claims(claims: dict, private_key: Ed25519PrivateKey) -> str:
    return _sign_typed_claims(claims, private_key, "LGT")


def verify_token(token: str, public_key: Ed25519PublicKey) -> dict:
    return _verify_typed_token(token, public_key, "LGT")


def sign_offline_lease(claims: dict, private_key: Ed25519PrivateKey) -> str:
    return _sign_typed_claims(claims, private_key, "LGL")


def verify_offline_lease_signature(token: str, public_key: Ed25519PublicKey) -> dict:
    return _verify_typed_token(token, public_key, "LGL")


def installation_key_fingerprint(public_key_b64: str) -> str:
    import hashlib
    raw = _b64d(public_key_b64)
    if len(raw) != 32:
        raise ValueError("Invalid Ed25519 public key")
    return hashlib.sha256(raw).hexdigest()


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


def validate_offline_lease(
    token: str, installation_id: str, installation_public_key_b64: str,
    verification_public_key: Ed25519PublicKey, expected_issuer: str,
    expected_audience: str, now: int | None = None,
) -> tuple[bool, str, dict | None]:
    """Client-side validation; compare the public key derived from locally-held private key."""
    import hashlib
    import time
    try:
        claims = verify_offline_lease_signature(token, verification_public_key)
        required = {
            "iss", "aud", "jti", "license_jti", "installation_id",
            "device_key_sha256", "iat", "nbf", "exp", "product_id",
            "features", "schema_version",
        }
        if not required.issubset(claims):
            return False, "missing_required_claims", None
        current = int(time.time()) if now is None else now
        if claims["schema_version"] != 1:
            return False, "unsupported_schema_version", None
        if claims["iss"] != expected_issuer or claims["aud"] != expected_audience:
            return False, "issuer_or_audience_mismatch", None
        if not all(isinstance(claims[k], str) and claims[k] for k in ("jti", "license_jti", "installation_id", "product_id", "device_key_sha256")):
            return False, "invalid_identity_claims", None
        if any(type(claims[k]) is not int for k in ("iat", "nbf", "exp")):
            return False, "invalid_time_claims", None
        if claims["iat"] > current or claims["nbf"] > current:
            return False, "not_yet_valid", None
        if claims["exp"] <= current:
            return False, "expired", None
        if claims["installation_id"] != installation_id:
            return False, "installation_mismatch", None
        raw_public_key = _b64d(installation_public_key_b64)
        if len(raw_public_key) != 32:
            return False, "invalid_installation_key", None
        fingerprint = hashlib.sha256(raw_public_key).hexdigest()
        if claims["device_key_sha256"] != fingerprint:
            return False, "installation_key_mismatch", None
        if not isinstance(claims["features"], list) or not all(isinstance(x, str) for x in claims["features"]):
            return False, "invalid_entitlements", None
        return True, "valid", claims
    except LicenseTokenError:
        return False, "invalid_signature_or_token", None
    except Exception:
        return False, "invalid_lease", None
