import base64
import json
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_der_public_key, load_pem_private_key, load_pem_public_key


class LicenseTokenError(ValueError):
    pass


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(data: str) -> bytes:
    """Decode canonical, unpadded base64url; reject ignored or alternate encodings."""
    import re
    if not isinstance(data, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", data):
        raise ValueError("Invalid base64url encoding")
    if len(data) % 4 == 1:
        raise ValueError("Invalid base64url length")
    padded = data + "=" * (-len(data) % 4)
    decoded = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    if _b64e(decoded) != data:
        raise ValueError("Non-canonical base64url encoding")
    return decoded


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


class AwsKmsEd25519Signer:
    """Ed25519 signing through AWS KMS; private key material is never exported."""

    def __init__(self, key_id: str, region_name: str | None = None):
        if not key_id:
            raise RuntimeError("AWS_KMS_KEY_ID is required for KMS signing")
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("Install the 'kms' extra to use AWS KMS signing") from exc
        self.key_id = key_id
        self.client = boto3.client("kms", region_name=region_name)
        metadata = self.client.describe_key(KeyId=key_id)["KeyMetadata"]
        if metadata.get("KeySpec") != "ECC_NIST_EDWARDS25519":
            raise RuntimeError("AWS KMS key must use ECC_NIST_EDWARDS25519")
        if metadata.get("KeyUsage") != "SIGN_VERIFY" or metadata.get("KeyState") != "Enabled":
            raise RuntimeError("AWS KMS key must be enabled and configured for SIGN_VERIFY")
        public_der = self.client.get_public_key(KeyId=key_id)["PublicKey"]
        public_key = load_der_public_key(public_der)
        if not isinstance(public_key, Ed25519PublicKey):
            raise RuntimeError("AWS KMS returned a non-Ed25519 public key")
        self.public_key = public_key

    def sign(self, message: bytes) -> bytes:
        result = self.client.sign(
            KeyId=self.key_id,
            Message=message,
            MessageType="RAW",
            SigningAlgorithm="EDDSA",
        )
        return result["Signature"]


def load_signer(private_pem: str, kms_key_id: str = "", aws_region: str = ""):
    if kms_key_id:
        return AwsKmsEd25519Signer(kms_key_id, aws_region or None)
    return load_private_key(private_pem)


def load_verification_keys(
    default_public_pem: str,
    keyring_json: str = "",
    active_kid: str = "legacy",
) -> dict[str, Ed25519PublicKey]:
    keys: dict[str, Ed25519PublicKey] = {}
    if keyring_json.strip():
        try:
            parsed = json.loads(keyring_json)
            if not isinstance(parsed, dict) or not parsed:
                raise ValueError("keyring must be a non-empty JSON object")
            for kid, pem in parsed.items():
                if not isinstance(kid, str) or not kid or not isinstance(pem, str):
                    raise ValueError("keyring entries must map key IDs to PEM strings")
                keys[kid] = load_public_key(pem.replace("\\n", "\n"))
        except Exception as exc:
            raise RuntimeError("LICENSE_VERIFY_KEYS_JSON is invalid") from exc
    elif default_public_pem.strip():
        keys["legacy"] = load_public_key(default_public_pem)
        keys[active_kid] = keys["legacy"]
    if not keys:
        raise RuntimeError("No license verification public keys are configured")
    return keys


def _sign_typed_claims(claims: dict, signer, token_type: str, kid: str = "legacy") -> str:
    if not kid or len(kid) > 128:
        raise ValueError("Invalid signing key ID")
    header = {"alg": "EdDSA", "kid": kid, "typ": token_type, "v": 1}
    signing_input = f"{_b64e(_canonical_json(header))}.{_b64e(_canonical_json(claims))}"
    signature = signer.sign(signing_input.encode("ascii"))
    return f"{signing_input}.{_b64e(signature)}"


def _verify_typed_token(token: str, public_key, token_type: str) -> dict:
    try:
        header_part, claims_part, signature_part = token.split(".")
        signing_input = f"{header_part}.{claims_part}".encode("ascii")
        header = json.loads(_b64d(header_part))
        claims = json.loads(_b64d(claims_part))
        legacy_header = {"alg": "EdDSA", "typ": token_type, "v": 1}
        if header == legacy_header:
            kid = "legacy"
        elif (
            isinstance(header, dict)
            and set(header) == {"alg", "kid", "typ", "v"}
            and header["alg"] == "EdDSA"
            and header["typ"] == token_type
            and header["v"] == 1
            and isinstance(header["kid"], str)
            and header["kid"]
        ):
            kid = header["kid"]
        else:
            raise LicenseTokenError("Unsupported token header")
        if not isinstance(claims, dict):
            raise LicenseTokenError("Invalid claims")
        if isinstance(public_key, Mapping):
            selected_key = public_key.get(kid)
            if selected_key is None:
                raise LicenseTokenError("Unknown signing key ID")
        else:
            selected_key = public_key
        selected_key.verify(_b64d(signature_part), signing_input)
        return claims
    except LicenseTokenError:
        raise
    except Exception as exc:
        raise LicenseTokenError("Malformed token or invalid signature") from exc


def sign_claims(claims: dict, private_key, kid: str = "legacy") -> str:
    return _sign_typed_claims(claims, private_key, "LGT", kid)


def verify_token(token: str, public_key) -> dict:
    return _verify_typed_token(token, public_key, "LGT")


def sign_offline_lease(claims: dict, private_key, kid: str = "legacy") -> str:
    return _sign_typed_claims(claims, private_key, "LGL", kid)


def verify_offline_lease_signature(token: str, public_key) -> dict:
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
    verification_public_key, expected_issuer: str,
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


def build_activation_proof_message(challenge_id: str, nonce: str,
                                   license_id: str, installation_id: str) -> str:
    """Build the exact newline-delimited message signed by an installation key."""
    return "\n".join((
        "LicenseGuard activation v1",
        challenge_id,
        nonce,
        license_id,
        installation_id,
    ))
