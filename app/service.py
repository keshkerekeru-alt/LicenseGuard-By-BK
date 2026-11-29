import time
import uuid

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from . import db
from .config import settings
from .crypto import (
    load_signer, load_verification_keys, sign_claims, verify_token,
    LicenseTokenError, sign_offline_lease, installation_key_fingerprint,
)


def _signer():
    if settings.license_signing_kms_key_id.strip():
        from .kms import LicenseGuardKMS
        signer = LicenseGuardKMS(settings.licenseguard_kms_master_key).get_signer(
            settings.license_signing_kms_key_id.strip()
        )
    else:
        signer = load_signer(
            settings.license_signing_private_key,
            settings.aws_kms_key_id,
            settings.aws_region,
        )
    active_public_key = _verification_keys().get(settings.license_signing_kid)
    if active_public_key is None:
        raise RuntimeError("Active signing key ID is missing from LICENSE_VERIFY_KEYS_JSON")
    signer_public_key = (
        signer.public_key if hasattr(signer, "public_key") and not callable(signer.public_key)
        else signer.public_key()
    )
    signer_bytes = signer_public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    verifier_bytes = active_public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if signer_bytes != verifier_bytes:
        raise RuntimeError("Active signing key does not match verification key for LICENSE_SIGNING_KID")
    return signer


def _verification_keys():
    return load_verification_keys(
        settings.license_verify_public_key,
        settings.license_verify_keys_json,
        settings.license_signing_kid,
    )


def issue_license(data) -> tuple[str, str, int]:
    now = int(time.time())
    ttl = min(data.expires_in_seconds, settings.max_license_ttl_seconds)
    expires_at = now + ttl
    token_id = data.license_id or str(uuid.uuid4())
    claims = {
        "iss": settings.license_issuer,
        "aud": settings.license_audience,
        "sub": data.subject,
        "jti": token_id,
        "iat": now,
        "nbf": now,
        "exp": expires_at,
        "product_id": data.product_id,
        "features": sorted(set(data.features)),
        "max_devices": data.max_devices,
        "schema_version": 1,
    }
    signer = _signer()
    token = sign_claims(claims, signer, settings.license_signing_kid)
    try:
        db.store_license(token_id, data.product_id, data.subject, now, expires_at, data.max_devices)
    except Exception as exc:
        raise RuntimeError("Could not persist license record") from exc
    return token, token_id, expires_at


def verify_license(token: str, expected_product_id: str | None = None) -> tuple[bool, str, dict | None]:
    try:
        claims = verify_token(token, _verification_keys())
        now = int(time.time())
        required = {"iss", "aud", "sub", "jti", "iat", "nbf", "exp", "product_id", "features", "max_devices", "schema_version"}
        if not isinstance(claims, dict) or not required.issubset(claims):
            return False, "missing_required_claims", None
        if claims["iss"] != settings.license_issuer or claims["aud"] != settings.license_audience:
            return False, "issuer_or_audience_mismatch", None
        if type(claims["schema_version"]) is not int or claims["schema_version"] != 1:
            return False, "unsupported_schema_version", None
        if any(type(claims[key]) is not int for key in ("iat", "nbf", "exp", "max_devices")):
            return False, "invalid_time_or_device_claims", None
        if not all(isinstance(claims[key], str) and claims[key] for key in ("sub", "jti", "product_id")):
            return False, "invalid_identity_claims", None
        if claims["iat"] > now or claims["nbf"] > now:
            return False, "not_yet_valid", None
        if claims["exp"] <= now:
            return False, "expired", None
        if claims["max_devices"] < 1:
            return False, "invalid_entitlement_claims", None
        if not isinstance(claims["features"], list) or not all(isinstance(x, str) for x in claims["features"]):
            return False, "invalid_entitlement_claims", None
        if expected_product_id and claims["product_id"] != expected_product_id:
            return False, "product_mismatch", None

        try:
            record = db.get_license_status(claims["jti"])
        except Exception as exc:
            raise RuntimeError("License database unavailable") from exc
        if record is None:
            return False, "license_not_registered", None
        if record["revoked_at"] is not None:
            return False, "revoked", None
        if record.get("suspended_at") is not None:
            return False, "suspended", None
        if record["product_id"] != claims["product_id"] or record["expires_at"] != claims["exp"]:
            return False, "license_record_mismatch", None
        return True, "valid", claims
    except LicenseTokenError:
        return False, "invalid_signature_or_token", None


def issue_offline_lease(token: str, installation_id: str, lease_seconds: int):
    """Issue a short-lived, device-key-bound offline lease for an active activation."""
    valid, reason, claims = verify_license(token)
    if not valid:
        raise ValueError(reason)
    activation = db.get_activation_for_lease(claims["jti"], installation_id)
    if activation is None or not activation.get("public_key"):
        raise ValueError("device_not_activated")
    now = int(time.time())
    if activation["revoked_at"] is not None:
        raise ValueError("revoked")
    if activation["expires_at"] <= now:
        raise ValueError("expired")
    expires_at = min(now + lease_seconds, activation["expires_at"], claims["exp"])
    if expires_at <= now:
        raise ValueError("expired")
    lease_id = str(uuid.uuid4())
    lease_claims = {
        "iss": settings.license_issuer,
        "aud": settings.license_audience,
        "jti": lease_id,
        "license_jti": claims["jti"],
        "installation_id": installation_id,
        "device_key_sha256": installation_key_fingerprint(activation["public_key"]),
        "iat": now,
        "nbf": now,
        "exp": expires_at,
        "product_id": claims["product_id"],
        "features": claims["features"],
        "schema_version": 1,
    }
    lease = sign_offline_lease(
        lease_claims, _signer(), settings.license_signing_kid
    )
    return lease, lease_id, expires_at
