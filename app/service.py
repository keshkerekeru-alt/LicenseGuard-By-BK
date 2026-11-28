import time
import uuid

from .config import settings
from .crypto import load_private_key, load_public_key, sign_claims, verify_token, LicenseTokenError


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
    return sign_claims(claims, load_private_key(settings.license_signing_private_key)), token_id, expires_at


def verify_license(token: str, expected_product_id: str | None = None) -> tuple[bool, str, dict | None]:
    try:
        claims = verify_token(token, load_public_key(settings.license_verify_public_key))
        now = int(time.time())
        required = {"iss", "aud", "sub", "jti", "iat", "nbf", "exp", "product_id", "features", "max_devices", "schema_version"}
        if not required.issubset(claims):
            return False, "missing_required_claims", None
        if claims["iss"] != settings.license_issuer or claims["aud"] != settings.license_audience:
            return False, "issuer_or_audience_mismatch", None
        if claims["schema_version"] != 1:
            return False, "unsupported_schema_version", None
        if not isinstance(claims["iat"], int) or not isinstance(claims["nbf"], int) or not isinstance(claims["exp"], int):
            return False, "invalid_time_claims", None
        if claims["nbf"] > now:
            return False, "not_yet_valid", None
        if claims["exp"] <= now:
            return False, "expired", None
        if expected_product_id and claims["product_id"] != expected_product_id:
            return False, "product_mismatch", None
        if not isinstance(claims["features"], list) or not isinstance(claims["max_devices"], int) or claims["max_devices"] < 1:
            return False, "invalid_entitlement_claims", None
        return True, "valid", claims
    except LicenseTokenError:
        return False, "invalid_signature_or_token", None
