import base64
import hashlib
import hmac
import json
import re
import struct
import time
from dataclasses import dataclass

from fastapi import HTTPException

from .config import settings
from . import db


ADMIN_KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")

ALLOWED_ADMIN_ROLES = {
    "license:issue",
    "license:revoke",
    "license:read",
    "license:suspend",
    "license:manage_devices",
    "admin:manage",
    "audit:read",
    "*",
}


@dataclass(frozen=True)
class AdminPrincipal:
    key_id: str
    roles: frozenset[str]


def _totp_code(secret: str, counter: int) -> str:
    key = base64.b32decode(secret, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{binary % 1_000_000:06d}"


def matching_totp_counter(secret: str, provided_code: str, now: float | None = None) -> int | None:
    if not re.fullmatch(r"[0-9]{6}", provided_code or ""):
        return None
    try:
        key = base64.b32decode(secret, casefold=True)
        if len(key) < 16:
            return None
    except (ValueError, TypeError):
        return None
    current_counter = int((time.time() if now is None else now) // 30)
    # Prefer the exact current step, then allow one step of clock skew.
    for counter in (current_counter, current_counter - 1, current_counter + 1):
        if hmac.compare_digest(_totp_code(secret, counter), provided_code):
            return counter
    return None


def verify_totp(secret: str, provided_code: str, now: float | None = None) -> bool:
    return matching_totp_counter(secret, provided_code, now) is not None


def _configured_keys() -> dict:
    raw = settings.admin_api_keys_json.strip()
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("ADMIN_API_KEYS_JSON must be valid JSON") from exc
    if not isinstance(value, dict):
        raise RuntimeError("ADMIN_API_KEYS_JSON must be a JSON object")
    seen_digests = set()
    for key_id, entry in value.items():
        if (
            not isinstance(key_id, str)
            or not ADMIN_KEY_ID_PATTERN.fullmatch(key_id)
            or not isinstance(entry, dict)
            or not isinstance(entry.get("sha256"), str)
            or len(entry["sha256"]) != 64
            or any(c not in "0123456789abcdef" for c in entry["sha256"])
            or entry["sha256"] in seen_digests
            or not isinstance(entry.get("roles"), list)
            or not entry["roles"]
            or not all(
                isinstance(role, str) and role in ALLOWED_ADMIN_ROLES
                for role in entry["roles"]
            )
            or len(set(entry["roles"])) != len(entry["roles"])
            or ("*" in entry["roles"] and len(entry["roles"]) != 1)
            or not isinstance(entry.get("totp_secret"), str)
            or _invalid_base32_secret(entry["totp_secret"])
        ):
            raise RuntimeError("Invalid administrator key configuration")
        seen_digests.add(entry["sha256"])
    return value


def _invalid_base32_secret(secret: str) -> bool:
    try:
        return len(base64.b32decode(secret, casefold=True)) < 16
    except (ValueError, TypeError):
        return True


def authenticate_admin(
    provided_key: str, required_role: str, provided_totp: str
) -> AdminPrincipal:
    if not isinstance(provided_key, str) or not provided_key or len(provided_key) > 512:
        raise HTTPException(status_code=401, detail="Unauthorized")

    candidate = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()
    stored = db.get_admin_credential_by_digest(candidate)
    if stored is not None:
        if stored["revoked_at"] is not None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        try:
            from cryptography.fernet import Fernet, InvalidToken
            encryption_key = settings.admin_credential_encryption_key.strip()
            if not encryption_key:
                raise RuntimeError("ADMIN_CREDENTIAL_ENCRYPTION_KEY is required for database credentials")
            totp_secret = Fernet(encryption_key.encode("ascii")).decrypt(
                stored["totp_secret_ciphertext"].encode("ascii")
            ).decode("ascii")
            roles = json.loads(stored["roles_json"])
        except Exception as exc:
            raise RuntimeError("Database administrator credential cannot be decrypted") from exc
        principal = AdminPrincipal(stored["key_id"], frozenset(roles))
        if "*" not in principal.roles and required_role not in principal.roles:
            raise HTTPException(status_code=403, detail="Insufficient administrator role")
        counter = matching_totp_counter(totp_secret, provided_totp)
        if counter is None or not db.consume_admin_totp_counter(principal.key_id, counter):
            raise HTTPException(status_code=401, detail="Invalid, expired, or reused MFA code")
        return principal

    configured = _configured_keys()
    if configured:
        candidate = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()
        matched = None
        for key_id, entry in configured.items():
            if hmac.compare_digest(candidate, entry["sha256"]):
                matched = (AdminPrincipal(key_id, frozenset(entry["roles"])), entry["totp_secret"])
        if matched is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        principal, totp_secret = matched
        if "*" not in principal.roles and required_role not in principal.roles:
            raise HTTPException(status_code=403, detail="Insufficient administrator role")
        counter = matching_totp_counter(totp_secret, provided_totp)
        if counter is None or not db.consume_admin_totp_counter(principal.key_id, counter):
            raise HTTPException(status_code=401, detail="Invalid, expired, or reused MFA code")
        return principal

    # Backward-compatible single-key mode; MFA is mandatory here too.
    legacy = settings.admin_api_key
    if not legacy or legacy == "change-me" or not hmac.compare_digest(provided_key, legacy):
        raise HTTPException(status_code=401, detail="Unauthorized")
    counter = matching_totp_counter(settings.admin_totp_secret, provided_totp)
    if counter is None or not db.consume_admin_totp_counter("legacy-admin", counter):
        raise HTTPException(status_code=401, detail="Invalid, expired, or reused MFA code")
    return AdminPrincipal("legacy-admin", frozenset({"*"}))
