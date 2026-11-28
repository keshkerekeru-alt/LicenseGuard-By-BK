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


def verify_totp(secret: str, provided_code: str, now: float | None = None) -> bool:
    if not re.fullmatch(r"[0-9]{6}", provided_code or ""):
        return False
    try:
        # Validate Base32 and require a non-trivial shared secret.
        key = base64.b32decode(secret, casefold=True)
        if len(key) < 16:
            return False
    except (ValueError, TypeError):
        return False
    current_counter = int((time.time() if now is None else now) // 30)
    return any(
        hmac.compare_digest(_totp_code(secret, current_counter + offset), provided_code)
        for offset in (-1, 0, 1)
    )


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
    for key_id, entry in value.items():
        if (
            not isinstance(key_id, str)
            or not key_id
            or not isinstance(entry, dict)
            or not isinstance(entry.get("sha256"), str)
            or len(entry["sha256"]) != 64
            or any(c not in "0123456789abcdef" for c in entry["sha256"])
            or not isinstance(entry.get("roles"), list)
            or not all(isinstance(role, str) for role in entry["roles"])
            or not isinstance(entry.get("totp_secret"), str)
            or not verify_totp(entry["totp_secret"], "000000")
                and _invalid_base32_secret(entry["totp_secret"])
        ):
            raise RuntimeError("Invalid administrator key configuration")
    return value


def _invalid_base32_secret(secret: str) -> bool:
    try:
        return len(base64.b32decode(secret, casefold=True)) < 16
    except (ValueError, TypeError):
        return True


def authenticate_admin(
    provided_key: str, required_role: str, provided_totp: str
) -> AdminPrincipal:
    if not provided_key:
        raise HTTPException(status_code=401, detail="Unauthorized")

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
        if not verify_totp(totp_secret, provided_totp):
            raise HTTPException(status_code=401, detail="Invalid or missing MFA code")
        if "*" not in principal.roles and required_role not in principal.roles:
            raise HTTPException(status_code=403, detail="Insufficient administrator role")
        return principal

    # Backward-compatible single-key mode; MFA is mandatory here too.
    legacy = settings.admin_api_key
    if not legacy or legacy == "change-me" or not hmac.compare_digest(provided_key, legacy):
        raise HTTPException(status_code=401, detail="Unauthorized")
    if not verify_totp(settings.admin_totp_secret, provided_totp):
        raise HTTPException(status_code=401, detail="Invalid or missing MFA code")
    return AdminPrincipal("legacy-admin", frozenset({"*"}))
