import hashlib
import hmac
import json
from dataclasses import dataclass

from fastapi import HTTPException

from .config import settings


@dataclass(frozen=True)
class AdminPrincipal:
    key_id: str
    roles: frozenset[str]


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
        ):
            raise RuntimeError("Invalid administrator key configuration")
    return value


def authenticate_admin(provided_key: str, required_role: str) -> AdminPrincipal:
    if not provided_key:
        raise HTTPException(status_code=401, detail="Unauthorized")

    configured = _configured_keys()
    if configured:
        candidate = hashlib.sha256(provided_key.encode("utf-8")).hexdigest()
        matched = None
        for key_id, entry in configured.items():
            if hmac.compare_digest(candidate, entry["sha256"]):
                matched = AdminPrincipal(key_id, frozenset(entry["roles"]))
        if matched is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        if "*" not in matched.roles and required_role not in matched.roles:
            raise HTTPException(status_code=403, detail="Insufficient administrator role")
        return matched

    # Backward-compatible single-key mode; remove after migrating to scoped keys.
    legacy = settings.admin_api_key
    if not legacy or legacy == "change-me" or not hmac.compare_digest(provided_key, legacy):
        raise HTTPException(status_code=401, detail="Unauthorized")
    return AdminPrincipal("legacy-admin", frozenset({"*"}))
