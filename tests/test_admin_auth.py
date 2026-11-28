import hashlib
import json

import pytest
from fastapi import HTTPException

from app import admin_auth
from app.admin_auth import authenticate_admin


def _configure(monkeypatch, key, roles):
    digest = hashlib.sha256(key.encode()).hexdigest()
    config = {"operator-a": {"sha256": digest, "roles": roles}}
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    monkeypatch.setattr(admin_auth.settings, "admin_api_key", "change-me")


def test_scoped_admin_key_allows_only_assigned_role(monkeypatch):
    _configure(monkeypatch, "a-long-random-admin-secret", ["license:issue"])
    principal = authenticate_admin("a-long-random-admin-secret", "license:issue")
    assert principal.key_id == "operator-a"
    assert principal.roles == frozenset({"license:issue"})
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("a-long-random-admin-secret", "audit:read")
    assert exc.value.status_code == 403


def test_unknown_key_is_rejected(monkeypatch):
    _configure(monkeypatch, "known-secret", ["*"])
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("wrong-secret", "license:issue")
    assert exc.value.status_code == 401


def test_wildcard_role_is_super_admin(monkeypatch):
    _configure(monkeypatch, "root-secret", ["*"])
    principal = authenticate_admin("root-secret", "audit:read")
    assert principal.key_id == "operator-a"


def test_legacy_admin_key_remains_compatible(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", "")
    monkeypatch.setattr(admin_auth.settings, "admin_api_key", "legacy-secret")
    assert authenticate_admin("legacy-secret", "license:revoke").key_id == "legacy-admin"


def test_invalid_admin_key_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", "{bad")
    with pytest.raises(RuntimeError):
        authenticate_admin("secret", "license:issue")
