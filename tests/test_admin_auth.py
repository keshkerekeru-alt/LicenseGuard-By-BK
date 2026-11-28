import hashlib
import json

import pytest
from fastapi import HTTPException

from app import admin_auth
from app.admin_auth import authenticate_admin, _totp_code, verify_totp

SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
TEST_TIME = 1_700_000_000


def _code():
    return _totp_code(SECRET, TEST_TIME // 30)


def _configure(monkeypatch, key, roles, tmp_path):
    digest = hashlib.sha256(key.encode()).hexdigest()
    config = {
        "operator-a": {
            "sha256": digest,
            "roles": roles,
            "totp_secret": SECRET,
        }
    }
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    monkeypatch.setattr(admin_auth.settings, "admin_api_key", "change-me")
    monkeypatch.setattr(admin_auth.settings, "admin_totp_secret", "")
    monkeypatch.setattr(admin_auth.db.settings, "database_path", str(tmp_path / "admin.sqlite3"))
    monkeypatch.setattr(admin_auth.time, "time", lambda: TEST_TIME)


def test_scoped_admin_key_allows_only_assigned_role(monkeypatch, tmp_path):
    _configure(monkeypatch, "a-long-random-admin-secret", ["license:issue"], tmp_path)
    principal = authenticate_admin("a-long-random-admin-secret", "license:issue", _code())
    assert principal.key_id == "operator-a"
    assert principal.roles == frozenset({"license:issue"})
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("a-long-random-admin-secret", "audit:read", _code())
    assert exc.value.status_code == 403


def test_unknown_key_is_rejected(monkeypatch, tmp_path):
    _configure(monkeypatch, "known-secret", ["*"], tmp_path)
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("wrong-secret", "license:issue", _code())
    assert exc.value.status_code == 401


def test_wildcard_role_is_super_admin(monkeypatch, tmp_path):
    _configure(monkeypatch, "root-secret", ["*"], tmp_path)
    principal = authenticate_admin("root-secret", "audit:read", _code())
    assert principal.key_id == "operator-a"


def test_legacy_admin_key_requires_mfa(monkeypatch, tmp_path):
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", "")
    monkeypatch.setattr(admin_auth.settings, "admin_api_key", "legacy-secret")
    monkeypatch.setattr(admin_auth.settings, "admin_totp_secret", SECRET)
    monkeypatch.setattr(admin_auth.db.settings, "database_path", str(tmp_path / "legacy.sqlite3"))
    monkeypatch.setattr(admin_auth.time, "time", lambda: TEST_TIME)
    assert authenticate_admin("legacy-secret", "license:revoke", _code()).key_id == "legacy-admin"


def test_missing_or_invalid_totp_is_rejected(monkeypatch, tmp_path):
    _configure(monkeypatch, "known-secret", ["*"], tmp_path)
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("known-secret", "license:issue", "123456")
    assert exc.value.status_code == 401


def test_totp_accepts_adjacent_time_step_only(monkeypatch):
    monkeypatch.setattr(admin_auth.time, "time", lambda: TEST_TIME)
    assert verify_totp(SECRET, _code())
    stale_code = _totp_code(SECRET, TEST_TIME // 30 - 3)
    assert not verify_totp(SECRET, stale_code)


def test_invalid_admin_key_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", "{bad")
    with pytest.raises(RuntimeError):
        authenticate_admin("secret", "license:issue", "123456")



def test_same_totp_step_cannot_be_reused(monkeypatch, tmp_path):
    _configure(monkeypatch, "one-time-secret", ["*"], tmp_path)
    assert authenticate_admin("one-time-secret", "audit:read", _code()).key_id == "operator-a"
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("one-time-secret", "audit:read", _code())
    assert exc.value.status_code == 401


@pytest.mark.parametrize("roles", [["unknown:permission"], [], ["license:read", "license:read"]])
def test_invalid_admin_roles_fail_closed(monkeypatch, roles):
    config = {
        "operator-a": {
            "sha256": hashlib.sha256(b"known-secret").hexdigest(),
            "roles": roles,
            "totp_secret": SECRET,
        }
    }
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    with pytest.raises(RuntimeError, match="Invalid administrator key configuration"):
        admin_auth._configured_keys()


def test_admin_key_id_rejects_whitespace_and_overlong_values(monkeypatch):
    digest = hashlib.sha256(b"known-secret").hexdigest()
    for key_id in ("bad key", "x" * 65):
        config = {
            key_id: {
                "sha256": digest,
                "roles": ["license:read"],
                "totp_secret": SECRET,
            }
        }
        monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
        with pytest.raises(RuntimeError, match="Invalid administrator key configuration"):
            admin_auth._configured_keys()


@pytest.mark.parametrize("key_id", ["bad key", "bad/key", "bad\\nkey", "x" * 65, "_leading"])
def test_admin_key_id_must_use_safe_identifier_characters(monkeypatch, key_id):
    config = {
        key_id: {
            "sha256": hashlib.sha256(b"known-secret").hexdigest(),
            "roles": ["license:read"],
            "totp_secret": SECRET,
        }
    }
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    with pytest.raises(RuntimeError, match="Invalid administrator key configuration"):
        admin_auth._configured_keys()


def test_duplicate_admin_api_key_digests_are_rejected(monkeypatch):
    digest = hashlib.sha256(b"same-secret").hexdigest()
    config = {
        key_id: {
            "sha256": digest,
            "roles": ["license:read"],
            "totp_secret": SECRET,
        }
        for key_id in ("reader-a", "reader-b")
    }
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    with pytest.raises(RuntimeError, match="Invalid administrator key configuration"):
        admin_auth._configured_keys()


def test_oversized_admin_api_key_is_rejected(monkeypatch, tmp_path):
    _configure(monkeypatch, "valid-secret", ["license:read"], tmp_path)
    with pytest.raises(HTTPException) as exc:
        authenticate_admin("x" * 513, "license:read", _code())
    assert exc.value.status_code == 401


def test_database_admin_credential_authenticates_with_encrypted_totp(monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    from app import db

    encryption_key = Fernet.generate_key().decode("ascii")
    encrypted = Fernet(encryption_key.encode("ascii")).encrypt(SECRET.encode("ascii")).decode("ascii")
    monkeypatch.setattr(admin_auth.settings, "admin_credential_encryption_key", encryption_key)
    monkeypatch.setattr(admin_auth.settings, "database_path", str(tmp_path / "db-admin.sqlite3"))
    monkeypatch.setattr(admin_auth.settings, "database_url", "")
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", "")
    monkeypatch.setattr(admin_auth.time, "time", lambda: TEST_TIME)
    db._initialized_targets.clear()
    api_key = "test-database-admin-value"
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    db.create_admin_credential(
        "db-admin", digest, ["admin:manage"], encrypted, TEST_TIME, "bootstrap"
    )
    principal = authenticate_admin(api_key, "admin:manage", _code())
    assert principal.key_id == "db-admin"
    assert principal.roles == frozenset({"admin:manage"})
