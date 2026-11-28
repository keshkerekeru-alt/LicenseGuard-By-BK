import hashlib
import json

import pytest

from app import db


def _database(monkeypatch, tmp_path):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "admin-registry.sqlite3"))
    monkeypatch.setattr(db.settings, "database_url", "")
    db._initialized_targets.clear()


def test_admin_registry_create_list_update_and_revoke(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    digest = hashlib.sha256(b"generated-api-key").hexdigest()
    db.create_admin_credential(
        "root-a", digest, ["admin:manage"], "encrypted-totp-placeholder", 100, "bootstrap"
    )
    listed = db.list_admin_credentials()
    assert listed == [{
        "key_id": "root-a",
        "roles_json": '["admin:manage"]',
        "created_at": 100,
        "created_by": "bootstrap",
        "updated_at": 100,
        "revoked_at": None,
        "roles": ["admin:manage"],
    }]
    assert db.get_admin_credential_by_digest(digest)["key_id"] == "root-a"

    assert db.create_admin_credential(
        "reader-a", hashlib.sha256(b"reader-key").hexdigest(),
        ["license:read"], "encrypted-reader-totp", 101, "root-a"
    ) is None
    assert db.update_admin_credential_roles(
        "reader-a", ["audit:read"], 102, "root-a"
    ) == (True, "updated")
    assert db.revoke_admin_credential("reader-a", 103, "root-a") == (True, "revoked")
    assert db.get_admin_credential_by_digest(hashlib.sha256(b"reader-key").hexdigest())["revoked_at"] == 103

    events = db.list_audit_events(20)
    event_types = {event["event_type"] for event in events}
    assert {
        "admin_credential.created",
        "admin_credential.roles_updated",
        "admin_credential.revoked",
    } <= event_types


def test_registry_prevents_removing_last_admin_manage_credential(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.create_admin_credential(
        "only-admin", hashlib.sha256(b"only-key").hexdigest(),
        ["admin:manage"], "encrypted-totp", 100, "bootstrap"
    )
    assert db.revoke_admin_credential("only-admin", 101, "only-admin") == (
        False, "last_admin"
    )
    assert db.update_admin_credential_roles(
        "only-admin", ["license:read"], 102, "only-admin"
    ) == (False, "last_admin")
    assert db.list_admin_credentials()[0]["revoked_at"] is None


def test_registry_allows_admin_rotation_before_revoking_old_key(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.create_admin_credential(
        "old-admin", hashlib.sha256(b"old-key").hexdigest(),
        ["admin:manage"], "encrypted-old", 100, "bootstrap"
    )
    db.create_admin_credential(
        "new-admin", hashlib.sha256(b"new-key").hexdigest(),
        ["admin:manage"], "encrypted-new", 101, "old-admin"
    )
    assert db.revoke_admin_credential("old-admin", 102, "new-admin") == (
        True, "revoked"
    )


def test_registry_prevents_removing_last_wildcard_admin(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.create_admin_credential(
        "wildcard-admin", hashlib.sha256(b"wildcard-key").hexdigest(),
        ["*"], "encrypted-totp", 100, "bootstrap"
    )
    assert db.update_admin_credential_roles(
        "wildcard-admin", ["license:read"], 101, "wildcard-admin"
    ) == (False, "last_admin")
    assert db.revoke_admin_credential(
        "wildcard-admin", 102, "wildcard-admin"
    ) == (False, "last_admin")
