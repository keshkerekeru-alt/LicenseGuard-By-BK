import sqlite3

from app import db


def test_activation_is_idempotent_and_enforces_device_limit(tmp_path, monkeypatch):
    database = tmp_path / "test.sqlite3"
    monkeypatch.setattr(db.settings, "database_path", str(database))
    db.store_license("lic-1", "product-a", "customer-1", 100, 1000, 1)

    ok, reason, first_id = db.activate_device("lic-1", "install-a", 200)
    assert ok and reason == "activated" and first_id

    ok, reason, second_id = db.activate_device("lic-1", "install-a", 201)
    assert ok and reason == "already_activated" and second_id == first_id

    ok, reason, activation_id = db.activate_device("lic-1", "install-b", 202)
    assert not ok and reason == "device_limit_reached"
    assert activation_id is None


def test_revoked_license_cannot_activate(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "test.sqlite3"))
    db.store_license("lic-2", "product-a", "customer-2", 100, 1000, 2)
    assert db.revoke_license("lic-2", 150)

    ok, reason, activation_id = db.activate_device("lic-2", "install-a", 200)
    assert not ok and reason == "revoked"
    assert activation_id is None
