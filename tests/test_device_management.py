from app import db


def test_deactivating_device_releases_seat_and_preserves_binding(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "device-management.sqlite3"))
    db.store_license("lic-seats", "product-x", "customer-x", 100, 10_000, 1)

    ok, reason, first_id = db.activate_device("lic-seats", "installation-device-0001", 200)
    assert ok and reason == "activated"

    ok, reason, deactivated_id = db.deactivate_device(
        "lic-seats", "installation-device-0001", 300
    )
    assert ok and reason == "deactivated"
    assert deactivated_id == first_id
    audit = db.list_audit_events(limit=10)
    event = next(e for e in audit if e["event_type"] == "device.deactivated")
    assert event["license_id"] == "lic-seats"
    assert event["installation_id"] == "installation-device-0001"
    assert db.get_activation_for_lease("lic-seats", "installation-device-0001") is None

    ok, reason, second_id = db.activate_device("lic-seats", "installation-device-0002", 400)
    assert ok and reason == "activated"
    assert second_id != first_id

    ok, reason, activation_id = db.activate_device(
        "lic-seats", "installation-device-0001", 500
    )
    assert not ok and reason == "device_limit_reached"
    assert activation_id is None

    ok, reason, _ = db.deactivate_device(
        "lic-seats", "installation-device-0002", 600
    )
    assert ok and reason == "deactivated"

    ok, reason, reactivated_id = db.activate_device(
        "lic-seats", "installation-device-0001", 700
    )
    assert ok and reason == "already_activated"
    assert reactivated_id == first_id

    devices = db.list_license_devices("lic-seats")
    first = next(d for d in devices if d["installation_id"] == "installation-device-0001")
    second = next(d for d in devices if d["installation_id"] == "installation-device-0002")
    assert first["revoked_at"] is None
    assert first["activated_at"] == 700
    assert second["revoked_at"] == 600


def test_deactivation_is_idempotent_and_unknown_device_is_not_found(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "device-idempotency.sqlite3"))
    db.store_license("lic-idempotent", "product-x", "customer-x", 100, 10_000, 1)
    assert db.deactivate_device("lic-idempotent", "missing-installation-0001", 200) == (
        False, "device_not_found", None
    )
    db.activate_device("lic-idempotent", "known-installation-00001", 201)
    first = db.deactivate_device("lic-idempotent", "known-installation-00001", 202)
    second = db.deactivate_device("lic-idempotent", "known-installation-00001", 203)
    assert first[0:2] == (True, "deactivated")
    assert second[0:2] == (False, "already_deactivated")
    assert second[2] == first[2]
