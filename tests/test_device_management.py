from app import db


def test_deactivating_device_releases_seat_and_preserves_binding(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "device-management.sqlite3"))
    db.store_license("lic-seats", "product-x", "customer-x", 100, 4_000_000_000, 1)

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
    db.store_license("lic-idempotent", "product-x", "customer-x", 100, 4_000_000_000, 1)
    assert db.deactivate_device("lic-idempotent", "missing-installation-0001", 200) == (
        False, "device_not_found", None
    )
    db.activate_device("lic-idempotent", "known-installation-00001", 201)
    first = db.deactivate_device("lic-idempotent", "known-installation-00001", 202)
    second = db.deactivate_device("lic-idempotent", "known-installation-00001", 203)
    assert first[0:2] == (True, "deactivated")
    assert second[0:2] == (False, "already_deactivated")
    assert second[2] == first[2]


def test_license_suspension_is_atomic_and_blocks_activation_and_offline_leases(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "license-lifecycle.sqlite3"))
    db.store_license("lic-lifecycle", "product-x", "customer-x", 100, 4_000_000_000, 2)
    ok, reason, _ = db.activate_device("lic-lifecycle", "installation-lifecycle-0001", 200)
    assert ok and reason == "activated"

    assert db.set_license_suspension(
        "lic-lifecycle", True, 300, "admin-suspend", "payment review"
    ) == (True, "suspended")
    record = db.get_license_status("lic-lifecycle")
    assert record["suspended_at"] == 300
    assert record["suspension_reason"] == "payment review"
    assert db.create_activation_challenge(
        "lic-lifecycle", "installation-lifecycle-0002", "challenge-lifecycle",
        "nonce", 400
    ) == (False, "suspended")
    assert db.get_activation_for_lease(
        "lic-lifecycle", "installation-lifecycle-0001"
    ) is None

    events = db.list_audit_events(limit=10)
    event = next(e for e in events if e["event_type"] == "license.suspended")
    assert event["license_id"] == "lic-lifecycle"
    assert event["details"] == {"admin_id": "admin-suspend", "reason": "payment review"}

    assert db.set_license_suspension(
        "lic-lifecycle", False, 500, "admin-reactivate"
    ) == (True, "reactivated")
    record = db.get_license_status("lic-lifecycle")
    assert record["suspended_at"] is None
    assert record["suspension_reason"] is None
    assert db.create_activation_challenge(
        "lic-lifecycle", "installation-lifecycle-0002", "challenge-lifecycle-2",
        "nonce", 600
    ) == (True, "created")
    assert [e["event_type"] for e in db.list_audit_events(limit=10)].count(
        "license.reactivated"
    ) == 1


def test_license_lifecycle_rejects_invalid_transitions_and_lists_with_cursor(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "license-list.sqlite3"))
    db.store_license("lic-list-a", "product-a", "customer-a", 100, 4_000_000_000, 1)
    db.store_license("lic-list-b", "product-b", "customer-b", 200, 4_000_000_000, 2)
    db.store_license("lic-list-c", "product-c", "customer-c", 300, 4_000_000_000, 3)

    assert db.set_license_suspension("missing-license", True, 400, "admin") == (
        False, "license_not_found"
    )
    assert db.set_license_suspension("lic-list-a", False, 400, "admin") == (
        False, "not_suspended"
    )
    assert db.set_license_suspension("lic-list-a", True, 401, "admin") == (
        True, "suspended"
    )
    assert db.set_license_suspension("lic-list-a", True, 402, "admin") == (
        False, "already_suspended"
    )
    assert db.revoke_license("lic-list-a", 403)
    assert db.set_license_suspension("lic-list-a", False, 404, "admin") == (
        False, "revoked"
    )

    first, cursor = db.list_licenses(limit=2)
    assert [row["license_id"] for row in first] == ["lic-list-c", "lic-list-b"]
    assert cursor == {"before_issued_at": 200, "before_license_id": "lic-list-b"}
    second, next_cursor = db.list_licenses(
        limit=2, before_issued_at=cursor["before_issued_at"],
        before_license_id=cursor["before_license_id"]
    )
    assert [row["license_id"] for row in second] == ["lic-list-a"]
    assert next_cursor is None
    filtered, _ = db.list_licenses(limit=10, query="product-b")
    assert [row["license_id"] for row in filtered] == ["lic-list-b"]
    assert first[0]["status"] == "active"
