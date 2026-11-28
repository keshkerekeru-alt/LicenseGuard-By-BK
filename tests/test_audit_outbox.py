from app import db


def _database(monkeypatch, tmp_path):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "audit-outbox.sqlite3"))
    monkeypatch.setattr(db.settings, "database_url", "")
    db._initialized_targets.clear()


def test_audit_insert_is_transactionally_enqueued(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.record_audit_event("license.issued", "success", 100, license_id="lic-1")
    claimed = db.claim_audit_deliveries(100, limit=10)
    assert len(claimed) == 1
    assert claimed[0]["event_type"] == "license.issued"
    assert claimed[0]["license_id"] == "lic-1"
    assert claimed[0]["attempts"] == 1


def test_audit_delivery_success_removes_event_from_pending(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.record_audit_event("license.revoked", "success", 100, license_id="lic-2")
    event = db.claim_audit_deliveries(100)[0]
    assert db.mark_audit_delivery_succeeded(event["event_id"], 101)
    assert db.claim_audit_deliveries(1000) == []
    assert db.audit_delivery_status() == {
        "pending": 0, "dead_lettered": 0, "delivered": 1
    }


def test_audit_delivery_retry_uses_backoff_and_dead_letters(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.record_audit_event("activation.failed", "rejected", 100)
    first = db.claim_audit_deliveries(100)[0]
    assert db.mark_audit_delivery_failed(first["event_id"], first["attempts"], 100, "network down", max_attempts=2)
    assert db.claim_audit_deliveries(101) == []
    second = db.claim_audit_deliveries(102)[0]
    assert second["attempts"] == 2
    assert db.mark_audit_delivery_failed(second["event_id"], second["attempts"], 102, "still down", max_attempts=2)
    assert db.claim_audit_deliveries(10000) == []
    assert db.audit_delivery_status() == {
        "pending": 0, "dead_lettered": 1, "delivered": 0
    }


def test_audit_delivery_claim_lease_prevents_parallel_claim(monkeypatch, tmp_path):
    _database(monkeypatch, tmp_path)
    db.record_audit_event("device.deactivated", "success", 100)
    assert len(db.claim_audit_deliveries(100, lease_seconds=30)) == 1
    assert db.claim_audit_deliveries(110) == []
    assert len(db.claim_audit_deliveries(130)) == 1
