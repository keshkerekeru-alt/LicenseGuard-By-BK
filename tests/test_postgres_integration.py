import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

psycopg = pytest.importorskip("psycopg")

from psycopg.conninfo import make_conninfo

from app import db
from app.config import settings


@pytest.fixture
def postgres_database(monkeypatch):
    base_dsn = os.getenv("TEST_DATABASE_URL")
    if not base_dsn:
        pytest.skip("TEST_DATABASE_URL is not configured")

    schema = "lg_test_" + uuid.uuid4().hex
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(f'CREATE SCHEMA "{schema}"')

    isolated_dsn = make_conninfo(base_dsn, options=f"-c search_path={schema}")
    monkeypatch.setattr(settings, "database_url", isolated_dsn)
    db.initialize_database()
    try:
        yield
    finally:
        with psycopg.connect(base_dsn, autocommit=True) as admin:
            admin.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')


def test_postgres_concurrent_activations_respect_device_limit(postgres_database):
    db.store_license("pg-seat-license", "product", "customer", 100, 10_000, 1)
    barrier = Barrier(2)

    def activate(installation_id):
        barrier.wait(timeout=5)
        return db.activate_device("pg-seat-license", installation_id, 200)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(activate, ["pg-installation-a", "pg-installation-b"]))

    assert sum(1 for ok, _, _ in results if ok) == 1
    assert sum(1 for ok, reason, _ in results if reason == "device_limit_reached") == 1


def test_postgres_totp_replay_and_append_only_audit(postgres_database):
    assert db.consume_admin_totp_counter("admin-1", 123456)
    assert not db.consume_admin_totp_counter("admin-1", 123456)
    assert db.consume_admin_totp_counter("admin-1", 123457)

    db.record_audit_event("test.event", "success", 300, license_id="pg-license")
    events = db.list_audit_events(limit=10)
    assert events[0]["event_type"] == "test.event"

    with db._connection() as connection:
        with pytest.raises(psycopg.errors.RaiseException):
            connection.execute("UPDATE audit_events SET outcome = 'tampered'")



def test_postgres_kms_vault_persists_wrapped_keys(postgres_database):
    import base64

    from app.kms import LicenseGuardKMS

    manager = LicenseGuardKMS(base64.b64encode(b"p" * 32).decode("ascii"))
    key_id = manager.create_symmetric_key()
    try:
        record = db.kms_get_key(key_id)
        assert record is not None
        assert record["key_type"] == "AES-256-GCM"
        assert record["status"] == "active"
        with db._connection() as connection:
            rls = connection.execute(
                """SELECT relrowsecurity FROM pg_class
                   WHERE oid = 'private.licenseguard_kms_keys'::regclass"""
            ).fetchone()
        assert rls["relrowsecurity"] is True
        assert manager.decrypt(key_id, manager.encrypt(key_id, b"postgres kms test")) == b"postgres kms test"
    finally:
        with db._connection() as connection:
            connection.execute(
                "DELETE FROM private.licenseguard_kms_keys WHERE key_id = ?",
                (key_id,),
            )
