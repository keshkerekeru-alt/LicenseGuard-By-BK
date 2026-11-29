import base64
import os
import uuid

import psycopg
import pytest
from psycopg.conninfo import make_conninfo
from psycopg import sql

from app import db
from app.config import settings


@pytest.fixture
def restricted_runtime(monkeypatch):
    base_dsn = os.getenv("TEST_DATABASE_URL")
    if not base_dsn:
        pytest.skip("TEST_DATABASE_URL is not configured")

    suffix = uuid.uuid4().hex[:12]
    schema = "lg_runtime_" + suffix
    role = "lg_runtime_" + suffix
    password = uuid.uuid4().hex + uuid.uuid4().hex
    runtime_dsn = make_conninfo(base_dsn, user=role, password=password)
    kms_key_ids = []

    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))

    owner_dsn = make_conninfo(base_dsn, options=f"-c search_path={schema}")
    monkeypatch.setattr(settings, "database_url", owner_dsn)
    monkeypatch.setattr(settings, "environment", "development")
    db._initialized_targets.discard(owner_dsn)
    db._kms_initialized_targets.discard(owner_dsn)
    db.initialize_database(force_migrate=True)
    db.initialize_kms_schema(force_migrate=True)

    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(
            sql.SQL(
                "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS"
            ).format(sql.Identifier(role), sql.Literal(password))
        )

    from app.db_role import provision_runtime_role

    with psycopg.connect(base_dsn) as admin:
        provision_runtime_role(admin, role, app_schema=schema)

    monkeypatch.setattr(settings, "database_url", runtime_dsn)
    monkeypatch.setattr(settings, "environment", "production")
    db._initialized_targets.discard(runtime_dsn)
    db._kms_initialized_targets.discard(runtime_dsn)

    try:
        yield {
            "dsn": runtime_dsn,
            "schema": schema,
            "role": role,
            "kms_key_ids": kms_key_ids,
        }
    finally:
        db._initialized_targets.discard(runtime_dsn)
        db._kms_initialized_targets.discard(runtime_dsn)
        with psycopg.connect(base_dsn, autocommit=True) as admin:
            for key_id in kms_key_ids:
                admin.execute(
                    "DELETE FROM private.licenseguard_kms_keys WHERE key_id = %s",
                    (key_id,),
                )
            admin.execute(
                sql.SQL("DROP POLICY IF EXISTS {} ON private.licenseguard_kms_keys").format(
                    sql.Identifier("licenseguard_runtime_kms_access")
                )
            )
            admin.execute(
                sql.SQL("REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM {}").format(
                    sql.Identifier(role)
                )
            )
            admin.execute(
                sql.SQL("DROP POLICY IF EXISTS {} ON private.licenseguard_rate_limits").format(
                    sql.Identifier("licenseguard_runtime_rate_limits_access")
                )
            )
            admin.execute(
                sql.SQL("REVOKE ALL ON TABLE private.licenseguard_rate_limits FROM {}").format(
                    sql.Identifier(role)
                )
            )
            admin.execute(
                sql.SQL("REVOKE ALL ON SCHEMA private FROM {}").format(sql.Identifier(role))
            )
            admin.execute(
                sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(
                    sql.Identifier(admin.info.dbname), sql.Identifier(role)
                )
            )
            admin.execute(
                sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema))
            )
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))


def test_application_database_access_works_with_nobypassrls_runtime_role(restricted_runtime):
    from app.kms import LicenseGuardKMS

    # Runtime verification must be read-only and must work through the actual login.
    db.initialize_database()
    with psycopg.connect(restricted_runtime["dsn"], autocommit=True) as runtime:
        role_state = runtime.execute(
            "SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user"
        ).fetchone()
        assert role_state == (False, False)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            runtime.execute(
                sql.SQL("CREATE TABLE {}.runtime_ddl_must_fail(id integer)").format(
                    sql.Identifier(restricted_runtime["schema"])
                )
            )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            runtime.execute(
                sql.SQL("DELETE FROM {}.licenses").format(
                    sql.Identifier(restricted_runtime["schema"])
                )
            )
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            runtime.execute(
                sql.SQL("UPDATE {}.audit_events SET outcome = 'tampered'").format(
                    sql.Identifier(restricted_runtime["schema"])
                )
            )

    db.store_license("runtime-license", "runtime-product", "runtime-subject", 100, 10000, 2)
    assert db.get_license_status("runtime-license")["subject"] == "runtime-subject"
    created, reason = db.create_activation_challenge(
        "runtime-license", "runtime-installation-0001", "runtime-challenge",
        "runtime-nonce", 200,
    )
    assert created and reason == "created"
    assert db.get_activation_challenge("runtime-challenge")["nonce"] == "runtime-nonce"
    bound, reason, activation_id = db.bind_device(
        "runtime-license", "runtime-installation-0001", "public-key",
        "runtime-challenge", 201,
    )
    assert bound and reason == "activated_and_bound" and activation_id
    assert db.get_activation_for_lease("runtime-license", "runtime-installation-0001")
    assert db.list_license_devices("runtime-license")
    licenses, _ = db.list_licenses()
    assert any(item["license_id"] == "runtime-license" for item in licenses)

    assert db.set_license_suspension(
        "runtime-license", True, 300, "runtime-admin", "test suspension"
    ) == (True, "suspended")
    assert db.set_license_suspension(
        "runtime-license", False, 301, "runtime-admin"
    ) == (True, "reactivated")
    assert db.deactivate_device(
        "runtime-license", "runtime-installation-0001", 302, "runtime-admin"
    )[0]
    assert db.revoke_license("runtime-license", 303)

    assert db.consume_admin_totp_counter("runtime-admin", 123456)
    assert not db.consume_admin_totp_counter("runtime-admin", 123456)
    db.create_admin_credential(
        "runtime-admin-key", "a" * 64, ["license:read"],
        "encrypted-totp-secret", 400, "bootstrap",
    )
    assert db.get_admin_credential_by_digest("a" * 64)
    assert db.list_admin_credentials()
    assert db.update_admin_credential_roles(
        "runtime-admin-key", ["license:read", "license:suspend"], 401, "bootstrap"
    ) == (True, "updated")
    assert db.revoke_admin_credential("runtime-admin-key", 402, "bootstrap") == (True, "revoked")

    db.record_audit_event("runtime.test", "success", 500, license_id="runtime-license")
    events = db.list_audit_events(limit=20)
    assert any(event["event_type"] == "runtime.test" for event in events)
    high_water = db.max_audit_event_id()
    assert db.list_audit_events_after(0, high_water)
    claimed = db.claim_audit_deliveries(10000)
    assert claimed
    assert all(db.mark_audit_delivery_succeeded(item["event_id"], 10001) for item in claimed)
    db.record_audit_event("runtime.retry", "success", 11000)
    retry = db.claim_audit_deliveries(11000)
    assert retry
    assert db.mark_audit_delivery_failed(
        retry[0]["event_id"], retry[0]["attempts"], 11001, "transient test failure"
    )
    assert db.audit_delivery_status()["pending"] >= 0

    manager = LicenseGuardKMS(base64.b64encode(b"r" * 32).decode("ascii"))
    key_id = manager.create_symmetric_key()
    restricted_runtime["kms_key_ids"].append(key_id)
    envelope = manager.encrypt(key_id, b"runtime role KMS check")
    assert manager.decrypt(key_id, envelope) == b"runtime role KMS check"
    assert any(item["key_id"] == key_id for item in manager.list_keys())
    assert manager.set_key_status(key_id, "verify_only")
    assert manager.decrypt(key_id, envelope) == b"runtime role KMS check"

    signing_key_id, public_pem = manager.create_signing_key()
    restricted_runtime["kms_key_ids"].append(signing_key_id)
    signer = manager.get_signer(signing_key_id)
    message = b"LicenseGuard runtime-role signing verification"
    signature = signer.sign(message)
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    load_pem_public_key(public_pem.encode("ascii")).verify(signature, message)
    assert manager.set_key_status(signing_key_id, "verify_only")
    from app.kms import KmsError
    with pytest.raises(KmsError, match="Active Ed25519 signing key not found"):
        manager.get_signer(signing_key_id)


def test_runtime_role_provisioner_rejects_bypassrls_login():
    from app.db_role import provision_runtime_role

    base_dsn = os.getenv("TEST_DATABASE_URL")
    if not base_dsn:
        pytest.skip("TEST_DATABASE_URL is not configured")
    role = "lg_unsafe_" + uuid.uuid4().hex[:12]
    password = uuid.uuid4().hex
    with psycopg.connect(base_dsn, autocommit=True) as admin:
        admin.execute(
            sql.SQL("CREATE ROLE {} LOGIN PASSWORD {} BYPASSRLS").format(
                sql.Identifier(role), sql.Literal(password)
            )
        )
    try:
        with psycopg.connect(base_dsn) as admin:
            with pytest.raises(RuntimeError, match="runtime_role_has_unsafe_attributes"):
                provision_runtime_role(admin, role, app_schema="public")
    finally:
        with psycopg.connect(base_dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("DROP ROLE {}").format(sql.Identifier(role)))
