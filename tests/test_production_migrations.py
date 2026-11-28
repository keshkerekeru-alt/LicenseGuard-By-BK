from contextlib import contextmanager

import pytest

from app import db
from app.config import settings


class _Result:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class _ReadOnlySchemaConnection:
    def __init__(self, *, migration_version=5, kms_exists=True):
        self.statements = []
        self.migration_version = migration_version
        self.kms_exists = kms_exists

    def execute(self, sql, params=()):
        self.statements.append(sql)
        if "MAX(version)" in sql:
            return _Result({"version": self.migration_version})
        if "to_regclass('private.licenseguard_kms_keys')" in sql:
            return _Result({"object_name": "private.licenseguard_kms_keys" if self.kms_exists else None})
        if "to_regclass" in sql:
            return _Result({"object_name": "public.test_table"})
        raise AssertionError(f"Unexpected production runtime SQL: {sql}")


@pytest.fixture
def production_postgres(monkeypatch):
    connection = _ReadOnlySchemaConnection()
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "database_url", "postgresql://runtime.invalid/db")
    monkeypatch.setattr(db, "_backend", lambda: "postgres")
    monkeypatch.setattr(db, "_target_key", lambda: "production-migration-test")
    db._initialized_targets.discard("production-migration-test")
    db._kms_initialized_targets.discard("production-migration-test")

    @contextmanager
    def fake_connection():
        yield connection

    monkeypatch.setattr(db, "_connection", fake_connection)
    yield connection
    db._initialized_targets.discard("production-migration-test")
    db._kms_initialized_targets.discard("production-migration-test")


def test_production_database_initialization_is_read_only(production_postgres):
    db.initialize_database()

    assert production_postgres.statements
    assert all(
        not statement.lstrip().upper().startswith(
            ("CREATE ", "ALTER ", "DROP ", "INSERT ", "UPDATE ", "DELETE ", "GRANT ", "REVOKE ")
        )
        for statement in production_postgres.statements
    )


def test_production_database_fails_when_migrations_are_missing(production_postgres):
    production_postgres.migration_version = 4

    with pytest.raises(RuntimeError, match="database_schema_not_migrated"):
        db.initialize_database()


def test_production_kms_initialization_only_checks_table(production_postgres):
    db.initialize_kms_schema()

    assert any("to_regclass('private.licenseguard_kms_keys')" in s for s in production_postgres.statements)
    assert all("CREATE " not in s.upper() and "GRANT " not in s.upper() for s in production_postgres.statements)


def test_production_kms_initialization_fails_when_table_is_missing(production_postgres):
    production_postgres.kms_exists = False

    with pytest.raises(RuntimeError, match="kms_schema_not_migrated"):
        db.initialize_kms_schema()
