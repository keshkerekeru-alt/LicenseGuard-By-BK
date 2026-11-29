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
    def __init__(self, *, migration_version=6, kms_exists=True):
        self.statements = []
        self.migration_version = migration_version
        self.kms_exists = kms_exists
        self.policy_exists = True
        self.excess_table_privileges = set()
        self.excess_kms_privileges = set()
        self.trigger_count = 3
        self.function_count = 2
        self.search_path_schemas = ["public"]
        self.current_schema = "public"
        self.role_values = {
            "rolcanlogin": True, "rolinherit": False, "rolsuper": False,
            "rolcreatedb": False, "rolcreaterole": False,
            "rolreplication": False, "rolbypassrls": False,
        }

    def execute(self, query, params=()):
        self.statements.append(query)
        if "MAX(version)" in query:
            return _Result({"version": self.migration_version})
        if "rolcanlogin" in query:
            return _Result(self.role_values)
        if "pg_auth_members" in query:
            return _Result({"has_memberships": False})
        if "has_schema_privilege" in query and "has_ddl_privileges" in query:
            return _Result({"has_ddl_privileges": False})
        if "relrowsecurity" in query and "private.licenseguard_kms_keys" in query:
            if not self.kms_exists:
                return _Result(None)
            return _Result({"relrowsecurity": True, "owned_by_runtime": False})
        if "n.nspname = 'private'" in query and "licenseguard_rate_limits" in query:
            return _Result({"relrowsecurity": True, "owned_by_runtime": False})
        if "relrowsecurity" in query and "to_regclass(?)" in query:
            return _Result({
                "nspname": "public", "relname": params[0],
                "relrowsecurity": True, "owned_by_runtime": False,
            })
        if "has_table_privilege" in query:
            if "private.licenseguard_kms_keys" in query:
                privilege = params[0]
                granted = privilege in {"SELECT", "INSERT", "UPDATE"} or privilege in self.excess_kms_privileges
            elif "private.licenseguard_rate_limits" in query:
                privilege = params[0]
                granted = privilege in {"SELECT", "INSERT", "UPDATE", "DELETE"}
            else:
                table, privilege = params
                allowed = {
                    "schema_migrations": {"SELECT"},
                    "audit_events": {"SELECT", "INSERT"},
                    "licenses": {"SELECT", "INSERT", "UPDATE"},
                    "activations": {"SELECT", "INSERT", "UPDATE"},
                    "activation_challenges": {"SELECT", "INSERT", "UPDATE"},
                    "admin_totp_uses": {"SELECT", "INSERT", "UPDATE"},
                    "admin_credentials": {"SELECT", "INSERT", "UPDATE"},
                    "audit_outbox": {"SELECT", "INSERT", "UPDATE"},
                }
                granted = privilege in allowed[table] or (table, privilege) in self.excess_table_privileges
            return _Result({"granted": granted})
        if "pg_policies" in query:
            return _Result({"policy_exists": self.policy_exists})
        if "current_schema()" in query:
            return _Result({
                "current_schema": self.current_schema,
                "schemas": self.search_path_schemas,
            })
        if "owns_application_objects" in query:
            return _Result({"owns_application_objects": False})
        if "audit_events" in query and "SELECT n.nspname" in query:
            return _Result({"nspname": "public"})
        if "trigger_count" in query:
            return _Result({"trigger_count": self.trigger_count})
        if "function_count" in query:
            return _Result({"function_count": self.function_count})
        if "to_regclass('private.licenseguard_kms_keys')" in query:
            return _Result({"object_name": "private.licenseguard_kms_keys" if self.kms_exists else None})
        if "to_regclass" in query:
            return _Result({"object_name": "public.test_table"})
        raise AssertionError(f"Unexpected production runtime SQL: {query}")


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


def test_production_database_rejects_bypassrls_runtime_role(production_postgres):
    production_postgres.role_values["rolbypassrls"] = True

    with pytest.raises(RuntimeError, match="database_runtime_role_unsafe"):
        db.initialize_database()


def test_production_database_rejects_missing_runtime_rls_policy(production_postgres):
    production_postgres.policy_exists = False

    with pytest.raises(RuntimeError, match="database_runtime_rls_policy_missing"):
        db.initialize_database()


def test_production_database_rejects_unhardened_audit_functions(production_postgres):
    production_postgres.function_count = 1

    with pytest.raises(RuntimeError, match="database_audit_functions_unsafe"):
        db.initialize_database()


def test_production_mode_refuses_sqlite_database(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.setattr(db, "_backend", lambda: "sqlite")

    def unexpected_connection():
        raise AssertionError("Production must reject SQLite before opening a connection")

    monkeypatch.setattr(db, "_connection", unexpected_connection)
    with pytest.raises(RuntimeError, match="production_requires_postgresql"):
        db.initialize_database()


def test_production_database_rejects_untrusted_search_path(production_postgres):
    production_postgres.search_path_schemas = ["public", "attacker_schema"]

    with pytest.raises(RuntimeError, match="database_runtime_search_path_unsafe"):
        db.initialize_database()



def test_production_database_rejects_excessive_delete_privilege(production_postgres):
    production_postgres.excess_table_privileges.add(("licenses", "DELETE"))

    with pytest.raises(RuntimeError, match="database_runtime_table_privileges_excessive"):
        db.initialize_database()


def test_production_kms_rejects_excessive_delete_privilege(production_postgres):
    production_postgres.excess_kms_privileges.add("DELETE")

    with pytest.raises(RuntimeError, match="kms_runtime_privileges_excessive"):
        db.initialize_kms_schema()
