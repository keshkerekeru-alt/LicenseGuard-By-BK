import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path

from .config import settings

_initialized_targets = set()
_initialize_lock = threading.Lock()
_kms_initialized_targets = set()


class _ConnectionAdapter:
    """Small DB-API adapter keeping qmark SQL compatible across SQLite and psycopg 3."""

    def __init__(self, raw, backend: str):
        self.raw = raw
        self.backend = backend

    def execute(self, sql, params=()):
        if self.backend == "postgres":
            sql = sql.replace("?", "%s")
        return self.raw.execute(sql, params)

    def executescript(self, sql):
        if self.backend != "sqlite":
            raise RuntimeError("executescript is only supported by the SQLite adapter")
        return self.raw.executescript(sql)

    def commit(self):
        self.raw.commit()

    def rollback(self):
        self.raw.rollback()

    def close(self):
        self.raw.close()


def _backend() -> str:
    return "postgres" if settings.database_url.strip() else "sqlite"


def _target_key() -> str:
    return settings.database_url.strip() or str(Path(settings.database_path).resolve())


@contextmanager
def _connection():
    connection = _connect()
    try:
        yield connection
    finally:
        connection.close()


def _connect():
    if _backend() == "postgres":
        try:
            import psycopg
            from psycopg.rows import dict_row
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL support requires psycopg; install the project dependencies"
            ) from exc
        raw = psycopg.connect(
            settings.database_url.strip(),
            autocommit=True,
            row_factory=dict_row,
            connect_timeout=10,
            # Supabase's shared transaction pooler (port 6543) does not
            # support protocol-level prepared statements.
            prepare_threshold=None,
        )
        return _ConnectionAdapter(raw, "postgres")

    path = Path(settings.database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    raw.row_factory = sqlite3.Row
    raw.execute("PRAGMA foreign_keys = ON")
    raw.execute("PRAGMA journal_mode = WAL")
    return _ConnectionAdapter(raw, "sqlite")


def _initialize_sqlite(connection):
    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS licenses (
            license_id TEXT PRIMARY KEY,
            product_id TEXT NOT NULL,
            subject TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            max_devices INTEGER NOT NULL CHECK (max_devices > 0),
            revoked_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS activations (
            activation_id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL REFERENCES licenses(license_id),
            installation_id TEXT NOT NULL,
            public_key TEXT,
            activated_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            UNIQUE (license_id, installation_id)
        );
        CREATE TABLE IF NOT EXISTS activation_challenges (
            challenge_id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL REFERENCES licenses(license_id),
            installation_id TEXT NOT NULL,
            nonce TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            consumed_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_activations_license
            ON activations(license_id);
        CREATE INDEX IF NOT EXISTS idx_challenges_expiry
            ON activation_challenges(expires_at);
        CREATE TABLE IF NOT EXISTS admin_totp_uses (
            admin_id TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS admin_credentials (
            key_id TEXT PRIMARY KEY,
            api_key_sha256 TEXT NOT NULL UNIQUE,
            roles_json TEXT NOT NULL,
            totp_secret_ciphertext TEXT NOT NULL,
            created_at INTEGER NOT NULL,
            created_by TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            revoked_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS audit_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            license_id TEXT,
            installation_id TEXT,
            outcome TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS audit_outbox (
            event_id INTEGER PRIMARY KEY REFERENCES audit_events(event_id),
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at INTEGER NOT NULL DEFAULT 0,
            claimed_until INTEGER,
            delivered_at INTEGER,
            dead_lettered_at INTEGER,
            last_error TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_outbox_pending
            ON audit_outbox(delivered_at, dead_lettered_at, next_attempt_at, claimed_until);
        CREATE TRIGGER IF NOT EXISTS audit_events_enqueue_delivery
            AFTER INSERT ON audit_events
            BEGIN
                INSERT INTO audit_outbox(event_id, next_attempt_at)
                VALUES (NEW.event_id, NEW.occurred_at);
            END;
        INSERT OR IGNORE INTO audit_outbox(event_id, next_attempt_at)
            SELECT event_id, occurred_at FROM audit_events;
        CREATE INDEX IF NOT EXISTS idx_audit_events_time
            ON audit_events(occurred_at DESC, event_id DESC);
        CREATE TRIGGER IF NOT EXISTS audit_events_no_update
            BEFORE UPDATE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END;
        CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
            BEFORE DELETE ON audit_events
            BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END;
        """
    )
    license_columns = {row["name"] for row in connection.execute("PRAGMA table_info(licenses)")}
    if "suspended_at" not in license_columns:
        connection.execute("ALTER TABLE licenses ADD COLUMN suspended_at INTEGER")
    if "suspension_reason" not in license_columns:
        connection.execute("ALTER TABLE licenses ADD COLUMN suspension_reason TEXT")
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(activations)")}
    if "public_key" not in columns:
        connection.execute("ALTER TABLE activations ADD COLUMN public_key TEXT")
    if "revoked_at" not in columns:
        connection.execute("ALTER TABLE activations ADD COLUMN revoked_at INTEGER")
    connection.execute(
        "CREATE INDEX IF NOT EXISTS idx_activations_license_status ON activations(license_id, revoked_at)"
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (1,),
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (2,),
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (3,),
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (4,),
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (5,),
    )
    connection.execute(
        "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, strftime('%s','now'))",
        (6,),
    )


def _initialize_postgres(connection):
    statements = [
        """CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY, applied_at BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS licenses (
            license_id TEXT PRIMARY KEY, product_id TEXT NOT NULL, subject TEXT NOT NULL,
            issued_at BIGINT NOT NULL, expires_at BIGINT NOT NULL,
            max_devices INTEGER NOT NULL CHECK (max_devices > 0), revoked_at BIGINT
        )""",
        """CREATE TABLE IF NOT EXISTS activations (
            activation_id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL REFERENCES licenses(license_id),
            installation_id TEXT NOT NULL, public_key TEXT,
            activated_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL,
            UNIQUE (license_id, installation_id)
        )""",
        """CREATE TABLE IF NOT EXISTS activation_challenges (
            challenge_id TEXT PRIMARY KEY,
            license_id TEXT NOT NULL REFERENCES licenses(license_id),
            installation_id TEXT NOT NULL, nonce TEXT NOT NULL,
            expires_at BIGINT NOT NULL, consumed_at BIGINT
        )""",
        """CREATE TABLE IF NOT EXISTS admin_totp_uses (
            admin_id TEXT PRIMARY KEY, last_counter BIGINT NOT NULL
        )""",
        """CREATE TABLE IF NOT EXISTS admin_credentials (
            key_id TEXT PRIMARY KEY,
            api_key_sha256 TEXT NOT NULL UNIQUE,
            roles_json TEXT NOT NULL,
            totp_secret_ciphertext TEXT NOT NULL,
            created_at BIGINT NOT NULL,
            created_by TEXT NOT NULL,
            updated_at BIGINT NOT NULL,
            revoked_at BIGINT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_admin_credentials_active ON admin_credentials(revoked_at)",
        """CREATE TABLE IF NOT EXISTS audit_events (
            event_id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
            occurred_at BIGINT NOT NULL, event_type TEXT NOT NULL,
            license_id TEXT, installation_id TEXT, outcome TEXT NOT NULL,
            details_json TEXT NOT NULL DEFAULT '{}'
        )""",
        """CREATE TABLE IF NOT EXISTS audit_outbox (
            event_id BIGINT PRIMARY KEY REFERENCES audit_events(event_id),
            attempts INTEGER NOT NULL DEFAULT 0,
            next_attempt_at BIGINT NOT NULL DEFAULT 0,
            claimed_until BIGINT,
            delivered_at BIGINT,
            dead_lettered_at BIGINT,
            last_error TEXT
        )""",
        "CREATE INDEX IF NOT EXISTS idx_audit_outbox_pending ON audit_outbox(delivered_at, dead_lettered_at, next_attempt_at, claimed_until)",
        "CREATE INDEX IF NOT EXISTS idx_activations_license ON activations(license_id)",
        "CREATE INDEX IF NOT EXISTS idx_challenges_expiry ON activation_challenges(expires_at)",
        "CREATE INDEX IF NOT EXISTS idx_audit_events_time ON audit_events(occurred_at DESC, event_id DESC)",
        "ALTER TABLE activations ADD COLUMN IF NOT EXISTS public_key TEXT",
        "ALTER TABLE activations ADD COLUMN IF NOT EXISTS revoked_at BIGINT",
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS suspended_at BIGINT",
        "ALTER TABLE licenses ADD COLUMN IF NOT EXISTS suspension_reason TEXT",
        "CREATE INDEX IF NOT EXISTS idx_activations_license_status ON activations(license_id, revoked_at)",
        "CREATE SCHEMA IF NOT EXISTS private",
        """CREATE TABLE IF NOT EXISTS private.licenseguard_rate_limits (
            bucket_key TEXT PRIMARY KEY,
            window_started_at TIMESTAMPTZ NOT NULL,
            request_count INTEGER NOT NULL CHECK (request_count > 0),
            expires_at TIMESTAMPTZ NOT NULL
        )""",
        "CREATE INDEX IF NOT EXISTS licenseguard_rate_limits_expiry_idx ON private.licenseguard_rate_limits(expires_at)",
        "ALTER TABLE private.licenseguard_rate_limits ENABLE ROW LEVEL SECURITY",
        "REVOKE ALL ON SCHEMA private FROM PUBLIC",
        "REVOKE ALL ON TABLE private.licenseguard_rate_limits FROM PUBLIC",
        "REVOKE ALL ON SCHEMA private FROM anon, authenticated",
        "REVOKE ALL ON TABLE private.licenseguard_rate_limits FROM anon, authenticated",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (6, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (5, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (4, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (3, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (2, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
        """CREATE OR REPLACE FUNCTION licenseguard_enqueue_audit_delivery()
           RETURNS trigger LANGUAGE plpgsql
           SET search_path = ''
           AS $body$
           BEGIN
               EXECUTE 'INSERT INTO ' || quote_ident(TG_TABLE_SCHEMA) ||
                   '.audit_outbox(event_id, next_attempt_at) VALUES ($1, $2)'
                   USING NEW.event_id, NEW.occurred_at;
               RETURN NEW;
           END;
           $body$""",
        """DO $body$
           BEGIN
             IF NOT EXISTS (
               SELECT 1 FROM pg_trigger
               WHERE tgname = 'audit_events_enqueue_delivery'
                 AND tgrelid = 'audit_events'::regclass
             ) THEN
               CREATE TRIGGER audit_events_enqueue_delivery
               AFTER INSERT ON audit_events
               FOR EACH ROW EXECUTE FUNCTION licenseguard_enqueue_audit_delivery();
             END IF;
           END;
           $body$""",
        """CREATE OR REPLACE FUNCTION licenseguard_reject_audit_mutation()
           RETURNS trigger LANGUAGE plpgsql
           SET search_path = ''
           AS $body$
           BEGIN
               RAISE EXCEPTION 'audit_events are append-only';
           END;
           $body$""",
        """DO $$
           BEGIN
             IF NOT EXISTS (
               SELECT 1 FROM pg_trigger
               WHERE tgname = 'audit_events_no_update'
                 AND tgrelid = 'audit_events'::regclass
             ) THEN
               CREATE TRIGGER audit_events_no_update
               BEFORE UPDATE ON audit_events
               FOR EACH ROW EXECUTE FUNCTION licenseguard_reject_audit_mutation();
             END IF;
             IF NOT EXISTS (
               SELECT 1 FROM pg_trigger
               WHERE tgname = 'audit_events_no_delete'
                 AND tgrelid = 'audit_events'::regclass
             ) THEN
               CREATE TRIGGER audit_events_no_delete
               BEFORE DELETE ON audit_events
               FOR EACH ROW EXECUTE FUNCTION licenseguard_reject_audit_mutation();
             END IF;
           END;
           $$""",
        """INSERT INTO audit_outbox(event_id, next_attempt_at)
           SELECT event_id, occurred_at FROM audit_events
           ON CONFLICT(event_id) DO NOTHING""",
        """INSERT INTO schema_migrations(version, applied_at)
           VALUES (1, EXTRACT(EPOCH FROM NOW())::BIGINT)
           ON CONFLICT(version) DO NOTHING""",
    ]
    for statement in statements:
        connection.execute(statement)


def _verify_postgres_schema(connection):
    """Verify a restricted, RLS-protected runtime schema without mutating it."""
    row = connection.execute(
        "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations"
    ).fetchone()
    version = int(row["version"] if isinstance(row, dict) else row[0])
    if version < 6:
        raise RuntimeError("database_schema_not_migrated")

    role = connection.execute(
        """SELECT rolcanlogin, rolinherit, rolsuper, rolcreatedb,
                  rolcreaterole, rolreplication, rolbypassrls
           FROM pg_roles WHERE rolname = current_user"""
    ).fetchone()
    if role is None:
        raise RuntimeError("database_runtime_role_unavailable")
    role_values = (
        [role[name] for name in (
            "rolcanlogin", "rolinherit", "rolsuper", "rolcreatedb",
            "rolcreaterole", "rolreplication", "rolbypassrls",
        )]
        if isinstance(role, dict) else list(role)
    )
    if role_values != [True, False, False, False, False, False, False]:
        raise RuntimeError("database_runtime_role_unsafe")

    memberships = connection.execute(
        """SELECT EXISTS (
             SELECT 1 FROM pg_auth_members
             WHERE member = (SELECT oid FROM pg_roles WHERE rolname = current_user)
           ) AS has_memberships"""
    ).fetchone()
    has_memberships = memberships["has_memberships"] if isinstance(memberships, dict) else memberships[0]
    if has_memberships:
        raise RuntimeError("database_runtime_role_has_memberships")

    ddl = connection.execute(
        """SELECT EXISTS (
                 SELECT 1 FROM pg_namespace
                 WHERE has_schema_privilege(current_user, nspname, 'CREATE')
               ) OR has_database_privilege(current_user, current_database(), 'CREATE')
               AS has_ddl_privileges"""
    ).fetchone()
    has_ddl = ddl["has_ddl_privileges"] if isinstance(ddl, dict) else ddl[0]
    if has_ddl:
        raise RuntimeError("database_runtime_role_has_ddl_privileges")

    required = (
        "licenses", "activations", "activation_challenges", "admin_totp_uses",
        "admin_credentials", "audit_events", "audit_outbox", "schema_migrations",
    )
    schema_names = set()
    for table in required:
        found = connection.execute(
            """SELECT n.nspname, c.relname, c.relrowsecurity,
                      c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
                        AS owned_by_runtime
               FROM pg_class c
               JOIN pg_namespace n ON n.oid = c.relnamespace
               WHERE c.oid = to_regclass(?)""",
            (table,),
        ).fetchone()
        if found is None:
            raise RuntimeError("database_schema_incomplete")
        schema_name = found["nspname"] if isinstance(found, dict) else found[0]
        rls_enabled = found["relrowsecurity"] if isinstance(found, dict) else found[2]
        owned_by_runtime = found["owned_by_runtime"] if isinstance(found, dict) else found[3]
        if not rls_enabled or owned_by_runtime:
            raise RuntimeError("database_rls_or_ownership_invalid")
        schema_names.add(schema_name)

        if table == "schema_migrations":
            required_privileges = ("SELECT",)
            required_policies = ("SELECT",)
        elif table == "audit_events":
            required_privileges = ("SELECT", "INSERT")
            required_policies = ("SELECT", "INSERT")
        else:
            required_privileges = ("SELECT", "INSERT", "UPDATE")
            required_policies = ("ALL",)

        for privilege in required_privileges:
            granted = connection.execute(
                "SELECT has_table_privilege(current_user, to_regclass(?), ?) AS granted",
                (table, privilege),
            ).fetchone()
            value = granted["granted"] if isinstance(granted, dict) else granted[0]
            if not value:
                raise RuntimeError("database_runtime_table_privileges_incomplete")

        # Readiness must detect privilege drift, not merely confirm that the
        # minimum grants exist. In particular, DELETE on license/audit tables
        # would bypass the intended append-only and lifecycle controls.
        for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
            if privilege in required_privileges:
                continue
            granted = connection.execute(
                "SELECT has_table_privilege(current_user, to_regclass(?), ?) AS granted",
                (table, privilege),
            ).fetchone()
            value = granted["granted"] if isinstance(granted, dict) else granted[0]
            if value:
                raise RuntimeError("database_runtime_table_privileges_excessive")

        for command in required_policies:
            policy = connection.execute(
                """SELECT EXISTS (
                     SELECT 1 FROM pg_policies
                     WHERE schemaname = ? AND tablename = ?
                       AND current_user::name = ANY(roles)
                       AND cmd IN (?, 'ALL')
                   ) AS policy_exists""",
                (schema_name, table, command),
            ).fetchone()
            value = policy["policy_exists"] if isinstance(policy, dict) else policy[0]
            if not value:
                raise RuntimeError("database_runtime_rls_policy_missing")

    path_row = connection.execute(
        "SELECT current_schema() AS current_schema, current_schemas(false) AS schemas"
    ).fetchone()
    current_schema = path_row["current_schema"] if isinstance(path_row, dict) else path_row[0]
    search_schemas = path_row["schemas"] if isinstance(path_row, dict) else path_row[1]
    if (
        len(schema_names) != 1
        or current_schema not in schema_names
        or not search_schemas
        or any(name not in schema_names and name != "pg_catalog" for name in search_schemas)
    ):
        raise RuntimeError("database_runtime_search_path_unsafe")

    ownership = connection.execute(
        """SELECT EXISTS (
             SELECT 1 FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
               AND n.nspname::text = ANY(?)
           ) OR EXISTS (
             SELECT 1 FROM pg_namespace n
             WHERE n.nspowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
               AND n.nspname = ANY(?)
           ) OR EXISTS (
             SELECT 1 FROM pg_proc p
             JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.proowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
               AND n.nspname = ANY(?)
           ) AS owns_application_objects""",
        (list(schema_names | {"private"}), list(schema_names | {"private"}), list(schema_names | {"private"})),
    ).fetchone()
    owns_objects = ownership["owns_application_objects"] if isinstance(ownership, dict) else ownership[0]
    if owns_objects:
        raise RuntimeError("database_runtime_role_owns_application_objects")

    audit_schema = connection.execute(
        "SELECT n.nspname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.oid=to_regclass('audit_events')"
    ).fetchone()
    audit_schema_name = audit_schema["nspname"] if isinstance(audit_schema, dict) else audit_schema[0]
    trigger_row = connection.execute(
        """SELECT COUNT(*) AS trigger_count FROM pg_trigger
           WHERE tgrelid = to_regclass('audit_events')
             AND tgname::text = ANY(?)
             AND NOT tgisinternal AND tgenabled IN ('O', 'A')""",
        (["audit_events_enqueue_delivery", "audit_events_no_update", "audit_events_no_delete"],),
    ).fetchone()
    trigger_count = trigger_row["trigger_count"] if isinstance(trigger_row, dict) else trigger_row[0]
    if int(trigger_count) != 3:
        raise RuntimeError("database_audit_triggers_incomplete")

    function_row = connection.execute(
        """SELECT COUNT(*) AS function_count FROM pg_proc p
           JOIN pg_namespace n ON n.oid = p.pronamespace
           WHERE n.nspname = ?
             AND p.proname::text = ANY(?)
             AND p.proconfig @> ARRAY['search_path=""']::text[]
             AND NOT p.prosecdef""",
        (audit_schema_name, ["licenseguard_enqueue_audit_delivery", "licenseguard_reject_audit_mutation"]),
    ).fetchone()
    function_count = function_row["function_count"] if isinstance(function_row, dict) else function_row[0]
    if int(function_count) != 2:
        raise RuntimeError("database_audit_functions_unsafe")

    rate_table = connection.execute(
        """SELECT c.relrowsecurity,
                  c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
                    AS owned_by_runtime
           FROM pg_class c
           JOIN pg_namespace n ON n.oid = c.relnamespace
           WHERE n.nspname = 'private' AND c.relname = 'licenseguard_rate_limits'"""
    ).fetchone()
    if rate_table is None:
        raise RuntimeError("database_rate_limit_schema_missing")
    rate_rls = rate_table["relrowsecurity"] if isinstance(rate_table, dict) else rate_table[0]
    rate_owned = rate_table["owned_by_runtime"] if isinstance(rate_table, dict) else rate_table[1]
    if not rate_rls or rate_owned:
        raise RuntimeError("database_rate_limit_rls_or_ownership_invalid")
    for privilege in ("SELECT", "INSERT", "UPDATE", "DELETE"):
        granted = connection.execute(
            "SELECT has_table_privilege(current_user, 'private.licenseguard_rate_limits', ?) AS granted",
            (privilege,),
        ).fetchone()
        value = granted["granted"] if isinstance(granted, dict) else granted[0]
        if not value:
            raise RuntimeError("database_rate_limit_privileges_incomplete")
    for privilege in ("TRUNCATE", "REFERENCES", "TRIGGER"):
        granted = connection.execute(
            "SELECT has_table_privilege(current_user, 'private.licenseguard_rate_limits', ?) AS granted",
            (privilege,),
        ).fetchone()
        value = granted["granted"] if isinstance(granted, dict) else granted[0]
        if value:
            raise RuntimeError("database_rate_limit_privileges_excessive")
    rate_policy = connection.execute(
        """SELECT EXISTS (
             SELECT 1 FROM pg_policies
             WHERE schemaname = 'private'
               AND tablename = 'licenseguard_rate_limits'
               AND current_user::name = ANY(roles)
               AND cmd = 'ALL'
           ) AS policy_exists"""
    ).fetchone()
    if not (rate_policy["policy_exists"] if isinstance(rate_policy, dict) else rate_policy[0]):
        raise RuntimeError("database_rate_limit_rls_policy_missing")


def initialize_database(force_migrate: bool = False):
    """Prepare local/dev schemas; production runtime only verifies owner-run migrations."""
    if settings.environment.strip().lower() in {"production", "prod"} and _backend() != "postgres":
        raise RuntimeError("production_requires_postgresql")
    target = _target_key()
    if target in _initialized_targets and not force_migrate:
        return
    with _initialize_lock:
        if target in _initialized_targets and not force_migrate:
            return
        with _connection() as connection:
            if _backend() == "postgres":
                is_production = settings.environment.strip().lower() in {"production", "prod"}
                if is_production and not force_migrate:
                    _verify_postgres_schema(connection)
                else:
                    # Explicit migrations are serialized across concurrent deploy workers.
                    connection.execute("BEGIN")
                    connection.execute("SELECT pg_advisory_xact_lock(724193018)")
                    try:
                        _initialize_postgres(connection)
                        connection.commit()
                    except Exception:
                        connection.rollback()
                        raise
            else:
                _initialize_sqlite(connection)
        _initialized_targets.add(target)


def _begin_write(connection):
    connection.execute("BEGIN" if _backend() == "postgres" else "BEGIN IMMEDIATE")


def _lock_license_row(connection, license_id: str):
    if _backend() == "postgres":
        connection.execute(
            "SELECT license_id FROM licenses WHERE license_id = ? FOR UPDATE",
            (license_id,),
        ).fetchone()


def consume_rate_limit(bucket_key: str, requests: int, window_seconds: int):
    """Atomically consume one shared fixed-window token in Supabase PostgreSQL."""
    if _backend() != "postgres":
        raise RuntimeError("postgres_rate_limit_requires_postgresql")
    if not bucket_key or len(bucket_key) > 128 or requests < 1 or window_seconds < 1:
        raise ValueError("invalid_rate_limit_parameters")
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """WITH stale AS (
                   SELECT bucket_key
                   FROM private.licenseguard_rate_limits
                   WHERE expires_at <= NOW()
                   ORDER BY expires_at
                   LIMIT 50
                   FOR UPDATE SKIP LOCKED
               ),
               removed AS (
                   DELETE FROM private.licenseguard_rate_limits AS limits
                   USING stale
                   WHERE limits.bucket_key = stale.bucket_key
                   RETURNING 1
               )
               INSERT INTO private.licenseguard_rate_limits
                   (bucket_key, window_started_at, request_count, expires_at)
               VALUES (?, NOW(), 1, NOW() + (? * INTERVAL '1 second'))
               ON CONFLICT (bucket_key) DO UPDATE
               SET window_started_at = CASE
                       WHEN private.licenseguard_rate_limits.expires_at <= NOW()
                       THEN NOW()
                       ELSE private.licenseguard_rate_limits.window_started_at
                   END,
                   request_count = CASE
                       WHEN private.licenseguard_rate_limits.expires_at <= NOW()
                       THEN 1
                       ELSE private.licenseguard_rate_limits.request_count + 1
                   END,
                   expires_at = CASE
                       WHEN private.licenseguard_rate_limits.expires_at <= NOW()
                       THEN NOW() + (? * INTERVAL '1 second')
                       ELSE private.licenseguard_rate_limits.expires_at
                   END
               RETURNING request_count,
                   GREATEST(1, CEIL(EXTRACT(EPOCH FROM (expires_at - NOW()))))::INTEGER
                   AS retry_after""",
            (bucket_key, window_seconds, window_seconds),
        ).fetchone()
        count = int(row["request_count"] if isinstance(row, dict) else row[0])
        retry_after = int(row["retry_after"] if isinstance(row, dict) else row[1])
        return count <= requests, 0 if count <= requests else retry_after


def store_license(license_id: str, product_id: str, subject: str,
                  issued_at: int, expires_at: int, max_devices: int):
    initialize_database()
    with _connection() as connection:
        connection.execute(
            """INSERT INTO licenses
               (license_id, product_id, subject, issued_at, expires_at, max_devices)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (license_id, product_id, subject, issued_at, expires_at, max_devices),
        )


def get_license_status(license_id: str):
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT license_id, product_id, subject, issued_at, expires_at,
                      max_devices, revoked_at, suspended_at, suspension_reason
               FROM licenses WHERE license_id = ?""",
            (license_id,),
        ).fetchone()
        return dict(row) if row else None


def create_activation_challenge(license_id: str, installation_id: str,
                                challenge_id: str, nonce: str, now: int,
                                ttl_seconds: int = 120):
    initialize_database()
    with _connection() as connection:
        license_row = connection.execute(
            "SELECT revoked_at, suspended_at, expires_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if license_row is None:
            return False, "license_not_found"
        if license_row["revoked_at"] is not None:
            return False, "revoked"
        if license_row["suspended_at"] is not None:
            return False, "suspended"
        if license_row["expires_at"] <= now:
            return False, "expired"
        connection.execute(
            """INSERT INTO activation_challenges
               (challenge_id, license_id, installation_id, nonce, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (challenge_id, license_id, installation_id, nonce, now + ttl_seconds),
        )
        return True, "created"


def get_activation_challenge(challenge_id: str):
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT challenge_id, license_id, installation_id, nonce, expires_at, consumed_at
               FROM activation_challenges WHERE challenge_id = ?""",
            (challenge_id,),
        ).fetchone()
        return dict(row) if row else None


def bind_device(license_id: str, installation_id: str, public_key: str,
                challenge_id: str, now: int):
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        _lock_license_row(connection, license_id)
        challenge = connection.execute(
            """SELECT license_id, installation_id, expires_at, consumed_at
               FROM activation_challenges WHERE challenge_id = ?""",
            (challenge_id,),
        ).fetchone()
        if challenge is None or challenge["license_id"] != license_id or challenge["installation_id"] != installation_id:
            connection.rollback()
            return False, "challenge_not_found", None
        if challenge["consumed_at"] is not None:
            connection.rollback()
            return False, "challenge_already_used", None
        if challenge["expires_at"] <= now:
            connection.rollback()
            return False, "challenge_expired", None

        license_row = connection.execute(
            "SELECT max_devices, revoked_at, suspended_at, expires_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if license_row is None:
            connection.rollback()
            return False, "license_not_found", None
        if license_row["revoked_at"] is not None:
            connection.rollback()
            return False, "revoked", None
        if license_row["suspended_at"] is not None:
            connection.rollback()
            return False, "suspended", None
        if license_row["expires_at"] <= now:
            connection.rollback()
            return False, "expired", None

        existing = connection.execute(
            """SELECT activation_id, public_key, revoked_at FROM activations
               WHERE license_id = ? AND installation_id = ?""",
            (license_id, installation_id),
        ).fetchone()
        if existing:
            if existing["public_key"] and existing["public_key"] != public_key:
                connection.rollback()
                return False, "installation_key_mismatch", None
            if existing["revoked_at"] is not None:
                active_count = connection.execute(
                    "SELECT COUNT(*) AS n FROM activations WHERE license_id = ? AND revoked_at IS NULL",
                    (license_id,),
                ).fetchone()["n"]
                if active_count >= license_row["max_devices"]:
                    connection.rollback()
                    return False, "device_limit_reached", None
            connection.execute(
                """UPDATE activations
                   SET public_key = ?, last_seen_at = ?, revoked_at = NULL,
                       activated_at = CASE WHEN revoked_at IS NULL THEN activated_at ELSE ? END
                   WHERE license_id = ? AND installation_id = ?""",
                (public_key, now, now, license_id, installation_id),
            )
            connection.execute(
                "UPDATE activation_challenges SET consumed_at = ? WHERE challenge_id = ?",
                (now, challenge_id),
            )
            connection.commit()
            return True, "already_bound", existing["activation_id"]

        count = connection.execute(
            "SELECT COUNT(*) AS n FROM activations WHERE license_id = ? AND revoked_at IS NULL",
            (license_id,),
        ).fetchone()["n"]
        if count >= license_row["max_devices"]:
            connection.rollback()
            return False, "device_limit_reached", None

        activation_id = str(uuid.uuid4())
        connection.execute(
            """INSERT INTO activations
               (activation_id, license_id, installation_id, public_key, activated_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (activation_id, license_id, installation_id, public_key, now, now),
        )
        connection.execute(
            "UPDATE activation_challenges SET consumed_at = ? WHERE challenge_id = ?",
            (now, challenge_id),
        )
        connection.commit()
        return True, "activated_and_bound", activation_id


def activate_device(license_id: str, installation_id: str, now: int):
    """Legacy helper retained for database-level seat tests; API uses bind_device."""
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        _lock_license_row(connection, license_id)
        license_row = connection.execute(
            "SELECT max_devices, revoked_at, suspended_at, expires_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if license_row is None:
            connection.rollback()
            return False, "license_not_found", None
        if license_row["revoked_at"] is not None:
            connection.rollback()
            return False, "revoked", None
        if license_row["suspended_at"] is not None:
            connection.rollback()
            return False, "suspended", None
        if license_row["expires_at"] <= now:
            connection.rollback()
            return False, "expired", None
        existing = connection.execute(
            "SELECT activation_id, revoked_at FROM activations WHERE license_id = ? AND installation_id = ?",
            (license_id, installation_id),
        ).fetchone()
        if existing:
            if existing["revoked_at"] is not None:
                active_count = connection.execute(
                    "SELECT COUNT(*) AS n FROM activations WHERE license_id = ? AND revoked_at IS NULL",
                    (license_id,),
                ).fetchone()["n"]
                if active_count >= license_row["max_devices"]:
                    connection.rollback()
                    return False, "device_limit_reached", None
            connection.execute(
                """UPDATE activations
                   SET last_seen_at = ?, revoked_at = NULL,
                       activated_at = CASE WHEN revoked_at IS NULL THEN activated_at ELSE ? END
                   WHERE license_id = ? AND installation_id = ?""",
                (now, now, license_id, installation_id),
            )
            connection.commit()
            return True, "already_activated", existing["activation_id"]
        count = connection.execute(
            "SELECT COUNT(*) AS n FROM activations WHERE license_id = ? AND revoked_at IS NULL",
            (license_id,),
        ).fetchone()["n"]
        if count >= license_row["max_devices"]:
            connection.rollback()
            return False, "device_limit_reached", None
        activation_id = str(uuid.uuid4())
        connection.execute(
            """INSERT INTO activations
               (activation_id, license_id, installation_id, activated_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?)""",
            (activation_id, license_id, installation_id, now, now),
        )
        connection.commit()
        return True, "activated", activation_id



def deactivate_device(license_id: str, installation_id: str, now: int, admin_id: str | None = None):
    """Release a device seat while retaining a revocation tombstone for auditability."""
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        _lock_license_row(connection, license_id)
        row = connection.execute(
            """SELECT activation_id, revoked_at FROM activations
               WHERE license_id = ? AND installation_id = ?""",
            (license_id, installation_id),
        ).fetchone()
        if row is None:
            connection.rollback()
            return False, "device_not_found", None
        if row["revoked_at"] is not None:
            connection.rollback()
            return False, "already_deactivated", row["activation_id"]
        connection.execute(
            """UPDATE activations SET revoked_at = ?
               WHERE license_id = ? AND installation_id = ? AND revoked_at IS NULL""",
            (now, license_id, installation_id),
        )
        details = json.dumps(
            {"activation_id": row["activation_id"], "admin_id": admin_id},
            sort_keys=True,
            separators=(",", ":"),
        )
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, license_id, installation_id, outcome, details_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (now, "device.deactivated", license_id, installation_id, "success", details),
        )
        connection.commit()
        return True, "deactivated", row["activation_id"]


def list_license_devices(license_id: str):
    """List active and deactivated device bindings without exposing public keys."""
    initialize_database()
    with _connection() as connection:
        rows = connection.execute(
            """SELECT activation_id, installation_id, activated_at, last_seen_at, revoked_at
               FROM activations WHERE license_id = ?
               ORDER BY activated_at DESC, activation_id DESC""",
            (license_id,),
        ).fetchall()
        return [dict(row) for row in rows]

def list_licenses(limit: int = 50, before_issued_at: int | None = None,
                 before_license_id: str | None = None, query: str | None = None):
    """List licenses using a stable descending (issued_at, license_id) cursor."""
    initialize_database()
    if (before_issued_at is None) != (before_license_id is None):
        raise ValueError("Both cursor fields must be supplied together")
    sql = """SELECT license_id, product_id, subject, issued_at, expires_at,
                    max_devices, revoked_at, suspended_at, suspension_reason
             FROM licenses"""
    clauses = []
    params = []
    if query:
        clauses.append("(license_id LIKE ? OR product_id LIKE ? OR subject LIKE ?)")
        needle = f"%{query[:128]}%"
        params.extend((needle, needle, needle))
    if before_issued_at is not None:
        clauses.append("(issued_at < ? OR (issued_at = ? AND license_id < ?))")
        params.extend((before_issued_at, before_issued_at, before_license_id))
    if clauses:
        sql += " WHERE " + " AND ".join(clauses)
    sql += " ORDER BY issued_at DESC, license_id DESC LIMIT ?"
    params.append(limit + 1)
    import time
    now = int(time.time())
    with _connection() as connection:
        rows = [dict(row) for row in connection.execute(sql, tuple(params)).fetchall()]
    for row in rows:
        row["status"] = (
            "revoked" if row["revoked_at"] is not None else
            "suspended" if row["suspended_at"] is not None else
            "expired" if row["expires_at"] <= now else "active"
        )
    has_more = len(rows) > limit
    rows = rows[:limit]
    next_cursor = None
    if has_more and rows:
        next_cursor = {"before_issued_at": rows[-1]["issued_at"],
                       "before_license_id": rows[-1]["license_id"]}
    return rows, next_cursor


def set_license_suspension(license_id: str, suspended: bool, now: int,
                           admin_id: str, reason: str | None = None):
    """Change server-side license status and append its audit event atomically."""
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        _lock_license_row(connection, license_id)
        row = connection.execute(
            "SELECT revoked_at, suspended_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if row is None:
            connection.rollback()
            return False, "license_not_found"
        if row["revoked_at"] is not None:
            connection.rollback()
            return False, "revoked"
        if suspended and row["suspended_at"] is not None:
            connection.rollback()
            return False, "already_suspended"
        if not suspended and row["suspended_at"] is None:
            connection.rollback()
            return False, "not_suspended"
        if suspended:
            clean_reason = (reason or "").strip()[:500] or None
            connection.execute(
                "UPDATE licenses SET suspended_at = ?, suspension_reason = ? WHERE license_id = ?",
                (now, clean_reason, license_id),
            )
            event_type = "license.suspended"
            details = {"admin_id": admin_id, "reason": clean_reason}
        else:
            connection.execute(
                "UPDATE licenses SET suspended_at = NULL, suspension_reason = NULL WHERE license_id = ?",
                (license_id,),
            )
            event_type = "license.reactivated"
            details = {"admin_id": admin_id}
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, license_id, outcome, details_json)
               VALUES (?, ?, ?, 'success', ?)""",
            (now, event_type, license_id,
             json.dumps(details, sort_keys=True, separators=(",", ":"))),
        )
        connection.commit()
        return True, "suspended" if suspended else "reactivated"


def revoke_license(license_id: str, now: int):
    initialize_database()
    with _connection() as connection:
        cursor = connection.execute(
            """UPDATE licenses SET revoked_at = COALESCE(revoked_at, ?)
               WHERE license_id = ?""",
            (now, license_id),
        )
        return cursor.rowcount > 0


def record_audit_event(event_type: str, outcome: str, now: int,
                       license_id: str | None = None,
                       installation_id: str | None = None,
                       details: dict | None = None):
    """Append a minimal, secret-free audit event."""
    initialize_database()
    encoded = json.dumps(details or {}, sort_keys=True, separators=(",", ":"))
    with _connection() as connection:
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, license_id, installation_id, outcome, details_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (now, event_type, license_id, installation_id, outcome, encoded),
        )


def list_audit_events(limit: int = 100, before_event_id: int | None = None):
    initialize_database()
    with _connection() as connection:
        if before_event_id is None:
            rows = connection.execute(
                """SELECT event_id, occurred_at, event_type, license_id,
                          installation_id, outcome, details_json
                   FROM audit_events ORDER BY event_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT event_id, occurred_at, event_type, license_id,
                          installation_id, outcome, details_json
                   FROM audit_events WHERE event_id < ?
                   ORDER BY event_id DESC LIMIT ?""",
                (before_event_id, limit),
            ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "occurred_at": row["occurred_at"],
                "event_type": row["event_type"],
                "license_id": row["license_id"],
                "installation_id": row["installation_id"],
                "outcome": row["outcome"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]




def claim_audit_deliveries(now: int, limit: int = 100, lease_seconds: int = 60):
    """Claim pending outbox rows for at-least-once delivery by one worker."""
    if limit < 1 or limit > 1000 or lease_seconds < 10 or lease_seconds > 3600:
        raise ValueError("invalid audit delivery claim bounds")
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        query = """SELECT o.event_id, o.attempts, e.occurred_at, e.event_type,
                          e.license_id, e.installation_id, e.outcome, e.details_json
                   FROM audit_outbox AS o
                   JOIN audit_events AS e ON e.event_id = o.event_id
                   WHERE o.delivered_at IS NULL AND o.dead_lettered_at IS NULL
                     AND o.next_attempt_at <= ?
                     AND (o.claimed_until IS NULL OR o.claimed_until <= ?)
                   ORDER BY o.event_id ASC LIMIT ?"""
        if _backend() == "postgres":
            query += " FOR UPDATE OF o SKIP LOCKED"
        rows = connection.execute(query, (now, now, limit)).fetchall()
        claimed = []
        for row in rows:
            attempts = int(row["attempts"]) + 1
            connection.execute(
                "UPDATE audit_outbox SET attempts = ?, claimed_until = ? WHERE event_id = ?",
                (attempts, now + lease_seconds, row["event_id"]),
            )
            claimed.append({
                "event_id": row["event_id"],
                "attempts": attempts,
                "occurred_at": row["occurred_at"],
                "event_type": row["event_type"],
                "license_id": row["license_id"],
                "installation_id": row["installation_id"],
                "outcome": row["outcome"],
                "details": json.loads(row["details_json"]),
            })
        connection.commit()
        return claimed


def mark_audit_delivery_succeeded(event_id: int, now: int) -> bool:
    initialize_database()
    with _connection() as connection:
        cursor = connection.execute(
            """UPDATE audit_outbox
               SET delivered_at = ?, claimed_until = NULL, last_error = NULL
               WHERE event_id = ? AND delivered_at IS NULL AND dead_lettered_at IS NULL""",
            (now, event_id),
        )
        return cursor.rowcount == 1


def mark_audit_delivery_failed(event_id: int, attempts: int, now: int,
                               error: str, max_attempts: int = 12) -> bool:
    """Schedule bounded exponential retry, then move exhausted rows to dead letter."""
    if max_attempts < 1:
        raise ValueError("max_attempts must be positive")
    safe_error = str(error).replace("\\n", " ")[:1000]
    dead_lettered = now if attempts >= max_attempts else None
    delay = min(2 ** min(max(attempts, 1), 10), 3600)
    initialize_database()
    with _connection() as connection:
        cursor = connection.execute(
            """UPDATE audit_outbox
               SET next_attempt_at = ?, claimed_until = NULL,
                   dead_lettered_at = ?, last_error = ?
               WHERE event_id = ? AND delivered_at IS NULL AND dead_lettered_at IS NULL""",
            (now + delay, dead_lettered, safe_error, event_id),
        )
        return cursor.rowcount == 1


def audit_delivery_status():
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT COUNT(*) AS pending,
                      SUM(CASE WHEN dead_lettered_at IS NOT NULL THEN 1 ELSE 0 END) AS dead_lettered,
                      SUM(CASE WHEN delivered_at IS NOT NULL THEN 1 ELSE 0 END) AS delivered
               FROM audit_outbox"""
        ).fetchone()
        return {
            "pending": int(row["pending"] or 0) - int(row["dead_lettered"] or 0) - int(row["delivered"] or 0),
            "dead_lettered": int(row["dead_lettered"] or 0),
            "delivered": int(row["delivered"] or 0),
        }

def consume_admin_totp_counter(admin_id: str, counter: int) -> bool:
    """Atomically consume a TOTP step using a conditional upsert on both databases."""
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        row = connection.execute(
            """INSERT INTO admin_totp_uses (admin_id, last_counter)
               VALUES (?, ?)
               ON CONFLICT(admin_id) DO UPDATE
               SET last_counter = excluded.last_counter
               WHERE admin_totp_uses.last_counter < excluded.last_counter
               RETURNING admin_id""",
            (admin_id, counter),
        ).fetchone()
        if row is None:
            connection.rollback()
            return False
        connection.commit()
        return True


def get_activation_for_lease(license_id: str, installation_id: str):
    """Return only the activation data needed to bind an offline lease."""
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT a.public_key, l.product_id, l.revoked_at, l.suspended_at, l.expires_at
               FROM activations AS a
               JOIN licenses AS l ON l.license_id = a.license_id
               WHERE a.license_id = ? AND a.installation_id = ?
                 AND a.revoked_at IS NULL
                 AND l.suspended_at IS NULL""",
            (license_id, installation_id),
        ).fetchone()
        return dict(row) if row else None



def initialize_kms_schema(force_migrate: bool = False):
    """Prepare KMS metadata in dev/migrations; production runtime only verifies it."""
    initialize_database(force_migrate=force_migrate)
    target = _target_key()
    if target in _kms_initialized_targets and not force_migrate:
        return
    with _initialize_lock:
        if target in _kms_initialized_targets and not force_migrate:
            return
        with _connection() as connection:
            if _backend() == "postgres":
                is_production = settings.environment.strip().lower() in {"production", "prod"}
                if is_production and not force_migrate:
                    row = connection.execute(
                        """SELECT c.relrowsecurity,
                                  c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
                                    AS owned_by_runtime
                           FROM pg_class c
                           WHERE c.oid = to_regclass('private.licenseguard_kms_keys')"""
                    ).fetchone()
                    if row is None:
                        raise RuntimeError("kms_schema_not_migrated")
                    rls_enabled = row["relrowsecurity"] if isinstance(row, dict) else row[0]
                    owned_by_runtime = row["owned_by_runtime"] if isinstance(row, dict) else row[1]
                    if not rls_enabled or owned_by_runtime:
                        raise RuntimeError("kms_schema_unsafe")
                    policy = connection.execute(
                        """SELECT EXISTS (
                             SELECT 1 FROM pg_policies
                             WHERE schemaname = 'private'
                               AND tablename = 'licenseguard_kms_keys'
                               AND current_user::name = ANY(roles)
                               AND cmd IN ('ALL')
                           ) AS policy_exists"""
                    ).fetchone()
                    policy_exists = policy["policy_exists"] if isinstance(policy, dict) else policy[0]
                    if not policy_exists:
                        raise RuntimeError("kms_runtime_rls_policy_missing")
                    for privilege in ("SELECT", "INSERT", "UPDATE"):
                        granted = connection.execute(
                            "SELECT has_table_privilege(current_user, 'private.licenseguard_kms_keys', ?) AS granted",
                            (privilege,),
                        ).fetchone()
                        value = granted["granted"] if isinstance(granted, dict) else granted[0]
                        if not value:
                            raise RuntimeError("kms_runtime_privileges_incomplete")
                    for privilege in ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
                        granted = connection.execute(
                            "SELECT has_table_privilege(current_user, 'private.licenseguard_kms_keys', ?) AS granted",
                            (privilege,),
                        ).fetchone()
                        value = granted["granted"] if isinstance(granted, dict) else granted[0]
                        if value:
                            raise RuntimeError("kms_runtime_privileges_excessive")
                    _kms_initialized_targets.add(target)
                    return
                connection.execute("CREATE SCHEMA IF NOT EXISTS private")
                connection.execute("""CREATE TABLE IF NOT EXISTS private.licenseguard_kms_keys (
                    key_id TEXT PRIMARY KEY,
                    key_type TEXT NOT NULL,
                    wrapped_private_key TEXT NOT NULL,
                    public_key TEXT,
                    status TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'disabled')),
                    created_at BIGINT NOT NULL,
                    retired_at BIGINT
                )""")
                connection.execute("ALTER TABLE private.licenseguard_kms_keys ENABLE ROW LEVEL SECURITY")
                # Keep the vault inaccessible to API client roles. The application
                # connects as the database owner and receives explicit table access.
                connection.execute("REVOKE ALL ON SCHEMA private FROM PUBLIC")
                connection.execute("GRANT USAGE ON SCHEMA private TO CURRENT_USER")
                connection.execute(
                    "REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM PUBLIC"
                )
                connection.execute(
                    "GRANT SELECT, INSERT, UPDATE, DELETE "
                    "ON TABLE private.licenseguard_kms_keys TO CURRENT_USER"
                )
                connection.execute(
                    """DO $kms_acl$
                    BEGIN
                      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
                        REVOKE ALL ON SCHEMA private FROM anon;
                        REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM anon;
                      END IF;
                      IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
                        REVOKE ALL ON SCHEMA private FROM authenticated;
                        REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM authenticated;
                      END IF;
                    END;
                    $kms_acl$"""
                )
                table = "private.licenseguard_kms_keys"
            else:
                connection.execute("""CREATE TABLE IF NOT EXISTS licenseguard_kms_keys (
                    key_id TEXT PRIMARY KEY,
                    key_type TEXT NOT NULL,
                    wrapped_private_key TEXT NOT NULL,
                    public_key TEXT,
                    status TEXT NOT NULL CHECK (status IN ('active', 'verify_only', 'disabled')),
                    created_at INTEGER NOT NULL,
                    retired_at INTEGER
                )""")
                table = "licenseguard_kms_keys"
            connection.execute(
                f"CREATE INDEX IF NOT EXISTS idx_lg_kms_status ON {table}(status, key_type)"
            )
        _kms_initialized_targets.add(target)


def kms_insert_key(key_id: str, key_type: str, wrapped_private_key: str,
                   public_key: str | None, created_at: int):
    initialize_kms_schema()
    table = "private.licenseguard_kms_keys" if _backend() == "postgres" else "licenseguard_kms_keys"
    with _connection() as connection:
        connection.execute(
            f"INSERT INTO {table} (key_id, key_type, wrapped_private_key, public_key, status, created_at) "
            "VALUES (?, ?, ?, ?, 'active', ?)",
            (key_id, key_type, wrapped_private_key, public_key, created_at),
        )


def kms_get_key(key_id: str):
    initialize_kms_schema()
    table = "private.licenseguard_kms_keys" if _backend() == "postgres" else "licenseguard_kms_keys"
    with _connection() as connection:
        row = connection.execute(
            f"SELECT key_id, key_type, wrapped_private_key, public_key, status, created_at, retired_at "
            f"FROM {table} WHERE key_id = ?", (key_id,)
        ).fetchone()
        return dict(row) if row else None


def kms_list_keys():
    initialize_kms_schema()
    table = "private.licenseguard_kms_keys" if _backend() == "postgres" else "licenseguard_kms_keys"
    with _connection() as connection:
        rows = connection.execute(
            f"SELECT key_id, key_type, public_key, status, created_at, retired_at "
            f"FROM {table} ORDER BY created_at DESC, key_id"
        ).fetchall()
        return [dict(row) for row in rows]


def kms_set_key_status(key_id: str, status: str, retired_at: int | None = None,
                       expected_status: str | None = None) -> bool:
    if status not in {"active", "verify_only", "disabled"}:
        raise ValueError("invalid KMS key status")
    initialize_kms_schema()
    table = "private.licenseguard_kms_keys" if _backend() == "postgres" else "licenseguard_kms_keys"
    with _connection() as connection:
        if expected_status is None:
            cursor = connection.execute(
                f"UPDATE {table} SET status = ?, retired_at = ? WHERE key_id = ?",
                (status, retired_at, key_id),
            )
        else:
            cursor = connection.execute(
                f"UPDATE {table} SET status = ?, retired_at = ? "
                "WHERE key_id = ? AND status = ?",
                (status, retired_at, key_id, expected_status),
            )
        return cursor.rowcount == 1


def check_database_connection() -> None:
    """Open a fresh connection and execute a minimal readiness query."""
    with _connection() as connection:
        connection.execute("SELECT 1").fetchone()


def max_audit_event_id() -> int:
    """Return a stable high-water mark for a bounded audit export."""
    initialize_database()
    with _connection() as connection:
        row = connection.execute("SELECT COALESCE(MAX(event_id), 0) AS n FROM audit_events").fetchone()
        return int(row["n"])


def list_audit_events_after(after_event_id: int, through_event_id: int,
                            limit: int = 1000):
    """Read immutable audit events in ascending order up to a fixed high-water mark."""
    if limit < 1 or limit > 10000:
        raise ValueError("limit must be between 1 and 10000")
    initialize_database()
    with _connection() as connection:
        rows = connection.execute(
            """SELECT event_id, occurred_at, event_type, license_id,
                      installation_id, outcome, details_json
               FROM audit_events
               WHERE event_id > ? AND event_id <= ?
               ORDER BY event_id ASC LIMIT ?""",
            (after_event_id, through_event_id, limit),
        ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "occurred_at": row["occurred_at"],
                "event_type": row["event_type"],
                "license_id": row["license_id"],
                "installation_id": row["installation_id"],
                "outcome": row["outcome"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]


def _lock_admin_registry(connection):
    if _backend() == "postgres":
        connection.execute("SELECT pg_advisory_xact_lock(724193019)")


def create_admin_credential(key_id: str, api_key_sha256: str, roles: list[str],
                            totp_secret_ciphertext: str, now: int, created_by: str):
    """Persist an administrator credential and its audit event atomically."""
    initialize_database()
    roles_json = json.dumps(sorted(set(roles)), separators=(",", ":"))
    with _connection() as connection:
        _begin_write(connection)
        _lock_admin_registry(connection)
        connection.execute(
            """INSERT INTO admin_credentials
               (key_id, api_key_sha256, roles_json, totp_secret_ciphertext,
                created_at, created_by, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (key_id, api_key_sha256, roles_json, totp_secret_ciphertext,
             now, created_by, now),
        )
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, outcome, details_json)
               VALUES (?, 'admin_credential.created', 'success', ?)""",
            (now, json.dumps({"key_id": key_id, "roles": sorted(set(roles)),
                              "admin_id": created_by}, sort_keys=True, separators=(",", ":"))),
        )
        connection.commit()


def get_admin_credential_by_digest(api_key_sha256: str):
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT key_id, api_key_sha256, roles_json, totp_secret_ciphertext,
                      revoked_at
               FROM admin_credentials WHERE api_key_sha256 = ?""",
            (api_key_sha256,),
        ).fetchone()
        return dict(row) if row else None


def list_admin_credentials():
    initialize_database()
    with _connection() as connection:
        rows = connection.execute(
            """SELECT key_id, roles_json, created_at, created_by, updated_at, revoked_at
               FROM admin_credentials ORDER BY created_at DESC, key_id ASC"""
        ).fetchall()
        return [
            {**dict(row), "roles": json.loads(row["roles_json"])}
            for row in rows
        ]


def update_admin_credential_roles(key_id: str, roles: list[str], now: int, updated_by: str):
    """Update roles atomically; never remove the final active admin:manage credential."""
    initialize_database()
    new_roles = sorted(set(roles))
    with _connection() as connection:
        _begin_write(connection)
        _lock_admin_registry(connection)
        row = connection.execute(
            "SELECT roles_json, revoked_at FROM admin_credentials WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        if row is None:
            connection.rollback()
            return False, "not_found"
        if row["revoked_at"] is not None:
            connection.rollback()
            return False, "revoked"
        old_roles = json.loads(row["roles_json"])
        if (("admin:manage" in old_roles or "*" in old_roles)
                and "admin:manage" not in new_roles and "*" not in new_roles):
            remaining = connection.execute(
                """SELECT COUNT(*) AS n FROM admin_credentials
                   WHERE revoked_at IS NULL AND key_id <> ?
                     AND (roles_json LIKE '%"admin:manage"%' OR roles_json LIKE '%"*"%' )""",
                (key_id,),
            ).fetchone()["n"]
            if int(remaining) == 0:
                connection.rollback()
                return False, "last_admin"
        connection.execute(
            "UPDATE admin_credentials SET roles_json = ?, updated_at = ? WHERE key_id = ?",
            (json.dumps(new_roles, separators=(",", ":")), now, key_id),
        )
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, outcome, details_json)
               VALUES (?, 'admin_credential.roles_updated', 'success', ?)""",
            (now, json.dumps({"key_id": key_id, "roles": new_roles,
                              "admin_id": updated_by}, sort_keys=True, separators=(",", ":"))),
        )
        connection.commit()
        return True, "updated"


def revoke_admin_credential(key_id: str, now: int, revoked_by: str):
    """Revoke a credential atomically while preserving one active administrator."""
    initialize_database()
    with _connection() as connection:
        _begin_write(connection)
        _lock_admin_registry(connection)
        row = connection.execute(
            "SELECT roles_json, revoked_at FROM admin_credentials WHERE key_id = ?",
            (key_id,),
        ).fetchone()
        if row is None:
            connection.rollback()
            return False, "not_found"
        if row["revoked_at"] is not None:
            connection.rollback()
            return False, "already_revoked"
        roles = json.loads(row["roles_json"])
        if "admin:manage" in roles or "*" in roles:
            remaining = connection.execute(
                """SELECT COUNT(*) AS n FROM admin_credentials
                   WHERE revoked_at IS NULL AND key_id <> ?
                     AND (roles_json LIKE '%"admin:manage"%' OR roles_json LIKE '%"*"%' )""",
                (key_id,),
            ).fetchone()["n"]
            if int(remaining) == 0:
                connection.rollback()
                return False, "last_admin"
        connection.execute(
            "UPDATE admin_credentials SET revoked_at = ?, updated_at = ? WHERE key_id = ?",
            (now, now, key_id),
        )
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, outcome, details_json)
               VALUES (?, 'admin_credential.revoked', 'success', ?)""",
            (now, json.dumps({"key_id": key_id, "admin_id": revoked_by},
                             sort_keys=True, separators=(",", ":"))),
        )
        connection.commit()
        return True, "revoked"
