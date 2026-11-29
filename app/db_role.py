"""Provision the minimum PostgreSQL privileges for the LicenseGuard API role.

This module must be called only by a controlled database migration/owner identity.
It never creates or changes the runtime role's password.
"""
import re

from psycopg import sql


_APP_TABLES = (
    "licenses",
    "activations",
    "activation_challenges",
    "admin_totp_uses",
    "admin_credentials",
    "audit_events",
    "audit_outbox",
    "schema_migrations",
)


def provision_runtime_role(connection, role_name: str, app_schema: str = "public") -> None:
    """Grant application DML and RLS policies to an existing safe login role."""
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", role_name):
        raise ValueError("Invalid PostgreSQL runtime role name")
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,62}", app_schema):
        raise ValueError("Invalid PostgreSQL application schema name")

    role = connection.execute(
        """SELECT oid, rolcanlogin, rolinherit, rolsuper, rolcreatedb,
                  rolcreaterole, rolreplication, rolbypassrls
           FROM pg_roles WHERE rolname = %s""",
        (role_name,),
    ).fetchone()
    if role is None:
        raise RuntimeError("runtime_role_not_found")
    oid, can_login, inherit, superuser, createdb, createrole, replication, bypassrls = role
    if not can_login or inherit or superuser or createdb or createrole or replication or bypassrls:
        raise RuntimeError("runtime_role_has_unsafe_attributes")

    memberships = connection.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_auth_members WHERE member = %s)",
        (oid,),
    ).fetchone()[0]
    if memberships:
        raise RuntimeError("runtime_role_must_not_inherit_role_memberships")

    if connection.autocommit:
        raise RuntimeError("runtime_role_provisioning_requires_transaction")
    connection.execute("SELECT pg_advisory_xact_lock(724193020)")

    ownership = connection.execute(
        """SELECT EXISTS (
             SELECT 1 FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relowner = %s
               AND (n.nspname = %s OR (n.nspname = 'private' AND c.relname IN ('licenseguard_kms_keys', 'licenseguard_rate_limits')))
           ) OR EXISTS (
             SELECT 1 FROM pg_namespace n
             WHERE n.nspowner = %s AND n.nspname IN (%s, 'private')
           ) OR EXISTS (
             SELECT 1 FROM pg_proc p
             JOIN pg_namespace n ON n.oid = p.pronamespace
             WHERE p.proowner = %s
               AND (n.nspname = %s OR n.nspname = 'private')
           )""",
        (oid, app_schema, oid, app_schema, oid, app_schema),
    ).fetchone()[0]
    if ownership:
        raise RuntimeError("runtime_role_must_not_own_application_objects")

    for table in _APP_TABLES:
        exists = connection.execute(
            "SELECT to_regclass(%s)", (f"{app_schema}.{table}",)
        ).fetchone()[0]
        if exists is None:
            raise RuntimeError("application_schema_incomplete")
    kms_exists = connection.execute(
        "SELECT to_regclass('private.licenseguard_kms_keys')"
    ).fetchone()[0]
    if kms_exists is None:
        raise RuntimeError("kms_schema_not_migrated")
    rate_limits_exists = connection.execute(
        "SELECT to_regclass('private.licenseguard_rate_limits')"
    ).fetchone()[0]
    if rate_limits_exists is None:
        raise RuntimeError("rate_limit_schema_not_migrated")

    role_id = sql.Identifier(role_name)
    schema_id = sql.Identifier(app_schema)
    connection.execute(
        sql.SQL("REVOKE CREATE ON SCHEMA {} FROM PUBLIC").format(schema_id)
    )
    connection.execute(
        sql.SQL("REVOKE CREATE ON SCHEMA private FROM PUBLIC")
    )
    database_id = sql.Identifier(connection.info.dbname)
    connection.execute(
        sql.SQL("REVOKE ALL ON SCHEMA {} FROM {}").format(schema_id, role_id)
    )
    connection.execute(
        sql.SQL("REVOKE ALL ON SCHEMA private FROM {}").format(role_id)
    )
    connection.execute(
        sql.SQL("REVOKE ALL ON DATABASE {} FROM {}").format(database_id, role_id)
    )
    connection.execute(
        sql.SQL("GRANT CONNECT ON DATABASE {} TO {}").format(database_id, role_id)
    )
    connection.execute(
        sql.SQL("GRANT USAGE ON SCHEMA {}, private TO {}").format(schema_id, role_id)
    )
    # Pin unqualified application SQL to its own schema and PostgreSQL built-ins.
    connection.execute(
        sql.SQL("ALTER ROLE {} SET search_path TO {}, pg_catalog").format(
            role_id, schema_id
        )
    )
    connection.execute(
        sql.SQL("REVOKE ALL ON ALL SEQUENCES IN SCHEMA {} FROM {}").format(
            schema_id, role_id
        )
    )

    # Remove client-facing privileges from the LicenseGuard tables. The Supabase
    # service_role is deliberately not modified; it remains a separate privileged
    # backend identity and must never be exposed to a client.
    client_roles = connection.execute(
        "SELECT rolname FROM pg_roles WHERE rolname IN ('anon', 'authenticated')"
    ).fetchall()
    for (client_role,) in client_roles:
        client_id = sql.Identifier(client_role)
        for table in _APP_TABLES:
            connection.execute(
                sql.SQL("REVOKE ALL ON TABLE {}.{} FROM PUBLIC, {}").format(
                    schema_id, sql.Identifier(table), client_id
                )
            )
        connection.execute(
            sql.SQL("REVOKE ALL ON SCHEMA private FROM PUBLIC, {}").format(client_id)
        )
        connection.execute(
            sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(schema_id, client_id)
        )
        connection.execute(
            sql.SQL("REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM PUBLIC, {}").format(
                client_id
            )
        )
        connection.execute(
            sql.SQL("REVOKE ALL ON TABLE private.licenseguard_rate_limits FROM PUBLIC, {}").format(
                client_id
            )
        )

    for table in _APP_TABLES:
        table_id = sql.Identifier(table)
        connection.execute(
            sql.SQL("ALTER TABLE {}.{} ENABLE ROW LEVEL SECURITY").format(schema_id, table_id)
        )
        if table == "schema_migrations":
            connection.execute(
                sql.SQL("REVOKE ALL ON TABLE {}.{} FROM PUBLIC, {}").format(
                    schema_id, table_id, role_id
                )
            )
            connection.execute(
                sql.SQL("GRANT SELECT ON TABLE {}.{} TO {}").format(
                    schema_id, table_id, role_id
                )
            )
            policy_name = sql.Identifier("licenseguard_runtime_migrations_read")
            connection.execute(
                sql.SQL("DROP POLICY IF EXISTS {} ON {}.{}").format(
                    policy_name, schema_id, table_id
                )
            )
            connection.execute(
                sql.SQL("CREATE POLICY {} ON {}.{} FOR SELECT TO {} USING (true)").format(
                    policy_name, schema_id, table_id, role_id
                )
            )
        elif table == "audit_events":
            connection.execute(
                sql.SQL("REVOKE ALL ON TABLE {}.{} FROM PUBLIC, {}").format(
                    schema_id, table_id, role_id
                )
            )
            connection.execute(
                sql.SQL("GRANT SELECT, INSERT ON TABLE {}.{} TO {}").format(
                    schema_id, table_id, role_id
                )
            )
            for action in ("select", "insert"):
                policy_name = sql.Identifier(f"licenseguard_runtime_audit_{action}")
                connection.execute(
                    sql.SQL("DROP POLICY IF EXISTS {} ON {}.{}").format(
                        policy_name, schema_id, table_id
                    )
                )
                if action == "select":
                    connection.execute(
                        sql.SQL("CREATE POLICY {} ON {}.{} FOR SELECT TO {} USING (true)").format(
                            policy_name, schema_id, table_id, role_id
                        )
                    )
                else:
                    connection.execute(
                        sql.SQL("CREATE POLICY {} ON {}.{} FOR INSERT TO {} WITH CHECK (true)").format(
                            policy_name, schema_id, table_id, role_id
                        )
                    )
        else:
            connection.execute(
                sql.SQL("REVOKE ALL ON TABLE {}.{} FROM PUBLIC, {}").format(
                    schema_id, table_id, role_id
                )
            )
            connection.execute(
                sql.SQL("GRANT SELECT, INSERT, UPDATE ON TABLE {}.{} TO {}").format(
                    schema_id, table_id, role_id
                )
            )
            policy_name = sql.Identifier(f"licenseguard_runtime_{table}_access")
            connection.execute(
                sql.SQL("DROP POLICY IF EXISTS {} ON {}.{}").format(
                    policy_name, schema_id, table_id
                )
            )
            connection.execute(
                sql.SQL("CREATE POLICY {} ON {}.{} FOR ALL TO {} USING (true) WITH CHECK (true)").format(
                    policy_name, schema_id, table_id, role_id
                )
            )

    sequence_name = connection.execute(
        "SELECT pg_get_serial_sequence(%s, 'event_id')",
        (f"{app_schema}.audit_events",),
    ).fetchone()[0]
    if not sequence_name:
        raise RuntimeError("audit_event_sequence_not_found")
    sequence_parts = sequence_name.split(".")
    connection.execute(
        sql.SQL("GRANT USAGE ON SEQUENCE {}.{} TO {}").format(
            sql.Identifier(sequence_parts[-2].strip('"')),
            sql.Identifier(sequence_parts[-1].strip('"')),
            role_id,
        )
    )

    connection.execute("ALTER TABLE private.licenseguard_kms_keys ENABLE ROW LEVEL SECURITY")
    connection.execute(
        sql.SQL("REVOKE ALL ON TABLE private.licenseguard_kms_keys FROM PUBLIC, {}").format(
            role_id
        )
    )
    connection.execute(
        sql.SQL("GRANT SELECT, INSERT, UPDATE ON TABLE private.licenseguard_kms_keys TO {}").format(
            role_id
        )
    )
    kms_policy = sql.Identifier("licenseguard_runtime_kms_access")
    connection.execute(
        sql.SQL("DROP POLICY IF EXISTS {} ON private.licenseguard_kms_keys").format(kms_policy)
    )
    connection.execute(
        sql.SQL("CREATE POLICY {} ON private.licenseguard_kms_keys FOR ALL TO {} USING (true) WITH CHECK (true)").format(
            kms_policy, role_id
        )
    )

    connection.execute("ALTER TABLE private.licenseguard_rate_limits ENABLE ROW LEVEL SECURITY")
    connection.execute(
        sql.SQL("REVOKE ALL ON TABLE private.licenseguard_rate_limits FROM PUBLIC, {}").format(role_id)
    )
    connection.execute(
        sql.SQL("GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE private.licenseguard_rate_limits TO {}").format(role_id)
    )
    rate_policy = sql.Identifier("licenseguard_runtime_rate_limits_access")
    connection.execute(
        sql.SQL("DROP POLICY IF EXISTS {} ON private.licenseguard_rate_limits").format(rate_policy)
    )
    connection.execute(
        sql.SQL("CREATE POLICY {} ON private.licenseguard_rate_limits FOR ALL TO {} USING (true) WITH CHECK (true)").format(
            rate_policy, role_id
        )
    )

    # Revoke any direct CREATE grants the role may have on other schemas too.
    creatable_schemas = connection.execute(
        "SELECT nspname FROM pg_namespace WHERE has_schema_privilege(%s, nspname, 'CREATE')",
        (role_name,),
    ).fetchall()
    for (schema_name,) in creatable_schemas:
        if schema_name not in {app_schema, "private"}:
            connection.execute(
                sql.SQL("REVOKE CREATE ON SCHEMA {} FROM {}").format(
                    sql.Identifier(schema_name), role_id
                )
            )

    unsafe_create = connection.execute(
        """SELECT EXISTS (
                 SELECT 1 FROM pg_namespace
                 WHERE has_schema_privilege(%s, nspname, 'CREATE')
               ) OR has_database_privilege(%s, current_database(), 'CREATE')""",
        (role_name, role_name),
    ).fetchone()[0]
    if unsafe_create:
        raise RuntimeError("runtime_role_retains_ddl_privileges")
