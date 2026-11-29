# PostgreSQL deployment and migration guide

LicenseGuard supports SQLite for local development and PostgreSQL for production and multi-instance deployments. Production PostgreSQL must use a dedicated least-privilege runtime login. Do not run the web application as the Supabase `postgres` owner or another role with `BYPASSRLS`.

## Connection roles

Use two separate database identities:

- **Migration owner:** controlled deployment identity used only for schema migrations and runtime-role provisioning. Keep its credentials out of Vercel application runtime variables.
- **Application runtime role:** dedicated `LOGIN`, `NOINHERIT`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, `NOBYPASSRLS` role. It must have no privileged role memberships and must not own application objects.

The runtime role is a trusted backend identity. Never expose its connection string to a browser, customer SDK, public variable, or untrusted worker.

## Development behavior versus production behavior

- SQLite and non-production PostgreSQL retain automatic schema initialization for development.
- With `ENVIRONMENT=production`, normal application startup is read-only with respect to schema. It verifies the required schema version, tables, RLS, grants, policies, audit triggers, and runtime-role restrictions; it does not create tables, alter schemas, or write migration versions.
- KMS schema initialization is also read-only during production runtime. The KMS vault must already exist and have the expected runtime grants and RLS policy.
- Missing or unsafe database configuration causes startup/readiness to fail closed. Do not work around these checks by granting DDL or owner privileges to the runtime role.

## Controlled migration sequence

Back up the database and verify that the backup can be restored before applying schema changes. Run migrations from a controlled deployment environment using the migration-owner connection:

```bash
ENVIRONMENT=production DATABASE_URL='<migration-owner-connection>' python -m app.migrate
```

The migration command is not an API endpoint and must not be run automatically by each web instance. The current bootstrap is idempotent and records schema versions 1–6; it is an initial migration separation, not yet a fully versioned ordered migration framework. Review future schema changes separately before applying them.

The migration applies the PostgreSQL schema and hardened audit-trigger definitions, creates the private KMS vault table, and prepares the private PostgreSQL rate-limit table. It must run before provisioning the runtime role.

## Provision the application runtime role

1. In the database control plane, create a dedicated login role (for example, `licenseguard_runtime`) with the attributes listed above. Generate a unique password and store it only in the deployment secret manager. Do not grant membership in `postgres`, `service_role`, `anon`, or `authenticated`.
2. Run the provisioning utility with the migration-owner connection and the role name. The script validates the existing role and does not create it or set its password:

```bash
ENVIRONMENT=production \
LICENSEGUARD_RUNTIME_DB_ROLE=licenseguard_runtime \
DATABASE_URL='<migration-owner-connection>' \
python scripts/provision_runtime_role.py
```

3. Review the resulting grants and role attributes. The provisioner revokes excess rights, enables RLS, creates role-scoped policies, and grants only the application operations required by the current code. It does not modify Supabase `service_role`; never use that privileged role as the LicenseGuard runtime identity.
4. Verify the exact same role contract in an isolated staging database before changing any production application connection string.

The role needs `CONNECT`, `USAGE` on the application and private schemas, the minimum table privileges, and `USAGE` on the audit event identity sequence. Production readiness also rejects excess table privileges such as `DELETE`, `TRUNCATE`, `REFERENCES`, or `TRIGGER`; a successful minimum-grant check alone is not sufficient. `schema_migrations` is read-only; `audit_events` is SELECT/INSERT only; operational tables and the KMS vault receive only the SELECT/INSERT/UPDATE operations currently required. It receives no table ownership, schema CREATE, database CREATE, or role-management privileges.

See [PostgreSQL runtime-role details](postgres-runtime-role.md) for the complete privilege matrix, policy model, and production verification requirements.

## Application configuration

Set the Vercel Production `DATABASE_URL` to the dedicated runtime-role connection string only after the migration, role provisioning, staging validation, and approved release review are complete. Keep the migration-owner connection separate and never configure it as the web application's runtime secret.

Use TLS for database connections (for example, `sslmode=require` or stricter where supported). Restrict network access to the application and database services, use connection pooling sized for the database limits, and monitor connection failures, lock waits, storage growth, and backup health. When using Supabase's shared transaction pooler on port `6543`, configure Psycopg with `prepare_threshold=None` because protocol-level prepared statements are not supported in transaction mode.

## Audit log

The database installs triggers that reject ordinary UPDATE and DELETE operations on `audit_events`. Production verification checks that the triggers are enabled and their functions use a fixed empty `search_path` and are not `SECURITY DEFINER`. This is defense in depth, not protection against a database owner or superuser who can alter the schema or disable triggers. Export security events to separately controlled append-only storage or a SIEM.

## Release checklist

- [ ] A restorable backup exists and recovery has been rehearsed.
- [ ] Owner-run migrations have been applied in the intended environment.
- [ ] The runtime login has the required safe role attributes and no privileged memberships.
- [ ] Runtime-role grants, RLS policies, search path, ownership, and audit triggers meet the documented contract.
- [ ] Every application database operation has been verified using the restricted role in staging.
- [ ] Vercel Production uses the runtime-role connection, not the migration-owner connection.
- [ ] `/ready`, license issuance/verification, device activation, TOTP replay protection, audit delivery, and KMS operations have been verified.
- [ ] A rollback plan and maintenance window are approved before changing production traffic.

Do not claim production readiness until these operational steps and the remaining signing-key custody and administrator MFA requirements are complete.
