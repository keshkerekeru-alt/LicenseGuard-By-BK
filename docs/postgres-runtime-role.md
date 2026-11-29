# PostgreSQL least-privilege runtime role

## Status

**Partially implemented on the feature branch; not applied to the production Supabase project.** Production application startup now verifies the existing schema instead of applying DDL, and an explicit owner-run migration command exists. A restricted runtime role is still not ready: the end-to-end PostgreSQL role test now passes in CI (5 PostgreSQL integration tests, including restricted-role provisioning, runtime access, and KMS signing). Production-specific grants and policies still require a controlled review before application. Do not switch the production `DATABASE_URL` until those checks pass.

## Why the current owner connection is unsafe

The current Supabase connection uses the `postgres` role. On this project it has `BYPASSRLS = true`. RLS being enabled on the tables therefore does not provide an effective isolation boundary for requests made through this connection.

There is a second, independent blocker: `initialize_database()` executes `CREATE TABLE`, `ALTER TABLE`, index creation, trigger/function DDL, and schema-migration writes on startup. `initialize_kms_schema()` also creates the `private` schema/table and changes grants. Giving these privileges to the application role would defeat the least-privilege objective.

## Required code separation before provisioning

1. Keep all PostgreSQL DDL, trigger/function creation, schema changes, and migration-version writes in the explicit owner-run deployment migration/bootstrap command; the first separation is implemented, but the bootstrap still needs a fully versioned migration framework.
2. Keep the web process startup path read-only with respect to schema: verify connectivity and required schema/version, then fail startup/readiness if the schema is missing or outdated. It must not attempt to repair schema automatically.
3. Move KMS schema creation and grants into the same owner-run migration. Runtime KMS operations should only read, insert, and update key rows. Runtime rate limiting uses the existing `private.licenseguard_rate_limits` table with atomic fixed-window upserts and bounded expiry cleanup.
4. Ensure migration execution is not reachable through public API routes and is not run automatically by every Vercel instance.
5. Apply and verify hardened audit trigger definitions as a migration. Both functions must have a fixed empty search path and schema-qualified object references.
6. Add a PostgreSQL integration test that connects using the proposed runtime role, executes every application database operation, and proves DDL, role management, cross-schema access, and unauthorized table mutations are denied.

## Migration/runtime separation now implemented on the feature branch

The feature branch now has the first code-level separation:

- In `ENVIRONMENT=production`, normal calls to `initialize_database()` verify schema version 5 and required public tables; they do not execute DDL or migration writes.
- In production, normal `initialize_kms_schema()` calls only verify that `private.licenseguard_kms_keys` exists. They do not create schemas/tables or change grants.
- An explicit owner-run command is available: `ENVIRONMENT=production python -m app.migrate`. It applies the existing idempotent PostgreSQL bootstrap and KMS table setup. Run it as a controlled deployment step with a migration-owner `DATABASE_URL`, never with the restricted runtime login.
- Local SQLite and non-production PostgreSQL retain the existing automatic initialization behavior for development and tests.

This is an initial separation, not yet a complete versioned migration framework: the existing bootstrap still uses idempotent DDL and records schema versions 1–5. Before adopting a restricted runtime role, split future schema changes into ordered, reviewed migrations and verify every operation using the actual restricted role. The explicit command has not been run against the production Supabase project.

## Controlled Supabase rollout sequence

The production project has not been changed. When an approved rollout is planned, use this order:

1. Take and verify a restorable Supabase backup.
2. Run `ENVIRONMENT=production python -m app.migrate` with the owner/migration connection to apply the existing schema bootstrap and hardened audit trigger definitions.
3. In the Supabase Dashboard, create a dedicated login role such as `licenseguard_runtime`. Set LOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, and NOBYPASSRLS. Do not grant it membership in any other role. Store its password only in the approved secret manager.
4. Run the runtime-role provisioning utility below with the owner/migration connection. It validates the role attributes and applies the least-privilege grants and RLS policies.
5. Confirm the role passes the PostgreSQL restricted-role integration test against a staging database with the same grants and policies.
6. Only after staging verification and an approved maintenance/release window, set the Vercel Production `DATABASE_URL` to the dedicated runtime-role connection string. Keep the migration-owner connection separate and never configure it as the web application's runtime secret.
7. Check `/ready`, database logs, activation, license issuance, audit delivery, and KMS operations before completing the rollout.

Do not switch the production connection string while the live audit triggers remain unhardened or before the restricted role has passed the full test suite. If the role is not provisioned correctly, production readiness will intentionally return HTTP 503 rather than silently using the database owner.

## Runtime role provisioning utility

The feature branch includes `app.db_role.provision_runtime_role()` and the controlled wrapper `scripts/provision_runtime_role.py`. The utility:

- Requires an already-created login role; it never creates the role or sets its password.
- Refuses roles that are superusers, can create databases/roles, inherit memberships, replicate, bypass RLS, or own the application objects.
- Revokes excess privileges from the runtime role, then grants only the required database connection, schema usage, table DML, and audit identity sequence access.
- Enables RLS and creates role-scoped policies, including SELECT-only access to `schema_migrations` and SELECT/INSERT-only access to `audit_events`.
- Removes table privileges for Supabase `anon` and `authenticated` on these LicenseGuard tables. It intentionally does not alter Supabase `service_role`; keep that role's credentials private and do not use it as the LicenseGuard application login.

After creating the login role securely in the Supabase control plane, run this utility from a controlled environment with the migration-owner `DATABASE_URL` and the role name in `LICENSEGUARD_RUNTIME_DB_ROLE`:

```bash
ENVIRONMENT=production LICENSEGUARD_RUNTIME_DB_ROLE=licenseguard_runtime python scripts/provision_runtime_role.py
```

This command has not been run against the production project. The PostgreSQL CI integration test exercises this exact provisioner against a temporary login role and an isolated schema; the latest role-provisioner and restricted KMS signing tests passed.

## Production readiness enforcement

The production database startup check now refuses to proceed unless:

- The database login is a dedicated `LOGIN`, `NOINHERIT`, `NOSUPERUSER`, `NOBYPASSRLS` role with no role memberships, no database/schema CREATE privilege, no ownership of application tables, schemas, sequences, or functions, and a restricted `search_path` containing only the application schema and `pg_catalog`.
- Every required application table exists, has RLS enabled, is not owned by the runtime role, and has the exact minimum table privileges plus a policy explicitly targeting that role. Readiness also rejects excess effective privileges such as `DELETE`, `TRUNCATE`, `REFERENCES`, or `TRIGGER`, including grants inherited from `PUBLIC`.
- `schema_migrations` is read-only for the runtime role; `audit_events` is SELECT/INSERT only; other operational tables receive only the SELECT/INSERT/UPDATE operations used by the API.
- The three audit triggers exist and are enabled, and both trigger functions use an empty fixed `search_path` and are not SECURITY DEFINER functions.
- If self-hosted KMS is used, its private key table has RLS enabled, is not owned by the runtime role, and has the required runtime policy and grants.
- `private.licenseguard_rate_limits` has RLS enabled, is not owned by the runtime role, and grants only SELECT/INSERT/UPDATE/DELETE to the runtime role through its role-targeted policy.

A production connection using the Supabase `postgres` owner role will intentionally fail these checks. Apply the owner-run migrations and provision a dedicated runtime role before switching the application connection string.

## Runtime role contract

Provision a dedicated login role outside the application, using a unique secret stored only in the deployment secret manager. The role must have:

- `LOGIN`, `NOINHERIT`, `NOSUPERUSER`, `NOCREATEDB`, `NOCREATEROLE`, `NOREPLICATION`, and `NOBYPASSRLS`.
- No membership in `postgres`, `service_role`, `anon`, or `authenticated`.
- No ownership of the database, schemas, tables, sequences, functions, or policies.
- No ability to create schemas, tables, functions, extensions, roles, or publications.
- Only `CONNECT` on the application database, `USAGE` on the `public` and `private` schemas, and the table/sequence privileges listed below.

The runtime role is a trusted backend identity. It must never be exposed to a browser, client SDK, public environment variable, or untrusted worker.

## Minimum table privileges

The following is a starting privilege matrix derived from the current database access code. It must be confirmed by automated tests after the DDL/runtime split; do not treat it as an executable production migration yet.

| Table | SELECT | INSERT | UPDATE | DELETE | Reason |
|---|---:|---:|---:|---:|---|
| `licenses` | Yes | Yes | Yes | No | Issue, inspect, revoke, suspend/reactivate |
| `activations` | Yes | Yes | Yes | No | Bind, inspect, reactivate, deactivate devices |
| `activation_challenges` | Yes | Yes | Yes | No | Create, inspect, consume challenges |
| `admin_totp_uses` | Yes | Yes | Yes | No | Atomic monotonic TOTP counter upsert |
| `admin_credentials` | Yes | Yes | Yes | No | Read, provision, and revoke admin credentials |
| `audit_events` | Yes | Yes | No | No | Read and append-only audit events |
| `audit_outbox` | Yes | Yes | Yes | No | Trigger enqueue and delivery/retry state |
| `private.licenseguard_kms_keys` | Yes | Yes | Yes | No | List, create, retrieve wrapped keys, and change status |
| `private.licenseguard_rate_limits` | Yes | Yes | Yes | Yes | Atomic shared fixed-window counters and bounded cleanup of expired client buckets |
| `schema_migrations` | Yes | No | No | No | Runtime reads the applied schema version; only the migration identity writes it |

The runtime role needs read-only access to `schema_migrations` (including a SELECT RLS policy) because production startup verifies the applied version. The audit identity sequence (currently generated for `audit_events.event_id`) needs only the minimum sequence privilege required for inserts, normally `USAGE`; confirm the exact sequence name from the target database before granting it. Do not grant broad `ALL ON ALL TABLES` or `ALL ON ALL SEQUENCES`.

## RLS policy model

RLS must remain enabled on every exposed `public` table. Once the dedicated backend role exists, policies can target that role explicitly. The policy model is intentionally backend-wide because API authorization is enforced in the application layer:

- For `licenses`, `activations`, `activation_challenges`, `admin_totp_uses`, `admin_credentials`, `audit_outbox`, and `private.licenseguard_kms_keys`, permit the runtime role's required operations with `USING (true)` and `WITH CHECK (true)` as applicable.
- For `private.licenseguard_rate_limits`, permit SELECT/INSERT/UPDATE/DELETE only to the runtime role. DELETE is restricted to expired rate-limit rows by the application query; it is not granted on business or audit tables.
- For `audit_events`, permit only SELECT and INSERT for the runtime role. Keep the existing append-only UPDATE/DELETE triggers as defense in depth.
- Do not create policies for `anon` or `authenticated`. Revoke their table and schema privileges as well as relying on RLS.
- On `schema_migrations`, add only a `FOR SELECT` policy for the runtime role; keep INSERT, UPDATE, and DELETE unavailable to it.
- Keep the KMS schema non-exposed and deny access to `PUBLIC`, `anon`, and `authenticated`.

These policies do not replace API-level role checks, admin MFA, or application input validation. They are a database boundary for a trusted service identity, not an end-user tenancy model.

## Release verification checklist

- [ ] Owner-run migration/bootstrap path is separate from application startup.
- [ ] Runtime startup performs no DDL, GRANT/REVOKE, schema creation, or migration writes.
- [ ] Dedicated runtime role is `NOBYPASSRLS`, non-owner, and has no privileged role memberships.
- [ ] Every application DB operation passes using that role against PostgreSQL.
- [ ] Runtime role cannot create/alter/drop schemas, tables, functions, triggers, policies, or roles.
- [ ] Runtime role cannot update/delete audit events or delete KMS key records.
- [ ] `anon` and `authenticated` cannot access private KMS data or application tables.
- [ ] RLS and privilege checks are tested from actual role sessions, not mocked connections.
- [ ] Supabase security advisors are re-run and all applicable findings are reviewed.
- [ ] A rollback plan exists before changing the production connection string.

## PostgreSQL rate-limit backend

The API no longer depends on Redis. In production, `app.rate_limit` hashes client IPs and calls an atomic PostgreSQL upsert against `private.licenseguard_rate_limits`; the database clock defines the fixed window. A bounded cleanup CTE removes up to 50 expired buckets per request. SQLite development continues to use a bounded process-local limiter. PostgreSQL errors fail closed with HTTP 503; exceeded limits return HTTP 429 with `Retry-After`.

The runtime-role provisioner enables RLS and creates `licenseguard_runtime_rate_limits_access` for the dedicated role. The table must remain in the non-exposed `private` schema and must not be granted to `anon`, `authenticated`, or `PUBLIC`.

## Production-specific findings at last review

- The current `postgres` login has `BYPASSRLS = true`.
- Ten public tables and two private operational tables had RLS enabled without policies at the last advisor scan. This is fail-closed for ordinary roles, but does not protect against the current owner/BYPASSRLS connection.
- Two audit trigger functions in the live database were reported with mutable `search_path`. The branch code contains hardened definitions, but the live database has not received that migration.
- No production role, grants, policies, or connection string were changed as part of this design review.
