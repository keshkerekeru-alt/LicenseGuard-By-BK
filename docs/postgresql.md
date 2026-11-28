# PostgreSQL deployment and migration notes

LicenseGuard supports two database backends:

- SQLite when DATABASE_URL is empty. This remains the local-development and lightweight single-instance default.
- PostgreSQL when DATABASE_URL contains a PostgreSQL connection URI. PostgreSQL is the recommended backend for production and multi-worker deployments.

## Configuration

Set DATABASE_URL in the deployment secret manager, for example:

    postgresql://licenseguard:strong-password@db.example.internal:5432/licenseguard?sslmode=require

Do not commit credentials. Use a dedicated database role with only the required schema permissions. Back up the database and test restoration before production use.

## Schema management

At startup, initialize_database() applies idempotent schema creation and records schema version 1 in schema_migrations. Existing SQLite databases retain their data; the activation public-key column is added when missing. PostgreSQL uses CREATE TABLE IF NOT EXISTS and ALTER TABLE ... ADD COLUMN IF NOT EXISTS so deployments can start from an empty database or upgrade the initial schema.

For controlled production upgrades, take a backup first and deploy schema changes before application code that depends on them. Do not manually edit the schema_migrations table.

## Concurrency guarantees

For PostgreSQL, activation transactions lock the parent license row using SELECT ... FOR UPDATE. Requests activating different installations against the same license therefore serialize before checking and allocating device seats. The same lock is used by the legacy database helper. TOTP replay prevention uses a conditional INSERT ... ON CONFLICT ... DO UPDATE ... WHERE ... RETURNING statement, making acceptance atomic across workers.

SQLite continues to use BEGIN IMMEDIATE and is intended for local development or a single application instance.

## Audit log

Both backends install database triggers that reject ordinary UPDATE and DELETE operations on audit_events. This is not protection against a database owner or superuser who can disable triggers or alter the schema. Export security events to separately controlled storage/SIEM for stronger retention guarantees.

## Remaining production controls

- Configure TLS to PostgreSQL (sslmode=require or stricter, as supported by the deployment).
- Restrict network access to the application and database subnets.
- Store signing keys and administrator secrets in a secret manager or KMS/HSM.
- Use connection pooling sized for the database connection limit.
- Configure shared rate limiting at a trusted reverse proxy or Redis; the current application limiter is process-local.
- Monitor connection failures, lock waits, storage growth, and backup health.
