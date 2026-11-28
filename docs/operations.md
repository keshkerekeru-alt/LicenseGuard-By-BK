# Operations: backup, restore, and audit export

These utilities require Python 3.11+, the project dependencies, and PostgreSQL client tools (pg_dump and/or pg_restore). Run them from the repository root.

## PostgreSQL backup

Set DATABASE_URL in the environment and choose a new destination path:

~~~bash
export DATABASE_URL='postgresql://licenseguard:REDACTED@db.example:5432/licenseguard?sslmode=require'
python scripts/backup_postgres.py --output /secure-backups/licenseguard-2026-11-28.dump
~~~

The script creates a PostgreSQL custom-format dump and a sibling .manifest.json containing the SHA-256 checksum, byte size, timestamp, and non-secret source database identity. Files are created with owner-only permissions (0600); existing backup or manifest paths are never overwritten. The database password is passed to PostgreSQL client tools through PGPASSWORD, not command-line arguments.

Copy both files to separately controlled, encrypted, off-host storage. This script does not encrypt the backup at rest or upload it to object storage. Apply your organization's retention policy and monitor backup job exit status.

## Restore

Restore into a newly created, empty target database. The target is selected using DATABASE_URL; the restore command requires an explicit confirmation flag:

~~~bash
export DATABASE_URL='postgresql://licenseguard:REDACTED@restore-db.example:5432/licenseguard_restore?sslmode=require'
python scripts/restore_postgres.py --backup /secure-backups/licenseguard-2026-11-28.dump --confirm-restore
~~~

The utility verifies the adjacent manifest checksum and size before running pg_restore. It uses --single-transaction, --exit-on-error, --no-owner, and --no-acl; it does not drop or clean existing objects. A non-empty target may fail on object conflicts, so use a fresh database. Provision roles, grants, extensions, and infrastructure separately. Test restores regularly and verify application readiness and license records before switching traffic.

## Audit JSONL export

Set DATABASE_URL for PostgreSQL, or leave it unset to use the configured SQLite database path:

~~~bash
python scripts/export_audit_jsonl.py --output /secure-audit/licenseguard-audit.jsonl --batch-size 1000
~~~

The exporter captures a high-water event ID, reads append-only events in ascending order in bounded batches, and creates a SHA-256 manifest. Events appended after the high-water mark are included in the next export. Files are created with owner-only permissions and existing paths are not overwritten.

Send the JSONL file and manifest to separately controlled append-only/WORM storage or a SIEM. A checksum stored beside the export detects accidental corruption but is not independently tamper-proof if an attacker can alter both files. Keep the external destination's access controls and retention protections separate from the LicenseGuard database credentials.

## Recovery drill

At least periodically:
1. Create a backup and confirm both dump and manifest are present.
2. Restore to a new isolated PostgreSQL database.
3. Confirm /health and /ready respond successfully against the restored deployment.
4. Verify expected license, activation, and audit-event counts.
5. Record restore duration and the backup's recovery point; investigate missing or stale backups.

Never test restore against the live production database.


## External audit delivery

See [external audit delivery](external-audit-delivery.md) for the transactional outbox, HMAC-signed HTTPS SIEM forwarder, retry policy, and dead-letter handling. Schedule `scripts/deliver_audit_events.py` as a separate worker; it is not started inside the API process.
