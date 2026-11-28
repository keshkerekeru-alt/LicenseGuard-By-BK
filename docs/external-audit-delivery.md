# External audit delivery

LicenseGuard writes every immutable audit event to a transactional outbox in the same database transaction. A database trigger covers all audit inserts, including events written by internal lifecycle operations. The forwarder delivers events to an operator-managed SIEM or HTTPS ingestion endpoint.

## Configure

Set these environment variables for the forwarder process:

```dotenv
AUDIT_WEBHOOK_URL=https://siem.example.com/ingest/licenseguard
AUDIT_WEBHOOK_SECRET=<random-secret-at-least-32-bytes>
```

Generate a secret with a cryptographically secure generator and store it in the deployment secret manager. Do not commit it to source control. The forwarder refuses non-HTTPS URLs.

## Run

Install the project dependencies and run the worker periodically:

```bash
python scripts/deliver_audit_events.py --limit 100 --timeout 10
```

Schedule it with a service manager or cron (for example, once per minute). Database row locking and short claim leases coordinate concurrent workers. The worker exits non-zero if any event in the batch fails.

## Receiver verification and deduplication

Each request is JSON and includes:

- `X-LicenseGuard-Event-ID`: stable audit event ID; use it as the deduplication key.
- `Idempotency-Key`: the same stable ID in an HTTP idempotency format.
- `X-LicenseGuard-Timestamp`: Unix timestamp.
- `X-LicenseGuard-Signature`: `sha256=<hex>`, HMAC-SHA256 over the UTF-8 bytes of `<timestamp>.<raw-request-body>`.

The receiver should reject stale timestamps (for example, older than five minutes), compare signatures in constant time, and persist the event ID atomically with its ingestion. Delivery is **at least once**, not exactly once: if the receiver accepts an event but the response is lost, LicenseGuard retries it. Deduplication is mandatory.

## Retry and operations

- Failed deliveries use exponential retry delay, capped at one hour.
- After 12 failed attempts, an event is moved to the dead-letter state and is not retried automatically.
- A claim lease allows recovery if a worker crashes mid-delivery.
- The original `audit_events` table remains append-only. Outbox delivery metadata is separate and mutable.
- `app.db.audit_delivery_status()` exposes aggregate pending, delivered, and dead-letter counts for operational checks.

Inspect dead-letter records directly in the database, resolve the endpoint or secret issue, then use an approved operational replay procedure. Do not edit or delete the original audit event. Automated dead-letter replay and a management API are not yet provided.

The forwarder is a scheduled process, not an API request handler. Keep the webhook endpoint trusted and operator-controlled. The worker does not provide an object-storage archive or guarantee remote SIEM retention; configure retention and backups at the receiving system.
