# Security Policy

## Supported scope

Report vulnerabilities affecting LicenseGuard AI's own code, API, signing, or validation behavior. Do not test systems or software you do not own or have explicit permission to assess.

## Critical design rules

1. Never embed the Ed25519 private key in a client binary, mobile app, desktop package, repository, or log.
2. Use a KMS/HSM or managed secret store for production signing.
3. Require HTTPS and strong authentication for every administrative operation.
4. Keep verification keys public; use the signed token `kid` header and overlapping verification keyrings during rotation.
5. Apply rate limits, request-size limits, monitoring, and audit logging at the deployment boundary.
6. Treat device fingerprints as risk signals, not cryptographic identity. Prefer per-installation key pairs protected by the operating system keystore.
7. Offline clients cannot learn about a new revocation until reconnecting; enforce a short offline lease where this matters.
8. Anti-tamper checks are defense-in-depth and must not replace server-side authorization.

## Current MVP controls

- Ed25519 token signing and signature verification with key IDs; legacy tokens without `kid` remain supported.
- Optional AWS KMS Ed25519 signing adapter; local PEM signing remains available for development.
- Persistent SQLite license records.
- Transactional device-seat allocation within a single SQLite database.
- Server-side suspension and revocation state checked during online verification, activation, and new offline-lease issuance.\n- Role-scoped administrator API keys for license listing, inspection, suspension/reactivation, device management, issuance, revocation, and audit reading; lifecycle state changes append audit events transactionally.
- Role-scoped administrator API keys for license listing, inspection, issuance, suspension/reactivation, device management, revocation, and audit reading.
- TOTP MFA is required for every privileged administrator API request, including legacy single-key mode; accepted TOTP time steps are stored to prevent replay.
- Fixed-window rate limiting on `/v1/*` API paths, with HTTP 429 responses.
- Bounded API request bodies (default 1 MiB), no-store cache headers for API responses, and baseline browser security headers.
- Separate liveness (`/health`) and readiness (`/ready`) probes.
- Fail-closed production startup checks requiring PostgreSQL, Redis, AWS KMS, a verification keyring, and scoped MFA-protected administrator credentials. Optional Redis uses an atomic Lua script to share counters across workers and instances; a bounded process-local fallback is used if Redis is unavailable.
- PostgreSQL custom-format backup utility with SHA-256 manifest and owner-only file permissions.
- Restore utility requiring explicit confirmation, manifest verification, and single-transaction restore into a target database.
- Chronological, bounded-batch audit JSONL export with a high-water mark and SHA-256 manifest.

## Production deployment requirements

Set `ENVIRONMENT=production` only after configuring PostgreSQL, Redis, AWS KMS Ed25519 signing, `LICENSE_VERIFY_KEYS_JSON`, and `ADMIN_API_KEYS_JSON`. The application refuses startup when these production prerequisites are missing. Configure TLS at a trusted reverse proxy; set `HSTS_ENABLED=true` only when all served traffic is HTTPS and subdomains are covered. Use `/health` for liveness and `/ready` for readiness.

## Known limitations

- SQLite is intended for local/single-instance MVP use; production multi-instance deployments should use PostgreSQL and tested transaction/locking semantics.
- Device activations are now bound to installation-generated Ed25519 public keys using short-lived, single-use challenges. This proves possession of the private key, but it is not hardware-backed attestation and cannot stop a fully compromised client from invoking or extracting its key.
- Administrator RBAC is currently role-scoped API keys, not individual user accounts or managed sessions. TOTP shared secrets are configured through environment variables; protect them in a secret manager, keep them separate from API keys, and provision recovery procedures.
- Without `RATE_LIMIT_REDIS_URL`, rate limiting is process-local and resets on restart. With Redis configured, counters are shared across instances. If Redis becomes unavailable, each process falls back to its own bounded in-memory counters, so global enforcement is temporarily weakened. The limiter ignores forwarded IP headers by design; only trust client IP headers behind a proxy that strips and rewrites them.
- Audit events are stored in the same SQLite database and are not tamper-proof against database-owner access; export them to separately controlled storage.
- No individual administrator accounts/session management or automatic scheduled KMS key creation/rotation. KMS provisioning, IAM policy, and key retirement remain operator responsibilities. TOTP is a second factor but does not replace phishing-resistant hardware-backed authentication for high-assurance deployments.
- Verification relies on server-side clock for online API checks; offline clients need a separately designed lease and clock-rollback strategy.
- Automated tests run through GitHub Actions; a successful CI run is required for each release.

Do not deploy this starter as a production DRM service until these controls are implemented, tested, and independently reviewed.


## Offline lease considerations

Offline leases are separate Ed25519-signed `LGL` tokens, limited to 300–604800 seconds and never beyond the license expiry. They are issued only for an active server-side activation and bind to the SHA-256 fingerprint of that activation's installation public key. Revocation cannot be delivered to an offline client until reconnect or lease expiry. Clients must validate the pinned issuer and audience, signature, time claims, installation ID, and the public-key fingerprint derived from the locally stored installation private key. Device binding is not hardware-backed attestation; a compromised client can still patch enforcement or roll back its clock.
