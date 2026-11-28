# Security Policy

## Supported scope

Report vulnerabilities affecting LicenseGuard AI's own code, API, signing, or validation behavior. Do not test systems or software you do not own or have explicit permission to assess.

## Critical design rules

1. Never embed the Ed25519 private key in a client binary, mobile app, desktop package, repository, or log.
2. Use a KMS/HSM or managed secret store for production signing.
3. Require HTTPS and strong authentication for every administrative operation.
4. Keep verification keys public; rotate keys using explicit key IDs in a future token version.
5. Apply rate limits, request-size limits, monitoring, and audit logging at the deployment boundary.
6. Treat device fingerprints as risk signals, not cryptographic identity. Prefer per-installation key pairs protected by the operating system keystore.
7. Offline clients cannot learn about a new revocation until reconnecting; enforce a short offline lease where this matters.
8. Anti-tamper checks are defense-in-depth and must not replace server-side authorization.

## Current MVP controls

- Ed25519 token signing and signature verification.
- Persistent SQLite license records.
- Transactional device-seat allocation within a single SQLite database.
- Server-side revocation state checked during online verification and activation.
- Admin API-key protection for issue and revoke operations.

## Known limitations

- SQLite is intended for local/single-instance MVP use; production multi-instance deployments should use PostgreSQL and tested transaction/locking semantics.
- Device activations are now bound to installation-generated Ed25519 public keys using short-lived, single-use challenges. This proves possession of the private key, but it is not hardware-backed attestation and cannot stop a fully compromised client from invoking or extracting its key.
- Admin authentication is a single API key, not production RBAC/MFA.
- No built-in rate limiting, audit log persistence, KMS/HSM integration, key rotation, bounded offline lease, or authenticated device deactivation/recovery.
- Verification relies on server-side clock for online API checks; offline clients need a separately designed lease and clock-rollback strategy.
- Tests have been added but must be run in a provisioned Python environment before release.

Do not deploy this starter as a production DRM service until these controls are implemented, tested, and independently reviewed.
