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

## Known limitations in v0.1

- No persistent license database or revocation registry yet.
- No activation endpoint or transactional device-seat enforcement yet.
- Admin authentication is a single API key, not production RBAC/MFA.
- No built-in rate limiting, audit log persistence, KMS integration, or key rotation.
- Verification relies on the client/server clock for time claims.

Do not deploy this starter as a production DRM service until these controls are implemented and independently reviewed.
