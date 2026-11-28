## Unreleased

- Add a database-backed administrator credential registry with encrypted TOTP seeds, scoped role updates, revocation, and audit events.
- Add MFA-protected administrator credential management endpoints and last-admin lockout safeguards.
- Preserve environment-managed credentials as the bootstrap and compatibility path.

# Changelog

All notable project changes will be documented here.

This project is under active development. Until the first versioned release is published, changes are tracked under **Unreleased**.

## Unreleased

- Added a one-time scoped administrator credential generator for API keys, SHA-256 digests, and TOTP enrollment.
- Hardened administrator configuration parsing to reject unknown/empty/duplicate roles, unsafe key IDs, duplicate API-key digests, and oversized API-key inputs before authorization.
- Added administrator credential rotation and revocation procedures, including rolling-deployment guidance and explicit documentation of the current configuration-managed limitation.
- Repaired README formatting and aligned the roadmap with implemented license lifecycle features.
- Added CI verification that the standalone Python SDK installs and imports as a package.

- Ed25519-signed license issuance and verification with key IDs and verification keyring support.
- TOTP-protected, role-scoped administrator operations.
- Challenge-response device activation, device seat management, and auditable deactivation.
- Installation-bound offline leases with bounded validity.
- SQLite and PostgreSQL persistence, Redis-backed rate limiting, and authenticated Prometheus metrics.
- Append-only audit records, backup/restore scripts, and JSONL audit export.
- Synchronous Python SDK with device activation support.
- Expanded public documentation, contribution guidelines, and GitHub issue / pull-request templates.
