# Changelog

All notable project changes will be documented here.

This project is under active development. Until the first versioned release is published, changes are tracked under **Unreleased**.

## Unreleased

- Added a one-time scoped administrator credential generator for API keys, SHA-256 digests, and TOTP enrollment.

- Ed25519-signed license issuance and verification with key IDs and verification keyring support.
- TOTP-protected, role-scoped administrator operations.
- Challenge-response device activation, device seat management, and auditable deactivation.
- Installation-bound offline leases with bounded validity.
- SQLite and PostgreSQL persistence, Redis-backed rate limiting, and authenticated Prometheus metrics.
- Append-only audit records, backup/restore scripts, and JSONL audit export.
- Synchronous Python SDK with device activation support.
- Expanded public documentation, contribution guidelines, and GitHub issue / pull-request templates.
