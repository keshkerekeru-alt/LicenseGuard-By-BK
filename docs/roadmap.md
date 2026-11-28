# Engineering roadmap

This roadmap describes the direction of the project. It is not a promise of release dates. Priorities may change based on security review, maintainer capacity, and community feedback.

## Current foundation

- Signed license issuance and verification using Ed25519.
- Verification key IDs and overlapping keyring support for signing-key rotation.
- Environment-managed bootstrap administrator keys plus database-managed credentials with scoped roles, encrypted TOTP seeds, MFA-protected create/list/update/revoke endpoints, and last-admin safeguards.
- Challenge-response device activation and device-seat management.
- Installation-bound offline leases with bounded expiry.
- SQLite and PostgreSQL persistence.
- Redis-backed shared rate limiting and authenticated Prometheus metrics.
- Append-only audit events, a transactional delivery outbox, HMAC-signed HTTPS SIEM forwarding with retries/dead-letter state, backup/restore tooling, and audit JSONL export.
- Python SDK and automated test coverage.

## Next engineering priorities

1. **Administrator identity hardening** — bootstrap migration, approval and recovery workflows, TOTP recovery, and safe encryption-key rotation. Database-managed credential creation, role updates, and revocation are now implemented; bootstrap credentials remain configuration-managed.
2. **External audit delivery validation** — staging SIEM verification, automated dead-letter replay, delivery integrity checks, and optional immutable object-storage archival. The transactional outbox and signed HTTPS webhook forwarder are implemented.
3. **Integration validation** — repeatable end-to-end tests against real AWS KMS test resources. SQLite, PostgreSQL, and Redis are covered in CI; live AWS KMS signing is not.
4. **Deployment reference** — container/deployment examples, TLS termination, secrets management, migrations, backup scheduling, and disaster-recovery exercises.
5. **Additional SDKs** — evaluate .NET, Java, and JavaScript/TypeScript client libraries based on demand.

## Security principles

- Keep signing private keys out of client applications.
- Fail closed for privileged operations and authorization checks.
- Never log bearer tokens, private keys, API keys, or installation signatures.
- Treat offline revocation as bounded by the lease lifetime; an offline client cannot receive an immediate server-side revocation.
- Document limitations honestly. Client-side software controls cannot provide unbreakable DRM.

## Contributing to the roadmap

Open a feature request with the use case, expected behavior, and security/operational impact. See [CONTRIBUTING.md](../CONTRIBUTING.md).
