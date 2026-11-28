# Engineering roadmap

This roadmap describes the direction of the project. It is not a promise of release dates. Priorities may change based on security review, maintainer capacity, and community feedback.

## Current foundation

- Signed license issuance and verification using Ed25519.
- Verification key IDs and overlapping keyring support for signing-key rotation.
- Administrator API keys with scoped roles and TOTP MFA.
- Challenge-response device activation and device-seat management.
- Installation-bound offline leases with bounded expiry.
- SQLite and PostgreSQL persistence.
- Redis-backed shared rate limiting and authenticated Prometheus metrics.
- Append-only audit events, backup/restore tooling, and audit JSONL export.
- Python SDK and automated test coverage.

## Next engineering priorities

1. **Administrator lifecycle** — individual administrator enrollment, credential rotation, revocation, and recovery. The current helper generates scoped credentials but does not manage their lifecycle.
2. **External audit delivery** — durable delivery to object storage or SIEM with retry, delivery state, and integrity verification.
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
