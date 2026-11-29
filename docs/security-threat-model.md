# Security threat model

This document records the intended security boundaries and residual risks of LicenseGuard. It is an engineering aid, not a formal certification or independent penetration-test report.

## Assets

| Asset | Security objective |
|---|---|
| License-signing private key | Confidentiality and integrity; never disclose to clients |
| Administrator API keys | Confidentiality; least-privilege use |
| Administrator TOTP seeds | Confidentiality; protect separately from API keys |
| License records and device bindings | Integrity and availability |
| Audit events | Integrity and restricted access |
| Client installation private keys | Confidentiality on the customer device |
| Signed license and offline-lease tokens | Integrity and bounded validity |

## Trust boundaries

1. **Client application to API:** clients are untrusted. Treat license tokens and installation IDs as bearer or identifying inputs, validate all claims, and require proof of possession for device binding.
2. **Administrator to API:** privileged requests require a scoped API key and a single-use TOTP step. Administrative endpoints must not be exposed without HTTPS.
3. **API to database:** the database is trusted for authoritative online license state, activation-seat allocation, replay tracking, and audit persistence. Restrict database credentials and network access.
4. **API to signing service:** signing keys remain server-side. The optional AWS KMS adapter moves private-key operations to a managed key service; IAM permissions must be limited to the required key.
5. **API to PostgreSQL:** PostgreSQL stores authoritative license state and shared atomic rate-limit counters in the private `licenseguard_rate_limits` table. Use a dedicated least-privilege runtime role and TLS; never connect the application with the Supabase owner identity.

## Threats and controls

| Threat | Existing control | Residual risk |
|---|---|---|
| Forged or modified license | Ed25519 signatures; clients verify with public keys | A compromised client can bypass its own checks |
| Signing-key disclosure | Server-side key handling; optional AWS KMS or database-backed self-hosted software KMS with AES-256-GCM envelope protection | Local PEM and self-hosted KMS depend on host, database, master-key custody, backup, and recovery security; the self-hosted KMS is not an HSM and does not provide hardware isolation |
| Stolen administrator API key | Scoped roles, TOTP MFA, one-use TOTP counters | Theft of both API key and TOTP seed enables privileged access |
| TOTP replay | Database-backed monotonic counter per administrator ID | Clock drift can cause valid codes to be rejected |
| Excess device activations | Transactional seat allocation and row locking | Database compromise can alter authoritative state |
| Unauthorized device-key replacement | Challenge-response proof and bound public key | Malware controlling the installation can use its private key |
| Offline license abuse after suspension | Bounded offline lease expiry | Disconnected clients cannot receive immediate revocation or suspension |
| Request flooding | Shared PostgreSQL fixed-window rate limiting and bounded request bodies; production fails closed with HTTP 503 when PostgreSQL rate-limit storage is missing or unavailable | Distributed attacks and proxy/client-IP attribution remain operational risks; process-local fallback is development-only |
| Audit tampering | Append-only triggers and export procedures | Database/filesystem owners can bypass application-level controls |
| Secret leakage in logs | Sensitive values excluded from audit events and SDK exception messages | Operators must also configure reverse-proxy and infrastructure logs safely |

## Operational requirements

- Enforce HTTPS for every non-loopback deployment.
- Keep API keys, TOTP seeds, signing keys, database credentials, and KMS master keys in a secret manager.
- Use PostgreSQL-backed shared rate limiting for multi-instance production deployments.
- Prefer AWS KMS or an equivalent managed HSM for production signing.
- Restrict administrator roles; avoid wildcard access except for a controlled break-glass credential.
- Back up the database, protect backup encryption keys, and test restoration.
- Export audit events to a separately controlled destination for stronger tamper resistance.
- Monitor readiness, authentication failures, rate limiting, signing failures, and backup outcomes.
- Patch dependencies and review changes to cryptographic, authentication, and authorization code.

## Explicit non-goals and limitations

- LicenseGuard does not make client-side enforcement unpatchable and does not promise unbreakable DRM.
- Offline clients cannot learn about a server-side revocation or suspension until they reconnect or their lease expires.
- Application-level append-only audit controls do not protect against a database or host administrator with unrestricted access.
- Database-managed administrator credentials are supported, but bootstrap credentials remain configuration-managed and self-service enrollment, recovery, and automatic rotation are not implemented.
- CI coverage is not a substitute for a production security assessment, live KMS validation, or penetration testing.

## Reporting a vulnerability

Do not publish exploit details in a public issue. Follow the private reporting instructions in [SECURITY.md](../SECURITY.md). Include affected versions, prerequisites, impact, and a minimal reproduction where possible. Do not include real customer tokens, private keys, or credentials.
