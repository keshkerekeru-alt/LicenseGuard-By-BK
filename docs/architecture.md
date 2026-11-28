# LicenseGuard AI — Architecture (v0.2)

```text
Admin / Billing System
        |
        | HTTPS + Admin API key (starter only)
        v
License Issuer API ----> Ed25519 signing backend (local PEM or AWS KMS)
        |                         |
        |                         +--> SQLite license records
        |                                  |
        |                                  +--> activation seats / revocation state
        v
Signed compact token
        |
        v
Customer Application ----> Ed25519 public key embedded in client
        |
        | online verification / activation request
        v
License API ----> signature + claims + DB status + seat-limit enforcement
```

## Trust boundaries

- The issuer and private key are trusted server-side components.
- The customer application and its runtime are untrusted and may be inspected or modified.
- A valid signature proves the token was signed by the issuer and was not modified; it does not prove that the client application itself is untampered.
- High-value actions should be re-authorized by a backend service when online.
- The current SQLite implementation is a single-node MVP. Multi-instance production deployments should use PostgreSQL and explicit transactional concurrency controls.

## Token profile

Header: `{"alg":"EdDSA","kid":"<key-id>","typ":"LGT","v":1}`. Legacy headers without `kid` resolve to the `legacy` key.

Claims: `iss`, `aud`, `sub`, `jti`, `iat`, `nbf`, `exp`, `product_id`, `features`, `max_devices`, `schema_version`.

The payload is canonicalized JSON and signed using Ed25519. The token is not encrypted; do not put secrets or unnecessary personal data in claims.

## Implemented components

- License Issuer: Ed25519-signed license issuance; private key remains server-side.
- Verification: validates signature, required claims, issuer/audience, expiry, product, and matching persisted license record.
- Activation Manager: transactional SQLite seat allocation; short-lived single-use challenges; Ed25519 proof of installation-key possession; immutable public-key binding per license installation.
- License Lifecycle Manager: server-side suspension/reactivation metadata, permanent revocation, searchable administrator listing, and atomic audit records; online verification and activation reject suspended or revoked licenses.
- Signing Key Manager: key-ID-aware signing and verification; optional AWS KMS Ed25519 signing and multi-key verification ring for staged key rotation.

## Planned components

- Add authenticated deactivation and recovery flow; challenge-based public-key binding is now implemented.
- Audit Manager: append-only security events with secret redaction.
- Admin Security: RBAC, MFA, rate limits, and key lifecycle.
- Bounded offline leases and client SDKs.
- PostgreSQL migrations and multi-instance deployment hardening.
- Automated key lifecycle scheduling and managed KMS key retirement.


## Offline leases

Offline operation uses a distinct `LGL` token type to prevent confusion with ordinary `LGT` license tokens. The lease is issued only after server-side verification and an existing activation lookup. It is bound to the activation public-key fingerprint and capped by both the requested duration (maximum seven days) and the license expiry. Offline revocation remains delayed until reconnection or lease expiration. See `docs/offline-lease.md`.
