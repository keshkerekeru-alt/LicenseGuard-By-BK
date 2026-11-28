# LicenseGuard AI — Architecture (v0.1)

```text
Admin / Billing System
        |
        | HTTPS + Admin API key (starter only)
        v
License Issuer API ----> Ed25519 private key (server secret / future KMS-HSM)
        |
        | signed compact token
        v
Customer Application ----> Ed25519 public key embedded in client
        |
        | local signature + claims verification
        v
Feature entitlement decision
```

## Trust boundaries

- The issuer and private key are trusted server-side components.
- The customer application and its runtime are untrusted and may be inspected or modified.
- A valid signature proves the token was signed by the issuer and was not modified; it does not prove that the client application itself is untampered.
- High-value actions should be re-authorized by a backend service when online.

## Token profile

Header: `{"alg":"EdDSA","typ":"LGT","v":1}`.

Claims: `iss`, `aud`, `sub`, `jti`, `iat`, `nbf`, `exp`, `product_id`, `features`, `max_devices`, `schema_version`.

The payload is canonicalized JSON and signed using Ed25519. The token is not encrypted; do not put secrets or unnecessary personal data in claims.

## Planned components

- Activation Manager: transactional seat allocation and installation public-key binding.
- Revocation Manager: server-side denylist and bounded offline lease.
- Audit Manager: append-only security events with secret redaction.
- Admin Security: RBAC, MFA, rate limits, and key lifecycle.
- Client SDKs: public-key verification for supported languages.
