# LicenseGuard by BK

**A self-hosted software licensing API for signed licenses, device activation, offline leases, and auditable administration.**

[![CI](https://github.com/keshkerekeru-alt/LicenseGuard-By-BK/actions/workflows/tests.yml/badge.svg)](https://github.com/keshkerekeru-alt/LicenseGuard-By-BK/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![API](https://img.shields.io/badge/API-FastAPI-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Cryptography](https://img.shields.io/badge/Signing-Ed25519-5B4B8A)](https://ed25519.cr.yp.to/)

LicenseGuard helps software developers issue and verify signed licenses, bind activations to installation keys, control device seats, and operate licensing infrastructure with audit trails.

> **Project status:** active development. The repository contains a working API, a Python SDK, automated tests, and production-oriented deployment guidance. It is not yet a turnkey hosted service; production deployment and real cloud/KMS integration must be configured and validated by the operator.

## At a glance

| Capability | What it provides |
| --- | --- |
| Signed licenses | Ed25519-signed claims with key IDs and verification key rotation |
| Device activation | Challenge-response proof using an installation Ed25519 key pair |
| Device seats | Concurrent seat-limit enforcement and auditable deactivation |
| License lifecycle | Search, inspect, suspend, and reactivate licenses with audited state changes |
| Offline access | Installation-bound offline leases with bounded validity |
| Administration | Role-scoped API keys, TOTP MFA, and database-backed credential management |
| Self-hosted KMS | AES-256-GCM key vault, Ed25519 signing keys, and authenticated key lifecycle endpoints |
| Auditability | Append-only audit records and JSONL export procedures |
| Operations | PostgreSQL-backed rate limiting, Prometheus metrics, backup and restore guidance |
| Python integration | Synchronous Python SDK for API and device activation workflows |

## Who this is for

- Independent software vendors (ISVs) adding licensing to desktop or server products.
- Developers who need signed license tokens and online verification.
- Teams that need device limits, offline grace periods, administrator MFA, and audit records.
- Operators who want to self-host the licensing service rather than depend on a proprietary licensing platform.

## Start here

1. Read the [architecture overview](docs/architecture.md).
2. Follow the [Quick start](#quick-start) to run the API locally.
3. Explore the [API endpoints](#api) and the [Python SDK](docs/python-sdk.md).
4. Review the [production configuration](#production-configuration) and [security policy](SECURITY.md) before exposing any instance to the internet.

## Documentation

- [Architecture and trust boundaries](docs/architecture.md)
- [Device activation protocol](docs/device-activation.md)
- [License lifecycle administration](docs/license-lifecycle.md)
- [Administrator credential lifecycle](docs/credential-management.md)
- [Offline lease behavior and limitations](docs/offline-lease.md)
- [Signing key management and rotation](docs/signing-key-management.md)
- [Self-hosted KMS](docs/self-hosted-kms.md)
- [Python SDK usage](docs/python-sdk.md)
- [PostgreSQL deployment notes](docs/postgresql.md)
- [Backup, restore, and audit delivery](docs/operations.md)
- [Monitoring and Prometheus metrics](docs/monitoring.md)
- [External audit delivery to SIEM](docs/external-audit-delivery.md)
- [Security policy and vulnerability reporting](SECURITY.md)
- [Security threat model and residual risks](docs/security-threat-model.md)
- [Contributing guidelines](CONTRIBUTING.md)

## License

This repository is publicly viewable but proprietary. The [LICENSE](LICENSE) file grants only limited personal, non-commercial evaluation rights. Commercial use, redistribution, modification, and production deployment require prior written permission from the copyright holder. This is not an OSI-approved open-source license.

## Security model

- Ed25519 signatures with key IDs (`kid`); the private signing key stays on the server. Supports local PEM signing, an optional AWS KMS adapter, and a database-backed self-hosted KMS protected by an externally supplied master key.
- Client applications receive only public verification keys. A multi-key verification ring supports safe overlap during key rotation.
- Signed claims include issuer, audience, subject, token ID, validity window, product, features, device limit, and schema version.
- Issuance and revocation require role-scoped administrator credentials and TOTP MFA.
- License records and device activations use SQLite by default; set `DATABASE_URL` to use PostgreSQL for production and multi-instance deployments.
- Activation seat allocation uses `BEGIN IMMEDIATE` on SQLite and a PostgreSQL `SELECT ... FOR UPDATE` lock on the parent license row to prevent concurrent requests from exceeding the device limit.
- Online verification checks the server-side license record, suspension state, and revocation state.
- PostgreSQL-backed rate limiting shares atomic fixed-window counters across workers and application instances. In production, the counters are stored in the private Supabase schema and the API fails closed with HTTP 503 if PostgreSQL is unavailable.
- This is a starter implementation, not unbreakable DRM. Offline revocation cannot take effect until a client reconnects or its offline lease expires.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e ".[dev]"
cp .env.example .env
python scripts/generate_keys.py
```

Set `LICENSE_SIGNING_PRIVATE_KEY` and `LICENSE_VERIFY_PUBLIC_KEY` in `.env` from the generated output for local development. For AWS KMS, install `pip install -e ".[kms]"`, configure `AWS_KMS_KEY_ID`, `AWS_REGION`, `LICENSE_SIGNING_KID`, and `LICENSE_VERIFY_KEYS_JSON`; see [Signing key management](docs/signing-key-management.md). Generate an MFA secret with `python scripts/generate_admin_totp.py`, add it as `ADMIN_TOTP_SECRET`, and set a long random `ADMIN_API_KEY`. For scoped administrator access, configure `ADMIN_API_KEYS_JSON` with key IDs, SHA-256 digests, roles (`license:issue`, `license:revoke`, `license:read`, `license:suspend`, `license:manage_devices`, `audit:read`, or `*`), and a unique Base32 `totp_secret` per administrator key. When `ADMIN_API_KEYS_JSON` is non-empty, the legacy key and `ADMIN_TOTP_SECRET` are ignored. Keep all secrets in a secret manager; never commit them. SQLite is the default database. Set `DATABASE_URL` to a PostgreSQL URI to switch backends. For shared rate limiting across workers and instances, configure `DATABASE_URL` to PostgreSQL; the API uses `private.licenseguard_rate_limits` with atomic upserts. Configure `RATE_LIMIT_REQUESTS` and `RATE_LIMIT_WINDOW_SECONDS` as required.

Run:

```bash
uvicorn app.main:app --reload
```

API docs: http://127.0.0.1:8000/docs

## API

- `GET /health` — liveness check (does not test dependencies)
- `GET /ready` — readiness check (database and verification-key configuration; production also checks signing-key availability)
- `POST /v1/licenses/issue` — issue a signed license (requires `license:issue` role and both `X-Admin-API-Key` and `X-Admin-TOTP` headers)
- `POST /v1/licenses/verify` — verify signature, claims, database record, and revocation status
- `POST /v1/licenses/activation-challenge` — issue a short-lived, single-use challenge for an installation
- `POST /v1/licenses/activate` — verify installation-key proof, bind the public key, and enforce the device-seat limit
- `POST /v1/licenses/offline-lease` — issue a 5-minute to 7-day Ed25519-signed offline lease for an activated installation
- `GET /v1/licenses` — search and cursor-paginate license records (requires `license:read` role and administrator headers)
- `GET /v1/licenses/{license_id}` — inspect a license and its current lifecycle status (requires `license:read` role and administrator headers)
- `POST /v1/licenses/{license_id}/suspend` — temporarily suspend a license (requires `license:suspend` role and administrator headers; optional `reason` query parameter)
- `POST /v1/licenses/{license_id}/reactivate` — reactivate a suspended license (requires `license:suspend` role and administrator headers)
- `POST /v1/licenses/{license_id}/revoke` — revoke a license (requires `license:revoke` role and both administrator headers)
- `GET /v1/licenses/{license_id}/devices` — list active and deactivated device bindings without exposing installation public keys (requires `license:manage_devices` role and both administrator headers)
- `POST /v1/licenses/{license_id}/devices/{installation_id}/deactivate` — deactivate a device and release its seat while retaining a revocation timestamp (requires `license:manage_devices` role and both administrator headers)
- `GET /v1/admin/audit-events` — read append-only audit events (requires `audit:read` role and both administrator headers; supports `limit` and `before_event_id` pagination)
- `GET /v1/admin/kms/keys`, `POST /v1/admin/kms/signing-keys`, `POST /v1/admin/kms/encryption-keys`, `PATCH /v1/admin/kms/keys/{key_id}` — manage KMS keys (requires `admin:manage` and both administrator headers; see [Self-hosted KMS](docs/self-hosted-kms.md))

All privileged administrator endpoints require a six-digit TOTP code in `X-Admin-TOTP`. Codes use 30-second steps, accept a one-step clock-skew window, and each accepted time step can be used only once per administrator key. The authenticator app is enrolled using the provisioning URI from `scripts/generate_admin_totp.py`. Keep the TOTP secret separate from the API key. All `/v1/*` API paths are limited per source IP and reject request bodies larger than `MAX_REQUEST_BODY_BYTES` (default 1 MiB) with HTTP `413`. Security headers are applied to responses; API responses include `Cache-Control: no-store`. Enable `HSTS_ENABLED=true` only when HTTPS is enforced by a trusted TLS-terminating proxy. Defaults are 60 requests per 60-second fixed window. A rejected request receives HTTP `429` and a `Retry-After` header. `/health` is excluded.

Example issue request:

```json
{
  "subject": "customer-123",
  "product_id": "desktop-pro",
  "features": ["export", "reports"],
  "max_devices": 2,
  "expires_in_seconds": 2592000,
  "license_id": null
}
```

Device activation uses a two-step challenge protocol. First request `/v1/licenses/activation-challenge` with the license token and installation ID. Then sign the returned challenge using an Ed25519 key pair generated locally on that installation, and submit the challenge ID, base64url public key, and base64url signature to `/v1/licenses/activate`. The server binds that public key to the activation and rejects key replacement. See [Device activation protocol](docs/device-activation.md) for the exact signed message and client example.

Generate a random installation ID per app installation and store it with the private key using the operating system's secure storage where available. Do not treat MAC addresses, IP addresses, CPU serial numbers, or other spoofable hardware identifiers as the sole identity factor.

The returned license token is a bearer credential. Do not expose it in logs or support tickets.

## Configuration

See `.env.example`. Never commit real private keys, API keys, or production secrets. Follow the [administrator credential lifecycle guide](docs/credential-management.md) to create, rotate, and revoke scoped administrator credentials safely. Audit events record event type, outcome, license ID, installation ID, and minimal non-secret details. Token strings, private keys, signatures, and API keys are never written to the audit log. SQLite triggers prevent normal UPDATE/DELETE operations, but this is not tamper-proof against an attacker with filesystem/database-owner access. In production, export logs to a separately controlled append-only or SIEM system. For production signing, configure exactly one supported backend: AWS KMS, the self-hosted software KMS, or a protected local PEM key. The self-hosted KMS is not an HSM and does not provide hardware isolation; use AWS KMS or an equivalent managed HSM when that boundary is required. Use HTTPS, rotate credentials, and use PostgreSQL with row-level activation locks for multi-instance deployment. Follow [Signing key management and rotation](docs/signing-key-management.md) to retain old verification keys until all dependent tokens and offline leases expire. See [PostgreSQL deployment notes](docs/postgresql.md). PostgreSQL-backed rate limiting is used for multi-worker and multi-instance deployments. SQLite development uses a bounded process-local fallback; production fails closed if the shared PostgreSQL limiter is unavailable. The app deliberately ignores `X-Forwarded-For`; only trust client IP headers when a known proxy strips and rewrites them.

## Production configuration

Set `ENVIRONMENT=production` to enable fail-closed startup validation. Production requires PostgreSQL (`DATABASE_URL`) connected through a dedicated least-privilege runtime role (never the Supabase owner or a `BYPASSRLS` role), shared PostgreSQL rate limiting (`private.licenseguard_rate_limits`), a verification keyring (`LICENSE_VERIFY_KEYS_JSON`), and at least one scoped administrator in `ADMIN_API_KEYS_JSON` with TOTP. Apply schema changes separately with the owner-run `ENVIRONMENT=production python -m app.migrate` command, then provision and verify the runtime role using `scripts/provision_runtime_role.py`; keep the migration-owner credentials out of application runtime configuration. See [PostgreSQL deployment and migration guide](docs/postgresql.md) and [runtime-role details](docs/postgres-runtime-role.md). Configure one signing backend: self-hosted KMS (`LICENSEGUARD_KMS_MASTER_KEY` plus `LICENSE_SIGNING_KMS_KEY_ID`), AWS KMS (`AWS_KMS_KEY_ID` plus `AWS_REGION`), or a protected local PEM (`LICENSE_SIGNING_PRIVATE_KEY`). The `/ready` endpoint performs a database query and validates the verification keyring; in production it also loads and checks the active signing key against the configured key ID. Keep `/health` for liveness probes and `/ready` for readiness probes. `MAX_REQUEST_BODY_BYTES` defaults to 1 MiB. `HSTS_ENABLED` defaults to false and should be enabled only behind correctly configured HTTPS termination.

## Operations

See [backup, restore, and audit export procedures](docs/operations.md) for verified PostgreSQL backups, guarded restores, and chronological audit JSONL exports.

## Python SDK

A synchronous Python client SDK is provided separately from the API server package. Install it from the repository root with `pip install ./sdk/python`; see [docs/python-sdk.md](docs/python-sdk.md) for verification, activation, license administration, and device-management examples.

## Monitoring and metrics

See [monitoring and metrics](docs/monitoring.md) for the optional authenticated Prometheus endpoint and alerting guidance. For signed, retryable SIEM delivery of audit records, see [external audit delivery](docs/external-audit-delivery.md).

## Development

```bash
pytest
```

## Current scope / next milestones

Implemented capabilities include signed license issuance and verification, TOTP-protected administrator operations, device activation and deactivation, seat reuse, offline leases, append-only audit events, PostgreSQL-backed rate limiting support, authenticated Prometheus metrics, backup/export procedures, and a Python SDK.

Remaining engineering milestones:

1. Add individual administrator enrollment, credential rotation, revocation, and recovery workflows. The current generator creates scoped credentials but does not manage their lifecycle.
2. Validate the external audit webhook forwarder against a staging SIEM, add automated dead-letter replay, and evaluate immutable object-storage archival.
3. Add repeatable end-to-end integration tests against real AWS KMS test resources; the current CI validates SQLite and PostgreSQL, while KMS signing remains untested against a live AWS account.
4. Add a production deployment reference with TLS termination, secrets management, migrations, backup scheduling, and disaster-recovery exercises.
5. Evaluate additional SDKs (.NET, Java, and JavaScript/TypeScript) based on demand.

Only use this software to protect software and systems you own or are authorized to administer.
