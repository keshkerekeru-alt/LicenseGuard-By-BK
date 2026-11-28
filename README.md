# LicenseGuard AI

Secure software-license issuance and verification starter.

## Security model

- Ed25519 signatures; the private signing key stays on the server.
- Client applications receive only the public verification key.
- Signed license claims include issuer, audience, subject, token ID, validity window, product, features, device limit, and schema version.
- Issuance is protected by an administrative API key.
- Verification is public and does not expose signing operations.
- This is a starter implementation, not a claim of unbreakable DRM. Offline revocation cannot take effect until a client reconnects or its offline lease expires.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e ".[dev]"
cp .env.example .env
python scripts/generate_keys.py
```

Set `LICENSE_SIGNING_PRIVATE_KEY` and `LICENSE_VERIFY_PUBLIC_KEY` in `.env` from the generated output. Set a long random `ADMIN_API_KEY`.

Run:

```bash
uvicorn app.main:app --reload
```

API docs: http://127.0.0.1:8000/docs

## API

- `GET /health` — health check
- `POST /v1/licenses/issue` — issue a signed license (requires `X-Admin-API-Key`)
- `POST /v1/licenses/verify` — verify signature and claims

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

The returned token is a compact three-part EdDSA token. Treat it as a bearer credential.

## Configuration

See `.env.example`. Never commit real private keys, API keys, or production secrets. In production, load signing keys from a KMS/HSM or secret manager, use HTTPS, rotate credentials, apply rate limits, persist audit events, and use a transactional database for activation-seat enforcement.

## Development

```bash
pytest
```

## Current scope / next milestones

1. Add transactional activation and device-seat management.
2. Add revocation registry and bounded offline leases.
3. Add admin RBAC/MFA, audit log storage, rate limiting, and key rotation.
4. Add client SDK examples and packaging / tamper-resistance guidance.

Only use this software to protect software and systems you own or are authorized to administer.
