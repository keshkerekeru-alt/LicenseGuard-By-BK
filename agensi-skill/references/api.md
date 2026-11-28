# LicenseGuard API reference

All requests target the customer's configured `LICENSEGUARD_BASE_URL` over HTTPS. Do not invent a base URL.

## Health

- `GET /health`: liveness.
- `GET /ready`: database, verification keyring, production signer and configured Redis readiness.

## Issue

`POST /v1/licenses/issue`

Headers:
- `Content-Type: application/json`
- `X-Admin-API-Key: <scoped-key>`
- `X-Admin-TOTP: <current-6-digit-code>`

Required role: `license:issue`.

JSON:
```json
{
  "subject": "customer-or-account",
  "product_id": "your-product",
  "features": ["feature-a"],
  "max_devices": 1,
  "expires_in_seconds": 2592000
}
```

Constraints: subject 1-200 chars; product_id 1-100; up to 100 feature strings; max_devices 1-10000; expires_in_seconds at least 60. Optional license_id up to 200 chars. Response includes token, token_id and expires_at (Unix seconds).

## Verify

`POST /v1/licenses/verify`

```json
{"token":"<license-token>","product_id":"your-product"}
```

product_id is optional. Response includes valid, reason and claims. Do not log or echo the token.

## Activation challenge

`POST /v1/licenses/activation-challenge`

```json
{"token":"<license-token>","installation_id":"stable-installation-id-0001"}
```

Installation ID must be 16-128 characters matching letters, digits, dot, underscore, colon or hyphen. Challenge expires after 120 seconds and is single-use.

## Activation proof

`POST /v1/licenses/activate`

```json
{
  "token":"<license-token>",
  "installation_id":"stable-installation-id-0001",
  "challenge_id":"<uuid>",
  "public_key":"<base64-ed25519-public-key>",
  "signature":"<base64-ed25519-signature>"
}
```

The client must sign the canonical UTF-8 message whose fields are joined by newline characters, in this order:
1. challenge_id
2. nonce returned by activation-challenge
3. license jti (token_id)
4. installation_id

The private installation key stays on the client. Never fabricate a signature. A valid signature proves possession of the bound key, not hardware-backed attestation.

## Revoke

`POST /v1/licenses/{license_id}/revoke`

Headers: admin API key and current TOTP. Required role: `license:revoke`. This is a state-changing operation and requires explicit user confirmation. Offline leases may remain valid until expiry.

## Offline lease

`POST /v1/licenses/offline-lease`

```json
{
  "token":"<license-token>",
  "installation_id":"stable-installation-id-0001",
  "lease_seconds":86400
}
```

lease_seconds must be 300-604800 (5 minutes to 7 days); it cannot exceed license expiry. Response includes signed lease, lease_id, expires_at and lease_seconds.

## Audit events

`GET /v1/admin/audit-events?limit=100`

Headers: admin API key and current TOTP. Required role: `audit:read`. limit is 1-500. Use before_event_id cursor as returned by the API.

## Prometheus metrics

`GET /metrics` with `Authorization: Bearer <METRICS_BEARER_TOKEN>`. Disabled by default; 404 when disabled and 401 without valid token. Restrict network access even when token authentication is enabled.

## Error handling

- 401: admin authentication or metrics bearer token rejected.
- 403: permission, license, activation or policy rejection.
- 404: missing license or disabled metrics endpoint.
- 413: request body exceeds configured maximum.
- 429: rate limit; respect Retry-After.
- 503: service/dependency unavailable; do not retry state-changing requests blindly without checking outcome.
