# License lifecycle management

LicenseGuard keeps signed license claims immutable. License expiry and entitlements are part of the Ed25519-signed token; changing them requires issuing a newly signed license through a future renewal workflow. The lifecycle operations documented here do not rewrite an existing token.

## Administrator roles

| Role | Permissions |
| --- | --- |
| `license:read` | Search and inspect license records |
| `license:suspend` | Temporarily suspend and reactivate licenses |
| `license:issue` | Issue new signed licenses |
| `license:revoke` | Permanently revoke licenses |
| `license:manage_devices` | List and deactivate device bindings |
| `audit:read` | Read append-only audit events |

Each privileged request requires both `X-Admin-API-Key` and a fresh `X-Admin-TOTP` code. Use separate administrator keys and TOTP secrets for different responsibilities. A key with `*` bypasses role scoping and should be restricted to tightly controlled break-glass use.

## List and search

```http
GET /v1/licenses?limit=50&q=customer-123
X-Admin-API-Key: <secret>
X-Admin-TOTP: <six-digit-code>
```

The response contains license metadata and a lifecycle status: `active`, `suspended`, `expired`, or `revoked`. Results are ordered by issue time and license ID. If `next_cursor` is present, pass both `before_issued_at` and `before_license_id` to retrieve the next page. Search matches license ID, product ID, or subject. The API never returns the signed token in list or detail responses.

## Inspect

```http
GET /v1/licenses/<license-id>
X-Admin-API-Key: <secret>
X-Admin-TOTP: <six-digit-code>
```

## Suspend

```http
POST /v1/licenses/<license-id>/suspend?reason=account-review
X-Admin-API-Key: <secret>
X-Admin-TOTP: <six-digit-code>
```

Suspension stores a timestamp and optional reason in the server-side database. The state transition and its audit event are committed in one database transaction. A revoked license cannot be suspended.

While suspended:
- Online token verification returns `suspended`.
- New activation challenges and device activations are rejected.
- New offline leases are not issued.

## Reactivate

```http
POST /v1/licenses/<license-id>/reactivate
X-Admin-API-Key: <secret>
X-Admin-TOTP: <six-digit-code>
```

Reactivation clears the suspension timestamp and reason and appends an audit event atomically. It does not undo permanent revocation or extend the signed token's expiry.

## Offline limitation

A suspension cannot be delivered to a client that is already disconnected. Any offline lease issued before suspension remains cryptographically valid until its signed expiry. Keep offline lease lifetimes short when rapid enforcement matters, and require online checks for high-value server-side actions.

## Error behavior

- `404`: license does not exist.
- `409`: invalid state transition (already suspended, not suspended, or permanently revoked).
- `401`: missing/invalid administrator credentials or TOTP.
- `403`: administrator key lacks the required role.
- `422`: invalid pagination, cursor, or reason input.
