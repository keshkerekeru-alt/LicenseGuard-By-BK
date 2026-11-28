# Administrator credential lifecycle

LicenseGuard currently loads scoped administrator credentials from `ADMIN_API_KEYS_JSON`. Credential changes are configuration changes: update the secret-manager value and restart or roll the service so every instance uses the same credential set. There is intentionally no public API for creating or revoking administrator credentials.

## Create a new administrator

Generate one credential set:

```bash
python scripts/generate_admin_credentials.py \
  --key-id support-reader \
  --role license:read \
  --role audit:read
```

The command prints three sensitive outputs:

- The API key. It is shown once; store it in a secret manager and provide it to the operator through a secure channel.
- An `ADMIN_API_KEYS_JSON` entry containing the SHA-256 digest, assigned roles, and TOTP secret. Store the JSON value as a secret; do not commit it.
- An Authenticator provisioning URI. Import it into an approved authenticator and treat the URI as a secret until enrollment is complete.

The API key is not stored in plaintext by LicenseGuard. The TOTP secret must remain available to the server for verification, so protect the configuration with the same controls as other production secrets.

## Rotate an administrator key without downtime

1. Generate a new credential with a new key ID.
2. Add the new entry to `ADMIN_API_KEYS_JSON` while keeping the old entry.
3. Update the secret manager and perform a rolling restart of every application instance.
4. Verify the new key and its TOTP code against an authorized read-only endpoint.
5. Remove the old entry from the secret manager and perform another rolling restart.
6. Confirm the old key is rejected.

Never remove the only working privileged credential before the replacement has been deployed and verified.

## Revoke a compromised credential

Remove its key ID from `ADMIN_API_KEYS_JSON` in the secret manager and restart or roll every instance immediately. A credential removed from configuration is rejected by instances after they load the updated configuration. If an attacker may have accessed the TOTP seed, revoke and replace both the API key and TOTP seed.

## Roles and least privilege

Use only the roles needed by each operator:

| Role | Permission |
|---|---|
| `license:issue` | Issue licenses |
| `license:revoke` | Permanently revoke licenses |
| `license:read` | List and inspect licenses |
| `license:suspend` | Suspend and reactivate licenses |
| `license:manage_devices` | List and deactivate device bindings |
| `audit:read` | Read audit events |

Avoid wildcard (`*`) administrator credentials except for a tightly controlled break-glass operator. Keep separate credentials for separate people or services.

## Configuration validation

At startup, LicenseGuard rejects malformed JSON, unsafe key IDs, invalid SHA-256 digests, duplicate API-key digests, empty or unknown role sets, and invalid TOTP secrets. Key IDs must begin with a letter or digit and contain only letters, digits, dot, underscore, colon, or hyphen, up to 64 characters.

TOTP codes are single-use per administrator key ID. The same six-digit code cannot be replayed for another privileged request under that key.

## Current limitation

Credential lifecycle is configuration-managed, not API-managed. LicenseGuard does not yet provide administrator self-service enrollment, database-backed credential state, automatic rotation, or recovery workflows. Those features remain on the engineering roadmap.
