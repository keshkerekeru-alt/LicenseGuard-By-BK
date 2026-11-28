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
| `admin:manage` | Create, inspect, update, and revoke database-managed administrator credentials |

Avoid wildcard (`*`) administrator credentials except for a tightly controlled break-glass operator. Keep separate credentials for separate people or services.

## Configuration validation

At startup, LicenseGuard rejects malformed JSON, unsafe key IDs, invalid SHA-256 digests, duplicate API-key digests, empty or unknown role sets, and invalid TOTP secrets. Key IDs must begin with a letter or digit and contain only letters, digits, dot, underscore, colon, or hyphen, up to 64 characters.

TOTP codes are single-use per administrator key ID. The same six-digit code cannot be replayed for another privileged request under that key.

## Database-backed administrator registry

A database-backed registry is available for operational credential lifecycle management. It stores the SHA-256 API-key digest, scoped roles, timestamps, and an encrypted TOTP seed. The raw API key is never stored. The TOTP seed is encrypted with Fernet using `ADMIN_CREDENTIAL_ENCRYPTION_KEY`; keep that key in a secret manager, back it up securely, and never rotate it without a planned re-encryption migration.

Generate the encryption key:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Set `ADMIN_CREDENTIAL_ENCRYPTION_KEY` and retain an environment-managed bootstrap credential with the `admin:manage` role. The bootstrap credential is still read from `ADMIN_API_KEYS_JSON`; it provides the initial authority to manage database credentials. Do not remove the bootstrap path until a separately designed migration and recovery process exists.

### API operations

All routes require an administrator API key, a fresh TOTP code, and the `admin:manage` role:

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/v1/admin/credentials` | Create a database-managed credential |
| `GET` | `/v1/admin/credentials` | List credential metadata and roles |
| `PATCH` | `/v1/admin/credentials/{key_id}` | Replace a credential's role set |
| `DELETE` | `/v1/admin/credentials/{key_id}` | Revoke a credential |

Example creation request:

```http
POST /v1/admin/credentials
X-Admin-Api-Key: <bootstrap-or-manager-key>
X-Admin-TOTP: <current-six-digit-code>
Content-Type: application/json

{
  "key_id": "support-reader",
  "roles": ["license:read", "audit:read"]
}
```

The create response includes a newly generated API key, TOTP seed, and authenticator provisioning URI. These secrets are returned once only. Transfer and store them securely; the API does not provide a way to retrieve them later. The response is sensitive and must not be copied into tickets, logs, or shared chat.

The registry writes credential creation, role changes, and revocation to the append-only audit log. Revocation and role changes are transactional. The database refuses to remove or revoke the last active database-managed credential with `admin:manage`; create and verify a replacement first.

### Important deployment notes

- SQLite and PostgreSQL schema initialization create the registry table automatically.
- The Fernet encryption key must remain stable and available to every API instance that authenticates database-managed credentials.
- Back up the encryption key separately from the database. A database backup without its encryption key cannot authenticate registry credentials.
- Existing environment-managed credentials continue to work as bootstrap credentials. Database-managed credentials are checked first during authentication.
- This is not a full administrator identity platform: there is no self-service enrollment, password reset, TOTP recovery, approval workflow, or automatic credential rotation.
- Before production rollout, run the full SQLite and PostgreSQL CI suite and validate a staged credential creation, authentication, role update, rotation, and revocation procedure.
