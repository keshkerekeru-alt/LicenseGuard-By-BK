# Self-hosted KMS

LicenseGuard includes an initial database-backed key manager. It provides AES-256-GCM envelope encryption and Ed25519 signing keys protected by a master key supplied outside the database.

## Trust boundary

- Set `LICENSEGUARD_KMS_MASTER_KEY` to a base64-encoded, cryptographically random 32-byte value in the deployment secret manager.
- Generate a candidate value with `python -c "from app.kms import generate_master_key; print(generate_master_key())"` in a trusted environment. Do not commit it, put it in source control, or send it in chat.
- The master key is not stored in PostgreSQL. Loss of the master key makes wrapped keys unrecoverable; maintain a protected offline backup and a documented recovery procedure.
- The database stores only wrapped key material. AES-GCM uses a fresh 96-bit nonce and authenticated key identity/type metadata.
- PostgreSQL stores metadata in the `private.licenseguard_kms_keys` table with RLS enabled. A migration-owner identity creates the schema and table. The application runtime role must not have schema/table ownership or DDL privileges; after provisioning, it receives only `USAGE` on the `private` schema and the required `SELECT`, `INSERT`, and `UPDATE` table privileges with a role-scoped RLS policy.
- Application processes unwrap signing keys in memory to perform Ed25519 signing. This is a self-hosted software KMS, not a hardware security module; host compromise or access to both the master key and database can expose key material.

## Configuration

`LICENSEGUARD_KMS_MASTER_KEY` enables the key-management endpoints. To use a managed Ed25519 key for license issuance, additionally set:

- `LICENSE_SIGNING_KMS_KEY_ID`: the selected active key ID.
- `LICENSE_SIGNING_KID`: the token header key ID.
- `LICENSE_VERIFY_KEYS_JSON`: JSON object mapping key IDs to public PEM values, including the selected key.

The signing key ID in the database is separate from the token's `kid`. Keep them mapped deliberately. The existing local PEM and AWS KMS signing paths remain available when `LICENSE_SIGNING_KMS_KEY_ID` is unset.

## Administrator endpoints

All endpoints require `admin:manage` and both `X-Admin-API-Key` and `X-Admin-TOTP`.

- `GET /v1/admin/kms/keys` — list key metadata; private material is never returned.
- `POST /v1/admin/kms/signing-keys` — create an Ed25519 signing key and return its public PEM once.
- `POST /v1/admin/kms/encryption-keys` — create an AES-256-GCM key.
- `PATCH /v1/admin/kms/keys/{key_id}` — set `active`, `verify_only`, or `disabled`.

A signing-key rotation must be staged: create the new key, add its public PEM to the verification keyring, deploy the updated keyring, then set `LICENSE_SIGNING_KMS_KEY_ID` and `LICENSE_SIGNING_KID` to the new key values. Keep the previous public key in the verification keyring so previously issued licenses continue to verify. Only after confirming the new signer and verification path should the old private key be moved to `verify_only` or `disabled`.

## Current limitations

This is the first self-hosted KMS implementation. It does not claim HSM-grade isolation, remote attestation, quorum authorization, automated master-key rewrapping, or zero-downtime automatic rotation. Production use requires external master-key backup, restricted database access, host hardening, monitoring, and tested recovery procedures.


## Deployment isolation

- Keep `DATABASE_URL` and `LICENSE_SIGNING_PRIVATE_KEY` scoped to the Vercel Production environment only.
- Preview and Development deployments must use an isolated non-production database and test-only signing material. Never point preview deployments at the production Supabase project.
- Production rate limiting uses the shared PostgreSQL table `private.licenseguard_rate_limits`. If PostgreSQL rate-limit storage is missing or unavailable, API requests under `/v1/` fail closed with HTTP 503 rather than falling back to per-instance counters.
- Before enabling production, verify the production and preview environment-variable scopes separately and run the complete CI suite against isolated test databases.


## Master-key custody and recovery

- Generate `LICENSEGUARD_KMS_MASTER_KEY` with a cryptographically secure random generator and keep it in a managed secret store. Never commit it, place it in the database, or send it through chat or issue trackers.
- Keep an encrypted, access-controlled offline recovery copy. Restrict access to at least two authorized custodians where operationally possible, and test recovery using a non-production copy of the vault.
- Loss of the master key makes every wrapped KMS key permanently unrecoverable. A database backup without the matching master key is not a recoverable KMS backup.
- Do not replace the master key in place. This release does not provide an automated master-key rewrap/rotation procedure. A master-key rotation requires a separately reviewed migration that unwraps and rewraps every key, verifies public-key fingerprints, and preserves rollback capability.
- Back up the database and master key as a coordinated recovery set. Record the active signing key ID and the corresponding verification-key ring in the same recovery procedure.
- Before retiring a signing key, publish and deploy its public verification key to every verifier and confirm that all previously issued licenses remain verifiable.


## Database runtime-role requirement

The KMS vault table is placed in the non-public `private` schema, with grants withheld from `PUBLIC`, `anon`, and `authenticated`. This does **not** make a Supabase owner or superuser connection a least-privilege application identity: table owners and roles with `BYPASSRLS` can bypass row-level security.

Before production release, provision and test a dedicated runtime database identity with only the permissions required by LicenseGuard. Do not assume that changing the connection username alone is sufficient: the rest of the application tables also use row-level security, so the complete role grants and policies must be designed and tested together. Keep the Supabase project owner credentials out of the running application. Until that least-privilege database design is complete, the database security boundary is not production-hardened.
