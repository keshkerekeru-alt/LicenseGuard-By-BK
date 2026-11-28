# Offline lease protocol

An offline lease is a short-lived Ed25519-signed authorization snapshot issued only to an already activated installation.

## Issuance

Call `POST /v1/licenses/offline-lease` with the current license token, the installation ID used during activation, and a requested duration from 300 to 604800 seconds (5 minutes to 7 days). The server:

1. Verifies the license signature, issuer, audience, validity window, product, database record, and revocation state.
2. Requires an activation row for that exact installation and license.
3. Binds the lease to the SHA-256 fingerprint of the Ed25519 installation public key already bound during activation.
4. Caps lease expiry at the requested duration and the license expiry.
5. Signs a separate `LGL` token with the server Ed25519 private key. The private key never leaves the server.

## Client-side offline validation

Use `validate_offline_lease` from `app.crypto` with the expected issuer and audience arguments, or implement the same checks in the client SDK. The client must:

- Verify the `LGL` signature using the pinned server public key.
- Check `iss`, `aud`, `iat`, `nbf`, `exp`, and `schema_version`.
- Check the expected installation ID.
- Derive the Ed25519 public key from the installation private key held in OS secure storage, then compare its SHA-256 fingerprint with `device_key_sha256`.
- Enforce feature claims from the signed lease only; do not trust unsigned local configuration.

The server-side helper checks signature, time, installation ID, and supplied public-key fingerprint. The calling client must supply the public key derived from its locally held private key, not a public key copied from the lease or user input.

## Security limits

A lease is a time-bounded snapshot, not live revocation. If a license is revoked after issuance, an offline client cannot learn that fact until it reconnects or the lease expires. A compromised client can patch its own checks or extract secrets; code signing, secure storage, platform attestation where available, and tamper resistance are defense-in-depth rather than absolute guarantees. Wall-clock rollback can weaken expiry checks unless the client uses a trusted/monotonic time strategy. Keep lease durations short for high-value software.
