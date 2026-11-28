# LicenseGuard Python SDK

Python SDK for a customer-operated LicenseGuard service.

## Install

```bash
pip install ./sdk/python
```

## Verify a license

```python
from licenseguard_sdk import LicenseGuardClient

with LicenseGuardClient("https://licenses.example.com") as client:
    result = client.verify_license("CUSTOMER_LICENSE_TOKEN", product_id="desktop-app")
    if not result["valid"]:
        raise RuntimeError("License is not valid")
```

## Issue a license (administrator only)

```python
import os
from licenseguard_sdk import LicenseGuardClient

with LicenseGuardClient(os.environ["LICENSEGUARD_BASE_URL"]) as client:
    result = client.issue_license(
        subject="customer-123",
        product_id="desktop-app",
        features=["export", "analytics"],
        max_devices=2,
        expires_in_seconds=31_536_000,
        admin_api_key=os.environ["LICENSEGUARD_ADMIN_API_KEY"],
        admin_totp=os.environ["LICENSEGUARD_ADMIN_TOTP"],
    )
    # Treat result["token"] as a secret; do not log it.
    print("License ID:", result["token_id"])
```

## Device activation

Generate an installation identity once and store its private key in OS-protected storage. Request a challenge, then call `activate` with the returned challenge_id and nonce, the license token, installation ID, and token_id as license_id. The SDK signs the newline-delimited proof locally with Ed25519.

## Device administration

The `license:manage_devices` administrator role can list device bindings and release a device seat. Both calls require a fresh TOTP:

```python
with LicenseGuardClient(os.environ["LICENSEGUARD_BASE_URL"]) as client:
    devices = client.list_devices(
        "LICENSE_ID",
        admin_api_key=os.environ["LICENSEGUARD_ADMIN_API_KEY"],
        admin_totp=os.environ["LICENSEGUARD_ADMIN_TOTP"],
    )
    result = client.deactivate_device(
        "LICENSE_ID",
        "installation-id-00000001",
        admin_api_key=os.environ["LICENSEGUARD_ADMIN_API_KEY"],
        admin_totp=os.environ["LICENSEGUARD_ADMIN_TOTP"],
    )
```

Deactivation invalidates future online offline-lease issuance for that installation and frees one active device seat. Previously issued offline leases remain usable until they expire because an offline client cannot receive immediate revocation.

## Security

- HTTPS required by default; plain HTTP is accepted only for 127.0.0.1 testing.
- TLS verification is enabled by default.
- Redirects are disabled.
- Admin credentials are sent only on privileged requests.
- Exceptions do not include response bodies or request credentials.
- The SDK does not persist tokens or private keys.
- Use a fresh TOTP for each privileged call.
- Do not log license tokens or installation private keys.


## License lifecycle administration

Administrators with the `license:read` role can search and inspect license records. Administrators with `license:suspend` can temporarily suspend and reactivate a license:

```python
with LicenseGuardClient(os.environ["LICENSEGUARD_BASE_URL"]) as client:
    records = client.list_licenses(
        q="customer-123",
        admin_api_key=os.environ["LICENSEGUARD_READ_KEY"],
        admin_totp=os.environ["LICENSEGUARD_READ_TOTP"],
    )
    client.suspend_license(
        "LICENSE_ID",
        reason="Account review",
        admin_api_key=os.environ["LICENSEGUARD_LIFECYCLE_KEY"],
        admin_totp=os.environ["LICENSEGUARD_LIFECYCLE_TOTP"],
    )
    client.reactivate_license(
        "LICENSE_ID",
        admin_api_key=os.environ["LICENSEGUARD_LIFECYCLE_KEY"],
        admin_totp=os.environ["LICENSEGUARD_LIFECYCLE_TOTP"],
    )
```

Suspension is server-side lifecycle metadata; it does not rewrite or re-sign the immutable license token. Online verification, new activation challenges, device activation, and new offline-lease issuance are rejected while suspended. Reactivation restores online eligibility unless the license has also expired or been permanently revoked. Previously issued offline leases cannot be recalled from disconnected clients and remain usable until their signed expiry. Suspension and reactivation each append an audit event in the same database transaction as the state change.

The list endpoint uses cursor pagination. Keep both cursor values from `next_cursor` and pass them together as `before_issued_at` and `before_license_id` on the next request.
