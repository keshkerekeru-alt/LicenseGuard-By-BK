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
