import base64
import secrets
from urllib.parse import quote


def main():
    issuer = "LicenseGuard AI"
    account = input("Administrator label (e.g. ops-admin): ").strip() or "ops-admin"
    secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    label = quote(f"{issuer}:{account}")
    query = (
        f"secret={secret}&issuer={quote(issuer)}"
        "&algorithm=SHA1&digits=6&period=30"
    )
    print("\nStore this secret in your secret manager; do not commit it:")
    print(f"ADMIN_TOTP_SECRET={secret}")
    print("\nAuthenticator provisioning URI (import manually or convert to QR offline):")
    print(f"otpauth://totp/{label}?{query}")


if __name__ == "__main__":
    main()
