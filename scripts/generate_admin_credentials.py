import argparse
import base64
import hashlib
import json
import secrets
from urllib.parse import quote
import re


KEY_ID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\\Z")

ALLOWED_ROLES = {
    "license:issue",
    "license:revoke",
    "license:read",
    "license:suspend",
    "license:manage_devices",
    "audit:read",
}


def create_credentials(key_id: str, roles: list[str], issuer: str = "LicenseGuard by BK"):
    key_id = key_id.strip()
    roles = sorted(set(roles))
    if not KEY_ID_PATTERN.fullmatch(key_id):
        raise ValueError("key_id must start with a letter or digit and contain only letters, digits, dot, underscore, colon, or hyphen (max 64 characters)")
    if not roles or any(role not in ALLOWED_ROLES for role in roles):
        raise ValueError("Select one or more supported administrator roles")

    api_key = secrets.token_urlsafe(32)
    digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
    totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
    label = quote(f"{issuer}:{key_id}")
    query = (
        f"secret={totp_secret}&issuer={quote(issuer)}"
        "&algorithm=SHA1&digits=6&period=30"
    )
    return {
        "api_key": api_key,
        "key_id": key_id,
        "sha256": digest,
        "roles": roles,
        "totp_secret": totp_secret,
        "provisioning_uri": f"otpauth://totp/{label}?{query}",
    }


def main():
    parser = argparse.ArgumentParser(
        description="Generate one scoped LicenseGuard administrator credential set."
    )
    parser.add_argument("--key-id", required=True, help="Unique administrator key ID")
    parser.add_argument("--role", action="append", required=True, choices=sorted(ALLOWED_ROLES))
    parser.add_argument("--issuer", default="LicenseGuard by BK")
    args = parser.parse_args()

    credentials = create_credentials(args.key_id, args.role, args.issuer)
    config_entry = {
        "sha256": credentials["sha256"],
        "roles": credentials["roles"],
        "totp_secret": credentials["totp_secret"],
    }
    print("ADMIN API KEY (copy once into your secret manager; never commit it):")
    print(credentials["api_key"])
    print("\nADMIN_API_KEYS_JSON entry (contains the TOTP secret; store in a secret manager):")
    print(json.dumps({credentials["key_id"]: config_entry}, indent=2))
    print("\nAuthenticator provisioning URI (treat as a secret):")
    print(credentials["provisioning_uri"])


if __name__ == "__main__":
    main()
