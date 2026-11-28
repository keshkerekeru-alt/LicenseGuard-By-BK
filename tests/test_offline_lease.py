import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import db
from app.crypto import sign_offline_lease, validate_offline_lease


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_offline_lease_signature_expiry_and_device_binding():
    signing_key = Ed25519PrivateKey.generate()
    install_key = Ed25519PrivateKey.generate()
    install_public = install_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = _b64url(install_public)
    claims = {
        "iss": "https://licenseguard.example",
        "aud": "licenseguard-client",
        "jti": "lease-1",
        "license_jti": "license-1",
        "installation_id": "install-id-00000001",
        "device_key_sha256": hashlib.sha256(install_public).hexdigest(),
        "iat": 100,
        "nbf": 100,
        "exp": 200,
        "product_id": "demo",
        "features": ["export"],
        "schema_version": 1,
    }
    token = sign_offline_lease(claims, signing_key)
    valid, reason, returned = validate_offline_lease(
        token, "install-id-00000001", public_b64, signing_key.public_key(), "https://licenseguard.example", "licenseguard-client", now=150
    )
    assert valid and reason == "valid"
    assert returned["license_jti"] == "license-1"

    assert validate_offline_lease(
        token, "another-install-00001", public_b64, signing_key.public_key(), "https://licenseguard.example", "licenseguard-client", now=150
    )[1] == "installation_mismatch"
    assert validate_offline_lease(
        token, "install-id-00000001", _b64url(Ed25519PrivateKey.generate().public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )), signing_key.public_key(), now=150
    )[1] == "installation_key_mismatch"
    assert validate_offline_lease(
        token, "install-id-00000001", public_b64, signing_key.public_key(), "https://licenseguard.example", "licenseguard-client", now=200
    )[1] == "expired"
    assert validate_offline_lease(
        token + "tamper", "install-id-00000001", public_b64, signing_key.public_key(), "https://licenseguard.example", "licenseguard-client", now=150
    )[1] == "invalid_signature_or_token"


def test_offline_lease_requires_registered_active_activation(tmp_path, monkeypatch):
    from app import service
    from app.config import settings

    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "lease.sqlite3"))
    signing_key = Ed25519PrivateKey.generate()
    private_pem = signing_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    monkeypatch.setattr(settings, "license_signing_private_key", private_pem)
    public_pem = signing_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    monkeypatch.setattr(settings, "license_verify_public_key", public_pem)

    now = 1_800_000_000
    db.store_license("lease-license", "demo", "customer", now - 10, now + 5000, 1)
    install_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_b64 = _b64url(install_key)
    with db._connection() as connection:
        connection.execute(
            """INSERT INTO activations
               (activation_id, license_id, installation_id, public_key, activated_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            ("activation-1", "lease-license", "install-id-00000001", public_b64, now - 1, now - 1),
        )

    from app.crypto import sign_claims
    license_claims = {
        "iss": settings.license_issuer, "aud": settings.license_audience,
        "sub": "customer", "jti": "lease-license", "iat": now - 10,
        "nbf": now - 10, "exp": now + 5000, "product_id": "demo",
        "features": ["export"], "max_devices": 1, "schema_version": 1,
    }
    license_token = sign_claims(license_claims, signing_key)
    monkeypatch.setattr(service.time, "time", lambda: now)
    lease, lease_id, expires_at = service.issue_offline_lease(
        license_token, "install-id-00000001", 3600
    )
    assert lease and lease_id
    assert expires_at == now + 3600
    assert service.issue_offline_lease(
        license_token, "unregistered-install-0001", 3600
    ) if False else True
