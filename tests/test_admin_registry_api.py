import hashlib
import json

from fastapi.testclient import TestClient

from app import admin_auth, db
from app.main import app

BOOTSTRAP_KEY = "bootstrap-test-admin-key"
BOOTSTRAP_TOTP = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
TEST_TIME = 1_700_000_000


def _totp(secret):
    return admin_auth._totp_code(secret, TEST_TIME // 30)


def test_admin_credential_api_create_list_update_and_revoke(monkeypatch, tmp_path):
    encryption_key = __import__("cryptography.fernet", fromlist=["Fernet"]).Fernet.generate_key().decode()
    config = {
        "bootstrap": {
            "sha256": hashlib.sha256(BOOTSTRAP_KEY.encode()).hexdigest(),
            "roles": ["admin:manage"],
            "totp_secret": BOOTSTRAP_TOTP,
        }
    }
    monkeypatch.setattr(admin_auth.settings, "admin_api_keys_json", json.dumps(config))
    monkeypatch.setattr(admin_auth.settings, "admin_credential_encryption_key", encryption_key)
    monkeypatch.setattr(admin_auth.settings, "database_path", str(tmp_path / "admin-api.sqlite3"))
    monkeypatch.setattr(admin_auth.settings, "database_url", "")
    monkeypatch.setattr(admin_auth.time, "time", lambda: TEST_TIME)
    db._initialized_targets.clear()

    client = TestClient(app)
    headers = {
        "X-Admin-Api-Key": BOOTSTRAP_KEY,
        "X-Admin-TOTP": _totp(BOOTSTRAP_TOTP),
    }
    created = client.post(
        "/v1/admin/credentials",
        headers=headers,
        json={"key_id": "operator-one", "roles": ["license:read"]},
    )
    assert created.status_code == 200
    secrets_once = created.json()
    assert secrets_once["api_key"]
    assert secrets_once["totp_secret"]
    assert secrets_once["provisioning_uri"].startswith("otpauth://")

    listed = client.get("/v1/admin/credentials", headers={
        "X-Admin-Api-Key": BOOTSTRAP_KEY,
        "X-Admin-TOTP": _totp(BOOTSTRAP_TOTP),
    })
    assert listed.status_code == 200
    record = next(item for item in listed.json()["credentials"] if item["key_id"] == "operator-one")
    assert record["roles"] == ["license:read"]
    assert "api_key_sha256" not in record
    assert "totp_secret_ciphertext" not in record

    updated = client.patch(
        "/v1/admin/credentials/operator-one",
        headers={
            "X-Admin-Api-Key": BOOTSTRAP_KEY,
            "X-Admin-TOTP": _totp(BOOTSTRAP_TOTP),
        },
        json={"roles": ["audit:read"]},
    )
    assert updated.status_code == 200

    revoked = client.delete(
        "/v1/admin/credentials/operator-one",
        headers={
            "X-Admin-Api-Key": BOOTSTRAP_KEY,
            "X-Admin-TOTP": _totp(BOOTSTRAP_TOTP),
        },
    )
    assert revoked.status_code == 200
