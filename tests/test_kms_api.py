from fastapi.testclient import TestClient

from app import main
from app.admin_auth import AdminPrincipal


class FakeKmsManager:
    def __init__(self):
        self.keys = {
            "signing-1": {"key_id": "signing-1", "key_type": "ED25519", "status": "active"},
            "encryption-1": {"key_id": "encryption-1", "key_type": "AES-256-GCM", "status": "active"},
        }

    def list_keys(self):
        return list(self.keys.values())

    def create_signing_key(self):
        self.keys["signing-2"] = {
            "key_id": "signing-2", "key_type": "ED25519", "status": "active"
        }
        return "signing-2", "-----BEGIN PUBLIC KEY-----\\npublic\\n-----END PUBLIC KEY-----"

    def create_symmetric_key(self):
        self.keys["encryption-2"] = {
            "key_id": "encryption-2", "key_type": "AES-256-GCM", "status": "active"
        }
        return "encryption-2"

    def set_key_status(self, key_id, status):
        if key_id not in self.keys:
            return False
        if self.keys[key_id]["status"] == "disabled" and status != "disabled":
            from app.kms import KmsError
            raise KmsError("transition not allowed")
        self.keys[key_id]["status"] = status
        return True


def _client(monkeypatch, manager):
    monkeypatch.setattr(
        main, "authenticate_admin",
        lambda *args, **kwargs: AdminPrincipal("test-admin", frozenset({"admin:manage"})),
    )
    monkeypatch.setattr(main, "_kms_manager", lambda: manager)
    monkeypatch.setattr(main.db, "record_audit_event", lambda *args, **kwargs: None)
    return TestClient(main.app)


def test_kms_admin_endpoints_list_and_create_keys(monkeypatch):
    manager = FakeKmsManager()
    client = _client(monkeypatch, manager)
    headers = {"X-Admin-API-Key": "test-key", "X-Admin-TOTP": "123456"}

    listed = client.get("/v1/admin/kms/keys", headers=headers)
    assert listed.status_code == 200
    assert all("wrapped_private_key" not in row for row in listed.json()["keys"])

    signing = client.post("/v1/admin/kms/signing-keys", headers=headers)
    assert signing.status_code == 200
    assert signing.json()["key_id"] == "signing-2"
    assert "public_key_pem" in signing.json()

    encryption = client.post("/v1/admin/kms/encryption-keys", headers=headers)
    assert encryption.status_code == 200
    assert encryption.json()["key_type"] == "AES-256-GCM"


def test_kms_status_endpoint_validates_transitions(monkeypatch):
    manager = FakeKmsManager()
    client = _client(monkeypatch, manager)
    monkeypatch.setattr(main.db, "kms_get_key", lambda key_id: None)
    headers = {"X-Admin-API-Key": "test-key", "X-Admin-TOTP": "123456"}

    retired = client.patch(
        "/v1/admin/kms/keys/signing-1",
        headers=headers,
        json={"status": "verify_only"},
    )
    assert retired.status_code == 200
    assert retired.json()["status"] == "verify_only"

    invalid = client.patch(
        "/v1/admin/kms/keys/signing-1",
        headers=headers,
        json={"status": "unknown"},
    )
    assert invalid.status_code == 422

    missing = client.patch(
        "/v1/admin/kms/keys/missing",
        headers=headers,
        json={"status": "disabled"},
    )
    assert missing.status_code == 404


def test_kms_api_returns_safe_storage_error(monkeypatch):
    from fastapi import HTTPException

    client = _client(monkeypatch, FakeKmsManager())
    monkeypatch.setattr(
        main, "_kms_manager",
        lambda: (_ for _ in ()).throw(HTTPException(status_code=503, detail="kms_storage_unavailable")),
    )
    response = client.get(
        "/v1/admin/kms/keys",
        headers={"X-Admin-API-Key": "test-key", "X-Admin-TOTP": "123456"},
    )
    assert response.status_code == 503
    assert response.json()["detail"] == "kms_storage_unavailable"


def test_kms_admin_routes_reject_requests_without_real_admin_auth(monkeypatch):
    # Do not stub authenticate_admin here: exercise the route's actual auth boundary.
    monkeypatch.setattr(main.settings, "admin_api_keys_json", "")
    monkeypatch.setattr(main.settings, "admin_api_key", "change-me")
    monkeypatch.setattr(main.settings, "admin_totp_secret", "")
    client = TestClient(main.app)

    response = client.get("/v1/admin/kms/keys")

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"
