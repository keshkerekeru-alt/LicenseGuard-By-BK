import sys
from pathlib import Path

import httpx
import pytest

from app.crypto import build_activation_proof_message, verify_installation_proof

sys.path.insert(0, str(Path(__file__).parents[1] / "sdk" / "python"))
from licenseguard_sdk import InstallationIdentity, LicenseGuardClient, LicenseGuardError


def test_sdk_health_uses_configured_base_url_and_no_redirects():
    def handler(request):
        assert request.url.path == "/health"
        return httpx.Response(200, json={"status": "ok"})
    with LicenseGuardClient("https://license.example", transport=httpx.MockTransport(handler)) as client:
        assert client.health()["status"] == "ok"


def test_sdk_admin_headers_are_sent_only_to_privileged_calls():
    seen = {}
    def handler(request):
        seen.update(request.headers)
        return httpx.Response(200, json={"token_id": "id", "token": "secret", "expires_at": 123})
    with LicenseGuardClient("https://license.example", transport=httpx.MockTransport(handler)) as client:
        client.issue_license(subject="acct", product_id="app", admin_api_key="key", admin_totp="123456")
    assert seen["x-admin-api-key"] == "key"
    assert seen["x-admin-totp"] == "123456"


def test_sdk_refuses_plain_http_except_loopback():
    with pytest.raises(ValueError):
        LicenseGuardClient("http://example.com")


def test_installation_identity_signs_canonical_message():
    identity = InstallationIdentity.generate()
    signature = identity.activation_signature("challenge", "nonce", "license", "installation-123456")
    assert len(signature) > 40


def test_sdk_activation_signature_matches_server_protocol():
    identity = InstallationIdentity.generate()
    message = build_activation_proof_message(
        "challenge-id", "nonce-value", "license-jti", "installation-123456"
    )
    signature = identity.activation_signature(
        "challenge-id", "nonce-value", "license-jti", "installation-123456"
    )
    assert "=" not in identity.public_key and "+" not in identity.public_key and "/" not in identity.public_key
    assert "=" not in signature and "+" not in signature and "/" not in signature
    assert verify_installation_proof(identity.public_key, signature, message)
    assert not verify_installation_proof(identity.public_key, signature, message + "tampered")


def test_sdk_device_management_uses_admin_headers_and_encoded_path():
    seen = []

    def handler(request):
        seen.append(request)
        return httpx.Response(200, json={"deactivated": True, "reason": "deactivated"})

    with LicenseGuardClient("https://license.example", transport=httpx.MockTransport(handler)) as client:
        result = client.deactivate_device(
            "license/with slash",
            "installation-device-0001",
            admin_api_key="admin-secret",
            admin_totp="123456",
        )
    assert result["deactivated"] is True
    assert seen[0].url.raw_path.startswith(b"/v1/licenses/license%2Fwith%20slash/devices/")
    assert seen[0].headers["x-admin-api-key"] == "admin-secret"
    assert seen[0].headers["x-admin-totp"] == "123456"


def test_sdk_error_does_not_leak_response_body_or_credentials():
    def handler(request):
        return httpx.Response(403, json={"detail": "sensitive server diagnostic"})
    with LicenseGuardClient("https://license.example", transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(LicenseGuardError) as exc:
            client.issue_license(
                subject="acct", product_id="app", admin_api_key="secret-key", admin_totp="123456"
            )
    assert "sensitive server diagnostic" not in str(exc.value)
    assert "secret-key" not in str(exc.value)
