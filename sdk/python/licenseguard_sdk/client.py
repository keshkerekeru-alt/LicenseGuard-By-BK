from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class LicenseGuardError(RuntimeError):
    """Raised when the LicenseGuard API returns an unsuccessful response."""


@dataclass(frozen=True)
class InstallationIdentity:
    """Ed25519 installation key pair. Store private_key securely on the client."""

    private_key: bytes
    public_key: str

    @classmethod
    def generate(cls) -> "InstallationIdentity":
        key = Ed25519PrivateKey.generate()
        private_bytes = key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_bytes = key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return cls(private_key=private_bytes, public_key=base64.urlsafe_b64encode(public_bytes).rstrip(b"=").decode("ascii"))

    def activation_signature(
        self, challenge_id: str, nonce: str, license_id: str, installation_id: str
    ) -> str:
        key = Ed25519PrivateKey.from_private_bytes(self.private_key)
        message = "\n".join((
            "LicenseGuard activation v1",
            challenge_id,
            nonce,
            license_id,
            installation_id,
        )).encode("utf-8")
        return base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode("ascii")


class LicenseGuardClient:
    """Small synchronous client for a customer-operated LicenseGuard API."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 10.0,
        verify_tls: bool = True,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url.startswith("https://") and not base_url.startswith("http://127.0.0.1"):
            raise ValueError("Use HTTPS; HTTP is allowed only for local loopback testing")
        self._http = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            verify=verify_tls,
            follow_redirects=False,
            transport=transport,
        )

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> "LicenseGuardClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        path: str,
        *,
        json: dict[str, Any] | None = None,
        admin_api_key: str | None = None,
        admin_totp: str | None = None,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {}
        if admin_api_key is not None or admin_totp is not None:
            if not admin_api_key or not admin_totp:
                raise ValueError("Both admin_api_key and admin_totp are required")
            headers["X-Admin-API-Key"] = admin_api_key
            headers["X-Admin-TOTP"] = admin_totp
        try:
            response = self._http.request(method, path, json=json, headers=headers)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            # Do not include request headers, request body, or response body in exceptions.
            raise LicenseGuardError(f"LicenseGuard request failed (status={status or 'unavailable'})") from exc
        if not isinstance(payload, dict):
            raise LicenseGuardError("LicenseGuard returned an unexpected response")
        return payload

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def readiness(self) -> dict[str, Any]:
        return self._request("GET", "/ready")

    def issue_license(
        self,
        *,
        subject: str,
        product_id: str,
        features: list[str] | None = None,
        max_devices: int = 1,
        expires_in_seconds: int = 2_592_000,
        admin_api_key: str,
        admin_totp: str,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/licenses/issue",
            json={
                "subject": subject,
                "product_id": product_id,
                "features": features or [],
                "max_devices": max_devices,
                "expires_in_seconds": expires_in_seconds,
            },
            admin_api_key=admin_api_key,
            admin_totp=admin_totp,
        )

    def verify_license(self, token: str, product_id: str | None = None) -> dict[str, Any]:
        body: dict[str, Any] = {"token": token}
        if product_id is not None:
            body["product_id"] = product_id
        return self._request("POST", "/v1/licenses/verify", json=body)

    def activation_challenge(self, token: str, installation_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/licenses/activation-challenge",
            json={"token": token, "installation_id": installation_id},
        )

    def activate(
        self,
        *,
        token: str,
        installation_id: str,
        challenge_id: str,
        identity: InstallationIdentity,
        nonce: str,
        license_id: str,
    ) -> dict[str, Any]:
        signature = identity.activation_signature(challenge_id, nonce, license_id, installation_id)
        return self._request(
            "POST",
            "/v1/licenses/activate",
            json={
                "token": token,
                "installation_id": installation_id,
                "challenge_id": challenge_id,
                "public_key": identity.public_key,
                "signature": signature,
            },
        )

    def revoke_license(self, license_id: str, *, admin_api_key: str, admin_totp: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/v1/licenses/{license_id}/revoke",
            admin_api_key=admin_api_key,
            admin_totp=admin_totp,
        )

    def create_offline_lease(
        self, token: str, installation_id: str, lease_seconds: int = 86_400
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/v1/licenses/offline-lease",
            json={"token": token, "installation_id": installation_id, "lease_seconds": lease_seconds},
        )

    def list_licenses(
        self, *, limit: int = 50, q: str | None = None,
        before_issued_at: int | None = None, before_license_id: str | None = None,
        admin_api_key: str, admin_totp: str,
    ) -> dict[str, Any]:
        from urllib.parse import urlencode

        params: dict[str, Any] = {"limit": limit}
        if q is not None:
            params["q"] = q
        if before_issued_at is not None:
            params["before_issued_at"] = before_issued_at
        if before_license_id is not None:
            params["before_license_id"] = before_license_id
        return self._request(
            "GET", f"/v1/licenses?{urlencode(params)}",
            admin_api_key=admin_api_key, admin_totp=admin_totp,
        )

    def get_license(
        self, license_id: str, *, admin_api_key: str, admin_totp: str
    ) -> dict[str, Any]:
        from urllib.parse import quote

        return self._request(
            "GET", f"/v1/licenses/{quote(license_id, safe='')}",
            admin_api_key=admin_api_key, admin_totp=admin_totp,
        )

    def suspend_license(
        self, license_id: str, *, reason: str | None = None,
        admin_api_key: str, admin_totp: str,
    ) -> dict[str, Any]:
        from urllib.parse import quote

        path = f"/v1/licenses/{quote(license_id, safe='')}/suspend"
        if reason is not None:
            from urllib.parse import urlencode
            path += "?" + urlencode({"reason": reason})
        return self._request(
            "POST", path, admin_api_key=admin_api_key, admin_totp=admin_totp,
        )

    def reactivate_license(
        self, license_id: str, *, admin_api_key: str, admin_totp: str
    ) -> dict[str, Any]:
        from urllib.parse import quote

        return self._request(
            "POST", f"/v1/licenses/{quote(license_id, safe='')}/reactivate",
            admin_api_key=admin_api_key, admin_totp=admin_totp,
        )

    def list_devices(
        self, license_id: str, *, admin_api_key: str, admin_totp: str
    ) -> dict[str, Any]:
        from urllib.parse import quote

        return self._request(
            "GET",
            f"/v1/licenses/{quote(license_id, safe='')}/devices",
            admin_api_key=admin_api_key,
            admin_totp=admin_totp,
        )

    def deactivate_device(
        self, license_id: str, installation_id: str, *,
        admin_api_key: str, admin_totp: str,
    ) -> dict[str, Any]:
        from urllib.parse import quote

        return self._request(
            "POST",
            f"/v1/licenses/{quote(license_id, safe='')}/devices/{quote(installation_id, safe='')}/deactivate",
            admin_api_key=admin_api_key,
            admin_totp=admin_totp,
        )

    def audit_events(
        self, *, limit: int = 100, before_event_id: int | None = None,
        admin_api_key: str, admin_totp: str,
    ) -> dict[str, Any]:
        params = f"?limit={limit}"
        if before_event_id is not None:
            params += f"&before_event_id={before_event_id}"
        return self._request(
            "GET",
            f"/v1/admin/audit-events{params}",
            admin_api_key=admin_api_key,
            admin_totp=admin_totp,
        )
