import base64
import re
import secrets
import time
import uuid

from fastapi import FastAPI, Header, HTTPException, Response
from pydantic import BaseModel
from redis.asyncio import Redis

from . import db
from .config import settings
from .crypto import build_activation_proof_message, verify_installation_proof
from .schemas import (
    ActivateDeviceRequest,
    ActivateDeviceResponse,
    ActivationChallengeRequest,
    ActivationChallengeResponse,
    IssueLicenseRequest,
    IssueLicenseResponse,
    VerifyLicenseRequest,
    VerifyLicenseResponse,
    AuditEventsResponse,
    OfflineLeaseRequest,
    OfflineLeaseResponse,
)
from .service import issue_license, verify_license, issue_offline_lease
from .rate_limit import InMemoryRateLimitMiddleware
from .admin_auth import authenticate_admin, _configured_keys, ALLOWED_ADMIN_ROLES, ADMIN_KEY_ID_PATTERN
from .service import _signer, _verification_keys
from .metrics import MetricsMiddleware, metrics_authorized, registry

app = FastAPI(title=settings.app_name, version="1.1.0", description="Ed25519-backed software license service")

class KmsKeyStatusRequest(BaseModel):
    status: str


class AdminCredentialCreateRequest(BaseModel):
    key_id: str
    roles: list[str]


class AdminCredentialRolesRequest(BaseModel):
    roles: list[str]


def _validate_admin_roles(roles):
    if (not isinstance(roles, list) or not roles
            or any(not isinstance(role, str) or role not in ALLOWED_ADMIN_ROLES for role in roles)
            or len(set(roles)) != len(roles)
            or ("*" in roles and len(roles) != 1)):
        raise HTTPException(status_code=422, detail="Invalid administrator role set")
    return roles

app.add_middleware(
    InMemoryRateLimitMiddleware,
    requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
    max_clients=settings.rate_limit_max_clients,
    redis_url=settings.rate_limit_redis_url,
    redis_key_prefix=settings.rate_limit_redis_key_prefix,
    fail_closed=settings.environment.strip().lower() in {"production", "prod"},
)
app.add_middleware(MetricsMiddleware)


class RequestBodyLimitMiddleware:
    """Buffer and bound API request bodies before handing them to the application."""

    def __init__(self, app, max_bytes: int = 1_048_576):
        if max_bytes < 1:
            raise ValueError("max request body size must be positive")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/v1/"):
            await self.app(scope, receive, send)
            return
        body = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                continue
            body.extend(message.get("body", b""))
            if len(body) > self.max_bytes:
                payload = b'{"detail":"Request body too large"}'
                await send({"type": "http.response.start", "status": 413, "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                ]})
                await send({"type": "http.response.body", "body": payload})
                return
            if not message.get("more_body", False):
                break
        delivered = False
        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return {"type": "http.request", "body": b"", "more_body": False}
        await self.app(scope, replay, send)


class SecurityHeadersMiddleware:
    def __init__(self, app, hsts_enabled: bool = False):
        self.app = app
        self.hsts_enabled = hsts_enabled

    async def __call__(self, scope, receive, send):
        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                existing = {key.lower() for key, _ in headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"x-frame-options", b"DENY"),
                ]
                if scope.get("path", "").startswith("/v1/"):
                    defaults.append((b"cache-control", b"no-store"))
                if self.hsts_enabled:
                    defaults.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                headers.extend((key, value) for key, value in defaults if key not in existing)
                message = {**message, "headers": headers}
            await send(message)
        await self.app(scope, receive, send_with_headers)


def validate_production_configuration() -> None:
    if settings.environment.strip().lower() not in {"production", "prod"}:
        return
    problems = []
    if not settings.database_url.strip().startswith(("postgres://", "postgresql://")):
        problems.append("DATABASE_URL must use PostgreSQL in production")
    if not settings.rate_limit_redis_url.strip():
        problems.append("RATE_LIMIT_REDIS_URL is required in production")
    # Exactly one signing backend must be configured. Without this check,
    # overlapping settings silently select a backend by implementation order.
    self_hosted_configured = bool(
        settings.license_signing_kms_key_id.strip()
        or settings.licenseguard_kms_master_key.strip()
    )
    aws_configured = bool(
        settings.aws_kms_key_id.strip() or settings.aws_region.strip()
    )
    local_configured = bool(settings.license_signing_private_key.strip())
    configured_backends = sum((self_hosted_configured, aws_configured, local_configured))
    if configured_backends == 0:
        problems.append(
            "Configure exactly one signing backend: self-hosted KMS, AWS KMS, or LICENSE_SIGNING_PRIVATE_KEY"
        )
    elif configured_backends > 1:
        problems.append(
            "Configure only one signing backend: self-hosted KMS, AWS KMS, or LICENSE_SIGNING_PRIVATE_KEY"
        )
    if self_hosted_configured:
        if not settings.license_signing_kms_key_id.strip() or not settings.licenseguard_kms_master_key.strip():
            problems.append(
                "LICENSE_SIGNING_KMS_KEY_ID and LICENSEGUARD_KMS_MASTER_KEY must be configured together"
            )
        else:
            try:
                import base64
                master = base64.b64decode(
                    settings.licenseguard_kms_master_key.strip(), validate=True
                )
                if len(master) != 32:
                    raise ValueError("wrong key length")
            except Exception:
                problems.append(
                    "LICENSEGUARD_KMS_MASTER_KEY must be base64 for exactly 32 random bytes when LICENSE_SIGNING_KMS_KEY_ID is set"
                )
    if aws_configured:
        if not settings.aws_kms_key_id.strip() or not settings.aws_region.strip():
            problems.append("AWS_KMS_KEY_ID and AWS_REGION must be configured together")
    if not settings.license_verify_keys_json.strip():
        problems.append("LICENSE_VERIFY_KEYS_JSON is required in production")
    if not settings.license_signing_kid.strip():
        problems.append("LICENSE_SIGNING_KID is required in production")
    else:
        try:
            if settings.license_signing_kid not in _verification_keys():
                problems.append("LICENSE_SIGNING_KID must exist in LICENSE_VERIFY_KEYS_JSON")
        except Exception:
            problems.append("LICENSE_VERIFY_KEYS_JSON is invalid")
    configured_admins = {}
    if not settings.admin_api_keys_json.strip():
        problems.append("ADMIN_API_KEYS_JSON with a bootstrap admin:manage key and TOTP is required in production")
    else:
        try:
            configured_admins = _configured_keys()
            if not configured_admins:
                problems.append("ADMIN_API_KEYS_JSON must contain at least one administrator")
            elif not any(
                "admin:manage" in entry["roles"] or "*" in entry["roles"]
                for entry in configured_admins.values()
            ):
                problems.append("At least one bootstrap administrator must have admin:manage or wildcard access")
        except RuntimeError:
            problems.append("ADMIN_API_KEYS_JSON is invalid")
    encryption_key = settings.admin_credential_encryption_key.strip()
    if not encryption_key:
        problems.append("ADMIN_CREDENTIAL_ENCRYPTION_KEY is required for database-managed administrator credentials")
    else:
        try:
            from cryptography.fernet import Fernet
            Fernet(encryption_key.encode("ascii"))
        except Exception:
            problems.append("ADMIN_CREDENTIAL_ENCRYPTION_KEY must be a valid Fernet key")
    if settings.max_request_body_bytes < 1024:
        problems.append("MAX_REQUEST_BODY_BYTES must be at least 1024")
    if settings.metrics_enabled and len(settings.metrics_bearer_token) < 32:
        problems.append("METRICS_BEARER_TOKEN must be at least 32 characters when metrics are enabled")
    if problems:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(problems))


app.add_middleware(RequestBodyLimitMiddleware, max_bytes=settings.max_request_body_bytes)
app.add_middleware(SecurityHeadersMiddleware, hsts_enabled=settings.hsts_enabled)


@app.on_event("startup")
def enforce_production_configuration():
    validate_production_configuration()


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name}


@app.get("/metrics")
def metrics(authorization: str = Header(default="")):
    if not settings.metrics_enabled:
        raise HTTPException(status_code=404, detail="Not found")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not metrics_authorized(settings.metrics_bearer_token, token):
        raise HTTPException(status_code=401, detail="Unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return Response(content=registry.render(), media_type="text/plain; version=0.0.4")


@app.get("/ready")
async def readiness():
    # Report only the failing dependency category; never expose connection strings or secrets.
    try:
        db.initialize_database()
        db.check_database_connection()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="database_unavailable") from exc
    try:
        _verification_keys()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="verification_keys_unavailable") from exc
    if settings.environment.strip().lower() in {"production", "prod"}:
        try:
            _signer()
        except Exception as exc:
            raise HTTPException(status_code=503, detail="signing_service_unavailable") from exc
    if settings.rate_limit_redis_url.strip():
        redis_client = Redis.from_url(settings.rate_limit_redis_url, decode_responses=False)
        try:
            await redis_client.ping()
        except Exception as exc:
            raise HTTPException(status_code=503, detail="redis_unavailable") from exc
        finally:
            await redis_client.aclose()
    elif settings.environment.strip().lower() in {"production", "prod"}:
        raise HTTPException(status_code=503, detail="redis_not_configured")
    return {"status": "ready"}


@app.get("/v1/licenses")
def list_licenses(
    limit: int = 50,
    before_issued_at: int | None = None,
    before_license_id: str | None = None,
    q: str | None = None,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    authenticate_admin(x_admin_api_key, "license:read", x_admin_totp)
    if limit < 1 or limit > 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    if q is not None and len(q) > 128:
        raise HTTPException(status_code=422, detail="q must be at most 128 characters")
    if (before_issued_at is None) != (before_license_id is None):
        raise HTTPException(status_code=422, detail="Both cursor fields are required together")
    try:
        licenses, next_cursor = db.list_licenses(
            limit, before_issued_at, before_license_id, q
        )
        return {"licenses": licenses, "next_cursor": next_cursor}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="License list unavailable") from exc


@app.get("/v1/licenses/{license_id}")
def get_license(license_id: str, x_admin_api_key: str = Header(default=""),
                 x_admin_totp: str = Header(default="")):
    authenticate_admin(x_admin_api_key, "license:read", x_admin_totp)
    try:
        record = db.get_license_status(license_id)
        if record is None:
            raise HTTPException(status_code=404, detail="License not found")
        now = int(time.time())
        status = (
            "revoked" if record["revoked_at"] is not None else
            "suspended" if record["suspended_at"] is not None else
            "expired" if record["expires_at"] <= now else "active"
        )
        return {**record, "status": status}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="License details unavailable") from exc


@app.post("/v1/licenses/{license_id}/suspend")
def suspend_license(license_id: str, reason: str | None = None,
                    x_admin_api_key: str = Header(default=""),
                    x_admin_totp: str = Header(default="")):
    principal = authenticate_admin(x_admin_api_key, "license:suspend", x_admin_totp)
    if reason is not None and len(reason) > 500:
        raise HTTPException(status_code=422, detail="reason must be at most 500 characters")
    try:
        success, status = db.set_license_suspension(
            license_id, True, int(time.time()), principal.key_id, reason
        )
        if status == "license_not_found":
            raise HTTPException(status_code=404, detail="License not found")
        if status == "revoked":
            raise HTTPException(status_code=409, detail="Revoked licenses cannot be suspended")
        if status == "already_suspended":
            raise HTTPException(status_code=409, detail="License is already suspended")
        return {"suspended": success, "license_id": license_id, "status": status}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="License suspension unavailable") from exc


@app.post("/v1/licenses/{license_id}/reactivate")
def reactivate_license(license_id: str, x_admin_api_key: str = Header(default=""),
                       x_admin_totp: str = Header(default="")):
    principal = authenticate_admin(x_admin_api_key, "license:suspend", x_admin_totp)
    try:
        success, status = db.set_license_suspension(
            license_id, False, int(time.time()), principal.key_id
        )
        if status == "license_not_found":
            raise HTTPException(status_code=404, detail="License not found")
        if status == "revoked":
            raise HTTPException(status_code=409, detail="Revoked licenses cannot be reactivated")
        if status == "not_suspended":
            raise HTTPException(status_code=409, detail="License is not suspended")
        return {"reactivated": success, "license_id": license_id, "status": status}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="License reactivation unavailable") from exc


@app.post("/v1/licenses/issue", response_model=IssueLicenseResponse)
def issue(request: IssueLicenseRequest, x_admin_api_key: str = Header(default=""), x_admin_totp: str = Header(default="")):
    principal = authenticate_admin(x_admin_api_key, "license:issue", x_admin_totp)
    try:
        token, token_id, expires_at = issue_license(request)
        db.record_audit_event("license.issued", "success", int(time.time()), license_id=token_id,
            details={"product_id": request.product_id, "max_devices": request.max_devices, "admin_id": principal.key_id})
        return IssueLicenseResponse(token=token, token_id=token_id, expires_at=expires_at)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/v1/licenses/verify", response_model=VerifyLicenseResponse)
def verify(request: VerifyLicenseRequest):
    try:
        valid, reason, claims = verify_license(request.token, request.product_id)
        return VerifyLicenseResponse(valid=valid, reason=reason, claims=claims)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@app.post("/v1/licenses/activation-challenge", response_model=ActivationChallengeResponse)
def activation_challenge(request: ActivationChallengeRequest):
    try:
        valid, reason, claims = verify_license(request.token)
        if not valid:
            raise HTTPException(status_code=403, detail=reason)
        challenge_id = str(uuid.uuid4())
        nonce = secrets.token_urlsafe(32)
        now = int(time.time())
        created, create_reason = db.create_activation_challenge(claims["jti"], request.installation_id, challenge_id, nonce, now)
        if not created:
            raise HTTPException(status_code=403, detail=create_reason)
        db.record_audit_event("activation.challenge_created", "success", now, license_id=claims["jti"], installation_id=request.installation_id)
        return ActivationChallengeResponse(challenge_id=challenge_id, nonce=nonce, expires_in_seconds=120)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Activation challenge service unavailable") from exc


@app.post("/v1/licenses/activate", response_model=ActivateDeviceResponse)
def activate(request: ActivateDeviceRequest):
    try:
        valid, reason, claims = verify_license(request.token)
        if not valid:
            return ActivateDeviceResponse(activated=False, reason=reason)
        challenge = db.get_activation_challenge(request.challenge_id)
        if challenge is None or challenge["license_id"] != claims["jti"] or challenge["installation_id"] != request.installation_id:
            return ActivateDeviceResponse(activated=False, reason="challenge_not_found")
        if challenge["consumed_at"] is not None:
            return ActivateDeviceResponse(activated=False, reason="challenge_already_used")
        if challenge["expires_at"] <= int(time.time()):
            return ActivateDeviceResponse(activated=False, reason="challenge_expired")
        message = build_activation_proof_message(request.challenge_id, challenge["nonce"], claims["jti"], request.installation_id)
        if not verify_installation_proof(request.public_key, request.signature, message):
            db.record_audit_event("activation.failed", "rejected", int(time.time()), license_id=claims["jti"],
                installation_id=request.installation_id, details={"reason": "invalid_installation_proof"})
            return ActivateDeviceResponse(activated=False, reason="invalid_installation_proof")
        activated, activation_reason, activation_id = db.bind_device(claims["jti"], request.installation_id,
            request.public_key, request.challenge_id, int(time.time()))
        db.record_audit_event("activation.completed" if activated else "activation.failed",
            "success" if activated else "rejected", int(time.time()), license_id=claims["jti"],
            installation_id=request.installation_id, details={"reason": activation_reason})
        return ActivateDeviceResponse(activated=activated, reason=activation_reason, activation_id=activation_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Activation service unavailable") from exc


@app.post("/v1/licenses/{license_id}/revoke")
def revoke(license_id: str, x_admin_api_key: str = Header(default=""), x_admin_totp: str = Header(default="")):
    principal = authenticate_admin(x_admin_api_key, "license:revoke", x_admin_totp)
    try:
        if not db.revoke_license(license_id, int(time.time())):
            raise HTTPException(status_code=404, detail="License not found")
        db.record_audit_event("license.revoked", "success", int(time.time()), license_id=license_id, details={"admin_id": principal.key_id})
        return {"revoked": True, "license_id": license_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Revocation service unavailable") from exc


@app.get("/v1/licenses/{license_id}/devices")
def list_devices(
    license_id: str,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    authenticate_admin(x_admin_api_key, "license:manage_devices", x_admin_totp)
    try:
        license_record = db.get_license_status(license_id)
        if license_record is None:
            raise HTTPException(status_code=404, detail="License not found")
        devices = db.list_license_devices(license_id)
        return {
            "license_id": license_id,
            "devices": [
                {**device, "status": "deactivated" if device["revoked_at"] is not None else "active"}
                for device in devices
            ],
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Device list unavailable") from exc


@app.post("/v1/licenses/{license_id}/devices/{installation_id}/deactivate")
def deactivate_device(
    license_id: str,
    installation_id: str,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "license:manage_devices", x_admin_totp)
    if not re.fullmatch(r"[A-Za-z0-9._:-]{16,128}", installation_id):
        raise HTTPException(status_code=422, detail="Invalid installation_id")
    try:
        success, reason, activation_id = db.deactivate_device(
            license_id, installation_id, int(time.time()), principal.key_id
        )
        if reason == "device_not_found":
            raise HTTPException(status_code=404, detail="Device not found")
        if reason == "already_deactivated":
            return {
                "deactivated": False,
                "reason": reason,
                "activation_id": activation_id,
            }
        return {
            "deactivated": success,
            "reason": reason,
            "activation_id": activation_id,
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Device deactivation unavailable") from exc




def _kms_manager():
    from .kms import LicenseGuardKMS, KmsError
    if not settings.licenseguard_kms_master_key.strip():
        raise HTTPException(status_code=503, detail="self_hosted_kms_not_configured")
    try:
        return LicenseGuardKMS(settings.licenseguard_kms_master_key)
    except KmsError as exc:
        raise HTTPException(status_code=503, detail="kms_unavailable") from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="kms_storage_unavailable") from exc


@app.get("/v1/admin/kms/keys")
def list_kms_keys(
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    try:
        return {"keys": _kms_manager().list_keys()}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="kms_key_list_unavailable") from exc


@app.post("/v1/admin/kms/signing-keys")
def create_kms_signing_key(
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    try:
        manager = _kms_manager()
        key_id, public_key_pem = manager.create_signing_key()
        db.record_audit_event(
            "kms.signing_key.created", "success", int(time.time()),
            details={"key_id": key_id, "admin_id": principal.key_id},
        )
        return {
            "key_id": key_id,
            "public_key_pem": public_key_pem,
            "status": "active",
            "next_step": "Add this public key to LICENSE_VERIFY_KEYS_JSON and set LICENSE_SIGNING_KMS_KEY_ID before activating it.",
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="kms_signing_key_creation_unavailable") from exc


@app.post("/v1/admin/kms/encryption-keys")
def create_kms_encryption_key(
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    try:
        manager = _kms_manager()
        key_id = manager.create_symmetric_key()
        db.record_audit_event(
            "kms.encryption_key.created", "success", int(time.time()),
            details={"key_id": key_id, "admin_id": principal.key_id},
        )
        return {"key_id": key_id, "key_type": "AES-256-GCM", "status": "active"}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="kms_encryption_key_creation_unavailable") from exc


@app.patch("/v1/admin/kms/keys/{key_id}")
def change_kms_key_status(
    key_id: str,
    request: KmsKeyStatusRequest,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    if request.status not in {"active", "verify_only", "disabled"}:
        raise HTTPException(status_code=422, detail="Invalid KMS key status")
    if (
        key_id == settings.license_signing_kms_key_id.strip()
        and request.status != "active"
    ):
        raise HTTPException(
            status_code=409,
            detail="Switch LICENSE_SIGNING_KMS_KEY_ID to another verified key before retiring the active signer",
        )
    try:
        manager = _kms_manager()
        try:
            updated = manager.set_key_status(key_id, request.status)
        except Exception as exc:
            from .kms import KmsError
            if isinstance(exc, KmsError):
                raise HTTPException(status_code=409, detail="kms_key_transition_not_permitted") from exc
            raise
        if not updated:
            if db.kms_get_key(key_id) is None:
                raise HTTPException(status_code=404, detail="KMS key not found")
            raise HTTPException(status_code=409, detail="KMS key changed concurrently; reload and retry")
        db.record_audit_event(
            "kms.key.status_changed", "success", int(time.time()),
            details={"key_id": key_id, "status": request.status, "admin_id": principal.key_id},
        )
        return {"key_id": key_id, "status": request.status}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="kms_key_status_update_unavailable") from exc


@app.post("/v1/admin/credentials")
def create_admin_credential(
    request: AdminCredentialCreateRequest,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    if not ADMIN_KEY_ID_PATTERN.fullmatch(request.key_id):
        raise HTTPException(status_code=422, detail="Invalid administrator key ID")
    if request.key_id in _configured_keys() or (
        request.key_id == "legacy-admin"
        and settings.admin_api_key
        and settings.admin_api_key != "change-me"
        and not settings.admin_api_keys_json.strip()
    ):
        raise HTTPException(status_code=409, detail="Administrator key ID is reserved by bootstrap configuration")
    roles = _validate_admin_roles(request.roles)
    encryption_key = settings.admin_credential_encryption_key.strip()
    if not encryption_key:
        raise HTTPException(status_code=503, detail="Administrator credential encryption is not configured")
    try:
        from cryptography.fernet import Fernet
        cipher = Fernet(encryption_key.encode("ascii"))
        api_key = secrets.token_urlsafe(48)
        totp_secret = base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")
        encrypted_totp = cipher.encrypt(totp_secret.encode("ascii")).decode("ascii")
        import hashlib
        digest = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        db.create_admin_credential(
            request.key_id, digest, roles, encrypted_totp, int(time.time()), principal.key_id
        )
        uri = (
            "otpauth://totp/LicenseGuard:" + request.key_id
            + "?secret=" + totp_secret + "&issuer=LicenseGuard&algorithm=SHA1&digits=6&period=30"
        )
        return {
            "key_id": request.key_id,
            "api_key": api_key,
            "totp_secret": totp_secret,
            "provisioning_uri": uri,
            "roles": roles,
            "warning": "Save these secrets now. The API key and TOTP seed are shown only once.",
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Administrator credential creation unavailable") from exc


@app.get("/v1/admin/credentials")
def list_admin_credentials(
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    try:
        return {"credentials": db.list_admin_credentials()}
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Administrator credential list unavailable") from exc


@app.patch("/v1/admin/credentials/{key_id}")
def change_admin_credential_roles(
    key_id: str,
    request: AdminCredentialRolesRequest,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    roles = _validate_admin_roles(request.roles)
    try:
        success, reason = db.update_admin_credential_roles(
            key_id, roles, int(time.time()), principal.key_id
        )
        if reason == "not_found":
            raise HTTPException(status_code=404, detail="Administrator credential not found")
        if reason == "revoked":
            raise HTTPException(status_code=409, detail="Revoked credential cannot be modified")
        if reason == "last_admin":
            raise HTTPException(status_code=409, detail="Cannot remove the final active administrator")
        return {"updated": success, "key_id": key_id, "roles": roles}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Administrator credential update unavailable") from exc


@app.delete("/v1/admin/credentials/{key_id}")
def revoke_admin_credential(
    key_id: str,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "admin:manage", x_admin_totp)
    try:
        success, reason = db.revoke_admin_credential(key_id, int(time.time()), principal.key_id)
        if reason == "not_found":
            raise HTTPException(status_code=404, detail="Administrator credential not found")
        if reason == "already_revoked":
            raise HTTPException(status_code=409, detail="Administrator credential is already revoked")
        if reason == "last_admin":
            raise HTTPException(status_code=409, detail="Cannot revoke the final active administrator")
        return {"revoked": success, "key_id": key_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Administrator credential revocation unavailable") from exc


@app.get("/v1/admin/audit-events", response_model=AuditEventsResponse)
def audit_events(limit: int = 100, before_event_id: int | None = None,
    x_admin_api_key: str = Header(default=""), x_admin_totp: str = Header(default="")):
    authenticate_admin(x_admin_api_key, "audit:read", x_admin_totp)
    if limit < 1 or limit > 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    if before_event_id is not None and before_event_id < 1:
        raise HTTPException(status_code=422, detail="before_event_id must be positive")
    try:
        events = db.list_audit_events(limit, before_event_id)
        next_cursor = events[-1]["event_id"] if len(events) == limit else None
        return AuditEventsResponse(events=events, next_before_event_id=next_cursor)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Audit log unavailable") from exc


@app.post("/v1/licenses/offline-lease", response_model=OfflineLeaseResponse)
def offline_lease(request: OfflineLeaseRequest):
    try:
        lease, lease_id, expires_at = issue_offline_lease(request.token, request.installation_id, request.lease_seconds)
        db.record_audit_event("offline_lease.issued", "success", int(time.time()), installation_id=request.installation_id,
            details={"lease_id": lease_id, "expires_at": expires_at})
        return OfflineLeaseResponse(lease=lease, lease_id=lease_id, expires_at=expires_at,
            lease_seconds=expires_at - int(time.time()))
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Offline lease service unavailable") from exc
