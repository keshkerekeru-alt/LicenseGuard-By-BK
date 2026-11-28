import secrets
import time
import uuid

from fastapi import FastAPI, Header, HTTPException

from . import db
from .config import settings
from .crypto import verify_installation_proof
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
    OfflineLeaseRequest,\n    OfflineLeaseResponse,
)
from .service import issue_license, verify_license, issue_offline_lease
from .rate_limit import InMemoryRateLimitMiddleware
from .admin_auth import authenticate_admin

app = FastAPI(title=settings.app_name, version="0.9.0", description="Ed25519-backed software license service")
app.add_middleware(
    InMemoryRateLimitMiddleware,
    requests=settings.rate_limit_requests,
    window_seconds=settings.rate_limit_window_seconds,
    max_clients=settings.rate_limit_max_clients,
    redis_url=settings.rate_limit_redis_url,
    redis_key_prefix=settings.rate_limit_redis_key_prefix,
)


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name}


@app.post("/v1/licenses/issue", response_model=IssueLicenseResponse)
def issue(
    request: IssueLicenseRequest,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "license:issue", x_admin_totp)
    try:
        token, token_id, expires_at = issue_license(request)
        db.record_audit_event(
            "license.issued", "success", int(time.time()), license_id=token_id,
            details={"product_id": request.product_id, "max_devices": request.max_devices, "admin_id": principal.key_id},
        )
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
        created, create_reason = db.create_activation_challenge(
            claims["jti"], request.installation_id, challenge_id, nonce, now
        )
        if not created:
            raise HTTPException(status_code=403, detail=create_reason)
        db.record_audit_event(
            "activation.challenge_created", "success", now,
            license_id=claims["jti"], installation_id=request.installation_id,
        )
        return ActivationChallengeResponse(
            challenge_id=challenge_id, nonce=nonce, expires_in_seconds=120
        )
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

        message = (
            "LicenseGuard activation v1\n"
            f"{request.challenge_id}\n{challenge['nonce']}\n"
            f"{claims['jti']}\n{request.installation_id}"
        )
        if not verify_installation_proof(request.public_key, request.signature, message):
            db.record_audit_event(
                "activation.failed", "rejected", int(time.time()),
                license_id=claims["jti"], installation_id=request.installation_id,
                details={"reason": "invalid_installation_proof"},
            )
            return ActivateDeviceResponse(activated=False, reason="invalid_installation_proof")

        activated, activation_reason, activation_id = db.bind_device(
            claims["jti"], request.installation_id, request.public_key,
            request.challenge_id, int(time.time())
        )
        db.record_audit_event(
            "activation.completed" if activated else "activation.failed",
            "success" if activated else "rejected", int(time.time()),
            license_id=claims["jti"], installation_id=request.installation_id,
            details={"reason": activation_reason},
        )
        return ActivateDeviceResponse(
            activated=activated, reason=activation_reason, activation_id=activation_id
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Activation service unavailable") from exc


@app.post("/v1/licenses/{license_id}/revoke")
def revoke(
    license_id: str,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
    principal = authenticate_admin(x_admin_api_key, "license:revoke", x_admin_totp)
    try:
        if not db.revoke_license(license_id, int(time.time())):
            raise HTTPException(status_code=404, detail="License not found")
        db.record_audit_event(
            "license.revoked", "success", int(time.time()), license_id=license_id,
            details={"admin_id": principal.key_id}
        )
        return {"revoked": True, "license_id": license_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Revocation service unavailable") from exc



@app.get("/v1/admin/audit-events", response_model=AuditEventsResponse)
def audit_events(
    limit: int = 100,
    before_event_id: int | None = None,
    x_admin_api_key: str = Header(default=""),
    x_admin_totp: str = Header(default=""),
):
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
        lease, lease_id, expires_at = issue_offline_lease(
            request.token, request.installation_id, request.lease_seconds
        )
        db.record_audit_event(
            "offline_lease.issued", "success", int(time.time()),
            installation_id=request.installation_id,
            details={"lease_id": lease_id, "expires_at": expires_at},
        )
        return OfflineLeaseResponse(
            lease=lease, lease_id=lease_id, expires_at=expires_at,
            lease_seconds=expires_at - int(time.time()),
        )
    except ValueError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Offline lease service unavailable") from exc
