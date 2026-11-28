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
)
from .service import issue_license, verify_license

app = FastAPI(title=settings.app_name, version="0.3.0", description="Ed25519-backed software license service")


def require_admin(provided_key: str):
    if not settings.admin_api_key or settings.admin_api_key == "change-me" or provided_key != settings.admin_api_key:
        raise HTTPException(status_code=401, detail="Unauthorized")


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name}


@app.post("/v1/licenses/issue", response_model=IssueLicenseResponse)
def issue(request: IssueLicenseRequest, x_admin_api_key: str = Header(default="")):
    require_admin(x_admin_api_key)
    try:
        token, token_id, expires_at = issue_license(request)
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
            return ActivateDeviceResponse(activated=False, reason="invalid_installation_proof")

        activated, activation_reason, activation_id = db.bind_device(
            claims["jti"], request.installation_id, request.public_key,
            request.challenge_id, int(time.time())
        )
        return ActivateDeviceResponse(
            activated=activated, reason=activation_reason, activation_id=activation_id
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Activation service unavailable") from exc


@app.post("/v1/licenses/{license_id}/revoke")
def revoke(license_id: str, x_admin_api_key: str = Header(default="")):
    require_admin(x_admin_api_key)
    try:
        if not db.revoke_license(license_id, int(time.time())):
            raise HTTPException(status_code=404, detail="License not found")
        return {"revoked": True, "license_id": license_id}
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Revocation service unavailable") from exc
