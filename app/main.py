import time

from fastapi import FastAPI, Header, HTTPException

from . import db
from .config import settings
from .schemas import (
    ActivateDeviceRequest,
    ActivateDeviceResponse,
    IssueLicenseRequest,
    IssueLicenseResponse,
    VerifyLicenseRequest,
    VerifyLicenseResponse,
)
from .service import issue_license, verify_license

app = FastAPI(title=settings.app_name, version="0.2.0", description="Ed25519-backed software license service")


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


@app.post("/v1/licenses/activate", response_model=ActivateDeviceResponse)
def activate(request: ActivateDeviceRequest):
    try:
        valid, reason, claims = verify_license(request.token)
        if not valid:
            return ActivateDeviceResponse(activated=False, reason=reason)
        activated, activation_reason, activation_id = db.activate_device(
            claims["jti"], request.installation_id, int(time.time())
        )
        return ActivateDeviceResponse(
            activated=activated,
            reason=activation_reason,
            activation_id=activation_id,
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
