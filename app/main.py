from fastapi import FastAPI, Header, HTTPException

from .config import settings
from .schemas import IssueLicenseRequest, IssueLicenseResponse, VerifyLicenseRequest, VerifyLicenseResponse
from .service import issue_license, verify_license

app = FastAPI(title=settings.app_name, version="0.1.0", description="Ed25519-backed software license service")


@app.get("/health")
def health():
    return {"status": "ok", "service": settings.app_name}


@app.post("/v1/licenses/issue", response_model=IssueLicenseResponse)
def issue(request: IssueLicenseRequest, x_admin_api_key: str = Header(default="")):
    if not settings.admin_api_key or settings.admin_api_key == "change-me" or x_admin_api_key != settings.admin_api_key:
        raise HTTPException(status_code=401, detail="Unauthorized")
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
