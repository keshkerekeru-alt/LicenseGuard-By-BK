from pydantic import BaseModel, Field, ConfigDict


class IssueLicenseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    subject: str = Field(min_length=1, max_length=200)
    product_id: str = Field(min_length=1, max_length=100)
    features: list[str] = Field(default_factory=list, max_length=100)
    max_devices: int = Field(default=1, ge=1, le=10_000)
    expires_in_seconds: int = Field(default=2_592_000, ge=60)
    license_id: str | None = Field(default=None, max_length=200)


class IssueLicenseResponse(BaseModel):
    token: str
    token_id: str
    expires_at: int


class VerifyLicenseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=16_384)
    product_id: str | None = Field(default=None, max_length=100)


class VerifyLicenseResponse(BaseModel):
    valid: bool
    reason: str
    claims: dict | None = None


class ActivationChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=16_384)
    installation_id: str = Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")


class ActivationChallengeResponse(BaseModel):
    challenge_id: str
    nonce: str
    expires_in_seconds: int


class ActivateDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=16_384)
    installation_id: str = Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    challenge_id: str = Field(min_length=36, max_length=36)
    public_key: str = Field(min_length=40, max_length=64)
    signature: str = Field(min_length=80, max_length=100)


class ActivateDeviceResponse(BaseModel):
    activated: bool
    reason: str
    activation_id: str | None = None


class OfflineLeaseRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=16_384)
    installation_id: str = Field(min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")
    lease_seconds: int = Field(default=86_400, ge=300, le=604_800)


class OfflineLeaseResponse(BaseModel):
    lease: str
    lease_id: str
    expires_at: int
    lease_seconds: int


class AuditEventsResponse(BaseModel):
    events: list[dict]
    next_before_event_id: int | None = None
