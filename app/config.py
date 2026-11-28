from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "LicenseGuard AI"
    environment: str = "development"
    license_issuer: str = "https://licenseguard.example"
    license_audience: str = "licenseguard-client"
    admin_api_key: str = "change-me"
    admin_api_keys_json: str = ""
    admin_totp_secret: str = ""
    admin_credential_encryption_key: str = ""
    license_signing_private_key: str = ""
    license_verify_public_key: str = ""
    license_verify_keys_json: str = ""
    license_signing_kid: str = "legacy"
    aws_kms_key_id: str = ""
    aws_region: str = ""
    licenseguard_kms_master_key: str = ""
    license_signing_kms_key_id: str = ""
    max_license_ttl_seconds: int = 31_536_000
    database_path: str = ".licenseguard.sqlite3"
    database_url: str = ""
    rate_limit_requests: int = 60
    rate_limit_window_seconds: int = 60
    rate_limit_max_clients: int = 10000
    rate_limit_redis_url: str = ""
    rate_limit_redis_key_prefix: str = "licenseguard:ratelimit:"
    max_request_body_bytes: int = 1_048_576
    hsts_enabled: bool = False
    metrics_enabled: bool = False
    metrics_bearer_token: str = ""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
