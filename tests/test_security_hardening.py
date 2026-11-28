import asyncio

import pytest

from app.main import (
    RequestBodyLimitMiddleware,
    SecurityHeadersMiddleware,
    validate_production_configuration,
)
from app.config import settings


def _scope(path="/v1/licenses/verify"):
    return {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": "POST", "scheme": "http", "path": path,
        "raw_path": path.encode(), "query_string": b"", "headers": [],
        "client": ("192.0.2.1", 1234), "server": ("testserver", 80),
    }


def _run(middleware, path, chunks):
    sent = []
    iterator = iter(chunks)

    async def receive():
        try:
            return next(iterator)
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    asyncio.run(middleware(_scope(path), receive, send))
    return sent


def test_request_body_limit_rejects_oversized_api_payload():
    async def app(scope, receive, send):
        raise AssertionError("oversized request must not reach application")
    middleware = RequestBodyLimitMiddleware(app, max_bytes=4)
    sent = _run(middleware, "/v1/licenses/verify", [
        {"type": "http.request", "body": b"123", "more_body": True},
        {"type": "http.request", "body": b"45", "more_body": False},
    ])
    assert sent[0]["status"] == 413


def test_request_body_limit_allows_exact_limit_and_replays_body():
    seen = {}

    async def app(scope, receive, send):
        message = await receive()
        seen["body"] = message["body"]
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    middleware = RequestBodyLimitMiddleware(app, max_bytes=4)
    sent = _run(middleware, "/v1/licenses/verify", [
        {"type": "http.request", "body": b"1234", "more_body": False},
    ])
    assert seen["body"] == b"1234"
    assert sent[0]["status"] == 204


def test_request_body_limit_does_not_buffer_non_api_paths():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    middleware = RequestBodyLimitMiddleware(app, max_bytes=1)
    sent = _run(middleware, "/health", [
        {"type": "http.request", "body": b"unbounded", "more_body": False},
    ])
    assert sent[0]["status"] == 204


def test_security_headers_and_no_store_are_added_to_api_responses():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    middleware = SecurityHeadersMiddleware(app, hsts_enabled=True)
    sent = _run(middleware, "/v1/licenses/verify", [])
    headers = dict(sent[0]["headers"])
    assert headers[b"x-content-type-options"] == b"nosniff"
    assert headers[b"cache-control"] == b"no-store"
    assert b"strict-transport-security" in headers


def test_production_configuration_fails_closed(monkeypatch):
    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.setattr(settings, "rate_limit_redis_url", "")
    monkeypatch.setattr(settings, "aws_kms_key_id", "")
    monkeypatch.setattr(settings, "license_verify_keys_json", "")
    monkeypatch.setattr(settings, "admin_api_keys_json", "")
    with pytest.raises(RuntimeError, match="Unsafe production configuration"):
        validate_production_configuration()


def test_development_configuration_does_not_require_production_services(monkeypatch):
    monkeypatch.setattr(settings, "environment", "development")
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.setattr(settings, "rate_limit_redis_url", "")
    monkeypatch.setattr(settings, "aws_kms_key_id", "")
    monkeypatch.setattr(settings, "license_verify_keys_json", "")
    monkeypatch.setattr(settings, "admin_api_keys_json", "")
    validate_production_configuration()



def _configure_valid_production_base(monkeypatch):
    import base64
    from cryptography.fernet import Fernet
    import app.main as main

    monkeypatch.setattr(settings, "environment", "production")
    monkeypatch.setattr(settings, "database_url", "postgresql://db.example/licenseguard")
    monkeypatch.setattr(settings, "rate_limit_redis_url", "redis://localhost:6379/0")
    monkeypatch.setattr(settings, "license_verify_keys_json", '{"active":"public-key"}')
    monkeypatch.setattr(settings, "license_signing_kid", "active")
    monkeypatch.setattr(settings, "admin_api_keys_json", '{"bootstrap":{}}')
    monkeypatch.setattr(settings, "admin_credential_encryption_key", Fernet.generate_key().decode())
    monkeypatch.setattr(settings, "max_request_body_bytes", 1_048_576)
    monkeypatch.setattr(settings, "metrics_enabled", False)
    monkeypatch.setattr(settings, "license_signing_kms_key_id", "lgk_test")
    monkeypatch.setattr(
        settings, "licenseguard_kms_master_key",
        base64.b64encode(b"m" * 32).decode("ascii"),
    )
    monkeypatch.setattr(settings, "aws_kms_key_id", "")
    monkeypatch.setattr(settings, "aws_region", "")
    monkeypatch.setattr(settings, "license_signing_private_key", "")
    monkeypatch.setattr(main, "_verification_keys", lambda: {"active": object()})
    monkeypatch.setattr(
        main, "_configured_keys",
        lambda: {"bootstrap": {"roles": ["admin:manage"]}},
    )


def test_production_configuration_accepts_self_hosted_kms(monkeypatch):
    _configure_valid_production_base(monkeypatch)
    validate_production_configuration()


def test_production_configuration_rejects_invalid_self_hosted_kms_master_key(monkeypatch):
    _configure_valid_production_base(monkeypatch)
    monkeypatch.setattr(settings, "licenseguard_kms_master_key", "not-valid-base64")
    with pytest.raises(RuntimeError, match="LICENSEGUARD_KMS_MASTER_KEY"):
        validate_production_configuration()

def test_production_configuration_rejects_multiple_signing_backends(monkeypatch):
    _configure_valid_production_base(monkeypatch)
    monkeypatch.setattr(settings, "aws_kms_key_id", "arn:aws:kms:eu-central-1:123:key/test")
    monkeypatch.setattr(settings, "aws_region", "eu-central-1")
    with pytest.raises(RuntimeError, match="only one signing backend"):
        validate_production_configuration()


def test_production_configuration_requires_complete_aws_backend(monkeypatch):
    _configure_valid_production_base(monkeypatch)
    monkeypatch.setattr(settings, "license_signing_kms_key_id", "")
    monkeypatch.setattr(settings, "licenseguard_kms_master_key", "")
    monkeypatch.setattr(settings, "aws_kms_key_id", "arn:aws:kms:eu-central-1:123:key/test")
    monkeypatch.setattr(settings, "aws_region", "")
    monkeypatch.setattr(settings, "license_signing_private_key", "")
    with pytest.raises(RuntimeError, match="AWS_KMS_KEY_ID and AWS_REGION"):
        validate_production_configuration()
