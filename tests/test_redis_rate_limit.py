import asyncio
import os
import uuid

import pytest

from app.rate_limit import InMemoryRateLimitMiddleware


REDIS_URL = os.getenv("TEST_REDIS_URL")


def test_redis_rate_limit_is_shared_between_instances_and_expires():
    if not REDIS_URL:
        pytest.skip("TEST_REDIS_URL is not configured")

    async def run():
        client_ip = f"192.0.2.{uuid.uuid4().hex}"
        prefix = f"licenseguard:test:{uuid.uuid4().hex}:"
        first = InMemoryRateLimitMiddleware(
            app=None, requests=2, window_seconds=2,
            redis_url=REDIS_URL, redis_key_prefix=prefix,
        )
        second = InMemoryRateLimitMiddleware(
            app=None, requests=2, window_seconds=2,
            redis_url=REDIS_URL, redis_key_prefix=prefix,
        )

        async def app(scope, receive, send):
            await send({"type": "http.response.start", "status": 204, "headers": []})
            await send({"type": "http.response.body", "body": b""})

        first.app = app
        second.app = app

        async def invoke(middleware):
            sent = []

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message):
                sent.append(message)

            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/v1/licenses/verify",
                "raw_path": b"/v1/licenses/verify",
                "query_string": b"",
                "headers": [],
                "client": (client_ip, 12345),
                "server": ("testserver", 80),
            }
            await middleware(scope, receive, send)
            return sent[0]

        try:
            assert (await invoke(first))["status"] == 204
            assert (await invoke(second))["status"] == 204
            blocked = await invoke(first)
            assert blocked["status"] == 429
            assert any(k == b"retry-after" for k, _ in blocked["headers"])
            await asyncio.sleep(2.1)
            assert (await invoke(second))["status"] == 204
        finally:
            await first._redis.aclose()
            await second._redis.aclose()

    asyncio.run(run())
