import asyncio

from app.rate_limit import InMemoryRateLimitMiddleware


def _request(middleware, path="/v1/licenses/verify", ip="192.0.2.10"):
    sent = []

    async def app(scope, receive, send):
        sent.append({"type": "http.response.start", "status": 204, "headers": []})
        sent.append({"type": "http.response.body", "body": b""})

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
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"x-forwarded-for", b"203.0.113.99")],
        "client": (ip, 12345),
        "server": ("testserver", 80),
    }
    middleware.app = app
    asyncio.run(middleware(scope, receive, send))
    return sent


def test_rate_limit_blocks_after_configured_request_count():
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=2, window_seconds=30, clock=lambda: 100.0
    )
    assert _request(middleware)[0]["status"] == 204
    assert _request(middleware)[0]["status"] == 204
    response = _request(middleware)[0]
    assert response["status"] == 429
    assert (b"retry-after", b"30") in response["headers"]


def test_rate_limit_is_per_client_and_resets_after_window():
    now = [50.0]
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=1, window_seconds=10, clock=lambda: now[0]
    )
    assert _request(middleware, ip="192.0.2.1")[0]["status"] == 204
    assert _request(middleware, ip="192.0.2.2")[0]["status"] == 204
    assert _request(middleware, ip="192.0.2.1")[0]["status"] == 429
    now[0] = 60.0
    assert _request(middleware, ip="192.0.2.1")[0]["status"] == 204


def test_non_api_paths_are_not_rate_limited():
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=1, window_seconds=10, clock=lambda: 1.0
    )
    assert _request(middleware, path="/health")[0]["status"] == 204
    assert _request(middleware, path="/health")[0]["status"] == 204



def test_production_rate_limit_fails_closed_when_redis_is_unavailable(monkeypatch):
    async def unavailable(_client_ip):
        raise ConnectionError("redis unavailable")

    middleware = InMemoryRateLimitMiddleware(
        app=None,
        requests=10,
        window_seconds=30,
        redis_url="redis://localhost:6379/0",
        fail_closed=True,
    )
    monkeypatch.setattr(middleware, "_check_redis", unavailable)
    messages = _request(middleware)
    assert messages[0]["status"] == 503
    assert b"Rate limit service unavailable" in messages[1]["body"]


def test_fail_closed_mode_rejects_missing_redis_configuration():
    middleware = InMemoryRateLimitMiddleware(
        app=None,
        requests=10,
        window_seconds=30,
        redis_url="",
        fail_closed=True,
    )
    messages = _request(middleware)
    assert messages[0]["status"] == 503
    assert b"Rate limit service unavailable" in messages[1]["body"]
