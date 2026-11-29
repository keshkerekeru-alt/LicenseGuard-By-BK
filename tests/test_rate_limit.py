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


def test_production_rate_limit_fails_closed_without_postgres(monkeypatch):
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=10, window_seconds=30, database_enabled=False,
        fail_closed=True,
    )
    messages = _request(middleware)
    assert messages[0]["status"] == 503
    assert b"Rate limit service unavailable" in messages[1]["body"]


def test_postgres_rate_limit_uses_shared_database(monkeypatch):
    calls = []

    def consume(bucket_key, requests, window_seconds):
        calls.append((bucket_key, requests, window_seconds))
        return False, 17

    monkeypatch.setattr("app.rate_limit.db.consume_rate_limit", consume)
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=5, window_seconds=30, database_enabled=True,
        fail_closed=True,
    )
    messages = _request(middleware)
    assert messages[0]["status"] == 429
    assert (b"retry-after", b"17") in messages[0]["headers"]
    assert calls and len(calls[0][0]) == 64
    assert calls[0][1:] == (5, 30)


def test_postgres_rate_limit_failure_fails_closed(monkeypatch):
    def unavailable(*_args):
        raise ConnectionError("database unavailable")

    monkeypatch.setattr("app.rate_limit.db.consume_rate_limit", unavailable)
    middleware = InMemoryRateLimitMiddleware(
        app=None, requests=5, window_seconds=30, database_enabled=True,
        fail_closed=True,
    )
    messages = _request(middleware)
    assert messages[0]["status"] == 503
    assert b"Rate limit service unavailable" in messages[1]["body"]
