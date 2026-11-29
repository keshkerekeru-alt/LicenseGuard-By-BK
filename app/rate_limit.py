import asyncio
import hashlib
import json
import threading
import time

from . import db


class InMemoryRateLimitMiddleware:
    """Atomic shared PostgreSQL fixed-window limiter with a local dev fallback.

    Client identifiers are SHA-256 hashed before storage. Production fails
    closed when PostgreSQL cannot enforce the shared limit; it never silently
    downgrades to process-local counters.
    """

    def __init__(
        self,
        app,
        requests: int = 60,
        window_seconds: int = 60,
        max_clients: int = 10_000,
        clock=time.monotonic,
        database_enabled: bool = False,
        fail_closed: bool = False,
    ):
        if requests < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("rate-limit settings must be positive")
        self.app = app
        self.requests = requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clock = clock
        self.database_enabled = database_enabled
        self.fail_closed = fail_closed
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, int]] = {}

    def _check_local(self, client_key: str) -> tuple[bool, int]:
        now = self.clock()
        with self._lock:
            bucket = self._buckets.get(client_key)
            if bucket is None:
                if len(self._buckets) >= self.max_clients:
                    expired = [
                        key for key, (started, _) in self._buckets.items()
                        if now - started >= self.window_seconds
                    ]
                    for key in expired:
                        self._buckets.pop(key, None)
                if len(self._buckets) >= self.max_clients:
                    return False, self.window_seconds
                self._buckets[client_key] = (now, 1)
                return True, 0

            started, count = bucket
            elapsed = now - started
            if elapsed >= self.window_seconds:
                self._buckets[client_key] = (now, 1)
                return True, 0
            if count >= self.requests:
                return False, max(1, int(self.window_seconds - elapsed + 0.999))
            self._buckets[client_key] = (started, count + 1)
            return True, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        client_key = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()

        try:
            if self.database_enabled:
                allowed, retry_after = await asyncio.to_thread(
                    db.consume_rate_limit,
                    client_key,
                    self.requests,
                    self.window_seconds,
                )
            elif self.fail_closed:
                raise RuntimeError("shared_rate_limit_database_not_configured")
            else:
                allowed, retry_after = self._check_local(client_key)
        except Exception:
            if self.fail_closed:
                body = json.dumps({"detail": "Rate limit service unavailable"}).encode("utf-8")
                headers = [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"retry-after", b"1"),
                ]
                await send({"type": "http.response.start", "status": 503, "headers": headers})
                await send({"type": "http.response.body", "body": body})
                return
            allowed, retry_after = self._check_local(client_key)

        if not allowed:
            body = json.dumps({"detail": "Rate limit exceeded"}).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"retry-after", str(retry_after).encode("ascii")),
            ]
            await send({"type": "http.response.start", "status": 429, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)
