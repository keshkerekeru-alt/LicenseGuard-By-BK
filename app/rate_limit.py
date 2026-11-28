import json
import threading
import time


class InMemoryRateLimitMiddleware:
    """Per-client fixed-window API limiter for a single application process.

    Forwarded headers are deliberately ignored. Put a trusted proxy in front
    of the app and configure that proxy to enforce client-IP limits in production.
    """

    def __init__(
        self,
        app,
        requests: int = 60,
        window_seconds: int = 60,
        max_clients: int = 10_000,
        clock=time.monotonic,
    ):
        if requests < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("rate-limit settings must be positive")
        self.app = app
        self.requests = requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[float, int]] = {}

    def _check(self, client_ip: str) -> tuple[bool, int]:
        now = self.clock()
        with self._lock:
            bucket = self._buckets.get(client_ip)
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
                self._buckets[client_ip] = (now, 1)
                return True, 0

            started, count = bucket
            elapsed = now - started
            if elapsed >= self.window_seconds:
                self._buckets[client_ip] = (now, 1)
                return True, 0
            if count >= self.requests:
                retry_after = max(1, int(self.window_seconds - elapsed + 0.999))
                return False, retry_after
            self._buckets[client_ip] = (started, count + 1)
            return True, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        allowed, retry_after = self._check(client_ip)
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
