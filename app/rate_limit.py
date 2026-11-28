import hashlib
import json
import threading
import time

from redis.asyncio import Redis


_FIXED_WINDOW_SCRIPT = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local ttl = redis.call('TTL', KEYS[1])
return {count, ttl}
"""


class InMemoryRateLimitMiddleware:
    """Fixed-window limiter with optional shared Redis storage.

    Redis operations are atomic through Lua. If Redis is unavailable, the
    middleware falls back to a bounded process-local limiter. Forwarded
    headers are deliberately ignored; trust proxy IPs only at a configured,
    trusted reverse proxy that strips and rewrites those headers.
    """

    def __init__(
        self,
        app,
        requests: int = 60,
        window_seconds: int = 60,
        max_clients: int = 10_000,
        clock=time.monotonic,
        redis_url: str = "",
        redis_key_prefix: str = "licenseguard:ratelimit:",
        fail_closed: bool = False,
    ):
        if requests < 1 or window_seconds < 1 or max_clients < 1:
            raise ValueError("rate-limit settings must be positive")
        if not redis_key_prefix or len(redis_key_prefix) > 128:
            raise ValueError("rate-limit Redis key prefix must be 1-128 characters")
        self.app = app
        self.requests = requests
        self.window_seconds = window_seconds
        self.max_clients = max_clients
        self.clock = clock
        self.redis_key_prefix = redis_key_prefix
        self.fail_closed = fail_closed
        self._redis = Redis.from_url(redis_url, decode_responses=False) if redis_url else None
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

    async def _check_redis(self, client_ip: str) -> tuple[bool, int]:
        # Hash client identifiers so raw IPs are not stored in Redis key names.
        client_hash = hashlib.sha256(client_ip.encode("utf-8")).hexdigest()
        key = f"{self.redis_key_prefix}{client_hash}"
        count, ttl = await self._redis.eval(
            _FIXED_WINDOW_SCRIPT, 1, key, self.window_seconds
        )
        count, ttl = int(count), int(ttl)
        if count > self.requests:
            return False, max(1, ttl)
        return True, 0

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope.get("path", "").startswith("/v1/"):
            await self.app(scope, receive, send)
            return

        client = scope.get("client")
        client_ip = client[0] if client else "unknown"
        if self.fail_closed and self._redis is None:
            body = json.dumps({"detail": "Rate limit service unavailable"}).encode("utf-8")
            headers = [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"retry-after", b"1"),
            ]
            await send({"type": "http.response.start", "status": 503, "headers": headers})
            await send({"type": "http.response.body", "body": body})
            return
        try:
            if self._redis is not None:
                allowed, retry_after = await self._check_redis(client_ip)
            else:
                allowed, retry_after = self._check(client_ip)
        except Exception:
            # Production must not silently downgrade a shared distributed
            # limiter to per-process counters when Redis becomes unavailable.
            if self.fail_closed and self._redis is not None:
                body = json.dumps({"detail": "Rate limit service unavailable"}).encode("utf-8")
                headers = [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"retry-after", b"1"),
                ]
                await send({"type": "http.response.start", "status": 503, "headers": headers})
                await send({"type": "http.response.body", "body": body})
                return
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
