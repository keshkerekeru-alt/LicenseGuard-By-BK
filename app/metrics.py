import hmac
import threading
import time
from collections import defaultdict


class MetricsRegistry:
    """Small dependency-free Prometheus registry with bounded label cardinality."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests = defaultdict(int)
        self._latency = defaultdict(float)
        self._buckets = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)

    def observe(self, method: str, status: int, elapsed: float) -> None:
        # Only fixed method/status labels are retained; paths, IDs and IPs are excluded.
        key = (method if method in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"} else "OTHER", str(status))
        with self._lock:
            self._requests[key] += 1
            self._latency[key] += max(0.0, elapsed)

    def render(self) -> str:
        with self._lock:
            requests = dict(self._requests)
            latency = dict(self._latency)
        lines = [
            "# HELP licenseguard_http_requests_total HTTP requests by method and status.",
            "# TYPE licenseguard_http_requests_total counter",
        ]
        for (method, status), count in sorted(requests.items()):
            lines.append(f'licenseguard_http_requests_total{{method="{method}",status="{status}"}} {count}')
        lines.extend([
            "# HELP licenseguard_http_request_duration_seconds_sum Total request duration in seconds.",
            "# TYPE licenseguard_http_request_duration_seconds_sum counter",
        ])
        for (method, status), total in sorted(latency.items()):
            lines.append(f'licenseguard_http_request_duration_seconds_sum{{method="{method}",status="{status}"}} {total:.6f}')
        lines.extend([
            "# HELP licenseguard_http_request_duration_seconds_count Observed HTTP request count.",
            "# TYPE licenseguard_http_request_duration_seconds_count counter",
        ])
        for (method, status), count in sorted(requests.items()):
            lines.append(f'licenseguard_http_request_duration_seconds_count{{method="{method}",status="{status}"}} {count}')
        return "\n".join(lines) + "\n"


registry = MetricsRegistry()


class MetricsMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("path") == "/metrics":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status = 500

        async def wrapped_send(message):
            nonlocal status
            if message["type"] == "http.response.start":
                status = int(message["status"])
            await send(message)

        await self.app(scope, receive, wrapped_send)
        registry.observe(scope.get("method", "OTHER"), status, time.perf_counter() - started)


def metrics_authorized(configured_token: str, supplied_token: str) -> bool:
    return bool(configured_token) and hmac.compare_digest(configured_token, supplied_token)
