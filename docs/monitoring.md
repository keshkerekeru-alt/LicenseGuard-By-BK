# Monitoring and metrics

LicenseGuard exposes a dependency-free Prometheus text endpoint at `GET /metrics`.

## Enable

Set:

```dotenv
METRICS_ENABLED=true
METRICS_BEARER_TOKEN=<random-secret-at-least-32-characters>
```

Scrape with an Authorization header:

```
Authorization: Bearer <random-secret>
```

The endpoint returns 404 while disabled and 401 without a valid bearer token. Keep it behind a private network or trusted monitoring gateway as well; the bearer token is an additional control, not a substitute for network isolation. Use HTTPS.

## Metrics

- `licenseguard_http_requests_total`: HTTP request count by method and status.
- `licenseguard_http_request_duration_seconds_sum`: cumulative request duration by method and status.
- `licenseguard_http_request_duration_seconds_count`: matching observation count.

Labels are deliberately limited to a fixed HTTP method set and status code. Paths, license IDs, installation IDs, IP addresses, tokens, and administrator identifiers are never metric labels. This avoids high-cardinality growth and reduces sensitive metadata exposure.

The duration sum and count can be used to calculate average latency. Histogram buckets and per-endpoint business metrics are not included in this initial implementation. Metrics are process-local; aggregate across replicas in Prometheus and expect counters to reset on process restart.

## Alerting

Configure alerts in the monitoring platform, for example on elevated 5xx rates, sustained 429 responses, or readiness probe failures. LicenseGuard does not send email, SMS, or PagerDuty alerts itself. Use a private scrape network and alert manager integration owned by the operator.
