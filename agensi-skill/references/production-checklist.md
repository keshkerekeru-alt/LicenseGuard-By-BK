# Production checklist

## Before deployment
- [ ] Use PostgreSQL, Redis and AWS KMS; production startup rejects missing required settings.
- [ ] Configure verification keyring before switching active signing key.
- [ ] Use least-privilege IAM for KMS Sign, GetPublicKey and DescribeKey.
- [ ] Configure scoped admin API keys and TOTP.
- [ ] Keep all signing private keys, admin keys, TOTP seeds and database credentials out of Git.
- [ ] Set HTTPS and HSTS only when TLS termination is correctly configured.
- [ ] Restrict inbound traffic; do not expose database or Redis publicly.
- [ ] If enabling Prometheus, set a random bearer token of at least 32 characters and restrict /metrics to a private monitoring network.

## Backup and recovery
- [ ] Run PostgreSQL custom-format backup.
- [ ] Verify the SHA-256 manifest.
- [ ] Copy backup and manifest to encrypted off-host storage.
- [ ] Restore into a clean test database with explicit confirmation.
- [ ] Perform a documented recovery drill.
- [ ] Export audit JSONL and archive it in controlled storage.

## Monitoring
- [ ] Scrape /metrics and /ready.
- [ ] Alert on sustained 5xx, abnormal 429 rate, readiness failures and backup failures.
- [ ] Aggregate counters across replicas; metrics are process-local and reset at restart.
- [ ] Configure alert delivery in the operator's alert manager; the API does not send notifications by itself.

## Security limitations
- A database owner or host administrator can tamper with local infrastructure beyond application-level audit controls.
- Offline revocation takes effect only after reconnect or lease expiry.
- Installation key binding is not hardware-backed attestation.
- A compromised client can be patched; this system raises the cost of abuse but is not unbreakable DRM.
- CI tests do not replace a real AWS KMS test, a real backup/restore drill or production penetration testing.
