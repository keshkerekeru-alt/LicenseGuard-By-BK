# Contributing to LicenseGuard

Thank you for considering a contribution.

## Before opening a change

1. Search existing issues and pull requests to avoid duplicate work.
2. For security vulnerabilities, do **not** open a public issue. Follow [SECURITY.md](SECURITY.md).
3. For a substantial feature, open an issue first to agree on scope and security implications.

## Development setup

Requires Python 3.11 or newer.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\\Scripts\\activate
pip install -e ".[dev]"
cp .env.example .env
pytest
```

For PostgreSQL and Redis integration tests, use the service configuration in the GitHub Actions workflow and the relevant documentation under `docs/`.

## Pull request expectations

- Keep changes focused and explain the problem being solved.
- Add or update tests for behavior changes, especially authorization, cryptography, activation concurrency, and revocation.
- Update the README or relevant docs when API behavior, configuration, or operational requirements change.
- Never commit secrets, real customer license tokens, private keys, credentials, or production data.
- Preserve backwards compatibility unless a breaking change is explicitly documented.
- Do not claim production readiness based only on unit tests or mocked integrations.

## Security-sensitive changes

Changes involving signing, verification, key rotation, TOTP, permissions, device identity, offline leases, or audit storage require explicit threat-model reasoning and negative tests. Prefer fail-closed behavior for privileged operations.

## Commit and review

Use clear commit messages (for example, `fix: reject expired offline leases` or `docs: clarify key rotation`). A maintainer may request revisions or additional tests before merging.
