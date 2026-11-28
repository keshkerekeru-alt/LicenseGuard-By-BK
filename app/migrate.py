"""Explicit owner-run PostgreSQL schema migration entry point.

Run as a controlled deployment step with a migration-owner DATABASE_URL.
The web application never invokes this module automatically.
"""
from . import db
from .config import settings


def main() -> None:
    if not settings.database_url.strip():
        raise SystemExit("DATABASE_URL must point to the PostgreSQL migration database")
    if not settings.database_url.strip().startswith(("postgres://", "postgresql://")):
        raise SystemExit("The migration command requires PostgreSQL")
    if settings.environment.strip().lower() not in {"production", "prod"}:
        raise SystemExit("Set ENVIRONMENT=production explicitly for this migration command")

    # The DATABASE_URL used here must belong to a controlled migration identity,
    # never the restricted runtime login. The command is intentionally separate
    # from FastAPI startup and readiness.
    # KMS bootstrap also invokes the shared PostgreSQL schema migration once.
    db.initialize_kms_schema(force_migrate=True)
    print("LicenseGuard PostgreSQL schema migrations completed.")


if __name__ == "__main__":
    main()
