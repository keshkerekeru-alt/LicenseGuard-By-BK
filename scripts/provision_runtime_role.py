"""Apply least-privilege grants and RLS policies to an existing runtime role.

Create the login role separately in Supabase/your secret-managed PostgreSQL
control plane. This script never creates the role or handles its password.
Run with a database owner/migration identity, not the application runtime login.
"""
import os

import psycopg

from app.config import settings
from app.db_role import provision_runtime_role


def main() -> None:
    if settings.environment.strip().lower() not in {"production", "prod"}:
        raise SystemExit("Set ENVIRONMENT=production explicitly")
    if not settings.database_url.strip().startswith(("postgres://", "postgresql://")):
        raise SystemExit("DATABASE_URL must point to PostgreSQL")

    role_name = os.getenv("LICENSEGUARD_RUNTIME_DB_ROLE", "").strip()
    if not role_name:
        raise SystemExit("Set LICENSEGUARD_RUNTIME_DB_ROLE to the pre-created login role name")

    with psycopg.connect(settings.database_url.strip()) as connection:
        current_user = connection.execute("SELECT current_user").fetchone()[0]
        if current_user == role_name:
            raise SystemExit("Use a separate database owner/migration identity")
        provision_runtime_role(connection, role_name)

    print(f"Least-privilege grants and RLS policies applied to role: {role_name}")


if __name__ == "__main__":
    main()
