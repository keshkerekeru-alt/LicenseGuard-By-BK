import sqlite3
from contextlib import contextmanager
from pathlib import Path

from .config import settings


@contextmanager
def _connection():
    connection = _connect()
    try:
        yield connection
    finally:
        connection.close()


def _connect():
    path = Path(settings.database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=10, isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.execute("PRAGMA journal_mode = WAL")
    return connection


def initialize_database():
    with _connection() as connection:
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS licenses (
                license_id TEXT PRIMARY KEY,
                product_id TEXT NOT NULL,
                subject TEXT NOT NULL,
                issued_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL,
                max_devices INTEGER NOT NULL CHECK (max_devices > 0),
                revoked_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS activations (
                activation_id TEXT PRIMARY KEY,
                license_id TEXT NOT NULL REFERENCES licenses(license_id),
                installation_id TEXT NOT NULL,
                activated_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                UNIQUE (license_id, installation_id)
            );
            CREATE INDEX IF NOT EXISTS idx_activations_license
                ON activations(license_id);
            """
        )


def store_license(license_id: str, product_id: str, subject: str,
                  issued_at: int, expires_at: int, max_devices: int):
    initialize_database()
    with _connect() as connection:
        connection.execute(
            """INSERT INTO licenses
               (license_id, product_id, subject, issued_at, expires_at, max_devices)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (license_id, product_id, subject, issued_at, expires_at, max_devices),
        )


def get_license_status(license_id: str):
    initialize_database()
    with _connect() as connection:
        row = connection.execute(
            """SELECT license_id, product_id, subject, issued_at, expires_at,
                      max_devices, revoked_at
               FROM licenses WHERE license_id = ?""",
            (license_id,),
        ).fetchone()
        return dict(row) if row else None


def activate_device(license_id: str, installation_id: str, now: int):
    initialize_database()
    with _connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        license_row = connection.execute(
            "SELECT max_devices, revoked_at, expires_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if license_row is None:
            connection.rollback()
            return False, "license_not_found", None
        if license_row["revoked_at"] is not None:
            connection.rollback()
            return False, "revoked", None
        if license_row["expires_at"] <= now:
            connection.rollback()
            return False, "expired", None

        existing = connection.execute(
            """SELECT activation_id FROM activations
               WHERE license_id = ? AND installation_id = ?""",
            (license_id, installation_id),
        ).fetchone()
        if existing:
            connection.execute(
                """UPDATE activations SET last_seen_at = ?
                   WHERE license_id = ? AND installation_id = ?""",
                (now, license_id, installation_id),
            )
            connection.commit()
            return True, "already_activated", existing["activation_id"]

        count = connection.execute(
            "SELECT COUNT(*) AS n FROM activations WHERE license_id = ?",
            (license_id,),
        ).fetchone()["n"]
        if count >= license_row["max_devices"]:
            connection.rollback()
            return False, "device_limit_reached", None

        import uuid
        activation_id = str(uuid.uuid4())
        connection.execute(
            """INSERT INTO activations
               (activation_id, license_id, installation_id, activated_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?)""",
            (activation_id, license_id, installation_id, now, now),
        )
        connection.commit()
        return True, "activated", activation_id


def revoke_license(license_id: str, now: int):
    initialize_database()
    with _connect() as connection:
        cursor = connection.execute(
            """UPDATE licenses SET revoked_at = COALESCE(revoked_at, ?)
               WHERE license_id = ?""",
            (now, license_id),
        )
        return cursor.rowcount > 0
