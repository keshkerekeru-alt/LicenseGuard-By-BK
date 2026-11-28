import json
import sqlite3
import uuid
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
                public_key TEXT,
                activated_at INTEGER NOT NULL,
                last_seen_at INTEGER NOT NULL,
                UNIQUE (license_id, installation_id)
            );
            CREATE TABLE IF NOT EXISTS activation_challenges (
                challenge_id TEXT PRIMARY KEY,
                license_id TEXT NOT NULL REFERENCES licenses(license_id),
                installation_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                consumed_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_activations_license
                ON activations(license_id);
            CREATE INDEX IF NOT EXISTS idx_challenges_expiry
                ON activation_challenges(expires_at);
            CREATE TABLE IF NOT EXISTS admin_totp_uses (
                admin_id TEXT PRIMARY KEY,
                last_counter INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at INTEGER NOT NULL,
                event_type TEXT NOT NULL,
                license_id TEXT,
                installation_id TEXT,
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_audit_events_time
                ON audit_events(occurred_at DESC, event_id DESC);
            CREATE TRIGGER IF NOT EXISTS audit_events_no_update
                BEFORE UPDATE ON audit_events
                BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END;
            CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                BEFORE DELETE ON audit_events
                BEGIN SELECT RAISE(ABORT, 'audit_events are append-only'); END;
            """
        )
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(activations)")}
        if "public_key" not in columns:
            connection.execute("ALTER TABLE activations ADD COLUMN public_key TEXT")


def store_license(license_id: str, product_id: str, subject: str,
                  issued_at: int, expires_at: int, max_devices: int):
    initialize_database()
    with _connection() as connection:
        connection.execute(
            """INSERT INTO licenses
               (license_id, product_id, subject, issued_at, expires_at, max_devices)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (license_id, product_id, subject, issued_at, expires_at, max_devices),
        )


def get_license_status(license_id: str):
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT license_id, product_id, subject, issued_at, expires_at,
                      max_devices, revoked_at
               FROM licenses WHERE license_id = ?""",
            (license_id,),
        ).fetchone()
        return dict(row) if row else None


def create_activation_challenge(license_id: str, installation_id: str,
                                challenge_id: str, nonce: str, now: int,
                                ttl_seconds: int = 120):
    initialize_database()
    with _connection() as connection:
        license_row = connection.execute(
            "SELECT revoked_at, expires_at FROM licenses WHERE license_id = ?",
            (license_id,),
        ).fetchone()
        if license_row is None:
            return False, "license_not_found"
        if license_row["revoked_at"] is not None:
            return False, "revoked"
        if license_row["expires_at"] <= now:
            return False, "expired"
        connection.execute(
            """INSERT INTO activation_challenges
               (challenge_id, license_id, installation_id, nonce, expires_at)
               VALUES (?, ?, ?, ?, ?)""",
            (challenge_id, license_id, installation_id, nonce, now + ttl_seconds),
        )
        return True, "created"


def get_activation_challenge(challenge_id: str):
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT challenge_id, license_id, installation_id, nonce, expires_at, consumed_at
               FROM activation_challenges WHERE challenge_id = ?""",
            (challenge_id,),
        ).fetchone()
        return dict(row) if row else None


def bind_device(license_id: str, installation_id: str, public_key: str,
                challenge_id: str, now: int):
    initialize_database()
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        challenge = connection.execute(
            """SELECT license_id, installation_id, expires_at, consumed_at
               FROM activation_challenges WHERE challenge_id = ?""",
            (challenge_id,),
        ).fetchone()
        if challenge is None or challenge["license_id"] != license_id or challenge["installation_id"] != installation_id:
            connection.rollback()
            return False, "challenge_not_found", None
        if challenge["consumed_at"] is not None:
            connection.rollback()
            return False, "challenge_already_used", None
        if challenge["expires_at"] <= now:
            connection.rollback()
            return False, "challenge_expired", None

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
            """SELECT activation_id, public_key FROM activations
               WHERE license_id = ? AND installation_id = ?""",
            (license_id, installation_id),
        ).fetchone()
        if existing:
            if existing["public_key"] and existing["public_key"] != public_key:
                connection.rollback()
                return False, "installation_key_mismatch", None
            connection.execute(
                """UPDATE activations SET public_key = ?, last_seen_at = ?
                   WHERE license_id = ? AND installation_id = ?""",
                (public_key, now, license_id, installation_id),
            )
            connection.execute(
                "UPDATE activation_challenges SET consumed_at = ? WHERE challenge_id = ?",
                (now, challenge_id),
            )
            connection.commit()
            return True, "already_bound", existing["activation_id"]

        count = connection.execute(
            "SELECT COUNT(*) AS n FROM activations WHERE license_id = ?",
            (license_id,),
        ).fetchone()["n"]
        if count >= license_row["max_devices"]:
            connection.rollback()
            return False, "device_limit_reached", None

        activation_id = str(uuid.uuid4())
        connection.execute(
            """INSERT INTO activations
               (activation_id, license_id, installation_id, public_key, activated_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (activation_id, license_id, installation_id, public_key, now, now),
        )
        connection.execute(
            "UPDATE activation_challenges SET consumed_at = ? WHERE challenge_id = ?",
            (now, challenge_id),
        )
        connection.commit()
        return True, "activated_and_bound", activation_id


def activate_device(license_id: str, installation_id: str, now: int):
    """Legacy helper retained for database-level seat tests; API uses bind_device."""
    initialize_database()
    with _connection() as connection:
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
            "SELECT activation_id FROM activations WHERE license_id = ? AND installation_id = ?",
            (license_id, installation_id),
        ).fetchone()
        if existing:
            connection.execute(
                "UPDATE activations SET last_seen_at = ? WHERE license_id = ? AND installation_id = ?",
                (now, license_id, installation_id),
            )
            connection.commit()
            return True, "already_activated", existing["activation_id"]
        count = connection.execute(
            "SELECT COUNT(*) AS n FROM activations WHERE license_id = ?", (license_id,)
        ).fetchone()["n"]
        if count >= license_row["max_devices"]:
            connection.rollback()
            return False, "device_limit_reached", None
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
    with _connection() as connection:
        cursor = connection.execute(
            """UPDATE licenses SET revoked_at = COALESCE(revoked_at, ?)
               WHERE license_id = ?""",
            (now, license_id),
        )
        return cursor.rowcount > 0


def record_audit_event(event_type: str, outcome: str, now: int,
                       license_id: str | None = None,
                       installation_id: str | None = None,
                       details: dict | None = None):
    """Append a minimal, secret-free audit event."""
    initialize_database()
    safe_details = details or {}
    encoded = json.dumps(safe_details, sort_keys=True, separators=(",", ":"))
    with _connection() as connection:
        connection.execute(
            """INSERT INTO audit_events
               (occurred_at, event_type, license_id, installation_id, outcome, details_json)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (now, event_type, license_id, installation_id, outcome, encoded),
        )


def list_audit_events(limit: int = 100, before_event_id: int | None = None):
    initialize_database()
    with _connection() as connection:
        if before_event_id is None:
            rows = connection.execute(
                """SELECT event_id, occurred_at, event_type, license_id,
                          installation_id, outcome, details_json
                   FROM audit_events ORDER BY event_id DESC LIMIT ?""",
                (limit,),
            ).fetchall()
        else:
            rows = connection.execute(
                """SELECT event_id, occurred_at, event_type, license_id,
                          installation_id, outcome, details_json
                   FROM audit_events WHERE event_id < ?
                   ORDER BY event_id DESC LIMIT ?""",
                (before_event_id, limit),
            ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "occurred_at": row["occurred_at"],
                "event_type": row["event_type"],
                "license_id": row["license_id"],
                "installation_id": row["installation_id"],
                "outcome": row["outcome"],
                "details": json.loads(row["details_json"]),
            }
            for row in rows
        ]



def consume_admin_totp_counter(admin_id: str, counter: int) -> bool:
    """Atomically reject reuse of an already accepted TOTP time step."""
    initialize_database()
    with _connection() as connection:
        connection.execute("BEGIN IMMEDIATE")
        row = connection.execute(
            "SELECT last_counter FROM admin_totp_uses WHERE admin_id = ?",
            (admin_id,),
        ).fetchone()
        if row is not None and row["last_counter"] >= counter:
            connection.rollback()
            return False
        connection.execute(
            """INSERT INTO admin_totp_uses (admin_id, last_counter)
               VALUES (?, ?)
               ON CONFLICT(admin_id) DO UPDATE SET last_counter = excluded.last_counter""",
            (admin_id, counter),
        )
        connection.commit()
        return True


def get_activation_for_lease(license_id: str, installation_id: str):
    """Return only the activation data needed to bind an offline lease."""
    initialize_database()
    with _connection() as connection:
        row = connection.execute(
            """SELECT a.public_key, l.product_id, l.revoked_at, l.expires_at
               FROM activations AS a
               JOIN licenses AS l ON l.license_id = a.license_id
               WHERE a.license_id = ? AND a.installation_id = ?""",
            (license_id, installation_id),
        ).fetchone()
        return dict(row) if row else None
