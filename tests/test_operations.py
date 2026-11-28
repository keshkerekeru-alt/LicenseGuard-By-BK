import hashlib
import json
from pathlib import Path

import pytest

from app import db
from app.config import settings
from app.crypto import build_activation_proof_message
from scripts import backup_postgres, export_audit_jsonl, restore_postgres


def test_activation_proof_message_uses_exact_newlines():
    assert build_activation_proof_message("c-1", "nonce", "lic-1", "install-1") == (
        "LicenseGuard activation v1\nc-1\nnonce\nlic-1\ninstall-1"
    )


def test_postgres_connection_arguments_keep_password_out_of_argv():
    args, env, host, database = backup_postgres.connection_args(
        "postgresql://backup-user:p%40ssword@db.example:5433/licenses?sslmode=require"
    )
    assert host == "db.example"
    assert database == "licenses"
    assert "backup-user" in args
    assert "p@ssword" not in " ".join(args)
    assert env["PGPASSWORD"] == "p@ssword"
    assert env["PGSSLMODE"] == "require"


def test_backup_creates_private_file_and_checksum_manifest(tmp_path, monkeypatch):
    monkeypatch.setattr(backup_postgres.shutil, "which", lambda _: "/usr/bin/pg_dump")

    def fake_run(command, env, check, stdout):
        backup_path = Path(command[command.index("--file") + 1])
        backup_path.write_bytes(b"fake custom backup")

    monkeypatch.setattr(backup_postgres.subprocess, "run", fake_run)
    target = tmp_path / "nightly.dump"
    result = backup_postgres.create_backup(
        "postgresql://u:secret@db.example/licenses", target
    )
    assert target.read_bytes() == b"fake custom backup"
    assert target.stat().st_mode & 0o777 == 0o600
    assert result["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert json.loads((tmp_path / "nightly.dump.manifest.json").read_text())["file"] == "nightly.dump"
    with pytest.raises(FileExistsError):
        backup_postgres.create_backup("postgresql://u:secret@db.example/licenses", target)


def test_restore_requires_explicit_confirmation(tmp_path):
    with pytest.raises(ValueError, match="confirm-restore"):
        restore_postgres.restore_backup(
            "postgresql://u:secret@db.example/licenses", tmp_path / "backup.dump"
        )


def test_restore_checks_manifest_and_uses_single_transaction(tmp_path, monkeypatch):
    backup = tmp_path / "backup.dump"
    backup.write_bytes(b"backup-data")
    manifest = {
        "format": "pg_dump_custom",
        "file": backup.name,
        "size_bytes": backup.stat().st_size,
        "sha256": hashlib.sha256(backup.read_bytes()).hexdigest(),
    }
    backup.with_suffix(".dump.manifest.json").write_text(json.dumps(manifest))
    monkeypatch.setattr(restore_postgres.shutil, "which", lambda _: "/usr/bin/pg_restore")
    captured = {}

    def fake_run(command, env, check):
        captured["command"] = command
        captured["env"] = env

    monkeypatch.setattr(restore_postgres.subprocess, "run", fake_run)
    result = restore_postgres.restore_backup(
        "postgresql://restore-user:s3cret@db.example:5434/target",
        backup,
        confirmed=True,
    )
    assert "--single-transaction" in captured["command"]
    assert "--no-owner" in captured["command"]
    assert "--clean" not in captured["command"]
    assert "s3cret" not in " ".join(captured["command"])
    assert captured["env"]["PGPASSWORD"] == "s3cret"
    assert result["target_database"] == "target"


def test_audit_export_is_chronological_and_manifested(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "database_url", "")
    monkeypatch.setattr(settings, "database_path", str(tmp_path / "audit.sqlite3"))
    db._initialized_targets.clear()
    db.record_audit_event("event.one", "success", 100, details={"n": 1})
    db.record_audit_event("event.two", "rejected", 101, details={"n": 2})
    output = tmp_path / "audit.jsonl"
    result = export_audit_jsonl.export_audit_events(output, batch_size=1)
    events = [json.loads(line) for line in output.read_text().splitlines()]
    assert [event["event_id"] for event in events] == sorted(
        event["event_id"] for event in events
    )
    assert [event["event_type"] for event in events] == ["event.one", "event.two"]
    assert result["events"] == 2
    assert result["first_event_id"] == events[0]["event_id"]
    assert result["last_event_id"] == events[-1]["event_id"]
    assert result["sha256"] == hashlib.sha256(output.read_bytes()).hexdigest()
    assert output.stat().st_mode & 0o777 == 0o600
