"""Restore a verified PostgreSQL backup into a target database."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote, urlparse


def connection_args(database_url: str):
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("Target DATABASE_URL must be a PostgreSQL URL with a hostname")
    database = unquote(parsed.path.lstrip("/"))
    if not database:
        raise ValueError("Target DATABASE_URL must include a database name")
    args = ["--host", parsed.hostname, "--dbname", database]
    if parsed.port:
        args += ["--port", str(parsed.port)]
    if parsed.username:
        args += ["--username", unquote(parsed.username)]
    env = os.environ.copy()
    if parsed.password:
        env["PGPASSWORD"] = unquote(parsed.password)
    query = dict(item.split("=", 1) for item in parsed.query.split("&") if "=" in item)
    if query.get("sslmode"):
        env["PGSSLMODE"] = query["sslmode"]
    return args, env


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_manifest(backup: Path):
    manifest_path = backup.with_suffix(backup.suffix + ".manifest.json")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("format") != "pg_dump_custom" or manifest.get("file") != backup.name:
        raise ValueError("Backup manifest does not describe this file")
    actual = sha256_file(backup)
    if actual != manifest.get("sha256") or backup.stat().st_size != manifest.get("size_bytes"):
        raise ValueError("Backup checksum or size does not match its manifest")
    return manifest


def restore_backup(database_url: str, backup: Path, confirmed: bool = False):
    if not confirmed:
        raise ValueError("Destructive restore blocked: pass --confirm-restore explicitly")
    if shutil.which("pg_restore") is None:
        raise RuntimeError("pg_restore was not found; install PostgreSQL client tools")
    backup = backup.expanduser().resolve()
    if not backup.is_file():
        raise FileNotFoundError(backup)
    manifest = verify_manifest(backup)
    args, env = connection_args(database_url)
    subprocess.run(
        ["pg_restore", "--exit-on-error", "--single-transaction", "--no-owner", "--no-acl",
         "--dbname", args[args.index("--dbname") + 1], *args[:args.index("--dbname")],
         str(backup)],
        env=env, check=True,
    )
    return {"restored_file": backup.name, "sha256": manifest["sha256"],
            "target_database": args[args.index("--dbname") + 1]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backup", required=True, type=Path)
    parser.add_argument("--confirm-restore", action="store_true",
                        help="Confirm restore into the target database; use an empty database")
    args = parser.parse_args()
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not database_url:
        parser.error("DATABASE_URL environment variable is required for the target database")
    result = restore_backup(database_url, args.backup, confirmed=args.confirm_restore)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
