"""Create a permission-restricted PostgreSQL custom-format backup and SHA-256 manifest."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse


def connection_args(database_url: str):
    parsed = urlparse(database_url)
    if parsed.scheme not in {"postgres", "postgresql"} or not parsed.hostname:
        raise ValueError("DATABASE_URL must be a PostgreSQL URL with a hostname")
    database = unquote(parsed.path.lstrip("/"))
    if not database:
        raise ValueError("DATABASE_URL must include a database name")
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
    return args, env, parsed.hostname, database


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create_backup(database_url: str, output: Path):
    if shutil.which("pg_dump") is None:
        raise RuntimeError("pg_dump was not found; install PostgreSQL client tools")
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = output.with_suffix(output.suffix + ".manifest.json")
    if output.exists() or manifest_path.exists():
        raise FileExistsError("Backup or manifest already exists; choose a new output path")
    args, env, host, database = connection_args(database_url)
    output.touch(mode=0o600, exist_ok=False)
    try:
        os.chmod(output, 0o600)
        subprocess.run(
            ["pg_dump", "--format=custom", "--no-owner", "--no-acl", "--file", str(output), *args],
            env=env, check=True, stdout=subprocess.DEVNULL,
        )
        digest = sha256_file(output)
        manifest = {
            "format": "pg_dump_custom",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "file": output.name,
            "size_bytes": output.stat().st_size,
            "sha256": digest,
            "source_host": host,
            "source_database": database,
        }
        with manifest_path.open("x", encoding="utf-8") as stream:
            os.chmod(manifest_path, 0o600)
            json.dump(manifest, stream, indent=2, sort_keys=True)
            stream.write("\n")
        return manifest
    except Exception:
        output.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New .dump file path")
    args = parser.parse_args()
    database_url = os.environ.get("DATABASE_URL", "").strip()
    if not database_url:
        parser.error("DATABASE_URL environment variable is required")
    manifest = create_backup(database_url, args.output)
    print(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
