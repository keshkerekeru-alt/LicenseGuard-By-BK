"""Export append-only audit events as chronological JSONL with a SHA-256 manifest."""

import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from app import db


def export_audit_events(output: Path, batch_size: int = 1000):
    if batch_size < 1 or batch_size > 10000:
        raise ValueError("batch_size must be between 1 and 10000")
    output = output.expanduser().resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    manifest_path = output.with_suffix(output.suffix + ".manifest.json")
    if output.exists() or manifest_path.exists():
        raise FileExistsError("Export or manifest already exists; choose a new output path")
    high_water = db.max_audit_event_id()
    cursor = 0
    first_event_id = None
    count = 0
    digest = hashlib.sha256()
    try:
        with output.open("xb") as stream:
            os.chmod(output, 0o600)
            while cursor < high_water:
                events = db.list_audit_events_after(cursor, high_water, batch_size)
                if not events:
                    break
                for event in events:
                    line = (json.dumps(event, sort_keys=True, separators=(",", ":")) + "\n").encode()
                    stream.write(line)
                    digest.update(line)
                    cursor = event["event_id"]
                    if first_event_id is None:
                        first_event_id = cursor
                    count += 1
            stream.flush()
            os.fsync(stream.fileno())
        manifest = {
            "format": "licenseguard_audit_jsonl",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "file": output.name,
            "events": count,
            "first_event_id": first_event_id,
            "last_event_id": cursor if count else None,
            "high_water_event_id": high_water,
            "sha256": digest.hexdigest(),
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
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--batch-size", type=int, default=1000)
    args = parser.parse_args()
    manifest = export_audit_events(args.output, args.batch_size)
    print(json.dumps(manifest, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
