#!/usr/bin/env python3
"""Deliver queued LicenseGuard audit events to an HTTPS SIEM webhook.

Run periodically (for example, once per minute) under a dedicated service account.
Delivery is at-least-once: receivers must deduplicate X-LicenseGuard-Event-ID.
"""
import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _configuration():
    url = os.environ.get("AUDIT_WEBHOOK_URL", "").strip()
    secret = os.environ.get("AUDIT_WEBHOOK_SECRET", "")
    if not url.startswith("https://") or len(secret.encode("utf-8")) < 32:
        raise RuntimeError("AUDIT_WEBHOOK_URL must use HTTPS and AUDIT_WEBHOOK_SECRET must be at least 32 bytes")
    return url, secret.encode("utf-8")


def _post_event(url, secret, event, timeout):
    body = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    timestamp = str(int(time.time()))
    signed = timestamp.encode("ascii") + b"." + body
    signature = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Content-Type": "application/json",
            "X-LicenseGuard-Event-ID": str(event["event_id"]),
            "X-LicenseGuard-Timestamp": timestamp,
            "X-LicenseGuard-Signature": "sha256=" + signature,
            "Idempotency-Key": "licenseguard-audit-" + str(event["event_id"]),
            "User-Agent": "LicenseGuard-Audit-Forwarder/1.0",
        },
    )
    opener = urllib.request.build_opener(NoRedirect)
    with opener.open(request, timeout=timeout) as response:
        if not 200 <= response.status < 300:
            raise RuntimeError("webhook returned HTTP " + str(response.status))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=int, default=100, help="maximum events to claim (1-1000)")
    parser.add_argument("--timeout", type=float, default=10.0, help="webhook request timeout in seconds")
    args = parser.parse_args(argv)
    if not 1 <= args.limit <= 1000 or not 1 <= args.timeout <= 60:
        parser.error("--limit must be 1-1000 and --timeout must be 1-60 seconds")
    try:
        url, secret = _configuration()
        from app import db
        events = db.claim_audit_deliveries(int(time.time()), args.limit, lease_seconds=60)
        delivered = failed = 0
        for event in events:
            event_id = event["event_id"]
            attempts = event["attempts"]
            try:
                _post_event(url, secret, event, args.timeout)
                db.mark_audit_delivery_succeeded(event_id, int(time.time()))
                delivered += 1
            except (urllib.error.URLError, TimeoutError, OSError, RuntimeError) as exc:
                # Do not persist exception text: HTTP client errors can contain the
                # configured webhook URL, including sensitive query parameters.
                safe_error = ("HTTP " + str(exc.code)) if isinstance(exc, urllib.error.HTTPError) else type(exc).__name__
                db.mark_audit_delivery_failed(event_id, attempts, int(time.time()), safe_error)
                failed += 1
        print(json.dumps({"claimed": len(events), "delivered": delivered, "failed": failed}))
        return 0 if failed == 0 else 1
    except Exception as exc:
        print("audit delivery failed: " + type(exc).__name__, file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
