import hashlib
import hmac
import importlib.util
from pathlib import Path


SCRIPT = Path(__file__).parents[1] / "scripts" / "deliver_audit_events.py"
SPEC = importlib.util.spec_from_file_location("audit_forwarder", SCRIPT)
forwarder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(forwarder)


def test_webhook_request_has_hmac_and_stable_idempotency(monkeypatch):
    captured = {}

    class Response:
        status = 202
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False

    class Opener:
        def open(self, request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return Response()

    monkeypatch.setattr(forwarder.urllib.request, "build_opener", lambda *handlers: Opener())
    monkeypatch.setattr(forwarder.time, "time", lambda: 1_700_000_000)
    secret = b"test-secret-material-that-is-long-enough"
    event = {"event_id": 42, "event_type": "license.issued", "details": {"product": "demo"}}

    forwarder._post_event("https://siem.example.test/ingest", secret, event, 7)

    request = captured["request"]
    body = request.data
    signed = b"1700000000." + body
    expected = hmac.new(secret, signed, hashlib.sha256).hexdigest()
    assert request.get_header("X-licenseguard-event-id") == "42"
    assert request.get_header("Idempotency-key") == "licenseguard-audit-42"
    assert request.get_header("X-licenseguard-signature") == "sha256=" + expected
    assert captured["timeout"] == 7


def test_forwarder_requires_https_and_long_secret(monkeypatch):
    monkeypatch.setenv("AUDIT_WEBHOOK_URL", "http://siem.example.test/ingest")
    monkeypatch.setenv("AUDIT_WEBHOOK_SECRET", "x" * 40)
    try:
        forwarder._configuration()
        assert False, "HTTP webhook URL must be rejected"
    except RuntimeError as exc:
        assert "HTTPS" in str(exc)

    monkeypatch.setenv("AUDIT_WEBHOOK_URL", "https://siem.example.test/ingest")
    monkeypatch.setenv("AUDIT_WEBHOOK_SECRET", "short")
    try:
        forwarder._configuration()
        assert False, "short webhook secret must be rejected"
    except RuntimeError as exc:
        assert "32 bytes" in str(exc)


def test_forwarder_disables_redirects():
    handler = forwarder.NoRedirect()
    assert handler.redirect_request(None, None, 302, "Found", {}, "https://attacker.example") is None
