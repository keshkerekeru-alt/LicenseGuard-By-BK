import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app import db
from app.crypto import verify_installation_proof


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_installation_proof_and_key_binding(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "device.sqlite3"))
    db.store_license("lic-device", "product-x", "customer-x", 100, 1000, 1)

    installation_id = "install-id-00000001"
    challenge_id = "00000000-0000-4000-8000-000000000001"
    nonce = "server-generated-random-nonce"
    assert db.create_activation_challenge(
        "lic-device", installation_id, challenge_id, nonce, 200
    ) == (True, "created")

    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    public_key = _b64url(public_bytes)
    message = (
        "LicenseGuard activation v1\n"
        f"{challenge_id}\n{nonce}\nlic-device\n{installation_id}"
    )
    signature = _b64url(private_key.sign(message.encode("utf-8")))

    assert verify_installation_proof(public_key, signature, message)
    assert not verify_installation_proof(public_key, signature, message + "tampered")

    ok, reason, activation_id = db.bind_device(
        "lic-device", installation_id, public_key, challenge_id, 201
    )
    assert ok and reason == "activated_and_bound" and activation_id

    # A fresh challenge cannot replace the key already bound to this installation.
    challenge_2 = "00000000-0000-4000-8000-000000000002"
    assert db.create_activation_challenge(
        "lic-device", installation_id, challenge_2, "another-nonce", 202
    ) == (True, "created")
    other_key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ok, reason, activation_id = db.bind_device(
        "lic-device", installation_id, _b64url(other_key), challenge_2, 203
    )
    assert not ok and reason == "installation_key_mismatch"
    assert activation_id is None


def test_challenge_is_single_use(tmp_path, monkeypatch):
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "challenge.sqlite3"))
    db.store_license("lic-once", "product-x", "customer-x", 100, 1000, 1)
    installation_id = "install-id-00000002"
    challenge_id = "00000000-0000-4000-8000-000000000003"
    db.create_activation_challenge("lic-once", installation_id, challenge_id, "nonce", 200)
    key = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ok, reason, _ = db.bind_device(
        "lic-once", installation_id, _b64url(key), challenge_id, 201
    )
    assert ok
    ok, reason, activation_id = db.bind_device(
        "lic-once", installation_id, _b64url(key), challenge_id, 202
    )
    assert not ok and reason == "challenge_already_used"
    assert activation_id is None



def test_audit_events_are_append_only_and_paginated(tmp_path, monkeypatch):
    import sqlite3
    import pytest

    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "audit.sqlite3"))
    db.record_audit_event("license.issued", "success", 100, license_id="lic-a")
    db.record_audit_event(
        "activation.completed", "success", 101,
        license_id="lic-a", installation_id="install-id-00000001",
    )

    page = db.list_audit_events(limit=1)
    assert len(page) == 1
    assert page[0]["event_type"] == "activation.completed"
    older = db.list_audit_events(limit=1, before_event_id=page[0]["event_id"])
    assert len(older) == 1
    assert older[0]["event_type"] == "license.issued"

    with sqlite3.connect(str(tmp_path / "audit.sqlite3")) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE audit_events SET outcome='changed' WHERE event_id=1")
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM audit_events WHERE event_id=1")
