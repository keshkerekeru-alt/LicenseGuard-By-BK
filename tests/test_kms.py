import base64

import pytest

from app import kms


@pytest.fixture
def memory_vault(monkeypatch):
    records = {}

    def insert(key_id, key_type, wrapped_private_key, public_key, created_at):
        records[key_id] = {
            "key_id": key_id,
            "key_type": key_type,
            "wrapped_private_key": wrapped_private_key,
            "public_key": public_key,
            "status": "active",
            "created_at": created_at,
            "retired_at": None,
        }

    monkeypatch.setattr(kms.db, "initialize_kms_schema", lambda: None)
    monkeypatch.setattr(kms.db, "kms_insert_key", insert)
    monkeypatch.setattr(kms.db, "kms_get_key", lambda key_id: records.get(key_id))
    monkeypatch.setattr(kms.db, "kms_list_keys", lambda: [
        {k: v for k, v in row.items() if k != "wrapped_private_key"}
        for row in records.values()
    ])

    def set_status(key_id, status, retired_at=None, expected_status=None):
        if key_id not in records:
            return False
        if expected_status is not None and records[key_id]["status"] != expected_status:
            return False
        records[key_id]["status"] = status
        records[key_id]["retired_at"] = retired_at
        return True

    monkeypatch.setattr(kms.db, "kms_set_key_status", set_status)
    return records


def vault():
    return kms.LicenseGuardKMS(base64.b64encode(b"m" * 32).decode("ascii"))


def test_symmetric_encrypt_decrypt_and_aad(memory_vault):
    manager = vault()
    key_id = manager.create_symmetric_key()
    ciphertext = manager.encrypt(key_id, b"secret payload", b"record-7")
    assert manager.decrypt(key_id, ciphertext, b"record-7") == b"secret payload"
    with pytest.raises(kms.KmsError):
        manager.decrypt(key_id, ciphertext, b"wrong-record")


def test_ciphertext_tampering_is_rejected(memory_vault):
    manager = vault()
    key_id = manager.create_symmetric_key()
    ciphertext = manager.encrypt(key_id, b"payload")
    prefix, payload = ciphertext.split(".", 1)
    replacement = "A" if payload[0] != "A" else "B"
    tampered = prefix + "." + replacement + payload[1:]
    with pytest.raises(kms.KmsError):
        manager.decrypt(key_id, tampered)


def test_ed25519_signer_matches_published_key(memory_vault):
    manager = vault()
    key_id, public_pem = manager.create_signing_key()
    signer = manager.get_signer(key_id)
    signature = signer.sign(b"licenseguard test")
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    load_pem_public_key(public_pem.encode()).verify(signature, b"licenseguard test")


def test_disabled_key_cannot_encrypt_or_sign(memory_vault):
    manager = vault()
    symmetric_id = manager.create_symmetric_key()
    signing_id, _ = manager.create_signing_key()
    assert manager.set_key_status(symmetric_id, "disabled")
    assert manager.set_key_status(signing_id, "disabled")
    with pytest.raises(kms.KmsError):
        manager.encrypt(symmetric_id, b"no")
    with pytest.raises(kms.KmsError):
        manager.get_signer(signing_id)


def test_master_key_must_be_exactly_32_bytes():
    with pytest.raises(kms.KmsError):
        kms.LicenseGuardKMS(base64.b64encode(b"short").decode("ascii"))



def test_sqlite_vault_persists_only_wrapped_key_material(monkeypatch, tmp_path):
    from app import db

    monkeypatch.setattr(db.settings, "database_url", "")
    monkeypatch.setattr(db.settings, "database_path", str(tmp_path / "kms.sqlite3"))
    manager = vault()
    key_id = manager.create_symmetric_key()
    record = db.kms_get_key(key_id)
    assert record["key_type"] == "AES-256-GCM"
    assert record["status"] == "active"
    assert record["wrapped_private_key"]
    assert b"persisted vault test" not in record["wrapped_private_key"].encode()
    ciphertext = manager.encrypt(key_id, b"persisted vault test")
    assert manager.decrypt(key_id, ciphertext) == b"persisted vault test"


def test_retired_kms_keys_cannot_be_reactivated(memory_vault):
    manager = vault()
    key_id, _ = manager.create_signing_key()
    assert manager.set_key_status(key_id, "verify_only")
    with pytest.raises(kms.KmsError):
        manager.set_key_status(key_id, "active")
    assert manager.set_key_status(key_id, "disabled")
    with pytest.raises(kms.KmsError):
        manager.set_key_status(key_id, "active")


def test_kms_base64_decoder_rejects_malformed_and_noncanonical_values():
    for value in ("!!!!", "abcd=", "ab+c", "ab/c", "A"):
        with pytest.raises(kms.KmsError):
            kms._b64d(value)


def test_verify_only_symmetric_key_can_decrypt_but_not_encrypt(memory_vault):
    manager = vault()
    key_id = manager.create_symmetric_key()
    ciphertext = manager.encrypt(key_id, b"historical data")
    assert manager.set_key_status(key_id, "verify_only")
    assert manager.decrypt(key_id, ciphertext) == b"historical data"
    with pytest.raises(kms.KmsError):
        manager.encrypt(key_id, b"new data")


def test_verify_only_signing_key_cannot_sign_new_data(memory_vault):
    manager = vault()
    key_id, _ = manager.create_signing_key()
    assert manager.set_key_status(key_id, "verify_only")
    with pytest.raises(kms.KmsError):
        manager.get_signer(key_id)
