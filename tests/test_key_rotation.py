import base64
import json
import sys
import types

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from app.crypto import (
    AwsKmsEd25519Signer,
    LicenseTokenError,
    load_verification_keys,
    sign_claims,
    verify_token,
)
from tests._helpers import claims


def _pem_public(key):
    return key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    ).decode()


def test_key_id_selects_correct_rotation_key():
    old_key = Ed25519PrivateKey.generate()
    new_key = Ed25519PrivateKey.generate()
    old_token = sign_claims(claims(), old_key, kid="2026-01")
    new_token = sign_claims(claims(), new_key, kid="2026-11")
    keyring = {"2026-01": old_key.public_key(), "2026-11": new_key.public_key()}
    assert verify_token(old_token, keyring)["product_id"] == "demo"
    assert verify_token(new_token, keyring)["product_id"] == "demo"


def test_unknown_key_id_is_rejected():
    key = Ed25519PrivateKey.generate()
    token = sign_claims(claims(), key, kid="not-in-ring")
    with pytest.raises(LicenseTokenError, match="Unknown signing key ID"):
        verify_token(token, {"current": key.public_key()})


def test_verification_keyring_loads_multiple_public_keys():
    old_key = Ed25519PrivateKey.generate()
    new_key = Ed25519PrivateKey.generate()
    serialized = json.dumps({
        "old": _pem_public(old_key),
        "new": _pem_public(new_key),
    })
    ring = load_verification_keys("", serialized, "new")
    assert set(ring) == {"old", "new"}
    assert verify_token(sign_claims(claims(), old_key, "old"), ring)["product_id"] == "demo"


def test_legacy_token_header_without_kid_remains_verifiable():
    key = Ed25519PrivateKey.generate()
    header = base64.urlsafe_b64encode(
        json.dumps({"alg": "EdDSA", "typ": "LGT", "v": 1}, separators=(",", ":"), sort_keys=True).encode()
    ).rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps(claims(), separators=(",", ":"), sort_keys=True).encode()
    ).rstrip(b"=").decode()
    signing_input = f"{header}.{payload}".encode("ascii")
    signature = base64.urlsafe_b64encode(key.sign(signing_input)).rstrip(b"=").decode()
    token = f"{header}.{payload}.{signature}"
    assert verify_token(token, {"legacy": key.public_key()})["product_id"] == "demo"


def test_aws_kms_signer_uses_ed25519_without_exporting_private_key(monkeypatch):
    key = Ed25519PrivateKey.generate()
    public_der = key.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )
    calls = []

    class FakeKms:
        def describe_key(self, **kwargs):
            return {"KeyMetadata": {
                "KeySpec": "ECC_NIST_EDWARDS25519",
                "KeyUsage": "SIGN_VERIFY",
                "KeyState": "Enabled",
            }}

        def get_public_key(self, **kwargs):
            return {"PublicKey": public_der}

        def sign(self, **kwargs):
            calls.append(kwargs)
            return {"Signature": key.sign(kwargs["Message"])}

    fake_boto3 = types.SimpleNamespace(client=lambda *args, **kwargs: FakeKms())
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    signer = AwsKmsEd25519Signer("alias/licenseguard-test", "us-east-1")
    payload = b"LicenseGuard KMS integration test"
    signature = signer.sign(payload)
    signer.public_key.verify(signature, payload)
    assert calls[0]["SigningAlgorithm"] == "EDDSA"
    assert calls[0]["MessageType"] == "RAW"
    assert "PrivateKey" not in calls[0]
