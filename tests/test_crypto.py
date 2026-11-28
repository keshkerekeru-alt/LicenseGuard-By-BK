import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ._helpers import claims
from app.crypto import sign_claims, verify_token, LicenseTokenError


def test_signed_token_round_trip():
    key = Ed25519PrivateKey.generate()
    token = sign_claims(claims(), key)
    assert verify_token(token, key.public_key())["product_id"] == "demo"


def test_tampering_is_rejected():
    key = Ed25519PrivateKey.generate()
    token = sign_claims(claims(), key)
    parts = token.split(".")
    parts[1] = parts[1][:-1] + ("A" if parts[1][-1] != "A" else "B")
    with pytest.raises(LicenseTokenError):
        verify_token(".".join(parts), key.public_key())
