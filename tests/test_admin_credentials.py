import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from generate_admin_credentials import create_credentials


def test_generated_admin_credentials_are_scoped_and_verifiable():
    credentials = create_credentials(
        "support-reader",
        ["license:read", "audit:read", "license:read"],
    )
    assert len(credentials["api_key"]) >= 40
    assert credentials["sha256"] == hashlib.sha256(
        credentials["api_key"].encode("utf-8")
    ).hexdigest()
    assert credentials["roles"] == ["audit:read", "license:read"]
    assert len(credentials["totp_secret"]) >= 32
    assert credentials["provisioning_uri"].startswith("otpauth://totp/")


def test_admin_credential_generator_rejects_invalid_roles_and_ids():
    import pytest

    with pytest.raises(ValueError):
        create_credentials("bad key", ["license:read"])
    with pytest.raises(ValueError):
        create_credentials("reader", ["*"])
    with pytest.raises(ValueError):
        create_credentials("reader", [])


def test_admin_credential_generator_rejects_unsafe_identifier_characters():
    import pytest

    for key_id in ("bad/key", "_leading", "x" * 65):
        with pytest.raises(ValueError):
            create_credentials(key_id, ["license:read"])
