def claims():
    return {
        "iss": "https://licenseguard.example",
        "aud": "licenseguard-client",
        "sub": "customer-1",
        "jti": "license-1",
        "iat": 1,
        "nbf": 1,
        "exp": 9999999999,
        "product_id": "demo",
        "features": ["export"],
        "max_devices": 1,
        "schema_version": 1,
    }
