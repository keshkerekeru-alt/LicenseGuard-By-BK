from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption

key = Ed25519PrivateKey.generate()
private_pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()).decode()
public_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()

print("LICENSE_SIGNING_PRIVATE_KEY (KEEP SECRET; SERVER ONLY):")
print(private_pem)
print("LICENSE_VERIFY_PUBLIC_KEY (SAFE TO DISTRIBUTE):")
print(public_pem)
