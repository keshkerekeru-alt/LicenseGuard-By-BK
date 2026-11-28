# Signing key management and rotation

## Signing backends

LicenseGuard supports two signing modes:

- Local Ed25519 PEM key: intended for development and controlled single-host deployments. Keep the private key outside source control and outside client applications.
- AWS KMS Ed25519: set `AWS_KMS_KEY_ID` and install the optional dependency with `pip install -e ".[kms]"`. The adapter requires an enabled asymmetric `ECC_NIST_EDWARDS25519` key with `SIGN_VERIFY` usage. It calls KMS `Sign` with `EDDSA` and obtains only the public key with `GetPublicKey`; private key material is not exported to the application.

The application runtime's AWS identity needs only the KMS actions required by the adapter: `kms:DescribeKey`, `kms:GetPublicKey`, and `kms:Sign`, scoped to the specific key ARN. Prefer workload identity/instance roles over static AWS access keys. Restrict key administration and deletion to a separate operator role.

## Configuration

- `LICENSE_SIGNING_KID`: key identifier written into newly issued token headers.
- `LICENSE_VERIFY_KEYS_JSON`: JSON object mapping every accepted key ID to its Ed25519 public PEM. PEM newlines inside JSON values must be escaped as `\\n`.
- `LICENSE_VERIFY_PUBLIC_KEY`: single-key compatibility setting; it is mapped to both `legacy` and the configured active key ID.
- `LICENSE_SIGNING_PRIVATE_KEY`: local PEM signing key; ignored when `AWS_KMS_KEY_ID` is configured.
- `AWS_KMS_KEY_ID` and `AWS_REGION`: enable AWS KMS signing.

New tokens carry a protected header containing `alg=EdDSA`, `typ=LGT` (or `LGL` for offline leases), `v=1`, and `kid`. Verification selects exactly the public key named by `kid`; unknown IDs are rejected. Tokens using the earlier header without `kid` remain verifiable through the `legacy` key entry.

## Safe rotation procedure

1. Generate or create a new Ed25519 signing key in KMS. Do not export the private key.
2. Retrieve its public key and add it to `LICENSE_VERIFY_KEYS_JSON` alongside the currently active public key.
3. Deploy the expanded verification keyring to every API/client verifier before issuing tokens with the new key.
4. Set `LICENSE_SIGNING_KID` to the new key ID and set `AWS_KMS_KEY_ID` to the new KMS key ARN (or update the local private key in a controlled environment).
5. Issue a test license and verify it on every supported client version. Confirm older tokens still validate using their previous `kid`.
6. Keep the old public key available until every old license token and offline lease has expired, plus any documented clock-skew and rollout buffer.
7. Remove the old public key only after confirming no valid token or lease still depends on it. Disable or schedule deletion of the old KMS key only after the same retention window and backup/recovery review.

Do not remove an old public key immediately after switching the signer: existing signed tokens are immutable and still require their original verification key. Revocation remains server-side for online checks; offline clients may continue until their lease expires.

## Operational safeguards

- Back up KMS key metadata and record key IDs, activation dates, retirement dates, and owner approvals. A KMS key cannot be recreated from its ARN.
- Alert on KMS signing errors, disabled keys, unexpected key-ID changes, and failed verification spikes.
- Test recovery and rotation in a non-production environment first.
- Never put private signing keys, KMS credentials, or administrator secrets in GitHub source files or client binaries.
- KMS protects key material at rest and constrains signing access; it does not prevent an authorized but compromised application identity from requesting signatures. Use least privilege, workload identity, audit KMS CloudTrail events, and separate production environments.

This implementation provides a KMS adapter and key-ID-aware verification. It does not automatically create KMS keys, rotate keys on a schedule, manage KMS aliases, or provision AWS IAM. Those remain deployment/operator tasks.
