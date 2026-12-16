# Protocol alignment

## FIP #266 — Snapchain Signers

https://github.com/farcasterxyz/protocol/discussions/266

Finalized specification:

- Gasless KEY_ADD and KEY_REMOVE.
- Explicit non-empty message scopes.
- Sliding TTL.
- Custody-authorized registration.
- SignedKeyRequest application metadata.
- Self-revocation independent of ordinary message scopes.
- Separate user and application nonce namespaces.

The registration signature deadline is not a hard signer
expiration deadline.

An absolute network-enforced signer lifetime is a research
question, not an existing feature assumed by this project.

Platform Auth registration of browser-generated keys remains
an upstream integration dependency.

## FIP #284 — Bunker-Mode Custody

https://github.com/farcasterxyz/protocol/discussions/284

Draft compatibility target:

- Custody remains separate from message signing.
- Manager-authorized signer registration and revocation.
- Manager scope restrictions.
- Distinct manager signature domain.
- Migration-aware authorization.

This project does not implement custody migration or manage
custody and manager secrets.

## FIP #285 — Post-Quantum Message Signers

https://github.com/farcasterxyz/protocol/discussions/285

Draft compatibility target:

- ML-DSA-44.
- Pure ML-DSA with empty context.
- 1,312-byte public keys.
- 2,420-byte signatures.
- Domain-separated SHA-256 signing input.
- Existing 20-byte BLAKE3 message identifiers.
- Separate 32-byte signer identifiers.

Proposed key types, wire identifiers and validation rules
must be reconciled with the implementation and final FIP.

No ML-DSA signing implementation is selected yet.
Constant-time signing is a mandatory evaluation criterion.

## Integration status

| Capability | Status |
|---|---|
| Local Ed25519 key lifecycle | S1 |
| Actual browser acceptance | Pending |
| Protobuf message validation | Pending |
| Registration interoperability | Pending |
| Platform Auth integration | Upstream dependency |
| Absolute protocol expiration | Research question |
| Self-revocation interoperability | Pending |
| ML-DSA compatibility | Draft-dependent |

No production registration, publishing or custody operations
are authorized by S1.
