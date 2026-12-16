# Platform Auth research security review

## Implemented

- SDK-aligned custody and app authorization verification.
- Canonical metadata encoding and strict input validation.
- Conservative registration-state reconciliation.
- Composed offline review with locally derived expectations.
- Explicitly disabled signing, submission and automatic retry.

## Important trust boundaries

KeyAdd binds the user FID, public key, key type, scopes,
sliding TTL, nonce and deadline.

SignedKeyRequest independently binds the application FID,
the same public key and its own deadline.

The custody signature does not directly commit to app FID.
Expected application identity must come from an independently
trusted integration context, not from untrusted metadata.

Tests demonstrate this distinction.

Signature verification against supplied addresses does not
authenticate the association of either address with a real FID.

The composed review checks signatures at the supplied historical
authorization timestamp and classifies separately supplied
synthetic registration evidence. It is not a consensus proof
or current network authorization check.

The authorization hash is a correlation identifier, not a
Snapchain message identifier.

Registration timestamps, observation freshness and block
anchors remain synthetic. Late registration rejection assumes
registeredAt represents actual registration acceptance time.

## Outstanding integration requirements

- Published Platform Auth support for caller-generated keys.
- Authenticated user and application identity.
- Independently established consent and authorization context.
- Authoritative nonce, registration and revocation evidence.
- Direct browser-compatible submission.
- Clarification of short sliding TTL and update throttling.
- Absolute network expiration or single-message enforcement.
- Actual protocol self-revocation interoperability.

No production integration is approved by this review.

## References

https://github.com/farcasterxyz/protocol/discussions/266

https://github.com/farcasterxyz/hub-monorepo/blob/3d19a20654c4223546c7f25b8a1c43211fde3d6d/packages/core/src/gaslessKeys.ts
