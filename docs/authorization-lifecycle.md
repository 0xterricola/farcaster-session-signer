# S4 — Mock authorization lifecycle

The authorized session owns the ephemeral key internally.
Neither consumers nor authorization adapters receive a
CryptoKey handle or unrestricted digest-signing interface.

## Registration

The immutable intent binds:

- Random session identifier.
- Browser-generated public key.
- FID and network.
- CAST_ADD scope.
- Local signing and key-retention deadlines.

A matching mock registration receipt is required before
ordinary signing. Ambiguous registration permanently closes
ordinary signing and requires reconciliation.

Receipt validation checks binding consistency, not receipt
authenticity. The injected adapter is trusted research code.

## Ordinary signing

The session constructs immutable, single-use cast intents.
The caller explicitly submits the exact prepared object
to authorize message construction.

This is an API-level intent boundary, not trusted UI
consent or protection against arbitrary same-origin code.

No mainnet construction is enabled.

## Revocation and expiration

Ordinary signing and key retention have separate deadlines.
Both use wall and monotonic clock checks.

After ordinary expiration, the key may remain available
for a bounded revocation window. Ordinary signing cannot
resume.

The caller must explicitly initiate close/reconciliation.
The reference does not depend on browser unload handlers
or guarantee completion during page termination.

The mock adapter verifies a domain-separated local proof
demonstrating retained possession of the signing key.

This proof is NOT a Farcaster KEY_REMOVE message and is
not an upstream authorization or revocation protocol.

Ambiguous revocation requires reconciliation before any
explicit retry. A confirmed mock revocation disposes of
the local signing capability.

Hard expiration disposes of the key regardless of network
disposition. Unresolved registrations are reported as
unresolved, never falsely reported as revoked.

## Limitations

- All authorization operations are in-memory simulations.
- No actual FID ownership or network registration proven.
- No protocol-enforced absolute expiration.
- No persistent private keys or application backend.
- No reliable revocation after reload or process death.
- No XSS immunity or isolation from malicious origin code.
- Local approvals are not authenticated user gestures.
- No real Platform Auth or Snapchain submission endpoints.

Next: S5 browser and adversarial authorization security.
