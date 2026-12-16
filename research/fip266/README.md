# FIP-266 Platform Auth integration research

Specification:

https://github.com/farcasterxyz/protocol/discussions/266

## Objective

Authorize a locally generated ephemeral Ed25519 public key
without transferring its private key to a platform, application
server or external signing service.

## Implemented

- FIP-266 KeyAdd EIP-712 typed data.
- Independent EIP-712 struct and domain encoding.
- Explicit CAST_ADD scope.
- Synthetic EOA custody-signature interoperability.
- Mutation and malformed-input rejection.
- Binding to an actual ephemeral session public key.

## Research policy

The gasless authorization domain follows the pinned SDK:
Farcaster KeyAdd, version 1, chain ID 1.

The EIP-712 domain is not a network selector. Research
observations remain synthetic and no network authorization
is established.

Sliding TTL is restricted locally to 1–300 seconds.
This is not the protocol's general maximum TTL.

Authorization deadlines use Farcaster epoch seconds.
They bound authorization submission, not signer lifetime.

The supplied nonce and current timestamp are synthetic inputs.
They are not independently verified network state.

## Required upstream integration

Platform Auth must establish:

- Authorization for a caller-generated public key.
- Authenticated user FID and custody authorization.
- App FID and valid SignedKeyRequest metadata.
- Authoritative nonce acquisition and concurrency behavior.
- Exact scope and sliding TTL enforcement.
- Registration acceptance and authoritative state lookup.
- Self-revocation and ambiguous-outcome reconciliation.
- Browser-compatible direct Snapchain submission.

Absolute network expiration and one-message authorization
are separate design questions.

Neither a sliding TTL nor a custody signature deadline
establishes an absolute network signer lifetime.

## Security boundary

Recovering the expected EOA address proves signature
interoperability only. It does not prove the address controls
a real FID or that Snapchain accepted registration.

Contract-based custody and manager-key authorization are
outside this checkpoint.

No live credentials, protocol writes, network adapter,
KEY_ADD submission or KEY_REMOVE implementation.

The existing authorization controller remains mock-only.

## Validation

    npm ci
    npm run test:platform-auth

## Registration reconciliation

See [reconciliation.md](reconciliation.md).

The synthetic evidence classifier distinguishes pending,
absent, active, expired, removed and unknown observations.

No observation grants real signing authority.

## Platform Auth integration

See [platform-auth.md](platform-auth.md).

The adapter research verifies both user custody authorization
and application SignedKeyRequest metadata using the pinned
official SDK. Supplied custody identities remain synthetic.

## Final security review

See [security-review.md](security-review.md).

`reviewSyntheticRegistration` is the composed offline
research entry point. It derives the registration expectation
from the supplied authorization and returns a non-authoritative
review report.

No report enables signing, submission or automatic retries.
