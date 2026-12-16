# Registration evidence and reconciliation

## Normalized research observations

The observation schema is a local integration proposal.
It is not an official Snapchain or Platform Auth API.

A future adapter must independently establish:

- Network and FID identity.
- Exact registered public key.
- App FID and registration provenance.
- Effective scope and sliding TTL.
- Registration operation and nonce.
- Observed block position and timestamp.
- Last-used timestamp and removal status.
- Evidence freshness, consistency and finality.

The authorization hash is a local correlation identifier.
It is not a Snapchain message hash or an authenticated receipt.
Obtaining equivalent evidence from upstream remains unresolved.

## Conservative behavior

Pending, absent, stale, inconsistent and mismatched
observations cannot grant signing authority.

Absence is not proof that a delayed registration will
never be processed. An expired custody authorization
does not settle every ambiguous submission.

All observations in this checkpoint are synthetic.
Even a matching active observation cannot enable
signing, authorize a retry or confirm network revocation.

## Expiration

Custody authorization deadline, local signing deadline
and network sliding expiration are distinct concepts.

The classifier evaluates sliding expiration against
the supplied observed block timestamp.

FIP-266 also describes throttling last-used updates to
once every five minutes. Our short research TTL policy
requires clarification against actual node behavior.

No absolute network expiry or single-use signer
enforcement is claimed.

## Unimplemented

- Authenticated evidence retrieval.
- Network finality verification.
- SignedKeyRequest metadata acquisition.
- Authoritative nonce acquisition.
- Real KEY_ADD and KEY_REMOVE submission.
- Integration with the application signing controller.

Reference:
https://github.com/farcasterxyz/protocol/discussions/266
