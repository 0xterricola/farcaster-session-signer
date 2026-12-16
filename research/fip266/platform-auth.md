# Platform Auth integration boundary

## Official SDK alignment

The pinned @farcaster/core implementation defines the
gasless EIP-712 domain and the KeyAdd and SignedKeyRequest
schemas.

The earlier experimental OP Sepolia domain was replaced
with the SDK's chain ID 1 domain.

Reference source:
https://github.com/farcasterxyz/hub-monorepo/blob/3d19a20654c4223546c7f25b8a1c43211fde3d6d/packages/core/src/gaslessKeys.ts

## Required authorization material

A future Platform Auth integration must provide the
equivalent of:

- User FID and independently established custody identity.
- Custody authorization for the exact local public key,
  scopes, sliding TTL, nonce and deadline.
- Application FID and independently established custody.
- Gasless SignedKeyRequest metadata for the same public key.
- Authoritative user nonce and registration state.

The application private key and user custody private key
must never be embedded in the browser client.

## Implemented

Offline verification of both authorization signatures using
the official SDK, strict metadata decoding, canonical
metadata encoding and exact identity and public-key binding.

## Remaining upstream dependencies

- User consent and authorization flow.
- Application metadata acquisition without an app backend.
- Nonce lookup and concurrency guarantees.
- Authoritative registration and revocation evidence.
- Direct browser-compatible node submission.
- Absolute expiration and single-message authorization.

The normalized research interface is not a published
Platform Auth endpoint or response format.

Successful synthetic verification grants no real signing
authority. No network calls or writes are implemented.

Manager-key authorization and post-quantum authorization
require separate protocol integration work.
