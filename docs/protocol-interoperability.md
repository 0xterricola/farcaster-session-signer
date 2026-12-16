# S3 — Classical Farcaster interoperability

The reference uses @farcaster/core 0.21.0 and its official
makeCastAdd builder. An internal signer adapter delegates
Ed25519 signing to the non-extractable Web Crypto session key.

The upstream builder preserves the serialized MessageData
in dataBytes and signs its 20-byte BLAKE3 identifier.

Validation includes:

- Exact locally generated protobuf dataBytes preservation.
- Independent hash-wasm BLAKE3 calculation.
- Independent Node/OpenSSL Ed25519 verification.
- Official Farcaster message validation.
- Strict consistency between data and dataBytes.
- Browser-generated envelopes from Chromium, Firefox and WebKit.
- Negative tests for modified envelope fields.

The strict dataBytes consistency rule applies to locally
generated reference envelopes. It is not a requirement that
all valid external protobuf encodings be canonical.

S3 permits synthetic TESTNET CAST_ADD envelopes only.
The signer adapter remains internal.

Cryptographic validity does not establish signer registration,
FID ownership, network authorization, protocol scope enforcement,
consent, revocation or submission acceptance.

No registration or publishing functionality is implemented.
No custody keys, persistent private keys or backend are introduced.

Next milestone: S4 authorization lifecycle.
