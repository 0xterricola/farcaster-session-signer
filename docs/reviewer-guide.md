# Farcaster Session Signer — reviewer guide

Independent browser-native signer research by Terricola.

## Objective

Explore how Farcaster clients can construct and sign protocol
messages using ephemeral browser-generated keys without
persistent private-key storage or application-operated backends.

## Implemented

- Non-extractable Web Crypto Ed25519 keys.
- Official Farcaster core message construction.
- Preserved protobuf dataBytes.
- Independent BLAKE3 and OpenSSL verification.
- Scoped local CAST_ADD authorization.
- Immutable single-use signing intents.
- Separate signing and revocation windows.
- Ambiguous-operation reconciliation.
- Chromium, Firefox, WebKit and Node regression coverage.

## Reproduce

Requires Node 22 and Playwright browsers.

    npm ci
    npx playwright install chromium firefox webkit
    npm run test:all

Build the static demonstration:

    npm run build:demo

The generated dist-demo directory can be served by ordinary
static HTTPS hosting. No application server is required.

## Demonstration

1. Generate an ephemeral local key.
2. Inspect and approve the mock registration binding.
3. Enter synthetic cast content.
4. Prepare and approve the exact intent.
5. Inspect the genuine signed protobuf envelope.
6. Close the session and observe mock revocation.

Repeat with interrupted registration, interrupted revocation
and the five-second signing lifetime.

## Scope

All FIDs and authorization outcomes are synthetic.
No network registration, publishing or custody integration
is implemented. The fixed cast timestamp is a test fixture.

Local non-extractability does not prevent same-origin
signing misuse. Matching mock receipts are not authentic
network confirmations. Local expiration and disposal are
not protocol-enforced expiration or confirmed revocation.

## Protocol integration questions

- Can Platform Auth authorize a browser-generated public key?
- What short-lived signer, scope and expiration guarantees
  can the protocol enforce?
- How should clients confirm registration and revocation?
- How should clients handle interrupted browser sessions?
- What direct browser submission interface is planned?
- How should post-quantum message signing integrate?

Related protocol discussions:

- https://github.com/farcasterxyz/protocol/discussions/266
- https://github.com/farcasterxyz/protocol/discussions/284
- https://github.com/farcasterxyz/protocol/discussions/285

Post-quantum signing is future work.

## Further reading

- threat-model.md
- protocol-alignment.md
- protocol-interoperability.md
- authorization-lifecycle.md
- adversarial-security.md
