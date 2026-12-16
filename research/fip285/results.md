# FIP-285 experimental results

Date: December 16, 2026.

## Interoperability

Independent test signatures were generated using OpenSSL 3.6.4.

| Runtime | Native signing | Independent verification |
| --- | --- | --- |
| Chromium 160.0.8195.19 | Interoperable | PASS |
| Firefox 162.0 | Unsupported | PASS |
| WebKit 27.2 | Unsupported | PASS |
| Node 22.23.2 | Unsupported | PASS |

Chromium generated a non-extractable ML-DSA-44 private key,
rejected all five tested private-key export formats, verified
the OpenSSL fixture and produced signatures accepted by the
independent verifier.

Native verification rejected modified signatures, incorrect
signing domains and non-empty mismatched contexts.

Unsupported runtimes have no signing fallback.

## Verification performance

S6.3 local measurements, 30 samples per browser after warmup:

| Runtime | Median | p95 |
| --- | ---: | ---: |
| Chromium | 0.5 ms | 0.6 ms |
| Firefox | 1 ms | 2 ms |
| WebKit | 1 ms | 2 ms |

Measurements cover complete draft cryptographic verification,
including message hashing and signer identifier derivation.

These results are hardware-dependent and limited by browser
timer resolution. They do not establish constant-time signing.

## Protocol alignment

The research implements the draft cryptographic contract
described in FIP-285:

https://github.com/farcasterxyz/protocol/discussions/285

- Pure ML-DSA-44 with empty context.
- 1312-byte public keys.
- 2420-byte signatures.
- 20-byte BLAKE3 message identifiers.
- Domain-separated SHA-256 signing input.
- 32-byte SHA-256 key identifiers.

The numerical key type remains a draft research value.

## Final security boundary

Verification snapshots use independent byte arrays, including
when callers provide Node Buffers. Regression covers mutation
during asynchronous verification.

This does not provide atomic snapshots of concurrently modified
shared memory or protection against arbitrary hostile code.

Native signing capability has been demonstrated, not independently
certified as constant time.

No production PQ signing, network authorization, key registration,
real self-revocation or Snapchain submission is enabled.

The existing Ed25519 session signer remains independent.
