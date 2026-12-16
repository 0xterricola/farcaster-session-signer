# ML-DSA-44 signing feasibility

Research checkpoint: S6.3, December 16, 2026.

## Native Web Crypto

Preferred candidate for ephemeral browser private keys.

References:

https://wicg.github.io/webcrypto-modern-algos/

https://developer.chrome.com/docs/modern-web-guidance/guides/security/digital-signatures

Runtime probes generate synthetic non-extractable keys and
test export restrictions, public-key format, native signing,
independent verification and domain/context separation.

Unsupported key generation is reported explicitly.
Unexpected cryptographic or API failures fail regression.

No runtime automatically falls back to JavaScript signing.

A successful probe establishes functional interoperability.
It does not independently certify constant-time execution,
hardware isolation, secure erasure or resistance to XSS.

## JavaScript

@noble/post-quantum remains a public-material verifier.

No JavaScript private-key generation, importing or signing
is approved for the application session API.

## WebAssembly

Candidate:

https://github.com/pq-code-package/mldsa-native

This implementation provides portable C code, constant-time
hardening and formal verification work.

Its native guarantees must not automatically be attributed
to a browser WASM build.

A future WASM implementation would require:

- Pinned and reproducible source and compiler.
- Target-specific constant-time evidence.
- Explicit analysis of compiler and browser JIT behavior.
- Secret-memory ownership and lifecycle design.
- Restricted imports, exports and memory interfaces.
- Cryptographic entropy and failure-path review.
- Independent interoperability and adversarial regression.

A Worker or WASM linear memory is not equivalent to a
non-extractable Web Crypto key.

WASM signing is not implemented or approved.

## Decision

Keep the application signer Ed25519-only.

Keep FIP-285 verification isolated in the research module.

Native ML-DSA signing is exercised only by disposable
synthetic capability tests. No private key handles or
signing interfaces escape the probe.

Protocol activation, authorization, real self-revocation
and direct Snapchain submission remain separate dependencies.
