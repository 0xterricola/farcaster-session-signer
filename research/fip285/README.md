# FIP-285 interoperability research

Specification:
https://github.com/farcasterxyz/protocol/discussions/285

Draft reviewed December 16, 2026.

This isolated research module implements:

- BLAKE3-160 message identifiers.
- Domain-separated SHA-256 signing inputs.
- SHA-256 key IDs with uint32 big-endian key types.
- Pure ML-DSA-44 verification with empty context.
- Independent OpenSSL-generated public fixtures.

The draft key type is experimental and may change.

## Reproduction

    npm ci
    npm run test:pq

To generate a fresh synthetic public vector, use OpenSSL
3.5 or later with ML-DSA support:

    OPENSSL_BIN=/path/to/openssl npm run generate:pq-vector
    npm run test:pq

Vector generation creates a disposable native test key.
Private key files exist only in a restricted temporary
directory and are removed afterward. Filesystem removal
does not guarantee physical zeroization.

## Security boundary

The JavaScript dependency is used for verification only.
It is not an approved constant-time signing implementation.

No browser ML-DSA private keys are generated or imported.
No post-quantum signing API is exposed to the existing demo.
No protocol activation, registration, custody integration,
network authorization or submission is implemented.

Matching a public key to a key ID does not authenticate
its association with an FID or prove active authorization.

These are draft interoperability fixtures, not official
Snapchain conformance vectors.

The classical implementation remains independent.

## Cross-browser interoperability

Run the public-vector browser acceptance suite:

    npx playwright install chromium firefox webkit
    npm run test:pq:browser

The same independently generated OpenSSL fixture is
verified in Chromium, Firefox and WebKit.

The suite exercises 21 checks per browser, including
domain separation, tampered signatures, malformed lengths,
key substitution with a recomputed key ID and asynchronous
caller-input mutation.

The research bundle runs under an intercepted HTTPS
origin with external network requests blocked.

## Performance methodology

Each browser performs five warmup verifications followed
by thirty timed complete draft-envelope verifications.

Measurements include hashing, key-ID derivation and
ML-DSA-44 verification. Reported values are minimum,
median, p95 and maximum elapsed milliseconds.

Measurements are observational and hardware-dependent.
They do not establish constant-time behavior or predict
production performance.

This suite verifies public cryptographic material only.
It does not evaluate secret-dependent signing behavior,
FID ownership, signer authorization or network acceptance.

## Native signing feasibility

See [signing-feasibility.md](signing-feasibility.md).

    npm run test:pq:native
    npm run test:pq:browser

The native capability tests report unsupported runtimes
explicitly. Supported runtimes must demonstrate private-key
non-extractability and independent signature interoperability.

Native signing is not exposed to the application.
There is no JavaScript signing fallback.

## Experimental results

See [results.md](results.md) for measured browser capabilities,
verification latency and final research boundaries.

## Interactive reviewer demonstration

The static reviewer demo includes a separate Post-Quantum Lab
at `pq.html`.

It verifies the public OpenSSL fixture, demonstrates rejection
of modified cryptographic inputs and runs the native Web Crypto
signing capability probe on explicit user request.

The native probe signs only the fixed synthetic fixture.
It does not create a reusable PQ session, return private-key
handles or authorize any Farcaster account.

Unsupported runtimes remain verification-only.

Run the deployed-shaped browser acceptance:

    npm run test:demo:pq

The existing classical session lifecycle remains independent.
