# Farcaster Session Signer

An independent reference implementation for browser-native,
ephemeral Farcaster signers, scoped authorization and
post-quantum protocol interoperability.

[![CI](https://github.com/0xterricola/farcaster-session-signer/actions/workflows/pages.yml/badge.svg?branch=main)](https://github.com/0xterricola/farcaster-session-signer/actions/workflows/pages.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Research only. Not a production wallet or signing SDK.**

## Interactive demonstrations

| Demonstration | Description |
| --- | --- |
| [Session Signer](https://0xterricola.github.io/farcaster-session-signer/) | Ephemeral Ed25519 keys, scoped signing intents, genuine Farcaster messages and simulated authorization lifecycle. |
| [Post-Quantum Lab](https://0xterricola.github.io/farcaster-session-signer/pq.html) | ML-DSA-44 verification, interactive tampering scenarios and native browser signing capability. |

Both demonstrations run entirely in the browser.
No account, wallet connection or application backend is required.

## Motivation

Can a Farcaster client generate short-lived signing keys
locally, obtain narrowly scoped authorization and interact
directly with Snapchain without maintaining an application
backend or persistent signer credentials?

This project explores that architecture, its security
boundaries and the protocol capabilities required to
make it practical.

[Waystone](https://github.com/0xterricola/waystone) is a
prospective consumer of this research.

## Research tracks

### 1. Classical session signing

The [session signer implementation](src/) provides:

- Non-extractable Ed25519 Web Crypto keys.
- Bounded local signing lifetimes.
- Defensive copying and concurrent-operation rejection.
- Genuine Farcaster protobuf message construction.
- BLAKE3-160 message identifiers and Ed25519 signatures.
- Immutable, single-use signing intents.
- Simulated registration and self-revocation.
- Conservative handling of ambiguous operation outcomes.

The authorization lifecycle is mock-only. Local expiration
does not establish network expiration or revocation.

See the [reviewer guide](docs/reviewer-guide.md).

### 2. Post-quantum interoperability

Research aligned with
[FIP-285](https://github.com/farcasterxyz/protocol/discussions/285)
explores ML-DSA-44 message signing and verification.

- Independent OpenSSL-generated public test vectors.
- Domain-separated SHA-256 signing inputs.
- SHA-256 signer identifiers.
- Cross-browser signature verification.
- Native non-extractable Web Crypto signing where supported.
- No JavaScript private-key signing fallback.

Observed runtime capabilities:

| Runtime | Ed25519 | ML-DSA-44 verification | Native ML-DSA-44 signing |
| --- | --- | --- | --- |
| Chromium 160 | PASS | PASS | PASS |
| Firefox 162 | PASS | PASS | Unsupported |
| WebKit 27.2 | PASS | PASS | Unsupported |
| Node 22.23.2 | PASS | PASS | Unsupported |

These are measured results for the tested versions, not
permanent browser support guarantees.

ML-DSA-44 verification uses an independent JavaScript
implementation. Native signing is limited to disposable
synthetic capability tests.

Read the [FIP-285 research](research/fip285/README.md),
[experimental results](research/fip285/results.md) and
[signing feasibility analysis](research/fip285/signing-feasibility.md).

### 3. Platform Auth integration

Research based on
[FIP-266](https://github.com/farcasterxyz/protocol/discussions/266)
and the pinned official Farcaster SDK explores authorization
of caller-generated session keys.

- SDK-aligned EIP-712 KeyAdd authorization.
- Independent typed-data hash encoding.
- User custody signature verification.
- Application SignedKeyRequest metadata verification.
- Explicit scope, nonce and sliding TTL validation.
- Conservative registration-state reconciliation.
- Composed offline authorization review.

Custody identities and registration observations are
synthetic. Verified signatures do not establish real FID
ownership or network authorization.

Read the [FIP-266 research](research/fip266/README.md),
[Platform Auth integration contract](research/fip266/platform-auth.md),
[reconciliation model](research/fip266/reconciliation.md) and
[security review](research/fip266/security-review.md).

## Architecture

    Browser
      |
      +-- Classical session signer
      |     Web Crypto Ed25519
      |     Scoped signing intents
      |     Mock authorization controller
      |     Farcaster protobuf messages
      |
      +-- Post-Quantum Lab
      |     Public ML-DSA-44 verification
      |     Native Web Crypto capability probe
      |
      +-- Future Platform Auth integration
            Caller-generated public key
            Authenticated authorization evidence
            Direct Snapchain interaction
            [Network integration disabled]

The offline FIP-266 research defines and tests prospective
integration boundaries separately from the shipped demos.

## Repository structure

| Directory | Purpose |
| --- | --- |
| [src/](src/) | Classical session signer and authorization lifecycle |
| [demo/](demo/) | Static reviewer demonstrations and build pipeline |
| [research/fip285/](research/fip285/) | Post-quantum interoperability research |
| [research/fip266/](research/fip266/) | Gasless authorization and Platform Auth research |
| [tests/](tests/) | Unit, interoperability, adversarial and browser acceptance tests |
| [docs/](docs/) | Reviewer documentation |
| [.github/workflows/](.github/workflows/) | CI and GitHub Pages deployment |
| [third-party/licenses/](third-party/licenses/) | Dependency license provenance |

## Quick start

The validated development environment uses Node.js 22.23.2
and the pinned npm dependency graph.

    npm ci
    npx playwright install chromium firefox webkit
    npm run test:all
    npm run build:demo

On Linux, Playwright may require additional system
dependencies.

The static distribution is generated in `dist-demo/`.
Serve it through localhost or HTTPS for Web Crypto access.

## Validation

The current comprehensive regression suite contains
172 TAP test results across Node, Chromium, Firefox and
WebKit, with additional assertions inside browser suites.

| Suite | Command |
| --- | --- |
| Session key lifecycle | `npm test` |
| Browser session acceptance | `npm run test:browser` |
| Farcaster message interoperability | `npm run test:protocol` |
| Authorization lifecycle | `npm run test:authorization` |
| Adversarial authorization | `npm run test:adversarial` |
| Classical demo | `npm run test:demo` |
| Post-quantum verification | `npm run test:pq` |
| Cross-browser PQ verification | `npm run test:pq:browser` |
| Native PQ capability | `npm run test:pq:native` |
| Post-Quantum Lab | `npm run test:demo:pq` |
| Platform Auth research | `npm run test:platform-auth` |

Run all suites with:

    npm run test:all

Public ML-DSA-44 interoperability fixtures can be
regenerated using an OpenSSL installation with native
ML-DSA support.

See the [fixture reproduction instructions](research/fip285/README.md).

## Security model

The project deliberately distinguishes:

- Local key non-extractability from XSS resistance.
- Local expiration from network-enforced expiration.
- Custody authorization from accepted registration.
- Simulated revocation from authenticated network evidence.
- Cryptographic interoperability from protocol activation.
- Native signing capability from constant-time certification.

No application backend, persistent session private keys,
real account authorization or network publishing is included.

Non-extractable keys do not prevent malicious same-origin
code from invoking an accessible signing capability.
Dropping key references does not guarantee physical
memory zeroization.

This project has not undergone an independent security audit.

## Roadmap

- [x] Browser-native ephemeral Ed25519 signing.
- [x] Farcaster protobuf interoperability.
- [x] Simulated scoped authorization lifecycle.
- [x] Adversarial and cross-browser validation.
- [x] FIP-285 post-quantum interoperability research.
- [x] Native ML-DSA-44 capability demonstration.
- [x] FIP-266 offline Platform Auth integration research.
- [ ] Official Platform Auth adapter.
- [ ] Authenticated registration and revocation evidence.
- [ ] Protocol-enforced short-lived signer guarantees.
- [ ] Direct browser-compatible Snapchain submission.
- [ ] Waystone integration.

The remaining integration work depends on upstream
protocol and Platform Auth capabilities.

Absolute network expiration and single-message authorization
remain research questions, not implemented guarantees.

## Deployment

GitHub Actions validates pull requests and deploys the
static demonstrations from `main` after comprehensive
regression.

The distribution includes the project's MIT license
and bundled dependency notices.

See [third-party license provenance](third-party/licenses/README.md).

## License

[MIT](LICENSE) — Copyright (c) 2026 Terricola (0xterricola).

Third-party dependencies remain subject to their
respective licenses.

Independent research. No official Farcaster endorsement
or production security guarantee is implied.
