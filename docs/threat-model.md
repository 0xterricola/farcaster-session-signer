# Browser-native Farcaster session signers

Status: experimental research. Not production-ready.

## Security objectives

- Generate private signing keys within the client.
- Keep private keys non-extractable where supported.
- Never persist private keys or seeds.
- Restrict network authorization to explicit message scopes.
- Separate local disposal from protocol revocation.
- Fail closed on ambiguous registration and revocation.
- Keep custody and manager authority outside the browser.
- Require no application-operated backend.

## Threat model

| Threat | Mitigation | Limitation |
|---|---|---|
| Private key export | Non-extractable CryptoKey | Does not prevent signing abuse |
| XSS | Isolation, CSP, narrow signing interface | Same-origin compromise remains dangerous |
| Persistent credential theft | No key persistence | Active sessions remain exposed |
| Excessive authorization | Explicit protocol scopes | Scope enforcement requires Snapchain |
| Concurrent signing | Serialize signing operations | Does not guarantee user intent |
| Abandoned session | Local expiry and disposal | Does not revoke registered keys |
| Browser crash | Ephemeral local key | Registered authorization may survive |
| Stolen signing capability | Revocation and bounded authorization | Sliding TTL can be extended by activity |
| Quantum compromise | Future ML-DSA compatibility | Ed25519 is not post-quantum secure |

## Trust boundaries

The browser signer is not a custody wallet or manager.

Platform Auth must authorize the locally generated public key.
The authorization service and Snapchain are separate trust
boundaries from the browser application.

Local timers are not consensus-enforced expiration.

Disposal releases application references to the private key.
It does not guarantee physical memory zeroization.

The cryptographic primitive is not a public application signing
API. Protocol-aware authorization and message validation must
precede production integration.

## Revocation requirements

Stop accepting ordinary signing requests before closing.

If registration occurred, attempt protocol self-revocation
while the required signing capability remains available.

Distinguish confirmed revocation from submission and uncertainty.

If local key disposal prevents self-revocation, recovery must
use an appropriate external authorization mechanism.

Browser termination cannot guarantee network revocation.

## Browser acceptance

The browser harness exercises the actual session key
implementation in Chromium, Firefox and WebKit.

It verifies non-extractability, signing interoperability
within each engine, defensive copies, concurrency rejection,
local expiration and disposal.

The test-only key generation interception demonstrates that
same-origin JavaScript can obtain a CryptoKey handle.
Non-extractability does not prevent abuse of that handle.

Playwright routes a synthetic HTTPS origin in memory.
No application server or remote signing service is required.

Playwright WebKit acceptance is not equivalent to testing
every released Safari or iOS version.

Browser tests do not establish protocol-enforced authorization,
network revocation, physical zeroization or XSS immunity.
