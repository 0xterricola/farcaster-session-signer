# S5 — Adversarial authorization security

## Security properties

The reference exercises the same adversarial lifecycle
suite in Node, Chromium, Firefox and WebKit.

Strict cast-intent shapes reject unexpected FID, network,
scope, signer and other field overrides. Accessor-backed
inputs and inherited records are rejected.

Registration receipts must match the complete local
authorization binding. Prepared intents are immutable,
session-specific and consumed once.

Expiration during signing prevents ordinary envelope
release. Ambiguous revocation requires reconciliation.

Late registration can remain externally applied even
after local key destruction. Local disposal does not
imply external revocation.

## Explicit negative guarantees

Two tests deliberately demonstrate security limitations:

1. Arbitrary same-origin code holding the session API
   can fabricate registration and signing approvals.
2. A trusted mock adapter can fabricate matching receipts.

Neither limitation is represented as protection.

The mock receipt contract does not establish authenticity.
Real upstream authorization requires a verified,
protocol-specific trust and confirmation model.

Non-extractable keys protect against direct export;
they do not prevent misuse of available signing
capability or compromise before key creation.

## Browser isolation

Current isolation consists of closure-held key references,
a restricted public interface and bounded local lifetimes.

The test harness uses a strict CSP, intercepted HTTPS
responses and disabled external connections. This is
a test condition, not a production deployment guarantee.

A dedicated Worker could reduce accidental key exposure
and isolate application state from the main JavaScript
realm. It would not establish trusted user consent or
prevent an attacker holding its messaging capability
from issuing permitted requests.

A separately controlled origin may provide a stronger
boundary, but requires an authenticated messaging
contract and trustworthy approval interface. Neither
Worker isolation nor cross-origin isolation is implemented
or claimed by S5.

Reload creates a new unauthorized local session.
It does not establish revocation of an earlier
externally registered signer.

## Upstream dependencies

- Authorization of locally generated public keys.
- Confirmed registration and revocation semantics.
- Protocol-enforced scopes.
- Short-lived authorization and expiry semantics.
- Recovery after browser termination.
- Browser-compatible direct Snapchain submission.

S5 remains synthetic TESTNET-only research.
No real registration, publishing or backend is enabled.

## Deadline scheduling portability

Node and browser timer callbacks are wake-up mechanisms,
not proof that an authorization deadline has elapsed.

All security-critical deadline callbacks recheck the
remaining wall-clock and monotonic lifetime. Early callbacks
rearm using a rounded-up positive delay.

Hard operation expiration closes the local capability before
settling the operation timeout. Unknown external registration
remains unresolved rather than falsely reported as revoked.

Regression includes deterministic early callback injection
and forced early registration timeout across Node, Chromium,
Firefox and WebKit.

Session lifetimes and authorization restrictions are unchanged.
