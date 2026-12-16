# Farcaster Session Signer

[Interactive demonstration](https://0xterricola.github.io/farcaster-session-signer/)

An independent browser-native ephemeral signer reference
implementation for Farcaster protocol research.

**Research only. Not a production wallet or signing SDK.**

The implementation creates genuine Farcaster message envelopes
using non-extractable Web Crypto keys, with a simulated scoped
authorization lifecycle and bounded local signing capability.

See the [reviewer guide](docs/reviewer-guide.md) for architecture,
reproduction instructions, security limitations and upstream
integration questions.

## Quick start

    npm ci
    npx playwright install chromium firefox webkit
    npm run test:all
    npm run build:demo

The demonstration build is generated in `dist-demo/`.

No application backend, persistent private keys, real signer
registration or network publishing is included.

## License

[MIT](LICENSE) — Copyright (c) 2026 Terricola (0xterricola).

Third-party dependencies remain subject to their respective
licenses. This license does not change the documented
research-only security boundaries.

## Static distribution

The GitHub Pages demo is deployed after comprehensive
Node and cross-browser regression.

The static distribution includes the original MIT license
and bundled dependency notices. Version-specific upstream
license provenance is documented in
[third-party/licenses](third-party/licenses/README.md).
