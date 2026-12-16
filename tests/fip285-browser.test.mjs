import test from 'node:test';
import assert from 'node:assert/strict';

import { build } from 'esbuild';
import { chromium, firefox, webkit } from 'playwright';

const output = await build({
    entryPoints: ['tests/fip285-browser-entry.mjs'],
    platform: 'browser',
    format: 'esm',
    target: 'es2022',
    bundle: true,
    write: false,
    metafile: true,
    logLevel: 'warning'
});

const bundle = output.outputFiles[0].text;
const origin = 'https://session-signer.test';

console.log(
    `PQ research test bundle: ${Buffer.byteLength(bundle)} bytes`
);

for (const [name, engine] of Object.entries({
    chromium,
    firefox,
    webkit
})) {
    test(`${name}: FIP-285 interoperability`, {
        timeout: 60000
    }, async () => {
        const browser = await engine.launch({
            headless: true
        });

        try {
            const context = await browser.newContext({
                serviceWorkers: 'block'
            });

            const unexpected = [];
            const errors = [];

            await context.route('**/*', async route => {
                const url = route.request().url();

                if (url === `${origin}/`) {
                    return route.fulfill({
                        status: 200,
                        contentType: 'text/html',
                        headers: {
                            'Content-Security-Policy':
                                "default-src 'none'; " +
                                "script-src 'self'; " +
                                "connect-src 'none'; " +
                                "worker-src 'none'; " +
                                "base-uri 'none'; " +
                                "object-src 'none'; " +
                                "frame-ancestors 'none'"
                        },
                        body:
                            '<!doctype html>' +
                            '<script type="module" ' +
                            'src="/pq.js"></script>'
                    });
                }

                if (url === `${origin}/pq.js`) {
                    return route.fulfill({
                        status: 200,
                        contentType: 'text/javascript',
                        body: bundle
                    });
                }

                unexpected.push(url);

                return route.abort();
            });

            const page = await context.newPage();

            page.on('pageerror', error => {
                errors.push(error.message);
            });

            await page.goto(`${origin}/`);

            await page.waitForFunction(
                () => typeof globalThis.runFip285Verification
                    === 'function'
            );

            const result = await page.evaluate(
                () => globalThis.runFip285Verification()
            );

            assert.equal(result.passed.length, 21);

            for (const nameOfCheck of result.passed) {
                console.log(`PASS: ${name} — ${nameOfCheck}`);
            }

            const m = result.metrics;

            assert.equal(m.samples, 30);
            assert.equal(m.publicKeyBytes, 1312);
            assert.equal(m.signatureBytes, 2420);
            assert.equal(m.signerIdBytes, 32);
            assert.equal(m.messageIdBytes, 20);

            for (const value of [
                m.minMs,
                m.medianMs,
                m.p95Ms,
                m.maxMs
            ]) {
                assert.ok(Number.isFinite(value));
                assert.ok(value >= 0);
            }

            const native = await page.evaluate(
                () => globalThis.runNativeMldsa44Probe()
            );

            assert.ok([
                'unsupported',
                'interoperable'
            ].includes(native.status));

            assert.equal(native.signingEnabled, false);

            if (native.status === 'interoperable') {
                assert.equal(native.checks.length, 9);
                assert.equal(native.deniedExports.length, 5);
                assert.equal(native.publicKeyBytes, 1312);
                assert.equal(native.signatureBytes, 2420);
            }

            console.log(
                `CAPABILITY: ${name} ${browser.version()} ` +
                JSON.stringify(native)
            );

            assert.deepEqual(unexpected, []);
            assert.deepEqual(errors, []);

            assert.deepEqual(
                await page.evaluate(() => ({
                    local: localStorage.length,
                    session: sessionStorage.length,
                    cookies: document.cookie
                })),
                {
                    local: 0,
                    session: 0,
                    cookies: ''
                }
            );

            console.log(
                `BENCHMARK: ${name} ${browser.version()} ` +
                JSON.stringify(m)
            );

            console.log(
                `PASS: ${name} no unexpected network requests`
            );

            console.log(
                `PASS: ${name} no observed local/session storage or cookies`
            );

            await context.close();
        } finally {
            await browser.close();
        }
    });
}
