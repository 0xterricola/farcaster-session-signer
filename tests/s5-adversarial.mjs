import test from 'node:test';
import assert from 'node:assert/strict';

import { build } from 'esbuild';
import { chromium, firefox, webkit } from 'playwright';

import { cases } from './s5-suite.mjs';

for (const [name, run] of cases) {
    test(`Node: ${name}`, {
        timeout: 15000
    }, run);
}

test('Browser authorization adversarial acceptance', {
    timeout: 180000
}, async t => {
    const output = await build({
        entryPoints: ['tests/s5-browser-entry.mjs'],
        bundle: true,
        write: false,
        platform: 'browser',
        format: 'esm',
        target: 'es2022',
        logLevel: 'warning'
    });

    const bundle = output.outputFiles[0].text;
    const origin = 'https://session-signer.test';

    for (const [name, engine] of Object.entries({
        chromium,
        firefox,
        webkit
    })) {
        await t.test(name, {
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

                            body: '<!doctype html>' +
                                '<script type="module" ' +
                                'src="/suite.js"></script>'
                        });
                    }

                    if (url === `${origin}/suite.js`) {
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
                    () => typeof globalThis.s5 === 'object'
                );

                const results = await page.evaluate(
                    () => globalThis.s5.runAdversarialSuite()
                );

                for (const result of results) {
                    assert.ok(
                        result.passed,
                        `${name}: ${result.name}\n${result.error}`
                    );

                    const label =
                        result.name.startsWith('limitation:')
                            ? 'BOUNDARY VERIFIED'
                            : 'PASS';

                    console.log(
                        `${label}: ${name} — ${result.name}`
                    );
                }

                assert.equal(results.length, cases.length);

                const before = await page.evaluate(
                    () => globalThis.s5.freshSessionIdentity()
                );

                await page.reload();

                await page.waitForFunction(
                    () => typeof globalThis.s5 === 'object'
                );

                const after = await page.evaluate(
                    () => globalThis.s5.freshSessionIdentity()
                );

                assert.notEqual(
                    before.publicKey,
                    after.publicKey
                );

                assert.notEqual(
                    before.sessionId,
                    after.sessionId
                );

                assert.equal(after.phase, 'new');

                assert.equal(
                    after.ordinarySigningEnabled,
                    false
                );

                const storage = await page.evaluate(() => ({
                    local: localStorage.length,
                    session: sessionStorage.length,
                    cookies: document.cookie
                }));

                assert.deepEqual(storage, {
                    local: 0,
                    session: 0,
                    cookies: ''
                });

                assert.deepEqual(unexpected, []);
                assert.deepEqual(errors, []);

                console.log(
                    `PASS: ${name} — fresh unauthorized session after reload`
                );

                console.log(
                    `PASS: ${name} — no observed local/session storage or cookies`
                );

                console.log(
                    `PASS: ${name} — no unexpected network requests`
                );

                await context.close();
            } finally {
                await browser.close();
            }
        });
    }
});
