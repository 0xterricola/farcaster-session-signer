import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

import { chromium, firefox, webkit } from 'playwright';

const base = 'https://session-signer.test/farcaster-session-signer/';

const assets = new Map(await Promise.all([
    ['', 'index.html', 'text/html'],
    ['index.html', 'index.html', 'text/html'],
    ['pq.html', 'pq.html', 'text/html'],
    ['style.css', 'style.css', 'text/css'],
    ['app.js', 'app.js', 'text/javascript'],
    ['pq.js', 'pq.js', 'text/javascript']
].map(async ([path, file, contentType]) => [
    base + path,
    {
        contentType,
        body: await readFile(`dist-demo/${file}`)
    }
])));

const csp =
    "default-src 'none'; script-src 'self'; " +
    "style-src 'self'; connect-src 'none'; " +
    "worker-src 'none'; object-src 'none'; " +
    "base-uri 'none'; frame-ancestors 'none'; " +
    "form-action 'none'";

async function state(page, id, expected) {
    await page.waitForFunction(
        ({ id, expected }) =>
            document.getElementById(id).dataset.state === expected,
        { id, expected }
    );
}

for (const [name, engine] of Object.entries({
    chromium, firefox, webkit
})) {
    test(`${name}: deployed-shaped PQ lab`, {
        timeout: 60000
    }, async () => {
        const browser = await engine.launch();

        try {
            const context = await browser.newContext({
                serviceWorkers: 'block'
            });

            const unexpected = [];
            const errors = [];

            await context.route('**/*', route => {
                const asset = assets.get(route.request().url());

                if (!asset) {
                    unexpected.push(route.request().url());
                    return route.abort();
                }

                return route.fulfill({
                    ...asset,
                    status: 200,
                    headers: {
                        'Content-Security-Policy': csp
                    }
                });
            });

            const page = await context.newPage();

            page.on('pageerror', error => {
                errors.push(error.message);
            });

            await page.goto(base);

            await page.getByRole('link', {
                name: 'Post-Quantum Lab'
            }).click();

            assert.equal(page.url(), base + 'pq.html');

            assert.equal(
                await page.locator('h1').textContent(),
                'Post-Quantum Lab'
            );

            await state(page, 'native-result', 'idle');

            const fixture = JSON.parse(
                await page.locator('#fixture').textContent()
            );

            assert.equal(fixture.publicKey.length, 1312 * 2);
            assert.equal(fixture.signature.length, 2420 * 2);

            for (const [scenario, expected] of [
                ['valid', 'valid'],
                ['data', 'rejected'],
                ['rehash', 'rejected'],
                ['signature', 'rejected'],
                ['key', 'rejected'],
                ['valid', 'valid']
            ]) {
                await page.selectOption('#mutation', scenario);
                await page.click('#verify');

                await state(
                    page,
                    'verify-result',
                    expected
                );

                const result = JSON.parse(
                    await page.locator(
                        '#verify-details'
                    ).textContent()
                );

                assert.equal(result.scenario, scenario);
                assert.equal(result.valid, expected === 'valid');

                console.log(
                    `PASS: ${name} ${scenario} → ${expected}`
                );
            }

            await page.click('#native');

            await page.waitForFunction(() =>
                !['idle', 'running'].includes(
                    document.getElementById(
                        'native-result'
                    ).dataset.state
                )
            );

            const nativeState = await page.locator(
                '#native-result'
            ).getAttribute('data-state');

            assert.ok([
                'interoperable',
                'unsupported'
            ].includes(nativeState));

            const report = JSON.parse(
                await page.locator(
                    '#native-details'
                ).textContent()
            );

            assert.equal(report.status, nativeState);
            assert.equal(report.signingEnabled, false);

            if (nativeState === 'interoperable') {
                assert.equal(report.checks.length, 9);
                assert.equal(report.deniedExports.length, 5);
                assert.equal(report.publicKeyBytes, 1312);
                assert.equal(report.signatureBytes, 2420);
            }

            console.log(
                `PASS: ${name} native capability: ${nativeState}`
            );

            await page.reload();

            await state(page, 'verify-result', 'idle');
            await state(page, 'native-result', 'idle');

            assert.equal(
                await page.locator('#native-details').textContent(),
                ''
            );

            // Force the unsupported capability branch.
            // Test harness only; never part of the shipped demo.
            await page.evaluate(() => {
                SubtleCrypto.prototype.generateKey = async () => {
                    throw new DOMException(
                        'Synthetic unsupported runtime',
                        'NotSupportedError'
                    );
                };
            });

            await page.click('#native');

            await state(
                page,
                'native-result',
                'unsupported'
            );

            await page.click('#verify');
            await state(page, 'verify-result', 'valid');

            console.log(
                `PASS: ${name} unsupported fallback is verification-only`
            );

            assert.deepEqual(
                await page.evaluate(() => ({
                    local: localStorage.length,
                    session: sessionStorage.length,
                    cookies: document.cookie
                })),
                { local: 0, session: 0, cookies: '' }
            );

            await page.getByRole('link', {
                name: 'Classical session signer'
            }).click();

            assert.equal(page.url(), base + 'index.html');

            assert.equal(
                await page.locator('#phase').textContent(),
                'none'
            );

            assert.deepEqual(unexpected, []);
            assert.deepEqual(errors, []);

            console.log(
                `PASS: ${name} navigation, reload and network isolation`
            );

            await context.close();
        } finally {
            await browser.close();
        }
    });
}
