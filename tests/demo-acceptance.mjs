import test from 'node:test';
import assert from 'node:assert/strict';

import { readFile } from 'node:fs/promises';
import { createPublicKey, verify } from 'node:crypto';

import { chromium, firefox, webkit } from 'playwright';
import { Message, MessageType, FarcasterNetwork } from '@farcaster/core';
import { blake3 } from 'hash-wasm';

const origin = 'https://session-signer.test';

const assets = new Map(await Promise.all([
    ['/', 'index.html', 'text/html'],
    ['/app.js', 'app.js', 'text/javascript'],
    ['/style.css', 'style.css', 'text/css']
].map(async ([path, file, contentType]) => [
    origin + path,
    {
        contentType,
        body: await readFile(`dist-demo/${file}`)
    }
])));

async function expectText(page, id, expected) {
    await page.waitForFunction(
        ({ id, expected }) =>
            document.getElementById(id).textContent === expected,
        { id, expected }
    );
}

async function expectDisabled(page, id) {
    assert.equal(
        await page.locator(`#${id}`).isDisabled(),
        true
    );
}

async function generate(page, scenario = 'normal', lifetime = '60000') {
    await page.goto(`${origin}/`);
    await page.selectOption('#scenario', scenario);
    await page.selectOption('#lifetime', lifetime);
    await page.click('#generate');
    await expectText(page, 'phase', 'new');
    await expectDisabled(page, 'sign');
    await page.click('#register');
}

async function verifyWire(page) {
    const wire = Buffer.from(
        await page.locator('#wire').textContent(),
        'hex'
    );

    const message = Message.decode(wire);

    assert.equal(message.data.fid, 424242);
    assert.equal(message.data.type, MessageType.CAST_ADD);
    assert.equal(message.data.network, FarcasterNetwork.TESTNET);

    assert.equal(
        message.data.castAddBody.text,
        'Browser UI acceptance cast.'
    );

    assert.equal(
        Buffer.from(message.hash).toString('hex'),
        await blake3(message.dataBytes, 160)
    );

    const key = createPublicKey({
        key: Buffer.concat([
            Buffer.from('302a300506032b6570032100', 'hex'),
            Buffer.from(message.signer)
        ]),
        format: 'der',
        type: 'spki'
    });

    assert.equal(
        verify(null, message.hash, key, message.signature),
        true
    );

    return Buffer.from(message.signer).toString('hex');
}

for (const [name, engine] of Object.entries({
    chromium, firefox, webkit
})) {
    test(`${name}: static reviewer lifecycle`, {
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
                        'Content-Security-Policy':
                            "default-src 'none'; script-src 'self'; " +
                            "style-src 'self'; connect-src 'none'; " +
                            "base-uri 'none'; object-src 'none'; " +
                            "frame-ancestors 'none'; form-action 'none'"
                    }
                });
            });

            const page = await context.newPage();

            page.on('pageerror', error => {
                errors.push(error.message);
            });

            // Normal authorization and genuine signing.
            await generate(page);
            await expectText(page, 'phase', 'active');

            await page.fill('#cast', 'Initial review');
            await page.click('#prepare');

            // Editing invalidates the earlier prepared approval.
            await page.fill('#cast', 'Browser UI acceptance cast.');
            await expectDisabled(page, 'sign');

            await page.click('#prepare');
            await page.click('#sign');

            await expectText(
                page,
                'verification',
                'PASS — local protocol validation'
            );

            const signer = await verifyWire(page);

            const binding = JSON.parse(
                await page.locator('#binding').textContent()
            );

            assert.equal(signer, binding.publicKey);
            await expectDisabled(page, 'sign');

            await page.click('#close');

            await expectText(page, 'phase', 'closed');
            await expectText(page, 'disposition', 'mock-revoked');
            await expectText(page, 'retention', 'disposed');

            console.log(`PASS: ${name} complete reviewer lifecycle`);

            // Registration was applied but receipt was lost.
            await generate(page, 'registration');
            await expectText(page, 'phase', 'closing');
            await expectText(page, 'registration', 'unknown');
            await expectDisabled(page, 'sign');

            await page.click('#close');
            await expectText(page, 'phase', 'closed');
            await expectText(page, 'disposition', 'mock-revoked');

            console.log(`PASS: ${name} ambiguous registration`);

            // Revocation was applied but receipt was lost.
            await generate(page, 'revocation');
            await expectText(page, 'phase', 'active');

            await page.click('#close');

            await expectText(page, 'revocation', 'unknown');
            await expectDisabled(page, 'sign');

            await page.click('#close');

            await expectText(page, 'phase', 'closed');
            await expectText(page, 'disposition', 'mock-revoked');

            console.log(`PASS: ${name} ambiguous revocation`);

            // Ordinary expiration preserves revocation capability.
            await generate(page, 'normal', '5000');
            await expectText(page, 'phase', 'active');

            await expectText(page, 'phase', 'closing');
            await expectText(page, 'retention', 'retained');
            await expectDisabled(page, 'sign');

            await page.click('#close');

            await expectText(page, 'phase', 'closed');
            await expectText(page, 'disposition', 'mock-revoked');

            console.log(`PASS: ${name} expiration and revocation`);

            // Reload starts without a local key or authorization.
            await page.reload();
            await expectText(page, 'phase', 'none');
            await expectDisabled(page, 'sign');

            await page.click('#generate');
            await expectText(page, 'phase', 'new');

            const nextBinding = JSON.parse(
                await page.locator('#binding').textContent()
            );

            assert.notEqual(nextBinding.publicKey, signer);

            assert.deepEqual(
                await page.evaluate(() => ({
                    local: localStorage.length,
                    session: sessionStorage.length,
                    cookies: document.cookie
                })),
                { local: 0, session: 0, cookies: '' }
            );

            await page.click('#close');

            await expectText(page, 'phase', 'closed');

            assert.deepEqual(unexpected, []);
            assert.deepEqual(errors, []);

            console.log(`PASS: ${name} reload and network isolation`);

            await context.close();
        } finally {
            await browser.close();
        }
    });
}
