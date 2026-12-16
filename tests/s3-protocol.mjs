import test from 'node:test';
import assert from 'node:assert/strict';

import {
    createPublicKey,
    verify,
    generateKeyPairSync
} from 'node:crypto';

import {
    Message,
    MessageData,
    MessageType,
    HashScheme,
    SignatureScheme,
    FarcasterNetwork,
    validations
} from '@farcaster/core';

import { blake3 } from 'hash-wasm';
import { build } from 'esbuild';
import { chromium, firefox, webkit } from 'playwright';

import { createSessionKey } from '../src/session-key.mjs';

import {
    createSignedCast,
    validateReferenceCast
} from '../src/farcaster-message.mjs';

import {
    fixture,
    generateFixture
} from './s3-fixture.mjs';

const bytes = value => Buffer.from(value);

function cloneMessage(message) {
    return Message.decode(
        Message.encode(message).finish()
    );
}

function flip(array) {
    array[0] ^= 1;
}

function opensslVerify(message) {
    const key = createPublicKey({
        key: Buffer.concat([
            Buffer.from('302a300506032b6570032100', 'hex'),
            bytes(message.signer)
        ]),
        format: 'der',
        type: 'spki'
    });

    return verify(
        null,
        bytes(message.hash),
        key,
        bytes(message.signature)
    );
}

async function checkEnvelope(result) {
    const wire = Uint8Array.from(result.envelope);
    const message = Message.decode(wire);

    assert.equal(message.data.type, MessageType.CAST_ADD);
    assert.equal(message.data.fid, fixture.fid);
    assert.equal(message.data.network, fixture.network);
    assert.equal(message.data.timestamp, fixture.timestamp);
    assert.equal(message.data.castAddBody.text, fixture.text);

    assert.equal(message.hashScheme, HashScheme.BLAKE3);
    assert.equal(message.signatureScheme, SignatureScheme.ED25519);

    assert.equal(message.hash.length, 20);
    assert.equal(message.signature.length, 64);
    assert.equal(message.signer.length, 32);

    assert.deepEqual(
        bytes(message.signer),
        bytes(result.publicKey)
    );

    const decodedData = MessageData.decode(message.dataBytes);

    assert.deepEqual(decodedData, message.data);

    assert.deepEqual(
        bytes(MessageData.encode(decodedData).finish()),
        bytes(message.dataBytes)
    );

    assert.deepEqual(
        bytes(Message.encode(message).finish()),
        bytes(wire)
    );

    // Independent WASM BLAKE3 implementation.
    assert.equal(
        bytes(message.hash).toString('hex'),
        await blake3(message.dataBytes, 160)
    );

    // Independent Node/OpenSSL Ed25519 verification.
    assert.equal(opensslVerify(message), true);

    // Official Farcaster validator.
    assert.ok(
        (await validations.validateMessage(message)).isOk()
    );

    assert.equal(
        await validateReferenceCast(message),
        true
    );

    return message;
}

async function checkAdversarial(message, label) {
    const replacement = generateKeyPairSync('ed25519')
        .publicKey.export({
            type: 'spki',
            format: 'der'
        }).subarray(-32);

    const mutations = {
        'tampered dataBytes': m => flip(m.dataBytes),
        'tampered hash': m => flip(m.hash),
        'tampered signature': m => flip(m.signature),
        'substituted signer': m => {
            m.signer = Uint8Array.from(replacement);
        },
        'inconsistent decoded data': m => {
            m.data.castAddBody.text = 'Different unsigned text';
        },
        'inconsistent FID': m => {
            m.data.fid++;
        },
        'missing serialized data': m => {
            m.dataBytes = undefined;
        },
        'invalid hash scheme': m => {
            m.hashScheme = 0;
        },
        'invalid signature scheme': m => {
            m.signatureScheme = 0;
        }
    };

    for (const [name, mutate] of Object.entries(mutations)) {
        const changed = cloneMessage(message);
        mutate(changed);

        await assert.rejects(
            () => validateReferenceCast(changed),
            undefined,
            `${label}: ${name} was accepted`
        );

        console.log(`PASS: ${label} rejected ${name}`);
    }

    // Confirm why checking both representations is necessary:
    // signature remains valid even when unsigned data is changed.
    const inconsistent = cloneMessage(message);
    inconsistent.data.castAddBody.text = 'Unsigned replacement';

    assert.equal(opensslVerify(inconsistent), true);

    await assert.rejects(
        () => validateReferenceCast(inconsistent),
        /Inconsistent data and dataBytes/
    );
}

test('Independent BLAKE3 known-answer vector', async () => {
    assert.equal(
        await blake3(new Uint8Array(), 160),
        'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9'
    );
});

test('Node protocol interoperability', async () => {
    const message = await checkEnvelope(
        await generateFixture()
    );

    await checkAdversarial(message, 'Node');
});

test('Closed session cannot construct a cast', async () => {
    const key = await createSessionKey({
        lifetimeMs: 30000
    });

    await key.dispose();

    await assert.rejects(
        () => createSignedCast(key, fixture)
    );
});

test('S3 refuses mainnet construction', async () => {
    const key = await createSessionKey({
        lifetimeMs: 30000
    });

    try {
        await assert.rejects(
            () => createSignedCast(key, {
                ...fixture,
                network: FarcasterNetwork.MAINNET
            }),
            /synthetic testnet/
        );
    } finally {
        await key.dispose();
    }
});

test('Invalid cast body rejected', async () => {
    const key = await createSessionKey({
        lifetimeMs: 30000
    });

    try {
        await assert.rejects(
            () => createSignedCast(key, {
                ...fixture,
                text: 'x'.repeat(321)
            })
        );
    } finally {
        await key.dispose();
    }
});

test('Browser-generated protocol envelopes', {
    timeout: 180000
}, async t => {
    const output = await build({
        entryPoints: ['tests/s3-browser-entry.mjs'],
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
                                    "base-uri 'none'; " +
                                    "object-src 'none'; " +
                                    "frame-ancestors 'none'"
                            },
                            body: '<!doctype html>' +
                                '<script type="module" ' +
                                'src="/fixture.js"></script>'
                        });
                    }

                    if (url === `${origin}/fixture.js`) {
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
                    () => typeof globalThis.generateS3Fixture === 'function'
                );

                const result = await page.evaluate(
                    () => globalThis.generateS3Fixture()
                );

                const message = await checkEnvelope(result);

                await checkAdversarial(message, name);

                assert.deepEqual(unexpected, []);
                assert.deepEqual(errors, []);

                await page.reload();

                await page.waitForFunction(
                    () => typeof globalThis.generateS3Fixture === 'function'
                );

                const next = await page.evaluate(
                    () => globalThis.generateS3Fixture()
                );

                await checkEnvelope(next);

                assert.notDeepEqual(
                    result.publicKey,
                    next.publicKey
                );

                assert.deepEqual(unexpected, []);
                assert.deepEqual(errors, []);

                console.log(
                    `PASS: ${name} genuine protobuf envelope`
                );

                console.log(
                    `PASS: ${name} independent BLAKE3 and OpenSSL verification`
                );

                console.log(
                    `PASS: ${name} reload key isolation`
                );

                console.log(
                    `PASS: ${name} no unexpected requests`
                );

                await context.close();
            } finally {
                await browser.close();
            }
        });
    }
});
