import { probeNativeMldsa44 } from '../research/fip285/native-probe.mjs';
import raw from './fixtures/fip285-mldsa44.json';

import {
    messageId,
    signingInput,
    keyId,
    verifySignature,
    verifyDraftMessage
} from '../research/fip285/contract.mjs';

function decode(hex) {
    if (!/^(?:[a-f0-9]{2})+$/.test(hex)) {
        throw new Error('Malformed fixture encoding');
    }

    return Uint8Array.from(
        hex.match(/../g),
        value => parseInt(value, 16)
    );
}

function equal(a, b) {
    return a.length === b.length &&
        a.every((value, i) => value === b[i]);
}

function check(condition, reason) {
    if (!condition) throw new Error(reason);
}

function vector() {
    return {
        draftKeyType: raw.draftKeyType,
        dataBytes: decode(raw.dataBytes),
        hash: decode(raw.hash),
        signer: decode(raw.signer),
        publicKey: decode(raw.publicKey),
        signature: decode(raw.signature)
    };
}

async function run() {
    const passed = [];

    async function test(name, fn) {
        await fn();
        passed.push(name);
    }

    await test('secure browser context', () => {
        check(isSecureContext, 'Insecure context');
        check(crypto.subtle, 'Web Crypto unavailable');
    });

    await test('OpenSSL-generated ML-DSA-44 signature', async () => {
        check(
            await verifyDraftMessage(vector()),
            'Valid fixture rejected'
        );
    });

    await test('BLAKE3 message identifier', () => {
        const v = vector();

        check(
            equal(messageId(v.dataBytes), v.hash),
            'Message ID mismatch'
        );
    });

    await test('domain-separated signing input', async () => {
        check(
            equal(
                await signingInput(vector().dataBytes),
                decode(raw.signingInput)
            ),
            'Signing input mismatch'
        );
    });

    await test('SHA-256 signer identifier', async () => {
        const v = vector();

        check(
            equal(
                await keyId(v.publicKey, v.draftKeyType),
                v.signer
            ),
            'Signer ID mismatch'
        );
    });

    for (const field of [
        'dataBytes',
        'hash',
        'signer',
        'publicKey',
        'signature'
    ]) {
        await test(`tampered ${field} rejected`, async () => {
            const v = vector();
            v[field][0] ^= 1;

            check(
                !(await verifyDraftMessage(v)),
                `Tampered ${field} accepted`
            );
        });
    }

    for (const field of [
        'hash',
        'signer',
        'publicKey',
        'signature'
    ]) {
        await test(`truncated ${field} rejected`, async () => {
            const v = vector();
            v[field] = v[field].slice(1);

            check(
                !(await verifyDraftMessage(v)),
                `Truncated ${field} accepted`
            );
        });
    }

    await test('modified data with recomputed hash rejected', async () => {
        const v = vector();

        v.dataBytes[v.dataBytes.length - 1] ^= 1;
        v.hash = messageId(v.dataBytes);

        check(
            !(await verifyDraftMessage(v)),
            'Modified message accepted'
        );
    });

    await test('substituted key with recomputed key ID rejected', async () => {
        const v = vector();

        v.publicKey[0] ^= 1;
        v.signer = await keyId(
            v.publicKey,
            v.draftKeyType
        );

        check(
            !(await verifyDraftMessage(v)),
            'Substituted key accepted'
        );
    });

    await test('incorrect signing domain rejected', async () => {
        const v = vector();
        const input = await signingInput(v.dataBytes);

        input[0] ^= 1;

        check(
            !verifySignature(
                v.publicKey,
                input,
                v.signature
            ),
            'Wrong domain accepted'
        );
    });

    await test('legacy Ed25519 signing input rejected', () => {
        const v = vector();

        check(
            !verifySignature(
                v.publicKey,
                v.hash,
                v.signature
            ),
            'Legacy signing input accepted'
        );
    });

    await test('unknown draft key type rejected', async () => {
        const v = vector();
        v.draftKeyType = 3;

        check(
            !(await verifyDraftMessage(v)),
            'Unknown key type accepted'
        );
    });

    await test('missing public key rejected', async () => {
        const v = vector();
        delete v.publicKey;

        check(
            !(await verifyDraftMessage(v)),
            'Missing public key accepted'
        );
    });

    await test('asynchronous input mutation isolated', async () => {
        const v = vector();

        const pending = verifyDraftMessage(v);

        v.dataBytes.fill(0);
        v.hash.fill(0);
        v.signer.fill(0);
        v.publicKey.fill(0);
        v.signature.fill(0);

        check(
            await pending,
            'Caller mutated verification snapshot'
        );
    });

    // Timing is observational, not a release threshold.
    const v = vector();

    for (let i = 0; i < 5; i++) {
        check(
            await verifyDraftMessage(v),
            'Warmup verification failed'
        );
    }

    const samples = [];

    for (let i = 0; i < 30; i++) {
        const start = performance.now();

        check(
            await verifyDraftMessage(v),
            'Timed verification failed'
        );

        samples.push(performance.now() - start);
    }

    samples.sort((a, b) => a - b);

    return {
        passed,
        metrics: {
            samples: samples.length,
            minMs: samples[0],
            medianMs: (samples[14] + samples[15]) / 2,
            p95Ms: samples[Math.ceil(samples.length * 0.95) - 1],
            maxMs: samples[samples.length - 1],
            publicKeyBytes: v.publicKey.length,
            signatureBytes: v.signature.length,
            signerIdBytes: v.signer.length,
            messageIdBytes: v.hash.length
        }
    };
}

// Test-only verification API.
// No key generation, signing or network submission.
globalThis.runFip285Verification = run;

globalThis.runNativeMldsa44Probe = () =>
    probeNativeMldsa44(raw);
