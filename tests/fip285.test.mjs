import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { MessageData, MessageType } from '@farcaster/core';

import {
    messageId,
    signingInput,
    keyId,
    verifySignature,
    verifyDraftMessage
} from '../research/fip285/contract.mjs';

const raw = JSON.parse(readFileSync(
    new URL(
        './fixtures/fip285-mldsa44.json',
        import.meta.url
    ),
    'utf8'
));

function decode(hex) {
    assert.match(hex, /^(?:[a-f0-9]{2})+$/);
    return Uint8Array.from(Buffer.from(hex, 'hex'));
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

test('FIP-285 synthetic protobuf CAST_ADD', () => {
    const data = MessageData.decode(vector().dataBytes);

    assert.equal(data.type, MessageType.CAST_ADD);
    assert.equal(data.fid, 424242);
});

test('FIP-285 message identifier matches OpenSSL fixture', () => {
    const v = vector();

    assert.deepEqual(messageId(v.dataBytes), v.hash);
    assert.equal(v.hash.length, 20);
});

test('FIP-285 domain-separated signing input', async () => {
    const input = await signingInput(vector().dataBytes);

    assert.deepEqual(input, decode(raw.signingInput));
    assert.equal(input.length, 52);
});

test('FIP-285 key ID matches independent Node derivation', async () => {
    const v = vector();

    assert.deepEqual(
        await keyId(v.publicKey, v.draftKeyType),
        v.signer
    );

    assert.equal(v.signer.length, 32);
});

test('OpenSSL signature verified by independent JS implementation', async () => {
    const v = vector();

    assert.equal(v.publicKey.length, 1312);
    assert.equal(v.signature.length, 2420);

    assert.equal(await verifyDraftMessage(v), true);
});

test('Key type changes key identity', async () => {
    const v = vector();

    assert.notDeepEqual(
        await keyId(v.publicKey, 1),
        v.signer
    );
});

test('Wrong signing domain rejected', async () => {
    const v = vector();

    const input = await signingInput(v.dataBytes);
    input[0] ^= 1;

    assert.equal(
        verifySignature(v.publicKey, input, v.signature),
        false
    );
});

test('Legacy BLAKE3 signing input rejected', () => {
    const v = vector();

    assert.equal(
        verifySignature(v.publicKey, v.hash, v.signature),
        false
    );
});

test('Modified data with recomputed hash still rejected', async () => {
    const v = vector();

    v.dataBytes[v.dataBytes.length - 1] ^= 1;
    v.hash = messageId(v.dataBytes);

    assert.equal(await verifyDraftMessage(v), false);
});

for (const field of [
    'dataBytes',
    'hash',
    'signer',
    'publicKey',
    'signature'
]) {
    test(`Tampered ${field} rejected`, async () => {
        const v = vector();
        v[field][0] ^= 1;

        assert.equal(await verifyDraftMessage(v), false);
    });
}

for (const field of [
    'hash',
    'signer',
    'publicKey',
    'signature'
]) {
    test(`Truncated ${field} rejected`, async () => {
        const v = vector();
        v[field] = v[field].slice(1);

        assert.equal(await verifyDraftMessage(v), false);
    });
}

test('Unknown draft key type rejected', async () => {
    const v = vector();
    v.draftKeyType = 3;

    assert.equal(await verifyDraftMessage(v), false);
});

test('Missing key lookup result rejected', async () => {
    const v = vector();
    delete v.publicKey;

    assert.equal(await verifyDraftMessage(v), false);
});

function bufferVector() {
    const v = vector();

    for (const field of [
        'dataBytes',
        'hash',
        'signer',
        'publicKey',
        'signature'
    ]) {
        v[field] = Buffer.from(v[field]);
    }

    return v;
}

test('Mutable Node Buffers cannot alter verification snapshot', async () => {
    const v = bufferVector();

    const pending = verifyDraftMessage(v);

    for (const field of [
        'dataBytes',
        'hash',
        'signer',
        'publicKey',
        'signature'
    ]) {
        v[field].fill(0);
    }

    assert.equal(await pending, true);
});

test('Unsigned data cannot be substituted after hash validation', async () => {
    const v = bufferVector();

    const index = v.dataBytes.length - 1;

    v.dataBytes[index] ^= 1;

    // Hash corresponds to modified, unsigned message data.
    v.hash = Buffer.from(messageId(v.dataBytes));

    const pending = verifyDraftMessage(v);

    // Restore signed data after the initial synchronous hash check.
    v.dataBytes[index] ^= 1;

    assert.equal(await pending, false);
});

test('Public key cannot be substituted after key ID derivation', async () => {
    const v = bufferVector();

    v.publicKey[0] ^= 1;

    // Signer identifier corresponds to the wrong public key.
    v.signer = Buffer.from(
        await keyId(v.publicKey, v.draftKeyType)
    );

    const pending = verifyDraftMessage(v);

    // Restore the actual signing key during asynchronous verification.
    v.publicKey[0] ^= 1;

    assert.equal(await pending, false);
});
