import test from 'node:test';
import assert from 'node:assert/strict';

import {
    GASLESS_KEY_EIP_712_DOMAIN,
    GASLESS_KEY_ADD_TYPE,
    encodeGaslessSignedKeyRequestMetadata,
    decodeGaslessSignedKeyRequestMetadata,
    verifyKeyAdd
} from '@farcaster/core';

import { hexToBytes } from 'viem';

import {
    generatePrivateKey,
    privateKeyToAccount
} from 'viem/accounts';

import {
    buildKeyAddAuthorization
} from '../research/fip266/key-add.mjs';

import {
    buildAppKeyRequest,
    verifySyntheticAuthorization
} from '../research/fip266/platform-auth.mjs';

async function fixture() {
    const user = privateKeyToAccount(generatePrivateKey());
    const app = privateKeyToAccount(generatePrivateKey());

    const request = {
        fid: 424242,
        publicKey: 'ab'.repeat(32),
        nonce: 7,
        deadline: 1060,
        ttl: 60,
        nowFarcasterSeconds: 1000
    };

    const appFid = 424243;

    const custodySignature = hexToBytes(
        await user.signTypedData(
            buildKeyAddAuthorization(request)
        )
    );

    const appSignature = hexToBytes(
        await app.signTypedData(
            buildAppKeyRequest({
                appFid,
                publicKey: request.publicKey,
                deadline: 1060
            })
        )
    );

    const metadata = encodeGaslessSignedKeyRequestMetadata({
        requestFid: BigInt(appFid),
        requestSigner: app.address,
        signature: appSignature,
        deadline: 1060n
    });

    assert.ok(metadata.isOk());

    return {
        request,
        appFid,
        expectedUserCustody: user.address,
        expectedAppCustody: app.address,
        custodySignature,
        metadata: metadata.value,
        observedUserNonce: 6
    };
}

async function expect(v, expected) {
    const result = await verifySyntheticAuthorization(v);

    assert.equal(result.verified, expected);
    assert.equal(result.signingEnabled, false);
    assert.equal(result.networkAuthorizationEstablished, false);
    assert.equal(result.submissionEnabled, false);
    assert.ok(Object.isFrozen(result));
}

test('KeyAdd matches pinned SDK domain and schema', async () => {
    const v = await fixture();
    const p = buildKeyAddAuthorization(v.request);

    assert.deepEqual(
        p.domain,
        GASLESS_KEY_EIP_712_DOMAIN
    );

    assert.deepEqual(
        p.types.KeyAdd,
        GASLESS_KEY_ADD_TYPE
    );

    const verified = await verifyKeyAdd(
        {
            ...p.message,
            key: hexToBytes(p.message.key)
        },
        v.custodySignature,
        hexToBytes(v.expectedUserCustody)
    );

    assert.ok(verified.isOk());
    assert.equal(verified.value, true);
});

test('Both synthetic authorization signatures verified', async () => {
    await expect(await fixture(), true);
});

test('Metadata round-trip uses official SDK encoding', async () => {
    const v = await fixture();

    const decoded =
        decodeGaslessSignedKeyRequestMetadata(v.metadata);

    assert.ok(decoded.isOk());
    assert.equal(decoded.value.requestFid, 424243n);
    assert.equal(decoded.value.deadline, 1060n);

    const encoded =
        encodeGaslessSignedKeyRequestMetadata(decoded.value);

    assert.ok(encoded.isOk());
    assert.deepEqual(encoded.value, v.metadata);
});

for (const [name, mutate] of [
    ['user FID', v => v.request.fid++],
    ['session public key', v =>
        v.request.publicKey = 'cd'.repeat(32)],
    ['application FID', v => v.appFid++],
    ['TTL', v => v.request.ttl++],
    ['authorization deadline', v => v.request.deadline++],
    ['user custody identity', v =>
        v.expectedUserCustody = v.expectedAppCustody],
    ['app custody identity', v =>
        v.expectedAppCustody = v.expectedUserCustody],
    ['replayed nonce', v => v.observedUserNonce = 7],
    ['older nonce', v => v.observedUserNonce = 8],
    ['custody signature', v => v.custodySignature[0] ^= 1],
    ['truncated metadata', v =>
        v.metadata = v.metadata.slice(0, -1)],
    ['empty metadata', v => v.metadata = new Uint8Array()],
    ['malformed metadata', v => v.metadata.fill(0)],
    ['expired authorization', v =>
        v.request.nowFarcasterSeconds = 1061]
]) {
    test(`Reject ${name}`, async () => {
        const v = await fixture();
        mutate(v);
        await expect(v, false);
    });
}

test('Metadata signature substitution rejected', async () => {
    const v = await fixture();

    const decoded =
        decodeGaslessSignedKeyRequestMetadata(v.metadata);

    assert.ok(decoded.isOk());

    decoded.value.signature[0] ^= 1;

    const changed =
        encodeGaslessSignedKeyRequestMetadata(decoded.value);

    assert.ok(changed.isOk());

    v.metadata = changed.value;

    await expect(v, false);
});

test('Old experimental EIP-712 domain rejected', async () => {
    const v = await fixture();

    const account =
        privateKeyToAccount(generatePrivateKey());

    v.expectedUserCustody = account.address;

    const payload =
        structuredClone(buildKeyAddAuthorization(v.request));

    payload.domain.chainId = 11155420;

    v.custodySignature = hexToBytes(
        await account.signTypedData(payload)
    );

    await expect(v, false);
});

test('Verification snapshots isolate caller byte mutation', async () => {
    const v = await fixture();

    const pending = verifySyntheticAuthorization(v);

    v.custodySignature.fill(0);
    v.metadata.fill(0);

    await expect(await fixture(), true);

    assert.equal((await pending).verified, true);
});
