import test from 'node:test';
import assert from 'node:assert/strict';

import {
    concatHex,
    encodeAbiParameters,
    hashTypedData,
    keccak256,
    recoverTypedDataAddress,
    toHex
} from 'viem';

import {
    generatePrivateKey,
    privateKeyToAccount
} from 'viem/accounts';

import {
    buildKeyAddAuthorization,
    keyAddAuthorizationHash
} from '../research/fip266/key-add.mjs';

import {
    createSessionKey
} from '../src/session-key.mjs';

function request() {
    return {
        fid: 424242,
        publicKey: 'ab'.repeat(32),
        nonce: 7,
        deadline: 100000060,
        ttl: 60,
        nowFarcasterSeconds: 100000000
    };
}

const hashText = text => keccak256(toHex(text));

function encode(types, values) {
    return encodeAbiParameters(
        types.map(type => ({ type })),
        values
    );
}

// Independent EIP-712 struct encoding, without calling
// hashTypedData or reusing the builder's type definitions.
function independentHash(payload) {
    const m = payload.message;

    const domain = keccak256(encode(
        ['bytes32', 'bytes32', 'bytes32', 'uint256'],
        [
            hashText(
                'EIP712Domain(string name,string version,uint256 chainId)'
            ),
            hashText('Farcaster KeyAdd'),
            hashText('1'),
            BigInt(payload.domain.chainId)
        ]
    ));

    const scopesHash = keccak256(concatHex(
        m.scopes.map(scope =>
            encode(['uint32'], [scope])
        )
    ));

    const struct = keccak256(encode(
        [
            'bytes32',
            'uint256',
            'bytes32',
            'uint32',
            'bytes32',
            'uint32',
            'uint32',
            'uint256'
        ],
        [
            hashText(
                'KeyAdd(uint256 fid,bytes key,uint32 keyType,uint32[] scopes,uint32 ttl,uint32 nonce,uint256 deadline)'
            ),
            m.fid,
            keccak256(m.key),
            m.keyType,
            scopesHash,
            m.ttl,
            m.nonce,
            m.deadline
        ]
    ));

    return keccak256(concatHex([
        '0x1901',
        domain,
        struct
    ]));
}

test('FIP-266 KeyAdd matches independent EIP-712 encoding', () => {
    const payload = buildKeyAddAuthorization(request());

    assert.equal(
        hashTypedData(payload),
        independentHash(payload)
    );

    assert.equal(
        keyAddAuthorizationHash(request()),
        independentHash(payload)
    );
});

test('Authorization uses explicit CAST_ADD and bounded TTL', () => {
    const payload = buildKeyAddAuthorization(request());

    assert.deepEqual(payload.message.scopes, [1]);
    assert.equal(payload.message.keyType, 1);
    assert.equal(payload.message.ttl, 60);
    assert.equal(payload.domain.chainId, 11155420);
});

test('Authorization payload is immutable', () => {
    const input = request();
    const payload = buildKeyAddAuthorization(input);

    input.publicKey = 'cd'.repeat(32);

    assert.equal(payload.message.key, `0x${'ab'.repeat(32)}`);

    assert.throws(() => {
        payload.message.ttl = 0;
    });

    assert.throws(() => {
        payload.message.scopes.push(2);
    });

    assert.throws(() => {
        payload.types.KeyAdd[0].type = 'bytes';
    });
});

test('Real ephemeral browser-style key binds to authorization', async () => {
    const session = await createSessionKey({
        lifetimeMs: 30000
    });

    try {
        // Derive from the actual session public key, not a fixture.
        const key = typeof session.getPublicKey === 'function'
            ? session.getPublicKey()
            : session.publicKey;

        assert.ok(key instanceof Uint8Array);
        assert.equal(key.length, 32);

        const payload = buildKeyAddAuthorization({
            ...request(),
            publicKey: Buffer.from(key).toString('hex')
        });

        assert.equal(
            payload.message.key,
            `0x${Buffer.from(key).toString('hex')}`
        );
    } finally {
        session.dispose();
    }
});

test('Synthetic EOA custody signature recovers expected address', async () => {
    // Disposable test account. Never printed or persisted.
    const custody = privateKeyToAccount(generatePrivateKey());

    const payload = buildKeyAddAuthorization(request());

    const signature = await custody.signTypedData(payload);

    assert.equal(
        await recoverTypedDataAddress({
            ...payload,
            signature
        }),
        custody.address
    );

    const mutations = [
        ['fid', 424243n],
        ['key', `0x${'cd'.repeat(32)}`],
        ['keyType', 2],
        ['scopes', [1, 2]],
        ['ttl', 61],
        ['nonce', 8],
        ['deadline', 100000061n]
    ];

    for (const [field, value] of mutations) {
        const changed = structuredClone(payload);

        changed.message[field] = value;

        assert.notEqual(
            hashTypedData(changed),
            hashTypedData(payload)
        );

        assert.notEqual(
            await recoverTypedDataAddress({
                ...changed,
                signature
            }),
            custody.address,
            `Mutated ${field} recovered authorized custody`
        );

        console.log(`PASS: custody signature binds ${field}`);
    }

    const wrongDomain = structuredClone(payload);
    wrongDomain.domain.chainId = 10;

    assert.notEqual(
        await recoverTypedDataAddress({
            ...wrongDomain,
            signature
        }),
        custody.address
    );

    console.log('PASS: custody signature binds chain domain');
});

for (const [name, changes] of [
    ['zero FID', { fid: 0 }],
    ['unsafe FID', { fid: Number.MAX_SAFE_INTEGER + 1 }],
    ['malformed public key', { publicKey: 'ab' }],
    ['invalid key encoding', { publicKey: 'zz'.repeat(32) }],
    ['zero nonce', { nonce: 0 }],
    ['nonce overflow', { nonce: 0x100000000 }],
    ['expired deadline', { deadline: 99999999 }],
    ['deadline equality', { deadline: 100000000 }],
    ['deadline overflow', { deadline: 0x100000000 }],
    ['unbounded TTL', { ttl: 0 }],
    ['excessive research TTL', { ttl: 301 }],
    ['fractional TTL', { ttl: 1.5 }],
    ['scope injection', { scopes: [1, 2] }],
    ['network injection', { chainId: 10 }],
    ['key type injection', { keyType: 2 }]
]) {
    test(`Reject ${name}`, () => {
        assert.throws(() =>
            buildKeyAddAuthorization({
                ...request(),
                ...changes
            })
        );
    });
}
