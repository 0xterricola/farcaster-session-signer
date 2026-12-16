import test from 'node:test';
import assert from 'node:assert/strict';

import {
    Message,
    FarcasterNetwork,
    MessageType
} from '@farcaster/core';

import {
    createAuthorizedSession
} from '../src/authorized-session.mjs';

import {
    createMockAuthorizationAdapter
} from '../src/mock-authorization.mjs';

import {
    validateReferenceCast
} from '../src/farcaster-message.mjs';

const cast = Object.freeze({
    text: 'Authorized offline session cast.',
    timestamp: 100000000
});

const sleep = ms => new Promise(
    resolve => setTimeout(resolve, ms)
);

async function session(overrides = {}) {
    return createAuthorizedSession({
        fid: 424242,
        signingLifetimeMs: 2000,
        revocationWindowMs: 1000,
        adapter: createMockAuthorizationAdapter(),
        ...overrides
    });
}

async function register(s) {
    return s.register(s.getRegistrationIntent());
}

test('Registration approval and authorized CAST_ADD', async () => {
    const s = await session();

    try {
        assert.equal(s.getStatus().phase, 'new');

        assert.throws(
            () => s.prepareCast(cast),
            /Authorized signing unavailable/
        );

        await assert.rejects(
            () => s.register({
                ...s.getRegistrationIntent()
            }),
            /Exact registration intent/
        );

        const active = await register(s);

        assert.equal(active.phase, 'active');
        assert.equal(active.ordinarySigningEnabled, true);

        const intent = s.prepareCast(cast);

        assert.ok(Object.isFrozen(intent));

        await assert.rejects(
            () => s.signCast({ ...intent }),
            /Exact prepared cast/
        );

        const envelope = await s.signCast(intent);
        const message = Message.decode(envelope);

        assert.equal(message.data.fid, 424242);

        assert.equal(
            message.data.network,
            FarcasterNetwork.TESTNET
        );

        assert.equal(
            message.data.type,
            MessageType.CAST_ADD
        );

        assert.equal(
            message.data.castAddBody.text,
            cast.text
        );

        assert.equal(
            await validateReferenceCast(message),
            true
        );

        await assert.rejects(
            () => s.signCast(intent),
            /Exact prepared cast/
        );

        const closed = await s.close();

        assert.equal(closed.phase, 'closed');
        assert.equal(closed.keyRetained, false);
        assert.equal(closed.revocation, 'confirmed');

        assert.equal(
            closed.networkDisposition,
            'mock-revoked'
        );

        assert.equal(
            (await s.close()).phase,
            'closed'
        );
    } finally {
        await s.close();
    }
});

test('Registration rejection destroys local key', async () => {
    const base = createMockAuthorizationAdapter();

    const s = await session({
        adapter: {
            ...base,

            async register(binding) {
                return {
                    mode: 'mock',
                    status: 'rejected',
                    binding
                };
            }
        }
    });

    const status = await register(s);

    assert.equal(status.phase, 'closed');
    assert.equal(status.keyRetained, false);
    assert.equal(status.registration, 'absent');
});

test('Applied but interrupted registration reconciled', async () => {
    const base = createMockAuthorizationAdapter();

    let attempts = 0;

    const s = await session({
        adapter: {
            ...base,

            async register(binding) {
                attempts++;
                await base.register(binding);
                throw new Error('Simulated lost response');
            }
        }
    });

    const status = await register(s);

    assert.equal(status.registration, 'unknown');
    assert.equal(status.ordinarySigningEnabled, false);

    assert.throws(() => s.prepareCast(cast));

    const closed = await s.close();

    assert.equal(closed.revocation, 'confirmed');
    assert.equal(closed.phase, 'closed');
    assert.equal(attempts, 1);
});

test('Interrupted unapplied registration resolves absent', async () => {
    const base = createMockAuthorizationAdapter();

    const s = await session({
        adapter: {
            ...base,

            async register() {
                throw new Error('Simulated interruption');
            }
        }
    });

    assert.equal(
        (await register(s)).registration,
        'unknown'
    );

    const closed = await s.close();

    assert.equal(closed.registration, 'absent');
    assert.equal(closed.keyRetained, false);

    assert.equal(
        closed.networkDisposition,
        'no-registration'
    );
});

test('Mismatched registration receipt fails closed', async () => {
    const base = createMockAuthorizationAdapter();

    const s = await session({
        adapter: {
            ...base,

            async register(binding) {
                await base.register(binding);

                return {
                    mode: 'mock',
                    status: 'confirmed',
                    binding: {
                        ...binding,
                        fid: binding.fid + 1
                    }
                };
            }
        }
    });

    const status = await register(s);

    assert.equal(status.registration, 'unknown');
    assert.equal(status.ordinarySigningEnabled, false);

    assert.equal(
        (await s.close()).revocation,
        'confirmed'
    );
});

test('Ordinary expiry retains bounded revocation capability', async () => {
    const s = await session({
        signingLifetimeMs: 100,
        revocationWindowMs: 1000
    });

    try {
        await register(s);

        const intent = s.prepareCast(cast);

        await sleep(150);

        const expired = s.getStatus();

        assert.equal(expired.phase, 'closing');
        assert.equal(expired.keyRetained, true);
        assert.equal(expired.ordinarySigningEnabled, false);

        await assert.rejects(
            () => s.signCast(intent),
            /Authorized signing unavailable/
        );

        const closed = await s.close();

        assert.equal(closed.revocation, 'confirmed');
        assert.equal(closed.keyRetained, false);
    } finally {
        await s.close();
    }
});

test('Hard expiry cannot claim network revocation', async () => {
    const s = await session({
        signingLifetimeMs: 100,
        revocationWindowMs: 100
    });

    await register(s);
    await sleep(250);

    const expired = s.getStatus();

    assert.equal(expired.phase, 'closed');
    assert.equal(expired.keyRetained, false);

    assert.equal(
        expired.networkDisposition,
        'unresolved-at-disposal'
    );

    assert.notEqual(expired.revocation, 'confirmed');

    assert.equal(
        (await s.close()).networkDisposition,
        'unresolved-at-disposal'
    );
});

test('Ambiguous applied revocation reconciled without retry', async () => {
    const base = createMockAuthorizationAdapter();

    let revokeCalls = 0;

    const s = await session({
        adapter: {
            ...base,

            async revoke(binding, proof) {
                revokeCalls++;

                await base.revoke(binding, proof);

                throw new Error('Lost mock revocation receipt');
            }
        }
    });

    await register(s);

    const pending = await s.close();

    assert.equal(pending.revocation, 'unknown');
    assert.equal(pending.ordinarySigningEnabled, false);
    assert.equal(pending.keyRetained, true);

    const closed = await s.close();

    assert.equal(closed.revocation, 'confirmed');
    assert.equal(revokeCalls, 1);
});

test('Unapplied revocation requires explicit retry', async () => {
    const base = createMockAuthorizationAdapter();

    let revokeCalls = 0;

    const s = await session({
        adapter: {
            ...base,

            async revoke(binding, proof) {
                revokeCalls++;

                if (revokeCalls === 1) {
                    throw new Error('Unapplied mock operation');
                }

                return base.revoke(binding, proof);
            }
        }
    });

    await register(s);

    assert.equal(
        (await s.close()).revocation,
        'unknown'
    );

    assert.equal(
        (await s.close()).revocation,
        'not-started'
    );

    assert.equal(revokeCalls, 1);

    assert.equal(
        (await s.close()).revocation,
        'confirmed'
    );

    assert.equal(revokeCalls, 2);
});

test('Close during registration permanently disables signing', async () => {
    const base = createMockAuthorizationAdapter();

    let release;

    const gate = new Promise(
        resolve => { release = resolve; }
    );

    const s = await session({
        adapter: {
            ...base,

            async register(binding) {
                await gate;
                return base.register(binding);
            }
        }
    });

    const pending = register(s);

    const closing = await s.close();

    assert.equal(closing.phase, 'closing');

    release();

    const completed = await pending;

    assert.equal(completed.registration, 'confirmed');
    assert.equal(completed.ordinarySigningEnabled, false);

    assert.throws(() => s.prepareCast(cast));

    assert.equal(
        (await s.close()).revocation,
        'confirmed'
    );
});

test('Close suppresses in-flight ordinary signing', async () => {
    const s = await session();

    await register(s);

    const intent = s.prepareCast(cast);

    const pending = s.signCast(intent);
    const rejected = assert.rejects(pending);

    await s.close();
    await rejected;

    assert.equal(
        (await s.close()).revocation,
        'confirmed'
    );
});

test('Prepared intents cannot cross sessions', async () => {
    const a = await session();
    const b = await session();

    try {
        await register(a);
        await register(b);

        const intent = a.prepareCast(cast);

        await assert.rejects(
            () => b.signCast(intent),
            /Exact prepared cast/
        );

        assert.notEqual(
            a.getRegistrationIntent().publicKey,
            b.getRegistrationIntent().publicKey
        );
    } finally {
        await a.close();
        await b.close();
    }
});

test('No raw key or digest signing interface', async () => {
    const s = await session();

    assert.deepEqual(
        Object.keys(s).sort(),
        [
            'close',
            'getRegistrationIntent',
            'getStatus',
            'prepareCast',
            'register',
            'signCast'
        ].sort()
    );

    await s.close();

    assert.equal(s.getStatus().keyRetained, false);
});

test('Real authorization adapters remain disabled', async () => {
    await assert.rejects(
        () => session({
            adapter: { mode: 'real' }
        }),
        /requires a mock/
    );

    await assert.rejects(
        () => session({
            network: FarcasterNetwork.MAINNET
        }),
        /Invalid synthetic account/
    );
});
