import {
    Message,
    MessageType,
    FarcasterNetwork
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
    text: 'Synthetic authorized session.',
    timestamp: 100000000
});

function check(condition, message = 'Assertion failed') {
    if (!condition) throw new Error(message);
}

function equal(actual, expected) {
    check(
        Object.is(actual, expected),
        `Expected ${expected}; received ${actual}`
    );
}

async function rejects(fn, pattern) {
    let rejected = false;

    try {
        await fn();
    } catch (error) {
        if (pattern && !pattern.test(error.message)) {
            throw error;
        }

        rejected = true;
    }

    check(rejected, 'Forbidden operation succeeded');
}

function deferred() {
    let resolve;

    const promise = new Promise(r => {
        resolve = r;
    });

    return { promise, resolve };
}

const sleep = ms => new Promise(
    resolve => setTimeout(resolve, ms)
);

async function waitFor(predicate) {
    const deadline = performance.now() + 5000;

    while (!predicate()) {
        check(
            performance.now() < deadline,
            'Condition deadline exceeded'
        );

        await sleep(10);
    }
}

async function session(overrides = {}) {
    return createAuthorizedSession({
        fid: 424242,
        signingLifetimeMs: 3000,
        revocationWindowMs: 2000,
        adapter: createMockAuthorizationAdapter(),
        ...overrides
    });
}

const register = s => s.register(
    s.getRegistrationIntent()
);

async function withActive(fn, overrides = {}) {
    const s = await session(overrides);

    try {
        const status = await register(s);

        equal(status.phase, 'active');

        await fn(s);
    } finally {
        await s.close();
    }
}

export const cases = [

    ['pre-authorization signing rejected', async () => {
        const s = await session();

        try {
            await rejects(() => s.prepareCast(cast));
            await rejects(() => s.signCast(cast));

            const status = await s.close();

            equal(status.networkDisposition, 'no-registration');
            equal(status.operation, null);
        } finally {
            await s.close();
        }
    }],

    ['FID, network and scope substitution rejected', async () => {
        await withActive(async s => {
            for (const extra of [
                { fid: 123 },
                { network: FarcasterNetwork.MAINNET },
                { type: MessageType.CAST_REMOVE },
                { scopes: [MessageType.CAST_REMOVE] },
                { signer: 'replacement' },
                { [Symbol('hidden')]: true }
            ]) {
                await rejects(
                    () => s.prepareCast({ ...cast, ...extra }),
                    /Unexpected cast intent fields/
                );
            }

            const inherited = Object.create(cast);

            await rejects(
                () => s.prepareCast(inherited)
            );

            let accessed = false;

            const accessor = {
                get text() {
                    accessed = true;
                    return cast.text;
                },
                timestamp: cast.timestamp
            };

            await rejects(
                () => s.prepareCast(accessor)
            );

            equal(accessed, false);
        });
    }],

    ['UTF-8 bounds and malformed inputs rejected', async () => {
        await withActive(async s => {
            for (const input of [
                null,
                [],
                {},
                { ...cast, text: '' },
                { ...cast, text: 42 },
                { ...cast, text: 'é'.repeat(161) },
                { ...cast, timestamp: -1 },
                { ...cast, timestamp: NaN },
                { ...cast, timestamp: 2 ** 32 },
                { ...cast, timestamp: 1.5 }
            ]) {
                await rejects(() => s.prepareCast(input));
            }
        });
    }],

    ['immutable intent and replay rejection', async () => {
        await withActive(async s => {
            const intent = s.prepareCast(cast);

            check(Object.isFrozen(intent));

            await rejects(
                () => { intent.text = 'tampered'; }
            );

            await rejects(
                () => s.signCast({ ...intent })
            );

            await rejects(
                () => s.signCast(structuredClone(intent))
            );

            const envelope = await s.signCast(intent);
            const decoded = Message.decode(envelope);

            equal(decoded.data.fid, 424242);
            equal(decoded.data.network, FarcasterNetwork.TESTNET);
            equal(decoded.data.type, MessageType.CAST_ADD);
            equal(decoded.data.castAddBody.text, cast.text);

            check(await validateReferenceCast(decoded));

            await rejects(
                () => s.signCast(intent)
            );
        });
    }],

    ['registration and signing concurrency rejected', async () => {
        const base = createMockAuthorizationAdapter();
        const gate = deferred();

        const s = await session({
            adapter: {
                ...base,

                async register(binding) {
                    await gate.promise;
                    return base.register(binding);
                }
            }
        });

        try {
            const pending = register(s);

            await rejects(() => register(s));
            await rejects(() => s.prepareCast(cast));

            gate.resolve();

            equal((await pending).phase, 'active');

            const first = s.prepareCast(cast);
            const second = s.prepareCast(cast);

            const signing = s.signCast(first);

            await rejects(() => s.signCast(second));

            check((await signing).length > 0);

            await rejects(() => register(s));
        } finally {
            gate.resolve();
            await s.close();
        }
    }],

    ['every authorization binding field enforced', async () => {
        const mutations = [
            b => ({ ...b, fid: b.fid + 1 }),
            b => ({ ...b, network: FarcasterNetwork.MAINNET }),
            b => ({ ...b, publicKey: '00'.repeat(32) }),
            b => ({ ...b, sessionId: '00'.repeat(16) }),
            b => ({ ...b, scopes: [MessageType.CAST_REMOVE] }),
            b => ({
                ...b,
                localSigningDeadline:
                    b.localSigningDeadline + 1
            }),
            b => ({
                ...b,
                localKeyDeadline:
                    b.localKeyDeadline + 1
            }),
            b => ({ ...b, extra: true })
        ];

        for (const mutate of mutations) {
            const base = createMockAuthorizationAdapter();

            const s = await session({
                adapter: {
                    ...base,

                    async register(binding) {
                        await base.register(binding);

                        return {
                            mode: 'mock',
                            status: 'confirmed',
                            binding: mutate(binding)
                        };
                    }
                }
            });

            try {
                const status = await register(s);

                equal(status.registration, 'unknown');
                equal(status.ordinarySigningEnabled, false);

                await rejects(() => s.prepareCast(cast));

                const closed = await s.close();

                equal(closed.revocation, 'confirmed');
                equal(closed.operation, null);
            } finally {
                await s.close();
            }
        }
    }],

    ['malformed authorization receipts rejected', async () => {
        const responses = [
            () => null,
            b => ({ binding: b, status: 'confirmed' }),
            b => ({
                mode: 'real',
                status: 'confirmed',
                binding: b
            }),
            b => ({
                mode: 'mock',
                status: 'pending',
                binding: b
            }),
            b => ({
                mode: 'mock',
                status: 'confirmed',
                binding: b,
                unexpected: true
            })
        ];

        for (const response of responses) {
            const base = createMockAuthorizationAdapter();

            const s = await session({
                adapter: {
                    ...base,

                    async register(binding) {
                        await base.register(binding);
                        return response(binding);
                    }
                }
            });

            try {
                const status = await register(s);

                equal(status.registration, 'unknown');
                equal(status.ordinarySigningEnabled, false);

                equal(
                    (await s.close()).revocation,
                    'confirmed'
                );
            } finally {
                await s.close();
            }
        }
    }],

    ['stale receipt and cross-session intent rejected', async () => {
        const base = createMockAuthorizationAdapter();
        const a = await session({ adapter: base });

        let b;

        try {
            await register(a);

            const oldReceipt = {
                mode: 'mock',
                status: 'confirmed',
                binding: a.getRegistrationIntent()
            };

            b = await session({
                adapter: {
                    ...base,

                    async register(binding) {
                        await base.register(binding);
                        return oldReceipt;
                    }
                }
            });

            const oldIntent = a.prepareCast(cast);

            await rejects(
                () => b.register(a.getRegistrationIntent())
            );

            equal(
                (await register(b)).registration,
                'unknown'
            );

            await rejects(() => b.signCast(oldIntent));

            equal(
                (await b.close()).revocation,
                'confirmed'
            );
        } finally {
            await a.close();
            if (b) await b.close();
        }
    }],

    ['ordinary expiration and bounded revocation', async () => {
        await withActive(async s => {
            const intent = s.prepareCast(cast);

            await waitFor(
                () => s.getStatus().phase === 'closing'
            );

            equal(s.getStatus().keyRetained, true);

            await rejects(() => s.signCast(intent));
            await rejects(() => s.prepareCast(cast));
            await rejects(() => register(s));

            const status = await s.close();

            equal(status.revocation, 'confirmed');
            equal(status.keyRetained, false);
            equal(status.operation, null);
        }, {
            signingLifetimeMs: 500,
            revocationWindowMs: 2000
        });
    }],

    ['expiration during actual Web Crypto signing', async () => {
        await withActive(async s => {
            const gate = deferred();
            const entered = deferred();

            const subtle = crypto.subtle;

            const previous =
                Object.getOwnPropertyDescriptor(subtle, 'sign');

            const original = subtle.sign.bind(subtle);

            Object.defineProperty(subtle, 'sign', {
                configurable: true,

                async value(...args) {
                    entered.resolve();

                    await gate.promise;

                    return original(...args);
                }
            });

            try {
                const pending = s.signCast(
                    s.prepareCast(cast)
                );

                const rejection = rejects(() => pending);

                await Promise.race([
                    entered.promise,
                    sleep(1500).then(() => {
                        throw new Error(
                            'Web Crypto signing not reached'
                        );
                    })
                ]);

                await waitFor(
                    () => s.getStatus().phase === 'closing'
                );

                gate.resolve();

                await rejection;

                equal(
                    s.getStatus().ordinarySigningEnabled,
                    false
                );
            } finally {
                gate.resolve();

                if (previous) {
                    Object.defineProperty(
                        subtle,
                        'sign',
                        previous
                    );
                } else {
                    delete subtle.sign;
                }
            }

            equal(
                (await s.close()).revocation,
                'confirmed'
            );
        }, {
            signingLifetimeMs: 750,
            revocationWindowMs: 3000
        });
    }],

    ['early operation timer cannot settle registration', async () => {
        const base = createMockAuthorizationAdapter();
        const gate = deferred();
        const early = deferred();

        const s = await session({
            signingLifetimeMs: 1000,
            revocationWindowMs: 1000,

            adapter: {
                ...base,

                async register(binding) {
                    await gate.promise;
                    return base.register(binding);
                }
            }
        });

        const original = globalThis.setTimeout;

        let injected = false;
        let pending;

        try {
            // Force the first operation timeout to wake early,
            // independently of operating-system timer precision.
            globalThis.setTimeout = function (
                callback,
                delay,
                ...args
            ) {
                if (!injected && delay > 0) {
                    injected = true;

                    return original.call(globalThis, () => {
                        callback(...args);
                        early.resolve();
                    }, 0);
                }

                return original.call(
                    globalThis,
                    callback,
                    delay,
                    ...args
                );
            };

            try {
                pending = register(s);
            } finally {
                globalThis.setTimeout = original;
            }

            check(injected, 'Early timeout was not injected');

            await early.promise;

            const beforeDeadline = s.getStatus();

            equal(beforeDeadline.phase, 'registering');
            equal(beforeDeadline.keyRetained, true);
            equal(beforeDeadline.ordinarySigningEnabled, false);

            const expired = await pending;

            equal(expired.phase, 'closed');
            equal(expired.keyRetained, false);
            equal(expired.registration, 'unknown');
            equal(expired.operation, null);

            equal(
                expired.networkDisposition,
                'unresolved-at-disposal'
            );

            await rejects(() => s.prepareCast(cast));
        } finally {
            globalThis.setTimeout = original;

            gate.resolve();

            if (pending) await pending;

            await s.close();
        }
    }],

    ['late registration remains unresolved after disposal', async () => {
        const base = createMockAuthorizationAdapter();
        const gate = deferred();
        const applied = deferred();

        const s = await session({
            signingLifetimeMs: 300,
            revocationWindowMs: 300,

            adapter: {
                ...base,

                async register(binding) {
                    await gate.promise;

                    const result = await base.register(binding);

                    applied.resolve();

                    return result;
                }
            }
        });

        try {
            const pending = register(s);

            const expired = await pending;

            equal(expired.phase, 'closed');
            equal(expired.keyRetained, false);

            equal(
                expired.networkDisposition,
                'unresolved-at-disposal'
            );

            gate.resolve();
            await applied.promise;

            const externalState =
                await base.resolveRegistration(
                    s.getRegistrationIntent()
                );

            equal(externalState.status, 'confirmed');

            const closed = await s.close();

            equal(
                closed.networkDisposition,
                'unresolved-at-disposal'
            );

            await rejects(() => s.prepareCast(cast));
        } finally {
            gate.resolve();
            await s.close();
        }
    }],

    ['invalid revocation proof and registration replay rejected', async () => {
        const base = createMockAuthorizationAdapter();

        await withActive(async s => {
            const binding = s.getRegistrationIntent();

            await rejects(() => base.register(binding));

            await rejects(
                () => base.revoke(
                    binding,
                    new Uint8Array(64)
                )
            );

            equal(
                (await base.resolveRevocation(binding)).status,
                'not-applied'
            );

            equal(
                (await s.close()).revocation,
                'confirmed'
            );
        }, {
            adapter: base
        });
    }],

    ['ambiguous revocation cannot silently retry', async () => {
        const base = createMockAuthorizationAdapter();

        let calls = 0;

        await withActive(async s => {
            const first = await s.close();

            equal(first.revocation, 'unknown');
            equal(first.ordinarySigningEnabled, false);

            await rejects(() => s.prepareCast(cast));

            const reconciled = await s.close();

            equal(reconciled.revocation, 'confirmed');
            equal(reconciled.operation, null);
            equal(calls, 1);
        }, {
            adapter: {
                ...base,

                async revoke(binding, proof) {
                    calls++;

                    await base.revoke(binding, proof);

                    throw new Error('Receipt lost');
                }
            }
        });
    }],

    ['limitation: same-origin holder can manufacture approval', async () => {
        // Simulates hostile code that has acquired the session API.
        // This must remain an explicitly documented limitation.
        const s = await session();

        try {
            equal((await register(s)).phase, 'active');

            const attackerIntent = s.prepareCast({
                text: 'Same-origin caller fabricated consent.',
                timestamp: cast.timestamp
            });

            const signed = await s.signCast(attackerIntent);

            check(await validateReferenceCast(
                Message.decode(signed)
            ));
        } finally {
            await s.close();
        }
    }],

    ['limitation: matching mock receipts are not authenticated', async () => {
        const base = createMockAuthorizationAdapter();

        await withActive(async s => {
            // Adapter claims success without registering the key.
            equal(
                (await base.resolveRegistration(
                    s.getRegistrationIntent()
                )).status,
                'absent'
            );

            check(
                (await s.signCast(s.prepareCast(cast))).length > 0
            );
        }, {
            adapter: {
                ...base,

                async register(binding) {
                    return {
                        mode: 'mock',
                        status: 'confirmed',
                        binding
                    };
                },

                async revoke(binding) {
                    return {
                        mode: 'mock',
                        status: 'revoked',
                        binding
                    };
                }
            }
        });
    }]
];

export async function runAdversarialSuite() {
    const results = [];

    for (const [name, run] of cases) {
        try {
            await run();

            results.push({ name, passed: true });
        } catch (error) {
            results.push({
                name,
                passed: false,
                error: String(error.stack ?? error)
            });

            break;
        }
    }

    return results;
}

export async function freshSessionIdentity() {
    const s = await session();

    try {
        return {
            publicKey: s.getRegistrationIntent().publicKey,
            sessionId: s.getRegistrationIntent().sessionId,
            phase: s.getStatus().phase,
            ordinarySigningEnabled:
                s.getStatus().ordinarySigningEnabled
        };
    } finally {
        await s.close();
    }
}
