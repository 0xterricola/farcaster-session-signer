import { scheduleDeadline } from './deadline.mjs';

import {
    FarcasterNetwork,
    MessageType
} from '@farcaster/core';

import { createSessionKey } from './session-key.mjs';
import { createSignedCast } from './farcaster-message.mjs';

import {
    toHex,
    sameBinding,
    validateBinding,
    requireExactRecord,
    mockRevocationDigest,
    requireCondition
} from './authorization-contract.mjs';

export async function createAuthorizedSession({
    fid,
    network = FarcasterNetwork.TESTNET,
    signingLifetimeMs = 60000,
    revocationWindowMs = 30000,
    adapter
}) {
    requireCondition(
        adapter?.mode === 'mock',
        'S4 requires a mock authorization adapter'
    );

    const methods = {};

    for (const name of [
        'register',
        'resolveRegistration',
        'revoke',
        'resolveRevocation'
    ]) {
        requireCondition(
            typeof adapter[name] === 'function',
            `Missing adapter operation: ${name}`
        );

        methods[name] = adapter[name].bind(adapter);
    }

    requireCondition(
        Number.isSafeInteger(signingLifetimeMs) &&
        signingLifetimeMs > 0 &&
        Number.isSafeInteger(revocationWindowMs) &&
        revocationWindowMs > 0 &&
        signingLifetimeMs + revocationWindowMs <= 300000,
        'Invalid authorization lifetime'
    );

    requireCondition(
        Number.isSafeInteger(fid) && fid > 0 &&
        network === FarcasterNetwork.TESTNET,
        'Invalid synthetic account context'
    );

    const wallStart = Date.now();
    const monotonicStart = performance.now();
    const totalLifetime =
        signingLifetimeMs + revocationWindowMs;

    const key = await createSessionKey({
        lifetimeMs: totalLifetime
    });

    const binding = Object.freeze({
        sessionId: toHex(
            crypto.getRandomValues(new Uint8Array(16))
        ),
        publicKey: toHex(await key.getPublicKey()),
        fid,
        network,
        scopes: Object.freeze([MessageType.CAST_ADD]),
        localSigningDeadline: wallStart + signingLifetimeMs,
        localKeyDeadline: wallStart + totalLifetime
    });

    validateBinding(binding);

    let registration = 'not-started';
    let revocation = 'not-started';
    let closing = false;
    let closed = false;
    let busy = null;
    let reason = null;

    let cancelSigningTimer;
    let cancelKeyTimer;

    const preparedIntents = new WeakSet();

    function remaining(lifetime) {
        return Math.min(
            wallStart + lifetime - Date.now(),
            monotonicStart + lifetime - performance.now()
        );
    }

    function terminate(why) {
        if (closed) return;

        closed = true;
        closing = true;
        reason = why;

        cancelSigningTimer?.();
        cancelKeyTimer?.();

        key.dispose();
    }

    function expireOrdinarySigning() {
        if (closed) return;

        closing = true;
        reason ??= 'ordinary-signing-expired';

        if (registration === 'not-started') {
            terminate('expired-before-registration');
        }
    }

    function enforceDeadlines() {
        if (closed) return;

        if (
            remaining(totalLifetime) <= 0 ||
            key.getStatus().phase === 'closed'
        ) {
            terminate('local-key-expired');
            return;
        }

        if (remaining(signingLifetimeMs) <= 0) {
            expireOrdinarySigning();
        }
    }

    function phase() {
        if (closed) return 'closed';
        if (closing) return 'closing';
        if (busy === 'register') return 'registering';
        if (registration === 'confirmed') return 'active';
        return 'new';
    }

    function getStatus() {
        enforceDeadlines();

        const networkDisposition =
            registration === 'not-started' ||
            registration === 'absent'
                ? 'no-registration'
                : revocation === 'confirmed'
                    ? 'mock-revoked'
                    : closed
                        ? 'unresolved-at-disposal'
                        : registration === 'confirmed'
                            ? 'mock-registered'
                            : 'registration-unknown';

        return Object.freeze({
            mode: 'mock',
            phase: phase(),
            registration,
            revocation,
            networkDisposition,
            ordinarySigningEnabled:
                !closed &&
                !closing &&
                registration === 'confirmed' &&
                busy === null,
            keyRetained: !closed,
            operation: busy,
            reason
        });
    }

    async function invoke(name, ...args) {
        enforceDeadlines();

        requireCondition(
            !closed,
            'Session key unavailable'
        );

        let cancelOperationTimer;

        try {
            return await Promise.race([
                Promise.resolve().then(
                    () => methods[name](...args)
                ),

                new Promise((_, reject) => {
                    cancelOperationTimer = scheduleDeadline(
                        () => remaining(totalLifetime),
                        () => {
                            terminate('local-key-expired');

                            reject(
                                new Error('Mock operation deadline')
                            );
                        }
                    );
                })
            ]);
        } finally {
            cancelOperationTimer?.();
        }
    }

    function validateReceipt(receipt, statuses) {
        requireExactRecord(
            receipt,
            ['mode', 'status', 'binding'],
            'Invalid authorization receipt shape'
        );

        requireCondition(
            receipt?.mode === 'mock' &&
            sameBinding(receipt.binding, binding) &&
            statuses.includes(receipt.status),
            'Invalid authorization receipt'
        );

        return receipt.status;
    }

    async function register(approvedIntent) {
        enforceDeadlines();

        requireCondition(
            !closed &&
            !closing &&
            !busy &&
            registration === 'not-started',
            'Registration unavailable'
        );

        requireCondition(
            approvedIntent === binding,
            'Exact registration intent approval required'
        );

        busy = 'register';
        registration = 'unknown';

        try {
            const receipt = await invoke(
                'register',
                binding
            );

            enforceDeadlines();

            if (!closed) {
                const status = validateReceipt(
                    receipt,
                    ['confirmed', 'rejected']
                );

                registration = status === 'confirmed'
                    ? 'confirmed'
                    : 'absent';

                if (registration === 'absent') {
                    terminate('registration-rejected');
                }
            }
        } catch {
            if (!closed) {
                closing = true;
                reason = 'registration-ambiguous';
            }
        } finally {
            busy = null;
        }

        return getStatus();
    }

    function requireActive() {
        enforceDeadlines();

        requireCondition(
            !closed &&
            !closing &&
            !busy &&
            registration === 'confirmed',
            'Authorized signing unavailable'
        );
    }

    function prepareCast(input) {
        requireActive();

        requireExactRecord(
            input,
            ['text', 'timestamp'],
            'Unexpected cast intent fields'
        );

        const { text, timestamp } = input;

        requireCondition(
            typeof text === 'string' &&
            text.length > 0 &&
            new TextEncoder().encode(text).length <= 320,
            'Invalid cast text'
        );

        requireCondition(
            Number.isInteger(timestamp) &&
            timestamp > 0 &&
            timestamp <= 0xffffffff,
            'Invalid timestamp'
        );

        const intent = Object.freeze({
            sessionId: binding.sessionId,
            fid: binding.fid,
            network: binding.network,
            type: MessageType.CAST_ADD,
            text,
            timestamp
        });

        preparedIntents.add(intent);
        return intent;
    }

    async function signCast(approvedIntent) {
        requireActive();

        requireCondition(
            preparedIntents.has(approvedIntent),
            'Exact prepared cast approval required'
        );

        // Each prepared intent is consumed once, even on failure.
        preparedIntents.delete(approvedIntent);

        busy = 'sign';

        try {
            const envelope = await createSignedCast(
                key,
                approvedIntent
            );

            enforceDeadlines();

            requireCondition(
                !closed &&
                !closing &&
                registration === 'confirmed',
                'Authorization ended before envelope release'
            );

            return envelope;
        } finally {
            busy = null;
        }
    }

    async function performClose() {
        enforceDeadlines();

        if (closed) return getStatus();

        // Irreversible ordinary-signing shutdown.
        closing = true;
        reason ??= 'close-requested';

        // Caller must invoke close again after a pending operation
        // settles. No concurrent adapter operations are allowed.
        if (busy) return getStatus();

        if (
            registration === 'not-started' ||
            registration === 'absent'
        ) {
            terminate('no-registration');
            return getStatus();
        }

        busy = 'close';

        try {
            if (registration === 'unknown') {
                const receipt = await invoke(
                    'resolveRegistration',
                    binding
                );

                enforceDeadlines();
                if (closed) return getStatus();

                registration = validateReceipt(
                    receipt,
                    ['confirmed', 'absent']
                );

                if (registration === 'absent') {
                    terminate('registration-confirmed-absent');
                    return getStatus();
                }
            }

            if (revocation === 'unknown') {
                // Never repeat an ambiguous revocation blindly.
                const receipt = await invoke(
                    'resolveRevocation',
                    binding
                );

                enforceDeadlines();
                if (closed) return getStatus();

                const outcome = validateReceipt(
                    receipt,
                    ['revoked', 'not-applied']
                );

                if (outcome === 'revoked') {
                    revocation = 'confirmed';
                    terminate('mock-revocation-confirmed');
                } else {
                    // Explicit subsequent close may retry.
                    revocation = 'not-started';
                    reason = 'revocation-confirmed-not-applied';
                }

                return getStatus();
            }

            const digest = await mockRevocationDigest(binding);

            enforceDeadlines();
            if (closed) return getStatus();

            const proof = await key.signDigest(digest);

            enforceDeadlines();
            if (closed) return getStatus();

            revocation = 'unknown';

            const receipt = await invoke(
                'revoke',
                binding,
                proof
            );

            enforceDeadlines();
            if (closed) return getStatus();

            validateReceipt(receipt, ['revoked']);

            revocation = 'confirmed';

            terminate('mock-revocation-confirmed');
        } catch {
            if (!closed) {
                reason = registration === 'unknown'
                    ? 'registration-unresolved'
                    : 'revocation-unresolved';
            }
        } finally {
            busy = null;
        }

        return getStatus();
    }

    async function close() {
        await performClose();
        return getStatus();
    }

    cancelSigningTimer = scheduleDeadline(
        () => remaining(signingLifetimeMs),
        expireOrdinarySigning
    );

    cancelKeyTimer = scheduleDeadline(
        () => remaining(totalLifetime),
        () => terminate('local-key-expired')
    );

    enforceDeadlines();

    return Object.freeze({
        getRegistrationIntent: () => binding,
        getStatus,
        register,
        prepareCast,
        signCast,
        close
    });
}
