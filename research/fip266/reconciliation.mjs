import {
    buildKeyAddAuthorization,
    keyAddAuthorizationHash
} from './key-add.mjs';

// Research freshness policy, not a Snapchain consensus rule.
export const MAX_OBSERVATION_AGE_SECONDS = 30;

function record(value, keys) {
    if (!value || typeof value !== 'object') {
        return false;
    }

    if (
        Object.getPrototypeOf(value) !== Object.prototype &&
        Object.getPrototypeOf(value) !== null
    ) {
        return false;
    }

    const descriptors = Object.getOwnPropertyDescriptors(value);

    return Reflect.ownKeys(descriptors).length === keys.length &&
        keys.every(key =>
            Object.hasOwn(descriptors, key) &&
            Object.hasOwn(descriptors[key], 'value')
        );
}

function uint32(value) {
    return Number.isInteger(value) &&
        value >= 0 &&
        value <= 0xffffffff;
}

function height(value) {
    return Number.isSafeInteger(value) && value >= 0;
}

function validFid(value) {
    return Number.isSafeInteger(value) && value > 0;
}

function castOnly(scopes) {
    return Array.isArray(scopes) &&
        scopes.length === 1 &&
        scopes[0] === 1;
}

export function createRegistrationExpectation(
    request,
    appFid
) {
    if (!validFid(appFid)) {
        throw new TypeError('Invalid application FID');
    }

    const payload = buildKeyAddAuthorization(request);

    return Object.freeze({
        network: 'testnet',
        fid: Number(payload.message.fid),
        appFid,
        publicKey: payload.message.key.slice(2),
        keyType: payload.message.keyType,
        scopes: Object.freeze([...payload.message.scopes]),
        ttl: payload.message.ttl,
        nonce: payload.message.nonce,
        deadline: Number(payload.message.deadline),
        authorizationHash: keyAddAuthorizationHash(request)
    });
}

function outcome(observation, reason, extras = {}) {
    return Object.freeze({
        mode: 'synthetic-research',
        observation,
        reason,

        // This module cannot grant live signing authority.
        signingEnabled: false,
        retryPermitted: false,
        networkRevocationConfirmed: false,

        ...extras
    });
}

function expectedValid(expected) {
    return record(expected, [
        'network',
        'fid',
        'appFid',
        'publicKey',
        'keyType',
        'scopes',
        'ttl',
        'nonce',
        'deadline',
        'authorizationHash'
    ]) &&
        expected.network === 'testnet' &&
        validFid(expected.fid) &&
        validFid(expected.appFid) &&
        typeof expected.publicKey === 'string' &&
        /^[0-9a-f]{64}$/.test(expected.publicKey) &&
        expected.keyType === 1 &&
        castOnly(expected.scopes) &&
        uint32(expected.ttl) &&
        expected.ttl > 0 &&
        expected.ttl <= 300 &&
        uint32(expected.nonce) &&
        expected.nonce > 0 &&
        uint32(expected.deadline) &&
        typeof expected.authorizationHash === 'string' &&
        /^0x[0-9a-f]{64}$/.test(expected.authorizationHash);
}

function registrationMatches(registration, expected) {
    if (!record(registration, [
        'appFid',
        'keyType',
        'scopes',
        'ttl',
        'nonce',
        'deadline',
        'authorizationHash',
        'registeredAt',
        'lastUsedAt'
    ])) {
        return false;
    }

    return registration.appFid === expected.appFid &&
        registration.keyType === expected.keyType &&
        castOnly(registration.scopes) &&
        registration.ttl === expected.ttl &&
        registration.nonce === expected.nonce &&
        registration.deadline === expected.deadline &&
        registration.authorizationHash === expected.authorizationHash &&
        uint32(registration.registeredAt) &&
        registration.registeredAt <= expected.deadline &&
        uint32(registration.lastUsedAt) &&
        registration.lastUsedAt >= registration.registeredAt;
}

// Pure classifier for normalized, synthetic observations.
//
// The observation schema is NOT an upstream RPC response.
// Its fields would require independent authenticated evidence
// before a production adapter could use them.
export function reconcileRegistration({
    expected,
    evidence,
    nowFarcasterSeconds,
    anchorBlockHeight
} = {}) {
    try {
        if (
            !expectedValid(expected) ||
            !uint32(nowFarcasterSeconds) ||
            !height(anchorBlockHeight)
        ) {
            return outcome('unknown', 'invalid-expectation');
        }

        if (!record(evidence, [
            'network',
            'fid',
            'publicKey',
            'blockHeight',
            'blockTimestamp',
            'state',
            'registration'
        ])) {
            return outcome('unknown', 'malformed-evidence');
        }

        if (
            evidence.network !== expected.network ||
            evidence.fid !== expected.fid ||
            evidence.publicKey !== expected.publicKey
        ) {
            return outcome('unknown', 'identity-mismatch');
        }

        if (
            !height(evidence.blockHeight) ||
            !uint32(evidence.blockTimestamp) ||
            evidence.blockHeight <= anchorBlockHeight ||
            evidence.blockTimestamp > nowFarcasterSeconds ||
            nowFarcasterSeconds - evidence.blockTimestamp >
                MAX_OBSERVATION_AGE_SECONDS
        ) {
            return outcome('unknown', 'stale-or-invalid-evidence');
        }

        if (
            evidence.state === 'pending' ||
            evidence.state === 'absent'
        ) {
            if (evidence.registration !== null) {
                return outcome('unknown', 'inconsistent-evidence');
            }

            // Absence does not exclude a delayed registration.
            // Never automatically retry an ambiguous operation.
            return outcome(
                evidence.state,
                'registration-not-established'
            );
        }

        if (
            evidence.state !== 'active' &&
            evidence.state !== 'removed'
        ) {
            return outcome('unknown', 'unsupported-state');
        }

        const registration = evidence.registration;

        if (!registrationMatches(registration, expected)) {
            return outcome('unknown', 'registration-mismatch');
        }

        if (
            registration.registeredAt > evidence.blockTimestamp ||
            registration.lastUsedAt > evidence.blockTimestamp
        ) {
            return outcome('unknown', 'inconsistent-timestamps');
        }

        if (evidence.state === 'removed') {
            return outcome(
                'removed-at-observed-block',
                'synthetic-removal-observation'
            );
        }

        const expiresAt =
            registration.lastUsedAt + registration.ttl;

        // FIP-266: validity includes the equality boundary.
        // Evaluate against the observed block, not wall time.
        const expired = expiresAt < evidence.blockTimestamp;

        return outcome(
            expired
                ? 'expired-at-observed-block'
                : 'active-at-observed-block',
            expired
                ? 'sliding-ttl-elapsed'
                : 'matching-synthetic-registration',
            {
                observedBlockHeight: evidence.blockHeight,
                observedBlockTimestamp: evidence.blockTimestamp,
                slidingExpiresAt: expiresAt,
                absoluteNetworkExpiryEstablished: false
            }
        );
    } catch {
        return outcome('unknown', 'invalid-evidence');
    }
}
