import test from 'node:test';
import assert from 'node:assert/strict';

import {
    createRegistrationExpectation,
    reconcileRegistration
} from '../research/fip266/reconciliation.mjs';

function fixture() {
    const expected = createRegistrationExpectation({
        fid: 424242,
        publicKey: 'ab'.repeat(32),
        nonce: 7,
        deadline: 1060,
        ttl: 60,
        nowFarcasterSeconds: 1000
    }, 424243);

    return {
        expected,
        nowFarcasterSeconds: 1040,
        anchorBlockHeight: 100,
        evidence: {
            network: expected.network,
            fid: expected.fid,
            publicKey: expected.publicKey,
            blockHeight: 101,
            blockTimestamp: 1040,
            state: 'active',
            registration: {
                appFid: expected.appFid,
                keyType: expected.keyType,
                scopes: [...expected.scopes],
                ttl: expected.ttl,
                nonce: expected.nonce,
                deadline: expected.deadline,
                authorizationHash: expected.authorizationHash,
                registeredAt: 1005,
                lastUsedAt: 1005
            }
        }
    };
}

function reconcile(input, expectedStatus) {
    const result = reconcileRegistration(input);

    assert.equal(result.observation, expectedStatus);
    assert.equal(result.mode, 'synthetic-research');
    assert.equal(result.signingEnabled, false);
    assert.equal(result.retryPermitted, false);
    assert.equal(result.networkRevocationConfirmed, false);
    assert.ok(Object.isFrozen(result));

    return result;
}

test('Matching registration remains synthetic evidence', () => {
    const result = reconcile(
        fixture(),
        'active-at-observed-block'
    );

    assert.equal(result.slidingExpiresAt, 1065);
    assert.equal(result.absoluteNetworkExpiryEstablished, false);
});

test('Pending submission cannot enable signing or retry', () => {
    const v = fixture();
    v.evidence.state = 'pending';
    v.evidence.registration = null;

    reconcile(v, 'pending');
});

test('Absent registration cannot authorize an automatic retry', () => {
    const v = fixture();
    v.evidence.state = 'absent';
    v.evidence.registration = null;

    reconcile(v, 'absent');
});

test('Absence after authorization deadline remains non-final', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1100;
    v.evidence.blockTimestamp = 1100;
    v.evidence.state = 'absent';
    v.evidence.registration = null;

    reconcile(v, 'absent');
});

test('Removal observation is not authenticated revocation', () => {
    const v = fixture();
    v.evidence.state = 'removed';

    reconcile(v, 'removed-at-observed-block');
});

test('Sliding TTL equality remains valid at observed block', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1065;
    v.evidence.blockTimestamp = 1065;

    reconcile(v, 'active-at-observed-block');
});

test('Sliding TTL expiration detected', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1066;
    v.evidence.blockTimestamp = 1066;

    reconcile(v, 'expired-at-observed-block');
});

test('Observed activity can extend TTL past custody deadline', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1090;
    v.evidence.blockTimestamp = 1090;
    v.evidence.registration.lastUsedAt = 1040;

    const result = reconcile(v, 'active-at-observed-block');

    assert.equal(result.slidingExpiresAt, 1100);
    assert.equal(result.absoluteNetworkExpiryEstablished, false);
});

test('Local clock does not substitute for block timestamp', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1070;
    v.evidence.blockTimestamp = 1065;

    reconcile(v, 'active-at-observed-block');
});

for (const [field, value] of [
    ['network', 'mainnet'],
    ['fid', 424244],
    ['publicKey', 'cd'.repeat(32)],
    ['blockHeight', 100],
    ['blockTimestamp', 1000],
    ['state', 'accepted'],
    ['registration', null]
]) {
    test(`Reject observation substitution: ${field}`, () => {
        const v = fixture();
        v.evidence[field] = value;

        reconcile(v, 'unknown');
    });
}

for (const [field, value] of [
    ['appFid', 424244],
    ['keyType', 2],
    ['scopes', [1, 2]],
    ['ttl', 0],
    ['nonce', 8],
    ['deadline', 1061],
    ['authorizationHash', `0x${'ff'.repeat(32)}`],
    ['registeredAt', 1041],
    ['lastUsedAt', 1041]
]) {
    test(`Reject registration substitution: ${field}`, () => {
        const v = fixture();
        v.evidence.registration[field] = value;

        reconcile(v, 'unknown');
    });
}

test('Future block timestamp rejected', () => {
    const v = fixture();
    v.evidence.blockTimestamp = 1041;

    reconcile(v, 'unknown');
});

test('Unexpected receipt fields rejected', () => {
    const v = fixture();
    v.evidence.authorized = true;

    reconcile(v, 'unknown');
});

test('Accessor-based evidence rejected without invoking getter', () => {
    const v = fixture();
    let invoked = false;

    Object.defineProperty(v.evidence, 'state', {
        enumerable: true,
        get() {
            invoked = true;
            return 'active';
        }
    });

    reconcile(v, 'unknown');
    assert.equal(invoked, false);
});

test('Matching fabricated evidence cannot enable signing', () => {
    const v = fixture();

    // A trusted adapter must establish evidence provenance.
    // Matching fields alone are deliberately insufficient.
    reconcile(v, 'active-at-observed-block');
});

test('Registration after signed deadline rejected', () => {
    const v = fixture();

    v.nowFarcasterSeconds = 1070;
    v.evidence.blockTimestamp = 1070;
    v.evidence.registration.registeredAt = 1061;
    v.evidence.registration.lastUsedAt = 1061;

    reconcile(v, 'unknown');
});
