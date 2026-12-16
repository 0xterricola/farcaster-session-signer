import {
    requireExactRecord
} from '../../src/authorization-contract.mjs';

import {
    AUTHORIZATION_FIELDS,
    verifySyntheticAuthorization
} from './platform-auth.mjs';

import {
    createRegistrationExpectation,
    reconcileRegistration
} from './reconciliation.mjs';

function report(authorization, observation, reason) {
    return Object.freeze({
        mode: 'synthetic-research',
        authorization,
        observation,
        reason,
        signingEnabled: false,
        submissionEnabled: false,
        retryPermitted: false,
        networkAuthorizationEstablished: false,
        networkRevocationConfirmed: false
    });
}

// Offline review only. No network adapter, key handles,
// signer controller integration or submission capability.
export async function reviewSyntheticRegistration(input) {
    try {
        requireExactRecord(input, [
            'authorization',
            'evidence',
            'nowFarcasterSeconds',
            'anchorBlockHeight'
        ], 'Invalid review input');

        const {
            authorization,
            evidence,
            nowFarcasterSeconds,
            anchorBlockHeight
        } = input;

        requireExactRecord(
            authorization,
            AUTHORIZATION_FIELDS,
            'Invalid authorization'
        );

        // Derive the expectation instead of accepting a
        // separately supplied authorization correlation hash.
        const expected = createRegistrationExpectation(
            authorization.request,
            authorization.appFid
        );

        if (
            nowFarcasterSeconds <
            authorization.request.nowFarcasterSeconds
        ) {
            return report(
                'unknown',
                'unknown',
                'inconsistent-review-time'
            );
        }

        // Classify before awaiting to avoid ordinary caller
        // mutations changing the evidence during verification.
        const observed = reconcileRegistration({
            expected,
            evidence,
            nowFarcasterSeconds,
            anchorBlockHeight
        });

        const verified =
            await verifySyntheticAuthorization(authorization);

        if (!verified.verified) {
            return report(
                'rejected',
                'unknown',
                verified.reason
            );
        }

        return report(
            'synthetic-signatures-verified',
            observed.observation,
            observed.reason
        );
    } catch {
        return report(
            'unknown',
            'unknown',
            'invalid-review-input'
        );
    }
}
