import {
    requireExactRecord
} from '../../src/authorization-contract.mjs';

import {
    GASLESS_SIGNED_KEY_REQUEST_EIP_712_TYPES,
    encodeGaslessSignedKeyRequestMetadata,
    decodeGaslessSignedKeyRequestMetadata,
    verifyKeyAdd,
    verifyGaslessKeyRequest
} from '@farcaster/core';

import { hexToBytes } from 'viem';

import {
    buildKeyAddAuthorization
} from './key-add.mjs';

function requireValue(condition, message) {
    if (!condition) throw new Error(message);
}

function address(value) {
    return typeof value === 'string' &&
        /^0x[0-9a-fA-F]{40}$/.test(value);
}

function copyBytes(value, length) {
    requireValue(
        value instanceof Uint8Array,
        'Expected byte array'
    );

    if (length !== undefined) {
        requireValue(
            value.length === length,
            'Invalid byte length'
        );
    }

    return new Uint8Array(value);
}

function equalBytes(a, b) {
    return a.length === b.length &&
        a.every((value, i) => value === b[i]);
}

function valid(result) {
    return result.isOk() && result.value === true;
}

export function buildAppKeyRequest({
    appFid,
    publicKey,
    deadline
}) {
    requireValue(
        Number.isSafeInteger(appFid) && appFid > 0,
        'Invalid application FID'
    );

    requireValue(
        typeof publicKey === 'string' &&
        /^[0-9a-f]{64}$/.test(publicKey),
        'Invalid public key'
    );

    requireValue(
        Number.isInteger(deadline) &&
        deadline > 0 &&
        deadline <= 0xffffffff,
        'Invalid metadata deadline'
    );

    const schema =
        GASLESS_SIGNED_KEY_REQUEST_EIP_712_TYPES;

    return Object.freeze({
        domain: Object.freeze({ ...schema.domain }),
        types: Object.freeze({
            SignedKeyRequest: Object.freeze(
                schema.types.SignedKeyRequest.map(field =>
                    Object.freeze({ ...field })
                )
            )
        }),
        primaryType: 'SignedKeyRequest',
        message: Object.freeze({
            requestFid: BigInt(appFid),
            key: `0x${publicKey}`,
            deadline: BigInt(deadline)
        })
    });
}

// Offline verification against supplied synthetic custody
// identities. This does not authenticate those identities.
export const AUTHORIZATION_FIELDS = Object.freeze([
    'request',
    'appFid',
    'expectedUserCustody',
    'expectedAppCustody',
    'custodySignature',
    'metadata',
    'observedUserNonce'
]);

export async function verifySyntheticAuthorization(input) {
    const result = (verified, reason) => Object.freeze({
        mode: 'synthetic-research',
        verified,
        reason,
        signingEnabled: false,
        networkAuthorizationEstablished: false,
        submissionEnabled: false
    });

    try {
        requireExactRecord(
            input,
            AUTHORIZATION_FIELDS,
            'Invalid authorization input'
        );

        const {
            request,
            appFid,
            expectedUserCustody,
            expectedAppCustody,
            custodySignature,
            metadata,
            observedUserNonce
        } = input;

        requireValue(
            Number.isSafeInteger(appFid) && appFid > 0,
            'Invalid application FID'
        );

        requireValue(
            metadata instanceof Uint8Array &&
            metadata.length > 0 &&
            metadata.length <= 1024,
            'Invalid metadata length'
        );

        requireValue(
            address(expectedUserCustody) &&
            address(expectedAppCustody),
            'Invalid custody identity'
        );

        requireValue(
            Number.isInteger(observedUserNonce) &&
            observedUserNonce >= 0 &&
            observedUserNonce <= 0xffffffff,
            'Invalid observed nonce'
        );

        const payload = buildKeyAddAuthorization(request);
        const m = payload.message;

        const now = request.nowFarcasterSeconds;

        const signature = copyBytes(custodySignature, 65);
        const encoded = copyBytes(metadata);

        requireValue(
            m.nonce > observedUserNonce,
            'Stale user nonce'
        );

        requireValue(
            encoded.length > 0 && encoded.length <= 1024,
            'Invalid metadata length'
        );

        const decoded =
            decodeGaslessSignedKeyRequestMetadata(encoded);

        requireValue(decoded.isOk(), 'Invalid metadata');

        const app = decoded.value;

        requireValue(
            app.requestFid === BigInt(appFid),
            'Application FID mismatch'
        );

        requireValue(
            app.requestSigner.toLowerCase() ===
                expectedAppCustody.toLowerCase(),
            'Application custody mismatch'
        );

        requireValue(
            app.deadline >= BigInt(now) &&
            app.deadline <= 0xffffffffn,
            'Invalid metadata deadline'
        );

        requireValue(
            app.signature.length === 65,
            'Invalid metadata signature length'
        );

        const canonical =
            encodeGaslessSignedKeyRequestMetadata(app);

        requireValue(
            canonical.isOk() &&
                equalBytes(canonical.value, encoded),
            'Noncanonical metadata'
        );

        const key = hexToBytes(m.key);

        const custodyValid = await verifyKeyAdd(
            {
                ...m,
                key,
                scopes: [...m.scopes]
            },
            signature,
            hexToBytes(expectedUserCustody)
        );

        requireValue(
            valid(custodyValid),
            'Custody signature rejected'
        );

        const appValid = await verifyGaslessKeyRequest(
            {
                requestFid: app.requestFid,
                key,
                deadline: app.deadline
            },
            app.signature,
            hexToBytes(expectedAppCustody)
        );

        requireValue(
            valid(appValid),
            'Application signature rejected'
        );

        return result(true, 'synthetic-signatures-verified');
    } catch {
        return result(false, 'authorization-rejected');
    }
}
