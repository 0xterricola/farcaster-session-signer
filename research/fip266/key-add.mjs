import { hashTypedData } from 'viem';

import {
    requireCondition,
    requireExactRecord
} from '../../src/authorization-contract.mjs';

// Offline research policy, not protocol-wide limits.
export const RESEARCH_CHAIN_ID = 11155420;
export const MAX_RESEARCH_TTL = 300;

export const KEY_ADD_TYPES = Object.freeze({
    KeyAdd: Object.freeze([
        Object.freeze({ name: 'fid', type: 'uint256' }),
        Object.freeze({ name: 'key', type: 'bytes' }),
        Object.freeze({ name: 'keyType', type: 'uint32' }),
        Object.freeze({ name: 'scopes', type: 'uint32[]' }),
        Object.freeze({ name: 'ttl', type: 'uint32' }),
        Object.freeze({ name: 'nonce', type: 'uint32' }),
        Object.freeze({ name: 'deadline', type: 'uint256' })
    ])
});

function uint32(value) {
    return Number.isInteger(value) &&
        value >= 0 &&
        value <= 0xffffffff;
}

export function buildKeyAddAuthorization(input) {
    requireExactRecord(input, [
        'fid',
        'publicKey',
        'nonce',
        'deadline',
        'ttl',
        'nowFarcasterSeconds'
    ], 'Invalid research authorization request');

    const {
        fid,
        publicKey,
        nonce,
        deadline,
        ttl,
        nowFarcasterSeconds
    } = input;

    requireCondition(
        Number.isSafeInteger(fid) && fid > 0,
        'Invalid FID'
    );

    requireCondition(
        typeof publicKey === 'string' &&
        /^[0-9a-f]{64}$/.test(publicKey),
        'Invalid Ed25519 public key'
    );

    requireCondition(
        uint32(nonce) && nonce > 0,
        'Invalid nonce'
    );

    requireCondition(
        uint32(nowFarcasterSeconds) &&
        uint32(deadline) &&
        deadline > nowFarcasterSeconds,
        'Invalid authorization deadline'
    );

    requireCondition(
        uint32(ttl) &&
        ttl > 0 &&
        ttl <= MAX_RESEARCH_TTL,
        'Invalid research sliding TTL'
    );

    return Object.freeze({
        domain: Object.freeze({
            name: 'Farcaster KeyAdd',
            version: '1',
            chainId: RESEARCH_CHAIN_ID
        }),
        types: KEY_ADD_TYPES,
        primaryType: 'KeyAdd',
        message: Object.freeze({
            fid: BigInt(fid),
            key: `0x${publicKey}`,
            keyType: 1,
            scopes: Object.freeze([1]), // CAST_ADD
            ttl,
            nonce,
            deadline: BigInt(deadline)
        })
    });
}

export function keyAddAuthorizationHash(input) {
    return hashTypedData(
        buildKeyAddAuthorization(input)
    );
}
