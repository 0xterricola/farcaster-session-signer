import {
    FarcasterNetwork,
    MessageType
} from '@farcaster/core';

export function requireCondition(condition, reason) {
    if (!condition) throw new Error(reason);
}

export function toHex(bytes) {
    return Array.from(
        bytes,
        b => b.toString(16).padStart(2, '0')
    ).join('');
}

export function fromHex(hex) {
    requireCondition(
        typeof hex === 'string' &&
        /^[a-f0-9]+$/.test(hex) &&
        hex.length % 2 === 0,
        'Invalid hex'
    );

    return Uint8Array.from(
        hex.match(/../g),
        value => parseInt(value, 16)
    );
}

export function requireExactRecord(value, fields, reason) {
    requireCondition(
        value !== null &&
        typeof value === 'object' &&
        (
            Object.getPrototypeOf(value) === Object.prototype ||
            Object.getPrototypeOf(value) === null
        ),
        reason
    );

    const keys = Reflect.ownKeys(value);

    requireCondition(
        keys.length === fields.length &&
        fields.every(field => {
            const descriptor =
                Object.getOwnPropertyDescriptor(value, field);

            return descriptor &&
                Object.hasOwn(descriptor, 'value') &&
                descriptor.enumerable;
        }),
        reason
    );
}

export function validateBinding(binding) {
    requireExactRecord(binding, [
        'sessionId',
        'publicKey',
        'fid',
        'network',
        'scopes',
        'localSigningDeadline',
        'localKeyDeadline'
    ], 'Invalid authorization binding shape');

    requireCondition(
        typeof binding.sessionId === 'string' &&
        /^[a-f0-9]{32}$/.test(binding.sessionId),
        'Invalid session identifier'
    );

    requireCondition(
        typeof binding.publicKey === 'string' &&
        /^[a-f0-9]{64}$/.test(binding.publicKey),
        'Invalid public key'
    );

    requireCondition(
        Number.isSafeInteger(binding.fid) &&
        binding.fid > 0,
        'Invalid FID'
    );

    requireCondition(
        binding.network === FarcasterNetwork.TESTNET,
        'Only synthetic testnet sessions supported'
    );

    requireCondition(
        Array.isArray(binding.scopes) &&
        binding.scopes.length === 1 &&
        binding.scopes[0] === MessageType.CAST_ADD,
        'Invalid authorization scope'
    );

    requireCondition(
        Number.isSafeInteger(binding.localSigningDeadline) &&
        Number.isSafeInteger(binding.localKeyDeadline) &&
        binding.localSigningDeadline < binding.localKeyDeadline,
        'Invalid local deadlines'
    );
}

export function bindingBytes(binding) {
    validateBinding(binding);

    return new TextEncoder().encode(JSON.stringify([
        binding.sessionId,
        binding.publicKey,
        binding.fid,
        binding.network,
        binding.scopes,
        binding.localSigningDeadline,
        binding.localKeyDeadline
    ]));
}

export function sameBinding(a, b) {
    try {
        const x = bindingBytes(a);
        const y = bindingBytes(b);

        return x.length === y.length &&
            x.every((value, i) => value === y[i]);
    } catch {
        return false;
    }
}

// MOCK-ONLY proof of retained signing capability.
// This is NOT a Farcaster KEY_REMOVE signing format.
export async function mockRevocationDigest(binding) {
    const domain = new TextEncoder().encode(
        'session-signer:mock-revocation:v1\0'
    );

    const encoded = bindingBytes(binding);
    const input = new Uint8Array(
        domain.length + encoded.length
    );

    input.set(domain);
    input.set(encoded, domain.length);

    return new Uint8Array(
        await crypto.subtle.digest('SHA-256', input)
    ).slice(0, 20);
}
