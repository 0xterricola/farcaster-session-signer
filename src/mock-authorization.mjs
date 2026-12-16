import {
    fromHex,
    validateBinding,
    sameBinding,
    mockRevocationDigest,
    requireCondition
} from './authorization-contract.mjs';

export function createMockAuthorizationAdapter() {
    const sessions = new Map();

    function receipt(status, binding) {
        return Object.freeze({
            mode: 'mock',
            status,
            binding
        });
    }

    function lookup(binding) {
        validateBinding(binding);

        const record = sessions.get(binding.sessionId);

        if (record) {
            requireCondition(
                sameBinding(record.binding, binding),
                'Session binding mismatch'
            );
        }

        return record;
    }

    return Object.freeze({
        mode: 'mock',

        async register(binding) {
            validateBinding(binding);

            requireCondition(
                !sessions.has(binding.sessionId),
                'Registration replay rejected'
            );

            sessions.set(binding.sessionId, {
                binding,
                revoked: false
            });

            return receipt('confirmed', binding);
        },

        async resolveRegistration(binding) {
            const record = lookup(binding);

            // Definitive absence exists only in this local model.
            return receipt(
                record ? 'confirmed' : 'absent',
                binding
            );
        },

        async revoke(binding, proof) {
            const record = lookup(binding);

            requireCondition(record, 'Unknown session');

            const publicKey = await crypto.subtle.importKey(
                'raw',
                fromHex(binding.publicKey),
                'Ed25519',
                false,
                ['verify']
            );

            const valid = await crypto.subtle.verify(
                'Ed25519',
                publicKey,
                proof,
                await mockRevocationDigest(binding)
            );

            requireCondition(
                valid,
                'Invalid mock revocation proof'
            );

            record.revoked = true;

            return receipt('revoked', binding);
        },

        async resolveRevocation(binding) {
            const record = lookup(binding);

            return receipt(
                record?.revoked ? 'revoked' : 'not-applied',
                binding
            );
        }
    });
}
