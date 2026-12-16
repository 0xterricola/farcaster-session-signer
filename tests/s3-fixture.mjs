import {
    FarcasterNetwork
} from '@farcaster/core';

import { createSessionKey } from '../src/session-key.mjs';
import {
    createSignedCast
} from '../src/farcaster-message.mjs';

export const fixture = Object.freeze({
    fid: 424242,
    network: FarcasterNetwork.TESTNET,
    timestamp: 100000000,
    text: 'Session signer interoperability — offline test.'
});

export async function generateFixture() {
    const key = await createSessionKey({
        lifetimeMs: 30000
    });

    try {
        const publicKey = await key.getPublicKey();
        const envelope = await createSignedCast(key, fixture);

        return {
            publicKey: Array.from(publicKey),
            envelope: Array.from(envelope)
        };
    } finally {
        await key.dispose();
    }
}
