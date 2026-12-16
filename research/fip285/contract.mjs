import { blake3 } from '@noble/hashes/blake3';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';

// Research-only draft identifier.
// Not an activated protocol constant.
export const DRAFT_KEY_TYPE = 2;

export const PUBLIC_KEY_BYTES = 1312;
export const SIGNATURE_BYTES = 2420;

const encoder = new TextEncoder();

function concat(...parts) {
    const result = new Uint8Array(
        parts.reduce((sum, part) => sum + part.length, 0)
    );

    let offset = 0;

    for (const part of parts) {
        result.set(part, offset);
        offset += part.length;
    }

    return result;
}

function requireBytes(value, length) {
    if (!(value instanceof Uint8Array)) {
        throw new TypeError('Expected bytes');
    }

    if (length !== undefined && value.length !== length) {
        throw new RangeError('Incorrect byte length');
    }
}

async function sha256(value) {
    return new Uint8Array(
        await crypto.subtle.digest('SHA-256', value)
    );
}

export function messageId(dataBytes) {
    requireBytes(dataBytes);

    return blake3(dataBytes, { dkLen: 20 });
}

export async function signingInput(dataBytes) {
    requireBytes(dataBytes);

    return concat(
        encoder.encode('farcaster:message:v1'),
        await sha256(dataBytes)
    );
}

export async function keyId(
    publicKey,
    draftKeyType = DRAFT_KEY_TYPE
) {
    requireBytes(publicKey, PUBLIC_KEY_BYTES);

    if (
        !Number.isInteger(draftKeyType) ||
        draftKeyType < 0 ||
        draftKeyType > 0xffffffff
    ) {
        throw new RangeError('Invalid key type');
    }

    const type = new Uint8Array(4);

    new DataView(type.buffer).setUint32(
        0,
        draftKeyType,
        false
    );

    return sha256(concat(
        encoder.encode('farcaster:key:v1'),
        type,
        publicKey
    ));
}

export function verifySignature(
    publicKey,
    input,
    signature
) {
    try {
        requireBytes(publicKey, PUBLIC_KEY_BYTES);
        requireBytes(input);
        requireBytes(signature, SIGNATURE_BYTES);

        // Pure ML-DSA, empty context.
        // Verification only; no private keys.
        return ml_dsa44.verify(
            publicKey,
            input,
            signature,
            new Uint8Array()
        ) === true;
    } catch {
        return false;
    }
}

function equal(a, b) {
    return a.length === b.length &&
        a.every((value, i) => value === b[i]);
}

export async function verifyDraftMessage({
    dataBytes,
    hash,
    signer,
    publicKey,
    signature,
    draftKeyType
}) {
    try {
        if (draftKeyType !== DRAFT_KEY_TYPE) {
            return false;
        }

        requireBytes(dataBytes);
        requireBytes(hash, 20);
        requireBytes(signer, 32);
        requireBytes(publicKey, PUBLIC_KEY_BYTES);
        requireBytes(signature, SIGNATURE_BYTES);

        const data = new Uint8Array(dataBytes);
        const pk = new Uint8Array(publicKey);
        const sig = new Uint8Array(signature);
        const expectedHash = new Uint8Array(hash);
        const expectedSigner = new Uint8Array(signer);

        if (!equal(messageId(data), expectedHash)) {
            return false;
        }

        if (!equal(
            await keyId(pk, draftKeyType),
            expectedSigner
        )) {
            return false;
        }

        return verifySignature(
            pk,
            await signingInput(data),
            sig
        );
    } catch {
        return false;
    }
}
