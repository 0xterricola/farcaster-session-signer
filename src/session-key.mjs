import { scheduleDeadline } from './deadline.mjs';

// Internal cryptographic primitive, not an authorized
// Farcaster message-signing interface.

export async function createSessionKey({ lifetimeMs }) {
    if (!Number.isSafeInteger(lifetimeMs) ||
        lifetimeMs <= 0 ||
        lifetimeMs > 300_000) {
        throw new TypeError("Invalid local lifetime");
    }

    let { privateKey, publicKey } =
        await crypto.subtle.generateKey(
            "Ed25519",
            false,
            ["sign", "verify"]
        );

    if (privateKey.extractable) {
        throw new Error("Private key must be non-extractable");
    }

    const publicBytes = new Uint8Array(
        await crypto.subtle.exportKey("raw", publicKey)
    );

    const monotonicDeadline = performance.now() + lifetimeMs;
    const wallDeadline = Date.now() + lifetimeMs;

    let phase = "ready";
    let reason = null;
    let cancelExpiry;

    function terminate(cause) {
        if (phase === "closed") return;

        privateKey = null;
        phase = "closed";
        reason = cause;
        cancelExpiry?.();
    }

    function checkExpiry() {
        if (phase !== "closed" &&
            (performance.now() >= monotonicDeadline ||
             Date.now() >= wallDeadline)) {
            terminate("expired");
        }
    }

    cancelExpiry = scheduleDeadline(
        () => Math.min(
            monotonicDeadline - performance.now(),
            wallDeadline - Date.now()
        ),
        () => terminate("expired"),
        { unref: true }
    );

    async function signDigest(digest) {
        checkExpiry();

        if (phase === "closed") {
            throw new Error("Session closed");
        }

        if (phase !== "ready") {
            throw new Error("Signing operation in progress");
        }

        if (!(digest instanceof Uint8Array) ||
            digest.byteLength !== 20) {
            throw new TypeError("Invalid Ed25519 message digest");
        }

        const input = new Uint8Array(digest);

        phase = "signing";

        try {
            const signature = new Uint8Array(
                await crypto.subtle.sign(
                    "Ed25519",
                    privateKey,
                    input
                )
            );

            checkExpiry();

            if (phase !== "signing") {
                throw new Error("Session ended during signing");
            }

            if (signature.length !== 64) {
                terminate("invalid_signature");
                throw new Error("Invalid signature length");
            }

            return signature;
        } finally {
            if (phase === "signing") {
                phase = "ready";
            }
        }
    }

    return Object.freeze({
        getPublicKey() {
            return publicBytes.slice();
        },

        getStatus() {
            checkExpiry();
            return Object.freeze({ phase, reason });
        },

        signDigest,

        dispose() {
            terminate("disposed");
        }
    });
}
