import test from "node:test";
import assert from "node:assert/strict";
import { createSessionKey } from "../src/session-key.mjs";

const create = () =>
    createSessionKey({ lifetimeMs: 10_000 });

const digest = n => new Uint8Array(20).fill(n);

async function verify(signer, signature, input) {
    const key = await crypto.subtle.importKey(
        "raw",
        signer.getPublicKey(),
        "Ed25519",
        false,
        ["verify"]
    );

    return crypto.subtle.verify(
        "Ed25519", key, signature, input
    );
}

test("Web Crypto denies private key export", async () => {
    const pair = await crypto.subtle.generateKey(
        "Ed25519", false, ["sign", "verify"]
    );

    assert.equal(pair.privateKey.extractable, false);

    await assert.rejects(
        crypto.subtle.exportKey("pkcs8", pair.privateKey)
    );
});

test("session supports multiple valid signatures", async () => {
    const signer = await create();

    try {
        for (const n of [1, 2, 3]) {
            const signature = await signer.signDigest(digest(n));

            assert.equal(signature.length, 64);
            assert.equal(
                await verify(signer, signature, digest(n)),
                true
            );

            assert.equal(
                await verify(signer, signature, digest(n + 1)),
                false
            );
        }
    } finally {
        signer.dispose();
    }
});

test("private key not exposed by interface", async () => {
    const signer = await create();

    try {
        assert.deepEqual(
            Object.keys(signer).sort(),
            [
                "dispose",
                "getPublicKey",
                "getStatus",
                "signDigest"
            ]
        );

        assert.equal(Object.isFrozen(signer), true);
    } finally {
        signer.dispose();
    }
});

test("independent sessions generate distinct keys", async () => {
    const a = await create();
    const b = await create();

    try {
        assert.notDeepEqual(
            a.getPublicKey(),
            b.getPublicKey()
        );
    } finally {
        a.dispose();
        b.dispose();
    }
});

test("public key returned as defensive copy", async () => {
    const signer = await create();

    try {
        const expected = signer.getPublicKey();
        signer.getPublicKey().fill(0);

        assert.deepEqual(signer.getPublicKey(), expected);
    } finally {
        signer.dispose();
    }
});

test("digest mutation cannot change signing input", async () => {
    const signer = await create();

    try {
        const input = digest(7);
        const pending = signer.signDigest(input);

        input.fill(8);

        const signature = await pending;

        assert.equal(
            await verify(signer, signature, digest(7)),
            true
        );
    } finally {
        signer.dispose();
    }
});

test("concurrent signing rejected", async () => {
    const signer = await create();

    try {
        const results = await Promise.allSettled([
            signer.signDigest(digest(1)),
            signer.signDigest(digest(2))
        ]);

        assert.equal(results[0].status, "fulfilled");
        assert.equal(results[1].status, "rejected");

        assert.equal(signer.getStatus().phase, "ready");
    } finally {
        signer.dispose();
    }
});

test("malformed digest rejected", async () => {
    const signer = await create();

    try {
        for (const input of [
            null,
            "digest",
            new Uint8Array(19),
            new Uint8Array(21)
        ]) {
            await assert.rejects(signer.signDigest(input));
        }

        assert.equal(signer.getStatus().phase, "ready");
    } finally {
        signer.dispose();
    }
});

test("invalid lifetime rejected", async () => {
    for (const lifetimeMs of [
        -1, 0, NaN, Infinity, 1.5, 300_001
    ]) {
        await assert.rejects(
            createSessionKey({ lifetimeMs })
        );
    }
});

test("expired session rejects signing", async () => {
    const signer = await createSessionKey({
        lifetimeMs: 20
    });

    await new Promise(resolve => setTimeout(resolve, 80));

    assert.deepEqual(signer.getStatus(), {
        phase: "closed",
        reason: "expired"
    });

    await assert.rejects(signer.signDigest(digest(1)));
});

test("disposal is permanent and idempotent", async () => {
    const signer = await create();

    signer.dispose();
    signer.dispose();

    assert.deepEqual(signer.getStatus(), {
        phase: "closed",
        reason: "disposed"
    });

    await assert.rejects(signer.signDigest(digest(1)));
});

test("disposal suppresses in-flight signature", async () => {
    const signer = await create();

    const pending = signer.signDigest(digest(1));

    signer.dispose();

    await assert.rejects(pending);
    await assert.rejects(signer.signDigest(digest(2)));
});
