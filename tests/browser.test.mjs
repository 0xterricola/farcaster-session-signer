import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium, firefox, webkit } from "playwright";

const origin = "https://session-signer.test";

const sources = new Map(await Promise.all(
    ["session-key.mjs", "deadline.mjs"].map(async name => [
        `/src/${name}`,
        await readFile(
            new URL(`../src/${name}`, import.meta.url),
            "utf8"
        )
    ])
));

for (const [name, engine] of Object.entries({
    chromium, firefox, webkit
})) {
    test(`${name}: session key acceptance`, {
        timeout: 60_000
    }, async () => {
        const browser = await engine.launch({
            headless: true
        });

        try {
            const context = await browser.newContext();
            const unexpected = [];
            const pageErrors = [];

            await context.route("**/*", async route => {
                const url = new URL(route.request().url());

                if (url.origin !== origin ||
                    route.request().method() !== "GET") {
                    unexpected.push("unexpected request");
                    await route.abort();
                    return;
                }

                const headers = {
                    "cache-control": "no-store",
                    "content-security-policy":
                        "default-src 'none'; " +
                        "script-src 'self'; " +
                        "connect-src 'none'; " +
                        "base-uri 'none'; " +
                        "frame-ancestors 'none'; " +
                        "object-src 'none'"
                };

                if (url.pathname === "/") {
                    await route.fulfill({
                        status: 200,
                        contentType: "text/html",
                        headers,
                        body: "<!doctype html><title>Signer lab</title>"
                    });
                } else if (
                    sources.has(url.pathname)
                ) {
                    await route.fulfill({
                        status: 200,
                        contentType: "text/javascript",
                        headers,
                        body: sources.get(url.pathname)
                    });
                } else {
                    unexpected.push("unexpected resource");
                    await route.abort();
                }
            });

            const page = await context.newPage();

            page.on("pageerror", error => {
                pageErrors.push(error.message);
            });

            await page.goto(origin + "/");

            const results = await page.evaluate(async () => {
                const { createSessionKey } = await import(
                    location.origin + "/src/session-key.mjs"
                );

                const results = [];

                const check = (condition, reason) => {
                    if (!condition) {
                        throw new Error(reason);
                    }
                };

                const rejects = async operation => {
                    let rejected = false;

                    try {
                        await operation();
                    } catch {
                        rejected = true;
                    }

                    check(rejected, "Expected rejection");
                };

                const run = async (label, operation) => {
                    try {
                        await operation();
                        results.push({ label, ok: true });
                    } catch (error) {
                        results.push({
                            label,
                            ok: false,
                            error: String(error)
                        });
                    }
                };

                const create = () =>
                    createSessionKey({ lifetimeMs: 10_000 });

                const digest = n =>
                    new Uint8Array(20).fill(n);

                const verify = async (
                    signer, signature, input
                ) => {
                    const publicKey =
                        await crypto.subtle.importKey(
                            "raw",
                            signer.getPublicKey(),
                            "Ed25519",
                            false,
                            ["verify"]
                        );

                    return crypto.subtle.verify(
                        "Ed25519",
                        publicKey,
                        signature,
                        input
                    );
                };

                await run("secure browser context", async () => {
                    check(isSecureContext, "Insecure context");
                    check(!!crypto.subtle, "Web Crypto missing");
                });

                await run("actual private key non-extractable", async () => {
                    const subtle = crypto.subtle;
                    const original = subtle.generateKey;
                    const descriptor =
                        Object.getOwnPropertyDescriptor(
                            subtle, "generateKey"
                        );

                    let captured = null;
                    let signer = null;

                    Object.defineProperty(
                        subtle, "generateKey", {
                            configurable: true,
                            value: async function (...args) {
                                const pair =
                                    await original.apply(this, args);

                                captured = pair.privateKey;
                                return pair;
                            }
                        }
                    );

                    try {
                        signer = await create();

                        check(!!captured, "Key not captured by test");
                        check(
                            captured.extractable === false,
                            "Extractable key"
                        );

                        for (const format of ["pkcs8", "jwk"]) {
                            await rejects(() =>
                                subtle.exportKey(format, captured)
                            );
                        }
                    } finally {
                        signer?.dispose();
                        captured = null;

                        if (descriptor) {
                            Object.defineProperty(
                                subtle, "generateKey", descriptor
                            );
                        } else {
                            delete subtle.generateKey;
                        }
                    }
                });

                await run("multiple signatures and tamper rejection", async () => {
                    const signer = await create();

                    try {
                        check(
                            signer.getPublicKey().length === 32,
                            "Invalid public key length"
                        );

                        for (const n of [1, 2, 3]) {
                            const signature =
                                await signer.signDigest(digest(n));

                            check(
                                signature.length === 64,
                                "Invalid signature length"
                            );

                            check(
                                await verify(
                                    signer, signature, digest(n)
                                ),
                                "Valid signature rejected"
                            );

                            check(
                                !await verify(
                                    signer, signature, digest(n + 1)
                                ),
                                "Tampered digest accepted"
                            );
                        }
                    } finally {
                        signer.dispose();
                    }
                });

                await run("private key not exposed by interface", async () => {
                    const signer = await create();

                    try {
                        check(
                            Object.keys(signer).sort().join(",") ===
                            "dispose,getPublicKey,getStatus,signDigest",
                            "Unexpected public interface"
                        );

                        check(
                            Object.isFrozen(signer),
                            "Mutable interface"
                        );
                    } finally {
                        signer.dispose();
                    }
                });

                await run("independent keys and defensive copies", async () => {
                    const a = await create();
                    const b = await create();

                    try {
                        const expected = a.getPublicKey();

                        check(
                            expected.some(
                                (byte, i) =>
                                    byte !== b.getPublicKey()[i]
                            ),
                            "Duplicate key"
                        );

                        a.getPublicKey().fill(0);

                        check(
                            expected.every(
                                (byte, i) =>
                                    byte === a.getPublicKey()[i]
                            ),
                            "Mutable public key"
                        );
                    } finally {
                        a.dispose();
                        b.dispose();
                    }
                });

                await run("concurrent signing rejected", async () => {
                    const signer = await create();

                    try {
                        const attempts = await Promise.allSettled([
                            signer.signDigest(digest(1)),
                            signer.signDigest(digest(2))
                        ]);

                        check(
                            attempts[0].status === "fulfilled" &&
                            attempts[1].status === "rejected",
                            "Concurrent signing accepted"
                        );
                    } finally {
                        signer.dispose();
                    }
                });

                await run("input mutation isolated", async () => {
                    const signer = await create();

                    try {
                        const input = digest(7);
                        const pending = signer.signDigest(input);

                        input.fill(8);

                        check(
                            await verify(
                                signer, await pending, digest(7)
                            ),
                            "Signing input was mutated"
                        );
                    } finally {
                        signer.dispose();
                    }
                });

                await run("malformed input rejected", async () => {
                    const signer = await create();

                    try {
                        for (const input of [
                            null,
                            "digest",
                            new Uint8Array(19),
                            new Uint8Array(21)
                        ]) {
                            await rejects(() =>
                                signer.signDigest(input)
                            );
                        }

                        check(
                            signer.getStatus().phase === "ready",
                            "Invalid input corrupted session"
                        );
                    } finally {
                        signer.dispose();
                    }
                });

                await run("local expiration enforced", async () => {
                    const signer = await createSessionKey({
                        lifetimeMs: 20
                    });

                    await new Promise(
                        resolve => setTimeout(resolve, 100)
                    );

                    check(
                        signer.getStatus().reason === "expired",
                        "Expiration missing"
                    );

                    await rejects(() =>
                        signer.signDigest(digest(1))
                    );
                });

                await run("disposal suppresses in-flight result", async () => {
                    const signer = await create();
                    const pending = signer.signDigest(digest(1));

                    signer.dispose();
                    signer.dispose();

                    await rejects(() => pending);
                    await rejects(() =>
                        signer.signDigest(digest(2))
                    );

                    check(
                        signer.getStatus().phase === "closed",
                        "Session not closed"
                    );
                });

                await run("no persistent browser storage observed", async () => {
                    check(
                        localStorage.length === 0 &&
                        sessionStorage.length === 0,
                        "Web Storage modified"
                    );

                    if (typeof indexedDB.databases === "function") {
                        check(
                            (await indexedDB.databases()).length === 0,
                            "IndexedDB modified"
                        );
                    }

                    if ("caches" in globalThis) {
                        check(
                            (await caches.keys()).length === 0,
                            "Cache Storage modified"
                        );
                    }
                });

                return results;
            });

            for (const result of results) {
                console.log(
                    `${result.ok ? "PASS" : "FAIL"}: ` +
                    `${name} — ${result.label}` +
                    (result.error ? `: ${result.error}` : "")
                );
            }

            assert.equal(results.length, 11);

            assert.deepEqual(
                results.filter(result => !result.ok),
                []
            );

            const freshKey = () => page.evaluate(async () => {
                const { createSessionKey } = await import(
                    location.origin + "/src/session-key.mjs"
                );

                const signer = await createSessionKey({
                    lifetimeMs: 10_000
                });

                try {
                    return Array.from(signer.getPublicKey());
                } finally {
                    signer.dispose();
                }
            });

            const before = await freshKey();

            await page.reload();

            const after = await freshKey();

            assert.notDeepEqual(before, after);
            assert.deepEqual(await context.cookies(), []);
            assert.deepEqual(unexpected, []);
            assert.deepEqual(pageErrors, []);

            console.log(`PASS: ${name} — reload generates fresh key`);
            console.log(`PASS: ${name} — no external network requests`);

            await context.close();
        } finally {
            await browser.close();
        }
    });
}
