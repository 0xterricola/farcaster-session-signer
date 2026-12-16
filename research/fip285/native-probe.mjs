import {
    messageId,
    signingInput,
    keyId,
    verifyDraftMessage
} from './contract.mjs';

const algorithm = 'ML-DSA-44';

function check(condition, message) {
    if (!condition) throw new Error(message);
}

function decode(hex) {
    check(
        typeof hex === 'string' &&
        /^(?:[a-f0-9]{2})+$/.test(hex),
        'Invalid public fixture'
    );

    return Uint8Array.from(
        hex.match(/../g),
        value => parseInt(value, 16)
    );
}

async function expectExportDenied(subtle, key, format) {
    let rejection;

    try {
        await subtle.exportKey(format, key);
    } catch (error) {
        rejection = error;
    }

    check(
        rejection !== undefined,
        `Private key unexpectedly exportable: ${format}`
    );

    check(
        rejection.name === 'InvalidAccessError' ||
        rejection.name === 'NotSupportedError',
        `Unexpected private export result: ${format}`
    );

    return {
        format,
        rejection: rejection.name
    };
}

// Research-only probe. No signing capability or private
// key handle is returned to callers.
export async function probeNativeMldsa44(fixture) {
    const subtle = crypto.subtle;

    let pair;

    try {
        pair = await subtle.generateKey(
            algorithm,
            false,
            ['sign', 'verify']
        );
    } catch (error) {
        if (error.name !== 'NotSupportedError') {
            throw error;
        }

        return {
            status: 'unsupported',
            algorithm,
            reason: 'Native key generation unavailable',
            signingEnabled: false
        };
    }

    const checks = [];

    try {
        check(
            pair.privateKey.type === 'private',
            'Invalid private key type'
        );

        check(
            pair.privateKey.extractable === false,
            'Private key must be non-extractable'
        );

        check(
            pair.privateKey.algorithm.name === algorithm,
            'Unexpected private key algorithm'
        );

        check(
            pair.privateKey.usages.length === 1 &&
            pair.privateKey.usages[0] === 'sign',
            'Unexpected private key usages'
        );

        checks.push('non-extractable native private key');

        const deniedExports = [];

        for (const format of [
            'raw-seed',
            'pkcs8',
            'jwk',
            'raw-private',
            'raw'
        ]) {
            deniedExports.push(
                await expectExportDenied(
                    subtle,
                    pair.privateKey,
                    format
                )
            );
        }

        check(
            deniedExports.find(
                result => result.format === 'pkcs8'
            ).rejection === 'InvalidAccessError',
            'PKCS8 non-extractability not demonstrated'
        );

        checks.push('private key export rejected');

        const publicKey = new Uint8Array(
            await subtle.exportKey(
                'raw-public',
                pair.publicKey
            )
        );

        check(
            publicKey.length === 1312,
            'Incorrect public key length'
        );

        checks.push('native raw public key interoperability');

        const dataBytes = decode(fixture.dataBytes);
        const input = await signingInput(dataBytes);

        const parameters = {
            name: algorithm,
            context: new Uint8Array()
        };

        // OpenSSL-generated vector -> native Web Crypto.
        const externalKey = await subtle.importKey(
            'raw-public',
            decode(fixture.publicKey),
            algorithm,
            false,
            ['verify']
        );

        check(
            await subtle.verify(
                parameters,
                externalKey,
                decode(fixture.signature),
                input
            ),
            'Native verifier rejected OpenSSL fixture'
        );

        checks.push('OpenSSL to native verification');

        // Native Web Crypto -> independent Noble verifier.
        const signature = new Uint8Array(
            await subtle.sign(
                parameters,
                pair.privateKey,
                input
            )
        );

        check(
            signature.length === 2420,
            'Incorrect native signature length'
        );

        const envelope = {
            draftKeyType: fixture.draftKeyType,
            dataBytes,
            hash: messageId(dataBytes),
            signer: await keyId(
                publicKey,
                fixture.draftKeyType
            ),
            publicKey,
            signature
        };

        check(
            await verifyDraftMessage(envelope),
            'Independent verifier rejected native signature'
        );

        checks.push('native to independent verification');

        check(
            await subtle.verify(
                parameters,
                pair.publicKey,
                signature,
                input
            ),
            'Native self-verification failed'
        );

        checks.push('native self-verification');

        const tampered = signature.slice();
        tampered[0] ^= 1;

        check(
            !(await subtle.verify(
                parameters,
                pair.publicKey,
                tampered,
                input
            )),
            'Tampered native signature accepted'
        );

        checks.push('tampered native signature rejected');

        const wrongDomain = input.slice();
        wrongDomain[0] ^= 1;

        check(
            !(await subtle.verify(
                parameters,
                pair.publicKey,
                signature,
                wrongDomain
            )),
            'Wrong signing domain accepted'
        );

        checks.push('wrong signing domain rejected');

        check(
            !(await subtle.verify(
                {
                    name: algorithm,
                    context: new Uint8Array([1])
                },
                pair.publicKey,
                signature,
                input
            )),
            'Incorrect ML-DSA context accepted'
        );

        checks.push('incorrect ML-DSA context rejected');

        return {
            status: 'interoperable',
            algorithm,
            checks,
            deniedExports,
            publicKeyBytes: publicKey.length,
            signatureBytes: signature.length,
            signingEnabled: false
        };
    } finally {
        // Drop local references. This does not establish
        // physical zeroization of native key memory.
        pair = null;
    }
}
