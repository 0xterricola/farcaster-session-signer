import fixture from '../tests/fixtures/fip285-mldsa44.json';

import {
    messageId,
    keyId,
    verifyDraftMessage
} from '../research/fip285/contract.mjs';

import {
    probeNativeMldsa44
} from '../research/fip285/native-probe.mjs';

const el = id => document.getElementById(id);

function bytes(hex) {
    if (
        typeof hex !== 'string' ||
        !/^(?:[a-f0-9]{2})+$/.test(hex)
    ) {
        throw new Error('Invalid public fixture');
    }

    return Uint8Array.from(
        hex.match(/../g),
        byte => parseInt(byte, 16)
    );
}

function hex(value) {
    return Array.from(
        value,
        byte => byte.toString(16).padStart(2, '0')
    ).join('');
}

function vector() {
    return {
        draftKeyType: fixture.draftKeyType,
        dataBytes: bytes(fixture.dataBytes),
        hash: bytes(fixture.hash),
        signer: bytes(fixture.signer),
        publicKey: bytes(fixture.publicKey),
        signature: bytes(fixture.signature)
    };
}

function status(id, state, message) {
    const target = el(id);
    target.dataset.state = state;
    target.textContent = message;
}

function details(id, value) {
    el(id).textContent = JSON.stringify(value, null, 2);
}

let busy = false;

async function run(operation) {
    if (busy) return;

    busy = true;

    for (const id of ['mutation', 'verify', 'native']) {
        el(id).disabled = true;
    }

    try {
        await operation();
    } finally {
        busy = false;

        for (const id of ['mutation', 'verify', 'native']) {
            el(id).disabled = false;
        }
    }
}

el('fixture-text').textContent =
    'Generator: ' + fixture.generator;

details('fixture', fixture);

el('mutation').addEventListener('change', () => {
    status('verify-result', 'idle', 'Not tested');
    el('verify-details').textContent = '';
});

el('verify').addEventListener('click', () => {
    void run(async () => {
        status('verify-result', 'running', 'Verifying…');

        el('verify-details').textContent = '';

        try {
            const v = vector();
            const scenario = el('mutation').value;

            switch (scenario) {
                case 'valid':
                    break;

                case 'data':
                    v.dataBytes[v.dataBytes.length - 1] ^= 1;
                    break;

                case 'rehash':
                    v.dataBytes[v.dataBytes.length - 1] ^= 1;
                    v.hash = messageId(v.dataBytes);
                    break;

                case 'signature':
                    v.signature[0] ^= 1;
                    break;

                case 'key':
                    v.publicKey[0] ^= 1;
                    v.signer = await keyId(
                        v.publicKey,
                        v.draftKeyType
                    );
                    break;

                default:
                    throw new Error('Unknown verification scenario');
            }

            const start = performance.now();
            const valid = await verifyDraftMessage(v);
            const elapsed = performance.now() - start;

            const expected = scenario === 'valid';

            if (valid !== expected) {
                throw new Error('Unexpected verification result');
            }

            details('verify-details', {
                scenario,
                valid,
                messageId: hex(v.hash),
                signerId: hex(v.signer),
                elapsedMs: Number(elapsed.toFixed(3))
            });

            status(
                'verify-result',
                valid ? 'valid' : 'rejected',
                valid
                    ? 'PASS — signature verified'
                    : 'PASS — tampered envelope rejected'
            );
        } catch {
            status(
                'verify-result',
                'error',
                'FAIL — verification test failed'
            );
        }
    });
});

el('native').addEventListener('click', () => {
    void run(async () => {
        status('native-result', 'running', 'Testing native signing…');

        el('native-details').textContent = '';

        try {
            if (!isSecureContext || !crypto.subtle) {
                throw new Error('Secure Web Crypto unavailable');
            }

            const result = await probeNativeMldsa44(fixture);

            // Render only the explicitly public probe report.
            details('native-details', {
                status: result.status,
                algorithm: result.algorithm,
                reason: result.reason,
                checks: result.checks,
                deniedExports: result.deniedExports,
                publicKeyBytes: result.publicKeyBytes,
                signatureBytes: result.signatureBytes,
                signingEnabled: false
            });

            if (result.status === 'unsupported') {
                status(
                    'native-result',
                    'unsupported',
                    'Unsupported — verification-only mode'
                );
            } else if (result.status === 'interoperable') {
                status(
                    'native-result',
                    'interoperable',
                    'PASS — native signature independently verified'
                );
            } else {
                throw new Error('Unknown capability result');
            }
        } catch {
            status(
                'native-result',
                'error',
                'FAIL — native interoperability test failed'
            );
        }
    });
});
