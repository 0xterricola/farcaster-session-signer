import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import {
    probeNativeMldsa44
} from '../research/fip285/native-probe.mjs';

const fixture = JSON.parse(
    readFileSync(
        new URL(
            './fixtures/fip285-mldsa44.json',
            import.meta.url
        ),
        'utf8'
    )
);

test('Node native ML-DSA-44 capability', async () => {
    const result = await probeNativeMldsa44(fixture);

    assert.ok([
        'unsupported',
        'interoperable'
    ].includes(result.status));

    assert.equal(result.signingEnabled, false);

    if (result.status === 'interoperable') {
        assert.equal(result.checks.length, 9);
        assert.equal(result.deniedExports.length, 5);
        assert.equal(result.publicKeyBytes, 1312);
        assert.equal(result.signatureBytes, 2420);
    }

    console.log(
        'CAPABILITY: Node ' +
        process.version + ' ' +
        JSON.stringify(result)
    );
});
