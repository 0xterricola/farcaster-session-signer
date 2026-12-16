import assert from 'node:assert/strict';

import {
    mkdtempSync,
    readFileSync,
    writeFileSync,
    rmSync
} from 'node:fs';

import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';

import { Message } from '@farcaster/core';
import { blake3 } from 'hash-wasm';

import {
    generateFixture
} from '../../tests/s3-fixture.mjs';

const openssl = process.env.OPENSSL_BIN || 'openssl';

const run = (...args) => execFileSync(
    openssl,
    args,
    { timeout: 15000 }
);

const sha256 = bytes => createHash('sha256')
    .update(bytes)
    .digest();

process.umask(0o077);

const directory = mkdtempSync(
    join(tmpdir(), 'session-signer-pq-')
);

try {
    const privatePath = join(directory, 'private.pem');
    const publicPath = join(directory, 'public.der');
    const inputPath = join(directory, 'input.bin');
    const signaturePath = join(directory, 'signature.bin');

    const fixture = await generateFixture();

    const classical = Message.decode(
        Uint8Array.from(fixture.envelope)
    );

    const data = Buffer.from(classical.dataBytes);

    // Independent Node implementation of draft signing input.
    const input = Buffer.concat([
        Buffer.from('farcaster:message:v1', 'ascii'),
        sha256(data)
    ]);

    writeFileSync(inputPath, input);

    run(
        'genpkey',
        '-algorithm', 'ML-DSA-44',
        '-out', privatePath
    );

    run(
        'pkey',
        '-in', privatePath,
        '-pubout',
        '-outform', 'DER',
        '-out', publicPath
    );

    const der = readFileSync(publicPath);

    // ML-DSA-44 SubjectPublicKeyInfo:
    // OID 2.16.840.1.101.3.4.3.17
    const prefix = Buffer.from(
        '30820532300b06096086480165030403110382052100',
        'hex'
    );

    assert.deepEqual(
        der.subarray(0, prefix.length),
        prefix
    );

    const publicKey = der.subarray(prefix.length);

    assert.equal(publicKey.length, 1312);

    run(
        'pkeyutl',
        '-sign',
        '-rawin',
        '-inkey', privatePath,
        '-in', inputPath,
        '-out', signaturePath
    );

    const signature = readFileSync(signaturePath);

    assert.equal(signature.length, 2420);

    run(
        'pkeyutl',
        '-verify',
        '-rawin',
        '-pubin',
        '-keyform', 'DER',
        '-inkey', publicPath,
        '-in', inputPath,
        '-sigfile', signaturePath
    );

    const type = Buffer.alloc(4);
    type.writeUInt32BE(2);

    const signer = sha256(Buffer.concat([
        Buffer.from('farcaster:key:v1', 'ascii'),
        type,
        publicKey
    ]));

    const hash = await blake3(data, 160);

    assert.equal(
        hash,
        Buffer.from(classical.hash).toString('hex')
    );

    const vector = {
        specification: 'FIP-285-draft',
        algorithm: 'ML-DSA-44',
        generator: run('version').toString().trim(),
        draftKeyType: 2,
        context: '',
        dataBytes: data.toString('hex'),
        hash,
        signingInput: input.toString('hex'),
        signer: signer.toString('hex'),
        publicKey: publicKey.toString('hex'),
        signature: signature.toString('hex')
    };

    writeFileSync(
        'tests/fixtures/fip285-mldsa44.json',
        JSON.stringify(vector, null, 2) + '\n'
    );

    console.log('PASS: native OpenSSL ML-DSA-44 signing');
    console.log('PASS: native OpenSSL signature verification');
    console.log('PASS: classical message ID preserved');
    console.log('PASS: public interoperability vector generated');
} finally {
    rmSync(directory, {
        recursive: true,
        force: true
    });

    console.log('PASS: temporary synthetic key files removed');
}
