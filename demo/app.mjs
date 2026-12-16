import { Message, FarcasterNetwork } from '@farcaster/core';

import {
    createAuthorizedSession
} from '../src/authorized-session.mjs';

import {
    createMockAuthorizationAdapter
} from '../src/mock-authorization.mjs';

import {
    validateReferenceCast
} from '../src/farcaster-message.mjs';

import { toHex } from '../src/authorization-contract.mjs';

const $ = id => document.getElementById(id);

let session = null;
let intent = null;
let busy = false;
let monotonicDeadline = 0;

function write(id, value) {
    $(id).textContent = String(value);
}

function json(id, value) {
    write(id, JSON.stringify(value, null, 2));
}

function render() {
    const status = session?.getStatus();
    const active = status?.ordinarySigningEnabled === true;

    write('phase', status?.phase ?? 'none');
    write('registration', status?.registration ?? 'not-started');
    write('revocation', status?.revocation ?? 'not-started');
    write('disposition', status?.networkDisposition ?? 'no-registration');
    write('signing', active ? 'enabled' : 'disabled');

    write('retention', !status
        ? 'none'
        : status.keyRetained ? 'retained' : 'disposed');

    const remaining = status && status.phase !== 'closed'
        ? Math.max(0, Math.min(
            session.getRegistrationIntent().localSigningDeadline - Date.now(),
            monotonicDeadline - performance.now()
        ))
        : 0;

    write('remaining', status
        ? `${Math.ceil(remaining / 1000)}s`
        : '—');

    if (!active && !busy) {
        intent = null;
        write('intent', 'No prepared intent');
    }

    const fresh = !session || status.phase === 'closed';

    $('generate').disabled = busy || !fresh;
    $('scenario').disabled = busy || !fresh;
    $('lifetime').disabled = busy || !fresh;
    $('register').disabled = busy || status?.phase !== 'new';
    $('prepare').disabled = busy || !active;
    $('sign').disabled = busy || !active || !intent;
    $('cast').disabled = busy || !active;
    $('close').disabled = busy || fresh;
}

function action(id, fn) {
    $(id).addEventListener('click', async () => {
        if (busy) return;

        busy = true;
        render();

        try {
            await fn();
        } catch (error) {
            write('result', error.message);
        } finally {
            busy = false;
            render();
        }
    });
}

function adapterFor(scenario) {
    const base = createMockAuthorizationAdapter();

    return Object.freeze({
        ...base,

        async register(binding) {
            const receipt = await base.register(binding);

            if (scenario === 'registration') {
                throw new Error('Simulated lost registration receipt');
            }

            return receipt;
        },

        async revoke(binding, proof) {
            const receipt = await base.revoke(binding, proof);

            if (scenario === 'revocation') {
                throw new Error('Simulated lost revocation receipt');
            }

            return receipt;
        }
    });
}

action('generate', async () => {
    const signingLifetimeMs = Number($('lifetime').value);

    monotonicDeadline = performance.now() + signingLifetimeMs;

    session = await createAuthorizedSession({
        fid: 424242,
        network: FarcasterNetwork.TESTNET,
        signingLifetimeMs,
        revocationWindowMs: 30000,
        adapter: adapterFor($('scenario').value)
    });

    intent = null;

    json('binding', session.getRegistrationIntent());

    write('wire', '');
    write('message', 'No signed message');
    write('verification', 'Not generated');
    write('result', 'Fresh local key generated. Registration required.');
});

action('register', async () => {
    const status = await session.register(
        session.getRegistrationIntent()
    );

    write('result', status.ordinarySigningEnabled
        ? 'Mock registration confirmed.'
        : 'Registration unresolved or unavailable. Close to reconcile.');
});

$('cast').addEventListener('input', () => {
    intent = null;
    write('intent', 'Content changed. Prepare a new intent.');
    render();
});

action('prepare', async () => {
    intent = session.prepareCast({
        text: $('cast').value,
        timestamp: 100000000
    });

    json('intent', intent);
    write('result', 'Review the exact prepared intent before signing.');
});

action('sign', async () => {
    const approved = intent;
    intent = null;

    write('wire', '');
    write('message', 'No signed message');
    write('verification', 'Not generated');

    const wire = await session.signCast(approved);
    const message = Message.decode(wire);

    await validateReferenceCast(message);

    json('message', {
        fid: message.data.fid,
        network: message.data.network,
        type: message.data.type,
        timestamp: message.data.timestamp,
        text: message.data.castAddBody.text,
        hash: toHex(message.hash),
        signer: toHex(message.signer),
        signature: toHex(message.signature),
        dataBytes: toHex(message.dataBytes)
    });

    write('wire', toHex(wire));
    write('verification', 'PASS — local protocol validation');
    write('result', 'Genuine signed protobuf. Not submitted.');
});

action('close', async () => {
    intent = null;
    const status = await session.close();

    write('result', status.revocation === 'confirmed'
        ? 'Mock revocation confirmed. Local key disposed.'
        : `${status.networkDisposition}. ${status.reason ?? ''}`);
});

setInterval(render, 100);
render();
