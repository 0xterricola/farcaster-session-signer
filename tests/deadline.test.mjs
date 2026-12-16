import test from 'node:test';
import assert from 'node:assert/strict';

import {
    scheduleDeadline
} from '../src/deadline.mjs';

function fakeTimers(t) {
    const scheduled = [];
    const cancelled = [];

    t.mock.method(
        globalThis,
        'setTimeout',
        (callback, delay) => {
            const handle = {
                callback,
                delay,
                unrefCalled: false,

                unref() {
                    this.unrefCalled = true;
                }
            };

            scheduled.push(handle);
            return handle;
        }
    );

    t.mock.method(
        globalThis,
        'clearTimeout',
        handle => cancelled.push(handle)
    );

    return { scheduled, cancelled };
}

test('Early timer callbacks rearm until actual deadline', t => {
    const { scheduled } = fakeTimers(t);

    let remaining = 10.25;
    let expired = 0;

    const cancel = scheduleDeadline(
        () => remaining,
        () => { expired++; }
    );

    assert.equal(scheduled.length, 1);
    assert.equal(scheduled[0].delay, 11);

    // Timer wakes before either authoritative clock expires.
    remaining = 0.15;

    scheduled[0].callback();

    assert.equal(expired, 0);
    assert.equal(scheduled.length, 2);
    assert.equal(scheduled[1].delay, 1);

    // Repeated early callback must still not expire the key.
    remaining = 0.01;

    scheduled[1].callback();

    assert.equal(expired, 0);
    assert.equal(scheduled.length, 3);

    // Actual expiration.
    remaining = 0;

    scheduled[2].callback();

    assert.equal(expired, 1);

    // Duplicate callback cannot trigger termination twice.
    scheduled[2].callback();

    assert.equal(expired, 1);

    cancel();
});

test('Deadline cancellation suppresses stale callbacks', t => {
    const { scheduled, cancelled } = fakeTimers(t);

    let expired = 0;

    const cancel = scheduleDeadline(
        () => 100,
        () => { expired++; },
        { unref: true }
    );

    assert.equal(scheduled[0].unrefCalled, true);

    cancel();

    assert.equal(cancelled[0], scheduled[0]);

    scheduled[0].callback();

    assert.equal(expired, 0);
    assert.equal(scheduled.length, 1);
});
