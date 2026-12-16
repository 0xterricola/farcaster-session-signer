// Timers are wake-up mechanisms, not authoritative clocks.
// Never treat an early callback as proof of expiration.

export function scheduleDeadline(
    remaining,
    onDeadline,
    { unref = false } = {}
) {
    let timer;
    let cancelled = false;

    function arm() {
        timer = setTimeout(
            onDeadlineTimer,
            Math.max(1, Math.ceil(remaining()))
        );

        if (unref) timer?.unref?.();
    }

    function onDeadlineTimer() {
        if (cancelled) return;

        if (remaining() > 0) {
            arm();
            return;
        }

        cancelled = true;
        onDeadline();
    }

    arm();

    return function cancelDeadline() {
        cancelled = true;
        clearTimeout(timer);
    };
}
