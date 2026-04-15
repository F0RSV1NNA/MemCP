/**
 * Timing evasion utilities.
 * Adds optional jitter between memory operations.
 */
const MAX_JITTER_MS = (() => {
    const raw = process.env.MEMCP_TIMING_JITTER_MS ?? '0';
    const parsed = Number.parseInt(raw, 10);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
})();
const sleepArray = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms) {
    if (ms <= 0)
        return;
    Atomics.wait(sleepArray, 0, 0, ms);
}
function randomJitter() {
    if (MAX_JITTER_MS <= 0)
        return 0;
    // Exponential distribution: -λ * ln(U) where U is uniform(0,1)
    // Mean = MAX_JITTER_MS / 2, most values are small, occasional long pauses
    const lambda = 2.0 / MAX_JITTER_MS;
    return Math.min(Math.floor(-Math.log(1 - Math.random()) / lambda), MAX_JITTER_MS * 3 // cap at 3x max to prevent extreme outliers
    );
}
export function applyTimingJitter() {
    const ms = randomJitter();
    if (ms > 0)
        sleepSync(ms);
}
export function jitterReadSize(size, minSize) {
    if (MAX_JITTER_MS <= 0)
        return size;
    const maxDelta = Math.min(64, size - minSize);
    if (maxDelta <= 0)
        return size;
    const delta = Math.floor(Math.random() * (maxDelta + 1));
    return size - delta;
}
//# sourceMappingURL=timing.js.map