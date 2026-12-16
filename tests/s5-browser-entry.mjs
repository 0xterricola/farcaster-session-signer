import {
    runAdversarialSuite,
    freshSessionIdentity
} from './s5-suite.mjs';

// Test-only entry point. No live authorization or publishing.
globalThis.s5 = Object.freeze({
    runAdversarialSuite,
    freshSessionIdentity
});
