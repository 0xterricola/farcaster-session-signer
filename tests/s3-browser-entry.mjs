import { generateFixture } from './s3-fixture.mjs';

// Test harness only. No private key or signer handle exposed.
globalThis.generateS3Fixture = generateFixture;
