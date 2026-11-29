import { defineConfig } from 'vitest/config';
import { testEnv } from './tests/testEnv.js';

export default defineConfig({
  test: {
    globalSetup: ['./tests/globalSetup.ts'],
    env: testEnv,
    testTimeout: 30_000,
    hookTimeout: 120_000,
    fileParallelism: false,
  },
});
