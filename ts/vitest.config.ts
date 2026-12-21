import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: 'unit',
          include: ['test/**/*.test.ts'],
          environment: 'node',
        },
      },
      {
        resolve: {
          alias: {
            '@eleven-am/isis-sdk/node': fileURLToPath(new URL('./src/node.ts', import.meta.url)),
            '@eleven-am/isis-sdk': fileURLToPath(new URL('./src/index.ts', import.meta.url)),
          },
        },
        test: {
          name: 'integration',
          globalSetup: ['integration/global.ts'],
          fileParallelism: false,
          include: ['integration/**/*.test.ts'],
          environment: 'node',
          testTimeout: 60_000,
          hookTimeout: 120_000,
        },
      },
    ],
  },
});
