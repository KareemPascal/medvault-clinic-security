import { defineConfig } from 'vitest/config'

// Firestore security-rules tests. They need the Firestore emulator, so they
// are kept out of the default `npm test` run. Use `npm run test:rules`.
export default defineConfig({
  test: {
    environment: 'node',
    include: ['rules-tests/**/*.test.js'],
    testTimeout: 20000,
    fileParallelism: false
  }
})
