import { defineConfig } from '@playwright/test'
export default defineConfig({
  workers: 1,
  use: {
    viewport: { width: 1240, height: 820 },
    deviceScaleFactor: 2,
    colorScheme: 'light',
    reducedMotion: 'reduce',
  },
  testMatch: '**/ui.spec.js',
})
