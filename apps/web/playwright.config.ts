import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  workers: 1, // tests share one seeded stack and one approval
  timeout: 60_000,
  expect: { timeout: 15_000 },
  use: { baseURL: "http://localhost:3001", channel: process.env.PW_CHROMIUM ? undefined : "chrome", trace: "retain-on-failure" },
  webServer: process.env.PROD_URL ? undefined : { command: "pnpm dev", url: "http://localhost:3001/login", reuseExistingServer: true, timeout: 120_000 },
});
