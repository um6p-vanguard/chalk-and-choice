import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests", fullyParallel: false, workers: 1,
  reporter: "list", timeout: 30000,
  use: {
    baseURL: "http://127.0.0.1:3109",
    browserName: "chromium",
    launchOptions: { executablePath: process.env.CHROME_BIN || "/usr/bin/google-chrome", args: ["--no-sandbox"] },
    trace: "retain-on-failure",
  },
  webServer: {
    command: "npm run start -- --port 3109",
    url: "http://127.0.0.1:3109/computorium",
    reuseExistingServer: false,
    timeout: 60000,
    env: { NEXT_TELEMETRY_DISABLED: "1" },
  },
});
