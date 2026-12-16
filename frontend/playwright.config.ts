import { defineConfig } from "@playwright/test";
export default defineConfig({
  testDir: "./e2e",
  use: {
    baseURL: "http://127.0.0.1:5173",
    viewport: { width: 1440, height: 1000 },
  },
  workers: 1,
  reporter: "list",
  expect: {
    timeout: Number(process.env.AUTOSHIELD_E2E_EXPECT_TIMEOUT_MS ?? "5000"),
  },
  timeout: Number(process.env.AUTOSHIELD_E2E_TIMEOUT_MS ?? "30000"),
});
