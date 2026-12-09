import { defineConfig } from "@playwright/test";

// Runs against the demo image, which serves the console, the API and the recorded cases.
export default defineConfig({
  testDir: "e2e",
  use: { baseURL: process.env.BASE_URL ?? "http://127.0.0.1:8000" },
});
