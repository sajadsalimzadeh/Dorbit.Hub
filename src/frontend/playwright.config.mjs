import { defineConfig } from "@playwright/test";
import path from "node:path";
const data = path.resolve("../../artifacts/e2e", `run-${Date.now()}`);
export default defineConfig({
  testDir: "./e2e",
  outputDir: "../../artifacts/e2e-results",
  timeout: 60000,
  use: {
    baseURL: "http://127.0.0.1:5099",
    channel: "chrome",
    headless: true,
    viewport: { width: 1440, height: 1000 },
    screenshot: "only-on-failure",
  },
  webServer: {
    command: `dotnet ../backend/Dorbit.Hub/bin/Debug/net10.0/Dorbit.Hub.dll server start --urls http://127.0.0.1:5099 --data "${data}"`,
    url: "http://127.0.0.1:5099/health",
    reuseExistingServer: false,
    timeout: 30000,
  },
});
