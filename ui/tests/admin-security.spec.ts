import { expect, test } from "@playwright/test";

test("settings and admin shows security and secret rotation health", async ({ page }) => {
  let calls = 0;
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/security-health") {
      calls += 1;
      return route.fulfill({
        status: 200,
        json: {
          status: "attention",
          checks: [
            { key: "command_signing_key", label: "Command signing key", status: "ok", configured: true, detail: "Configured (required, HMAC command signing and agent tokens)" },
            { key: "jwt_secret", label: "JWT session secret", status: "warning", configured: true, detail: "JWT signatures use the command signing key fallback" },
            { key: "transport_tls", label: "Agent transport TLS/mTLS", status: "ok", configured: true, detail: "gRPC TLS enabled and required; client CA configured" },
          ],
          warnings: ["JWT session secret falls back to JANUS_COMMAND_SIGNING_KEY; set a distinct JANUS_JWT_SECRET(_FILE)"],
          rotation_guide: [
            { key: "jwt_secret", environment: "JANUS_JWT_SECRET / JANUS_JWT_SECRET_FILE", notes: "Rotating invalidates existing dashboard sessions; all users must log in again." },
            { key: "secret_encryption_key", environment: "JANUS_SECRET_ENCRYPTION_KEY / JANUS_SECRET_ENCRYPTION_KEY_FILE", notes: "Encrypts tenant LLM API keys; rotating requires re-entering tenant secrets." },
          ],
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Security & secret rotation health" })).toBeVisible();
  await expect(page.getByText("Attention required")).toBeVisible();
  await expect(page.getByRole("table", { name: "Security configuration checks" })).toContainText("Command signing key");
  await expect(page.getByRole("table", { name: "Security configuration checks" })).toContainText("JWT signatures use the command signing key fallback");
  await expect(page.getByText(/Configuration warnings/)).toBeVisible();
  await expect(page.getByText(/set a distinct JANUS_JWT_SECRET/)).toBeVisible();
  await expect(page.getByRole("table", { name: "Secret rotation guide" })).toContainText("JANUS_SECRET_ENCRYPTION_KEY / JANUS_SECRET_ENCRYPTION_KEY_FILE");
  await expect(page.getByRole("table", { name: "Secret rotation guide" })).toContainText("Rotating invalidates existing dashboard sessions");
  expect(calls).toBeGreaterThanOrEqual(1);
  const before = calls;
  await page.getByRole("button", { name: "Refresh security health" }).click();
  await expect.poll(() => calls).toBeGreaterThan(before);
});
