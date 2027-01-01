import { expect, test } from "@playwright/test";

test("settings and admin shows guided setup checklist with status refresh", async ({ page }) => {
  let calls = 0;
  const first = {
    tenant_id: "default",
    ready: false,
    completed: 2,
    total: 6,
    steps: [
      { id: "database", title: "Database reachable", status: "complete", detail: "PostgreSQL is reachable and migrations are applied.", action: "#admin-system-heading" },
      { id: "secrets", title: "Secret configuration", status: "attention", detail: "1 secret configuration check(s) need attention; review security health and the rotation guide.", action: "#admin-security-health-heading" },
      { id: "transport_tls", title: "Agent transport TLS/mTLS", status: "complete", detail: "gRPC TLS enabled and required; client CA configured" },
      { id: "identity", title: "Single sign-on (optional)", status: "optional", optional: true, detail: "Using local users or environment credentials; configure OIDC SSO if required.", action: "#admin-oidc-heading" },
      { id: "agents", title: "Agent enrolled", status: "pending", detail: "No managed agents registered yet; mint an enrollment token and install an agent.", action: "#admin-enrollment-heading" },
      { id: "audit", title: "Audit chain verified", status: "attention", detail: "Audit hash chain is invalid at entry log-5.", action: "#admin-audit-heading" }
    ]
  };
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
    if (path === "/api/admin/onboarding-status") {
      calls += 1;
      return route.fulfill({ status: 200, json: first });
    }
    if (path === "/api/admin/security-health") {
      return route.fulfill({ status: 200, json: { status: "attention", checks: [], warnings: [], rotation_guide: [] } });
    }
    if (path === "/api/admin/oidc-config") return route.fulfill({ status: 404, json: { error: "not configured" } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  await expect(page.getByRole("heading", { name: "Guided setup checklist" })).toBeVisible();
  await expect(page.getByText("2 of 6 checklist steps complete")).toBeVisible();
  await expect(page.getByText("Setup in progress")).toBeVisible();
  await expect(page.getByRole("list", { name: "Setup checklist steps" })).toContainText("Database reachable");
  await expect(page.getByRole("list", { name: "Setup checklist steps" })).toContainText("No managed agents registered yet");
  await expect(page.getByText("Pending", { exact: true })).toBeVisible();
  await expect(page.getByText("Needs attention", { exact: true }).first()).toBeVisible();
  await expect(page.getByText("Optional", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Go to Secret configuration section" })).toHaveAttribute("href", "#admin-security-health-heading");
  await expect(page.getByRole("link", { name: "Go to Agent enrolled section" })).toHaveAttribute("href", "#admin-enrollment-heading");

  expect(calls).toBeGreaterThanOrEqual(1);
  const before = calls;
  await page.getByRole("button", { name: "Refresh setup checklist" }).click();
  await expect.poll(() => calls).toBeGreaterThan(before);
  await expect(page.getByText("2 of 6 checklist steps complete")).toBeVisible();
});
