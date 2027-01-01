import { expect, test } from "@playwright/test";

function tokenFor(tenant: string, role: string, sub: string): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const payload = Buffer.from(JSON.stringify({
    sub, role, tenant, iat: 1767225600, exp: 4102444800,
  })).toString("base64url");
  return `${header}.${payload}.signature`;
}

test("multi-tenant user switches active tenant from the header", async ({ page }) => {
  const initialToken = tokenFor("default", "admin", "alice");
  const switchedToken = tokenFor("tenant-b", "operator", "alice");
  let switchedBody: Record<string, unknown> | null = null;
  let switchAuth = "";

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/auth/memberships") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "2" },
        json: [
          { tenant_id: "default", role: "admin", primary: true, current: true },
          { tenant_id: "tenant-b", role: "operator", primary: false, current: false },
        ],
      });
    }
    if (path === "/api/auth/switch-tenant" && request.method() === "POST") {
      switchedBody = request.postDataJSON() as Record<string, unknown>;
      switchAuth = request.headers()["authorization"] || "";
      return route.fulfill({
        status: 200,
        json: { token: switchedToken, role: "operator", username: "alice", tenant_id: "tenant-b" },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.evaluate(token => {
    localStorage.setItem("janus_token", token);
    localStorage.setItem("janus_user", "alice");
    localStorage.setItem("janus_role", "admin");
  }, initialToken);
  await page.reload();
  const switcher = page.getByLabel("Switch tenant");
  await expect(switcher).toBeVisible();
  await expect(switcher).toHaveValue("default");
  await expect(switcher.locator("option")).toHaveCount(2);

  const tenantReload = page.waitForEvent("load");
  await switcher.selectOption("tenant-b");
  await tenantReload;
  await expect.poll(() => page.evaluate(() => localStorage.getItem("janus_token"))).toBe(switchedToken);
  expect(switchedBody).toEqual({ tenant_id: "tenant-b" });
  expect(switchAuth).toBe(`Bearer ${initialToken}`);

  await expect(page.getByLabel("Switch tenant")).toHaveValue("tenant-b");
  await expect(page.getByText("Session:")).toContainText("alice");
  await expect(page.getByText("Session:")).toContainText("operator");
  await expect.poll(() => page.evaluate(() => localStorage.getItem("janus_role"))).toBe("operator");
});

test("single-scope users do not see a tenant switcher", async ({ page }) => {
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/auth/memberships") {
      return route.fulfill({ status: 200, json: [{ tenant_id: "default", role: "viewer", primary: true, current: true }] });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await expect(page.getByText("Session:")).toBeVisible();
  await expect(page.getByLabel("Switch tenant")).toHaveCount(0);
});
