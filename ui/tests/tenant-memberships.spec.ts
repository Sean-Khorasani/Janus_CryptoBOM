import { expect, test } from "@playwright/test";

test("Admin manages additional tenant memberships", async ({ page }) => {
  const memberships = [
    {
      username: "carol",
      tenant_id: "default",
      role: "operator",
      created_by: "admin",
      created_at: "2027-01-01T00:00:00Z",
      updated_at: "2027-01-01T00:00:00Z",
    },
  ] as Array<{ username: string; tenant_id: string; role: string; created_by?: string; created_at: string; updated_at: string }>;
  const captured: Record<string, unknown> = {};

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/admin/release-check") {
      return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    }
    if (path === "/api/admin/tenant-memberships" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(memberships.length) }, json: memberships });
    }
    if (path === "/api/admin/tenant-memberships" && method === "POST") {
      const body = request.postDataJSON() as { username: string; role: string };
      captured.grant = body;
      const saved = {
        username: body.username,
        tenant_id: "default",
        role: body.role,
        created_by: "admin",
        created_at: "2027-01-22T00:00:00Z",
        updated_at: "2027-01-22T00:00:00Z",
      };
      memberships.push(saved);
      return route.fulfill({ status: 201, json: saved });
    }
    if (path.startsWith("/api/admin/tenant-memberships/") && method === "PUT") {
      const username = decodeURIComponent(path.slice("/api/admin/tenant-memberships/".length));
      const body = request.postDataJSON() as { role: string };
      captured.update = { username, role: body.role };
      const entry = memberships.find(item => item.username === username);
      if (!entry) return route.fulfill({ status: 404, json: { error: "membership not found" } });
      entry.role = body.role;
      entry.updated_at = "2027-01-22T01:00:00Z";
      return route.fulfill({ status: 200, json: entry });
    }
    if (path.startsWith("/api/admin/tenant-memberships/") && method === "DELETE") {
      const username = decodeURIComponent(path.slice("/api/admin/tenant-memberships/".length));
      captured.revoke = username;
      const index = memberships.findIndex(item => item.username === username);
      if (index < 0) return route.fulfill({ status: 404, json: { error: "membership not found" } });
      memberships.splice(index, 1);
      return route.fulfill({ status: 200, json: { status: "revoked", username, tenant_id: "default" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  await expect(page.getByRole("heading", { name: "Tenant Memberships" })).toBeVisible();
  const table = page.getByRole("table", { name: "Tenant memberships" });
  await expect(table).toContainText("carol");
  await expect(page.getByLabel("Membership role for carol")).toHaveValue("operator");

  await page.getByLabel("Membership username").fill("dave");
  await page.getByLabel("Membership role", { exact: true }).selectOption("admin");
  await page.getByRole("button", { name: "Grant membership" }).click();
  await expect(page.getByText("Granted membership for dave (admin).")).toBeVisible();
  expect(captured.grant).toEqual({ username: "dave", role: "admin" });
  await expect(page.getByTestId("membership-dave")).toContainText("dave");
  await expect(page.getByLabel("Membership role for dave")).toHaveValue("admin");

  await page.getByLabel("Membership role for carol").selectOption("viewer");
  await expect(page.getByText("Updated membership for carol (viewer).")).toBeVisible();
  expect(captured.update).toEqual({ username: "carol", role: "viewer" });
  await expect(page.getByLabel("Membership role for carol")).toHaveValue("viewer");

  await page.getByRole("button", { name: "Revoke membership carol" }).click();
  await expect(page.getByText("Revoked membership for carol.")).toBeVisible();
  await expect(page.getByTestId("membership-carol")).toHaveCount(0);
  expect(captured.revoke).toBe("carol");
});

test("Non-admin sees read-only tenant membership notice", async ({ page }) => {
  await page.route("**/api/**", route => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => localStorage.setItem("janus_role", "viewer"));
  await page.reload();
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  await expect(page.getByRole("heading", { name: "Tenant Memberships" })).toBeVisible();
  await expect(page.getByText("Administrator role is required to manage tenant memberships.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Grant membership" })).toHaveCount(0);
});
