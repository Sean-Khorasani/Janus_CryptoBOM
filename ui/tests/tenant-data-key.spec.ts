import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

test("Admin views and rotates tenant envelope data keys", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-keys");
    localStorage.setItem("janus_role", "admin");
  });
  let keys = [
    {
      tenant_id: "default",
      key_id: "key-active-1",
      status: "active",
      created_by: "admin-keys",
      created_at: "2027-01-01T00:00:00Z",
    },
    {
      tenant_id: "default",
      key_id: "key-retired-0",
      status: "retired",
      created_by: "admin-old",
      created_at: "2026-12-01T00:00:00Z",
      retired_at: "2027-01-01T00:00:00Z",
    },
  ];
  let rotated = 0;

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
    if (path === "/api/admin/tenant-key" && method === "GET") {
      const active = keys.find(k => k.status === "active");
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          active_key_id: active?.key_id || "",
          active_key_created_at: active?.created_at || "",
          key_count: keys.length,
          ciphertext_formats: ["v1-legacy-kek", "v2-envelope-dek"],
          keys,
        },
      });
    }
    if (path === "/api/admin/tenant-key/rotate" && method === "POST") {
      rotated++;
      const newKeyId = `key-active-${rotated + 1}`;
      keys = keys.map(k => (k.status === "active"
        ? { ...k, status: "retired", retired_at: "2027-01-02T00:00:00Z" }
        : k));
      keys = [
        { tenant_id: "default", key_id: newKeyId, status: "active", created_by: "admin-keys", created_at: "2027-01-02T00:00:00Z" },
        ...keys,
      ];
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default",
          rotated: true,
          active_key_id: newKeyId,
          previous_key_id: "key-active-1",
          key: { tenant_id: "default", key_id: newKeyId, status: "active", created_by: "admin-keys", created_at: "2027-01-02T00:00:00Z" },
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());

  const panel = page.getByTestId("tenant-data-key-panel");
  await expect(panel).toBeVisible();
  await expect(page.getByTestId("tenant-data-key-active")).toHaveText("key-active-1");
  const table = panel.getByRole("table", { name: "Tenant data keys" });
  await expect(table).toContainText("key-active-1");
  await expect(table).toContainText("key-retired-0");
  await expect(table).toContainText("retired");
  await expect(panel).not.toContainText("wrapped_key");

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(serious).toEqual([]);

  // Rotation requires confirmation, then activates a new key and retains the old one.
  await page.getByRole("button", { name: "Rotate data key" }).click();
  await expect(page.getByRole("alertdialog", { name: "Confirm tenant data key rotation" })).toBeVisible();
  await page.getByRole("button", { name: "Confirm rotation" }).click();
  await expect(panel.getByRole("status")).toContainText("Tenant data key rotated. New active key: key-active-2.");
  await expect(panel.getByRole("status")).toContainText("Previous key key-active-1 is retained for decrypting existing ciphertext.");
  await expect(page.getByTestId("tenant-data-key-active")).toHaveText("key-active-2");
  await expect(table).toContainText("key-active-2");
  await expect(table).toContainText("key-active-1");
  expect(rotated).toBe(1);
});

test("Non-admin sees read-only tenant data key notice", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer-keys");
    localStorage.setItem("janus_role", "viewer");
  });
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
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  const panel = page.getByTestId("tenant-data-key-panel");
  await expect(panel).toContainText("Admin role required to view or rotate tenant envelope data keys.");
  await expect(page.getByRole("button", { name: "Rotate data key" })).toHaveCount(0);
  await expect(panel.getByRole("table", { name: "Tenant data keys" })).toHaveCount(0);
});
