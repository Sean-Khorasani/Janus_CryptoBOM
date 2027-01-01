import { expect, test } from "@playwright/test";

test("settings and admin configures Venafi PKI inventory and syncs certificates", async ({ page }) => {
  const apiKey = ["venafi", "panel", "api", "key"].join("-");
  let config: Record<string, unknown> = { configured: false };
  let inventory: Array<Record<string, unknown>> = [];
  const captured: { configs?: Array<Record<string, unknown>>; sync?: unknown; delete?: boolean } = { configs: [] };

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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/pki/certificates" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(inventory.length) }, json: inventory });
    }
    if (path === "/api/admin/pki/sync" && method === "POST") {
      captured.sync = request.postDataJSON();
      inventory = [
        {
          serial_number: "AA11",
          provider: "venafi",
          common_name: "edge.example",
          subject: "CN=edge.example",
          issuer: "CN=Venafi Test CA",
          not_before: "2027-01-01T00:00:00Z",
          not_after: "2028-01-01T00:00:00Z",
          synced_at: "2027-01-01T06:00:00Z"
        }
      ];
      config = {
        ...config,
        last_inventory_status: "synced",
        last_inventory_synced_at: "2027-01-01T06:00:00Z",
        last_inventory_count: 1,
        last_inventory_error: ""
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "venafi", count: 1, total_keys: 1, truncated: false, synced_at: "2027-01-01T06:00:00Z" } });
    }
    if (path === "/api/admin/pki") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        captured.configs?.push(body);
        const prior = config as { token_configured?: boolean; last_inventory_status?: string; last_inventory_synced_at?: string; last_inventory_count?: number; last_inventory_error?: string };
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url || "https://api.venafi.cloud",
          token_configured: body.clear_token ? false : Boolean(body.token) || Boolean(prior.token_configured),
          updated_by: "admin",
          updated_at: "2027-01-01T03:00:00Z",
          last_inventory_status: prior.last_inventory_status || "",
          last_inventory_synced_at: prior.last_inventory_synced_at || "",
          last_inventory_count: prior.last_inventory_count || 0,
          last_inventory_error: prior.last_inventory_error || ""
        };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.delete = true;
        config = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "External PKI (Vault / Venafi / Keyfactor)" })).toBeVisible();
  await page.getByLabel("PKI provider").selectOption("venafi");
  await expect(page.getByLabel("PKI role")).toHaveCount(0);
  await expect(page.getByLabel("PKI mount")).toHaveCount(0);
  await page.getByLabel("PKI base URL").fill("https://api.venafi.cloud");
  await page.getByLabel("PKI token", { exact: true }).fill(apiKey);
  await page.getByRole("button", { name: "Save PKI config" }).click();
  await expect(page.getByText("External PKI configuration saved.")).toBeVisible();
  expect(captured.configs?.[0]).toEqual({
    provider: "venafi",
    base_url: "https://api.venafi.cloud",
    token: apiKey,
    clear_token: false
  });
  await expect(page.getByText(/Token: configured \(masked\)/)).toBeVisible();
  await expect(page.getByLabel("PKI token", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("PKI CSR PEM")).toHaveCount(0);

  await page.getByRole("button", { name: "Sync PKI inventory" }).click();
  await expect(page.getByText("Synced 1 Venafi certificate(s).")).toBeVisible();
  await expect(page.getByText(/Last inventory: synced/)).toBeVisible();
  await expect(page.getByRole("table", { name: "PKI certificate inventory" })).toContainText("AA11");
  await expect(page.getByRole("table", { name: "PKI certificate inventory" })).toContainText("venafi");
  await expect(page.getByRole("table", { name: "PKI certificate inventory" })).toContainText("edge.example");
  expect(captured.sync).toEqual({});

  await page.getByLabel("Clear PKI token").check();
  await page.getByRole("button", { name: "Save PKI config" }).click();
  await expect(page.getByText("External PKI configuration saved.")).toBeVisible();
  expect(captured.configs?.[1]).toEqual({
    provider: "venafi",
    base_url: "https://api.venafi.cloud",
    token: "",
    clear_token: true
  });
  await expect(page.getByText(/Token: not set/)).toBeVisible();

  await page.getByRole("button", { name: "Delete PKI config" }).click();
  await expect(page.getByText("External PKI configuration deleted.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(page.getByText("No external PKI configuration yet.")).toBeVisible();
});
