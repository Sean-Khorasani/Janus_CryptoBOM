import { expect, test } from "@playwright/test";

test("settings and admin configures Vault PKI and issues a certificate from a CSR", async ({ page }) => {
  const vaultToken = ["hvs", "panel", "token", "value"].join("-");
  let config: Record<string, unknown> = { configured: false };
  let inventory: Array<Record<string, unknown>> = [];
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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/pki/certificates" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(inventory.length) }, json: inventory });
    }
    if (path === "/api/admin/pki/sync" && method === "POST") {
      captured.sync = request.postDataJSON();
      inventory = [
        {
          serial_number: "aa11bb22",
          provider: "vault",
          common_name: "edge.example",
          issuer: "CN=Janus Test CA",
          not_before: "2027-01-01T00:00:00Z",
          not_after: "2028-01-01T00:00:00Z",
          synced_at: "2027-01-01T04:00:00Z"
        }
      ];
      config = {
        ...config,
        last_inventory_status: "synced",
        last_inventory_synced_at: "2027-01-01T04:00:00Z",
        last_inventory_count: 1,
        last_inventory_error: ""
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "vault", count: 1, total_keys: 1, truncated: false, synced_at: "2027-01-01T04:00:00Z" } });
    }
    if (path === "/api/admin/pki") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        const body = captured.config as Record<string, string>;
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          mount: body.mount,
          role: body.role,
          namespace: body.namespace,
          token_configured: Boolean((config as { token_configured?: boolean }).token_configured) || Boolean(body.token) || Boolean(body.clear_token),
          last_issue_status: (config as { last_issue_status?: string }).last_issue_status || "",
          last_issued_serial: (config as { last_issued_serial?: string }).last_issued_serial || "",
          last_issued_common_name: (config as { last_issued_common_name?: string }).last_issued_common_name || "",
          last_issued_at: (config as { last_issued_at?: string }).last_issued_at || "",
          last_issue_error: ""
        };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.configDelete = true;
        config = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/certificates/issue" && method === "POST") {
      captured.issue = request.postDataJSON();
      config = {
        ...config,
        last_issue_status: "issued",
        last_issued_serial: "1a2b3c",
        last_issued_common_name: "edge.example",
        last_issued_at: "2027-01-01T03:00:00Z",
        last_issue_error: ""
      };
      return route.fulfill({
        status: 200,
        json: {
          certificate: "TEST-CERTIFICATE-PEM",
          issuing_ca: "TEST-CA-PEM",
          ca_chain: ["TEST-CA-PEM"],
          serial_number: "1a2b3c",
          common_name: "edge.example",
          not_before: "2027-01-01T02:00:00Z",
          not_after: "2027-04-01T02:00:00Z",
          issued_at: "2027-01-01T03:00:00Z"
        }
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "External PKI (Vault / Venafi / Keyfactor)" })).toBeVisible();
  await expect(page.getByText("No external PKI configuration yet.")).toBeVisible();

  await page.getByLabel("PKI base URL").fill("https://vault.example:8200");
  await page.getByLabel("PKI mount").fill("pki_int");
  await page.getByLabel("PKI role").fill("web-server");
  await page.getByLabel("PKI namespace").fill("team-a");
  await page.getByLabel("PKI token", { exact: true }).fill(vaultToken);
  await page.getByRole("button", { name: "Save PKI config" }).click();
  await expect(page.getByText("External PKI configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    provider: "vault",
    base_url: "https://vault.example:8200",
    mount: "pki_int",
    role: "web-server",
    namespace: "team-a",
    token: vaultToken,
    clear_token: false
  });
  await expect(page.getByText("Token: configured (masked)")).toBeVisible();
  await expect(page.getByLabel("PKI token", { exact: true })).toHaveValue("");

  await page.getByLabel("PKI CSR PEM").fill("TEST-CSR-PEM");
  await page.getByRole("button", { name: "Issue certificate" }).click();
  await expect(page.getByText("Issued certificate 1a2b3c for edge.example via Vault PKI.")).toBeVisible();
  expect(captured.issue).toEqual({ csr_pem: "TEST-CSR-PEM" });
  await expect(page.getByText("TEST-CERTIFICATE-PEM")).toBeVisible();
  await expect(page.getByText(/Last issue: issued/)).toBeVisible();

  await page.getByRole("button", { name: "Sync PKI inventory" }).click();
  await expect(page.getByText("Synced 1 Vault certificate(s).")).toBeVisible();
  await expect(page.getByText(/Last inventory: synced/)).toBeVisible();
  await expect(page.getByRole("table", { name: "PKI certificate inventory" })).toContainText("aa11bb22");
  await expect(page.getByRole("table", { name: "PKI certificate inventory" })).toContainText("edge.example");
  expect(captured.sync).toEqual({});

  await page.getByRole("button", { name: "Delete PKI config" }).click();
  await expect(page.getByText("External PKI configuration deleted.")).toBeVisible();
  expect(captured.configDelete).toBe(true);
  await expect(page.getByText("No external PKI configuration yet.")).toBeVisible();
});
