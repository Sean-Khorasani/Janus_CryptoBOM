import { expect, test } from "@playwright/test";

test("settings and admin configures AWS KMS inventory and syncs key metadata", async ({ page }) => {
  const secret = ["aws", "panel", "secret", "value"].join("-");
  const session = ["aws", "panel", "session", "value"].join("-");
  let config: Record<string, unknown> = { configured: false };
  let keys: Array<Record<string, unknown>> = [];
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
    if (path === "/api/kms/keys" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(keys.length) }, json: keys });
    }
    if (path === "/api/admin/kms/sync" && method === "POST") {
      captured.sync = request.postDataJSON();
      keys = [
        {
          key_id: "key-a",
          provider: "aws_kms",
          arn: "arn:aws:kms:us-east-1:123456789012:key/key-a",
          description: "primary signing key",
          key_spec: "SYMMETRIC_DEFAULT",
          key_usage: "ENCRYPT_DECRYPT",
          key_state: "Enabled",
          key_manager: "CUSTOMER",
          enabled: true,
          creation_date: "2027-01-01T00:00:00Z",
          synced_at: "2027-01-01T04:00:00Z"
        },
        {
          key_id: "key-b",
          provider: "aws_kms",
          arn: "arn:aws:kms:us-east-1:123456789012:key/key-b",
          description: "archive key",
          key_spec: "RSA_2048",
          key_usage: "ENCRYPT_DECRYPT",
          key_state: "PendingDeletion",
          key_manager: "AWS",
          enabled: false,
          multi_region: true,
          creation_date: "2026-12-01T00:00:00Z",
          synced_at: "2027-01-01T04:00:00Z"
        }
      ];
      config = {
        ...config,
        last_sync_status: "synced",
        last_sync_at: "2027-01-01T04:00:00Z",
        last_sync_count: 2,
        last_sync_error: ""
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "aws_kms", count: 2, total_keys: 2, truncated: false, synced_at: "2027-01-01T04:00:00Z" } });
    }
    if (path === "/api/admin/kms") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        const body = captured.config as Record<string, unknown>;
        const prior = config as { secret_configured?: boolean; session_token_configured?: boolean; last_sync_status?: string; last_sync_at?: string; last_sync_count?: number; last_sync_error?: string };
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          region: body.region,
          access_key_id: body.access_key_id,
          secret_configured: body.clear_secret ? false : Boolean(body.secret_access_key) || Boolean(prior.secret_configured),
          session_token_configured: body.clear_session_token ? false : Boolean(body.session_token) || Boolean(prior.session_token_configured),
          updated_by: "admin",
          updated_at: "2027-01-01T03:00:00Z",
          last_sync_status: prior.last_sync_status || "",
          last_sync_at: prior.last_sync_at || "",
          last_sync_count: prior.last_sync_count || 0,
          last_sync_error: prior.last_sync_error || ""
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
  await expect(page.getByRole("heading", { name: "External KMS key inventory (AWS KMS / Vault Transit)" })).toBeVisible();
  await expect(page.getByText("No external KMS configuration yet.")).toBeVisible();

  await page.getByLabel("KMS region").fill("us-east-1");
  await page.getByLabel("KMS endpoint URL").fill("https://kms.us-east-1.amazonaws.com");
  await page.getByLabel("KMS access key ID").fill("AKIA12345678");
  await page.getByLabel("KMS secret access key", { exact: true }).fill(secret);
  await page.getByLabel("KMS session token", { exact: true }).fill(session);
  await page.getByRole("button", { name: "Save KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    provider: "aws_kms",
    base_url: "https://kms.us-east-1.amazonaws.com",
    region: "us-east-1",
    access_key_id: "AKIA12345678",
    secret_access_key: secret,
    session_token: session,
    clear_secret: false,
    clear_session_token: false
  });
  await expect(page.getByText(/Secret: configured \(masked\)/)).toBeVisible();
  await expect(page.getByLabel("KMS secret access key", { exact: true })).toHaveValue("");
  await expect(page.getByLabel("KMS session token", { exact: true })).toHaveValue("");

  await page.getByRole("button", { name: "Sync KMS inventory" }).click();
  await expect(page.getByText("Synced 2 AWS KMS key(s).")).toBeVisible();
  await expect(page.getByText(/Last sync: synced/)).toBeVisible();
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("key-a");
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("RSA_2048");
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("PendingDeletion");
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("multi-region");
  expect(captured.sync).toEqual({});

  await page.getByLabel("Clear stored KMS secret").check();
  await page.getByRole("button", { name: "Save KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration saved.")).toBeVisible();
  expect((captured.config as Record<string, unknown>).clear_secret).toBe(true);
  await expect(page.getByText(/Secret: not set/)).toBeVisible();

  await page.getByRole("button", { name: "Delete KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration deleted.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(page.getByText("No external KMS configuration yet.")).toBeVisible();
});


test("settings and admin configures Vault Transit key inventory and syncs versions", async ({ page }) => {
  const token = ["hvs", "transit", "panel", "token"].join("-");
  let config: Record<string, unknown> = { configured: false };
  let keys: Array<Record<string, unknown>> = [];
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
    if (path === "/api/kms/keys" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(keys.length) }, json: keys });
    }
    if (path === "/api/admin/kms/sync" && method === "POST") {
      captured.sync = request.postDataJSON();
      keys = [
        {
          key_id: "vault-alpha",
          provider: "vault_transit",
          description: "Vault Transit key in mount transit-prod",
          key_spec: "aes256-gcm96",
          key_usage: "ENCRYPT_DECRYPT",
          key_state: "Enabled",
          key_manager: "vault_transit",
          origin: "vault",
          enabled: true,
          latest_version: 4,
          creation_date: "2027-01-01T00:00:00Z",
          synced_at: "2027-01-01T05:00:00Z"
        }
      ];
      config = {
        ...config,
        last_sync_status: "synced",
        last_sync_at: "2027-01-01T05:00:00Z",
        last_sync_count: 1,
        last_sync_error: ""
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "vault_transit", count: 1, total_keys: 1, truncated: false, synced_at: "2027-01-01T05:00:00Z" } });
    }
    if (path === "/api/admin/kms") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        captured.configs?.push(body);
        const prior = config as { token_configured?: boolean; last_sync_status?: string; last_sync_at?: string; last_sync_count?: number; last_sync_error?: string };
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          mount: body.mount,
          namespace: body.namespace,
          token_configured: body.clear_token ? false : Boolean(body.token) || Boolean(prior.token_configured),
          secret_configured: false,
          session_token_configured: false,
          updated_by: "admin",
          updated_at: "2027-01-01T03:00:00Z",
          last_sync_status: prior.last_sync_status || "",
          last_sync_at: prior.last_sync_at || "",
          last_sync_count: prior.last_sync_count || 0,
          last_sync_error: prior.last_sync_error || ""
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
  await expect(page.getByRole("heading", { name: "External KMS key inventory (AWS KMS / Vault Transit)" })).toBeVisible();
  await page.getByLabel("KMS provider").selectOption("vault_transit");
  await expect(page.getByLabel("KMS region")).toHaveCount(0);
  await page.getByLabel("Vault base URL").fill("https://vault.example:8200");
  await page.getByLabel("Vault Transit mount").fill("transit-prod");
  await page.getByLabel("Vault namespace").fill("team-a");
  await page.getByLabel("Vault token", { exact: true }).fill(token);
  await page.getByRole("button", { name: "Save KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration saved.")).toBeVisible();
  expect(captured.configs?.[0]).toEqual({
    provider: "vault_transit",
    base_url: "https://vault.example:8200",
    mount: "transit-prod",
    namespace: "team-a",
    token,
    clear_token: false
  });
  await expect(page.getByText(/Token: configured \(masked\)/)).toBeVisible();
  await expect(page.getByLabel("Vault token", { exact: true })).toHaveValue("");

  await page.getByRole("button", { name: "Sync KMS inventory" }).click();
  await expect(page.getByText("Synced 1 Vault Transit key(s).")).toBeVisible();
  await expect(page.getByText(/Last sync: synced/)).toBeVisible();
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("vault-alpha");
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("aes256-gcm96");
  await expect(page.getByRole("table", { name: "KMS key inventory" })).toContainText("v4");
  expect(captured.sync).toEqual({});

  await page.getByLabel("Clear stored Vault token").check();
  await page.getByRole("button", { name: "Save KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration saved.")).toBeVisible();
  expect(captured.configs?.[1]).toEqual({
    provider: "vault_transit",
    base_url: "https://vault.example:8200",
    mount: "transit-prod",
    namespace: "team-a",
    token: "",
    clear_token: true
  });
  await expect(page.getByText(/Token: not set/)).toBeVisible();

  await page.getByRole("button", { name: "Delete KMS config" }).click();
  await expect(page.getByText("KMS inventory configuration deleted.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(page.getByText("No external KMS configuration yet.")).toBeVisible();
});
