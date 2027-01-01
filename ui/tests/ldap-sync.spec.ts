import { expect, test } from "@playwright/test";

test("settings and admin configures LDAP login/sync and syncs directory users", async ({ page }) => {
  const bindPassword = ["ldap", "panel", "bind", "password"].join("-");
  let config: Record<string, unknown> = { configured: false, enabled: false };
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
    if (path === "/api/admin/ldap/sync" && method === "POST") {
      captured.sync = request.postDataJSON();
      config = {
        ...config,
        last_sync_at: "2027-01-01T09:00:00Z",
        last_sync_status: "synced",
        last_sync_error: "",
        last_sync_seen: 3,
        last_sync_created: 1,
        last_sync_updated: 1,
        last_sync_disabled: 0,
        last_sync_skipped: 1
      };
      return route.fulfill({ status: 200, json: { status: "synced", provider: "ldap", seen: 3, created: 1, updated: 1, disabled: 0, skipped: 1, synced_at: "2027-01-01T09:00:00Z" } });
    }
    if (path === "/api/admin/ldap-config") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        const body = captured.config as Record<string, unknown>;
        const prior = config as { bind_password_configured?: boolean };
        config = {
          configured: true,
          updated_by: "admin",
          updated_at: "2027-01-01T08:00:00Z",
          ...body,
          bind_password: "",
          bind_password_configured: Boolean(body.bind_password) || Boolean(prior.bind_password_configured),
          last_sync_at: config.last_sync_at || "",
          last_sync_status: config.last_sync_status || "",
          last_sync_error: config.last_sync_error || "",
          last_sync_seen: config.last_sync_seen ?? 0,
          last_sync_created: config.last_sync_created ?? 0,
          last_sync_updated: config.last_sync_updated ?? 0,
          last_sync_disabled: config.last_sync_disabled ?? 0,
          last_sync_skipped: config.last_sync_skipped ?? 0
        };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.delete = true;
        config = { configured: false, enabled: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "LDAP / Active Directory" })).toBeVisible();
  const panel = page.getByTestId("admin-ldap-panel");
  await expect(panel.getByText("LDAP not set up")).toBeVisible();

  await page.getByLabel("Enable LDAP directory").check();
  await page.getByLabel("LDAP URL").fill("ldaps://ldap.example.com:636");
  await page.getByLabel("LDAP bind DN").fill("cn=svc,dc=example,dc=com");
  await page.getByLabel("LDAP bind password").fill(bindPassword);
  await page.getByLabel("LDAP base DN").fill("dc=example,dc=com");
  await page.getByLabel("LDAP user filter").fill("(|(uid={username})(sAMAccountName={username}))");
  await page.getByLabel("LDAP default role").selectOption("operator");
  await page.getByLabel("LDAP group role mappings").fill("CN=SOC Admins,DC=example,DC=com=admin\nPlatform=operator");
  await page.getByRole("button", { name: "Save LDAP config" }).click();
  await expect(page.getByText("LDAP configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    enabled: true,
    url: "ldaps://ldap.example.com:636",
    start_tls: false,
    bind_dn: "cn=svc,dc=example,dc=com",
    bind_password: bindPassword,
    base_dn: "dc=example,dc=com",
    user_filter: "(|(uid={username})(sAMAccountName={username}))",
    username_attribute: "uid",
    email_attribute: "mail",
    display_name_attribute: "cn",
    group_attribute: "memberOf",
    default_role: "operator",
    group_role_mappings: {
      "CN=SOC Admins,DC=example,DC=com": "admin",
      "Platform": "operator"
    }
  });
  await expect(page.getByLabel("LDAP bind password")).toHaveValue("");
  await expect(panel.getByText(/Bind password: configured \(masked\)/)).toBeVisible();

  await page.getByRole("button", { name: "Sync LDAP directory" }).click();
  await expect(page.getByText("Synced LDAP directory: 1 created, 1 updated, 0 disabled, 1 skipped.")).toBeVisible();
  await expect(panel.getByText(/Last sync: synced/)).toBeVisible();
  await expect(panel.getByText(/seen 3/)).toBeVisible();
  expect(captured.sync).toEqual({});

  await page.getByRole("button", { name: "Delete LDAP config" }).click();
  await expect(page.getByText("LDAP configuration deleted.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(panel.getByText("LDAP not set up")).toBeVisible();
});
