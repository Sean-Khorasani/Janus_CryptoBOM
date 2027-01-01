import { expect, test } from "@playwright/test";

test("settings and admin configures SAML SSO and removes configuration", async ({ page }) => {
  let config: Record<string, unknown> | null = null;
  const captured: Record<string, unknown> = {};
  const certPem = ["-----BEGIN CERTIFICATE-----", "TESTCERTVALUE", "-----END CERTIFICATE-----"].join("\n");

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
    if (path === "/api/admin/saml-config") {
      if (method === "GET") {
        if (!config) return route.fulfill({ status: 404, json: { error: "SAML is not configured for this tenant" } });
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        config = { ...(captured.config as Record<string, unknown>), updated_by: "admin", updated_at: "2027-01-01T10:00:00Z" };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.delete = true;
        config = null;
        return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default" } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "SAML 2.0 single sign-on" })).toBeVisible();
  const panel = page.getByTestId("admin-saml-panel");
  await expect(panel.getByText("SAML not set up")).toBeVisible();

  await page.getByLabel("Enable SAML SSO").check();
  await page.getByLabel("SAML IdP entity ID").fill("https://idp.example.com/metadata");
  await page.getByLabel("SAML IdP SSO URL").fill("https://idp.example.com/sso");
  await page.getByLabel("SAML SP entity ID").fill("https://janus.example.com/saml");
  await page.getByLabel("SAML ACS URL").fill("https://janus.example.com/api/auth/saml/acs");
  await page.getByLabel("SAML allowed domains").fill("example.com, corp.example");
  await page.getByLabel("SAML default role").selectOption("operator");
  await page.getByLabel("SAML admin group").fill("SOC Admins");
  await page.getByLabel("SAML operator group").fill("Operators");
  await page.getByLabel("SAML IdP certificate PEM").fill(certPem);
  await page.getByRole("button", { name: "Save SAML config" }).click();
  await expect(page.getByText("SAML SSO configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    enabled: true,
    idp_entity_id: "https://idp.example.com/metadata",
    idp_sso_url: "https://idp.example.com/sso",
    idp_certificate_pem: certPem,
    sp_entity_id: "https://janus.example.com/saml",
    acs_url: "https://janus.example.com/api/auth/saml/acs",
    allowed_domains: ["example.com", "corp.example"],
    group_attribute: "groups",
    admin_group: "SOC Admins",
    operator_group: "Operators",
    email_attribute: "email",
    display_name_attribute: "displayName",
    default_role: "operator"
  });
  await expect(panel.getByText("SAML set up")).toBeVisible();

  await page.getByRole("button", { name: "Remove SAML config" }).click();
  await expect(page.getByText("SAML SSO configuration removed.")).toBeVisible();
  expect(captured.delete).toBe(true);
  await expect(panel.getByText("SAML not set up")).toBeVisible();
});
