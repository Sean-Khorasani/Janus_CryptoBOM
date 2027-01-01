import { expect, test } from "@playwright/test";

test("admin console edits and removes OIDC SSO configuration", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  let removed = false;
  let oidc = {
    enabled: true,
    issuer_url: "https://idp.example.com/realms/acme",
    client_id: "janus-ui",
    client_secret: "***configured***",
    redirect_url: "https://janus.example.com/api/auth/oidc/callback",
    scopes: ["openid", "profile", "email"],
    allowed_domains: ["acme.example"],
    group_claim: "groups",
    admin_group: "janus-admins",
    operator_group: "janus-operators",
    default_role: "viewer",
    updated_by: "admin",
  };

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/admin/release-check") {
      return route.fulfill({ status: 200, json: { release_ready: true, checks: [{ name: "database", status: "pass", detail: "database is reachable" }] } });
    }
    if (path === "/api/admin/oidc-config" && method === "GET") return route.fulfill({ status: 200, json: oidc });
    if (path === "/api/admin/oidc-config" && method === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      const body = saved as typeof oidc & { client_secret?: string };
      oidc = {
        ...oidc,
        ...body,
        client_secret: body.client_secret ? "***configured***" : oidc.client_secret,
        updated_by: "admin",
      };
      return route.fulfill({ status: 200, json: oidc });
    }
    if (path === "/api/admin/oidc-config" && method === "DELETE") {
      removed = true;
      return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "OIDC single sign-on" })).toBeVisible();
  await expect(page.getByText(/Configured - updated by admin/)).toBeVisible();
  await expect(page.getByLabel("OIDC issuer URL")).toHaveValue("https://idp.example.com/realms/acme");
  await expect(page.getByLabel("OIDC client ID")).toHaveValue("janus-ui");
  await expect(page.getByLabel("OIDC client secret")).toHaveValue("");
  await expect(page.getByLabel("OIDC allowed domains")).toHaveValue("acme.example");
  await expect(page.getByLabel("OIDC default role")).toHaveValue("viewer");

  await page.getByLabel("OIDC issuer URL").fill("https://idp.example.com/realms/prod");
  await page.getByLabel("OIDC client secret").fill("new-client-secret");
  await page.getByLabel("OIDC scopes").fill("openid, email");
  await page.getByLabel("OIDC allowed domains").fill("acme.example, prod.example");
  await page.getByLabel("OIDC default role").selectOption("operator");
  await page.getByRole("button", { name: "Save OIDC config" }).click();
  await expect(page.getByText("OIDC SSO configuration saved")).toBeVisible();
  expect(saved).toMatchObject({
    enabled: true,
    issuer_url: "https://idp.example.com/realms/prod",
    client_id: "janus-ui",
    client_secret: "new-client-secret",
    redirect_url: "https://janus.example.com/api/auth/oidc/callback",
    scopes: ["openid", "email"],
    allowed_domains: ["acme.example", "prod.example"],
    group_claim: "groups",
    admin_group: "janus-admins",
    operator_group: "janus-operators",
    default_role: "operator",
  });
  await expect(page.getByLabel("OIDC client secret")).toHaveValue("");

  await page.getByRole("button", { name: "Remove OIDC config" }).click();
  await expect(page.getByText("OIDC SSO configuration removed")).toBeVisible();
  expect(removed).toBe(true);
  await expect(page.getByText("Not configured")).toBeVisible();
  await expect(page.getByRole("heading", { name: "Documentation and setup" })).toBeVisible();
});
