import { expect, test } from "@playwright/test";

test("tenant settings panel saves branding, quotas and legal hold", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  let settings = {
    tenant_id: "default", display_name: "Acme SOC", primary_color: "#2f6fed",
    support_email: "soc@acme.example", support_url: "https://support.acme.example",
    max_api_tokens: 5, max_local_users: 10, api_rate_limit_per_minute: 60, legal_hold: false, legal_hold_reason: "",
    data_region: "eu-central-1", consent_llm_processing: true,
    consent_binary_analysis: true, consent_memory_scraping: true, updated_by: "admin",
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
    if (path === "/api/tenant/settings" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: settings });
    }
    if (path === "/api/tenant/settings" && request.method() === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      if (Boolean(saved.legal_hold) && !String(saved.legal_hold_reason || "").trim()) {
        return route.fulfill({ status: 400, json: { error: "legal_hold_reason is required when legal_hold is enabled" } });
      }
      settings = { ...settings, ...(saved as typeof settings), updated_by: "admin" };
      return route.fulfill({ status: 200, json: settings });
    }
    if (path === "/api/tenant/update-policy") {
      return route.fulfill({ status: 200, json: { tenant_id: "default", channel: "stable", rollout_percent: 100, paused: false } });
    }
    if (path === "/api/fleet/config") return route.fulfill({ status: 200, json: { exclude_dirs: "", min_key_size: 2048, scan_schedule: "daily" } });
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByRole("heading", { name: "Tenant Settings" })).toBeVisible();
  await expect(page.getByLabel("Display name")).toHaveValue("Acme SOC");
  await expect(page.getByLabel("Primary color")).toHaveValue("#2f6fed");
  await expect(page.getByLabel("Legal hold reason")).toBeDisabled();
  await expect(page.getByLabel("Data region")).toHaveValue("eu-central-1");
  await expect(page.getByLabel("Allow LLM evidence processing")).toBeChecked();
  await expect(page.getByLabel("Allow binary analysis")).toBeChecked();
  await expect(page.getByLabel("Allow process-memory scraping")).toBeChecked();

  await page.getByLabel("Display name").fill("Acme Security");
  await page.getByLabel("Support email").fill("security@acme.example");
  await page.getByLabel("Max API tokens").fill("8");
  await page.getByLabel("API rate limit per minute").fill("120");
  await page.getByLabel("Data region").fill("us-east-1");
  await page.getByLabel("Allow LLM evidence processing").uncheck();
  await page.getByLabel("Allow process-memory scraping").uncheck();
  await page.getByLabel("Legal hold", { exact: true }).check();
  await page.getByLabel("Legal hold reason").fill("case-42");
  await page.getByRole("button", { name: "Save tenant settings" }).click();
  await expect(page.getByText("Tenant settings saved")).toBeVisible();
  expect(saved).toMatchObject({
    display_name: "Acme Security", primary_color: "#2f6fed", support_email: "security@acme.example",
    support_url: "https://support.acme.example", max_api_tokens: 8, max_local_users: 10,
    api_rate_limit_per_minute: 120,
    legal_hold: true, legal_hold_reason: "case-42", data_region: "us-east-1",
    consent_llm_processing: false, consent_binary_analysis: true, consent_memory_scraping: false,
  });
  await expect(page.getByLabel("Display name")).toHaveValue("Acme Security");
  await expect(page.getByLabel("Data region")).toHaveValue("us-east-1");
  await expect(page.getByLabel("API rate limit per minute")).toHaveValue("120");
  await expect(page.getByLabel("Allow LLM evidence processing")).not.toBeChecked();
  await expect(page.getByLabel("Legal hold", { exact: true })).toBeChecked();
});
