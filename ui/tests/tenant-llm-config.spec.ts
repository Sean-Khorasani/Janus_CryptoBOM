import { expect, test } from "@playwright/test";

test("tenant LLM config panel saves encrypted-key config and removes override", async ({ page }) => {
  let saved: Record<string, unknown> | null = null;
  let removed = false;
  let config = {
    tenant_id: "default",
    enabled: false,
    capability_mode: "disabled",
    base_url: "https://api.openai.com/v1",
    model_analysis: "gpt-4o-mini",
    model_remediation: "gpt-4o",
    max_requests_per_minute: 0,
    max_tokens_per_request: 0,
    max_tokens_per_day: 0,
    max_tokens_per_user_per_day: 0,
    input_cost_per_million_usd: 0,
    output_cost_per_million_usd: 0,
    max_cost_usd_per_day: 0,
    max_cost_usd_per_user_per_day: 0,
    air_gapped: false,
    provider_region: "",
    timeout_seconds: 30,
    api_key_configured: false,
    config_source: "env",
    updated_by: "",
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
    if (path === "/api/tenant/settings") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default", display_name: "", primary_color: "#11845b", support_email: "", support_url: "",
          max_api_tokens: 0, max_local_users: 0, legal_hold: false, legal_hold_reason: "",
        },
      });
    }
    if (path === "/api/tenant/llm-config" && method === "GET") {
      return route.fulfill({ status: 200, json: config });
    }
    if (path === "/api/tenant/llm-config" && method === "PUT") {
      saved = request.postDataJSON() as Record<string, unknown>;
      const body = saved as {
        enabled: boolean; capability_mode: string; base_url: string; api_key?: string;
        model_analysis: string; model_remediation: string; max_requests_per_minute: number;
        max_tokens_per_request: number; max_tokens_per_day: number; max_tokens_per_user_per_day: number;
        input_cost_per_million_usd?: number; output_cost_per_million_usd?: number; max_cost_usd_per_day?: number;
        max_cost_usd_per_user_per_day?: number; air_gapped?: boolean;
        provider_region?: string; timeout_seconds: number;
      };
      config = {
        ...config,
        tenant_id: "default",
        enabled: body.enabled,
        capability_mode: body.capability_mode,
        base_url: body.base_url,
        api_key_configured: config.api_key_configured || Boolean(body.api_key),
        model_analysis: body.model_analysis,
        model_remediation: body.model_remediation,
        max_requests_per_minute: body.max_requests_per_minute,
        max_tokens_per_request: body.max_tokens_per_request,
        max_tokens_per_day: body.max_tokens_per_day,
        max_tokens_per_user_per_day: body.max_tokens_per_user_per_day,
        input_cost_per_million_usd: body.input_cost_per_million_usd || 0,
        output_cost_per_million_usd: body.output_cost_per_million_usd || 0,
        max_cost_usd_per_day: body.max_cost_usd_per_day || 0,
        max_cost_usd_per_user_per_day: body.max_cost_usd_per_user_per_day || 0,
        air_gapped: Boolean(body.air_gapped),
        provider_region: body.provider_region || "",
        timeout_seconds: body.timeout_seconds,
        config_source: "tenant",
        updated_by: "admin",
      };
      return route.fulfill({ status: 200, json: config });
    }
    if (path === "/api/tenant/llm-config" && method === "DELETE") {
      removed = true;
      config = {
        ...config,
        enabled: false,
        capability_mode: "disabled",
        base_url: "https://api.openai.com/v1",
        model_analysis: "gpt-4o-mini",
        model_remediation: "gpt-4o",
        max_requests_per_minute: 0,
        max_tokens_per_request: 0,
        max_tokens_per_day: 0,
        max_tokens_per_user_per_day: 0,
        input_cost_per_million_usd: 0,
        output_cost_per_million_usd: 0,
        max_cost_usd_per_day: 0,
        provider_region: "",
        timeout_seconds: 30,
        api_key_configured: false,
        config_source: "env",
        updated_by: "",
      };
      return route.fulfill({ status: 200, json: { status: "deleted", tenant: "default", config_source: "env" } });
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
  await expect(page.getByRole("heading", { name: "Tenant LLM Configuration" })).toBeVisible();
  await expect(page.getByText("Server env", { exact: true })).toBeVisible();
  await expect(page.getByLabel("Tenant LLM base URL")).toHaveValue("https://api.openai.com/v1");
  await expect(page.getByText("API key: not configured")).toBeVisible();

  await page.getByLabel("Enable tenant LLM").check();
  await page.getByLabel("Tenant LLM capability mode").selectOption("analysis_only");
  await page.getByLabel("Tenant LLM base URL").fill("https://provider.example/v1");
  await page.getByLabel("Tenant LLM API key", { exact: true }).fill("sk-tenant-secret");
  await page.getByLabel("Tenant analysis model").fill("tenant-analysis");
  await page.getByLabel("Tenant remediation model").fill("tenant-remediation");
  await page.getByLabel("Tenant LLM max requests per minute").fill("25");
  await page.getByLabel("Tenant LLM max tokens per request").fill("700");
  await page.getByLabel("Tenant LLM max tokens per day").fill("50000");
  await page.getByLabel("Tenant LLM max tokens per user per day").fill("10000");
  await page.getByLabel("Tenant LLM input cost per million USD").fill("1.50");
  await page.getByLabel("Tenant LLM output cost per million USD").fill("6.00");
  await page.getByLabel("Tenant LLM max cost USD per day").fill("25");
  await page.getByLabel("Tenant LLM max cost USD per user per day").fill("4.5");
  await page.getByLabel("Air-gapped LLM provider").check();
  await page.getByLabel("Tenant LLM provider region").fill("eu-central-1");
  await page.getByLabel("Tenant LLM timeout seconds").fill("40");
  await page.getByRole("button", { name: "Save LLM config" }).click();
  await expect(page.getByText("Tenant LLM configuration saved")).toBeVisible();
  expect(saved).toMatchObject({
    enabled: true,
    capability_mode: "analysis_only",
    base_url: "https://provider.example/v1",
    api_key: "sk-tenant-secret",
    model_analysis: "tenant-analysis",
    model_remediation: "tenant-remediation",
    max_requests_per_minute: 25,
    max_tokens_per_request: 700,
    max_tokens_per_day: 50000,
    max_tokens_per_user_per_day: 10000,
    input_cost_per_million_usd: 1.5,
    output_cost_per_million_usd: 6,
    max_cost_usd_per_day: 25,
    max_cost_usd_per_user_per_day: 4.5,
    air_gapped: true,
    provider_region: "eu-central-1",
    timeout_seconds: 40,
  });
  await expect(page.getByLabel("Tenant LLM provider region")).toHaveValue("eu-central-1");
  await expect(page.getByLabel("Tenant LLM max cost USD per day")).toHaveValue("25");
  await expect(page.getByLabel("Tenant LLM max cost USD per user per day")).toHaveValue("4.5");
  await expect(page.getByLabel("Air-gapped LLM provider")).toBeChecked();
  await expect(page.getByText("Tenant override", { exact: true })).toBeVisible();
  await expect(page.getByText("API key: configured (hidden)")).toBeVisible();
  await expect(page.getByLabel("Tenant LLM API key", { exact: true })).toHaveValue("");

  await page.getByRole("button", { name: "Remove override" }).click();
  await expect(page.getByText("Tenant LLM override removed (using server env configuration)")).toBeVisible();
  expect(removed).toBe(true);
  await expect(page.getByText("Server env", { exact: true })).toBeVisible();
  await expect(page.getByText("API key: not configured")).toBeVisible();
});
