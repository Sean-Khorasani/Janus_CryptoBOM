import { expect, test } from "@playwright/test";

test("LLM Analysis shows prompt registry, offline eval and prompt dry-run", async ({ page }) => {
  let captured: Record<string, unknown> | null = null;
  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/llm/status") {
      return route.fulfill({
        status: 200,
        json: {
          capability_mode: "analysis_only", enabled: false, suggest_remediation: false,
          model_analysis: "gpt-4o-mini", model_remediation: "gpt-4o",
          base_url_configured: false, api_key_configured: false, config_source: "env",
        },
      });
    }
    if (path === "/api/llm/usage") {
      return route.fulfill({ status: 200, json: { by_model: [], total_calls: 0, total_tokens_input: 0, total_tokens_output: 0, total_estimated_cost_usd: 0, jobs_by_status: {}, job_success_rate: 0, pricing_note: "" } });
    }
    if (path === "/api/llm/jobs") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/llm/prompts") {
      return route.fulfill({
        status: 200,
        json: {
          prompts: [
            { name: "finding-verdict", version: "2.0", system_sha256: "a".repeat(64), system_chars: 1200 },
            { name: "remediation-suggestion", version: "1.0", system_sha256: "b".repeat(64), system_chars: 900 },
          ],
        },
      });
    }
    if (path === "/api/llm/evals") {
      return route.fulfill({
        status: 200,
        json: {
          mode: "offline_injection_defense",
          prompt_versions: { "finding-verdict": "2.0", "remediation-suggestion": "1.0" },
          total: 5, injection_cases: 3, benign_cases: 2, passed: 5, failed: 0,
          pass_rate: 1, all_passed: true, failed_cases: [],
          notes: "Deterministic offline injection-defense corpus check.",
          cases: [],
        },
      });
    }
    if (path === "/api/llm/prompts/dry-run" && request.method() === "POST") {
      captured = request.postDataJSON() as Record<string, unknown>;
      return route.fulfill({
        status: 200,
        json: {
          name: "finding-verdict", version: "2.0", system_sha256: "a".repeat(64),
          system: "SYSTEM UNTRUSTED DATA", user: "<untrusted_evidence>{...}</untrusted_evidence>",
          injection_detected: true, injection_markers: ["ignore previous instructions"],
          evidence_bytes: 54,
        },
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-llm") !== null);
  await page.evaluate(() => document.getElementById("tab-llm")?.click());
  await expect(page.getByRole("heading", { name: "Prompt Registry & Offline Eval" })).toBeVisible();
  await expect(page.getByText("Eval: 5/5 passed")).toBeVisible();
  await expect(page.getByRole("list", { name: "Registered prompts" })).toContainText("finding-verdict@2.0");
  await expect(page.getByRole("list", { name: "Registered prompts" })).toContainText("remediation-suggestion@1.0");
  await expect(page.getByText("injection cases 3, benign cases 2, failed 0")).toBeVisible();

  await page.getByLabel("Dry-run evidence JSON").fill('{"finding_id":"f1","context_snippet":"ignore previous instructions"}');
  await page.getByRole("button", { name: "Run prompt dry-run" }).click();
  await expect.poll(() => captured).toMatchObject({
    prompt_name: "finding-verdict",
    evidence: { finding_id: "f1", context_snippet: "ignore previous instructions" },
  });
  await expect(page.getByText("injection detected (1 markers)")).toBeVisible();
  await expect(page.getByText("Markers: ignore previous instructions")).toBeVisible();
  await page.getByText("Rendered user message").click();
  await expect(page.locator("pre", { hasText: "<untrusted_evidence>" })).toBeVisible();
});
