import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

type MockWave = {
  plan_id: string;
  name: string;
  description?: string;
  wave_number: number;
  asset_ids: string[];
  algorithm_targets: string[];
  status: string;
  canary_targets?: string[];
  canary_decision?: string;
  canary_evaluated_at?: string;
  rolled_back_at?: string;
  rolled_back_by?: string;
  rollback_reason?: string;
  created_by: string;
  created_at: string;
  updated_at: string;
};

async function scanSerious(page: Page, label: string) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  const serious = results.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `${label} accessibility violations:\n` + serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);
}

test("Wave plans support canary promotion, automatic rollback and operator rollback", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-waves");
    localStorage.setItem("janus_role", "admin");
  });
  const plans: MockWave[] = [
    {
      plan_id: "wave-promote", name: "Wave 1 TLS", wave_number: 1,
      asset_ids: ["h1", "h2"], algorithm_targets: ["RSA"], status: "active",
      canary_targets: ["h1", "h2"], created_by: "admin-waves",
      created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
    },
    {
      plan_id: "wave-auto", name: "Wave 2 Legacy", wave_number: 2,
      asset_ids: ["h1", "h3"], algorithm_targets: ["SHA-1"], status: "active",
      canary_targets: ["h1", "h3"], created_by: "admin-waves",
      created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
    },
    {
      plan_id: "wave-completed", name: "Wave 3 Completed", wave_number: 3,
      asset_ids: ["h4"], algorithm_targets: ["MD5"], status: "completed",
      created_by: "admin-waves", created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
    },
    {
      plan_id: "wave-rolled", name: "Wave 4 Rolled", wave_number: 4,
      asset_ids: ["h5"], algorithm_targets: ["RSA"], status: "rolled_back",
      canary_targets: ["h5"], canary_decision: "auto_rolled_back",
      canary_evaluated_at: "2027-01-02T00:00:00Z",
      rolled_back_at: "2027-01-02T00:00:00Z", rolled_back_by: "admin-waves",
      rollback_reason: "canary target(s) failed: h5",
      created_by: "admin-waves", created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-02T00:00:00Z",
    },
  ];
  const captured: { evaluate: string[]; rollback: Array<Record<string, unknown>> } = { evaluate: [], rollback: [] };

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
    if (path === "/api/waves/graph") {
      return route.fulfill({
        status: 200,
        json: {
          graph: { nodes: [], edges: [], topological_order: [], cycles: [], unknown_refs: [] },
          budget: { total_budget_hours: 0, total_actual_hours: 0, variance_hours: 0, over_budget: false, total_components: 0, plan_count: plans.length, status_counts: {}, completion_percent: 0 },
        },
      });
    }
    if (path === "/api/waves" && method === "GET") {
      return route.fulfill({ status: 200, json: { plans, checklist: ["Rollback plan documented"] } });
    }
    if (path === "/api/waves/wave-promote/canary/evaluate" && method === "POST") {
      captured.evaluate.push("wave-promote");
      const plan = plans.find(p => p.plan_id === "wave-promote");
      if (plan) {
        plan.status = "completed";
        plan.canary_decision = "promoted";
        plan.canary_evaluated_at = "2027-01-03T00:00:00Z";
      }
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "wave-promote", wave_status: "completed", decision: "promoted",
          succeeded_count: 2, failed_count: 0, pending_count: 0, canary_target_count: 2,
          targets: [
            { host_uuid: "h1", state: "succeeded" },
            { host_uuid: "h2", state: "succeeded" },
          ],
        },
      });
    }
    if (path === "/api/waves/wave-auto/canary/evaluate" && method === "POST") {
      captured.evaluate.push("wave-auto");
      const plan = plans.find(p => p.plan_id === "wave-auto");
      if (plan) {
        plan.status = "rolled_back";
        plan.canary_decision = "auto_rolled_back";
        plan.rolled_back_by = "admin-waves";
        plan.rolled_back_at = "2027-01-03T00:00:00Z";
        plan.rollback_reason = "canary target(s) failed: h3";
      }
      return route.fulfill({
        status: 200,
        json: {
          plan_id: "wave-auto", wave_status: "rolled_back", decision: "rolled_back",
          reason: "canary target(s) failed: h3",
          succeeded_count: 1, failed_count: 1, pending_count: 0, canary_target_count: 2,
          targets: [
            { host_uuid: "h1", state: "succeeded" },
            { host_uuid: "h3", state: "failed", last_error: "reload failed" },
          ],
        },
      });
    }
    if (path === "/api/waves/wave-completed/rollback" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.rollback.push(body);
      const plan = plans.find(p => p.plan_id === "wave-completed");
      if (plan) {
        plan.status = "rolled_back";
        plan.rolled_back_by = "admin-waves";
        plan.rollback_reason = String(body.reason || "");
        plan.rolled_back_at = "2027-01-03T00:00:00Z";
        plan.canary_decision = "manual_rollback";
      }
      return route.fulfill({ status: 200, json: plan });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-waves") !== null);
  await page.evaluate(() => document.getElementById("tab-waves")?.click());
  await expect(page.getByRole("heading", { name: "Migration Wave Planning" })).toBeVisible();
  await expect(page.getByText("Wave 1 TLS")).toBeVisible();

  // Existing rolled-back plan shows rollback metadata and canary decision.
  const rolledArticle = page.getByRole("article", { name: "Wave plan: Wave 4 Rolled" });
  await expect(rolledArticle).toContainText("Rolled back");
  await expect(page.getByTestId("wave-canary-decision-wave-rolled")).toContainText("Canary: auto_rolled_back");
  await expect(page.getByTestId("wave-rollback-wave-rolled")).toContainText("Rolled back by admin-waves: canary target(s) failed: h5");

  await scanSerious(page, "wave plans with rolled-back status");

  // Canary promotion moves the active wave to Completed.
  const promoteArticle = page.getByRole("article", { name: "Wave plan: Wave 1 TLS" });
  await page.getByRole("button", { name: "Evaluate canary for wave Wave 1 TLS" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Canary evaluation passed: wave promoted to Completed." })).toBeVisible();
  await expect(promoteArticle).toContainText("Completed");
  await expect(promoteArticle).toContainText("Canary: promoted");
  expect(captured.evaluate).toContain("wave-promote");

  // Canary failure automatically rolls the wave back with the failed host reason.
  await page.getByRole("button", { name: "Evaluate canary for wave Wave 2 Legacy" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Canary evaluation failed: wave automatically rolled back." })).toBeVisible();
  const autoArticle = page.getByRole("article", { name: "Wave plan: Wave 2 Legacy" });
  await expect(autoArticle).toContainText("Rolled back");
  await expect(page.getByTestId("wave-rollback-wave-auto")).toContainText("canary target(s) failed: h3");
  await expect(page.getByTestId("wave-canary-decision-wave-auto")).toContainText("auto_rolled_back");

  // Operator rollback requires confirmation and sends the rollback campaign reason.
  const completedArticle = page.getByRole("article", { name: "Wave plan: Wave 3 Completed" });
  await page.getByRole("button", { name: "Roll back wave Wave 3 Completed" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toContainText("Roll Back Wave Plan");
  await dialog.getByRole("button", { name: "Roll Back" }).click();
  await expect(page.getByRole("status").filter({ hasText: 'Rolled back wave "Wave 3 Completed". Dependent waves remain blocked.' })).toBeVisible();
  expect(captured.rollback).toEqual([{ reason: "operator rollback campaign" }]);
  await expect(completedArticle).toContainText("Rolled back");
  await expect(page.getByTestId("wave-rollback-wave-completed")).toContainText("Rolled back by admin-waves: operator rollback campaign");
});
