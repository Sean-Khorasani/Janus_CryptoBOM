import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

const qdayScenario = {
  id: "qday_public_key",
  name: "Q-Day public-key break",
  severity: "critical",
  urgency: "immediate",
  summary: "Classical public-key cryptography is assumed broken.",
  affected_algorithms: ["RSA", "ECDSA"],
  replacement_targets: { RSA: "ML-KEM-768/1024", ECDSA: "ML-DSA-65/87" },
  default_replacement: "Hybrid X25519MLKEM768 + ML-DSA-65/87",
  recommended_profile: "hybrid-tls13-mlkem-mldsa",
  containment_steps: ["Disable classical-only key exchange"],
};

test("Crisis containment triggers create, edit, evaluate, toggle and delete rules", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-trigger");
    localStorage.setItem("janus_role", "admin");
  });
  type Rule = {
    rule_id: string;
    tenant_id: string;
    name: string;
    enabled: boolean;
    scenario_id?: string;
    affected_algorithms: string[];
    title: string;
    min_severity: number;
    min_findings: number;
    auto_contain: boolean;
    cooldown_minutes: number;
    created_by: string;
    created_at: string;
    updated_at: string;
    last_triggered_at?: string;
    last_plan_id: string;
  };
  const triggers: Rule[] = [];
  const captured = {
    create: [] as Array<Record<string, unknown>>,
    update: [] as Array<{ id: string; body: Record<string, unknown> }>,
    deletes: [] as string[],
    evaluate: [] as string[],
  };
  let seq = 0;
  const makeRule = (id: string, body: Record<string, unknown>): Rule => ({
    rule_id: id,
    tenant_id: "default",
    name: String(body.name || ""),
    enabled: body.enabled !== false,
    scenario_id: body.scenario_id ? String(body.scenario_id) : undefined,
    affected_algorithms: Array.isArray(body.affected_algorithms) ? (body.affected_algorithms as string[]) : [],
    title: body.title ? String(body.title) : "",
    min_severity: Number(body.min_severity ?? 5),
    min_findings: Number(body.min_findings ?? 1),
    auto_contain: Boolean(body.auto_contain),
    cooldown_minutes: Number(body.cooldown_minutes ?? 60),
    created_by: "admin-trigger",
    created_at: "2027-07-01T09:00:00Z",
    updated_at: "2027-07-01T09:00:00Z",
    last_triggered_at: undefined,
    last_plan_id: "",
  });

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/crisis/scenarios" && method === "GET") {
      return route.fulfill({ status: 200, json: { schema_version: "janus-crisis-plan-v1", scenarios: [qdayScenario], recipes: [] } });
    }
    if (path === "/api/crisis/plans" && method === "GET") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/crisis/portfolio" && method === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          schema_version: "janus-crisis-portfolio-v1",
          tenant_id: "tenant-a",
          generated_at: "2027-07-01T09:15:00Z",
          summary: {
            plans_total: 0,
            plans_by_status: { active: 0, mitigating: 0, resolved: 0 },
            plans_by_severity: { critical: 0, high: 0 },
            open_plans: 0,
            containment_active_plans: 0,
            oldest_open_plan_age_seconds: 0,
            actions_total: 0,
            actions_by_status: { open: 0, in_progress: 0, blocked: 0, done: 0, dismissed: 0 },
            actions_by_automation: { auto: 0, assisted: 0, manual: 0 },
            open_actions: 0,
            blocked_actions: 0,
            verified_actions: 0,
            sla_breached_actions: 0,
            linked_cases: 0,
            open_linked_cases: 0,
          },
          services: [],
          services_truncated: false,
        },
      });
    }
    if (path === "/api/crisis/drills" && method === "GET") {
      return route.fulfill({ status: 200, json: { schema_version: "janus-crisis-drill-v1", drills: [] } });
    }
    if (path === "/api/crisis/triggers" && method === "GET") {
      return route.fulfill({ status: 200, json: { schema_version: "janus-crisis-trigger-v1", triggers } });
    }
    if (path === "/api/crisis/triggers" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      captured.create.push(body);
      const id = `rule-${++seq}`;
      const rule = makeRule(id, body);
      triggers.unshift(rule);
      return route.fulfill({ status: 201, json: rule });
    }
    if (path.startsWith("/api/crisis/triggers/")) {
      const rest = path.slice("/api/crisis/triggers/".length);
      const [id, sub] = rest.split("/");
      const index = triggers.findIndex(item => item.rule_id === id);
      if (index === -1) return route.fulfill({ status: 404, json: { error: "crisis trigger rule not found" } });
      const rule = triggers[index];
      if (sub === "evaluate" && method === "POST") {
        captured.evaluate.push(id);
        if (!rule.enabled) {
          return route.fulfill({
            status: 200,
            json: {
              rule_id: id, rule_name: rule.name, tenant_id: "default", status: "skipped", reason: "disabled",
              matched_findings: 0, min_findings: rule.min_findings, min_severity: rule.min_severity,
            },
          });
        }
        rule.last_triggered_at = "2027-07-01T09:05:00Z";
        rule.last_plan_id = "plan-trigger-1";
        return route.fulfill({
          status: 200,
          json: {
            rule_id: id, rule_name: rule.name, tenant_id: "default", status: "triggered",
            matched_findings: 3, min_findings: rule.min_findings, min_severity: rule.min_severity,
            plan_id: "plan-trigger-1",
            containment_policy_version: rule.auto_contain ? "crisis-plan-trigger-1" : "",
          },
        });
      }
      if (method === "PUT") {
        const body = request.postDataJSON() as Record<string, unknown>;
        captured.update.push({ id, body });
        Object.assign(rule, body);
        if (body.scenario_id) rule.affected_algorithms = [];
        if (Array.isArray(body.affected_algorithms)) rule.scenario_id = undefined;
        rule.updated_at = "2027-07-01T09:06:00Z";
        return route.fulfill({ status: 200, json: rule });
      }
      if (method === "DELETE") {
        captured.deletes.push(id);
        triggers.splice(index, 1);
        return route.fulfill({ status: 200, json: { deleted: true, rule_id: id } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-crisis") !== null);
  await page.evaluate(() => document.getElementById("tab-crisis")?.click());
  const panel = page.getByTestId("crisis-response-panel");
  await expect(panel).toBeVisible();
  const triggerSection = page.getByTestId("crisis-trigger-section");
  await expect(triggerSection).toBeVisible();
  await expect(triggerSection).toContainText("Crisis containment triggers");

  // Create a built-in scenario trigger rule with auto containment.
  await page.getByLabel("Trigger name").fill("Q-Day auto");
  await page.getByLabel("Trigger scenario").selectOption("qday_public_key");
  await page.getByLabel("Trigger plan title").fill("Auto Q-Day response");
  await page.getByLabel("Trigger min severity").fill("4");
  await page.getByLabel("Trigger min findings").fill("2");
  await page.getByLabel("Trigger cooldown minutes").fill("30");
  await page.getByLabel("Trigger auto contain").check();
  await page.getByRole("button", { name: "Create trigger rule" }).click();
  await expect(panel.getByRole("status")).toContainText("Created automatic trigger rule Q-Day auto");
  expect(captured.create).toEqual([
    {
      name: "Q-Day auto", enabled: true, title: "Auto Q-Day response", min_severity: 4,
      min_findings: 2, auto_contain: true, cooldown_minutes: 30, scenario_id: "qday_public_key",
    },
  ]);
  const row = page.getByTestId("crisis-trigger-row-rule-1");
  await expect(row).toContainText("Q-Day auto");
  await expect(row).toContainText("Auto Q-Day response");
  await expect(row).toContainText("qday_public_key");
  await expect(row).toContainText("severity >= 4, 2+ finding(s)");
  await expect(row).toContainText("auto-contain");
  await expect(row).toContainText("30m");
  await expect(row).toContainText("enabled");
  await expect(row).toContainText("never");

  // Edit loads the rule and updates changed fields.
  await row.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByLabel("Trigger name")).toHaveValue("Q-Day auto");
  await expect(page.getByLabel("Trigger scenario")).toHaveValue("qday_public_key");
  await expect(page.getByLabel("Trigger plan title")).toHaveValue("Auto Q-Day response");
  await expect(page.getByLabel("Trigger min severity")).toHaveValue("4");
  await expect(page.getByLabel("Trigger min findings")).toHaveValue("2");
  await expect(page.getByLabel("Trigger cooldown minutes")).toHaveValue("30");
  await expect(page.getByLabel("Trigger auto contain")).toBeChecked();
  await expect(page.getByLabel("Trigger enabled")).toBeChecked();
  await page.getByLabel("Trigger min findings").fill("3");
  await page.getByLabel("Trigger auto contain").uncheck();
  await page.getByRole("button", { name: "Save trigger rule" }).click();
  await expect(panel.getByRole("status")).toContainText("Updated automatic trigger rule Q-Day auto");
  expect(captured.update[0]).toEqual({
    id: "rule-1",
    body: {
      name: "Q-Day auto", enabled: true, title: "Auto Q-Day response", min_severity: 4,
      min_findings: 3, auto_contain: false, cooldown_minutes: 30, scenario_id: "qday_public_key",
    },
  });
  await expect(row).toContainText("severity >= 4, 3+ finding(s)");
  await expect(row).toContainText("plan only");

  // Evaluate now shows the outcome, plan and last-triggered metadata.
  await row.getByRole("button", { name: "Evaluate now" }).click();
  await expect(panel.getByRole("status")).toContainText(
    "Trigger evaluation triggered: 3 matching finding(s), plan plan-trigger-1.",
  );
  await expect(page.getByTestId("crisis-trigger-outcome")).toContainText("Trigger result for Q-Day auto: triggered");
  await expect(page.getByTestId("crisis-trigger-outcome")).toContainText(
    "3 matching finding(s) at severity >=4 · threshold 3 · plan plan-trigger-1",
  );
  expect(captured.evaluate).toEqual(["rule-1"]);
  await expect(row).toContainText("plan plan-trigger-1");

  // Toggle disable and enable.
  await row.getByRole("button", { name: "Disable" }).click();
  await expect(panel.getByRole("status")).toContainText("Automatic trigger rule Q-Day auto disabled.");
  expect(captured.update[1]).toEqual({ id: "rule-1", body: { enabled: false } });
  await expect(row).toContainText("disabled");
  await row.getByRole("button", { name: "Enable" }).click();
  await expect(panel.getByRole("status")).toContainText("Automatic trigger rule Q-Day auto enabled.");
  expect(captured.update[2]).toEqual({ id: "rule-1", body: { enabled: true } });

  // Create a custom-algorithm rule, then delete it.
  await page.getByLabel("Trigger name").fill("Vendor custom");
  await page.getByLabel("Trigger scenario").selectOption("custom");
  await page.getByLabel("Trigger affected algorithms").fill("X-CUSTOM, Y-VENDOR");
  await page.getByLabel("Trigger min severity").fill("5");
  await page.getByLabel("Trigger min findings").fill("1");
  await page.getByLabel("Trigger cooldown minutes").fill("0");
  await page.getByRole("button", { name: "Create trigger rule" }).click();
  await expect(panel.getByRole("status")).toContainText("Created automatic trigger rule Vendor custom");
  expect(captured.create[1]).toEqual({
    name: "Vendor custom", enabled: true, title: "", min_severity: 5, min_findings: 1,
    auto_contain: false, cooldown_minutes: 0, affected_algorithms: ["X-CUSTOM", "Y-VENDOR"],
  });
  const customRow = page.getByTestId("crisis-trigger-row-rule-2");
  await expect(customRow).toContainText("custom: X-CUSTOM, Y-VENDOR");
  await expect(customRow).toContainText("severity >= 5, 1+ finding(s)");
  await expect(customRow).toContainText("0m");
  await customRow.getByRole("button", { name: "Delete" }).click();
  await expect(panel.getByRole("status")).toContainText("Deleted automatic trigger rule Vendor custom.");
  await expect(customRow).toHaveCount(0);
  expect(captured.deletes).toEqual(["rule-2"]);

  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const serious = axe.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(
    serious,
    `crisis triggers accessibility violations:\n` +
      serious.map(v => `${v.id} (${v.impact}): ${v.nodes.slice(0, 5).map(n => n.target.join(" ")).join(" ; ")}`).join("\n"),
  ).toEqual([]);
});
