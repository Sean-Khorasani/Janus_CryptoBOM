import { expect, test } from "@playwright/test";
import AxeBuilder from "@axe-core/playwright";

const asset = {
  host_uuid: "comp-agent", hostname: "comp-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2027-01-02T15:04:05Z", scan_progress: 100,
  status: "Idle",
};

const finding = {
  finding_id: "comp-finding-1", host_uuid: "comp-agent", severity: 5,
  title: "RSA-2048 signature is quantum-vulnerable", description: "Legacy RSA signature.",
  algorithm: "RSA-2048", asset_ref: "nginx.conf:12", status: "open", policy_rule_id: "JANUS-PQC-001",
  confidence: 0.94, created_at: "2027-01-02T15:04:05Z", updated_at: "2027-01-02T15:04:05Z",
};

const exception = {
  exception_id: "exc-1", tenant_id: "default", rule_id: "JANUS-PQC-001", asset_ref: "comp-linux-01",
  reason: "Legacy workload migration window", requested_by: "operator", approved_by: "",
  status: "pending", created_at: "2027-01-02T15:04:05Z", expires_at: "2027-01-09T15:04:05Z",
};

const baseline = {
  baseline_id: "base-1", asset_ref: "src/app.go", policy_rule_id: "JANUS-PQC-002", algorithm: "RSA",
  reason: "legacy exposure", status: "active", created_by: "admin", created_at: "2027-01-02T15:04:05Z",
};

test("compliance tab components translate across locales and preserve status messages", async ({ page }) => {
  let exceptionStatus = exception.status;
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 0, findings: 1, critical_findings: 1, high_findings: 0,
          open_migrations: 0, readiness_score: 62, stalled_agents: 0, algorithm_histogram: { "RSA-2048": 1 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/findings") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [finding] });
    if (path === "/api/components") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/sla/metrics") return route.fulfill({ status: 200, json: {} });
    if (path === "/api/compliance/exceptions" && method === "GET") {
      return route.fulfill({ status: 200, json: [{ ...exception, status: exceptionStatus }] });
    }
    if (path === "/api/compliance/exceptions/exc-1/approve" && method === "POST") {
      exceptionStatus = "active";
      return route.fulfill({ status: 200, json: { ...exception, status: "active", approved_by: "admin" } });
    }
    if (path === "/api/finding-baselines" && method === "GET") {
      return route.fulfill({ status: 200, json: [baseline] });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-compliance") !== null);
  await page.locator("#tab-compliance").click();
  await expect(page.getByRole("heading", { name: "Compliance Posture Matrix" })).toBeVisible();
  await expect(page.getByText("Fleet Summary", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Compliance Exceptions & Risk Acceptance" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Request exception" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Approve exception JANUS-PQC-001" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Finding Baselines & Suppression" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add baseline" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revoke baseline src/app.go JANUS-PQC-002" })).toBeVisible();

  const selector = page.getByTestId("locale-select");

  await selector.selectOption("fa");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.getByRole("heading", { name: "ماتریس وضعیت انطباق" })).toBeVisible();
  await expect(page.getByText("انطباق کلی", { exact: true })).toBeVisible();
  await expect(page.getByText("خلاصه ناوگان", { exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "استثناهای انطباق و پذیرش ریسک" })).toBeVisible();
  await expect(page.getByRole("button", { name: "درخواست استثنا" })).toBeVisible();
  await expect(page.getByRole("button", { name: "تأیید استثنا JANUS-PQC-001" })).toBeVisible();
  await expect(page.getByRole("button", { name: "لغو استثنا JANUS-PQC-001" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "خطوط پایه یافته‌ها و سرکوب" })).toBeVisible();
  await expect(page.getByRole("button", { name: "افزودن خط پایه" })).toBeVisible();
  await expect(page.getByRole("button", { name: "لغو خط پایه src/app.go JANUS-PQC-002" })).toBeVisible();
  await expect(page.getByTestId("compliance-exception-exc-1")).toContainText("در انتظار");
  await expect(page.getByTestId("finding-baseline-base-1")).toContainText("فعال");

  const axeFa = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  const seriousFa = axeFa.violations.filter(v => v.impact === "serious" || v.impact === "critical");
  expect(seriousFa.map(v => v.id)).toEqual([]);

  // Placeholder interpolation works for localized action status messages.
  await page.getByRole("button", { name: "تأیید استثنا JANUS-PQC-001" }).click();
  await expect(page.getByTestId("compliance-exceptions").getByRole("status")).toHaveText("استثنا تأیید شد.");

  await selector.selectOption("es");
  await expect(page.getByRole("heading", { name: "Matriz de postura de cumplimiento" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Excepciones de cumplimiento y aceptación de riesgo" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Solicitar excepción" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revocar excepción JANUS-PQC-001" })).toBeVisible();
  await expect(page.getByTestId("compliance-exception-exc-1")).toContainText("activa");
  await expect(page.getByRole("heading", { name: "Líneas base de hallazgos y supresión" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Añadir línea base" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Revocar línea base src/app.go JANUS-PQC-002" })).toBeVisible();
  await expect(page.getByTestId("finding-baseline-base-1")).toContainText("activa");

  await selector.selectOption("zh");
  await expect(page.getByRole("heading", { name: "合规态势矩阵" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "合规例外与风险接受" })).toBeVisible();
  await expect(page.getByRole("button", { name: "请求例外" })).toBeVisible();
  await expect(page.getByRole("button", { name: "撤销例外 JANUS-PQC-001" })).toBeVisible();
  await expect(page.getByTestId("compliance-exception-exc-1")).toContainText("有效");
  await expect(page.getByRole("heading", { name: "发现基线与抑制" })).toBeVisible();
  await expect(page.getByRole("button", { name: "添加基线" })).toBeVisible();
  await expect(page.getByRole("button", { name: "撤销基线 src/app.go JANUS-PQC-002" })).toBeVisible();
  await expect(page.getByTestId("finding-baseline-base-1")).toContainText("有效");
});
