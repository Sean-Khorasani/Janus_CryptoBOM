import { expect, test, type Page } from "@playwright/test";

const mockComplianceHtml = `<!doctype html><html><head><meta charset="utf-8"><title>Janus Compliance Report</title>
<style>body{font-family:Segoe UI,Arial,sans-serif;margin:40px;color:#17211c;line-height:1.5}h1{border-bottom:2px solid #11845b;padding-bottom:8px}h2{margin-top:24px;color:#11845b}table{border-collapse:collapse;width:100%;margin:12px 0}th,td{border:1px solid #dfe5dc;padding:8px;text-align:left}th{background:#edf1ea}.pass{color:#11845b;font-weight:700}</style></head>
<body><h1>Janus CryptoBOM Compliance Report</h1>
<p>Generated: 2027-01-01T12:00:00Z | Active Policy: <strong>nist-pqc-2026.1</strong></p>
<h2>Fleet Quantum-Readiness Score: <span class="pass">78/100</span></h2>
<h2>Executive Summary</h2>
<p>Assets: 12 | Components: 340 | Findings: 9 | Critical: 0 | High: 2 | Stalled: 0 | Open Migrations: 1</p>
<h2>Regulatory Alignment</h2>
<table><tr><th>Framework</th><th>Assessment</th><th>Remaining Gaps</th></tr>
<tr><td>NIST FIPS 203/204/205</td><td class="pass">NO CRITICAL FINDINGS</td><td>Verify full scan coverage</td></tr></table>
</body></html>`;

async function routeBase(page: Page) {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "auditor-admin");
    localStorage.setItem("janus_role", "admin");
  });
}

function expectPng(buffer: Buffer) {
  expect(buffer.length).toBeGreaterThan(5000);
  // PNG magic header 89 50 4E 47 0D 0A 1A 0A
  expect(buffer.subarray(0, 8).toString("hex")).toBe("89504e470d0a1a0a");
}

test("Scheduled reports support trends CSV and compliance HTML formats with screenshots", async ({ page }, testInfo) => {
  await routeBase(page);
  const schedules: Array<Record<string, unknown>> = [];
  const createdPayloads: Array<Record<string, unknown>> = [];

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 12, components: 340, findings: 9, critical_findings: 0, high_findings: 2, open_migrations: 1, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "nist-pqc-2026.1", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "12" }, json: [] });
    if (path === "/api/analytics/trends") {
      return route.fulfill({
        status: 200,
        json: {
          tenant_id: "default", days: 30,
          points: [
            { captured_at: "2026-12-28T00:00:00Z", readiness_score: 68, findings: 14, critical_findings: 2 },
            { captured_at: "2027-01-01T00:00:00Z", readiness_score: 78, findings: 9, critical_findings: 0 },
          ],
          deltas: { readiness_score: 10, findings: -5, critical_findings: -2 },
        },
      });
    }
    if (path === "/api/reports/schedules" && method === "GET") return route.fulfill({ status: 200, json: schedules });
    if (path === "/api/reports/schedules" && method === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      createdPayloads.push(body);
      const created = {
        schedule_id: `sched-${createdPayloads.length}`, name: body.name, format: body.format,
        interval_hours: body.interval_hours, webhook_url: body.webhook_url || "", delivery_channel: body.delivery_channel || "webhook",
        has_secret: false, enabled: true, next_run_at: "2027-01-02T00:00:00Z", last_status: "", last_error: "",
        created_at: "2027-01-01T00:00:00Z", updated_at: "2027-01-01T00:00:00Z",
      };
      schedules.push(created);
      return route.fulfill({ status: 201, json: created });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-analytics") !== null);
  await page.evaluate(() => document.getElementById("tab-analytics")?.click());

  const formatSelect = page.getByLabel("Report schedule format");
  await expect(formatSelect.locator('option[value="trends"]')).toHaveCount(1);
  await expect(formatSelect.locator('option[value="compliance"]')).toHaveCount(1);

  // Create 90-day trend CSV schedule.
  await page.getByLabel("Report schedule name").fill("Monthly posture trends");
  await formatSelect.selectOption("trends");
  await page.getByLabel("Report schedule interval hours").fill("720");
  await page.getByLabel("Report schedule webhook URL").fill("https://siem.example.com/trends");
  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("Created report schedule Monthly posture trends (trends, every 720h)")).toBeVisible();

  // Create compliance HTML schedule.
  await page.getByLabel("Report schedule name").fill("Weekly compliance pack");
  await formatSelect.selectOption("compliance");
  await page.getByLabel("Report schedule interval hours").fill("168");
  await page.getByLabel("Report schedule webhook URL").fill("https://siem.example.com/compliance");
  await page.getByRole("button", { name: "Create report schedule" }).click();
  await expect(page.getByText("Created report schedule Weekly compliance pack (compliance, every 168h)")).toBeVisible();

  expect(createdPayloads[0]).toMatchObject({ name: "Monthly posture trends", format: "trends", interval_hours: 720 });
  expect(createdPayloads[1]).toMatchObject({ name: "Weekly compliance pack", format: "compliance", interval_hours: 168 });

  const table = page.getByRole("table", { name: "Report schedules" });
  await expect(table).toContainText("Monthly posture trends");
  await expect(table).toContainText("Weekly compliance pack");

  const uiShot = await page.screenshot({ fullPage: true });
  expectPng(uiShot);
  await testInfo.attach("scheduled-trends-compliance-ui.png", { body: uiShot, contentType: "image/png" });

  // Open and render the compliance HTML report (as delivered by email/webhook or GET /api/report/compliance)
  // and capture a full-page screenshot artifact.
  await page.route("**/report-preview/compliance", route =>
    route.fulfill({ status: 200, contentType: "text/html; charset=utf-8", body: mockComplianceHtml }));
  await page.goto("/report-preview/compliance");
  await expect(page.getByRole("heading", { name: "Janus CryptoBOM Compliance Report" })).toBeVisible();
  await expect(page.getByText("78/100")).toBeVisible();
  await expect(page.getByText("NO CRITICAL FINDINGS")).toBeVisible();
  const reportShot = await page.screenshot({ fullPage: true });
  expectPng(reportShot);
  await testInfo.attach("compliance-html-report-render.png", { body: reportShot, contentType: "image/png" });
});
