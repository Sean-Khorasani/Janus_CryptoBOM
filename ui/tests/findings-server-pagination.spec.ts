import { expect, test, type Page } from "@playwright/test";

const asset = {
  host_uuid: "h1", hostname: "host-1", os_name: "Linux", os_version: "24.04", arch: "x86_64",
  execution_mode: 1, last_seen: "2027-01-01T00:00:00Z", scan_progress: 100, current_scan_path: "/srv/app",
  cpu_usage: 1, mem_usage: 20, status: "Idle", total_files_scanned: 100, agent_version: "test",
  observed_ip: "10.0.0.1", dns_name: "host-1.example.test", first_registered_at: "2027-01-01T00:00:00Z",
  last_registered_at: "2027-01-01T00:00:00Z", last_scan_id: "scan-1", last_scan_finished: "2027-01-01T00:00:00Z",
  last_scan_severity: 5, open_findings: 60,
};

const findings = Array.from({ length: 60 }, (_, index) => {
  const n = index + 1;
  return {
    finding_id: `finding-${n}`,
    host_uuid: "h1",
    severity: n % 2 === 0 ? 5 : 4,
    title: `Finding ${String(n).padStart(2, "0")}`,
    description: `Synthetic finding ${n}`,
    asset_ref: "host-1",
    algorithm: n % 3 === 0 ? "SHA-1" : "RSA",
    policy_rule_id: "JANUS-PQC-002",
    migration_profile: "hybrid-tls13-mlkem-mldsa",
    created_at: "2027-01-01T00:00:00Z",
    confidence: n % 2 === 0 ? 0.9 : 0.4,
    status: "open",
  };
});

async function mockApi(page: Page, findingRequests: URL[]) {
  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: {
          assets: 1, components: 1, findings: 60, critical_findings: 30, high_findings: 30,
          open_migrations: 0, readiness_score: 42, stalled_agents: 0, algorithm_histogram: { RSA: 40, "SHA-1": 20 },
        },
      });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [asset] });
    if (path === "/api/components") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/findings" && request.method() === "GET") {
      findingRequests.push(url);
      const limit = Number(url.searchParams.get("limit") || "200");
      const offset = Number(url.searchParams.get("offset") || "0");
      const search = (url.searchParams.get("search") || "").toLowerCase();
      const minConfidence = Number(url.searchParams.get("min_confidence") || "0");
      const slaBreached = url.searchParams.get("sla_breached") === "true";
      const sort = url.searchParams.get("sort") || "severity";
      const order = url.searchParams.get("order") || "desc";
      let rows = findings.filter(f => {
        if (search && !f.title.toLowerCase().includes(search)) return false;
        if (minConfidence > 0 && f.confidence < minConfidence) return false;
        if (slaBreached && f.finding_id !== "finding-60") return false;
        return true;
      });
      rows = [...rows].sort((a, b) => {
        let cmp = 0;
        if (sort === "algorithm") cmp = a.algorithm.localeCompare(b.algorithm);
        else cmp = a.severity - b.severity;
        return order === "asc" ? cmp : -cmp;
      });
      const total = rows.length;
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": String(total) },
        json: rows.slice(offset, offset + limit),
      });
    }
    if (path === "/api/migrations") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/sla/metrics") {
      return route.fulfill({ status: 200, json: { sla_assignments: { breach_finding_ids: ["finding-60"] } } });
    }
    if (path === "/api/llm/status") return route.fulfill({ status: 200, json: { enabled: false } });
    return route.fulfill({ status: 200, json: [] });
  });
}

test.describe("Findings server-side pagination", () => {
  test("paginates, searches, filters and sorts through the findings API", async ({ page }) => {
    const findingRequests: URL[] = [];
    await mockApi(page, findingRequests);
    await page.goto("/");

    const summary = page.getByTestId("findings-pagination-summary");
    await expect(summary).toHaveText("Showing 1 to 25 of 60 findings");
    const findingRows = page.locator('table:has(th[data-sort-col="severity"]) tbody tr');
    await expect(findingRows).toHaveCount(25);

    await page.getByRole("button", { name: "Next page" }).click();
    await expect(summary).toHaveText("Showing 26 to 50 of 60 findings");
    await expect.poll(() => findingRequests.some(u => u.searchParams.get("limit") === "25" && u.searchParams.get("offset") === "25")).toBe(true);

    await page.getByRole("button", { name: "Previous page" }).click();
    await expect(summary).toHaveText("Showing 1 to 25 of 60 findings");

    await page.getByLabel("Search findings").fill("Finding 60");
    await expect(summary).toHaveText("Showing 1 to 1 of 1 findings");
    await expect.poll(() => findingRequests.some(u => u.searchParams.get("search") === "Finding 60")).toBe(true);

    await page.getByLabel("Search findings").fill("");
    await expect(summary).toHaveText("Showing 1 to 25 of 60 findings");

    await page.getByLabel("Minimum finding confidence").selectOption("0.85");
    await expect(summary).toHaveText("Showing 1 to 25 of 30 findings");
    await expect.poll(() => findingRequests.some(u => u.searchParams.get("min_confidence") === "0.85")).toBe(true);

    await page.getByLabel("Minimum finding confidence").selectOption("0");
    await expect(summary).toHaveText("Showing 1 to 25 of 60 findings");
    await page.getByRole("button", { name: /SLA breached/ }).click();
    await expect(summary).toHaveText("Showing 1 to 1 of 1 findings");
    await expect.poll(() => findingRequests.some(u => u.searchParams.get("sla_breached") === "true")).toBe(true);

    await page.getByRole("button", { name: /SLA breached/ }).click();
    await expect(summary).toHaveText("Showing 1 to 25 of 60 findings");
    await page.locator('th[data-sort-col="severity"]').click();
    await expect.poll(() => findingRequests.some(u => u.searchParams.get("sort") === "severity" && u.searchParams.get("order") === "asc")).toBe(true);
  });
});
