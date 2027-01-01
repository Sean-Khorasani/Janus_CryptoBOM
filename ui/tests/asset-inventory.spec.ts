import { expect, test } from "@playwright/test";

const agent = {
  host_uuid: "agent-1", hostname: "finance-linux-01", os_name: "Linux", os_version: "24.04",
  arch: "x86_64", execution_mode: 1, last_seen: "2026-06-11T00:00:00Z", scan_progress: 42,
  current_scan_path: "/srv/app", cpu_usage: 1, mem_usage: 20, status: "Idle", total_files_scanned: 400,
  agent_version: "1.2.3", observed_ip: "10.0.0.7", dns_name: "finance-linux-01.example.test",
  first_registered_at: "2026-01-01T00:00:00Z", last_registered_at: "2026-06-11T00:00:00Z",
  last_scan_id: "scan-1", last_scan_finished: "2026-06-10T23:00:00Z", last_scan_severity: 5, open_findings: 1
};

type Metadata = {
  host_uuid: string;
  owner: string;
  business_service: string;
  criticality: string;
  tags: string[];
  lifecycle_status: string;
  decommission_reason?: string;
  department_id?: string;
};

type HistoryEntry = {
  history_id: number;
  host_uuid: string;
  action: string;
  snapshot: Metadata;
  changed_by: string;
  changed_at: string;
};

test("asset metadata panel edits tags/lifecycle and shows history", async ({ page }) => {
  let savedPayload: Record<string, unknown> | null = null;
  let metadata: Metadata = {
    host_uuid: "agent-1", owner: "alice", business_service: "payments", criticality: "high",
    tags: ["prod", "pci"], lifecycle_status: "active", decommission_reason: "", department_id: "dept-eng"
  };
  let history: HistoryEntry[] = [{
    history_id: 1, host_uuid: "agent-1", action: "updated", snapshot: { ...metadata, tags: [...metadata.tags] },
    changed_by: "admin", changed_at: "2026-06-10T12:00:00Z"
  }];
  let serial = 2;

  await page.route("**/api/**", route => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 1, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [agent] });
    if (path === "/api/departments") {
      return route.fulfill({
        status: 200,
        json: [
          { department_id: "dept-eng", code: "eng", name: "Engineering", path: "Engineering", depth: 0 },
          { department_id: "dept-sec", code: "sec", name: "Security", path: "Security", depth: 0 },
        ],
      });
    }
    if (path === "/api/agents/agent-1/scans") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/agents/agent-1/connections") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/reports/scan-1/findings") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/assets/metadata/agent-1" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: metadata });
    }
    if (path === "/api/assets/metadata/agent-1/history" && request.method() === "GET") {
      return route.fulfill({ status: 200, json: history });
    }
    if (path === "/api/assets/metadata/agent-1" && request.method() === "PUT") {
      savedPayload = request.postDataJSON() as Record<string, unknown>;
      metadata = {
        host_uuid: "agent-1",
        owner: String(savedPayload.owner || ""),
        business_service: String(savedPayload.business_service || ""),
        criticality: String(savedPayload.criticality || "medium"),
        tags: Array.isArray(savedPayload.tags) ? (savedPayload.tags as string[]) : [],
        lifecycle_status: String(savedPayload.lifecycle_status || "active"),
        decommission_reason: String(savedPayload.lifecycle_status === "decommissioned" ? (savedPayload.decommission_reason || "") : ""),
        department_id: String(savedPayload.department_id || ""),
      };
      history = [{
        history_id: serial++, host_uuid: "agent-1", action: "updated",
        snapshot: { ...metadata, tags: [...metadata.tags] }, changed_by: "admin", changed_at: "2026-06-11T12:00:00Z"
      }, ...history];
      return route.fulfill({ status: 200, json: metadata });
    }
    if (path === "/api/assets/metadata/agent-1" && request.method() === "DELETE") {
      const prior = { ...metadata, tags: [...metadata.tags] };
      metadata = { host_uuid: "agent-1", owner: "", business_service: "", criticality: "medium", tags: [], lifecycle_status: "active", decommission_reason: "", department_id: "" };
      history = [{
        history_id: serial++, host_uuid: "agent-1", action: "deleted", snapshot: prior,
        changed_by: "admin", changed_at: "2026-06-11T12:05:00Z"
      }, ...history];
      return route.fulfill({ status: 200, json: { status: "deleted", host_uuid: "agent-1" } });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());
  await expect(page.getByText("Agent Inventory")).toBeVisible();
  // Wait for the server-paginated AgentFleetInventory row and target it
  // directly instead of matching the first row with the hostname (which can be
  // the dashboard-level FleetManagement row before the inventory row loads).
  await expect(page.getByTestId("host-row-agent-1")).toBeVisible();
  const agentRow = page.getByTestId("fleet-inventory-row-agent-1");
  await expect(agentRow).toBeVisible();
  await agentRow.click();

  const dialog = page.getByRole("dialog", { name: "Agent details finance-linux-01" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("heading", { name: "Asset Metadata" })).toBeVisible();
  await expect(dialog.getByLabel("Owner")).toHaveValue("alice");
  await expect(dialog.getByLabel("Business service")).toHaveValue("payments");
  await expect(dialog.getByLabel("Criticality")).toHaveValue("high");
  await expect(dialog.getByLabel("Tags (comma separated)")).toHaveValue("prod, pci");
  await expect(dialog.getByLabel("Department")).toHaveValue("dept-eng");
  await expect(dialog.getByRole("list", { name: "Metadata history" })).toContainText("owner=alice");

  await dialog.getByLabel("Department").selectOption("dept-sec");
  await dialog.getByLabel("Owner").fill("bob");
  await dialog.getByLabel("Business service").fill("risk");
  await dialog.getByLabel("Criticality").selectOption("critical");
  await dialog.getByLabel("Tags (comma separated)").fill(" PCI, prod ");
  await dialog.getByLabel("Lifecycle status").selectOption("decommissioned");
  await expect(dialog.getByLabel("Decommission reason")).toBeEnabled();
  await dialog.getByLabel("Decommission reason").fill("retired");
  await dialog.getByRole("button", { name: "Save metadata" }).click();

  await expect(dialog.getByText("Metadata saved")).toBeVisible();
  expect(savedPayload).toMatchObject({
    owner: "bob", business_service: "risk", criticality: "critical",
    tags: ["PCI", "prod"], lifecycle_status: "decommissioned", decommission_reason: "retired",
    department_id: "dept-sec"
  });
  await expect(dialog.getByLabel("Owner")).toHaveValue("bob");
  await expect(dialog.getByLabel("Department")).toHaveValue("dept-sec");
  await expect(dialog.getByRole("list", { name: "Metadata history" })).toContainText("owner=bob");
  await expect(dialog.getByRole("list", { name: "Metadata history" })).toContainText("lifecycle=decommissioned (retired)");

  await dialog.getByRole("button", { name: "Clear metadata" }).click();
  await expect(dialog.getByText("Metadata cleared")).toBeVisible();
  await expect(dialog.getByLabel("Owner")).toHaveValue("");
  await expect(dialog.getByLabel("Lifecycle status")).toHaveValue("active");
  await expect(dialog.getByLabel("Department")).toHaveValue("");
  await expect(dialog.getByRole("list", { name: "Metadata history" })).toContainText("deleted by admin");
  await expect(dialog.getByRole("list", { name: "Metadata history" })).toContainText("owner=bob");
});
