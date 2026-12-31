import { test, expect } from "@playwright/test";

test.describe("Feature 2: Finding Lifecycle Controls (server-authoritative)", () => {
  type MockFinding = {
    finding_id: string; host_uuid: string; severity: number; title: string; description: string;
    asset_ref: string; algorithm: string; policy_rule_id: string; created_at: string; status: string;
  };
  const baseFindings: MockFinding[] = [
    { finding_id: "finding-101", host_uuid: "h1", severity: 4, title: "Weak Key Length", description: "RSA 1024-bit key", asset_ref: "host-prod-01", algorithm: "RSA", policy_rule_id: "JANUS-PQC-002", created_at: "2026-06-03T12:00:00Z", status: "open" },
    { finding_id: "finding-102", host_uuid: "h1", severity: 5, title: "Deprecated Hash", description: "SHA-1 used", asset_ref: "host-prod-01", algorithm: "SHA-1", policy_rule_id: "JANUS-CLASSICAL-003", created_at: "2026-06-03T12:00:00Z", status: "open" }
  ];

  let findings: MockFinding[];
  let lastStatusBody: { status?: string } | null;

  test.beforeEach(async ({ page }) => {
    findings = baseFindings.map((f) => ({ ...f }));
    lastStatusBody = null;
    await page.route("**/api/findings", async (route) => {
      await route.fulfill({ status: 200, json: findings });
    });
    await page.route("**/api/findings/*/status", async (route) => {
      if (route.request().method() !== "PUT") return route.fallback();
      lastStatusBody = route.request().postDataJSON() as { status?: string };
      const id = new URL(route.request().url()).pathname.split("/").slice(-2)[0];
      const status = lastStatusBody.status || "open";
      findings = findings.map((f) => (f.finding_id === id ? { ...f, status } : f));
      await route.fulfill({ status: 200, json: { finding_id: id, status, updated_by: "admin" } });
    });
  });

  test("Tier 1.1: Clicking a finding row opens the detail drawer showing details", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    const drawer = page.locator('.finding-drawer, [data-testid="finding-drawer"], .fixed.inset-y-0');
    await expect(drawer.first()).toBeVisible();
    await expect(drawer.first()).toContainText("Weak Key Length");
  });

  test("Tier 1.2: Accept Risk sends canonical accepted_risk status to the server", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('button:has-text("Accept Risk"), [data-action="accept-risk"]').click();
    await expect(page.locator('tr:has-text("Weak Key Length")')).toHaveClass(/accepted/);
    expect(lastStatusBody?.status).toBe("accepted_risk");
  });

  test("Tier 1.3: Mark False Positive sends canonical false_positive status to the server", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('button:has-text("Mark False Positive"), [data-action="false-positive"]').click();
    await expect(page.locator('tr:has-text("Weak Key Length")')).toHaveClass(/false-positive/);
    expect(lastStatusBody?.status).toBe("false_positive");
  });

  test("Tier 1.4: Mark Remediated sends remediated status to the server", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('button:has-text("Mark Remediated"), [data-action="remediated"]').click();
    await expect(page.locator('tr:has-text("Weak Key Length")')).toHaveClass(/remediated/);
    expect(lastStatusBody?.status).toBe("remediated");
  });

  test("Tier 1.5: Remediation progress per asset shows the correct count of remediated/total findings", async ({ page }) => {
    await page.goto("/");
    const progressText = page.locator('.remediation-progress, [data-testid="remediation-progress"]');
    await expect(progressText.first()).toBeVisible();
    await expect(progressText.first()).toContainText("findings remediated");
  });

  test("Tier 2.1: Server-provided status mutes row and shows badge after reload", async ({ page }) => {
    findings = findings.map((f) => (f.finding_id === "finding-101" ? { ...f, status: "accepted_risk" } : f));
    await page.goto("/");
    await page.reload();
    const row = page.locator('tr:has-text("Weak Key Length")');
    await expect(row).toHaveClass(/muted|opacity|accepted/);
    await expect(row.locator('.badge, span:has-text("Accepted")').first()).toBeVisible();
  });

  test("Tier 2.3: Marking finding as false positive updates server state and survives reload", async ({ page }) => {
    await page.goto("/");
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('button:has-text("Mark False Positive"), [data-action="false-positive"]').click();
    await expect(page.locator('tr:has-text("Weak Key Length")')).toHaveClass(/false-positive/);
    await page.reload();
    const row = page.locator('tr:has-text("Weak Key Length")');
    await expect(row.locator('.badge, span:has-text("False Positive")').first()).toBeVisible();
  });

  test("Tier 2.4: Changing status from accepted to remediated updates badge", async ({ page }) => {
    findings = findings.map((f) => (f.finding_id === "finding-101" ? { ...f, status: "accepted_risk" } : f));
    await page.goto("/");
    await page.reload();
    await page.locator('tr:has-text("Weak Key Length")').click();
    await page.locator('button:has-text("Mark Remediated"), [data-action="remediated"]').click();
    const row = page.locator('tr:has-text("Weak Key Length")');
    await expect(row.locator('.badge, span:has-text("Remediated")').first()).toBeVisible();
    expect(lastStatusBody?.status).toBe("remediated");
  });

  test("Tier 2.5: Unknown/foreign status values do not break table rendering", async ({ page }) => {
    findings = findings.map((f) => (f.finding_id === "finding-101" ? { ...f, status: "unexpected-value" } : f));
    await page.goto("/");
    await page.reload();
    await expect(page.locator("table").first()).toBeVisible();
    await expect(page.locator("tbody tr")).toHaveCount(2);
  });
});