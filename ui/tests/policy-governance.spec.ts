import { expect, test } from "@playwright/test";

test("policy studio previews impact, compares revisions and rolls back with audit-visible history", async ({ page }) => {
  const captured: Record<string, unknown> = {};
  let policiesData = {
    active: "nist-pqc-2026.1",
    available: [
      {
        version: "nist-pqc-2026.1",
        minimum_rsa_key_bits: 3072,
        minimum_dh_safe_prime_bits: 3072,
        require_tls_13: true,
        require_hybrid_pq_tls_13: true,
        preferred_kem: "X25519MLKEM768",
        preferred_signature: "ML-DSA-65",
      },
      {
        version: "custom",
        minimum_rsa_key_bits: 4096,
        minimum_dh_safe_prime_bits: 3072,
        require_tls_13: true,
        require_hybrid_pq_tls_13: true,
        preferred_kem: "X25519MLKEM768",
        preferred_signature: "ML-DSA-87",
      },
    ],
  };
  let revisions = [
    { revision_id: 2, version: "custom", action: "update", changed_by: "alice", created_at: "2027-01-01T12:00:00Z", profile_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" },
    { revision_id: 1, version: "custom", action: "import", changed_by: "alice", created_at: "2027-01-01T10:00:00Z", profile_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
  ];

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    const method = request.method();
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: policiesData });
    if (path === "/api/policies/dry-run" && method === "POST") {
      captured.preview = request.postDataJSON();
      return route.fulfill({
        status: 200,
        json: {
          current_version: "nist-pqc-2026.1",
          candidate_version: "custom",
          hosts_evaluated: 2,
          truncated: false,
          current_findings: { total: 5, critical: 1, high: 2, medium: 1, low: 1, info: 0 },
          candidate_findings: { total: 4, critical: 2, high: 1, medium: 1, low: 0, info: 0 },
          added: [
            { host_uuid: "host-2", asset_ref: "file:b.go", algorithm: "RSA", policy_rule_id: "JANUS-PQC-001", severity: 4, title: "Classical public-key signature cryptography is quantum-vulnerable" },
          ],
          added_count: 1,
          removed: [
            { host_uuid: "host-1", asset_ref: "file:a.go", algorithm: "RSA", policy_rule_id: "JANUS-PQC-001", severity: 4, title: "Classical public-key signature cryptography is quantum-vulnerable" },
            { host_uuid: "host-1", asset_ref: "file:a.go", algorithm: "RSA", policy_rule_id: "JANUS-PQC-002", severity: 5, title: "RSA key size below 2026 transition threshold" },
          ],
          removed_count: 2,
          severity_changed: [],
          severity_changed_count: 0,
          unchanged: 3,
          affected_hosts: 2,
          notes: "Re-evaluated offline from latest stored telemetry.",
        },
      });
    }
    if (path === "/api/policies/custom/revisions" && method === "GET") {
      return route.fulfill({ status: 200, json: { version: "custom", built_in: false, revisions } });
    }
    if (path === "/api/policies/nist-pqc-2026.1/revisions" && method === "GET") {
      return route.fulfill({ status: 200, json: { version: "nist-pqc-2026.1", built_in: true, revisions: [] } });
    }
    if (path === "/api/policies/custom/diff" && method === "GET") {
      captured.diff = { from: url.searchParams.get("from"), to: url.searchParams.get("to") };
      return route.fulfill({
        status: 200,
        json: {
          version: "custom",
          from_revision: revisions[1],
          to_revision: revisions[0],
          changes: [
            { field: "minimum_rsa_key_bits", from: 2048, to: 4096 },
            { field: "require_hybrid_pq_tls_13", from: false, to: true },
            { field: "framework_mappings", from: ["NIST.FIPS.203"], to: ["NIST.FIPS.203", "CNSA.2.0"] },
          ],
        },
      });
    }
    if (path === "/api/policies/custom/rollback" && method === "POST") {
      captured.rollback = request.postDataJSON();
      revisions = [
        { revision_id: 3, version: "custom", action: "rollback", changed_by: "admin", created_at: "2027-01-01T14:00:00Z", profile_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" },
        ...revisions,
      ];
      policiesData = {
        ...policiesData,
        available: policiesData.available.map(p => p.version === "custom" ? { ...p, minimum_rsa_key_bits: 2048 } : p),
      };
      return route.fulfill({ status: 200, json: { status: "ok", version: "custom", restored_from_revision: 1 } });
    }
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-policy") !== null);
  await page.evaluate(() => document.getElementById("tab-policy")?.click());
  await expect(page.getByRole("heading", { name: "Centralized Policy Studio" })).toBeVisible();

  // Dry-run impact preview calls the API and shows added/removed findings.
  await page.getByRole("button", { name: "Preview impact of custom" }).click();
  await expect(page.getByRole("heading", { name: "Impact preview for custom" })).toBeVisible();
  expect(captured.preview).toEqual({ version: "custom" });
  await expect(page.getByText("2 hosts evaluated")).toBeVisible();
  await expect(page.getByRole("list", { name: "Added findings" })).toContainText("host-2 | file:b.go | RSA | JANUS-PQC-001 | severity 4");
  await expect(page.getByRole("list", { name: "Removed findings" })).toContainText("JANUS-PQC-002 | severity 5");
  await expect(page.getByText("Re-evaluated offline from latest stored telemetry.")).toBeVisible();

  // Revision history shows snapshots and compares them via the diff endpoint.
  await page.getByRole("button", { name: "View revision history of custom" }).click();
  await expect(page.getByRole("heading", { name: "Revision history for custom" })).toBeVisible();
  await expect(page.getByText("#2", { exact: true })).toBeVisible();
  await expect(page.getByText("#1", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Compare revisions of custom" }).click();
  expect(captured.diff).toEqual({ from: "1", to: "2" });
  await expect(page.getByText("Changes #1 to #2")).toBeVisible();
  await expect(page.getByRole("list", { name: "Policy revision differences" })).toContainText("minimum_rsa_key_bits: 2048 -> 4096");
  await expect(page.getByRole("list", { name: "Policy revision differences" })).toContainText("require_hybrid_pq_tls_13: false -> true");
  await expect(page.getByRole("list", { name: "Policy revision differences" })).toContainText("CNSA.2.0");

  // Rollback restores revision 1, records a new revision and refreshes the profile list.
  page.on("dialog", dialog => void dialog.accept());
  await page.getByRole("button", { name: "Restore custom from revision 1" }).click();
  await expect.poll(() => captured.rollback).toEqual({ revision_id: 1 });
  await expect(page.getByText('Restored "custom" from revision 1 as a new revision.')).toBeVisible();
  await expect(page.getByText("#3", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Restore custom from revision 3" })).toBeVisible();
  await expect.poll(async () => page.getByText("2048", { exact: true }).count()).toBeGreaterThan(0);

  // Built-in profiles are read-only with no revision history.
  await page.getByRole("button", { name: "View revision history of nist-pqc-2026.1" }).click();
  await expect(page.getByRole("heading", { name: "Revision history for nist-pqc-2026.1" })).toBeVisible();
  await expect(page.getByText("Built-in profiles are read-only and have no tenant revision history.")).toBeVisible();
});
