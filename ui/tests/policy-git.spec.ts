import { expect, test } from "@playwright/test";

test("settings and admin configures policy Git sync and stages a proposal", async ({ page }) => {
  const gitToken = ["git", "token", "value"].join("-");
  let config: Record<string, unknown> = { configured: false };
  const captured: Record<string, unknown> = {};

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
    if (path === "/api/admin/release-check") return route.fulfill({ status: 200, json: { release_ready: true, checks: [] } });
    if (path === "/api/admin/policy-git") {
      if (method === "GET") return route.fulfill({ status: 200, json: config });
      if (method === "PUT") {
        captured.config = request.postDataJSON();
        const body = captured.config as Record<string, string>;
        config = {
          configured: true,
          tenant_id: "default",
          provider: body.provider,
          base_url: body.base_url,
          repository: body.repository,
          branch: body.branch,
          path: body.path,
          token_configured: Boolean(body.token) || Boolean((config as { token_configured?: boolean }).token_configured),
          write_back_status: Boolean(body.write_back_status),
          status_context: body.status_context || "janus/policy-sync",
          last_sync_status: (config as { last_sync_status?: string }).last_sync_status || "",
          last_commit_sha: (config as { last_commit_sha?: string }).last_commit_sha || "",
          last_proposal_id: (config as { last_proposal_id?: string }).last_proposal_id || "",
          last_writeback_state: (config as { last_writeback_state?: string }).last_writeback_state || "",
          last_writeback_context: (config as { last_writeback_context?: string }).last_writeback_context || "",
          last_writeback_sha: (config as { last_writeback_sha?: string }).last_writeback_sha || "",
          last_writeback_at: (config as { last_writeback_at?: string }).last_writeback_at || "",
          last_writeback_error: ""
        };
        return route.fulfill({ status: 200, json: config });
      }
      if (method === "DELETE") {
        captured.configDelete = true;
        config = { configured: false };
        return route.fulfill({ status: 200, json: { deleted: true } });
      }
    }
    if (path === "/api/admin/policy-git/sync" && method === "POST") {
      captured.sync = true;
      config = {
        ...config,
        last_sync_status: "pending_approval",
        last_synced_at: "2027-01-01T01:00:00Z",
        last_commit_sha: "abc123def456",
        last_proposal_id: "prop-1",
        last_sync_error: "",
        ...((config as { write_back_status?: boolean }).write_back_status ? {
          last_writeback_state: "success",
          last_writeback_context: (config as { status_context?: string }).status_context || "janus/policy-sync",
          last_writeback_sha: "commit-sha-123456",
          last_writeback_at: "2027-01-01T01:00:01Z",
          last_writeback_error: ""
        } : {})
      };
      return route.fulfill({
        status: 201,
        json: {
          status: "pending_approval",
          proposal: { proposal_id: "prop-1", version: "git-policy-1", action: "import" },
          git: {
            provider: "github", repository: "acme/policies", branch: "main",
            path: "policies/security.yaml", revision: "abc123def456", synced_at: "2027-01-01T01:00:00Z"
          },
          ...((config as { write_back_status?: boolean }).write_back_status ? {
            writeback: { attempted: true, posted: true, state: "success", context: "ci/janus-policy", sha: "commit-sha-123456" }
          } : {})
        }
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-admin") !== null);
  await page.evaluate(() => document.getElementById("tab-admin")?.click());
  await expect(page.getByRole("heading", { name: "Policy Git sync" })).toBeVisible();
  await expect(page.getByText("No Policy Git sync configuration yet.")).toBeVisible();

  await page.getByLabel("Policy Git repository").fill("acme/policies");
  await page.getByLabel("Policy Git branch").fill("main");
  await page.getByLabel("Policy Git path").fill("policies/security.yaml");
  await page.getByLabel("Policy Git base URL").fill("https://api.github.com");
  await page.getByLabel("Policy Git token", { exact: true }).fill(gitToken);
  await page.getByLabel("Policy Git write-back status").check();
  await page.getByLabel("Policy Git status context").fill("ci/janus-policy");
  await page.getByRole("button", { name: "Save policy Git config" }).click();
  await expect(page.getByText("Policy Git sync configuration saved.")).toBeVisible();
  expect(captured.config).toEqual({
    provider: "github",
    base_url: "https://api.github.com",
    repository: "acme/policies",
    branch: "main",
    path: "policies/security.yaml",
    token: gitToken,
    clear_token: false,
    write_back_status: true,
    status_context: "ci/janus-policy"
  });
  await expect(page.getByText("Token: configured (masked)")).toBeVisible();
  await expect(page.getByText("Commit status write-back: enabled (ci/janus-policy)")).toBeVisible();
  await expect(page.getByLabel("Policy Git token", { exact: true })).toHaveValue("");

  await page.getByRole("button", { name: "Sync policy Git now" }).click();
  await expect(page.getByText("Staged policy proposal prop-1 (import) for git-policy-1 from github acme/policies@main:policies/security.yaml")).toBeVisible();
  expect(captured.sync).toBe(true);
  await expect(page.getByText(/Last sync: pending_approval/)).toBeVisible();
  await expect(page.getByText("Proposal: prop-1")).toBeVisible();
  await expect(page.getByText(/Last write-back: success.*ci\/janus-policy/)).toBeVisible();

  await page.getByRole("button", { name: "Delete policy Git config" }).click();
  await expect(page.getByText("Policy Git sync configuration deleted.")).toBeVisible();
  expect(captured.configDelete).toBe(true);
  await expect(page.getByText("No Policy Git sync configuration yet.")).toBeVisible();
});
