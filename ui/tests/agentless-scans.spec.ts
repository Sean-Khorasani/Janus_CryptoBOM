import { expect, test } from "@playwright/test";

test("agentless SSH scan panel manages credentials, targets, schedules and jobs", async ({ page }) => {
  let credentials: Array<Record<string, unknown>> = [];
  let targets: Array<Record<string, unknown>> = [];
  let schedules: Array<Record<string, unknown>> = [];
  let jobs: Array<Record<string, unknown>> = [];
  const credentialPosts: Array<Record<string, unknown>> = [];
  const targetPosts: Array<Record<string, unknown>> = [];
  const schedulePosts: Array<Record<string, unknown>> = [];
  const scanPosts: Array<Record<string, unknown>> = [];
  const deletes: string[] = [];

  await page.route("**/api/**", route => {
    const request = route.request();
    const url = new URL(request.url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({
        status: 200,
        json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} },
      });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/fleet/agentless/credentials" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(credentials.length) }, json: credentials });
    }
    if (path === "/api/fleet/agentless/credentials" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      credentialPosts.push(body);
      const id = (body.credential_id as string) || "cred-1";
      const saved = {
        credential_id: id,
        name: body.name,
        auth_type: body.auth_type,
        username: body.username,
        secret_configured: true,
        passphrase_configured: Boolean(body.passphrase) && !body.clear_passphrase,
      };
      credentials = body.credential_id
        ? credentials.map(c => (c.credential_id === id ? saved : c))
        : [...credentials, saved];
      return route.fulfill({ status: 200, json: saved });
    }
    if (path === "/api/fleet/agentless/credentials" && request.method() === "DELETE") {
      const id = url.searchParams.get("id") || "";
      deletes.push(`credential:${id}`);
      credentials = credentials.filter(c => c.credential_id !== id);
      return route.fulfill({ status: 200, json: { deleted: true, credential_id: id } });
    }
    if (path === "/api/fleet/agentless/targets" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(targets.length) }, json: targets });
    }
    if (path === "/api/fleet/agentless/targets" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      targetPosts.push(body);
      const id = (body.target_id as string) || "target-1";
      const saved = {
        target_id: id,
        name: body.name,
        address: body.address,
        port: body.port,
        protocol: body.protocol,
        credential_id: body.credential_id,
        host_key_fingerprint: body.host_key_fingerprint,
        enabled: body.enabled,
      };
      targets = body.target_id
        ? targets.map(t => (t.target_id === id ? { ...t, ...saved } : t))
        : [...targets, saved];
      return route.fulfill({ status: 200, json: saved });
    }
    if (path === "/api/fleet/agentless/schedules" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(schedules.length) }, json: schedules });
    }
    if (path === "/api/fleet/agentless/schedules" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      schedulePosts.push(body);
      const id = (body.schedule_id as string) || "sched-1";
      const saved = {
        schedule_id: id,
        name: body.name,
        target_ids: body.target_ids,
        interval_minutes: body.interval_minutes,
        enabled: body.enabled,
        next_run_at: "2027-01-02T10:30:00Z",
      };
      schedules = body.schedule_id
        ? schedules.map(s => (s.schedule_id === id ? saved : s))
        : [...schedules, saved];
      return route.fulfill({ status: 200, json: saved });
    }
    if (path === "/api/fleet/agentless/schedules" && request.method() === "DELETE") {
      const id = url.searchParams.get("id") || "";
      deletes.push(`schedule:${id}`);
      schedules = schedules.filter(s => s.schedule_id !== id);
      return route.fulfill({ status: 200, json: { deleted: true, schedule_id: id } });
    }
    if (path === "/api/fleet/agentless/scans" && request.method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": String(jobs.length) }, json: jobs });
    }
    if (path === "/api/fleet/agentless/scans" && request.method() === "POST") {
      const body = request.postDataJSON() as Record<string, unknown>;
      scanPosts.push(body);
      const target = targets.find(t => t.target_id === body.target_id);
      const job = {
        job_id: "job-1",
        target_id: body.target_id,
        target_name: target?.name,
        address: target?.address,
        status: "queued",
        command: "inventory",
        requested_by: "admin",
        created_at: "2027-01-02T10:00:00Z",
      };
      jobs = [job, ...jobs];
      return route.fulfill({ status: 202, json: job });
    }
    if (path === "/api/fleet/agentless/scans/job-1" && request.method() === "GET") {
      return route.fulfill({
        status: 200,
        json: {
          ...jobs[0],
          status: "completed",
          started_at: "2027-01-02T10:00:01Z",
          finished_at: "2027-01-02T10:00:03Z",
          output: "hostname=edge-1\nopenssl=OpenSSL 3.2\n",
        },
      });
    }
    if (path === "/api/retention") return route.fulfill({ status: 200, json: { retention_days: 90, auto_purge: true } });
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-fleet") !== null);
  await page.evaluate(() => document.getElementById("tab-fleet")?.click());

  const panel = page.getByTestId("agentless-scan-panel");
  await expect(panel.getByRole("heading", { name: "Agentless SSH Scans" })).toBeVisible();
  await expect(panel).toContainText("No SSH credentials stored.");
  await expect(panel).toContainText("No SSH targets configured.");
  await expect(panel).toContainText("No scan schedules configured.");
  await expect(panel).toContainText("No agentless scans queued yet.");

  // Create an encrypted SSH credential; the secret must not be echoed back in the panel.
  const secretValue = "example-scan-secret";
  await panel.getByLabel("Credential name").fill("scan-cred");
  await panel.getByLabel("Username").fill("scan");
  await panel.getByLabel("Secret").fill(secretValue);
  await panel.getByRole("button", { name: "Create credential" }).click();
  await expect(panel.getByRole("status")).toContainText("Created credential scan-cred (ssh_password).");
  expect(credentialPosts[0]).toMatchObject({
    name: "scan-cred", auth_type: "ssh_password", username: "scan", secret: secretValue,
  });
  await expect(panel.getByRole("list", { name: "Agentless credentials" })).toContainText(
    "scan-cred · ssh_password · scan · secret configured",
  );
  await expect(panel.getByRole("list", { name: "Agentless credentials" })).not.toContainText(secretValue);

  // Edit the credential while leaving the secret blank (preserves stored secret).
  await panel.getByLabel("Edit credential scan-cred").click();
  await panel.getByLabel("Username").fill("scan2");
  await panel.getByRole("button", { name: "Save credential" }).click();
  await expect(panel.getByRole("status")).toContainText("Updated credential scan-cred (ssh_password).");
  expect(credentialPosts[1]).toMatchObject({ credential_id: "cred-1", username: "scan2", secret: "" });

  // Create a target with a pinned host key fingerprint.
  const fingerprint = "SHA256:" + "A".repeat(43);
  await panel.getByLabel("Target name").fill("edge-1");
  await panel.getByLabel("Address").fill("192.0.2.10");
  await panel.getByLabel("Port").fill("2222");
  await panel.getByLabel("Target credential").selectOption("cred-1");
  await panel.getByLabel("Host key fingerprint").fill(fingerprint);
  await panel.getByRole("button", { name: "Create target" }).click();
  await expect(panel.getByRole("status")).toContainText("Created target edge-1 (192.0.2.10:2222).");
  expect(targetPosts[0]).toEqual({
    name: "edge-1", address: "192.0.2.10", port: 2222, protocol: "ssh",
    credential_id: "cred-1", host_key_fingerprint: fingerprint, enabled: true,
  });
  await expect(panel.getByRole("list", { name: "Agentless targets" })).toContainText(
    "edge-1 · 192.0.2.10:2222/ssh · credential scan-cred · enabled",
  );

  // Create a schedule selecting the target.
  await panel.getByLabel("Schedule name").fill("nightly");
  await panel.getByLabel("Interval (minutes)").fill("30");
  await panel.getByLabel("Schedule target edge-1").check();
  await panel.getByRole("button", { name: "Create schedule" }).click();
  await expect(panel.getByRole("status")).toContainText("Created schedule nightly (every 30 minutes).");
  expect(schedulePosts[0]).toEqual({
    name: "nightly", target_ids: ["target-1"], interval_minutes: 30, enabled: true,
  });
  await expect(panel.getByRole("list", { name: "Agentless schedules" })).toContainText(
    "nightly · every 30 min · enabled · targets: edge-1",
  );

  // Run a scan now and view the stored job output.
  await panel.getByLabel("Run scan target").selectOption("target-1");
  await panel.getByRole("button", { name: "Run scan now" }).click();
  await expect(panel.getByRole("status")).toContainText("Queued scan job-1 for edge-1.");
  expect(scanPosts[0]).toEqual({ target_id: "target-1" });
  await expect(panel.getByRole("list", { name: "Agentless scan jobs" })).toContainText(
    "queued · edge-1 (192.0.2.10) · inventory · requested by admin",
  );
  await panel.getByLabel("Show output for job job-1").click();
  const output = panel.getByTestId("agentless-job-output");
  await expect(output).toContainText("Scan job-1 · completed");
  await expect(output).toContainText("hostname=edge-1");
  await expect(output).toContainText("openssl=OpenSSL 3.2");

  // Delete the schedule and verify the delete request.
  await panel.getByLabel("Delete schedule nightly").click();
  await expect(panel.getByRole("status")).toContainText("Deleted schedule nightly.");
  expect(deletes).toEqual(["schedule:sched-1"]);
  await expect(panel).toContainText("No scan schedules configured.");
});
