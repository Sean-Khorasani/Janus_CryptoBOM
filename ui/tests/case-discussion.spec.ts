import { expect, test } from "@playwright/test";

type MockComment = {
  comment_id: string;
  case_id: string;
  actor: string;
  body: string;
  mentions: string[];
  created_at: string;
};
type MockWatcher = { case_id: string; username: string; created_by?: string; created_at: string };

const baseCase = {
  case_id: "case-a",
  tenant_id: "default",
  title: "Case A",
  summary: "Discussion test case",
  status: "new",
  priority: "high",
  queue: "triage",
  assignee: "alice",
  overdue: false,
  finding_ids: [],
  created_by: "alice",
  updated_by: "alice",
  created_at: "2027-01-10T00:00:00Z",
  updated_at: "2027-01-10T00:00:00Z",
};

test("Cases tab manages discussion comments with mentions and watchers", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "admin-b");
    localStorage.setItem("janus_role", "admin");
  });
  const comments: MockComment[] = [];
  const watchers: MockWatcher[] = [{ case_id: "case-a", username: "dana", created_by: "op", created_at: "2027-01-10T00:00:00Z" }];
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
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases" && method === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [baseCase] });
    }
    if (path === "/api/cases/case-a/comments") {
      if (method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": String(comments.length) }, json: comments });
      if (method === "POST") {
        const body = request.postDataJSON() as { body: string };
        captured.comment = body;
        const saved: MockComment = {
          comment_id: "comment-1",
          case_id: "case-a",
          actor: "admin-b",
          body: body.body,
          mentions: ["bob", "carol"],
          created_at: "2027-01-11T10:00:00Z"
        };
        comments.push(saved);
        return route.fulfill({ status: 201, json: saved });
      }
    }
    if (path === "/api/cases/case-a/watchers") {
      if (method === "GET") return route.fulfill({ status: 200, headers: { "X-Total-Count": String(watchers.length) }, json: watchers });
      if (method === "POST") {
        const body = request.postDataJSON() as { username?: string };
        captured.watcherAdd = body;
        const username = body.username || "admin-b";
        if (watchers.some(watcher => watcher.username === username)) {
          return route.fulfill({ status: 200, json: { case_id: "case-a", username, watching: true, added: false } });
        }
        watchers.push({ case_id: "case-a", username, created_by: "admin-b", created_at: "2027-01-11T10:05:00Z" });
        return route.fulfill({ status: 200, json: { case_id: "case-a", username, watching: true, added: true } });
      }
      if (method === "DELETE") {
        const username = url.searchParams.get("username") || "";
        captured.watcherRemove = username;
        const idx = watchers.findIndex(watcher => watcher.username === username);
        if (idx < 0) return route.fulfill({ status: 404, json: { error: "watcher not found" } });
        watchers.splice(idx, 1);
        return route.fulfill({ status: 200, json: { case_id: "case-a", username, watching: false } });
      }
    }
    return route.fulfill({ status: 200, json: [] });
  });

  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await expect(page.getByRole("heading", { name: "SOC Cases" })).toBeVisible();
  await page.getByRole("button", { name: "Discussion for Case A" }).click();
  const panel = page.getByTestId("case-discussion-panel");
  await expect(panel).toBeVisible();
  await expect(panel).toContainText("Discussion for Case A");
  await expect(panel).toContainText("No comments yet.");
  await expect(page.getByTestId("watcher-dana")).toContainText("dana (added by op)");

  // Validation and comment add with mentions.
  await page.getByRole("button", { name: "Add comment" }).click();
  await expect(panel).toContainText("Comment is required.");
  await page.getByLabel("Case comment", { exact: true }).fill("@bob please verify and @carol");
  await page.getByRole("button", { name: "Add comment" }).click();
  await expect(panel).toContainText("Comment added (mentions: @bob, @carol).");
  expect(captured.comment).toEqual({ body: "@bob please verify and @carol" });
  const commentRow = page.getByTestId("comment-comment-1");
  await expect(commentRow).toContainText("@bob please verify and @carol");
  await expect(commentRow).toContainText("admin-b");
  await expect(commentRow).toContainText("Mentions: @bob @carol");
  await expect(page.getByLabel("Case comment", { exact: true })).toHaveValue("");

  // Watcher add, duplicate, remove.
  await page.getByLabel("Watcher username").fill("carol");
  await page.getByRole("button", { name: "Add watcher" }).click();
  await expect(panel).toContainText("Watcher carol added.");
  expect(captured.watcherAdd).toEqual({ username: "carol" });
  await expect(page.getByTestId("watcher-carol")).toContainText("carol");
  await page.getByRole("button", { name: "Add watcher" }).click();
  await expect(panel).toContainText("carol is already watching this case.");
  await page.getByRole("button", { name: "Remove watcher dana" }).click();
  await expect(panel).toContainText("Watcher dana removed.");
  expect(captured.watcherRemove).toBe("dana");
  await expect(page.getByTestId("watcher-dana")).toHaveCount(0);
  await expect(page.getByTestId("watcher-carol")).toBeVisible();

  await page.getByRole("button", { name: "Close case discussion" }).click();
  await expect(panel).toHaveCount(0);
});

test("Viewer sees case discussion read-only", async ({ page }) => {
  await page.addInitScript(() => {
    localStorage.setItem("janus_user", "viewer");
    localStorage.setItem("janus_role", "viewer");
  });
  await page.route("**/api/**", route => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === "/api/health") return route.fulfill({ status: 200, json: { status: "ok", api_version: "1", db: "connected" } });
    if (path === "/api/overview") {
      return route.fulfill({ status: 200, json: { assets: 0, components: 0, findings: 0, critical_findings: 0, high_findings: 0, open_migrations: 0, algorithm_histogram: {} } });
    }
    if (path === "/api/policies") return route.fulfill({ status: 200, json: { active: "", available: [] } });
    if (path === "/api/assets") return route.fulfill({ status: 200, headers: { "X-Total-Count": "0" }, json: [] });
    if (path === "/api/cases/sla-policies") return route.fulfill({ status: 200, json: [] });
    if (path === "/api/cases" && route.request().method() === "GET") {
      return route.fulfill({ status: 200, headers: { "X-Total-Count": "1" }, json: [baseCase] });
    }
    if (path === "/api/cases/case-a/comments") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [{ comment_id: "comment-1", case_id: "case-a", actor: "op", body: "Viewer visible @bob", mentions: ["bob"], created_at: "2027-01-10T01:00:00Z" }],
      });
    }
    if (path === "/api/cases/case-a/watchers") {
      return route.fulfill({
        status: 200,
        headers: { "X-Total-Count": "1" },
        json: [{ case_id: "case-a", username: "dana", created_by: "op", created_at: "2027-01-10T00:00:00Z" }],
      });
    }
    return route.fulfill({ status: 200, json: [] });
  });
  await page.goto("/");
  await page.waitForFunction(() => document.getElementById("tab-cases") !== null);
  await page.evaluate(() => document.getElementById("tab-cases")?.click());
  await page.getByRole("button", { name: "Discussion for Case A" }).click();
  const panel = page.getByTestId("case-discussion-panel");
  await expect(panel).toContainText("Viewer visible @bob");
  await expect(panel).toContainText("Mentions: @bob");
  await expect(page.getByTestId("watcher-dana")).toContainText("dana");
  await expect(panel).toContainText("Operator or admin role is required to comment or manage watchers.");
  await expect(page.getByLabel("Case comment", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add comment" })).toHaveCount(0);
  await expect(page.getByLabel("Watcher username")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Add watcher" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Remove watcher dana" })).toHaveCount(0);
});
