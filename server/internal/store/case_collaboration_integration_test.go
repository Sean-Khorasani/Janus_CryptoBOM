package store

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for schema 109 case comments/mentions/watchers, tenant
// isolation, merge transfer, DSAR export and purge.
func TestCaseCommentsAndWatchersStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-collab-%d", time.Now().UnixNano())
	other := fmt.Sprintf("case-collab-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	mkCase := func(tenantID, title string) *SOCCase {
		c, err := pg.CreateSOCCase(ctx, &SOCCase{
			TenantID: tenantID, Title: title, Status: "new", Priority: "medium",
			Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
		})
		if err != nil {
			t.Fatalf("create case %s: %v", title, err)
		}
		return c
	}
	target := mkCase(tenant, "Target case")
	source := mkCase(tenant, "Source case")
	otherCase := mkCase(other, "Other case")

	// Comments and mention arrays.
	if list, err := pg.ListCaseComments(ctx, tenant, target.CaseID); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("empty comments = %#v err=%v", list, err)
	}
	c1, err := pg.CreateCaseComment(ctx, &CaseComment{
		TenantID: tenant, CaseID: target.CaseID, Actor: "op", Body: "Please review @bob @carol", Mentions: []string{"bob", "carol"},
	})
	if err != nil || c1.CommentID == "" || c1.Actor != "op" || c1.Body != "Please review @bob @carol" ||
		len(c1.Mentions) != 2 || c1.Mentions[0] != "bob" || c1.Mentions[1] != "carol" || c1.CreatedAt.IsZero() {
		t.Fatalf("created comment = %+v err=%v", c1, err)
	}
	c2, err := pg.CreateCaseComment(ctx, &CaseComment{
		TenantID: tenant, CaseID: target.CaseID, Actor: "bob", Body: "No mentions here",
	})
	if err != nil || c2.Mentions == nil || len(c2.Mentions) != 0 {
		t.Fatalf("second comment = %+v err=%v", c2, err)
	}
	c3, err := pg.CreateCaseComment(ctx, &CaseComment{
		TenantID: tenant, CaseID: source.CaseID, Actor: "op", Body: "Source @dana", Mentions: []string{"dana"},
	})
	if err != nil {
		t.Fatalf("source comment: %v", err)
	}
	cOther, err := pg.CreateCaseComment(ctx, &CaseComment{
		TenantID: other, CaseID: otherCase.CaseID, Actor: "zoe", Body: "Other @zoe", Mentions: []string{"zoe"},
	})
	if err != nil {
		t.Fatalf("other comment: %v", err)
	}
	listed, err := pg.ListCaseComments(ctx, tenant, target.CaseID)
	if err != nil || len(listed) != 2 || listed[0].CommentID != c1.CommentID || listed[1].CommentID != c2.CommentID {
		t.Fatalf("listed comments = %+v err=%v", listed, err)
	}
	if cross, err := pg.ListCaseComments(ctx, other, target.CaseID); err != nil || len(cross) != 0 {
		t.Fatalf("cross-tenant comments = %+v err=%v", cross, err)
	}

	// Watchers: add, duplicate, remove, tenant isolation.
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: target.CaseID, Username: "bob", CreatedBy: "op"}); err != nil || !added {
		t.Fatalf("add bob watcher = %v err=%v", added, err)
	}
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: target.CaseID, Username: "bob", CreatedBy: "op"}); err != nil || added {
		t.Fatalf("duplicate bob watcher = %v err=%v", added, err)
	}
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: target.CaseID, Username: "erin", CreatedBy: "op"}); err != nil || !added {
		t.Fatalf("add erin watcher = %v err=%v", added, err)
	}
	watchers, err := pg.ListCaseWatchers(ctx, tenant, target.CaseID)
	if err != nil || len(watchers) != 2 || watchers[0].Username != "bob" || watchers[1].Username != "erin" || watchers[0].CreatedBy != "op" {
		t.Fatalf("target watchers = %+v err=%v", watchers, err)
	}
	if removed, err := pg.RemoveCaseWatcher(ctx, tenant, target.CaseID, "bob"); err != nil || !removed {
		t.Fatalf("remove bob watcher = %v err=%v", removed, err)
	}
	if removed, err := pg.RemoveCaseWatcher(ctx, tenant, target.CaseID, "bob"); err != nil || removed {
		t.Fatalf("repeat remove bob watcher = %v err=%v", removed, err)
	}
	if removed, err := pg.RemoveCaseWatcher(ctx, other, target.CaseID, "erin"); err != nil || removed {
		t.Fatalf("cross-tenant remove watcher = %v err=%v", removed, err)
	}
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: target.CaseID, Username: "bob", CreatedBy: "op"}); err != nil || !added {
		t.Fatalf("re-add bob watcher = %v err=%v", added, err)
	}
	for _, username := range []string{"bob", "carol"} {
		if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: tenant, CaseID: source.CaseID, Username: username, CreatedBy: "op"}); err != nil || !added {
			t.Fatalf("add source watcher %s = %v err=%v", username, added, err)
		}
	}
	if added, err := pg.AddCaseWatcher(ctx, &CaseWatcher{TenantID: other, CaseID: otherCase.CaseID, Username: "zoe", CreatedBy: "zoe"}); err != nil || !added {
		t.Fatalf("add other watcher = %v err=%v", added, err)
	}
	if cross, err := pg.ListCaseWatchers(ctx, other, source.CaseID); err != nil || len(cross) != 0 {
		t.Fatalf("cross-tenant watchers = %+v err=%v", cross, err)
	}

	// Merge transfers comments and deduplicates watchers to the target.
	if _, _, err := pg.MergeSOCCase(ctx, tenant, source.CaseID, target.CaseID, "admin", time.Now().UTC()); err != nil {
		t.Fatalf("merge cases: %v", err)
	}
	if sourceComments, err := pg.ListCaseComments(ctx, tenant, source.CaseID); err != nil || len(sourceComments) != 0 {
		t.Fatalf("source comments after merge = %+v err=%v", sourceComments, err)
	}
	mergedComments, err := pg.ListCaseComments(ctx, tenant, target.CaseID)
	if err != nil || len(mergedComments) != 3 {
		t.Fatalf("merged comments = %+v err=%v", mergedComments, err)
	}
	foundSourceComment := false
	for _, comment := range mergedComments {
		if comment.CommentID == c3.CommentID && len(comment.Mentions) == 1 && comment.Mentions[0] == "dana" {
			foundSourceComment = true
		}
	}
	if !foundSourceComment {
		t.Fatalf("source comment not transferred: %+v", mergedComments)
	}
	mergedWatchers, err := pg.ListCaseWatchers(ctx, tenant, target.CaseID)
	if err != nil || len(mergedWatchers) != 3 {
		t.Fatalf("merged watchers = %+v err=%v", mergedWatchers, err)
	}
	seenWatchers := map[string]int{}
	for _, watcher := range mergedWatchers {
		seenWatchers[watcher.Username]++
	}
	if seenWatchers["bob"] != 1 || seenWatchers["erin"] != 1 || seenWatchers["carol"] != 1 {
		t.Fatalf("merged watcher usernames = %v", seenWatchers)
	}
	if sourceWatchers, err := pg.ListCaseWatchers(ctx, tenant, source.CaseID); err != nil || len(sourceWatchers) != 0 {
		t.Fatalf("source watchers after merge = %+v err=%v", sourceWatchers, err)
	}
	if otherComments, err := pg.ListCaseComments(ctx, other, otherCase.CaseID); err != nil || len(otherComments) != 1 || otherComments[0].CommentID != cOther.CommentID {
		t.Fatalf("other comments after merge = %+v err=%v", otherComments, err)
	}

	// DSAR export and purge include comments and watchers; other tenant stays.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exportedComments []map[string]any
	if err := json.Unmarshal(exp.CaseComments, &exportedComments); err != nil || len(exportedComments) != 3 {
		t.Fatalf("exported comments = %s err=%v", string(exp.CaseComments), err)
	}
	var exportedWatchers []map[string]any
	if err := json.Unmarshal(exp.CaseWatchers, &exportedWatchers); err != nil || len(exportedWatchers) != 3 {
		t.Fatalf("exported watchers = %s err=%v", string(exp.CaseWatchers), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_comments"] != 3 || counts["case_watchers"] != 3 || counts["soc_cases"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if remaining, err := pg.ListCaseComments(ctx, tenant, target.CaseID); err != nil || len(remaining) != 0 {
		t.Fatalf("comments after purge = %+v err=%v", remaining, err)
	}
	if remaining, err := pg.ListCaseWatchers(ctx, tenant, target.CaseID); err != nil || len(remaining) != 0 {
		t.Fatalf("watchers after purge = %+v err=%v", remaining, err)
	}
	if otherComments, err := pg.ListCaseComments(ctx, other, otherCase.CaseID); err != nil || len(otherComments) != 1 {
		t.Fatalf("other comments after purge = %+v err=%v", otherComments, err)
	}
	if otherWatchers, err := pg.ListCaseWatchers(ctx, other, otherCase.CaseID); err != nil || len(otherWatchers) != 1 || otherWatchers[0].Username != "zoe" {
		t.Fatalf("other watchers after purge = %+v err=%v", otherWatchers, err)
	}
}
