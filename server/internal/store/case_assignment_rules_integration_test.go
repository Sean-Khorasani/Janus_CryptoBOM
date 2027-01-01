package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Live-DB check for schema 110 case assignment rules: CRUD, atomic round-robin
// rotation/reset, case assignment, tenant isolation, DSAR export and purge.
func TestCaseAssignmentRulesStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("case-rules-%d", time.Now().UnixNano())
	other := fmt.Sprintf("case-rules-other-%d", time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_assignment_rules WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	if _, err := pg.GetCaseAssignmentRule(ctx, tenant, "soc"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("missing rule err = %v, want ErrNoRows", err)
	}
	if list, err := pg.ListCaseAssignmentRules(ctx, tenant); err != nil || list == nil || len(list) != 0 {
		t.Fatalf("empty rules = %#v err=%v", list, err)
	}
	if assignee, ok, err := pg.NextCaseAssignment(ctx, tenant, "soc"); err != nil || ok || assignee != "" {
		t.Fatalf("next without rule = %q/%v err=%v", assignee, ok, err)
	}
	rule, err := pg.UpsertCaseAssignmentRule(ctx, &CaseAssignmentRule{
		TenantID: tenant, Queue: "soc", Assignees: []string{"alice", "bob", "carol"}, UpdatedBy: "root",
	})
	if err != nil || rule.Queue != "soc" || len(rule.Assignees) != 3 || rule.NextIndex != 0 || rule.UpdatedBy != "root" || rule.UpdatedAt == nil {
		t.Fatalf("upserted rule = %+v err=%v", rule, err)
	}
	if _, err := pg.UpsertCaseAssignmentRule(ctx, &CaseAssignmentRule{
		TenantID: tenant, Queue: "triage", Assignees: []string{"dana"}, UpdatedBy: "root",
	}); err != nil {
		t.Fatalf("upsert triage rule: %v", err)
	}
	list, err := pg.ListCaseAssignmentRules(ctx, tenant)
	if err != nil || len(list) != 2 || list[0].Queue != "soc" || list[1].Queue != "triage" {
		t.Fatalf("listed rules = %+v err=%v", list, err)
	}
	if otherRules, err := pg.ListCaseAssignmentRules(ctx, other); err != nil || len(otherRules) != 0 {
		t.Fatalf("cross-tenant rules = %+v err=%v", otherRules, err)
	}
	if _, err := pg.GetCaseAssignmentRule(ctx, other, "soc"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant rule err = %v, want ErrNoRows", err)
	}
	if assignee, ok, err := pg.NextCaseAssignment(ctx, other, "soc"); err != nil || ok || assignee != "" {
		t.Fatalf("cross-tenant next = %q/%v err=%v", assignee, ok, err)
	}

	// Sequential round-robin wraps and then resets when the rule is replaced.
	for i, want := range []string{"alice", "bob", "carol", "alice"} {
		got, ok, err := pg.NextCaseAssignment(ctx, tenant, "soc")
		if err != nil || !ok || got != want {
			t.Fatalf("next %d = %q/%v err=%v, want %q", i, got, ok, err, want)
		}
	}
	loadedRule, err := pg.GetCaseAssignmentRule(ctx, tenant, "soc")
	if err != nil || loadedRule.NextIndex != 1 {
		t.Fatalf("rule cursor after 4 calls = %+v err=%v", loadedRule, err)
	}
	updatedRule, err := pg.UpsertCaseAssignmentRule(ctx, &CaseAssignmentRule{
		TenantID: tenant, Queue: "soc", Assignees: []string{"dana", "erin"}, UpdatedBy: "admin2",
	})
	if err != nil || updatedRule.NextIndex != 0 || len(updatedRule.Assignees) != 2 || updatedRule.UpdatedBy != "admin2" {
		t.Fatalf("replaced rule = %+v err=%v", updatedRule, err)
	}
	for i, want := range []string{"dana", "erin", "dana"} {
		got, ok, err := pg.NextCaseAssignment(ctx, tenant, "soc")
		if err != nil || !ok || got != want {
			t.Fatalf("next after reset %d = %q/%v err=%v, want %q", i, got, ok, err, want)
		}
	}

	// Case assignment updates only the assignee and enforces tenant ownership.
	created, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Assign me", Status: "new", Priority: "high",
		Queue: "soc", FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	assigned, err := pg.AssignSOCCase(ctx, tenant, created.CaseID, "erin", "operator-1")
	if err != nil || assigned.Assignee != "erin" || assigned.UpdatedBy != "operator-1" || assigned.Title != "Assign me" {
		t.Fatalf("assigned case = %+v err=%v", assigned, err)
	}
	if _, err := pg.AssignSOCCase(ctx, tenant, "missing-case", "erin", "operator-1"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("assign missing case err = %v, want ErrNoRows", err)
	}
	if _, err := pg.AssignSOCCase(ctx, other, created.CaseID, "erin", "operator-1"); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-tenant assign err = %v, want ErrNoRows", err)
	}

	// DSAR export and purge include assignment rules; other tenant untouched.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.CaseAssignmentRules, &exported); err != nil || len(exported) != 2 {
		t.Fatalf("exported assignment rules = %s err=%v", string(exp.CaseAssignmentRules), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_assignment_rules"] != 2 || counts["soc_cases"] != 1 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	if list, err := pg.ListCaseAssignmentRules(ctx, tenant); err != nil || len(list) != 0 {
		t.Fatalf("rules after purge = %+v err=%v", list, err)
	}
	if deleted, err := pg.DeleteCaseAssignmentRule(ctx, other, "soc"); err != nil || deleted {
		t.Fatalf("delete missing other rule = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseAssignmentRule(ctx, tenant, "soc"); err != nil || deleted {
		t.Fatalf("delete missing purged rule = %v err=%v", deleted, err)
	}
}
