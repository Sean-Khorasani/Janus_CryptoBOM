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

// Live-DB check for schema 97 case ticket links, tenant isolation, sync state,
// merge transfer/deduplication and DSAR export/purge.
func TestCaseTicketLinksStoreLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("ctkt-live-%d", suffix)
	other := fmt.Sprintf("ctkt-other-%d", suffix)
	for _, id := range []string{tenant, other} {
		if err := pg.CreateTenant(ctx, &Tenant{TenantID: id, Name: id}); err != nil {
			t.Fatalf("create tenant %s: %v", id, err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_ticket_links WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id IN ($1,$2)`, tenant, other)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id IN ($1,$2)`, tenant, other)
	})
	target, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Target case", Status: "in_progress", Priority: "high",
		Queue: "incident", FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create target case: %v", err)
	}
	source, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Source case", Status: "triaged", Priority: "medium",
		Queue: "triage", FindingIDs: []string{}, CreatedBy: "bob", UpdatedBy: "bob",
	})
	if err != nil {
		t.Fatalf("create source case: %v", err)
	}
	otherCase, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: other, Title: "Other case", Status: "new", Priority: "low",
		Queue: "triage", FindingIDs: []string{}, CreatedBy: "carol", UpdatedBy: "carol",
	})
	if err != nil {
		t.Fatalf("create other case: %v", err)
	}

	link, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: source.CaseID, Provider: "jira", RouteID: "route-1",
		ExternalKey: "SEC-101", ExternalURL: "https://jira.example/browse/SEC-101", CreatedBy: "alice",
	})
	if err != nil || link.LinkID == "" || link.ExternalKey != "SEC-101" || link.CreatedAt.IsZero() {
		t.Fatalf("create link = %+v err=%v", link, err)
	}
	if _, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: source.CaseID, Provider: "jira", RouteID: "route-1", ExternalKey: "SEC-101",
	}); err == nil {
		t.Fatal("duplicate ticket link should violate unique constraint")
	}
	if _, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: source.CaseID, Provider: "jira", RouteID: "route-1",
		ExternalKey: "SEC-102", ExternalURL: "https://jira.example/browse/SEC-102",
	}); err != nil {
		t.Fatalf("create second source link: %v", err)
	}
	if _, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: target.CaseID, Provider: "jira", RouteID: "route-1",
		ExternalKey: "SEC-101", ExternalURL: "https://jira.example/browse/SEC-101",
	}); err != nil {
		t.Fatalf("create target duplicate-key link: %v", err)
	}
	otherLink, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: other, CaseID: otherCase.CaseID, Provider: "servicenow", RouteID: "route-b",
		ExternalKey: "INC001", CreatedBy: "carol",
	})
	if err != nil {
		t.Fatalf("create other tenant link: %v", err)
	}

	listed, err := pg.ListCaseTicketLinks(ctx, tenant, source.CaseID)
	if err != nil || len(listed) != 2 {
		t.Fatalf("listed source links = %+v err=%v", listed, err)
	}
	crossTenant, err := pg.ListCaseTicketLinks(ctx, tenant, otherCase.CaseID)
	if err != nil || len(crossTenant) != 0 {
		t.Fatalf("cross-tenant link list = %+v err=%v", crossTenant, err)
	}
	if _, err := pg.GetCaseTicketLink(ctx, tenant, source.CaseID, otherLink.LinkID); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("cross-case/cross-tenant get err = %v, want ErrNoRows", err)
	}
	got, err := pg.GetCaseTicketLink(ctx, tenant, source.CaseID, link.LinkID)
	if err != nil || got.Provider != "jira" || got.ExternalKey != "SEC-101" || got.RouteID != "route-1" {
		t.Fatalf("get link = %+v err=%v", got, err)
	}
	syncedAt := time.Now().UTC().Truncate(time.Microsecond)
	updated, err := pg.UpdateCaseTicketLinkSync(ctx, tenant, source.CaseID, link.LinkID, "Resolved", "done",
		"https://jira.example/browse/SEC-101", "", syncedAt)
	if err != nil || updated.ExternalStatus != "Resolved" || updated.ExternalStatusCategory != "done" ||
		updated.LastSyncedAt == nil || !updated.LastSyncedAt.Equal(syncedAt) || updated.LastSyncError != "" {
		t.Fatalf("updated link = %+v err=%v", updated, err)
	}
	updated, err = pg.UpdateCaseTicketLinkSync(ctx, tenant, source.CaseID, link.LinkID, "Resolved", "done",
		"https://jira.example/browse/SEC-101", "upstream HTTP 500", syncedAt.Add(time.Second))
	if err != nil || updated.LastSyncError != "upstream HTTP 500" {
		t.Fatalf("error-updated link = %+v err=%v", updated, err)
	}

	// Merge: target keeps its own SEC-101 link; source SEC-101 duplicate drops;
	// source SEC-102 transfers to target.
	if _, _, err := pg.MergeSOCCase(ctx, tenant, source.CaseID, target.CaseID, "carol", time.Now().UTC()); err != nil {
		t.Fatalf("merge cases: %v", err)
	}
	targetLinks, err := pg.ListCaseTicketLinks(ctx, tenant, target.CaseID)
	if err != nil || len(targetLinks) != 2 {
		t.Fatalf("target links after merge = %+v err=%v", targetLinks, err)
	}
	keys := map[string]bool{}
	targetOriginalID := ""
	for _, item := range targetLinks {
		keys[item.ExternalKey] = true
		if item.ExternalKey == "SEC-101" {
			targetOriginalID = item.LinkID
		}
	}
	if !keys["SEC-101"] || !keys["SEC-102"] || targetOriginalID == "" {
		t.Fatalf("target link keys after merge = %+v", targetLinks)
	}
	sourceLinks, err := pg.ListCaseTicketLinks(ctx, tenant, source.CaseID)
	if err != nil || len(sourceLinks) != 0 {
		t.Fatalf("source links after merge = %+v err=%v", sourceLinks, err)
	}

	// Delete isolation and success (deleting the target's original SEC-101 link
	// leaves the transferred SEC-102 link for the DSAR check below).
	if deleted, err := pg.DeleteCaseTicketLink(ctx, other, target.CaseID, targetOriginalID); err != nil || deleted {
		t.Fatalf("cross-tenant delete link = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseTicketLink(ctx, tenant, target.CaseID, targetOriginalID); err != nil || !deleted {
		t.Fatalf("delete link = %v err=%v", deleted, err)
	}
	if deleted, err := pg.DeleteCaseTicketLink(ctx, tenant, target.CaseID, targetOriginalID); err != nil || deleted {
		t.Fatalf("second delete link = %v err=%v", deleted, err)
	}

	// DSAR export includes remaining links; purge removes them without touching other tenant.
	exp, err := pg.ExportTenantData(ctx, tenant)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	var exported []map[string]any
	if err := json.Unmarshal(exp.CaseTicketLinks, &exported); err != nil || len(exported) != 1 || exported[0]["external_key"] != "SEC-102" {
		t.Fatalf("exported ticket links = %s err=%v", string(exp.CaseTicketLinks), err)
	}
	counts, err := pg.PurgeTenantData(ctx, tenant)
	if err != nil || counts["case_ticket_links"] != 1 || counts["soc_cases"] != 2 {
		t.Fatalf("purge counts = %+v err=%v", counts, err)
	}
	otherLinks, err := pg.ListCaseTicketLinks(ctx, other, otherCase.CaseID)
	if err != nil || len(otherLinks) != 1 || otherLinks[0].ExternalKey != "INC001" {
		t.Fatalf("other tenant links after purge = %+v err=%v", otherLinks, err)
	}
}
