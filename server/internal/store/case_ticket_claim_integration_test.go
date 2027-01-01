package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Live-DB check for ClaimDueCaseTicketLinks leasing and interval behavior.
func TestCaseTicketLinkClaimLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	suffix := time.Now().UnixNano()
	tenant := fmt.Sprintf("ctkt-claim-%d", suffix)
	if err := pg.CreateTenant(ctx, &Tenant{TenantID: tenant, Name: tenant}); err != nil {
		t.Fatalf("create tenant: %v", err)
	}
	var caseID string
	t.Cleanup(func() {
		_, _ = pg.pool.Exec(ctx, `DELETE FROM case_ticket_links WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM soc_cases WHERE tenant_id=$1`, tenant)
		_, _ = pg.pool.Exec(ctx, `DELETE FROM tenants WHERE tenant_id=$1`, tenant)
	})
	sc, err := pg.CreateSOCCase(ctx, &SOCCase{
		TenantID: tenant, Title: "Claim case", Status: "in_progress", Priority: "medium",
		Queue: "triage", FindingIDs: []string{}, CreatedBy: "alice", UpdatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create case: %v", err)
	}
	caseID = sc.CaseID
	link, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: caseID, Provider: "jira", RouteID: "route-1",
		ExternalKey: "SEC-500", CreatedBy: "alice",
	})
	if err != nil {
		t.Fatalf("create link: %v", err)
	}
	if _, err := pg.CreateCaseTicketLink(ctx, &CaseTicketLink{
		TenantID: tenant, CaseID: caseID, Provider: "jira", RouteID: "route-1",
		ExternalKey: "SEC-501", CreatedBy: "alice",
	}); err != nil {
		t.Fatalf("create second link: %v", err)
	}
	now := time.Now().UTC()
	claimed, err := pg.ClaimDueCaseTicketLinks(ctx, now, 1)
	if err != nil || len(claimed) != 1 || claimed[0].LinkID != link.LinkID || claimed[0].LastSyncedAt == nil {
		t.Fatalf("first claim = %+v err=%v", claimed, err)
	}
	claimed, err = pg.ClaimDueCaseTicketLinks(ctx, now, 10)
	if err != nil || len(claimed) != 1 || claimed[0].ExternalKey != "SEC-501" || claimed[0].LastSyncedAt == nil {
		t.Fatalf("second claim = %+v err=%v", claimed, err)
	}
	claimed, err = pg.ClaimDueCaseTicketLinks(ctx, time.Now().UTC().Add(-time.Minute), 10)
	if err != nil || len(claimed) != 0 {
		t.Fatalf("claimed too early = %+v err=%v", claimed, err)
	}
	// Setting an old last_synced_at makes a link due again.
	old := time.Now().UTC().Add(-2 * time.Hour)
	if _, err := pg.UpdateCaseTicketLinkSync(ctx, tenant, caseID, link.LinkID, "Done", "done", "", "", old); err != nil {
		t.Fatalf("age link: %v", err)
	}
	claimed, err = pg.ClaimDueCaseTicketLinks(ctx, time.Now().UTC().Add(-time.Hour), 10)
	if err != nil || len(claimed) != 1 || claimed[0].LinkID != link.LinkID {
		t.Fatalf("re-claim old link = %+v err=%v", claimed, err)
	}
}
