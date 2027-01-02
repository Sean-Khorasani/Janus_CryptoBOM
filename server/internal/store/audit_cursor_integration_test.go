package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestAuditLogsCursorPageLive(t *testing.T) {
	ctx := context.Background()
	pg := liveTestPostgres(t, ctx)
	tenant := fmt.Sprintf("audit-page-live-%d", time.Now().UnixNano())
	other := fmt.Sprintf("audit-page-other-%d", time.Now().UnixNano())
	logIDs := []string{}
	t.Cleanup(func() {
		if len(logIDs) == 0 {
			return
		}
		_, _ = pg.pool.Exec(ctx, `DELETE FROM audit_logs WHERE log_id = ANY($1)`, logIDs)
	})
	for i := 1; i <= 5; i++ {
		logID := fmt.Sprintf("%s-%d", tenant, i)
		logIDs = append(logIDs, logID)
		if err := pg.InsertAuditLog(ctx, &AuditLog{
			LogID: logID, Username: "admin", Action: fmt.Sprintf("LIVE_ACTION_%d", i),
			Details: "live page entry", TenantID: tenant,
		}); err != nil {
			t.Fatalf("insert audit log %d: %v", i, err)
		}
	}
	otherID := other + "-1"
	logIDs = append(logIDs, otherID)
	if err := pg.InsertAuditLog(ctx, &AuditLog{
		LogID: otherID, Username: "admin", Action: "LIVE_OTHER", Details: "other", TenantID: other,
	}); err != nil {
		t.Fatalf("insert other audit log: %v", err)
	}

	page, total, err := pg.ListAuditLogsByTenantPage(ctx, tenant, 2, nil)
	if err != nil || total != 5 || len(page) != 2 ||
		page[0].Action != "LIVE_ACTION_5" || page[1].Action != "LIVE_ACTION_4" ||
		page[0].Seq <= page[1].Seq || page[0].Seq == 0 {
		t.Fatalf("audit page 1 = %+v total=%d err=%v", page, total, err)
	}
	page2, total, err := pg.ListAuditLogsByTenantPage(ctx, tenant, 2, &AuditLogCursor{Seq: page[1].Seq})
	if err != nil || total != 5 || len(page2) != 2 ||
		page2[0].Action != "LIVE_ACTION_3" || page2[1].Action != "LIVE_ACTION_2" ||
		page2[0].Seq >= page[1].Seq || page2[1].Seq >= page2[0].Seq {
		t.Fatalf("audit page 2 = %+v total=%d err=%v", page2, total, err)
	}
	page3, total, err := pg.ListAuditLogsByTenantPage(ctx, tenant, 2, &AuditLogCursor{Seq: page2[1].Seq})
	if err != nil || total != 5 || len(page3) != 1 || page3[0].Action != "LIVE_ACTION_1" {
		t.Fatalf("audit page 3 = %+v total=%d err=%v", page3, total, err)
	}
	empty, total, err := pg.ListAuditLogsByTenantPage(ctx, tenant, 2, &AuditLogCursor{Seq: page3[0].Seq})
	if err != nil || total != 5 || len(empty) != 0 {
		t.Fatalf("audit page 4 = %+v total=%d err=%v", empty, total, err)
	}
	otherPage, total, err := pg.ListAuditLogsByTenantPage(ctx, other, 10, nil)
	if err != nil || total != 1 || len(otherPage) != 1 || otherPage[0].Action != "LIVE_OTHER" {
		t.Fatalf("other tenant audit page = %+v total=%d err=%v", otherPage, total, err)
	}
	missing, total, err := pg.ListAuditLogsByTenantPage(ctx, tenant+"-missing", 10, nil)
	if err != nil || total != 0 || len(missing) != 0 {
		t.Fatalf("missing tenant audit page = %+v total=%d err=%v", missing, total, err)
	}
}
