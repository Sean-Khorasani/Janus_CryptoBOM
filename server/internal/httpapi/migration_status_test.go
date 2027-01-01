package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

type migrationStatusMockStore struct {
	store.Store
	dashboard  *store.MigrationCommandDashboard
	err        error
	lastTenant string
	lastNow    time.Time
}

func (m *migrationStatusMockStore) GetMigrationCommandDashboard(_ context.Context, tenantID string, now time.Time) (*store.MigrationCommandDashboard, error) {
	m.lastTenant = tenantID
	m.lastNow = now
	if m.err != nil {
		return nil, m.err
	}
	return m.dashboard, nil
}

func TestMigrationCommandStatusHandler(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	st := &migrationStatusMockStore{
		dashboard: &store.MigrationCommandDashboard{
			TenantID:            "tenant-a",
			GeneratedAt:         now,
			StalledAfterSeconds: store.MigrationStalledAfterSeconds,
			Total:               7,
			Active:              6,
			DryRun:              1,
			InFlight:            2,
			Stalled:             1,
			Failed:              1,
			Succeeded:           1,
			PendingApproval:     1,
			StateCounts:         map[string]int{"pending": 2, "applying": 1, "validating": 1, "failed": 1, "succeeded": 1},
			DeliveryCounts:      map[string]int{"queued": 1, "pending_approval": 1, "delivering": 2, "delivered": 2},
			ApprovalCounts:      map[string]int{"not_required": 5, "pending": 1},
			InFlightCommands: []store.MigrationCommandStatusRow{
				{
					CommandID: "cmd-1", HostUUID: "h1", Hostname: "web-1", TargetService: "nginx",
					ConfigPath: "/etc/nginx.conf", State: 3, StateName: "applying",
					DeliveryStatus: "delivering", ApprovalStatus: "", RequestedBy: "op-a",
					ChangeTicket: "CHG-1", Stalled: true, AgeSeconds: 7200, StateAgeSeconds: 1800,
					IssuedAt: now.Add(-2 * time.Hour), UpdatedAt: now.Add(-30 * time.Minute),
				},
			},
			RecentFailures: []store.MigrationCommandStatusRow{
				{
					CommandID: "cmd-2", HostUUID: "h1", Hostname: "web-1", TargetService: "sshd",
					State: 7, StateName: "failed", DeliveryStatus: "delivered", ApprovalStatus: "",
					LastError: "reload failed", IssuedAt: now.Add(-time.Hour), UpdatedAt: now.Add(-time.Minute),
				},
			},
		},
	}
	api := &API{store: st}

	// Method gate.
	rec := httptest.NewRecorder()
	api.migrationCommandStatus(rec, iamCtxRequest(http.MethodPost, "/api/migrations/status", "{}", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rec.Code)
	}

	// Any authenticated role can read the dashboard; tenant and now are passed through.
	rec = httptest.NewRecorder()
	api.migrationCommandStatus(rec, iamCtxRequest(http.MethodGet, "/api/migrations/status", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET status = %d %s", rec.Code, rec.Body.String())
	}
	if st.lastTenant != "tenant-a" || st.lastNow.IsZero() {
		t.Fatalf("store args tenant=%q now=%v", st.lastTenant, st.lastNow)
	}
	var got store.MigrationCommandDashboard
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode dashboard: %v", err)
	}
	if got.Total != 7 || got.Active != 6 || got.DryRun != 1 || got.InFlight != 2 || got.Stalled != 1 ||
		got.Failed != 1 || got.Succeeded != 1 || got.PendingApproval != 1 ||
		got.StalledAfterSeconds != 900 || got.StateCounts["pending"] != 2 || got.DeliveryCounts["pending_approval"] != 1 ||
		got.ApprovalCounts["pending"] != 1 {
		t.Fatalf("dashboard = %+v", got)
	}
	if len(got.InFlightCommands) != 1 || got.InFlightCommands[0].CommandID != "cmd-1" ||
		!got.InFlightCommands[0].Stalled || got.InFlightCommands[0].ChangeTicket != "CHG-1" {
		t.Fatalf("in-flight rows = %+v", got.InFlightCommands)
	}
	if len(got.RecentFailures) != 1 || got.RecentFailures[0].CommandID != "cmd-2" ||
		got.RecentFailures[0].LastError != "reload failed" || got.RecentFailures[0].Stalled {
		t.Fatalf("failure rows = %+v", got.RecentFailures)
	}

	// Store errors are sanitized.
	st.err = errors.New("dashboard db down secret")
	rec = httptest.NewRecorder()
	api.migrationCommandStatus(rec, iamCtxRequest(http.MethodGet, "/api/migrations/status", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("store error = %d %s", rec.Code, rec.Body.String())
	}
}
