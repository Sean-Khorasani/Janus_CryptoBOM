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

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type calendarMockStore struct {
	store.Store
	windows          []store.MitigationWindow
	settings         *store.TenantSettings
	windowErr        error
	settingsErr      error
	policy           *store.MigrationApprovalPolicy
	policyErr        error
	hostOwners       map[string]string
	hash             string
	commands         int
	lastCmdDry       *bool
	lastDelivery     string
	lastChangeTicket string
	audits           []store.AuditLog
}

func (m *calendarMockStore) ListMitigationWindows(_ context.Context, tenantID string, from, to *time.Time) ([]store.MitigationWindow, error) {
	if m.windowErr != nil {
		return nil, m.windowErr
	}
	out := []store.MitigationWindow{}
	for _, w := range m.windows {
		if w.TenantID != tenantID {
			continue
		}
		if from != nil && w.EndsAt.Before(*from) {
			continue
		}
		if to != nil && w.StartsAt.After(*to) {
			continue
		}
		out = append(out, w)
	}
	return out, nil
}

func (m *calendarMockStore) GetTenantSettings(_ context.Context, tenantID string) (*store.TenantSettings, error) {
	if m.settingsErr != nil {
		return nil, m.settingsErr
	}
	if m.settings != nil {
		s := *m.settings
		return &s, nil
	}
	return store.DefaultTenantSettings(tenantID), nil
}

func (m *calendarMockStore) UpsertTenantSettings(_ context.Context, tenantID string, s *store.TenantSettings, updatedBy string) error {
	cp := *s
	cp.TenantID = tenantID
	cp.UpdatedBy = updatedBy
	m.settings = &cp
	return nil
}

func (m *calendarMockStore) CreateMitigationWindow(_ context.Context, w *store.MitigationWindow) (*store.MitigationWindow, error) {
	cp := *w
	if cp.Kind == "" {
		cp.Kind = "annotation"
	}
	m.windows = append(m.windows, cp)
	out := cp
	return &out, nil
}

func (m *calendarMockStore) AssetTenant(_ context.Context, host string) (string, error) {
	return m.hostOwners[host], nil
}

func (m *calendarMockStore) GetLatestConfigHash(_ context.Context, _, _ string) (string, error) {
	return m.hash, nil
}

func (m *calendarMockStore) GetMigrationApprovalPolicy(_ context.Context, _ string) (*store.MigrationApprovalPolicy, error) {
	if m.policyErr != nil {
		return nil, m.policyErr
	}
	if m.policy == nil {
		return nil, pgx.ErrNoRows
	}
	cp := *m.policy
	return &cp, nil
}

func (m *calendarMockStore) InsertMigrationCommand(_ context.Context, c *pb.MigrationCommand) error {
	_, err := m.InsertMigrationCommandWithApproval(context.Background(), c, "", 0, "", "")
	return err
}

func (m *calendarMockStore) InsertMigrationCommandWithApproval(_ context.Context, c *pb.MigrationCommand, _ string, requiredApprovals int, _, changeTicket string) (string, error) {
	m.lastChangeTicket = changeTicket
	m.commands++
	dry := c.DryRun
	m.lastCmdDry = &dry
	m.lastDelivery = "queued"
	if requiredApprovals > 0 && !c.DryRun {
		m.lastDelivery = "pending_approval"
	}
	return m.lastDelivery, nil
}

func (m *calendarMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func (m *calendarMockStore) GetTenantPolicyState(_ context.Context, _ string) (*store.TenantPolicyState, error) {
	return nil, pgx.ErrNoRows
}

func (m *calendarMockStore) GetTenantPolicyProfile(_ context.Context, _, _ string) (*store.TenantPolicyProfile, error) {
	return nil, pgx.ErrNoRows
}

func (m *calendarMockStore) ListTenantPolicyProfiles(_ context.Context, _ string) ([]store.TenantPolicyProfile, error) {
	return nil, nil
}

func (m *calendarMockStore) Findings(_ context.Context, _ int, _ string) ([]store.Finding, error) {
	return []store.Finding{{FindingID: "f-1", HostUUID: "host-1", MigrationProfile: "pqc", AssetRef: "/etc/nginx/nginx.conf:12"}}, nil
}

func TestEvaluateMigrationWindowsMatrix(t *testing.T) {
	now := time.Date(2027, 5, 1, 12, 0, 0, 0, time.UTC)
	windows := []store.MitigationWindow{
		{WindowID: "w-ann", Label: "Annotation", Kind: "annotation", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
		{WindowID: "w-mnt", Label: "Maintenance", Kind: "maintenance", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)},
	}
	// Annotation and maintenance ignored when enforceMaintenance=false.
	if code, _ := evaluateMigrationWindows(windows, false, now); code != "" {
		t.Fatalf("non-enforced windows should allow: %s", code)
	}
	// Maintenance active allows under enforcement.
	if code, _ := evaluateMigrationWindows(windows, true, now); code != "" {
		t.Fatalf("active maintenance should allow under enforcement: %s", code)
	}
	// Outside maintenance blocks when enforceMaintenance=true.
	outside := []store.MitigationWindow{{
		WindowID: "w-future", Kind: "maintenance", StartsAt: now.Add(time.Hour), EndsAt: now.Add(2 * time.Hour),
	}}
	if code, msg := evaluateMigrationWindows(outside, true, now); code != "outside_maintenance_window" || !strings.Contains(msg, "outside all maintenance windows") {
		t.Fatalf("outside maintenance result = %q %q", code, msg)
	}
	// Blackout overrides active maintenance.
	withBlackout := append(append([]store.MitigationWindow{}, windows...), store.MitigationWindow{
		WindowID: "w-bo", Label: "Change freeze", Kind: "blackout", StartsAt: now.Add(-10 * time.Minute), EndsAt: now.Add(time.Hour),
	})
	if code, msg := evaluateMigrationWindows(withBlackout, false, now); code != "migration_blackout_window" || !strings.Contains(msg, `"Change freeze"`) {
		t.Fatalf("blackout result = %q %q", code, msg)
	}
	if code, _ := evaluateMigrationWindows(withBlackout, true, now); code != "migration_blackout_window" {
		t.Fatalf("blackout under maintenance enforcement = %q", code)
	}
	// Half-open boundary: exact ends_at is NOT active; exact starts_at IS active.
	boundary := []store.MitigationWindow{{
		WindowID: "w-end", Kind: "blackout", StartsAt: now.Add(-time.Hour), EndsAt: now,
	}}
	if code, _ := evaluateMigrationWindows(boundary, false, now); code != "" {
		t.Fatalf("window at exact ends_at must not be active: %s", code)
	}
	boundaryStart := []store.MitigationWindow{{
		WindowID: "w-start", Kind: "blackout", StartsAt: now, EndsAt: now.Add(time.Hour),
	}}
	if code, _ := evaluateMigrationWindows(boundaryStart, false, now); code != "migration_blackout_window" {
		t.Fatalf("window at exact starts_at must be active: %s", code)
	}
	// Empty Kind defaults behave like annotation.
	if code, _ := evaluateMigrationWindows([]store.MitigationWindow{{Kind: "", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour)}}, true, now); code != "outside_maintenance_window" {
		t.Fatalf("legacy empty kind with enforce=true = %q", code)
	}
}

func TestMigrationWindowGateOnManualAndLLMEnqueue(t *testing.T) {
	st := &calendarMockStore{hostOwners: map[string]string{"host-1": "tenant-a"}, hash: "deadbeef"}
	api := &API{
		store: st, orch: orchestrator.New([]byte("0123456789abcdef0123456789abcdef")),
		engine: policy.NewEngine(policy.Profile{Version: "t"}), wsHub: ws.New(), disableAuth: true,
	}
	now := time.Now().UTC()
	addWindow := func(kind, label string, start, end time.Time) {
		st.windows = append(st.windows, store.MitigationWindow{
			TenantID: "tenant-a", Kind: kind, Label: label, StartsAt: start, EndsAt: end,
		})
	}
	// Cross-tenant blackout window on tenant-b never blocks tenant-a.
	st.windows = append(st.windows, store.MitigationWindow{
		TenantID: "tenant-b", Kind: "blackout", Label: "Other tenant freeze", StartsAt: now.Add(-time.Hour), EndsAt: now.Add(time.Hour),
	})
	w := httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.commands != 1 {
		t.Fatalf("cross-tenant blackout should not block = %d %s", w.Code, w.Body.String())
	}

	// Active blackout blocks non-dry-run manual enqueue with 409, audits MIGRATION_WINDOW_BLOCKED, and inserts nothing.
	addWindow("blackout", "Freeze", now.Add(-time.Minute), now.Add(time.Hour))
	auditCountBefore := len(st.audits)
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"migration_blackout_window"`) || st.commands != 1 {
		t.Fatalf("blackout active enqueue = %d commands=%d %s", w.Code, st.commands, w.Body.String())
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "MIGRATION_WINDOW_BLOCKED" || !strings.Contains(lastAudit.Details, "reason=migration_blackout_window") || lastAudit.TenantID != "tenant-a" {
		t.Fatalf("blocked audit = %+v (before=%d)", lastAudit, auditCountBefore)
	}

	// Dry-run is NEVER blocked by blackout/maintenance windows.
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":true}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.commands != 2 || st.lastCmdDry == nil || !*st.lastCmdDry {
		t.Fatalf("dry-run during blackout should be allowed = %d commands=%d", w.Code, st.commands)
	}

	// Maintenance-only mode without active maintenance blocks; with active maintenance (and blackout removed) allows.
	st.windows = st.windows[:0]
	st.settings = &store.TenantSettings{TenantID: "tenant-a", EnforceMaintenanceWindows: true}
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"outside_maintenance_window"`) {
		t.Fatalf("maintenance-only without active window = %d %s", w.Code, w.Body.String())
	}
	addWindow("maintenance", "Patch window", now.Add(-time.Minute), now.Add(30*time.Minute))
	w = httptest.NewRecorder()
	api.enqueueMigration(w, iamCtxRequest(http.MethodPost, "/api/migrations/enqueue",
		`{"host_uuid":"host-1","target_service":"nginx","config_path":"/etc/nginx.conf","patch_unified_diff":"x","dry_run":false}`,
		"op-a", "operator", "tenant-a"))
	if w.Code != http.StatusAccepted || st.commands != 3 || st.lastCmdDry == nil || *st.lastCmdDry {
		t.Fatalf("inside maintenance window active enqueue = %d %s", w.Code, w.Body.String())
	}

	// LLM suggestion enqueue shares the same window gate for active applies (dry_run=false).
	sug := &store.LLMSuggestion{
		SuggestionID: "sug-1", FindingID: "f-1", ValidationStatus: "passed",
		ReviewDecision: "approved", ReviewedBy: "reviewer-1",
		CandidatePatch: "--- a/etc/nginx/nginx.conf\n+++ b/etc/nginx/nginx.conf\n@@ -1 +1 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n",
	}
	addWindow("blackout", "Freeze during LLM", now.Add(-time.Minute), now.Add(time.Hour))
	ctx := context.WithValue(context.Background(), TenantContextKey, "tenant-a")
	ctx = context.WithValue(ctx, UserContextKey, "op-applier")
	beforeLLM := st.commands
	cmd, status, reason := api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "manual", "op-applier")
	if cmd != nil || status != http.StatusConflict || !strings.Contains(reason, "blackout window") || st.commands != beforeLLM {
		t.Fatalf("LLM active apply during blackout = cmd=%v status=%d reason=%q commands=%d", cmd, status, reason, st.commands)
	}
	// LLM dry-run during blackout is allowed.
	dryCmd, status, _ := api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(true), "", "manual", "op-applier")
	if dryCmd == nil || status != http.StatusAccepted || !dryCmd.DryRun {
		t.Fatalf("LLM dry-run during blackout should be allowed: status=%d", status)
	}

	// Fail-closed on window/settings lookup errors (503) rather than allowing active migrations.
	st.windowErr = errors.New("db connection lost")
	st.windows = nil
	beforeFailClosed := st.commands
	cmd, status, reason = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "manual", "op-applier")
	if cmd != nil || status != http.StatusServiceUnavailable || st.commands != beforeFailClosed {
		t.Fatalf("window lookup error must fail closed: status=%d reason=%q commands=%d", status, reason, st.commands)
	}
	st.windowErr = nil
	st.settingsErr = errors.New("settings db down")
	_, status, _ = api.enqueueSuggestionCommand(ctx, sug, "nginx", boolPtr(false), "", "manual", "op-applier")
	if status != http.StatusServiceUnavailable || st.commands != beforeFailClosed {
		t.Fatalf("settings lookup error must fail closed: status=%d commands=%d", status, st.commands)
	}
	st.settingsErr = nil
}

func boolPtr(b bool) *bool { return &b }

func TestMitigationWindowAndTenantSettingsAPIKindsAndPartialPreserve(t *testing.T) {
	st := &calendarMockStore{hostOwners: map[string]string{}}
	st.settings = &store.TenantSettings{
		TenantID: "tenant-a", PrimaryColor: "#11845b", EnforceMaintenanceWindows: true,
	}
	api := &API{store: st, revoked: newRevocationCache()}

	// Invalid kind POST -> 400; invalid kind GET filter -> 400.
	w := httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodPost, "/api/analytics/mitigation-windows",
		`{"label":"x","kind":"bogus","starts_at":"2027-05-01T10:00:00Z","ends_at":"2027-05-01T11:00:00Z"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "kind must be") {
		t.Fatalf("bad kind POST = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows?kind=bogus", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad kind GET filter = %d", w.Code)
	}

	// Default kind is annotation when omitted; explicit blackout/maintenance persisted.
	for _, body := range []string{
		`{"label":"Trend note","starts_at":"2027-05-01T10:00:00Z","ends_at":"2027-05-01T11:00:00Z"}`,
		`{"label":"Blackout","kind":"blackout","starts_at":"2027-05-01T10:00:00Z","ends_at":"2027-05-01T11:00:00Z"}`,
	} {
		w = httptest.NewRecorder()
		api.mitigationWindows(w, iamCtxRequest(http.MethodPost, "/api/analytics/mitigation-windows", body, "op", "operator", "tenant-a"))
		if w.Code != http.StatusCreated {
			t.Fatalf("POST window %s = %d %s", body, w.Code, w.Body.String())
		}
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "kind=blackout") {
		t.Fatalf("window audit kind missing: %+v", last)
	}
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows?kind=blackout", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"Blackout"`) || strings.Contains(w.Body.String(), `"Trend note"`) {
		t.Fatalf("filtered blackout windows = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.mitigationWindows(w, iamCtxRequest(http.MethodGet, "/api/analytics/mitigation-windows", "", "viewer", "viewer", "tenant-a"))
	if w.Header().Get("X-Total-Count") != "2" || !strings.Contains(w.Body.String(), `"kind":"annotation"`) {
		t.Fatalf("all windows include annotation kind = %q %s", w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Partial PUT omitting enforce_maintenance_windows preserves true; audit includes it.
	w = httptest.NewRecorder()
	api.tenantSettings(w, iamCtxRequest(http.MethodPut, "/api/tenant/settings", `{"display_name":"Ops"}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("partial settings PUT = %d %s", w.Code, w.Body.String())
	}
	var saved store.TenantSettings
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if !saved.EnforceMaintenanceWindows || saved.DisplayName != "Ops" {
		t.Fatalf("partial preserve failed: %+v", saved)
	}
	if last := st.audits[len(st.audits)-1]; !strings.Contains(last.Details, "enforce_maintenance_windows=true") {
		t.Fatalf("settings audit missing enforce flag: %+v", last)
	}
	// Explicit false sets false.
	w = httptest.NewRecorder()
	api.tenantSettings(w, iamCtxRequest(http.MethodPut, "/api/tenant/settings", `{"display_name":"Ops","enforce_maintenance_windows":false}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"enforce_maintenance_windows":false`) || st.settings.EnforceMaintenanceWindows {
		t.Fatalf("explicit false not applied: %d %s", w.Code, w.Body.String())
	}
}
