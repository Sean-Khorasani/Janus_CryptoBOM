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

	"github.com/janus-cbom/janus/server/internal/store"
)

type analyticsMockStore struct {
	*handlerMockStore
	audits       []store.AuditLog
	captureSnap  *store.PostureSnapshot
	captureErr   error
	snapshots    []store.PostureSnapshot
	snapshotsErr error
	gotSince     time.Time
	gotLimit     int
	gotTenant    string
	gotSnapTen   string
	diff         *store.ScanDiff
	diffErr      error
	gotHost      string
	gotFrom      string
	gotTo        string
	windows      []store.MitigationWindow
}

func newAnalyticsMockStore() *analyticsMockStore {
	return &analyticsMockStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{}}}
}

func (m *analyticsMockStore) CapturePostureSnapshot(_ context.Context, tenantID string) (*store.PostureSnapshot, error) {
	m.gotSnapTen = tenantID
	if m.captureErr != nil {
		return nil, m.captureErr
	}
	if m.captureSnap != nil {
		s := *m.captureSnap
		s.TenantID = tenantID
		return &s, nil
	}
	return &store.PostureSnapshot{
		SnapshotID: 1, TenantID: tenantID, CapturedAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		Assets: 2, Findings: 3, ReadinessScore: 75,
	}, nil
}

func (m *analyticsMockStore) ListMitigationWindows(_ context.Context, tenantID string, from, to *time.Time) ([]store.MitigationWindow, error) {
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

func (m *analyticsMockStore) ListPostureSnapshots(_ context.Context, tenantID string, since time.Time, limit int) ([]store.PostureSnapshot, error) {
	m.gotTenant = tenantID
	m.gotSince = since
	m.gotLimit = limit
	if m.snapshotsErr != nil {
		return nil, m.snapshotsErr
	}
	return m.snapshots, nil
}

func (m *analyticsMockStore) ScanDiff(_ context.Context, tenantID, hostUUID, fromScanID, toScanID string) (*store.ScanDiff, error) {
	m.gotTenant = tenantID
	m.gotHost = hostUUID
	m.gotFrom = fromScanID
	m.gotTo = toScanID
	if m.diffErr != nil {
		return nil, m.diffErr
	}
	if m.diff != nil {
		return m.diff, nil
	}
	return &store.ScanDiff{
		HostUUID: hostUUID,
		Components: store.ScanComponentDiff{
			New: []store.ScanComponentSummary{}, Removed: []store.ScanComponentSummary{},
			Changed: []store.ScanComponentChange{},
		},
		Findings: store.ScanFindingDiff{
			New: []store.ScanFindingSummary{}, Resolved: []store.ScanFindingSummary{},
			Regressed: []store.ScanFindingChange{},
		},
	}, nil
}

func (m *analyticsMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestPostureSnapshotCaptureRolesAndAudit(t *testing.T) {
	st := newAnalyticsMockStore()
	st.captureSnap = &store.PostureSnapshot{
		SnapshotID: 7, CapturedAt: time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC),
		Assets: 4, Findings: 6, ReadinessScore: 82,
	}
	api := &API{store: st, revoked: newRevocationCache()}

	for _, role := range []string{"viewer", ""} {
		rec := httptest.NewRecorder()
		api.postureSnapshot(rec, iamCtxRequest(http.MethodPost, "/api/analytics/snapshot", "", "u", role, "tenant-a"))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %q: got %d, want 403 (%s)", role, rec.Code, rec.Body.String())
		}
	}
	rec := httptest.NewRecorder()
	api.postureSnapshot(rec, iamCtxRequest(http.MethodGet, "/api/analytics/snapshot", "", "u", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET snapshot: got %d, want 405", rec.Code)
	}
	for _, role := range []string{"operator", "admin"} {
		st.audits = nil
		rec = httptest.NewRecorder()
		api.postureSnapshot(rec, iamCtxRequest(http.MethodPost, "/api/analytics/snapshot", "", "actor-"+role, role, "tenant-a"))
		if rec.Code != http.StatusCreated {
			t.Fatalf("%s capture: %d %s", role, rec.Code, rec.Body.String())
		}
		if st.gotSnapTen != "tenant-a" {
			t.Fatalf("capture tenant = %q", st.gotSnapTen)
		}
		var snap store.PostureSnapshot
		if err := json.Unmarshal(rec.Body.Bytes(), &snap); err != nil {
			t.Fatal(err)
		}
		if snap.SnapshotID != 7 || snap.TenantID != "tenant-a" || snap.ReadinessScore != 82 {
			t.Fatalf("snapshot = %+v", snap)
		}
		if len(st.audits) != 1 || st.audits[0].Action != "POSTURE_SNAPSHOT_CAPTURE" ||
			st.audits[0].Username != "actor-"+role || st.audits[0].TenantID != "tenant-a" ||
			!strings.Contains(st.audits[0].Details, "tenant=tenant-a") ||
			!strings.Contains(st.audits[0].Details, "snapshot_id=7") ||
			!strings.Contains(st.audits[0].Details, "score=82") ||
			!strings.Contains(st.audits[0].Details, "assets=4") ||
			!strings.Contains(st.audits[0].Details, "findings=6") {
			t.Fatalf("audit = %+v", st.audits)
		}
	}
	st.captureErr = errDBDown
	rec = httptest.NewRecorder()
	api.postureSnapshot(rec, iamCtxRequest(http.MethodPost, "/api/analytics/snapshot", "", "op", "operator", "tenant-a"))
	if rec.Code == http.StatusCreated {
		t.Fatalf("store failure should not capture snapshot: %d", rec.Code)
	}
}

func TestPostureTrendsValidationDeltasAndTenantScope(t *testing.T) {
	st := newAnalyticsMockStore()
	t0 := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	st.snapshots = []store.PostureSnapshot{
		{SnapshotID: 1, TenantID: "tenant-a", CapturedAt: t0, Assets: 5, Components: 10, Findings: 8, CriticalFindings: 2, HighFindings: 2, MediumFindings: 2, LowFindings: 2, OpenMigrations: 3, StalledAgents: 1, ReadinessScore: 60},
		{SnapshotID: 2, TenantID: "tenant-a", CapturedAt: t0.Add(24 * time.Hour), Assets: 6, Components: 13, Findings: 5, CriticalFindings: 1, HighFindings: 1, MediumFindings: 1, LowFindings: 2, OpenMigrations: 1, StalledAgents: 0, ReadinessScore: 84},
	}
	now := time.Now().UTC()
	st.windows = []store.MitigationWindow{
		{WindowID: "w-in", TenantID: "tenant-a", Label: "Upgrade freeze", StartsAt: now.AddDate(0, 0, -2), EndsAt: now.Add(24 * time.Hour)},
		{WindowID: "w-old", TenantID: "tenant-a", Label: "Old window", StartsAt: now.AddDate(0, 0, -100), EndsAt: now.AddDate(0, 0, -90)},
		{WindowID: "w-other", TenantID: "tenant-b", Label: "Other tenant window", StartsAt: now.AddDate(0, 0, -1), EndsAt: now.Add(24 * time.Hour)},
	}
	api := &API{store: st, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodGet, "/api/analytics/trends", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("trends: %d %s", rec.Code, rec.Body.String())
	}
	if st.gotTenant != "tenant-a" || st.gotLimit != 200 || st.gotSince.IsZero() {
		t.Fatalf("store args = tenant=%q limit=%d since=%v", st.gotTenant, st.gotLimit, st.gotSince)
	}
	if age := time.Since(st.gotSince); age < 29*24*time.Hour || age > 31*24*time.Hour {
		t.Fatalf("default since age = %v, want ~30d", age)
	}
	var resp struct {
		TenantID          string                   `json:"tenant_id"`
		Days              int                      `json:"days"`
		Points            []store.PostureSnapshot  `json:"points"`
		Deltas            *store.PostureDelta      `json:"deltas"`
		MitigationWindows []store.MitigationWindow `json:"mitigation_windows"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.MitigationWindows) != 1 || resp.MitigationWindows[0].WindowID != "w-in" {
		t.Fatalf("trends mitigation windows filter = %+v (raw %s)", resp.MitigationWindows, rec.Body.String())
	}
	if resp.TenantID != "tenant-a" || resp.Days != 30 || len(resp.Points) != 2 || resp.Deltas == nil {
		t.Fatalf("trends response = %+v", resp)
	}
	want := store.PostureDelta{
		Assets: 1, Components: 3, Findings: -3, CriticalFindings: -1, HighFindings: -1,
		MediumFindings: -1, LowFindings: 0, OpenMigrations: -2, StalledAgents: -1, ReadinessScore: 24,
	}
	if *resp.Deltas != want {
		t.Fatalf("deltas = %+v, want %+v", *resp.Deltas, want)
	}

	// days/limit parameters are passed through and validated.
	rec = httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodGet, "/api/analytics/trends?days=7&limit=50", "", "viewer-a", "viewer", "tenant-b"))
	if rec.Code != http.StatusOK {
		t.Fatalf("trends params: %d %s", rec.Code, rec.Body.String())
	}
	if st.gotTenant != "tenant-b" || st.gotLimit != 50 {
		t.Fatalf("store args = tenant=%q limit=%d", st.gotTenant, st.gotLimit)
	}
	if age := time.Since(st.gotSince); age < 6*24*time.Hour || age > 8*24*time.Hour {
		t.Fatalf("since age = %v, want ~7d", age)
	}
	for _, path := range []string{
		"/api/analytics/trends?days=0", "/api/analytics/trends?days=366", "/api/analytics/trends?days=x",
		"/api/analytics/trends?limit=0", "/api/analytics/trends?limit=1001", "/api/analytics/trends?limit=x",
	} {
		rec = httptest.NewRecorder()
		api.postureTrends(rec, iamCtxRequest(http.MethodGet, path, "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400 (%s)", path, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodPost, "/api/analytics/trends", "{}", "admin", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST trends: got %d, want 405", rec.Code)
	}
	// Null points normalize to an empty array with null deltas.
	st.snapshots = nil
	rec = httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodGet, "/api/analytics/trends", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"points":[]`) || !strings.Contains(rec.Body.String(), `"deltas":null`) {
		t.Fatalf("empty trends: %d %s", rec.Code, rec.Body.String())
	}
	st.snapshots = []store.PostureSnapshot{{SnapshotID: 1, CapturedAt: t0, ReadinessScore: 50}}
	rec = httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodGet, "/api/analytics/trends", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deltas":null`) {
		t.Fatalf("single-point trends should have null deltas: %d %s", rec.Code, rec.Body.String())
	}
	st.snapshotsErr = errDBDown
	rec = httptest.NewRecorder()
	api.postureTrends(rec, iamCtxRequest(http.MethodGet, "/api/analytics/trends", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code == http.StatusOK {
		t.Fatalf("store error should fail trends")
	}
}

func TestScanDiffHandlerValidationIsolationAndErrors(t *testing.T) {
	st := newAnalyticsMockStore()
	st.hostTenants["host-a1"] = "tenant-a"
	st.hostTenants["host-b1"] = "tenant-b"
	now := time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC)
	st.diff = &store.ScanDiff{
		HostUUID: "host-a1", Hostname: "web-a1",
		FromScan: store.ScanRun{ScanID: "scan-f", HostUUID: "host-a1", ScanFinished: now.Add(-time.Hour)},
		ToScan:   store.ScanRun{ScanID: "scan-t", HostUUID: "host-a1", ScanFinished: now},
		Components: store.ScanComponentDiff{
			New:     []store.ScanComponentSummary{{BomRef: "pkg:new@1", Name: "new", Version: "1"}},
			Removed: []store.ScanComponentSummary{{BomRef: "pkg:old@1", Name: "old", Version: "1"}},
			Changed: []store.ScanComponentChange{{Key: "lib\x00/app", Name: "lib"}},
		},
		Findings: store.ScanFindingDiff{
			New:        []store.ScanFindingSummary{{FindingID: "f-new", Severity: 4, Title: "new"}},
			Resolved:   []store.ScanFindingSummary{{FindingID: "f-old", Severity: 3, Title: "old"}},
			Regressed:  []store.ScanFindingChange{{Key: "f-bad"}},
			Persisting: 2,
		},
	}
	api := &API{store: st, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.scanDiff(rec, iamCtxRequest(http.MethodGet, "/api/analytics/scan-diff?host_uuid=host-a1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("scan diff: %d %s", rec.Code, rec.Body.String())
	}
	if st.gotTenant != "tenant-a" || st.gotHost != "host-a1" || st.gotFrom != "" || st.gotTo != "" {
		t.Fatalf("store args = %q %q %q %q", st.gotTenant, st.gotHost, st.gotFrom, st.gotTo)
	}
	var diff store.ScanDiff
	if err := json.Unmarshal(rec.Body.Bytes(), &diff); err != nil {
		t.Fatal(err)
	}
	if diff.FromScan.ScanID != "scan-f" || diff.ToScan.ScanID != "scan-t" ||
		len(diff.Components.New) != 1 || len(diff.Components.Removed) != 1 || len(diff.Components.Changed) != 1 ||
		len(diff.Findings.New) != 1 || len(diff.Findings.Resolved) != 1 || len(diff.Findings.Regressed) != 1 ||
		diff.Findings.Persisting != 2 || diff.Hostname != "web-a1" {
		t.Fatalf("diff response = %+v", diff)
	}

	// Explicit scans flow through.
	rec = httptest.NewRecorder()
	api.scanDiff(rec, iamCtxRequest(http.MethodGet, "/api/analytics/scan-diff?host_uuid=host-a1&from=scan-f&to=scan-t", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK || st.gotFrom != "scan-f" || st.gotTo != "scan-t" {
		t.Fatalf("explicit scan diff: %d args=%q/%q", rec.Code, st.gotFrom, st.gotTo)
	}

	for _, tc := range []struct {
		path, user, role, tenant string
		method                   string
		want                     int
	}{
		{"/api/analytics/scan-diff", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusBadRequest},
		{"/api/analytics/scan-diff?host_uuid=host-a1&from=scan-f", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusBadRequest},
		{"/api/analytics/scan-diff?host_uuid=host-a1&to=scan-t", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusBadRequest},
		{"/api/analytics/scan-diff?host_uuid=host-a1&from=s1&to=s1", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusBadRequest},
		{"/api/analytics/scan-diff?host_uuid=host-b1", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusNotFound},
		{"/api/analytics/scan-diff?host_uuid=missing", "viewer-a", "viewer", "tenant-a", http.MethodGet, http.StatusNotFound},
		{"/api/analytics/scan-diff?host_uuid=host-a1", "admin", "admin", "tenant-a", http.MethodPost, http.StatusMethodNotAllowed},
	} {
		rec = httptest.NewRecorder()
		api.scanDiff(rec, iamCtxRequest(tc.method, tc.path, "{}", tc.user, tc.role, tc.tenant))
		if rec.Code != tc.want {
			t.Fatalf("%s %s as %s/%s: got %d, want %d (%s)", tc.method, tc.path, tc.tenant, tc.user, rec.Code, tc.want, rec.Body.String())
		}
	}

	for _, errCase := range []struct {
		err  error
		want int
	}{
		{store.ErrNotEnoughScans, http.StatusBadRequest},
		{store.ErrScanNotFound, http.StatusNotFound},
		{pgx.ErrNoRows, http.StatusNotFound},
		{errDBDown, http.StatusInternalServerError},
	} {
		st.diffErr = errCase.err
		rec = httptest.NewRecorder()
		api.scanDiff(rec, iamCtxRequest(http.MethodGet, "/api/analytics/scan-diff?host_uuid=host-a1", "", "viewer-a", "viewer", "tenant-a"))
		if rec.Code != errCase.want {
			t.Fatalf("scan diff error %v: got %d, want %d (%s)", errCase.err, rec.Code, errCase.want, rec.Body.String())
		}
	}
	st.diffErr = errors.New("other")
	rec = httptest.NewRecorder()
	api.scanDiff(rec, iamCtxRequest(http.MethodGet, "/api/analytics/scan-diff?host_uuid=host-a1", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code == http.StatusOK {
		t.Fatalf("generic store error should fail scan diff")
	}
}
