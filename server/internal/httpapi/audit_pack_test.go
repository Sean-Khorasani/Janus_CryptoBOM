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

type auditPackMockStore struct {
	*handlerMockStore
	overview  *store.Overview
	excs      []store.ComplianceException
	logs      []store.AuditLog
	logsErr   error
	baselines []store.FindingBaseline
	snapshots []store.PostureSnapshot
	revisions []store.TenantPolicyRevision
	audits    []store.AuditLog
	seenLimit int
}

func (m *auditPackMockStore) Overview(_ context.Context, tenantID string) (*store.Overview, error) {
	if m.overview != nil {
		return m.overview, nil
	}
	_ = tenantID
	return &store.Overview{AlgorithmHistogram: map[string]int64{}}, nil
}

func (m *auditPackMockStore) ListComplianceExceptionsTenant(_ context.Context, _ string) ([]store.ComplianceException, error) {
	return append([]store.ComplianceException(nil), m.excs...), nil
}

func (m *auditPackMockStore) ListAuditLogsByTenant(_ context.Context, _ string, limit int) ([]store.AuditLog, error) {
	m.seenLimit = limit
	if m.logsErr != nil {
		return nil, m.logsErr
	}
	return append([]store.AuditLog(nil), m.logs...), nil
}

func (m *auditPackMockStore) ListFindingBaselines(_ context.Context, _ string) ([]store.FindingBaseline, error) {
	return append([]store.FindingBaseline(nil), m.baselines...), nil
}

func (m *auditPackMockStore) ListPostureSnapshots(_ context.Context, _ string, _ time.Time, _ int) ([]store.PostureSnapshot, error) {
	return append([]store.PostureSnapshot(nil), m.snapshots...), nil
}

func (m *auditPackMockStore) ListTenantPolicyRevisions(_ context.Context, _, _ string) ([]store.TenantPolicyRevision, error) {
	return append([]store.TenantPolicyRevision(nil), m.revisions...), nil
}

func (m *auditPackMockStore) VerifyAuditChain(_ context.Context) (*store.AuditChainResult, error) {
	return &store.AuditChainResult{Valid: true, EntriesChecked: 42}, nil
}

func (m *auditPackMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestAuditPackBundlePermissionsAndContents(t *testing.T) {
	finding := store.Finding{FindingID: "f1", Severity: 5, Title: "RSA weak", Status: "open", Algorithm: "RSA", PolicyRuleID: "JANUS-PQC-002"}
	st := &auditPackMockStore{
		handlerMockStore: &handlerMockStore{findings: []store.Finding{finding}},
		overview:         &store.Overview{Findings: 1, CriticalFindings: 1, AlgorithmHistogram: map[string]int64{"RSA": 1}},
		excs:             []store.ComplianceException{{ExceptionID: "e1", TenantID: "tenant-a", RuleID: "JANUS-PQC-002", Status: "active"}},
		logs:             []store.AuditLog{{LogID: "l1", Username: "admin", Action: "LOGIN", TenantID: "tenant-a"}},
		baselines:        []store.FindingBaseline{{BaselineID: "b1", TenantID: "tenant-a", AssetRef: "app.go", Status: "active"}},
		snapshots:        []store.PostureSnapshot{{SnapshotID: 1, TenantID: "tenant-a"}},
		revisions:        []store.TenantPolicyRevision{{Version: "nist-pqc-2026.1", RevisionID: 1, Action: "update"}},
	}
	api := &API{store: st}
	handler := RequireRole([]string{"admin"})(http.HandlerFunc(api.auditPack))

	// Viewer denied, POST rejected.
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/audit-pack", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer = %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodPost, "/api/audit-pack", "{}", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}

	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/audit-pack", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("audit pack = %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Header().Get("Content-Disposition"), "janus-tenant-tenant-a-audit-pack.json") {
		t.Fatalf("unexpected headers: %v", w.Header())
	}
	if st.seenLimit != auditPackLogLimit {
		t.Fatalf("audit log limit = %d, want %d", st.seenLimit, auditPackLogLimit)
	}
	var pack map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &pack); err != nil {
		t.Fatal(err)
	}
	if pack["schema_version"] != "janus-audit-pack-v1" || pack["tenant"] != "tenant-a" {
		t.Fatalf("unexpected pack header: %+v", pack)
	}
	if profile, ok := pack["policy_profile"].(map[string]any); !ok || profile["version"] == "" {
		t.Fatalf("missing policy_profile: %+v", pack["policy_profile"])
	}
	for _, key := range []string{"overview", "findings", "frameworks", "compliance_exceptions", "finding_baselines", "posture_snapshots_90d", "policy_revisions", "audit_chain", "audit_logs", "tenant_settings"} {
		if _, ok := pack[key]; !ok {
			t.Fatalf("missing %s in audit pack", key)
		}
	}
	if logs, _ := pack["audit_logs"].([]any); len(logs) != 1 {
		t.Fatalf("audit_logs = %+v", pack["audit_logs"])
	}
	if baselines, _ := pack["finding_baselines"].([]any); len(baselines) != 1 {
		t.Fatalf("finding_baselines = %+v", pack["finding_baselines"])
	}
	if frameworks, _ := pack["frameworks"].([]any); len(frameworks) == 0 {
		t.Fatalf("frameworks empty: %+v", pack["frameworks"])
	}
	if len(st.audits) != 1 || st.audits[0].Action != "AUDIT_PACK_EXPORT" ||
		!strings.Contains(st.audits[0].Details, "findings=1") ||
		!strings.Contains(st.audits[0].Details, "baselines=1") {
		t.Fatalf("audit entry = %+v", st.audits)
	}

	// Store error stays sanitized.
	st.logsErr = errors.New("internal audit dsn secret")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, iamCtxRequest(http.MethodGet, "/api/audit-pack", "", "admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "dsn secret") {
		t.Fatalf("error pack = %d %s", w.Code, w.Body.String())
	}
}
