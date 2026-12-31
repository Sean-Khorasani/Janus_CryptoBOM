package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/janus-cbom/janus/server/internal/store"
)

type complianceMockStore struct {
	handlerMockStore
	mu         sync.Mutex
	exceptions map[string]store.ComplianceException
	audits     []*store.AuditLog
}

func newComplianceMockStore() *complianceMockStore {
	return &complianceMockStore{exceptions: map[string]store.ComplianceException{}}
}

func (m *complianceMockStore) CreateComplianceException(_ context.Context, e *store.ComplianceException) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *e
	cp.CreatedAt = time.Now()
	m.exceptions[cp.ExceptionID] = cp
	return nil
}

func (m *complianceMockStore) ListComplianceExceptions(_ context.Context) ([]store.ComplianceException, error) {
	return nil, nil
}

func (m *complianceMockStore) RevokeComplianceException(_ context.Context, _ string) error {
	return nil
}

func (m *complianceMockStore) ListComplianceExceptionsTenant(_ context.Context, tenantID string) ([]store.ComplianceException, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ComplianceException{}
	for _, e := range m.exceptions {
		if e.TenantID == tenantID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *complianceMockStore) GetComplianceException(_ context.Context, tenantID, exceptionID string) (*store.ComplianceException, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.exceptions[exceptionID]
	if !ok || e.TenantID != tenantID {
		return nil, pgx.ErrNoRows
	}
	cp := e
	return &cp, nil
}

func (m *complianceMockStore) ApproveComplianceException(_ context.Context, exceptionID, approver, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.exceptions[exceptionID]
	if !ok || e.TenantID != tenantID || e.Status != "pending" {
		return pgx.ErrNoRows
	}
	e.Status = "active"
	e.ApprovedBy = approver
	m.exceptions[exceptionID] = e
	return nil
}

func (m *complianceMockStore) RejectComplianceException(_ context.Context, exceptionID, approver, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.exceptions[exceptionID]
	if !ok || e.TenantID != tenantID || e.Status != "pending" {
		return pgx.ErrNoRows
	}
	e.Status = "rejected"
	e.ApprovedBy = approver
	m.exceptions[exceptionID] = e
	return nil
}

func (m *complianceMockStore) RevokeComplianceExceptionTenant(_ context.Context, exceptionID, tenantID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.exceptions[exceptionID]
	if ok && e.TenantID == tenantID {
		e.Status = "revoked"
		m.exceptions[exceptionID] = e
	}
	return nil
}

func (m *complianceMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, al)
	return nil
}

func complianceCtx(role, user, tenant string) context.Context {
	ctx := context.WithValue(context.Background(), RoleContextKey, role)
	ctx = context.WithValue(ctx, UserContextKey, user)
	ctx = context.WithValue(ctx, TenantContextKey, tenant)
	return ctx
}

func TestComplianceExceptionApprovalWorkflow(t *testing.T) {
	st := newComplianceMockStore()
	api := newTestAPI(&handlerMockStore{})
	api.store = st

	// Operator requests exception -> pending, tenant recorded.
	body := `{"rule_id":"JANUS-PQC-001","asset_ref":"host-1","reason":"pending migration","ttl_hours":24}`
	rr := httptest.NewRecorder()
	api.complianceExceptions(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions", strings.NewReader(body)).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusCreated {
		t.Fatalf("request status = %d: %s", rr.Code, rr.Body.String())
	}
	var created store.ComplianceException
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if created.Status != "pending" || created.RequestedBy != "alice" || created.TenantID != "acme" || created.ApprovedBy != "" || created.ExpiresAt == nil {
		t.Fatalf("created = %+v", created)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "COMPLIANCE_EXCEPTION_REQUEST" {
		t.Fatalf("audits = %+v", st.audits)
	}

	// Requester (even admin) cannot approve their own exception.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/"+created.ExceptionID+"/approve", nil).WithContext(complianceCtx("admin", "alice", "acme")))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("self-approval status = %d, want 403", rr.Code)
	}
	// Non-admin cannot approve.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/"+created.ExceptionID+"/approve", nil).WithContext(complianceCtx("operator", "bob", "acme")))
	if rr.Code != http.StatusForbidden {
		t.Fatalf("operator approve status = %d, want 403", rr.Code)
	}
	// Cross-tenant admin cannot approve.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/"+created.ExceptionID+"/approve", nil).WithContext(complianceCtx("admin", "carol", "beta")))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant approve status = %d, want 404", rr.Code)
	}
	// Different admin approves.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/"+created.ExceptionID+"/approve", nil).WithContext(complianceCtx("admin", "carol", "acme")))
	if rr.Code != http.StatusOK {
		t.Fatalf("approve status = %d: %s", rr.Code, rr.Body.String())
	}
	got := st.exceptions[created.ExceptionID]
	if got.Status != "active" || got.ApprovedBy != "carol" {
		t.Fatalf("after approve = %+v", got)
	}
	// Approving again conflicts.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/"+created.ExceptionID+"/approve", nil).WithContext(complianceCtx("admin", "carol", "acme")))
	if rr.Code != http.StatusConflict {
		t.Fatalf("second approve status = %d, want 409", rr.Code)
	}
	// GET list shows active; expiry normalization leaves active far-future.
	rr = httptest.NewRecorder()
	api.complianceExceptions(rr, httptest.NewRequest(http.MethodGet, "/api/compliance/exceptions", nil).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"active"`) || !strings.Contains(rr.Body.String(), `"approved_by":"carol"`) {
		t.Fatalf("list status=%d body=%s", rr.Code, rr.Body.String())
	}
	// Revoke.
	rr = httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodDelete, "/api/compliance/exceptions/"+created.ExceptionID, nil).WithContext(complianceCtx("operator", "alice", "acme")))
	if rr.Code != http.StatusOK || st.exceptions[created.ExceptionID].Status != "revoked" {
		t.Fatalf("revoke status=%d state=%s", rr.Code, st.exceptions[created.ExceptionID].Status)
	}
}

func TestComplianceExceptionReject(t *testing.T) {
	st := newComplianceMockStore()
	st.exceptions["e1"] = store.ComplianceException{ExceptionID: "e1", TenantID: "default", RuleID: "JANUS-PQC-001", Reason: "test", RequestedBy: "alice", Status: "pending"}
	api := newTestAPI(&handlerMockStore{})
	api.store = st
	rr := httptest.NewRecorder()
	api.complianceExceptionByID(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/exceptions/e1/reject", nil).WithContext(complianceCtx("admin", "bob", "default")))
	if rr.Code != http.StatusOK {
		t.Fatalf("reject status = %d: %s", rr.Code, rr.Body.String())
	}
	if st.exceptions["e1"].Status != "rejected" || st.exceptions["e1"].ApprovedBy != "bob" {
		t.Fatalf("state = %+v", st.exceptions["e1"])
	}
}

func TestBuildComplianceFrameworksStatusesAndGaps(t *testing.T) {
	now := time.Now()
	exp := now.Add(time.Hour)
	exceptions := []store.ComplianceException{{RuleID: "JANUS-PQC-001", AssetRef: "host-1", Status: "active", ExpiresAt: &exp}}
	findings := []store.Finding{
		{FindingID: "f1", PolicyRuleID: "JANUS-PQC-001", AssetRef: "host-1", Status: "open", Severity: 5},
		{FindingID: "f2", PolicyRuleID: "JANUS-CNSA-001", AssetRef: "host-2", Status: "open", Severity: 4},
		{FindingID: "f3", PolicyRuleID: "JANUS-PQC-004", AssetRef: "host-3", Status: "remediated", Severity: 4},
	}
	results := buildComplianceFrameworks(&store.Overview{Assets: 3}, findings, exceptions, now)
	if len(results) < 5 {
		t.Fatalf("frameworks = %d, want >=5", len(results))
	}
	find := func(frameworkID, controlID string) ComplianceControlResult {
		for _, fw := range results {
			if fw.FrameworkID != frameworkID {
				continue
			}
			for _, c := range fw.Controls {
				if c.ControlID == controlID {
					return c
				}
			}
		}
		t.Fatalf("control %s/%s not found", frameworkID, controlID)
		return ComplianceControlResult{}
	}
	kex := find("nist-pqc-transition", "PQC-KEX-1")
	if kex.Status != "pass" || kex.SuppressedByWaiver != 1 || kex.OpenFindings != 0 || len(kex.EvidenceGaps) == 0 {
		t.Fatalf("PQC-KEX-1 = %+v", kex)
	}
	cnsa := find("cnsa-2.0", "CNSA-ALG-1")
	if cnsa.Status != "fail" || cnsa.OpenFindings != 1 {
		t.Fatalf("CNSA-ALG-1 = %+v", cnsa)
	}
	sig := find("nist-pqc-transition", "PQC-SIG-1")
	if sig.Status != "pass" || sig.OpenFindings != 0 {
		t.Fatalf("PQC-SIG-1 (remediated finding only) = %+v", sig)
	}
	// No assets -> gap, not pass.
	empty := buildComplianceFrameworks(&store.Overview{Assets: 0}, nil, nil, now)
	if empty[0].Controls[0].Status != "gap" {
		t.Fatalf("empty tenant control status = %s, want gap", empty[0].Controls[0].Status)
	}
}

func TestComplianceFrameworksEndpoint(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	rr := httptest.NewRecorder()
	api.complianceFrameworks(rr, httptest.NewRequest(http.MethodGet, "/api/compliance/frameworks", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d", rr.Code)
	}
	for _, want := range []string{"nist-pqc-transition", "cnsa-2.0", "iso-27001-2022", "soc2", "nist-sp-800-57"} {
		if !strings.Contains(rr.Body.String(), want) {
			t.Errorf("frameworks response missing %s", want)
		}
	}
	rr = httptest.NewRecorder()
	api.complianceFrameworks(rr, httptest.NewRequest(http.MethodPost, "/api/compliance/frameworks", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want 405", rr.Code)
	}
}
