package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

type policyProposalMockStore struct {
	*memoryTenantPolicyStore
	proposals []store.TenantPolicyProposal
	nextID    int
}

func newPolicyProposalMockStore() *policyProposalMockStore {
	return &policyProposalMockStore{memoryTenantPolicyStore: newMemoryTenantPolicyStore()}
}

func (m *policyProposalMockStore) CreateTenantPolicyProposal(_ context.Context, p *store.TenantPolicyProposal) (*store.TenantPolicyProposal, error) {
	m.nextID++
	saved := *p
	saved.ProposalID = fmt.Sprintf("prop-%d", m.nextID)
	saved.Status = "pending"
	saved.RequestedAt = time.Now().UTC()
	m.proposals = append(m.proposals, saved)
	return &saved, nil
}

func (m *policyProposalMockStore) ListTenantPolicyProposals(_ context.Context, tenantID, version, status string) ([]store.TenantPolicyProposal, error) {
	var out []store.TenantPolicyProposal
	for _, p := range m.proposals {
		if p.TenantID != tenantID {
			continue
		}
		if version != "" && p.Version != version {
			continue
		}
		if status != "" && p.Status != status {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

func (m *policyProposalMockStore) GetTenantPolicyProposal(_ context.Context, tenantID, version, proposalID string) (*store.TenantPolicyProposal, error) {
	for i := range m.proposals {
		p := &m.proposals[i]
		if p.TenantID == tenantID && p.Version == version && p.ProposalID == proposalID {
			copyP := *p
			return &copyP, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *policyProposalMockStore) DecideTenantPolicyProposal(_ context.Context, tenantID, version, proposalID, decision, actor, note string) (*store.TenantPolicyProposal, error) {
	for i := range m.proposals {
		p := &m.proposals[i]
		if p.TenantID != tenantID || p.Version != version || p.ProposalID != proposalID {
			continue
		}
		if p.Status != "pending" {
			return nil, store.ErrPolicyProposalDecided
		}
		if decision == "approve" {
			if err := m.SaveTenantPolicyProfileRevision(context.Background(), tenantID, version, p.ProfileJSON, actor, "approved"); err != nil {
				return nil, err
			}
			p.Status = "approved"
		} else {
			p.Status = "rejected"
		}
		now := time.Now().UTC()
		p.DecidedBy = actor
		p.DecidedAt = &now
		p.DecisionNote = note
		copyP := *p
		return &copyP, nil
	}
	return nil, pgx.ErrNoRows
}

func TestPolicyProposalCreateApproveRejectAndSeparationOfDuties(t *testing.T) {
	st := newPolicyProposalMockStore()
	api := &API{store: st, engine: policy.NewEngine(policy.NIST2026Profile())}
	version := "tenant-policy-1"
	createBody := `{"action":"update","note":"raise RSA floor","profile":{"version":"tenant-policy-1","minimum_rsa_key_bits":4096,"minimum_dh_safe_prime_bits":3072}}`

	// Operator creates a pending proposal; nothing is applied yet.
	req := iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals", createBody, "alice", "operator", "tenant-a")
	w := httptest.NewRecorder()
	api.policyByVersion(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("create proposal = %d %s", w.Code, w.Body.String())
	}
	var created policyProposalView
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ProposalID != "prop-1" || created.Status != "pending" || created.Version != version ||
		created.RequestedBy != "alice" || created.Profile.MinimumRSAKeyBits != 4096 {
		t.Fatalf("created proposal = %+v", created)
	}
	if _, err := st.GetTenantPolicyProfile(context.Background(), "tenant-a", version); err == nil {
		t.Fatal("pending proposal must not apply policy before approval")
	}
	if len(st.audits) != 1 || st.audits[0].Action != "POLICY_PROPOSAL_CREATE" {
		t.Fatalf("create audits = %+v", st.audits)
	}

	// Validation and listing.
	for _, tc := range []struct{ method, target, body string }{
		{http.MethodPost, "/api/policies/" + version + "/proposals", `{"profile":{"version":"other"}}`},
		{http.MethodPost, "/api/policies/" + version + "/proposals", `{"action":"rollback","profile":{}}`},
		{http.MethodPost, "/api/policies/" + version + "/proposals", `{"note":"` + strings.Repeat("n", 257) + `","profile":{}}`},
		{http.MethodPost, "/api/policies/" + version + "/proposals", `not-json`},
		{http.MethodGet, "/api/policies/" + version + "/proposals?status=bogus", ""},
	} {
		w = httptest.NewRecorder()
		api.policyByVersion(w, iamCtxRequest(tc.method, tc.target, tc.body, "alice", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s %s = %d %s", tc.method, tc.target, w.Code, w.Body.String())
		}
	}
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodGet, "/api/policies/"+version+"/proposals?status=pending", "", "alice", "operator", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"prop-1"`) {
		t.Fatalf("list proposals = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// Non-admin and the requester cannot decide.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals/prop-1/approve", "", "bob", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator approve = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals/prop-1/approve", "", "alice", "admin", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("self approve = %d %s", w.Code, w.Body.String())
	}
	// Cross-tenant admin cannot see/decide it.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals/prop-1/approve", "", "carol", "admin", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant approve = %d %s", w.Code, w.Body.String())
	}

	// Different admin approves: profile is applied and revision recorded.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals/prop-1/approve", `{"note":"reviewed"}`, "bob", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("approve = %d %s", w.Code, w.Body.String())
	}
	var approved policyProposalView
	if err := json.Unmarshal(w.Body.Bytes(), &approved); err != nil {
		t.Fatal(err)
	}
	if approved.Status != "approved" || approved.DecidedBy != "bob" || approved.DecisionNote != "reviewed" || approved.DecidedAt == nil {
		t.Fatalf("approved proposal = %+v", approved)
	}
	storedProfile, err := st.GetTenantPolicyProfile(context.Background(), "tenant-a", version)
	if err != nil || !strings.Contains(storedProfile.ProfileJSON, `"minimum_rsa_key_bits":4096`) {
		t.Fatalf("applied profile = %+v err=%v", storedProfile, err)
	}
	revs, _ := st.ListTenantPolicyRevisions(context.Background(), "tenant-a", version)
	if len(revs) != 1 || revs[0].Action != "approved" || revs[0].ChangedBy != "bob" {
		t.Fatalf("approval revisions = %+v", revs)
	}
	if len(st.audits) != 2 || st.audits[1].Action != "POLICY_PROPOSAL_APPROVE" {
		t.Fatalf("approval audits = %+v", st.audits)
	}
	// Repeated decision conflicts.
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version+"/proposals/prop-1/approve", "", "bob", "admin", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("repeat approve = %d %s", w.Code, w.Body.String())
	}

	// Reject path leaves the profile untouched.
	version2 := "tenant-policy-2"
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version2+"/proposals", `{"profile":{"minimum_rsa_key_bits":3072}}`, "alice", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create second = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.policyByVersion(w, iamCtxRequest(http.MethodPost, "/api/policies/"+version2+"/proposals/prop-2/reject", `{"note":"not now"}`, "bob", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"rejected"`) {
		t.Fatalf("reject = %d %s", w.Code, w.Body.String())
	}
	if _, err := st.GetTenantPolicyProfile(context.Background(), "tenant-a", version2); err == nil {
		t.Fatal("rejected proposal created a profile")
	}
}
