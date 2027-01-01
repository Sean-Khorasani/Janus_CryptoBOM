package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
)

type policyGitMockStore struct {
	*iamMockStore
	configs      map[string]*store.TenantPolicyGitConfig
	profiles     map[string]*store.TenantPolicyProfile
	proposals    []store.TenantPolicyProposal
	nextProposal int
}

func newPolicyGitMockStore() *policyGitMockStore {
	return &policyGitMockStore{
		iamMockStore: newIAMMockStore(),
		configs:      map[string]*store.TenantPolicyGitConfig{},
		profiles:     map[string]*store.TenantPolicyProfile{},
	}
}

func clonePolicyGitConfig(c *store.TenantPolicyGitConfig) *store.TenantPolicyGitConfig {
	if c == nil {
		return nil
	}
	copied := *c
	if c.LastSyncedAt != nil {
		t := *c.LastSyncedAt
		copied.LastSyncedAt = &t
	}
	return &copied
}

func (m *policyGitMockStore) GetTenantPolicyGitConfig(_ context.Context, tenantID string) (*store.TenantPolicyGitConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	return clonePolicyGitConfig(cfg), nil
}

func (m *policyGitMockStore) UpsertTenantPolicyGitConfig(_ context.Context, c *store.TenantPolicyGitConfig) (*store.TenantPolicyGitConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	updated := *c
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.configs[c.TenantID]; ok && existing.TenantID == c.TenantID {
		// Mirrors SQL ON CONFLICT: last-sync metadata is preserved.
		updated.LastSyncedAt = existing.LastSyncedAt
		updated.LastSyncStatus = existing.LastSyncStatus
		updated.LastSyncError = existing.LastSyncError
		updated.LastCommitSHA = existing.LastCommitSHA
		updated.LastProposalID = existing.LastProposalID
	}
	m.configs[c.TenantID] = clonePolicyGitConfig(&updated)
	return clonePolicyGitConfig(&updated), nil
}

func (m *policyGitMockStore) DeleteTenantPolicyGitConfig(_ context.Context, tenantID string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.configs[tenantID]; !ok {
		return false, nil
	}
	delete(m.configs, tenantID)
	return true, nil
}

func (m *policyGitMockStore) RecordTenantPolicyGitSync(_ context.Context, tenantID, status, errMsg, commitSHA, proposalID string, syncedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	cfg.LastSyncedAt = &syncedAt
	cfg.LastSyncStatus = status
	cfg.LastSyncError = errMsg
	cfg.LastCommitSHA = commitSHA
	cfg.LastProposalID = proposalID
	return nil
}

func (m *policyGitMockStore) GetTenantPolicyProfile(_ context.Context, tenantID, version string) (*store.TenantPolicyProfile, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	profile, ok := m.profiles[tenantID+"|"+version]
	if !ok {
		return nil, pgx.ErrNoRows
	}
	copied := *profile
	return &copied, nil
}

func (m *policyGitMockStore) ListTenantPolicyProposals(_ context.Context, tenantID, version, status string) ([]store.TenantPolicyProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.TenantPolicyProposal{}
	for _, p := range m.proposals {
		if p.TenantID == tenantID && p.Version == version && (status == "" || p.Status == status) {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *policyGitMockStore) CreateTenantPolicyProposal(_ context.Context, p *store.TenantPolicyProposal) (*store.TenantPolicyProposal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextProposal++
	created := *p
	created.ProposalID = fmt.Sprintf("prop-%d", m.nextProposal)
	created.Status = "pending"
	created.RequestedAt = time.Now().UTC()
	m.proposals = append(m.proposals, created)
	return &created, nil
}

func TestAdminPolicyGitConfigAndSync(t *testing.T) {
	st := newPolicyGitMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("policy-git-test-signing-key-012345")},
	}
	accessToken := strings.Join([]string{"git", "access", "token", "123"}, "-")

	// Initially unconfigured.
	w := httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodGet, "/api/admin/policy-git", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("initial policy git GET = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not configured") {
		t.Fatalf("unconfigured sync = %d %s", w.Code, w.Body.String())
	}

	// Validation matrix.
	for _, bad := range []string{
		`not-json`,
		`{"provider":"svn","repository":"acme/policies","path":"p.yaml"}`,
		`{"provider":"github","base_url":"ftp://git.example","repository":"acme/policies","path":"p.yaml"}`,
		`{"provider":"github","base_url":"https://git.example?x=1","repository":"acme/policies","path":"p.yaml"}`,
		`{"provider":"github","repository":"acme","path":"p.yaml"}`,
		`{"provider":"github","repository":"acme/../bad","path":"p.yaml"}`,
		`{"provider":"github","repository":"acme/policies","branch":"bad branch","path":"p.yaml"}`,
		`{"provider":"github","repository":"acme/policies","branch":"../main","path":"p.yaml"}`,
		`{"provider":"github","repository":"acme/policies","path":"../policy.yaml"}`,
		`{"provider":"github","repository":"acme/policies","path":"/abs/policy.yaml"}`,
		`{"provider":"github","repository":"acme/policies","path":"a\\b.yaml"}`,
		`{"provider":"github","repository":"acme/policies","path":"p.yaml","token":"bad\nline"}`,
	} {
		w = httptest.NewRecorder()
		api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git", bad, "root", "admin", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("bad policy git config %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// GitHub mock server: contents API returns base64 content + sha.
	policyYAML := "version: git-policy-1\nminimum_rsa_key_bits: 3072\nminimum_dh_safe_prime_bits: 3072\nrequire_tls_13: true\nrequire_hybrid_pq_tls_13: true\npreferred_kem: X25519MLKEM768\npreferred_signature: ML-DSA-65\nminimum_confidence: 0.8\nframework_mappings:\n  - NIST.FIPS.203\n"
	githubSHA := "abc123def4567890abc123def4567890abc12345"
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/acme/policies/contents/policies/security.yaml" || r.URL.Query().Get("ref") != "main" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+accessToken || !strings.Contains(r.Header.Get("Accept"), "github") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "file", "encoding": "base64", "sha": githubSHA,
			"content": base64.StdEncoding.EncodeToString([]byte(policyYAML)),
		})
	}))
	defer gh.Close()
	api.policyGitClient = gh.Client()

	putBody := fmt.Sprintf(`{"provider":"github","base_url":"%s","repository":"acme/policies","branch":"main","path":"policies/security.yaml","token":"%s"}`, gh.URL, accessToken)
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git", putBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("save policy git config = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"configured":true`) || !strings.Contains(w.Body.String(), `"token_configured":true`) {
		t.Fatalf("saved config view = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), accessToken) || strings.Contains(w.Body.String(), "token_ciphertext") {
		t.Fatalf("config response leaked token material: %s", w.Body.String())
	}
	savedCfg := st.configs["tenant-a"]
	if savedCfg == nil || savedCfg.BaseURL != gh.URL || !strings.HasPrefix(savedCfg.TokenCiphertext, "v1:") || savedCfg.TokenCiphertext == accessToken {
		t.Fatalf("stored git config = %+v", savedCfg)
	}
	lastAudit := st.audit[len(st.audit)-1]
	if lastAudit.Action != "POLICY_GIT_CONFIG_UPDATE" || !strings.Contains(lastAudit.Details, "token_configured=true") || strings.Contains(lastAudit.Details, accessToken) {
		t.Fatalf("config audit = %+v", lastAudit)
	}

	// Leaving token empty preserves the stored encrypted token.
	preserveBody := fmt.Sprintf(`{"provider":"github","base_url":"%s","repository":"acme/policies","branch":"main","path":"policies/security.yaml","token":""}`, gh.URL)
	oldCipher := savedCfg.TokenCiphertext
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git", preserveBody, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != oldCipher {
		t.Fatalf("preserve token PUT = %d %s cipher=%q", w.Code, w.Body.String(), st.configs["tenant-a"].TokenCiphertext)
	}

	// GitHub sync stages a pending proposal (import first).
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("github sync = %d %s", w.Code, w.Body.String())
	}
	var syncResp struct {
		Status   string             `json:"status"`
		Proposal policyProposalView `json:"proposal"`
		Git      map[string]any     `json:"git"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Status != "pending_approval" || syncResp.Proposal.Action != "import" || syncResp.Proposal.Version != "git-policy-1" ||
		syncResp.Proposal.Profile.MinimumRSAKeyBits != 3072 || syncResp.Proposal.Profile.PreferredSignature != "ML-DSA-65" ||
		syncResp.Git["revision"] != githubSHA || syncResp.Git["provider"] != "github" {
		t.Fatalf("github sync response = %+v", syncResp)
	}
	if len(st.proposals) != 1 || st.proposals[0].RequestedBy != "root" || !strings.Contains(st.proposals[0].Note, "git sync github acme/policies@main:policies/security.yaml") {
		t.Fatalf("staged proposals = %+v", st.proposals)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastSyncStatus != "pending_approval" || cfgNow.LastCommitSHA != githubSHA || cfgNow.LastProposalID != st.proposals[0].ProposalID || cfgNow.LastSyncedAt == nil {
		t.Fatalf("config sync metadata = %+v", cfgNow)
	}
	lastAudit = st.audit[len(st.audit)-1]
	if lastAudit.Action != "POLICY_GIT_SYNC" || !strings.Contains(lastAudit.Details, "success=true") || !strings.Contains(lastAudit.Details, "proposal_id="+st.proposals[0].ProposalID) {
		t.Fatalf("git sync audit = %+v", lastAudit)
	}
	// Token was decrypted for the upstream Authorization header; ciphertext remains at rest.
	if strings.Contains(w.Body.String(), accessToken) || strings.Contains(w.Body.String(), oldCipher) {
		t.Fatalf("git sync response leaked secret material: %s", w.Body.String())
	}

	// Existing tenant profile switches the staged proposal action to update.
	st.profiles["tenant-a|git-policy-1"] = &store.TenantPolicyProfile{TenantID: "tenant-a", Version: "git-policy-1", ProfileJSON: "{}"}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"action":"update"`) {
		t.Fatalf("second github sync = %d %s", w.Code, w.Body.String())
	}

	// Upstream errors and parse failures record error status and audit failure.
	notFound := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }))
	defer notFound.Close()
	api.policyGitClient = notFound.Client()
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		fmt.Sprintf(`{"provider":"github","base_url":"%s","repository":"acme/policies","branch":"main","path":"policies/security.yaml"}`, notFound.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("update base url = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "HTTP 404") {
		t.Fatalf("404 sync = %d %s", w.Code, w.Body.String())
	}
	if cfgNow = st.configs["tenant-a"]; cfgNow.LastSyncStatus != "error" || !strings.Contains(cfgNow.LastSyncError, "HTTP 404") || cfgNow.LastProposalID != "" {
		t.Fatalf("failed sync metadata = %+v", cfgNow)
	}
	lastAudit = st.audit[len(st.audit)-1]
	if lastAudit.Action != "POLICY_GIT_SYNC" || !strings.Contains(lastAudit.Details, "success=false") || !strings.Contains(lastAudit.Details, "HTTP 404") {
		t.Fatalf("failed sync audit = %+v", lastAudit)
	}

	badYAMLServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type": "file", "encoding": "base64", "sha": "bad-yaml-sha",
			"content": base64.StdEncoding.EncodeToString([]byte("version: [unterminated")),
		})
	}))
	defer badYAMLServer.Close()
	api.policyGitClient = badYAMLServer.Client()
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		fmt.Sprintf(`{"provider":"github","base_url":"%s","repository":"acme/policies","branch":"main","path":"policies/security.yaml"}`, badYAMLServer.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("set bad yaml base = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not valid YAML") {
		t.Fatalf("bad yaml sync = %d %s", w.Code, w.Body.String())
	}

	// GitLab raw endpoint with PRIVATE-TOKEN and content SHA revision.
	gitlabYAML := "version: git-policy-2\nminimum_rsa_key_bits: 3072\npreferred_kem: X25519MLKEM768\npreferred_signature: ML-DSA-65\n"
	var gotGitLabPath, gotGitLabQuery, gotGitLabToken string
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotGitLabPath = r.URL.EscapedPath()
		gotGitLabQuery = r.URL.Query().Get("ref")
		gotGitLabToken = r.Header.Get("PRIVATE-TOKEN")
		_, _ = w.Write([]byte(gitlabYAML))
	}))
	defer gl.Close()
	api.policyGitClient = gl.Client()
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		fmt.Sprintf(`{"provider":"gitlab","base_url":"%s","repository":"acme/policies","branch":"dev","path":"crypto/policy.yaml"}`, gl.URL),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("set gitlab config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("gitlab sync = %d %s", w.Code, w.Body.String())
	}
	if gotGitLabPath != "/api/v4/projects/acme%2Fpolicies/repository/files/crypto%2Fpolicy.yaml/raw" || gotGitLabQuery != "dev" || gotGitLabToken != accessToken {
		t.Fatalf("gitlab request path=%q query=%q token=%q", gotGitLabPath, gotGitLabQuery, gotGitLabToken)
	}
	var glResp struct {
		Proposal policyProposalView `json:"proposal"`
		Git      map[string]any     `json:"git"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &glResp); err != nil {
		t.Fatal(err)
	}
	if glResp.Proposal.Action != "import" || glResp.Proposal.Version != "git-policy-2" || len(fmt.Sprint(glResp.Git["revision"])) != 64 {
		t.Fatalf("gitlab sync response = %+v", glResp)
	}

	// Pending proposal limit returns 409 and records failure.
	pendingForVersion := 0
	for _, p := range st.proposals {
		if p.TenantID == "tenant-a" && p.Version == "git-policy-2" && p.Status == "pending" {
			pendingForVersion++
		}
	}
	for pendingForVersion < maxPendingPolicyProposals {
		st.proposals = append(st.proposals, store.TenantPolicyProposal{
			ProposalID: fmt.Sprintf("seed-%d", len(st.proposals)), TenantID: "tenant-a",
			Version: "git-policy-2", Action: "update", Status: "pending", RequestedBy: "other",
		})
		pendingForVersion++
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "pending policy proposal limit") {
		t.Fatalf("pending limit sync = %d %s", w.Code, w.Body.String())
	}

	// Tenant isolation: tenant-b sees no config and cannot use tenant-a's.
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodGet, "/api/admin/policy-git", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("tenant-b config = %d %s", w.Code, w.Body.String())
	}

	// Clear token and delete config.
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		`{"provider":"gitlab","base_url":"`+gl.URL+`","repository":"acme/policies","branch":"dev","path":"crypto/policy.yaml","clear_token":true}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || st.configs["tenant-a"].TokenCiphertext != "" || !strings.Contains(w.Body.String(), `"token_configured":false`) {
		t.Fatalf("clear token PUT = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodDelete, "/api/admin/policy-git", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("delete policy git config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodDelete, "/api/admin/policy-git", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("second delete policy git config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST config = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodGet, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET sync = %d", w.Code)
	}
}
