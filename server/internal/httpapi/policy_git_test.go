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
	if c.LastWritebackAt != nil {
		t := *c.LastWritebackAt
		copied.LastWritebackAt = &t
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
	if updated.StatusContext == "" {
		updated.StatusContext = "janus/policy-sync"
	}
	updated.UpdatedAt = time.Now().UTC()
	if existing, ok := m.configs[c.TenantID]; ok && existing.TenantID == c.TenantID {
		// Mirrors SQL ON CONFLICT: last-sync/last-writeback metadata is preserved.
		updated.LastSyncedAt = existing.LastSyncedAt
		updated.LastSyncStatus = existing.LastSyncStatus
		updated.LastSyncError = existing.LastSyncError
		updated.LastCommitSHA = existing.LastCommitSHA
		updated.LastProposalID = existing.LastProposalID
		updated.LastWritebackAt = existing.LastWritebackAt
		updated.LastWritebackState = existing.LastWritebackState
		updated.LastWritebackContext = existing.LastWritebackContext
		updated.LastWritebackSHA = existing.LastWritebackSHA
		updated.LastWritebackError = existing.LastWritebackError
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

func (m *policyGitMockStore) RecordTenantPolicyGitWriteback(_ context.Context, tenantID, state, contextName, sha, errMsg string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg, ok := m.configs[tenantID]
	if !ok {
		return nil
	}
	t := at
	cfg.LastWritebackAt = &t
	cfg.LastWritebackState = state
	cfg.LastWritebackContext = contextName
	cfg.LastWritebackSHA = sha
	cfg.LastWritebackError = errMsg
	return nil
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

	// Invalid write-back status context is rejected.
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		`{"provider":"github","base_url":"https://api.github.com","repository":"acme/policies","branch":"main","path":"policies/security.yaml","write_back_status":true,"status_context":"bad context!"}`,
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad status_context = %d %s", w.Code, w.Body.String())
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

func TestPolicyGitCommitStatusWriteback(t *testing.T) {
	st := newPolicyGitMockStore()
	api := &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("policy-git-writeback-signing-key-01")},
	}
	ghToken := strings.Join([]string{"gh", "writeback", "token", "123"}, "-")
	glToken := strings.Join([]string{"gl", "writeback", "token", "123"}, "-")
	ghYAML := "version: wb-policy-1\nminimum_rsa_key_bits: 3072\npreferred_kem: X25519MLKEM768\npreferred_signature: ML-DSA-65\n"
	glYAML := "version: wb-policy-2\nminimum_rsa_key_bits: 3072\npreferred_kem: X25519MLKEM768\npreferred_signature: ML-DSA-65\n"
	ghMode := "ok"
	type statusPost struct{ State, Context, Name, Description string }
	var ghStatuses []statusPost
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ghToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/policies/contents/policies/security.yaml":
			content := ghYAML
			if ghMode == "bad_yaml" {
				content = "version: [unterminated"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type": "file", "encoding": "base64", "sha": "blob-sha-1",
				"content": base64.StdEncoding.EncodeToString([]byte(content)),
			})
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/policies/commits/main":
			if ghMode == "commit_404" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "commit-sha-123"})
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/repos/acme/policies/statuses/"):
			if r.URL.Path != "/repos/acme/policies/statuses/commit-sha-123" {
				http.NotFound(w, r)
				return
			}
			if ghMode == "status_500" {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			ghStatuses = append(ghStatuses, statusPost{State: body["state"], Context: body["context"], Description: body["description"]})
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	var glStatuses []statusPost
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != glToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fpolicies/repository/files/policies%2Fsecurity.yaml/raw":
			if r.URL.Query().Get("ref") != "dev" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(glYAML))
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fpolicies/repository/branches/dev":
			_ = json.NewEncoder(w).Encode(map[string]any{"commit": map[string]any{"id": "gl-sha-456"}})
		case r.Method == http.MethodPost && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fpolicies/statuses/gl-sha-456":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			glStatuses = append(glStatuses, statusPost{State: body["state"], Name: body["name"], Description: body["description"]})
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gl.Close()
	api.policyGitClient = gh.Client()

	// Enable write-back on the GitHub config.
	w := httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		fmt.Sprintf(`{"provider":"github","base_url":"%s","repository":"acme/policies","branch":"main","path":"policies/security.yaml","token":"%s","write_back_status":true,"status_context":"ci/janus-policy"}`, gh.URL, ghToken),
		"root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"write_back_status":true`) || !strings.Contains(w.Body.String(), `"status_context":"ci/janus-policy"`) {
		t.Fatalf("save writeback config = %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(st.audit[len(st.audit)-1].Details, "write_back_status=true") || !strings.Contains(st.audit[len(st.audit)-1].Details, "status_context=ci/janus-policy") {
		t.Fatalf("writeback config audit = %+v", st.audit[len(st.audit)-1])
	}

	// Successful sync posts a success status to the branch head commit.
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("writeback sync = %d %s", w.Code, w.Body.String())
	}
	var syncResp struct {
		Proposal  policyProposalView       `json:"proposal"`
		Writeback policyGitWritebackResult `json:"writeback"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if !syncResp.Writeback.Attempted || !syncResp.Writeback.Posted || syncResp.Writeback.State != "success" ||
		syncResp.Writeback.Context != "ci/janus-policy" || syncResp.Writeback.SHA != "commit-sha-123" || syncResp.Writeback.Error != "" {
		t.Fatalf("success writeback result = %+v", syncResp.Writeback)
	}
	if len(ghStatuses) != 1 || ghStatuses[0].State != "success" || ghStatuses[0].Context != "ci/janus-policy" ||
		!strings.Contains(ghStatuses[0].Description, syncResp.Proposal.ProposalID) || !strings.Contains(ghStatuses[0].Description, "wb-policy-1") {
		t.Fatalf("posted success status = %+v proposal=%+v", ghStatuses, syncResp.Proposal)
	}
	cfgNow := st.configs["tenant-a"]
	if cfgNow.LastWritebackState != "success" || cfgNow.LastWritebackContext != "ci/janus-policy" ||
		cfgNow.LastWritebackSHA != "commit-sha-123" || cfgNow.LastWritebackError != "" || cfgNow.LastWritebackAt == nil {
		t.Fatalf("writeback metadata = %+v", cfgNow)
	}
	if st.audit[len(st.audit)-1].Action != "POLICY_GIT_WRITEBACK" || !strings.Contains(st.audit[len(st.audit)-1].Details, "success=true") {
		t.Fatalf("writeback audit = %+v", st.audit[len(st.audit)-1])
	}

	// Policy sync failures post a failure status.
	ghMode = "bad_yaml"
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad yaml writeback sync = %d %s", w.Code, w.Body.String())
	}
	var failResp struct {
		Writeback policyGitWritebackResult `json:"writeback"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &failResp); err != nil {
		t.Fatal(err)
	}
	if !failResp.Writeback.Posted || failResp.Writeback.State != "failure" ||
		len(ghStatuses) != 2 || ghStatuses[1].State != "failure" || !strings.Contains(ghStatuses[1].Description, "not valid YAML") {
		t.Fatalf("failure writeback = %+v statuses=%+v", failResp.Writeback, ghStatuses)
	}
	if cfgNow = st.configs["tenant-a"]; cfgNow.LastSyncStatus != "error" || cfgNow.LastWritebackState != "failure" {
		t.Fatalf("failure sync metadata = %+v", cfgNow)
	}

	// Write-back failures do not fail a successful policy sync.
	ghMode = "status_500"
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("status 500 writeback sync = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Writeback.Posted || !strings.Contains(syncResp.Writeback.Error, "status write returned HTTP 500") {
		t.Fatalf("status 500 writeback result = %+v", syncResp.Writeback)
	}
	if cfgNow = st.configs["tenant-a"]; !strings.Contains(cfgNow.LastWritebackError, "HTTP 500") || cfgNow.LastWritebackState != "success" {
		t.Fatalf("status 500 metadata = %+v", cfgNow)
	}
	if last := st.audit[len(st.audit)-1]; last.Action != "POLICY_GIT_WRITEBACK" || !strings.Contains(last.Details, "success=false") {
		t.Fatalf("status 500 audit = %+v", last)
	}

	// Commit resolution failures are recorded without failing the sync.
	ghMode = "commit_404"
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("commit 404 writeback sync = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if syncResp.Writeback.Posted || !strings.Contains(syncResp.Writeback.Error, "commit lookup returned HTTP 404") {
		t.Fatalf("commit 404 writeback result = %+v", syncResp.Writeback)
	}

	// GitLab write-back resolves branch commit and posts a status.
	api.policyGitClient = gl.Client()
	w = httptest.NewRecorder()
	api.adminPolicyGit(w, iamCtxRequest(http.MethodPut, "/api/admin/policy-git",
		fmt.Sprintf(`{"provider":"gitlab","base_url":"%s","repository":"acme/policies","branch":"dev","path":"policies/security.yaml","token":"%s","write_back_status":true,"status_context":"ci/gl-policy"}`, gl.URL, glToken),
		"root-b", "admin", "tenant-b"))
	if w.Code != http.StatusOK {
		t.Fatalf("save GitLab writeback config = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.adminPolicyGitSync(w, iamCtxRequest(http.MethodPost, "/api/admin/policy-git/sync", "", "root-b", "admin", "tenant-b"))
	if w.Code != http.StatusCreated {
		t.Fatalf("GitLab writeback sync = %d %s", w.Code, w.Body.String())
	}
	if err := json.Unmarshal(w.Body.Bytes(), &syncResp); err != nil {
		t.Fatal(err)
	}
	if !syncResp.Writeback.Posted || syncResp.Writeback.State != "success" || syncResp.Writeback.SHA != "gl-sha-456" ||
		syncResp.Writeback.Context != "ci/gl-policy" {
		t.Fatalf("GitLab writeback result = %+v", syncResp.Writeback)
	}
	if len(glStatuses) != 1 || glStatuses[0].State != "success" || glStatuses[0].Name != "ci/gl-policy" ||
		!strings.Contains(glStatuses[0].Description, "wb-policy-2") {
		t.Fatalf("GitLab posted statuses = %+v", glStatuses)
	}
	if glCfg := st.configs["tenant-b"]; glCfg.LastWritebackSHA != "gl-sha-456" || glCfg.LastWritebackState != "success" || glCfg.LastWritebackError != "" {
		t.Fatalf("GitLab writeback metadata = %+v", glCfg)
	}
}
