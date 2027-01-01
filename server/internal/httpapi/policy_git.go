package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

const maxPolicyGitFileBytes = 1 << 20

type policyGitConfigRequest struct {
	Provider   string `json:"provider"`
	BaseURL    string `json:"base_url"`
	Repository string `json:"repository"`
	Branch     string `json:"branch"`
	Path       string `json:"path"`
	Token      string `json:"token"`
	ClearToken bool   `json:"clear_token"`
}

type policyGitConfigView struct {
	Configured      bool       `json:"configured"`
	TenantID        string     `json:"tenant_id,omitempty"`
	Provider        string     `json:"provider,omitempty"`
	BaseURL         string     `json:"base_url,omitempty"`
	Repository      string     `json:"repository,omitempty"`
	Branch          string     `json:"branch,omitempty"`
	Path            string     `json:"path,omitempty"`
	TokenConfigured bool       `json:"token_configured"`
	UpdatedBy       string     `json:"updated_by,omitempty"`
	UpdatedAt       *time.Time `json:"updated_at,omitempty"`
	LastSyncedAt    *time.Time `json:"last_synced_at,omitempty"`
	LastSyncStatus  string     `json:"last_sync_status,omitempty"`
	LastSyncError   string     `json:"last_sync_error,omitempty"`
	LastCommitSHA   string     `json:"last_commit_sha,omitempty"`
	LastProposalID  string     `json:"last_proposal_id,omitempty"`
}

func policyGitConfigViewFor(c *store.TenantPolicyGitConfig) policyGitConfigView {
	if c == nil {
		return policyGitConfigView{Configured: false}
	}
	updated := c.UpdatedAt
	return policyGitConfigView{
		Configured: true, TenantID: c.TenantID, Provider: c.Provider, BaseURL: c.BaseURL,
		Repository: c.Repository, Branch: c.Branch, Path: c.Path,
		TokenConfigured: c.TokenCiphertext != "",
		UpdatedBy:       c.UpdatedBy, UpdatedAt: &updated,
		LastSyncedAt: c.LastSyncedAt, LastSyncStatus: c.LastSyncStatus,
		LastSyncError: c.LastSyncError, LastCommitSHA: c.LastCommitSHA,
		LastProposalID: c.LastProposalID,
	}
}

func validGitRepository(repo string) bool {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if len(part) < 1 || len(part) > 100 || part == "." || part == ".." {
			return false
		}
		for i := 0; i < len(part); i++ {
			c := part[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validGitBranch(branch string) bool {
	if branch == "" || len(branch) > 128 || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") ||
		strings.HasPrefix(branch, ".") || strings.HasSuffix(branch, ".") || strings.HasSuffix(branch, ".lock") ||
		strings.Contains(branch, "//") || strings.Contains(branch, "..") {
		return false
	}
	for i := 0; i < len(branch); i++ {
		c := branch[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/') {
			return false
		}
	}
	return true
}

func validGitPath(path string) bool {
	if path == "" || len(path) > 256 || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") {
		return false
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeGitBaseURL(provider, raw string) (string, string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		if provider == "github" {
			return "https://api.github.com", ""
		}
		return "https://gitlab.com", ""
	}
	if err := validateWebhookURL(raw); err != nil {
		return "", "base_url must be an HTTPS URL (or localhost HTTP)"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "base_url must be a valid URL without query or fragment"
	}
	return raw, ""
}

func truncateRunes(value string, max int) string {
	runes := []rune(value)
	if len(runes) <= max {
		return value
	}
	return string(runes[:max])
}

func escapeGitPath(path string) string {
	parts := strings.Split(path, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// adminPolicyGit handles GET/PUT/DELETE /api/admin/policy-git.
func (a *API) adminPolicyGit(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetTenantPolicyGitConfig(r.Context(), tenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusOK, policyGitConfigViewFor(nil))
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, policyGitConfigViewFor(cfg))
	case http.MethodPut:
		var req policyGitConfigRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		if req.Provider != "github" && req.Provider != "gitlab" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider must be github or gitlab"})
			return
		}
		baseURL, problem := normalizeGitBaseURL(req.Provider, req.BaseURL)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		req.Repository = strings.TrimSpace(req.Repository)
		if !validGitRepository(req.Repository) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "repository must be owner/repo using letters, digits, dot, underscore or hyphen"})
			return
		}
		req.Branch = strings.TrimSpace(req.Branch)
		if req.Branch == "" {
			req.Branch = "main"
		}
		if !validGitBranch(req.Branch) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "branch must be 1-128 safe path characters without '..'"})
			return
		}
		req.Path = strings.TrimSpace(req.Path)
		if !validGitPath(req.Path) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "path must be a relative safe path (letters, digits, '.', '_', '-', '/')"})
			return
		}
		req.Token = strings.TrimSpace(req.Token)
		if len(req.Token) > 512 || strings.ContainsAny(req.Token, "\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token must be at most 512 characters without control characters"})
			return
		}
		existing, err := a.store.GetTenantPolicyGitConfig(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		cfg := &store.TenantPolicyGitConfig{
			TenantID: tenant, Provider: req.Provider, BaseURL: baseURL,
			Repository: req.Repository, Branch: req.Branch, Path: req.Path,
			UpdatedBy: actor,
		}
		switch {
		case req.ClearToken:
			cfg.TokenCiphertext = ""
		case req.Token != "":
			encrypted, err := encryptTenantSecret(a.tenantSecretKey(), req.Token)
			if err != nil {
				writeError(w, err)
				return
			}
			cfg.TokenCiphertext = encrypted
		case existing != nil:
			cfg.TokenCiphertext = existing.TokenCiphertext
		}
		saved, err := a.store.UpsertTenantPolicyGitConfig(r.Context(), cfg)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "POLICY_GIT_CONFIG_UPDATE",
			Details: fmt.Sprintf("provider=%s repository=%s branch=%s path=%s token_configured=%t tenant=%s",
				saved.Provider, saved.Repository, saved.Branch, saved.Path, saved.TokenCiphertext != "", tenant),
		})
		writeJSON(w, http.StatusOK, policyGitConfigViewFor(saved))
	case http.MethodDelete:
		deleted, err := a.store.DeleteTenantPolicyGitConfig(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy git configuration not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "POLICY_GIT_CONFIG_DELETE",
			Details: "tenant=" + tenant,
		})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) recordPolicyGitSyncFailure(ctx context.Context, r *http.Request, tenant, message string) {
	message = truncateRunes(message, 256)
	_ = a.store.RecordTenantPolicyGitSync(ctx, tenant, "error", message, "", "", time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Action:  "POLICY_GIT_SYNC",
		Details: "success=false error=" + message + " tenant=" + tenant,
	})
}

// adminPolicyGitSync handles POST /api/admin/policy-git/sync: fetch the
// configured policy file from GitHub/GitLab and stage it as a pending
// maker-checker policy proposal.
func (a *API) adminPolicyGitSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	cfg, err := a.store.GetTenantPolicyGitConfig(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy git sync is not configured"})
			return
		}
		writeError(w, err)
		return
	}
	token := ""
	if cfg.TokenCiphertext != "" {
		plain, dErr := decryptTenantSecret(a.tenantSecretKey(), cfg.TokenCiphertext)
		if dErr != nil {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "stored access token could not be decrypted")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored git access token could not be decrypted"})
			return
		}
		token = plain
	}
	baseURL, problem := normalizeGitBaseURL(cfg.Provider, cfg.BaseURL)
	if problem != "" {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, problem)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	var requestURL string
	if cfg.Provider == "github" {
		requestURL = fmt.Sprintf("%s/repos/%s/contents/%s?ref=%s", baseURL, cfg.Repository, escapeGitPath(cfg.Path), url.QueryEscape(cfg.Branch))
	} else {
		requestURL = fmt.Sprintf("%s/api/v4/projects/%s/repository/files/%s/raw?ref=%s",
			baseURL, url.PathEscape(cfg.Repository), url.PathEscape(cfg.Path), url.QueryEscape(cfg.Branch))
	}
	client := a.policyGitClient
	if client == nil {
		client = netguard.NewSafeClient(10 * time.Second)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, requestURL, nil)
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "invalid git request URL")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid git request URL"})
		return
	}
	req.Header.Set("User-Agent", "janus-policy-sync")
	if cfg.Provider == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	} else {
		req.Header.Set("Accept", "*/*")
		if token != "" {
			req.Header.Set("PRIVATE-TOKEN", token)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "fetch failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to fetch policy from git provider"})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("git provider returned HTTP %d", resp.StatusCode)
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyGitFileBytes+1))
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "failed reading git response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read policy from git provider"})
		return
	}
	if len(raw) > maxPolicyGitFileBytes {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "policy file exceeds 1 MiB limit")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy file exceeds 1 MiB limit"})
		return
	}
	content := raw
	revision := ""
	if cfg.Provider == "github" {
		var wrapper struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			SHA      string `json:"sha"`
			Type     string `json:"type"`
		}
		if err := json.Unmarshal(raw, &wrapper); err != nil {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "invalid GitHub contents response")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid GitHub contents response"})
			return
		}
		if wrapper.Type != "" && wrapper.Type != "file" {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "configured git path is not a file")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "configured git path is not a file"})
			return
		}
		if wrapper.Encoding != "base64" {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "unsupported GitHub content encoding")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "unsupported GitHub content encoding"})
			return
		}
		compact := strings.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, wrapper.Content)
		decoded, dErr := base64.StdEncoding.DecodeString(compact)
		if dErr != nil {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "invalid base64 content from GitHub")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid base64 content from GitHub"})
			return
		}
		if len(decoded) > maxPolicyGitFileBytes {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "policy file exceeds 1 MiB limit")
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy file exceeds 1 MiB limit"})
			return
		}
		content = decoded
		revision = wrapper.SHA
	} else {
		sum := sha256.Sum256(content)
		revision = hex.EncodeToString(sum[:])
	}
	var profile policy.Profile
	if err := yaml.Unmarshal(content, &profile); err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "policy file is not valid YAML/JSON")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy file is not valid YAML/JSON: " + truncateRunes(err.Error(), 160)})
		return
	}
	if !policyVersionValid(profile.Version) {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "policy version is missing or invalid")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy version is required and must contain only [a-z0-9._-]"})
		return
	}
	action := "import"
	if _, gErr := a.store.GetTenantPolicyProfile(r.Context(), tenant, profile.Version); gErr == nil {
		action = "update"
	} else if !errors.Is(gErr, pgx.ErrNoRows) {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "could not load existing policy profile")
		writeError(w, gErr)
		return
	}
	pending, err := a.store.ListTenantPolicyProposals(r.Context(), tenant, profile.Version, "pending")
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "could not list pending policy proposals")
		writeError(w, err)
		return
	}
	if len(pending) >= maxPendingPolicyProposals {
		msg := "pending policy proposal limit reached (50)"
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusConflict, map[string]string{"error": msg})
		return
	}
	profileJSON, err := json.Marshal(profile)
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "could not encode policy profile")
		writeError(w, err)
		return
	}
	shortRev := revision
	if len(shortRev) > 12 {
		shortRev = shortRev[:12]
	}
	note := truncateRunes(fmt.Sprintf("git sync %s %s@%s:%s rev=%s", cfg.Provider, cfg.Repository, cfg.Branch, cfg.Path, shortRev), 256)
	created, err := a.store.CreateTenantPolicyProposal(r.Context(), &store.TenantPolicyProposal{
		TenantID: tenant, Version: profile.Version, Action: action,
		ProfileJSON: string(profileJSON), Note: note, RequestedBy: actor,
	})
	if err != nil {
		a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "could not create policy proposal")
		writeError(w, err)
		return
	}
	syncedAt := time.Now().UTC()
	if err := a.store.RecordTenantPolicyGitSync(r.Context(), tenant, "pending_approval", "", revision, created.ProposalID, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "POLICY_GIT_SYNC",
		Details: fmt.Sprintf("success=true provider=%s repository=%s branch=%s path=%s revision=%s proposal_id=%s tenant=%s",
			cfg.Provider, cfg.Repository, cfg.Branch, cfg.Path, revision, created.ProposalID, tenant),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":   "pending_approval",
		"proposal": policyProposalViewFor(*created),
		"git": map[string]any{
			"provider": cfg.Provider, "base_url": baseURL, "repository": cfg.Repository,
			"branch": cfg.Branch, "path": cfg.Path, "revision": revision, "synced_at": syncedAt,
		},
	})
}
