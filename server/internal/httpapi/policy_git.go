package httpapi

import (
	"bytes"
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
	Provider        string `json:"provider"`
	BaseURL         string `json:"base_url"`
	Repository      string `json:"repository"`
	Branch          string `json:"branch"`
	Path            string `json:"path"`
	Token           string `json:"token"`
	ClearToken      bool   `json:"clear_token"`
	WriteBackStatus bool   `json:"write_back_status"`
	StatusContext   string `json:"status_context"`
}

type policyGitConfigView struct {
	Configured           bool       `json:"configured"`
	TenantID             string     `json:"tenant_id,omitempty"`
	Provider             string     `json:"provider,omitempty"`
	BaseURL              string     `json:"base_url,omitempty"`
	Repository           string     `json:"repository,omitempty"`
	Branch               string     `json:"branch,omitempty"`
	Path                 string     `json:"path,omitempty"`
	TokenConfigured      bool       `json:"token_configured"`
	UpdatedBy            string     `json:"updated_by,omitempty"`
	UpdatedAt            *time.Time `json:"updated_at,omitempty"`
	LastSyncedAt         *time.Time `json:"last_synced_at,omitempty"`
	LastSyncStatus       string     `json:"last_sync_status,omitempty"`
	LastSyncError        string     `json:"last_sync_error,omitempty"`
	LastCommitSHA        string     `json:"last_commit_sha,omitempty"`
	LastProposalID       string     `json:"last_proposal_id,omitempty"`
	WriteBackStatus      bool       `json:"write_back_status"`
	StatusContext        string     `json:"status_context,omitempty"`
	LastWritebackAt      *time.Time `json:"last_writeback_at,omitempty"`
	LastWritebackState   string     `json:"last_writeback_state,omitempty"`
	LastWritebackContext string     `json:"last_writeback_context,omitempty"`
	LastWritebackSHA     string     `json:"last_writeback_sha,omitempty"`
	LastWritebackError   string     `json:"last_writeback_error,omitempty"`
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
		LastProposalID:  c.LastProposalID,
		WriteBackStatus: c.WriteBackStatus, StatusContext: c.StatusContext,
		LastWritebackAt: c.LastWritebackAt, LastWritebackState: c.LastWritebackState,
		LastWritebackContext: c.LastWritebackContext, LastWritebackSHA: c.LastWritebackSHA,
		LastWritebackError: c.LastWritebackError,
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
		req.StatusContext = strings.TrimSpace(req.StatusContext)
		if req.StatusContext == "" {
			req.StatusContext = "janus/policy-sync"
		}
		if len(req.StatusContext) > 100 || strings.ContainsAny(req.StatusContext, "\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status_context must be 1-100 characters without control characters"})
			return
		}
		for i := 0; i < len(req.StatusContext); i++ {
			c := req.StatusContext[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '/' || c == '-' || c == ' ') {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "status_context contains unsupported characters"})
				return
			}
		}
		existing, err := a.store.GetTenantPolicyGitConfig(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		cfg := &store.TenantPolicyGitConfig{
			TenantID: tenant, Provider: req.Provider, BaseURL: baseURL,
			Repository: req.Repository, Branch: req.Branch, Path: req.Path,
			WriteBackStatus: req.WriteBackStatus, StatusContext: req.StatusContext,
			UpdatedBy: actor,
		}
		switch {
		case req.ClearToken:
			cfg.TokenCiphertext = ""
		case req.Token != "":
			encrypted, err := a.encryptTenantField(r.Context(), tenant, req.Token)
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
			Details: fmt.Sprintf("provider=%s repository=%s branch=%s path=%s token_configured=%t write_back_status=%t status_context=%s tenant=%s",
				saved.Provider, saved.Repository, saved.Branch, saved.Path, saved.TokenCiphertext != "",
				saved.WriteBackStatus, saved.StatusContext, tenant),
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

type bufferedResponseWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newBufferedResponseWriter() *bufferedResponseWriter {
	return &bufferedResponseWriter{header: make(http.Header)}
}

func (b *bufferedResponseWriter) Header() http.Header { return b.header }

func (b *bufferedResponseWriter) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *bufferedResponseWriter) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

type policyGitWritebackResult struct {
	Attempted bool   `json:"attempted"`
	Posted    bool   `json:"posted"`
	State     string `json:"state,omitempty"`
	Context   string `json:"context,omitempty"`
	SHA       string `json:"sha,omitempty"`
	Error     string `json:"error,omitempty"`
}

func policyGitHTTPRequest(ctx context.Context, client *http.Client, method, endpoint, provider, token string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "janus-policy-sync")
	if provider == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	} else {
		req.Header.Set("Accept", "application/json")
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("PRIVATE-TOKEN", token)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New("git request failed")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return raw, resp.StatusCode, nil
}

// policyGitWriteback resolves the branch head commit and posts a commit status
// to GitHub or GitLab for the configured policy sync check. It is best-effort
// and never fails the policy sync itself.
func (a *API) policyGitWriteback(ctx context.Context, r *http.Request, tenant string, cfg *store.TenantPolicyGitConfig, token, state, description string) policyGitWritebackResult {
	result := policyGitWritebackResult{Attempted: true, State: state, Context: cfg.StatusContext}
	baseURL, problem := normalizeGitBaseURL(cfg.Provider, cfg.BaseURL)
	if problem != "" {
		result.Error = problem
	} else {
		client := a.policyGitClient
		if client == nil {
			client = netguard.NewSafeClient(10 * time.Second)
		}
		reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		description = truncateRunes(strings.Join(strings.Fields(description), " "), 120)
		var sha string
		if cfg.Provider == "github" {
			raw, status, err := policyGitHTTPRequest(reqCtx, client, http.MethodGet,
				fmt.Sprintf("%s/repos/%s/commits/%s", baseURL, cfg.Repository, escapeGitPath(cfg.Branch)), "github", token, nil)
			if err != nil {
				result.Error = "commit lookup failed"
			} else if status != http.StatusOK {
				result.Error = fmt.Sprintf("commit lookup returned HTTP %d", status)
			} else {
				var out struct {
					SHA string `json:"sha"`
				}
				if json.Unmarshal(raw, &out) == nil {
					sha = strings.TrimSpace(out.SHA)
				}
				if sha == "" {
					result.Error = "commit lookup did not return a SHA"
				}
			}
			if result.Error == "" {
				result.SHA = sha
				payload, _ := json.Marshal(map[string]any{"state": state, "context": cfg.StatusContext, "description": description})
				_, postStatus, postErr := policyGitHTTPRequest(reqCtx, client, http.MethodPost,
					fmt.Sprintf("%s/repos/%s/statuses/%s", baseURL, cfg.Repository, url.PathEscape(sha)), "github", token, payload)
				if postErr != nil {
					result.Error = "status write failed"
				} else if postStatus < 200 || postStatus >= 300 {
					result.Error = fmt.Sprintf("status write returned HTTP %d", postStatus)
				} else {
					result.Posted = true
				}
			}
		} else {
			project := url.PathEscape(cfg.Repository)
			raw, status, err := policyGitHTTPRequest(reqCtx, client, http.MethodGet,
				fmt.Sprintf("%s/api/v4/projects/%s/repository/branches/%s", baseURL, project, url.PathEscape(cfg.Branch)), "gitlab", token, nil)
			if err != nil {
				result.Error = "commit lookup failed"
			} else if status != http.StatusOK {
				result.Error = fmt.Sprintf("commit lookup returned HTTP %d", status)
			} else {
				var out struct {
					Commit struct {
						ID string `json:"id"`
					} `json:"commit"`
				}
				if json.Unmarshal(raw, &out) == nil {
					sha = strings.TrimSpace(out.Commit.ID)
				}
				if sha == "" {
					result.Error = "commit lookup did not return a SHA"
				}
			}
			if result.Error == "" {
				result.SHA = sha
				glState := state
				if glState == "failure" {
					glState = "failed"
				}
				payload, _ := json.Marshal(map[string]any{"state": glState, "name": cfg.StatusContext, "description": description})
				_, postStatus, postErr := policyGitHTTPRequest(reqCtx, client, http.MethodPost,
					fmt.Sprintf("%s/api/v4/projects/%s/statuses/%s", baseURL, project, url.PathEscape(sha)), "gitlab", token, payload)
				if postErr != nil {
					result.Error = "status write failed"
				} else if postStatus < 200 || postStatus >= 300 {
					result.Error = fmt.Sprintf("status write returned HTTP %d", postStatus)
				} else {
					result.Posted = true
				}
			}
		}
	}
	if result.Error != "" {
		result.Error = truncateRunes(result.Error, 256)
	}
	_ = a.store.RecordTenantPolicyGitWriteback(ctx, tenant, state, cfg.StatusContext, result.SHA, result.Error, time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "POLICY_GIT_WRITEBACK",
		Details: fmt.Sprintf("success=%t provider=%s repository=%s state=%s context=%s sha=%s error=%s tenant=%s",
			result.Posted, cfg.Provider, cfg.Repository, state, cfg.StatusContext, result.SHA, result.Error, tenant),
	})
	return result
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
	actualW := w
	capture := newBufferedResponseWriter()
	w = capture
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	var syncCfg *store.TenantPolicyGitConfig
	var syncToken string
	defer func() {
		if syncCfg != nil && syncCfg.WriteBackStatus {
			state := "success"
			if capture.status >= 400 {
				state = "failure"
			}
			var payload map[string]any
			_ = json.Unmarshal(capture.body.Bytes(), &payload)
			description := "Policy sync staged a pending proposal"
			if state == "failure" {
				if msg, ok := payload["error"].(string); ok && strings.TrimSpace(msg) != "" {
					description = msg
				}
			} else if proposal, ok := payload["proposal"].(map[string]any); ok {
				if id, ok := proposal["proposal_id"].(string); ok && id != "" {
					version, _ := proposal["version"].(string)
					description = fmt.Sprintf("Policy proposal %s staged for %s", id, version)
				}
			}
			result := a.policyGitWriteback(r.Context(), r, tenant, syncCfg, syncToken, state, description)
			if payload == nil {
				payload = map[string]any{}
			}
			payload["writeback"] = result
			if encoded, err := json.Marshal(payload); err == nil {
				capture.body.Reset()
				capture.body.Write(encoded)
			}
		}
		for key, values := range capture.header {
			for _, value := range values {
				actualW.Header().Add(key, value)
			}
		}
		if capture.status == 0 {
			capture.status = http.StatusOK
		}
		actualW.WriteHeader(capture.status)
		_, _ = actualW.Write(capture.body.Bytes())
	}()
	cfg, err := a.store.GetTenantPolicyGitConfig(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy git sync is not configured"})
			return
		}
		writeError(w, err)
		return
	}
	syncCfg = cfg
	token := ""
	if cfg.TokenCiphertext != "" {
		plain, dErr := a.decryptTenantField(r.Context(), tenant, cfg.TokenCiphertext)
		if dErr != nil {
			a.recordPolicyGitSyncFailure(r.Context(), r, tenant, "stored access token could not be decrypted")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored git access token could not be decrypted"})
			return
		}
		token = plain
	}
	syncToken = token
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
