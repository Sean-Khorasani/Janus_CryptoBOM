package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	gitIntegrationMaxBodyBytes  = 256 << 10
	gitIntegrationMaxCommentLen = 60000
	gitIntegrationMaxDescLen    = 140
)

var (
	gitIntegrationCommitSHARe = regexp.MustCompile(`^[0-9a-fA-F]{7,64}$`)
	gitIntegrationStatusRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. /-]{0,99}$`)
	gitIntegrationStates      = map[string]bool{"success": true, "failure": true, "pending": true, "error": true}
)

type gitIntegrationTarget struct {
	cfg     *store.TenantPolicyGitConfig
	token   string
	baseURL string
}

type gitIntegrationSetupError struct {
	status  int
	message string
}

func (a *API) gitIntegrationSetup(ctx context.Context, tenant string) (*gitIntegrationTarget, *gitIntegrationSetupError, error) {
	cfg, err := a.store.GetTenantPolicyGitConfig(ctx, tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, &gitIntegrationSetupError{
				status:  http.StatusBadRequest,
				message: "git integration is not configured; configure provider/repository/token via /api/admin/policy-git",
			}, nil
		}
		return nil, nil, err
	}
	if cfg.Provider != "github" && cfg.Provider != "gitlab" {
		return nil, &gitIntegrationSetupError{status: http.StatusBadRequest, message: "git integration provider is invalid"}, nil
	}
	if !validGitRepository(cfg.Repository) {
		return nil, &gitIntegrationSetupError{status: http.StatusBadRequest, message: "git integration repository is invalid"}, nil
	}
	if strings.TrimSpace(cfg.TokenCiphertext) == "" {
		return nil, &gitIntegrationSetupError{status: http.StatusBadRequest, message: "git integration token is not configured"}, nil
	}
	token, err := a.decryptTenantField(ctx, tenant, cfg.TokenCiphertext)
	if err != nil {
		return nil, &gitIntegrationSetupError{status: http.StatusInternalServerError, message: "stored git access token could not be decrypted"}, nil
	}
	baseURL, problem := normalizeGitBaseURL(cfg.Provider, cfg.BaseURL)
	if problem != "" {
		return nil, &gitIntegrationSetupError{status: http.StatusBadRequest, message: problem}, nil
	}
	return &gitIntegrationTarget{cfg: cfg, token: token, baseURL: baseURL}, nil, nil
}

func gitIntegrationHTTPRequest(ctx context.Context, client *http.Client, method, endpoint, provider, token string, body []byte) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "janus-git-integration")
	if provider == "github" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
	} else {
		req.Header.Set("Accept", "application/json")
		if token != "" {
			req.Header.Set("PRIVATE-TOKEN", token)
		}
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, errors.New("git request failed")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	return raw, resp.StatusCode, nil
}

func (a *API) gitIntegrationClient() *http.Client {
	if a.policyGitClient != nil {
		return a.policyGitClient
	}
	return netguard.NewSafeClient(10 * time.Second)
}

func gitIntegrationAuditError(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	value = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value)
	return truncateRunes(value, 200)
}

func validateGitCommentBody(body string) error {
	if strings.TrimSpace(body) == "" {
		return errors.New("body is required")
	}
	if utf8.RuneCountInString(body) > gitIntegrationMaxCommentLen {
		return fmt.Errorf("body must be at most %d characters", gitIntegrationMaxCommentLen)
	}
	for _, r := range body {
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return errors.New("body must not contain control characters")
		}
	}
	return nil
}

func parseGitChangeID(raw json.RawMessage) (int, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return 0, errors.New("change_id is required")
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			return 0, errors.New("change_id must be a positive integer")
		}
		text = strings.TrimSpace(value)
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > 2_000_000_000 {
		return 0, errors.New("change_id must be a positive integer")
	}
	return n, nil
}

func parseGitCommentID(raw json.RawMessage) string {
	text := strings.TrimSpace(string(raw))
	if text == "" || text == "null" {
		return ""
	}
	if strings.HasPrefix(text, `"`) {
		var value string
		if json.Unmarshal(raw, &value) == nil {
			return strings.TrimSpace(value)
		}
		return ""
	}
	if _, err := strconv.ParseInt(text, 10, 64); err == nil {
		return text
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil && f == float64(int64(f)) {
		return strconv.FormatInt(int64(f), 10)
	}
	return ""
}

func gitPRCommentTargetURL(provider, baseURL, repository string, changeID int) string {
	if provider == "github" {
		return fmt.Sprintf("%s/repos/%s/issues/%d/comments", baseURL, repository, changeID)
	}
	return fmt.Sprintf("%s/api/v4/projects/%s/merge_requests/%d/notes", baseURL, url.PathEscape(repository), changeID)
}

func gitCommitStatusTargetURL(provider, baseURL, repository, sha string) string {
	if provider == "github" {
		return fmt.Sprintf("%s/repos/%s/statuses/%s", baseURL, repository, url.PathEscape(sha))
	}
	return fmt.Sprintf("%s/api/v4/projects/%s/statuses/%s", baseURL, url.PathEscape(repository), url.PathEscape(sha))
}

func validateGitStatusContext(value string) bool {
	value = strings.TrimSpace(value)
	return value != "" && value != "." && value != ".." && !strings.Contains(value, "..") && gitIntegrationStatusRE.MatchString(value)
}

func normalizeGitStatusDescription(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	for _, r := range value {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7f {
			return "", errors.New("description must not contain control characters")
		}
	}
	value = strings.Join(strings.Fields(value), " ")
	if utf8.RuneCountInString(value) > gitIntegrationMaxDescLen {
		return "", fmt.Errorf("description must be at most %d characters", gitIntegrationMaxDescLen)
	}
	return value, nil
}

func decodeGitIntegrationJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, gitIntegrationMaxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			writeError(w, err)
			return false
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return false
	}
	return true
}

// gitPRComment handles POST /api/git/pr-comment: post a markdown review
// comment to a GitHub PR or GitLab MR using the tenant's configured Git
// integration credentials (provider/base_url/repository/token from
// /api/admin/policy-git).
func (a *API) gitPRComment(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	var req struct {
		ChangeID   json.RawMessage `json:"change_id"`
		Body       string          `json:"body"`
		Repository string          `json:"repository"`
		DryRun     bool            `json:"dry_run"`
	}
	if !decodeGitIntegrationJSON(w, r, &req) {
		return
	}
	changeID, err := parseGitChangeID(req.ChangeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateGitCommentBody(req.Body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	req.Repository = strings.TrimSpace(req.Repository)
	if req.Repository != "" && !validGitRepository(req.Repository) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "repository must be owner/repo using letters, digits, dot, underscore or hyphen"})
		return
	}
	target, setupErr, err := a.gitIntegrationSetup(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if setupErr != nil {
		writeJSON(w, setupErr.status, map[string]string{"error": setupErr.message})
		return
	}
	cfg := target.cfg
	if req.Repository != "" && !strings.EqualFold(req.Repository, cfg.Repository) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "repository must match configured git repository"})
		return
	}
	targetURL := gitPRCommentTargetURL(cfg.Provider, target.baseURL, cfg.Repository, changeID)
	if req.DryRun {
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_PR_COMMENT",
			Details: fmt.Sprintf("success=true posted=false dry_run=true provider=%s repository=%s change_id=%d comment_id= http_status=0 error= tenant=%s",
				cfg.Provider, cfg.Repository, changeID, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "dry_run", "dry_run": true, "provider": cfg.Provider,
			"repository": cfg.Repository, "change_id": changeID,
			"target_url": targetURL, "body_chars": utf8.RuneCountInString(req.Body),
		})
		return
	}
	payload, _ := json.Marshal(map[string]string{"body": req.Body})
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	raw, httpStatus, err := gitIntegrationHTTPRequest(ctx, a.gitIntegrationClient(), http.MethodPost, targetURL, cfg.Provider, target.token, payload)
	if err != nil {
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_PR_COMMENT",
			Details: fmt.Sprintf("success=false posted=false dry_run=false provider=%s repository=%s change_id=%d comment_id= http_status=0 error=%s tenant=%s",
				cfg.Provider, cfg.Repository, changeID, gitIntegrationAuditError("git provider request failed"), tenant),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "git provider request failed"})
		return
	}
	if httpStatus < 200 || httpStatus >= 300 {
		msg := fmt.Sprintf("git provider returned HTTP %d", httpStatus)
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_PR_COMMENT",
			Details: fmt.Sprintf("success=false posted=false dry_run=false provider=%s repository=%s change_id=%d comment_id= http_status=%d error=%s tenant=%s",
				cfg.Provider, cfg.Repository, changeID, httpStatus, gitIntegrationAuditError(msg), tenant),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	commentID, commentURL := "", ""
	var out struct {
		ID      json.RawMessage `json:"id"`
		HTMLURL string          `json:"html_url"`
		WebURL  string          `json:"web_url"`
		URL     string          `json:"url"`
	}
	if json.Unmarshal(raw, &out) == nil {
		commentID = parseGitCommentID(out.ID)
		commentURL = strings.TrimSpace(out.HTMLURL)
		if commentURL == "" {
			commentURL = strings.TrimSpace(out.WebURL)
		}
		if commentURL == "" {
			commentURL = strings.TrimSpace(out.URL)
		}
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "GIT_PR_COMMENT",
		Details: fmt.Sprintf("success=true posted=true dry_run=false provider=%s repository=%s change_id=%d comment_id=%s http_status=%d error= tenant=%s",
			cfg.Provider, cfg.Repository, changeID, commentID, httpStatus, tenant),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "posted", "dry_run": false, "provider": cfg.Provider,
		"repository": cfg.Repository, "change_id": changeID,
		"comment_id": commentID, "comment_url": commentURL,
		"http_status": httpStatus, "target_url": targetURL,
	})
}

// gitCommitStatus handles POST /api/git/commit-status: post a GitHub commit
// status or GitLab commit status for a commit SHA using the tenant's configured
// Git integration credentials.
func (a *API) gitCommitStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	var req struct {
		CommitSHA   string `json:"commit_sha"`
		State       string `json:"state"`
		Context     string `json:"context"`
		Description string `json:"description"`
		DryRun      bool   `json:"dry_run"`
	}
	if !decodeGitIntegrationJSON(w, r, &req) {
		return
	}
	commitSHA := strings.TrimSpace(req.CommitSHA)
	if !gitIntegrationCommitSHARe.MatchString(commitSHA) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "commit_sha must be a 7-64 character hex commit SHA"})
		return
	}
	state := strings.ToLower(strings.TrimSpace(req.State))
	if !gitIntegrationStates[state] {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state must be success, failure, pending or error"})
		return
	}
	req.Context = strings.TrimSpace(req.Context)
	if req.Context != "" && !validateGitStatusContext(req.Context) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "context must be 1-100 characters using letters, digits, space, dot, underscore, slash or hyphen without '..'"})
		return
	}
	description, err := normalizeGitStatusDescription(req.Description)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	target, setupErr, err := a.gitIntegrationSetup(r.Context(), tenant)
	if err != nil {
		writeError(w, err)
		return
	}
	if setupErr != nil {
		writeJSON(w, setupErr.status, map[string]string{"error": setupErr.message})
		return
	}
	cfg := target.cfg
	contextName := req.Context
	if contextName == "" {
		contextName = strings.TrimSpace(cfg.StatusContext)
		if contextName == "" {
			contextName = "janus/policy-sync"
		}
	}
	if !validateGitStatusContext(contextName) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "context must be 1-100 characters using letters, digits, space, dot, underscore, slash or hyphen without '..'"})
		return
	}
	if description == "" {
		description = "Janus CryptoBOM: " + state
	}
	targetURL := gitCommitStatusTargetURL(cfg.Provider, target.baseURL, cfg.Repository, commitSHA)
	if req.DryRun {
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_COMMIT_STATUS",
			Details: fmt.Sprintf("success=true posted=false dry_run=true provider=%s repository=%s commit_sha=%s state=%s context=%s http_status=0 error= tenant=%s",
				cfg.Provider, cfg.Repository, commitSHA, state, contextName, tenant),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "dry_run", "dry_run": true, "provider": cfg.Provider,
			"repository": cfg.Repository, "commit_sha": commitSHA, "state": state,
			"context": contextName, "description": description, "target_url": targetURL,
		})
		return
	}
	var payload map[string]string
	if cfg.Provider == "github" {
		payload = map[string]string{"state": state, "context": contextName, "description": description}
	} else {
		glState := state
		if glState == "failure" || glState == "error" {
			glState = "failed"
		}
		payload = map[string]string{"state": glState, "name": contextName, "description": description}
	}
	raw, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	_, httpStatus, err := gitIntegrationHTTPRequest(ctx, a.gitIntegrationClient(), http.MethodPost, targetURL, cfg.Provider, target.token, raw)
	if err != nil {
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_COMMIT_STATUS",
			Details: fmt.Sprintf("success=false posted=false dry_run=false provider=%s repository=%s commit_sha=%s state=%s context=%s http_status=0 error=%s tenant=%s",
				cfg.Provider, cfg.Repository, commitSHA, state, contextName, gitIntegrationAuditError("git provider request failed"), tenant),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "git provider request failed"})
		return
	}
	if httpStatus < 200 || httpStatus >= 300 {
		msg := fmt.Sprintf("git provider returned HTTP %d", httpStatus)
		a.insertAudit(r, &store.AuditLog{
			Username: auditActor(r), Action: "GIT_COMMIT_STATUS",
			Details: fmt.Sprintf("success=false posted=false dry_run=false provider=%s repository=%s commit_sha=%s state=%s context=%s http_status=%d error=%s tenant=%s",
				cfg.Provider, cfg.Repository, commitSHA, state, contextName, httpStatus, gitIntegrationAuditError(msg), tenant),
		})
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: auditActor(r), Action: "GIT_COMMIT_STATUS",
		Details: fmt.Sprintf("success=true posted=true dry_run=false provider=%s repository=%s commit_sha=%s state=%s context=%s http_status=%d error= tenant=%s",
			cfg.Provider, cfg.Repository, commitSHA, state, contextName, httpStatus, tenant),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status": "posted", "dry_run": false, "provider": cfg.Provider,
		"repository": cfg.Repository, "commit_sha": commitSHA, "state": state,
		"context": contextName, "description": description,
		"http_status": httpStatus, "target_url": targetURL,
	})
}
