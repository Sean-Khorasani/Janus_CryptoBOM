package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/janus-cbom/janus/server/internal/config"
)

func gitIntegrationTestAPI(st *policyGitMockStore) *API {
	return &API{
		store:   st,
		revoked: newRevocationCache(),
		cfg:     config.Config{CommandSigningKey: []byte("git-integration-signing-key-0123")},
	}
}

func saveGitIntegrationConfig(t *testing.T, api *API, tenant, provider, baseURL, repository, token, statusContext string) {
	t.Helper()
	payload := map[string]any{
		"provider": provider, "base_url": baseURL, "repository": repository,
		"branch": "main", "path": "policies/security.yaml",
	}
	if token != "" {
		payload["token"] = token
	}
	if statusContext != "" {
		payload["status_context"] = statusContext
	}
	body, _ := json.Marshal(payload)
	rec := httptest.NewRecorder()
	api.adminPolicyGit(rec, iamCtxRequest(http.MethodPut, "/api/admin/policy-git", string(body), "root", "admin", tenant))
	if rec.Code != http.StatusOK {
		t.Fatalf("save git integration config = %d %s", rec.Code, rec.Body.String())
	}
}

func gitIntegrationRequestJSON(t *testing.T, v any) string {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	return string(body)
}

func latestGitAuditDetails(st *policyGitMockStore, action string) string {
	if len(st.audit) == 0 {
		return ""
	}
	last := st.audit[len(st.audit)-1]
	if last.Action != action {
		return ""
	}
	return last.Details
}

func TestGitPRCommentAndCommitStatusGitHub(t *testing.T) {
	st := newPolicyGitMockStore()
	api := gitIntegrationTestAPI(st)
	token := strings.Join([]string{"gh", "integration", "token", "123"}, "-")
	commentBody := "## Janus CryptoBOM PR crypto review\n\n- `GIT-TLS-WEAK-PROTOCOL` at `git:acme/policies#conf/nginx.conf:2` — `TLSv1.0`"
	var mu sync.Mutex
	commentPosts := []string{}
	type statusPost struct{ State, Context, Description string }
	statusPosts := []statusPost{}
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-GitHub-Api-Version") != "2022-11-28" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/policies/issues/42/comments":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			commentPosts = append(commentPosts, body["body"])
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":987,"html_url":"https://github.example/acme/policies/pull/42#issuecomment-987"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/policies/statuses/abcdef1234567":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			statusPosts = append(statusPosts, statusPost{State: body["state"], Context: body["context"], Description: body["description"]})
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":55,"state":"success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	api.policyGitClient = gh.Client()
	saveGitIntegrationConfig(t, api, "tenant-a", "github", gh.URL, "acme/policies", token, "janus/pr-review")

	// Post a PR review comment.
	rec := httptest.NewRecorder()
	reqBody := gitIntegrationRequestJSON(t, map[string]any{
		"change_id": "42", "body": commentBody, "repository": "ACME/policies",
	})
	api.gitPRComment(rec, iamCtxRequest(http.MethodPost, "/api/git/pr-comment", reqBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("PR comment = %d %s", rec.Code, rec.Body.String())
	}
	var commentResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &commentResp); err != nil {
		t.Fatal(err)
	}
	if commentResp["status"] != "posted" || commentResp["dry_run"] != false || commentResp["provider"] != "github" ||
		commentResp["repository"] != "acme/policies" || commentResp["change_id"] != float64(42) ||
		commentResp["comment_id"] != "987" ||
		commentResp["comment_url"] != "https://github.example/acme/policies/pull/42#issuecomment-987" ||
		commentResp["http_status"] != float64(201) ||
		commentResp["target_url"] != gh.URL+"/repos/acme/policies/issues/42/comments" {
		t.Fatalf("PR comment response = %+v", commentResp)
	}
	if strings.Contains(rec.Body.String(), commentBody) || strings.Contains(rec.Body.String(), token) {
		t.Fatalf("PR comment response leaked content/token: %s", rec.Body.String())
	}
	mu.Lock()
	if len(commentPosts) != 1 || commentPosts[0] != commentBody {
		t.Fatalf("posted comments = %+v", commentPosts)
	}
	mu.Unlock()
	details := latestGitAuditDetails(st, "GIT_PR_COMMENT")
	if !strings.Contains(details, "success=true posted=true dry_run=false provider=github repository=acme/policies change_id=42 comment_id=987 http_status=201") ||
		!strings.Contains(details, "tenant=tenant-a") || strings.Contains(details, commentBody) || strings.Contains(details, token) {
		t.Fatalf("PR comment audit = %q", details)
	}

	// Dry-run validates and reports target URL without calling the provider.
	rec = httptest.NewRecorder()
	dryBody := gitIntegrationRequestJSON(t, map[string]any{"change_id": 43, "body": commentBody, "dry_run": true})
	api.gitPRComment(rec, iamCtxRequest(http.MethodPost, "/api/git/pr-comment", dryBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run PR comment = %d %s", rec.Code, rec.Body.String())
	}
	var dryResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if dryResp["status"] != "dry_run" || dryResp["dry_run"] != true ||
		dryResp["target_url"] != gh.URL+"/repos/acme/policies/issues/43/comments" ||
		dryResp["body_chars"] != float64(len([]rune(commentBody))) {
		t.Fatalf("dry-run PR comment response = %+v", dryResp)
	}
	mu.Lock()
	if len(commentPosts) != 1 {
		t.Fatalf("dry-run called provider: %+v", commentPosts)
	}
	mu.Unlock()
	details = latestGitAuditDetails(st, "GIT_PR_COMMENT")
	if !strings.Contains(details, "success=true posted=false dry_run=true provider=github repository=acme/policies change_id=43") {
		t.Fatalf("dry-run audit = %q", details)
	}

	// Post a commit status with explicit context/description (description whitespace normalized).
	rec = httptest.NewRecorder()
	statusBody := gitIntegrationRequestJSON(t, map[string]any{
		"commit_sha": "abcdef1234567", "state": "success", "context": "ci/janus-pr",
		"description": "No  crypto\n findings",
	})
	api.gitCommitStatus(rec, iamCtxRequest(http.MethodPost, "/api/git/commit-status", statusBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("commit status = %d %s", rec.Code, rec.Body.String())
	}
	var statusResp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp["status"] != "posted" || statusResp["provider"] != "github" ||
		statusResp["commit_sha"] != "abcdef1234567" || statusResp["state"] != "success" ||
		statusResp["context"] != "ci/janus-pr" || statusResp["description"] != "No crypto findings" ||
		statusResp["http_status"] != float64(201) ||
		statusResp["target_url"] != gh.URL+"/repos/acme/policies/statuses/abcdef1234567" {
		t.Fatalf("commit status response = %+v", statusResp)
	}
	details = latestGitAuditDetails(st, "GIT_COMMIT_STATUS")
	if !strings.Contains(details, "success=true posted=true dry_run=false provider=github repository=acme/policies commit_sha=abcdef1234567 state=success context=ci/janus-pr http_status=201") ||
		!strings.Contains(details, "tenant=tenant-a") {
		t.Fatalf("commit status audit = %q", details)
	}

	// Default context/description come from config/state.
	rec = httptest.NewRecorder()
	pendingBody := gitIntegrationRequestJSON(t, map[string]any{"commit_sha": "abcdef1234567", "state": "pending"})
	api.gitCommitStatus(rec, iamCtxRequest(http.MethodPost, "/api/git/commit-status", pendingBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("pending status = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp["context"] != "janus/pr-review" || statusResp["state"] != "pending" ||
		statusResp["description"] != "Janus CryptoBOM: pending" {
		t.Fatalf("pending status response = %+v", statusResp)
	}
	mu.Lock()
	if len(statusPosts) != 2 || statusPosts[0] != (statusPost{State: "success", Context: "ci/janus-pr", Description: "No crypto findings"}) ||
		statusPosts[1] != (statusPost{State: "pending", Context: "janus/pr-review", Description: "Janus CryptoBOM: pending"}) {
		t.Fatalf("posted statuses = %+v", statusPosts)
	}
	mu.Unlock()

	// Dry-run commit status does not call provider.
	rec = httptest.NewRecorder()
	dryStatus := gitIntegrationRequestJSON(t, map[string]any{"commit_sha": "fedcba7654321", "state": "failure", "dry_run": true})
	api.gitCommitStatus(rec, iamCtxRequest(http.MethodPost, "/api/git/commit-status", dryStatus, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run status = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &statusResp); err != nil {
		t.Fatal(err)
	}
	if statusResp["status"] != "dry_run" || statusResp["dry_run"] != true || statusResp["state"] != "failure" ||
		statusResp["target_url"] != gh.URL+"/repos/acme/policies/statuses/fedcba7654321" {
		t.Fatalf("dry-run status response = %+v", statusResp)
	}
	mu.Lock()
	if len(statusPosts) != 2 {
		t.Fatalf("dry-run status called provider: %+v", statusPosts)
	}
	mu.Unlock()
}

func TestGitPRCommentAndCommitStatusGitLab(t *testing.T) {
	st := newPolicyGitMockStore()
	api := gitIntegrationTestAPI(st)
	token := strings.Join([]string{"gl", "integration", "token", "123"}, "-")
	var mu sync.Mutex
	gotCommentPath, gotCommentToken, gotCommentBody := "", "", ""
	gotCommentAuth := false
	type statusPost struct{ State, Name, Description string }
	statusPosts := []statusPost{}
	gl := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PRIVATE-TOKEN") != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fpolicies/merge_requests/7/notes":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			gotCommentPath = r.URL.EscapedPath()
			gotCommentToken = r.Header.Get("PRIVATE-TOKEN")
			gotCommentAuth = true
			gotCommentBody = body["body"]
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":321}`))
		case r.Method == http.MethodPost && r.URL.EscapedPath() == "/api/v4/projects/acme%2Fpolicies/statuses/abcdef1234567":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			statusPosts = append(statusPosts, statusPost{State: body["state"], Name: body["name"], Description: body["description"]})
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer gl.Close()
	api.policyGitClient = gl.Client()
	saveGitIntegrationConfig(t, api, "tenant-a", "gitlab", gl.URL, "acme/policies", token, "gitlab/janus")

	commentBody := "Janus review: 1 finding"
	rec := httptest.NewRecorder()
	api.gitPRComment(rec, iamCtxRequest(http.MethodPost, "/api/git/pr-comment",
		gitIntegrationRequestJSON(t, map[string]any{"change_id": 7, "body": commentBody}), "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("gitlab comment = %d %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["provider"] != "gitlab" || resp["comment_id"] != "321" || resp["comment_url"] != "" ||
		resp["target_url"] != gl.URL+"/api/v4/projects/acme%2Fpolicies/merge_requests/7/notes" {
		t.Fatalf("gitlab comment response = %+v", resp)
	}
	mu.Lock()
	if !gotCommentAuth || gotCommentPath != "/api/v4/projects/acme%2Fpolicies/merge_requests/7/notes" ||
		gotCommentToken != token || gotCommentBody != commentBody {
		t.Fatalf("gitlab comment request path=%q token=%q body=%q", gotCommentPath, gotCommentToken, gotCommentBody)
	}
	mu.Unlock()
	details := latestGitAuditDetails(st, "GIT_PR_COMMENT")
	if !strings.Contains(details, "success=true posted=true dry_run=false provider=gitlab repository=acme/policies change_id=7 comment_id=321 http_status=201") {
		t.Fatalf("gitlab comment audit = %q", details)
	}

	rec = httptest.NewRecorder()
	api.gitCommitStatus(rec, iamCtxRequest(http.MethodPost, "/api/git/commit-status",
		gitIntegrationRequestJSON(t, map[string]any{
			"commit_sha": "abcdef1234567", "state": "failure", "context": "ci/gl", "description": "Findings present",
		}), "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("gitlab status = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["provider"] != "gitlab" || resp["state"] != "failure" || resp["context"] != "ci/gl" ||
		resp["description"] != "Findings present" ||
		resp["target_url"] != gl.URL+"/api/v4/projects/acme%2Fpolicies/statuses/abcdef1234567" {
		t.Fatalf("gitlab status response = %+v", resp)
	}
	mu.Lock()
	if len(statusPosts) != 1 || statusPosts[0] != (statusPost{State: "failed", Name: "ci/gl", Description: "Findings present"}) {
		t.Fatalf("gitlab status payload = %+v", statusPosts)
	}
	mu.Unlock()

	// GitLab error state also maps to failed.
	rec = httptest.NewRecorder()
	api.gitCommitStatus(rec, iamCtxRequest(http.MethodPost, "/api/git/commit-status",
		gitIntegrationRequestJSON(t, map[string]any{"commit_sha": "abcdef1234567", "state": "error", "context": "ci/gl"}),
		"op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("gitlab error state = %d %s", rec.Code, rec.Body.String())
	}
	mu.Lock()
	if len(statusPosts) != 2 || statusPosts[1].State != "failed" || statusPosts[1].Description != "Janus CryptoBOM: error" {
		t.Fatalf("gitlab error state payload = %+v", statusPosts)
	}
	mu.Unlock()
}

func TestGitIntegrationValidationAndFailureHandling(t *testing.T) {
	st := newPolicyGitMockStore()
	api := gitIntegrationTestAPI(st)
	token := strings.Join([]string{"gh", "failure", "token", "123"}, "-")
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/acme/policies/issues/404/comments":
			http.NotFound(w, r)
		case "/repos/acme/policies/statuses/deadbeef404":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer gh.Close()
	api.policyGitClient = gh.Client()
	saveGitIntegrationConfig(t, api, "tenant-a", "github", gh.URL, "acme/policies", token, "")

	commentHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.gitPRComment))
	statusHandler := RequireRole([]string{"operator", "admin"})(http.HandlerFunc(api.gitCommitStatus))
	do := func(handler http.Handler, path, body, role, tenant string) *httptest.ResponseRecorder {
		req := iamCtxRequest(http.MethodPost, path, body, "op-a", role, tenant)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	if w := httptest.NewRecorder(); true {
		api.gitPRComment(w, iamCtxRequest(http.MethodGet, "/api/git/pr-comment", "", "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET pr-comment = %d", w.Code)
		}
	}
	if w := httptest.NewRecorder(); true {
		api.gitCommitStatus(w, iamCtxRequest(http.MethodGet, "/api/git/commit-status", "", "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET commit-status = %d", w.Code)
		}
	}
	if w := do(commentHandler, "/api/git/pr-comment", `{"change_id":42,"body":"x"}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer pr-comment = %d", w.Code)
	}
	if w := do(statusHandler, "/api/git/commit-status", `{"commit_sha":"abcdef1234567","state":"success"}`, "viewer", "tenant-a"); w.Code != http.StatusForbidden {
		t.Fatalf("viewer commit-status = %d", w.Code)
	}
	validComment := `{"change_id":42,"body":"Looks good"}`
	validStatus := `{"commit_sha":"abcdef1234567","state":"success"}`
	for _, tc := range []struct {
		name string
		path string
		body string
		code int
		msg  string
	}{
		{"bad json", "/api/git/pr-comment", `{bad`, 400, "invalid JSON body"},
		{"unknown field", "/api/git/pr-comment", `{"change_id":42,"body":"x","extra":1}`, 400, "invalid JSON body"},
		{"missing change id", "/api/git/pr-comment", `{"body":"x"}`, 400, "change_id is required"},
		{"zero change id", "/api/git/pr-comment", `{"change_id":0,"body":"x"}`, 400, "change_id must be a positive integer"},
		{"negative change id", "/api/git/pr-comment", `{"change_id":-1,"body":"x"}`, 400, "change_id must be a positive integer"},
		{"string change id", "/api/git/pr-comment", `{"change_id":"abc","body":"x"}`, 400, "change_id must be a positive integer"},
		{"float change id", "/api/git/pr-comment", `{"change_id":1.5,"body":"x"}`, 400, "change_id must be a positive integer"},
		{"huge change id", "/api/git/pr-comment", `{"change_id":2000000001,"body":"x"}`, 400, "change_id must be a positive integer"},
		{"missing body", "/api/git/pr-comment", `{"change_id":42}`, 400, "body is required"},
		{"blank body", "/api/git/pr-comment", `{"change_id":42,"body":"  \n\t "}`, 400, "body is required"},
		{"long body", "/api/git/pr-comment", gitIntegrationRequestJSON(t, map[string]any{"change_id": 42, "body": strings.Repeat("a", 60001)}), 400, "at most 60000"},
		{"control body", "/api/git/pr-comment", "{\"change_id\":42,\"body\":\"bad\\u0001body\"}", 400, "control characters"},
		{"bad repository", "/api/git/pr-comment", `{"change_id":42,"body":"x","repository":"bad repo"}`, 400, "repository must be owner/repo"},
		{"mismatched repository", "/api/git/pr-comment", `{"change_id":42,"body":"x","repository":"other/repo"}`, 400, "repository must match configured git repository"},
		{"bad commit sha", "/api/git/commit-status", `{"commit_sha":"xyz","state":"success"}`, 400, "commit_sha must be a 7-64 character hex"},
		{"short commit sha", "/api/git/commit-status", `{"commit_sha":"abc123","state":"success"}`, 400, "commit_sha must be a 7-64 character hex"},
		{"long commit sha", "/api/git/commit-status", fmt.Sprintf(`{"commit_sha":"%s","state":"success"}`, strings.Repeat("a", 65)), 400, "commit_sha must be a 7-64 character hex"},
		{"bad state", "/api/git/commit-status", `{"commit_sha":"abcdef1234567","state":"running"}`, 400, "state must be success, failure, pending or error"},
		{"bad context", "/api/git/commit-status", `{"commit_sha":"abcdef1234567","state":"success","context":"bad context!"}`, 400, "context must be 1-100 characters"},
		{"long context", "/api/git/commit-status", gitIntegrationRequestJSON(t, map[string]any{"commit_sha": "abcdef1234567", "state": "success", "context": strings.Repeat("a", 101)}), 400, "context must be 1-100 characters"},
		{"dotdot context", "/api/git/commit-status", `{"commit_sha":"abcdef1234567","state":"success","context":"ci/../x"}`, 400, "context must be 1-100 characters"},
		{"long description", "/api/git/commit-status", gitIntegrationRequestJSON(t, map[string]any{"commit_sha": "abcdef1234567", "state": "success", "description": strings.Repeat("d", 141)}), 400, "description must be at most 140 characters"},
		{"control description", "/api/git/commit-status", "{\"commit_sha\":\"abcdef1234567\",\"state\":\"success\",\"description\":\"bad\\u0001desc\"}", 400, "description must not contain control characters"},
		{"unknown status field", "/api/git/commit-status", `{"commit_sha":"abcdef1234567","state":"success","extra":true}`, 400, "invalid JSON body"},
	} {
		handler := commentHandler
		if strings.Contains(tc.path, "commit-status") {
			handler = statusHandler
		}
		w := do(handler, tc.path, tc.body, "operator", "tenant-a")
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.msg) {
			t.Fatalf("%s = %d %s, want %d containing %q", tc.name, w.Code, w.Body.String(), tc.code, tc.msg)
		}
	}

	// Unconfigured tenant and missing token.
	if w := do(commentHandler, "/api/git/pr-comment", validComment, "operator", "tenant-b"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "git integration is not configured") {
		t.Fatalf("unconfigured comment = %d %s", w.Code, w.Body.String())
	}
	if w := do(statusHandler, "/api/git/commit-status", validStatus, "operator", "tenant-b"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "git integration is not configured") {
		t.Fatalf("unconfigured status = %d %s", w.Code, w.Body.String())
	}
	saveGitIntegrationConfig(t, api, "tenant-c", "github", gh.URL, "acme/policies", "", "")
	if w := do(commentHandler, "/api/git/pr-comment", validComment, "operator", "tenant-c"); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "token is not configured") {
		t.Fatalf("missing token comment = %d %s", w.Code, w.Body.String())
	}

	// Provider failure responses and audit status.
	if w := do(commentHandler, "/api/git/pr-comment", `{"change_id":404,"body":"x"}`, "operator", "tenant-a"); w.Code != http.StatusBadGateway ||
		!strings.Contains(w.Body.String(), "git provider returned HTTP 404") {
		t.Fatalf("provider 404 comment = %d %s", w.Code, w.Body.String())
	}
	details := latestGitAuditDetails(st, "GIT_PR_COMMENT")
	if !strings.Contains(details, "success=false posted=false dry_run=false provider=github repository=acme/policies change_id=404") ||
		!strings.Contains(details, "http_status=404 error=git provider returned HTTP 404") {
		t.Fatalf("failed comment audit = %q", details)
	}
	if w := do(statusHandler, "/api/git/commit-status", `{"commit_sha":"deadbeef404","state":"success"}`, "operator", "tenant-a"); w.Code != http.StatusBadGateway ||
		!strings.Contains(w.Body.String(), "git provider returned HTTP 500") {
		t.Fatalf("provider 500 status = %d %s", w.Code, w.Body.String())
	}
	details = latestGitAuditDetails(st, "GIT_COMMIT_STATUS")
	if !strings.Contains(details, "success=false posted=false dry_run=false provider=github repository=acme/policies commit_sha=deadbeef404") ||
		!strings.Contains(details, "http_status=500 error=git provider returned HTTP 500") {
		t.Fatalf("failed status audit = %q", details)
	}
	for _, entry := range st.audit {
		if strings.Contains(entry.Details, token) {
			t.Fatalf("audit leaked git token: %+v", entry)
		}
	}

	// Undecryptable stored token fails closed.
	st.configs["tenant-a"].TokenCiphertext = "v2:missing-key:AAAA"
	if w := do(commentHandler, "/api/git/pr-comment", validComment, "operator", "tenant-a"); w.Code != http.StatusInternalServerError ||
		!strings.Contains(w.Body.String(), "stored git access token could not be decrypted") {
		t.Fatalf("decrypt failure = %d %s", w.Code, w.Body.String())
	}
}
