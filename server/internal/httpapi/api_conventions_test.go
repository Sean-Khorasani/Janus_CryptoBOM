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

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/ws"
)

type idempotencyTestStore struct {
	*socCaseMockStore
	mu       sync.Mutex
	idem     map[string]*store.IdempotencyRecord
	purgeN   int
	forceInP bool
}

func newIdempotencyTestStore() *idempotencyTestStore {
	return &idempotencyTestStore{
		socCaseMockStore: newSOCCaseMockStore(),
		idem:             map[string]*store.IdempotencyRecord{},
	}
}

func (m *idempotencyTestStore) BeginIdempotencyKey(_ context.Context, tenantID, keyHash, method, path, requestHash string, now time.Time, _ time.Duration) (*store.IdempotencyRecord, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.forceInP {
		m.forceInP = false
		return &store.IdempotencyRecord{TenantID: tenantID, KeyHash: keyHash, Completed: false}, store.IdempotencyInProgress, nil
	}
	if existing, ok := m.idem[tenantID+"|"+keyHash]; ok {
		if existing.Method != method || existing.Path != path || existing.RequestHash != requestHash {
			return existing, store.IdempotencyConflict, nil
		}
		if existing.Completed {
			copied := *existing
			return &copied, store.IdempotencyReplay, nil
		}
		return existing, store.IdempotencyInProgress, nil
	}
	rec := &store.IdempotencyRecord{
		TenantID: tenantID, KeyHash: keyHash, Method: method, Path: path, RequestHash: requestHash,
		CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	m.idem[tenantID+"|"+keyHash] = rec
	copied := *rec
	return &copied, store.IdempotencyStarted, nil
}

func (m *idempotencyTestStore) CompleteIdempotencyKey(_ context.Context, tenantID, keyHash string, statusCode int, responseBody []byte, contentType string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, ok := m.idem[tenantID+"|"+keyHash]; ok {
		rec.StatusCode = statusCode
		rec.ResponseBody = append([]byte(nil), responseBody...)
		rec.ContentType = contentType
		rec.Completed = true
	}
	return nil
}

func (m *idempotencyTestStore) ReleaseIdempotencyKey(_ context.Context, tenantID, keyHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.idem, tenantID+"|"+keyHash)
	return nil
}

func (m *idempotencyTestStore) GetLocalUser(_ context.Context, _ string) (*store.LocalUser, error) {
	return nil, pgx.ErrNoRows
}

func (m *idempotencyTestStore) GetCredentialOverride(_ context.Context, _ string) ([]byte, time.Time, bool, error) {
	return nil, time.Time{}, false, nil
}

func (m *idempotencyTestStore) GetPermissionGroup(_ context.Context, tenantID, groupID string) (*store.PermissionGroup, error) {
	return nil, pgx.ErrNoRows
}

func (m *idempotencyTestStore) casesCount(tenant string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.cases[tenant])
}

func TestAPIVersionAliasAndETagWorkflowThroughStack(t *testing.T) {
	st := newIdempotencyTestStore()
	secret := []byte("api-conventions-secret-0123456789")
	h, _ := New(st, nil, nil, secret, false, ws.New(), config.Config{})

	opToken, err := GenerateToken("operator-a", "operator", "tenant-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	viewerCasesToken, err := GenerateTokenScopedWithDepartment("viewer-a", "viewer", "tenant-a", "pg-cases", "",
		[]string{"cases:read"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	viewerCasesWriteToken, err := GenerateTokenScopedWithDepartment("editor-a", "operator", "tenant-a", "pg-cases", "",
		[]string{"cases:read", "cases:write"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body, token string, headers map[string]string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Version headers and /api/v1 prefix routing with canonical Link header.
	w := do(http.MethodGet, "/api/v1/health", "", "", nil)
	if w.Code != http.StatusOK || w.Header().Get("X-Janus-API-Version") != "1" ||
		!strings.Contains(w.Header().Get("Link"), "</api/health>; rel=\"canonical\"") {
		t.Fatalf("GET /api/v1/health = %d hdrs=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	w = do(http.MethodGet, "/api/health", "", "", nil)
	if w.Code != http.StatusOK || w.Header().Get("X-Janus-API-Version") != "1" || w.Header().Get("Link") != "" {
		t.Fatalf("GET /api/health version headers = %d %v", w.Code, w.Header())
	}
	// RBAC mapping works identically under /api/v1.
	w = do(http.MethodGet, "/api/v1/cases", "", viewerCasesToken, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("scoped cases:read on /api/v1/cases = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/v1/findings", "", viewerCasesToken, nil)
	if w.Code != http.StatusForbidden {
		t.Fatalf("scoped cases:read on /api/v1/findings = %d, want 403", w.Code)
	}

	// Create two cases via /api/v1 and canonical /api, check ETag header and field.
	w = do(http.MethodPost, "/api/v1/cases", `{"title":"First","status":"new","priority":"high","queue":"triage"}`, opToken, nil)
	if w.Code != http.StatusCreated || w.Header().Get("ETag") == "" {
		t.Fatalf("POST /api/v1/cases = %d hdr=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var created store.SOCCase
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	etag1 := w.Header().Get("ETag")
	if created.ETag != etag1 || etag1 == "" || !strings.HasPrefix(etag1, `"`) || !strings.HasSuffix(etag1, `"`) {
		t.Fatalf("created ETag = header %q json %q", etag1, created.ETag)
	}
	if w = do(http.MethodPost, "/api/cases", `{"title":"Second","status":"new","priority":"low","queue":"triage"}`, opToken, nil); w.Code != http.StatusCreated {
		t.Fatalf("second create = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/v1/cases", "", opToken, nil)
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "2" {
		t.Fatalf("GET /api/v1/cases = %d %s", w.Code, w.Body.String())
	}
	var list []store.SOCCase
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ETag == "" || list[1].ETag == "" {
		t.Fatalf("list etags = %+v", list)
	}

	// Conditional GET: If-None-Match returns 304 with empty body and ETag.
	w = do(http.MethodGet, "/api/v1/cases/"+created.CaseID, "", opToken, map[string]string{"If-None-Match": etag1})
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 || w.Header().Get("ETag") != etag1 {
		t.Fatalf("If-None-Match matching = %d etag=%q body=%q", w.Code, w.Header().Get("ETag"), w.Body.String())
	}
	w = do(http.MethodGet, "/api/cases/"+created.CaseID, "", opToken, map[string]string{"If-None-Match": "W/" + etag1})
	if w.Code != http.StatusNotModified {
		t.Fatalf("If-None-Match weak matching = %d %s", w.Code, w.Body.String())
	}
	w = do(http.MethodGet, "/api/cases/"+created.CaseID, "", opToken, map[string]string{"If-None-Match": `"stale"`})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "First") {
		t.Fatalf("If-None-Match stale = %d %s", w.Code, w.Body.String())
	}

	// PUT with stale If-Match returns 412 and does not mutate.
	staleBody := `{"title":"Stale write","status":"in_progress","priority":"high","queue":"triage"}`
	w = do(http.MethodPut, "/api/v1/cases/"+created.CaseID, staleBody, opToken, map[string]string{"If-Match": `"bogus-etag"`})
	if w.Code != http.StatusPreconditionFailed || !strings.Contains(w.Body.String(), "precondition_failed") {
		t.Fatalf("PUT stale If-Match = %d %s", w.Code, w.Body.String())
	}
	storedAfterStale, _ := st.GetSOCCase(context.Background(), "tenant-a", created.CaseID)
	if storedAfterStale.Title != "First" {
		t.Fatalf("stale write mutated case: %+v", storedAfterStale)
	}
	// PUT with matching If-Match succeeds and produces a fresh ETag.
	w = do(http.MethodPut, "/api/v1/cases/"+created.CaseID, staleBody, opToken, map[string]string{"If-Match": etag1})
	if w.Code != http.StatusOK {
		t.Fatalf("PUT matching If-Match = %d %s", w.Code, w.Body.String())
	}
	etag2 := w.Header().Get("ETag")
	if etag2 == "" || etag2 == etag1 {
		t.Fatalf("PUT did not rotate ETag: old=%q new=%q", etag1, etag2)
	}
	// Replaying old ETag now fails 412; If-Match: * succeeds.
	w = do(http.MethodPut, "/api/cases/"+created.CaseID, staleBody, opToken, map[string]string{"If-Match": etag1})
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT old ETag after update = %d, want 412", w.Code)
	}
	w = do(http.MethodPut, "/api/cases/"+created.CaseID, staleBody, opToken, map[string]string{"If-Match": "*"})
	if w.Code != http.StatusOK {
		t.Fatalf("PUT If-Match * = %d %s", w.Code, w.Body.String())
	}
	// GET for current ETag, then DELETE with mismatched If-Match (412) and matching (200).
	w = do(http.MethodGet, "/api/cases/"+created.CaseID, "", opToken, nil)
	etagCurrent := w.Header().Get("ETag")
	w = do(http.MethodDelete, "/api/cases/"+created.CaseID, "", opToken, map[string]string{"If-Match": etag1})
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("DELETE stale If-Match = %d, want 412", w.Code)
	}
	w = do(http.MethodDelete, "/api/cases/"+created.CaseID, "", opToken, map[string]string{"If-Match": etagCurrent})
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE matching If-Match = %d %s", w.Code, w.Body.String())
	}

	// Permission-group scoped write works on /api/v1 too.
	w = do(http.MethodPut, "/api/v1/cases/"+created.CaseID, staleBody, viewerCasesWriteToken, nil)
	// created was deleted above -> 404 proves it passed ScopeEnforce and reached the handler.
	if w.Code != http.StatusNotFound {
		t.Fatalf("scoped writer PUT deleted case via /api/v1 = %d %s, want 404", w.Code, w.Body.String())
	}
}

func TestIdempotencyReplayConflictsErrorsAndRBCGuardThroughStack(t *testing.T) {
	st := newIdempotencyTestStore()
	secret := []byte("idempotency-stack-secret-0123456789ab")
	h, _ := New(st, nil, nil, secret, false, ws.New(), config.Config{})
	opToken, err := GenerateToken("operator-a", "operator", "tenant-a", secret)
	if err != nil {
		t.Fatal(err)
	}
	otherTenantToken, err := GenerateToken("operator-b", "operator", "tenant-b", secret)
	if err != nil {
		t.Fatal(err)
	}
	viewerCasesWriteToken, err := GenerateTokenScopedWithDepartment("editor-a", "operator", "tenant-a", "pg-cases", "",
		[]string{"cases:read", "cases:write"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	readOnlyToken, err := GenerateTokenScopedWithDepartment("reader-a", "viewer", "tenant-a", "pg-cases", "",
		[]string{"cases:read"}, secret)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path, body, token, key string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	body := `{"title":"Idempotent case","status":"new","priority":"medium","queue":"triage"}`

	w1 := do(http.MethodPost, "/api/v1/cases", body, opToken, "create-key-1")
	if w1.Code != http.StatusCreated || w1.Header().Get("Idempotent-Replay") != "" {
		t.Fatalf("first create = %d replay=%q body=%s", w1.Code, w1.Header().Get("Idempotent-Replay"), w1.Body.String())
	}
	// Replay via canonical /api path (same canonical request path after /api/v1 rewrite).
	w2 := do(http.MethodPost, "/api/cases", body, opToken, "create-key-1")
	if w2.Code != http.StatusCreated || w2.Header().Get("Idempotent-Replay") != "true" ||
		w2.Body.String() != w1.Body.String() || st.casesCount("tenant-a") != 1 {
		t.Fatalf("replayed create = %d replay=%q count=%d body=%s", w2.Code, w2.Header().Get("Idempotent-Replay"), st.casesCount("tenant-a"), w2.Body.String())
	}

	// Same key with a different body -> 422, no execution.
	w3 := do(http.MethodPost, "/api/cases", strings.Replace(body, "Idempotent case", "Changed", 1), opToken, "create-key-1")
	if w3.Code != http.StatusUnprocessableEntity || !strings.Contains(w3.Body.String(), "idempotency_key_reused") || st.casesCount("tenant-a") != 1 {
		t.Fatalf("reused key conflict = %d count=%d body=%s", w3.Code, st.casesCount("tenant-a"), w3.Body.String())
	}
	// Same key different path -> 422.
	w4 := do(http.MethodPut, "/api/cases/missing", body, opToken, "create-key-1")
	if w4.Code != http.StatusUnprocessableEntity || !strings.Contains(w4.Body.String(), "idempotency_key_reused") {
		t.Fatalf("reused key path conflict = %d %s", w4.Code, w4.Body.String())
	}
	// Same key different tenant is isolated and executes normally.
	w5 := do(http.MethodPost, "/api/cases", body, otherTenantToken, "create-key-1")
	if w5.Code != http.StatusCreated || st.casesCount("tenant-b") != 1 {
		t.Fatalf("cross-tenant key isolation = %d body=%s", w5.Code, w5.Body.String())
	}

	// Invalid Idempotency-Key values are rejected with 400.
	for _, key := range []string{"has space", "tab\tkey", strings.Repeat("k", 129)} {
		w := do(http.MethodPost, "/api/cases", body, opToken, key)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_idempotency_key") {
			t.Fatalf("invalid key %q = %d %s", key, w.Code, w.Body.String())
		}
	}

	// Simulated in-flight reservation -> 409 with Retry-After.
	st.forceInP = true
	wInFlight := do(http.MethodPost, "/api/cases", body, opToken, "inflight-key")
	if wInFlight.Code != http.StatusConflict || wInFlight.Header().Get("Retry-After") != "1" ||
		!strings.Contains(wInFlight.Body.String(), "idempotency_request_in_progress") {
		t.Fatalf("in-progress = %d hdr=%v body=%s", wInFlight.Code, wInFlight.Header(), wInFlight.Body.String())
	}

	// Current RBAC always runs before replay: a read-only scoped session with the
	// same key/body gets 403, never the cached 201 response.
	wDenied := do(http.MethodPost, "/api/cases", body, readOnlyToken, "create-key-1")
	if wDenied.Code != http.StatusForbidden {
		t.Fatalf("read-only replay attempt = %d %s, want 403", wDenied.Code, wDenied.Body.String())
	}
	// Authorized scoped session without prior key still executes once.
	wScoped := do(http.MethodPost, "/api/cases", body, viewerCasesWriteToken, "scoped-create-key")
	if wScoped.Code != http.StatusCreated || st.casesCount("tenant-a") != 2 {
		t.Fatalf("scoped idempotent create = %d count=%d %s", wScoped.Code, st.casesCount("tenant-a"), wScoped.Body.String())
	}

	// Credential endpoints are excluded from idempotency caching.
	wAuth := do(http.MethodPost, "/api/auth/login", `{"username":"nobody","password":"wrong-password"}`, "", "auth-key")
	wAuth2 := do(http.MethodPost, "/api/auth/login", `{"username":"nobody","password":"wrong-password"}`, "", "auth-key")
	if wAuth.Code != http.StatusUnauthorized || wAuth2.Code != http.StatusUnauthorized || wAuth2.Header().Get("Idempotent-Replay") != "" {
		t.Fatalf("auth endpoint must not replay idempotency cache: %d/%d headers=%v", wAuth.Code, wAuth2.Code, wAuth2.Header())
	}
}

func TestIdempotencyReleasesOn5xxAndStreamResponses(t *testing.T) {
	st := newIdempotencyTestStore()
	api := &API{store: st}
	attempts := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/api/flaky", func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "temporary"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "attempt": attempts})
	})
	mux.HandleFunc("/api/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: hello\n\n"))
	})
	h := api.idempotencyMiddleware(mux)
	send := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"x":1}`))
		req.Header.Set("Idempotency-Key", "flaky-key")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := send("/api/flaky"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("first flaky call = %d", w.Code)
	}
	if w := send("/api/flaky"); w.Code != http.StatusOK || w.Header().Get("Idempotent-Replay") != "" {
		t.Fatalf("retry after 503 = %d replay=%q", w.Code, w.Header().Get("Idempotent-Replay"))
	}
	if w := send("/api/flaky"); w.Code != http.StatusOK || w.Header().Get("Idempotent-Replay") != "true" || attempts != 2 {
		t.Fatalf("cached retry after success = %d replay=%q attempts=%d", w.Code, w.Header().Get("Idempotent-Replay"), attempts)
	}
	// Stream responses are released rather than cached (send uses flaky-key used above -> conflict with /api/stream).
	wStream := send("/api/stream")
	if wStream.Code != http.StatusUnprocessableEntity {
		t.Fatalf("different path with used key = %d, want 422", wStream.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/stream", nil)
	req.Header.Set("Idempotency-Key", "stream-key")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, req)
	req2 := httptest.NewRequest(http.MethodPost, "/api/stream", nil)
	req2.Header.Set("Idempotency-Key", "stream-key")
	w2 := httptest.NewRecorder()
	h.ServeHTTP(w2, req2)
	if w1.Header().Get("Idempotent-Replay") != "" || w2.Header().Get("Idempotent-Replay") != "" {
		t.Fatalf("stream response must not be cached: %v / %v", w1.Header(), w2.Header())
	}
}
