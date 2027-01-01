package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/version"
)

// apiVersionMiddleware accepts the optional /api/v1 prefix as an alias for
// canonical /api routes and stamps X-Janus-API-Version on API responses.
// Rewriting happens before auth, RBAC and tenant guards so permissions and
// public-route rules apply identically to both prefixes.
func apiVersionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api" && !strings.HasPrefix(r.URL.Path, "/api/") &&
			r.URL.Path != "/api/v1" && !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("X-Janus-API-Version", version.APIVersion)
		if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") {
			canonical := "/api" + strings.TrimPrefix(r.URL.Path, "/api/v1")
			clone := r.Clone(r.Context())
			u := *r.URL
			u.Path = canonical
			u.RawPath = ""
			clone.URL = &u
			clone.RequestURI = canonical
			if r.URL.RawQuery != "" {
				clone.RequestURI += "?" + r.URL.RawQuery
			}
			w.Header().Set("Link", "<"+canonical+">; rel=\"canonical\"")
			r = clone
		}
		next.ServeHTTP(w, r)
	})
}

func validIdempotencyKey(key string) bool {
	if len(key) < 1 || len(key) > 128 {
		return false
	}
	for i := 0; i < len(key); i++ {
		if key[i] < 0x21 || key[i] > 0x7e {
			return false
		}
	}
	return true
}

func sha256HexBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

type bufferedAPIResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedAPIResponse) Header() http.Header {
	if b.header == nil {
		b.header = http.Header{}
	}
	return b.header
}

func (b *bufferedAPIResponse) WriteHeader(status int) {
	if b.status == 0 {
		b.status = status
	}
}

func (b *bufferedAPIResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}

func (b *bufferedAPIResponse) flushTo(w http.ResponseWriter) {
	dst := w.Header()
	for k, values := range b.header {
		if strings.EqualFold(k, "Content-Length") {
			continue
		}
		dst[k] = append([]string(nil), values...)
	}
	status := b.status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	if status != http.StatusNoContent && status != http.StatusNotModified {
		_, _ = w.Write(b.body.Bytes())
	}
}

// idempotencyMiddleware implements durable Idempotency-Key handling for
// mutating API calls. It runs inside ScopeEnforce so current auth, tenant status
// and RBAC checks always execute before a cached response is replayed. Only
// non-5xx JSON responses are retained; 5xx responses and stream responses
// release the reservation so clients can retry. Credential endpoints under
// /api/auth/ are excluded so JWTs are never cached in the database.
func (a *API) idempotencyMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a.store == nil || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions ||
			!(r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")) ||
			r.URL.Path == "/api/auth" || strings.HasPrefix(r.URL.Path, "/api/auth/") ||
			r.URL.Path == "/api/ws" || strings.HasPrefix(r.URL.Path, "/api/ws/") {
			next.ServeHTTP(w, r)
			return
		}
		rawKey := r.Header.Get("Idempotency-Key")
		if rawKey == "" {
			next.ServeHTTP(w, r)
			return
		}
		if !validIdempotencyKey(rawKey) {
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "Idempotency-Key must be 1-128 visible ASCII characters without spaces",
				"code":  "invalid_idempotency_key",
			})
			return
		}
		var bodyBytes []byte
		if r.Body != nil {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unable to read request body"})
				return
			}
			bodyBytes = data
			_ = r.Body.Close()
		}
		r.Body = io.NopCloser(bytes.NewReader(bodyBytes))
		keyHash := sha256HexBytes([]byte(rawKey))
		reqHash := sha256HexBytes(bodyBytes)
		tenant := TenantFromContext(r.Context())
		if tenant == "" {
			tenant = "default"
		}
		rec, state, err := a.store.BeginIdempotencyKey(r.Context(), tenant, keyHash, r.Method, r.URL.Path, reqHash, time.Now().UTC(), store.DefaultIdempotencyTTL)
		if err != nil {
			writeError(w, err)
			return
		}
		switch state {
		case store.IdempotencyReplay:
			if rec.ContentType != "" {
				w.Header().Set("Content-Type", rec.ContentType)
			}
			w.Header().Set("Idempotent-Replay", "true")
			w.Header().Set("Content-Length", strconv.Itoa(len(rec.ResponseBody)))
			w.WriteHeader(rec.StatusCode)
			if len(rec.ResponseBody) > 0 {
				_, _ = w.Write(rec.ResponseBody)
			}
			return
		case store.IdempotencyInProgress:
			w.Header().Set("Retry-After", "1")
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusConflict, map[string]string{
				"error": "a request with this Idempotency-Key is already in progress",
				"code":  "idempotency_request_in_progress",
			})
			return
		case store.IdempotencyConflict:
			w.Header().Set("Cache-Control", "no-store")
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
				"error": "Idempotency-Key was already used for a different request",
				"code":  "idempotency_key_reused",
			})
			return
		}

		buf := &bufferedAPIResponse{}
		defer func() {
			if recovered := recover(); recovered != nil {
				cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = a.store.ReleaseIdempotencyKey(cleanCtx, tenant, keyHash)
				cancel()
				panic(recovered)
			}
		}()
		next.ServeHTTP(buf, r)
		status := buf.status
		if status == 0 {
			status = http.StatusOK
		}
		contentType := buf.Header().Get("Content-Type")
		if status >= 500 || strings.HasPrefix(strings.ToLower(contentType), "text/event-stream") {
			if err := a.store.ReleaseIdempotencyKey(r.Context(), tenant, keyHash); err != nil {
				slog.Warn("idempotency key release failed", "error", err)
			}
		} else if err := a.store.CompleteIdempotencyKey(r.Context(), tenant, keyHash, status, buf.body.Bytes(), contentType); err != nil {
			slog.Warn("idempotency key completion failed", "error", err)
			_ = a.store.ReleaseIdempotencyKey(r.Context(), tenant, keyHash)
		}
		buf.flushTo(w)
	})
}

// ---- SOC case ETag / If-Match helpers --------------------------------------

func computeSOCCaseETag(c *store.SOCCase) string {
	payload := struct {
		CaseID     string   `json:"case_id"`
		Status     string   `json:"status"`
		Title      string   `json:"title"`
		Summary    string   `json:"summary"`
		Priority   string   `json:"priority"`
		Queue      string   `json:"queue"`
		Assignee   string   `json:"assignee"`
		DueAt      string   `json:"due_at"`
		FindingIDs []string `json:"finding_ids"`
		Decision   string   `json:"decision"`
		UpdatedBy  string   `json:"updated_by"`
		UpdatedAt  string   `json:"updated_at"`
	}{
		CaseID: c.CaseID, Status: c.Status, Title: c.Title, Summary: c.Summary,
		Priority: c.Priority, Queue: c.Queue, Assignee: c.Assignee,
		FindingIDs: c.FindingIDs, Decision: c.ApprovalDecision + ":" + c.ApprovalBy,
		UpdatedBy: c.UpdatedBy, UpdatedAt: c.UpdatedAt.UTC().Format(time.RFC3339Nano),
	}
	if c.DueAt != nil {
		payload.DueAt = c.DueAt.UTC().Format(time.RFC3339Nano)
	}
	raw, _ := json.Marshal(payload)
	return `"` + sha256HexBytes(raw) + `"`
}

func normalizeETagValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "W/") {
		raw = strings.TrimSpace(strings.TrimPrefix(raw, "W/"))
	}
	return strings.Trim(raw, `"`)
}

func etagListMatches(headerValue, currentETag string) bool {
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return false
	}
	if headerValue == "*" {
		return true
	}
	want := normalizeETagValue(currentETag)
	for _, part := range strings.Split(headerValue, ",") {
		part = strings.TrimSpace(part)
		if part == "*" || normalizeETagValue(part) == want {
			return true
		}
	}
	return false
}

// ifMatchAllowsMutation returns true when If-Match is absent, "*" or matches
// currentETag; returns false when the client supplied a non-matching condition.
func ifMatchAllowsMutation(headerValue, currentETag string) (present bool, allowed bool) {
	headerValue = strings.TrimSpace(headerValue)
	if headerValue == "" {
		return false, true
	}
	return true, etagListMatches(headerValue, currentETag)
}
