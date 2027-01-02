package janusclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/pkg/janusclient"
)

func TestNewBaseURLAndPrefixNormalization(t *testing.T) {
	cases := []struct {
		name      string
		rawBase   string // literal base, or "" to use srv.URL
		suffix    string
		opts      []janusclient.Option
		wantPath  string
		wantError bool
	}{
		{name: "origin", wantPath: "/api/health"},
		{name: "origin trailing slash", suffix: "/", wantPath: "/api/health"},
		{name: "api suffix", suffix: "/api", wantPath: "/api/health"},
		{name: "v1 suffix", suffix: "/api/v1", wantPath: "/api/v1/health"},
		{name: "v1 prefix option", opts: []janusclient.Option{janusclient.WithAPIPrefix("/api/v1")}, wantPath: "/api/v1/health"},
		{name: "explicit prefix overrides suffix", suffix: "/api/v1", opts: []janusclient.Option{janusclient.WithAPIPrefix("api")}, wantPath: "/api/health"},
		{name: "empty", rawBase: " ", wantError: true},
		{name: "no scheme", rawBase: "127.0.0.1:8080", wantError: true},
		{name: "ftp scheme", rawBase: "ftp://127.0.0.1", wantError: true},
		{name: "query", suffix: "?x=1", wantError: true},
		{name: "fragment", suffix: "#frag", wantError: true},
		{name: "empty prefix", opts: []janusclient.Option{janusclient.WithAPIPrefix("/")}, wantError: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.wantPath {
					t.Errorf("request path = %q, want %q", r.URL.Path, tc.wantPath)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
			}))
			defer srv.Close()
			base := tc.rawBase
			if base == "" {
				base = srv.URL + tc.suffix
			}
			c, err := janusclient.New(base, tc.opts...)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error for base %q", base)
				}
				return
			}
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			h, err := c.Health(context.Background())
			if err != nil || h["status"] != "ok" {
				t.Fatalf("Health = %+v err=%v", h, err)
			}
		})
	}
}

func TestLoginStoresTokenAndAuthenticatesRequests(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/auth/login":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["username"] != "alice" || body["password"] != "pw" || body["totp_code"] != "123456" {
				t.Errorf("login body = %v", body)
			}
			if r.Header.Get("Authorization") != "" {
				t.Errorf("login should not require prior bearer token, got %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "jwt-abc", "role": "operator"})
		case "/api/overview":
			if r.Header.Get("Authorization") != "Bearer jwt-abc" {
				t.Errorf("overview auth = %q", r.Header.Get("Authorization"))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"assets": 3, "findings": 9, "critical_findings": 1, "readiness_score": 72})
		case "/api/auth/step-up":
			if r.Header.Get("Authorization") != "Bearer jwt-abc" {
				t.Errorf("step-up auth = %q", r.Header.Get("Authorization"))
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["password"] != "pw" || body["code"] != "654321" {
				t.Errorf("step-up body = %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"step_up_token": "su_xyz", "expires_at": time.Now().Add(time.Minute)})
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := janusclient.New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	lr, err := c.Login(context.Background(), "alice", "pw", "123456")
	if err != nil || lr.Token != "jwt-abc" || lr.Role != "operator" {
		t.Fatalf("Login = %+v err=%v", lr, err)
	}
	if c.Token() != "jwt-abc" {
		t.Fatalf("client token = %q", c.Token())
	}
	ov, err := c.GetOverview(context.Background())
	if err != nil || ov.Assets != 3 || ov.Findings != 9 || ov.ReadinessScore != 72 {
		t.Fatalf("GetOverview = %+v err=%v", ov, err)
	}
	su, err := c.StepUp(context.Background(), "pw", "654321")
	if err != nil || su != "su_xyz" {
		t.Fatalf("StepUp = %q err=%v", su, err)
	}
}

func TestListAssetsPaginationAndFilters(t *testing.T) {
	var lastQuery = map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for k, v := range q {
			lastQuery[k] = v
		}
		if q.Get("search") != "finance" || q.Get("os_name") != "windows" || q.Get("status") != "online" || q.Get("severity") != "3" {
			t.Errorf("unexpected filter query: %v", q)
		}
		w.Header().Set("X-Total-Count", "2")
		if q.Get("cursor") == "" {
			w.Header().Set("X-Next-Cursor", "cursor-page-2")
			_ = json.NewEncoder(w).Encode([]map[string]any{{"host_uuid": "h1", "hostname": "win-fin-1", "os_name": "windows"}})
			return
		}
		_ = json.NewEncoder(w).Encode([]map[string]any{{"host_uuid": "h2", "hostname": "win-fin-2", "os_name": "windows"}})
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL, janusclient.WithToken("tok"))
	page, err := c.ListAssets(context.Background(), janusclient.AssetFilter{Limit: 1, Search: "finance", OSName: "windows", Status: "online", Severity: 3})
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.NextCursor != "cursor-page-2" {
		t.Fatalf("ListAssets = %+v err=%v", page, err)
	}
	if lastQuery["limit"][0] != "1" || lastQuery["offset"][0] != "0" {
		t.Fatalf("limit/offset params = %v", lastQuery)
	}

	// Cursor-based IterAssets collects both pages and stops when no next cursor.
	seen := []string{}
	err = c.IterAssets(context.Background(), janusclient.AssetFilter{Limit: 1, Search: "finance", OSName: "windows", Status: "online", Severity: 3}, func(a janusclient.Asset) error {
		seen = append(seen, a.HostUUID)
		return nil
	})
	if err != nil || fmt.Sprint(seen) != "[h1 h2]" {
		t.Fatalf("IterAssets cursor = %v err=%v", seen, err)
	}
}

func TestIterAssetsOffsetFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		all := []string{"a", "b", "c", "d", "e"}
		w.Header().Set("X-Total-Count", strconv.Itoa(len(all)))
		out := []map[string]string{}
		for i := offset; i < len(all) && i < offset+limit; i++ {
			out = append(out, map[string]string{"host_uuid": all[i]})
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	got := []string{}
	err := c.IterAssets(context.Background(), janusclient.AssetFilter{Limit: 2}, func(a janusclient.Asset) error {
		got = append(got, a.HostUUID)
		return nil
	})
	if err != nil || fmt.Sprint(got) != "[a b c d e]" {
		t.Fatalf("offset IterAssets = %v err=%v", got, err)
	}
	// Early stop via callback error propagates.
	stopErr := errors.New("stop")
	count := 0
	err = c.IterAssets(context.Background(), janusclient.AssetFilter{Limit: 2}, func(a janusclient.Asset) error {
		count++
		return stopErr
	})
	if !errors.Is(err, stopErr) || count != 1 {
		t.Fatalf("callback error = %v count=%d", err, count)
	}
}

func TestIterAssetsNonAdvancingCursorFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Buggy upstream that always emits the same next cursor.
		w.Header().Set("X-Next-Cursor", "stuck")
		_ = json.NewEncoder(w).Encode([]map[string]string{{"host_uuid": "h1"}})
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	err := c.IterAssets(context.Background(), janusclient.AssetFilter{Limit: 1}, func(a janusclient.Asset) error {
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "non-advancing") {
		t.Fatalf("expected non-advancing cursor error, got %v", err)
	}
}

func TestFindingsAndStatusUpdate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/findings":
			q := r.URL.Query()
			if q.Get("status") != "open" || q.Get("severity_gte") != "3" || q.Get("min_confidence") != "0.75" || q.Get("limit") != "50" {
				t.Errorf("findings query = %v", q)
			}
			w.Header().Set("X-Total-Count", "1")
			w.Header().Set("X-Next-Cursor", "fcur")
			_ = json.NewEncoder(w).Encode([]map[string]any{{"finding_id": "f-1", "severity": 4, "algorithm": "RSA", "status": "open"}})
		case "/api/findings/f-1/status":
			if r.Method != http.MethodPut {
				t.Errorf("method = %s", r.Method)
			}
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["status"] != "accepted_risk" {
				t.Errorf("status body = %v", body)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"finding_id": "f-1", "status": body["status"], "updated_by": "op"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	mc := 0.75
	p, err := c.ListFindings(context.Background(), janusclient.FindingFilter{Limit: 50, Status: "open", SeverityGte: 3, MinConfidence: &mc})
	if err != nil || p.Total != 1 || p.NextCursor != "fcur" || p.Items[0].Algorithm != "RSA" {
		t.Fatalf("ListFindings = %+v err=%v", p, err)
	}
	res, err := c.UpdateFindingStatus(context.Background(), "f-1", "accepted_risk")
	if err != nil || res.UpdatedBy != "op" || res.Status != "accepted_risk" {
		t.Fatalf("UpdateFindingStatus = %+v err=%v", res, err)
	}
	if _, err := c.UpdateFindingStatus(context.Background(), "bad/id", "open"); err == nil {
		t.Fatal("identifier containing slash must fail client-side")
	}
}

func TestCaseIdempotencyETagAndPrecondition(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/cases":
			if r.Header.Get("Idempotency-Key") != "case-key-1" {
				t.Errorf("missing Idempotency-Key")
			}
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"case_id": "c1", "title": "TLS 1.0", "status": "new", "priority": "high", "queue": "triage", "etag": `"v1"`})
		case r.Method == http.MethodGet && r.URL.Path == "/api/cases":
			if r.URL.Query().Get("status") != "new" || r.URL.Query().Get("overdue") != "true" {
				t.Errorf("case filter query = %v", r.URL.Query())
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{{"case_id": "c1", "status": "new"}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/cases/c1":
			if r.Header.Get("If-None-Match") == `"v1"` {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", `"v2"`)
			_ = json.NewEncoder(w).Encode(map[string]any{"case_id": "c1", "title": "TLS 1.0", "status": "triaged", "priority": "high", "queue": "triage", "etag": `"v2"`})
		case r.Method == http.MethodPut && r.URL.Path == "/api/cases/c1":
			if r.Header.Get("If-Match") == `"stale"` {
				w.Header().Set("ETag", `"v2"`)
				w.WriteHeader(http.StatusPreconditionFailed)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "case precondition failed: If-Match does not match current ETag", "code": "precondition_failed"})
				return
			}
			w.Header().Set("ETag", `"v3"`)
			_ = json.NewEncoder(w).Encode(map[string]any{"case_id": "c1", "title": "TLS 1.0", "status": "in_progress", "priority": "high", "queue": "triage"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	ctx := context.Background()

	created, err := c.CreateCase(ctx, janusclient.CaseInput{Title: "TLS 1.0", Priority: "high", Queue: "triage"}, "case-key-1")
	if err != nil || created.ETag != `"v1"` {
		t.Fatalf("CreateCase = %+v err=%v", created, err)
	}
	overdue := true
	list, err := c.ListCases(ctx, janusclient.CaseFilter{Status: "new", Overdue: &overdue})
	if err != nil || len(list) != 1 {
		t.Fatalf("ListCases = %+v err=%v", list, err)
	}
	got, notMod, err := c.GetCase(ctx, "c1", `"v1"`)
	if err != nil || !notMod || got != nil {
		t.Fatalf("GetCase 304 = %+v notMod=%v err=%v", got, notMod, err)
	}
	got, notMod, err = c.GetCase(ctx, "c1", `"old"`)
	if err != nil || notMod || got.ETag != `"v2"` {
		t.Fatalf("GetCase 200 = %+v notMod=%v err=%v", got, notMod, err)
	}
	in := got.Input()
	in.Status = "in_progress"
	if _, err := c.UpdateCase(ctx, "c1", in, `"stale"`); err == nil || !janusclient.IsStatus(err, http.StatusPreconditionFailed) {
		t.Fatalf("expected 412 error, got %v", err)
	} else {
		var apiErr *janusclient.Error
		if !errors.As(err, &apiErr) || apiErr.Code != "precondition_failed" {
			t.Fatalf("412 error detail = %+v", apiErr)
		}
	}
	updated, err := c.UpdateCase(ctx, "c1", in, `"v2"`)
	if err != nil || updated.ETag != `"v3"` || updated.Status != "in_progress" {
		t.Fatalf("UpdateCase 200 = %+v err=%v", updated, err)
	}
}

func TestEnqueueMigrationApprovalHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/migrations/enqueue" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["dry_run"] == false {
			if r.Header.Get("X-Janus-Step-Up") != "su_tok" {
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "step-up token required", "code": "step_up_required"})
				return
			}
			w.Header().Set("X-Janus-Approval-Status", "pending")
		} else {
			w.Header().Set("X-Janus-Approval-Status", "not_required")
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(map[string]any{"command_id": "cmd-123", "host_uuid": "h1", "target_service": "nginx", "dry_run": body["dry_run"]})
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	ctx := context.Background()

	dry, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{HostUUID: "h1", TargetService: "nginx", DryRun: true}, "")
	if err != nil || dry.CommandID != "cmd-123" || dry.ApprovalStatus != "not_required" {
		t.Fatalf("dry enqueue = %+v err=%v", dry, err)
	}
	if _, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{HostUUID: "h1", TargetService: "nginx", DryRun: false}, ""); err == nil || !janusclient.IsStatus(err, http.StatusForbidden) {
		t.Fatalf("expected 403 without step-up token, got %v", err)
	} else {
		var apiErr *janusclient.Error
		errors.As(err, &apiErr)
		if apiErr.Code != "step_up_required" {
			t.Fatalf("step-up error code = %q", apiErr.Code)
		}
	}
	held, err := c.EnqueueMigration(ctx, janusclient.MigrationEnqueueRequest{HostUUID: "h1", TargetService: "nginx", DryRun: false}, "su_tok")
	if err != nil || held.ApprovalStatus != "pending" {
		t.Fatalf("held enqueue = %+v err=%v", held, err)
	}
}

func TestRetriesAndErrorParsing(t *testing.T) {
	var attempts atomic.Int32
	var findingAttempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		switch r.URL.Path {
		case "/api/findings/f-retry/status":
			if findingAttempts.Add(1) == 1 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"try later"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"finding_id": "f-retry", "status": "open"})
		case "/api/overview":
			if n < 3 {
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"try later"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"assets": 1})
		case "/api/cases":
			// POST without Idempotency-Key must not retry 503.
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("plain 503 text\n"))
		case "/api/auth/login":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("invalid username or password\n"))
		case "/api/forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("forbidden: admin role required\n"))
		}
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL)
	ctx := context.Background()

	ov, err := c.GetOverview(ctx)
	if err != nil || ov.Assets != 1 || attempts.Load() != 3 {
		t.Fatalf("GET retry = %+v attempts=%d err=%v", ov, attempts.Load(), err)
	}
	updatedFinding, err := c.UpdateFindingStatus(ctx, "f-retry", "open")
	if err != nil || updatedFinding.FindingID != "f-retry" || updatedFinding.Status != "open" || findingAttempts.Load() != 2 {
		t.Fatalf("idempotent finding status retry = %+v attempts=%d err=%v", updatedFinding, findingAttempts.Load(), err)
	}
	before := attempts.Load()
	_, err = c.CreateCase(ctx, janusclient.CaseInput{Title: "x"}, "")
	if err == nil || !janusclient.IsStatus(err, http.StatusServiceUnavailable) || attempts.Load() != before+1 {
		t.Fatalf("non-idempotent POST should not retry 503: attempts delta=%d err=%v", attempts.Load()-before, err)
	}
	var apiErr *janusclient.Error
	errors.As(err, &apiErr)
	if apiErr.Message != "plain 503 text" {
		t.Fatalf("plain text error message = %q", apiErr.Message)
	}

	// With an Idempotency-Key, 503 is safe to retry.
	before = attempts.Load()
	_, err = c.CreateCase(ctx, janusclient.CaseInput{Title: "x"}, "idem-key")
	if err == nil || attempts.Load() <= before+1 {
		t.Fatalf("POST with Idempotency-Key should retry 503: attempts delta=%d err=%v", attempts.Load()-before, err)
	}

	_, err = c.Login(ctx, "bad", "bad", "")
	if err == nil || !janusclient.IsStatus(err, http.StatusUnauthorized) || apiErrMsg(err) != "invalid username or password" {
		t.Fatalf("login error = %v", err)
	}
	// Context cancellation aborts retry sleep promptly.
	ctxCancel, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.GetOverview(ctxCancel)
	if err == nil {
		t.Fatal("expected error on canceled context")
	}
}

func apiErrMsg(err error) string {
	var e *janusclient.Error
	if errors.As(err, &e) {
		return e.Message
	}
	return ""
}

func TestTransportErrorAndCancellationDuringBackoff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	c, _ := janusclient.New(srv.URL, janusclient.WithMaxRetries(3))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.GetOverview(ctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context deadline during backoff, got %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("retry sleep did not respect context deadline")
	}

	// Unreachable server returns *Error with StatusCode == 0.
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()
	c2, _ := janusclient.New(closedURL, janusclient.WithMaxRetries(0))
	_, err = c2.Health(context.Background())
	if err == nil {
		t.Fatal("expected transport error")
	}
	var apiErr *janusclient.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 0 {
		t.Fatalf("transport error type = %T %v", err, err)
	}
}

func ExampleClient() {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/auth/login":
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "jwt-example", "role": "operator"})
		case "/api/overview":
			_ = json.NewEncoder(w).Encode(map[string]int{"assets": 2, "findings": 7})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	ctx := context.Background()
	client, err := janusclient.New(srv.URL)
	if err != nil {
		fmt.Println("config error:", err)
		return
	}
	if _, err := client.Login(ctx, "operator", "password", ""); err != nil {
		fmt.Println("login error:", err)
		return
	}
	ov, err := client.GetOverview(ctx)
	if err != nil {
		fmt.Println("overview error:", err)
		return
	}
	fmt.Printf("assets=%d findings=%d\n", ov.Assets, ov.Findings)
	// Output:
	// assets=2 findings=7
}
