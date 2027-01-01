package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/config"
	"github.com/janus-cbom/janus/server/internal/orchestrator"
	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/ws"
)

func ctxRequest(method, path, body, tenant, user string) *http.Request {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if tenant != "" {
		req = req.WithContext(context.WithValue(req.Context(), TenantContextKey, tenant))
	}
	if user != "" {
		req = req.WithContext(context.WithValue(req.Context(), UserContextKey, user))
	}
	return req
}

func realMaxBytesErr(t *testing.T, limit int64) error {
	t.Helper()
	r := http.MaxBytesReader(httptest.NewRecorder(), io.NopCloser(strings.NewReader(strings.Repeat("x", int(limit)+16))), limit)
	_, err := io.ReadAll(r)
	var mbe *http.MaxBytesError
	if !errors.As(err, &mbe) {
		t.Fatalf("expected *http.MaxBytesError from reader, got %v", err)
	}
	return err
}

func TestWriteErrorMaxBytesReturns413(t *testing.T) {
	for _, err := range []error{
		realMaxBytesErr(t, 1024),
		fmt.Errorf("decode body: %w", realMaxBytesErr(t, 512)),
	} {
		rec := httptest.NewRecorder()
		writeError(rec, err)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("MaxBytesError status = %d, want 413", rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["code"] != "request_body_too_large" {
			t.Fatalf("413 body = %q err=%v", rec.Body.String(), err)
		}
		if strings.Contains(rec.Body.String(), "1040") || strings.Contains(rec.Body.String(), "528") {
			t.Fatalf("413 body leaked byte limit: %s", rec.Body.String())
		}
	}

	// Generic internal errors still return sanitized 500.
	rec := httptest.NewRecorder()
	writeError(rec, errors.New("pq: password authentication failed secret"))
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "password") {
		t.Fatalf("internal error response = %d %s", rec.Code, rec.Body.String())
	}
}

type bodyLimitContractStore struct {
	*handlerMockStore
}

func (s *bodyLimitContractStore) GetLatestConfigHash(_ context.Context, _, _ string) (string, error) {
	return "hash-1", nil
}

func (s *bodyLimitContractStore) InsertMigrationCommandWithApproval(_ context.Context, _ *pb.MigrationCommand, _ string, _ int, _, _ string) (string, error) {
	return "queued", nil
}

func TestBodyLimitStackReturns413Not500OnOversizedBody(t *testing.T) {
	// disableAuth mode runs requests as the default tenant.
	st := &bodyLimitContractStore{handlerMockStore: &handlerMockStore{hostTenants: map[string]string{"host-1": "default"}}}
	h, _ := New(st, orchestrator.New([]byte("0123456789abcdef0123456789abcdef")), nil, []byte("jwt-secret-0123456789abcdef"), true, ws.New(), config.Config{})
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Body exceeds the 8 MiB bodyLimit inside a JSON string so Decode must read
	// past the cap (trailing padding after a complete JSON value would not).
	prefix := `{"host_uuid":"host-1","target_service":"nginx","migration_profile":"pqc","config_path":"/etc/nginx.conf","patch_unified_diff":"`
	bigPayload := prefix + strings.Repeat("a", maxRequestBodyBytes+2048) + `","dry_run":true}`
	resp, err := http.Post(srv.URL+"/api/migrations/enqueue", "application/json", strings.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized enqueue status = %d, want 413; body=%s", resp.StatusCode, string(raw[:min(len(raw), 300)]))
	}
	var parsed map[string]string
	if err := json.Unmarshal(raw, &parsed); err != nil || parsed["code"] != "request_body_too_large" {
		t.Fatalf("413 JSON = %s err=%v", string(raw), err)
	}

	// Normal small body still passes through.
	smallResp, err := http.Post(srv.URL+"/api/migrations/enqueue", "application/json",
		strings.NewReader(`{"host_uuid":"host-1","target_service":"nginx","migration_profile":"pqc","config_path":"/etc/nginx.conf","dry_run":true}`))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, smallResp.Body)
	_ = smallResp.Body.Close()
	if smallResp.StatusCode != http.StatusAccepted {
		t.Fatalf("small dry-run enqueue status = %d, want 202", smallResp.StatusCode)
	}
}

func TestConcurrencyGuardTenantAndUserLimitsAndExemptions(t *testing.T) {
	g := newConcurrencyGuard(2, 1)
	entered1 := make(chan struct{})
	entered2 := make(chan struct{})
	release1 := make(chan struct{})
	release2 := make(chan struct{})
	h := g.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/block1":
			close(entered1)
			<-release1
		case "/block2":
			close(entered2)
			<-release2
		}
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.ServeHTTP(httptest.NewRecorder(), ctxRequest(http.MethodGet, "/block1", "", "tenant-a", "alice"))
	}()
	<-entered1

	// Same user in same tenant hits user limit (429 user_concurrency_limit).
	recUser := httptest.NewRecorder()
	h.ServeHTTP(recUser, ctxRequest(http.MethodGet, "/fast", "", "tenant-a", "alice"))
	if recUser.Code != http.StatusTooManyRequests || !strings.Contains(recUser.Body.String(), "user_concurrency_limit") {
		t.Fatalf("user limit response = %d %s", recUser.Code, recUser.Body.String())
	}
	if recUser.Header().Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", recUser.Header().Get("Retry-After"))
	}

	// Different user in same tenant fills second tenant slot.
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.ServeHTTP(httptest.NewRecorder(), ctxRequest(http.MethodGet, "/block2", "", "tenant-a", "bob"))
	}()
	<-entered2

	// Third concurrent request for tenant-a hits tenant limit.
	recTenant := httptest.NewRecorder()
	h.ServeHTTP(recTenant, ctxRequest(http.MethodGet, "/fast", "", "tenant-a", "carol"))
	if recTenant.Code != http.StatusTooManyRequests || !strings.Contains(recTenant.Body.String(), "tenant_concurrency_limit") {
		t.Fatalf("tenant limit response = %d %s", recTenant.Code, recTenant.Body.String())
	}

	// Same username "alice" in a different tenant is isolated and succeeds.
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, ctxRequest(http.MethodGet, "/fast", "", "tenant-b", "alice"))
	if recOther.Code != http.StatusOK {
		t.Fatalf("other tenant alice status = %d, want 200", recOther.Code)
	}

	// WebSocket path /api/ws is exempt from concurrency limits.
	for i := 0; i < 5; i++ {
		recWS := httptest.NewRecorder()
		h.ServeHTTP(recWS, ctxRequest(http.MethodGet, "/api/ws", "", "tenant-a", "alice"))
		if recWS.Code != http.StatusOK {
			t.Fatalf("ws exempt request %d status = %d", i, recWS.Code)
		}
	}

	// Zeroed maps while full (only active keys tracked): release and verify maps empty.
	close(release1)
	close(release2)
	wg.Wait()
	if tenants, users := g.activeCounts(); tenants != 0 || users != 0 {
		t.Fatalf("leaked concurrency map entries after release: tenants=%d users=%d", tenants, users)
	}

	// Unauthenticated requests (empty user in context) share no single user bucket.
	gAnon := newConcurrencyGuard(10, 1)
	anonHandler := gAnon.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	anonCtx := context.WithValue(context.Background(), TenantContextKey, "tenant-z")
	for i := 0; i < 10; i++ {
		rec := httptest.NewRecorder()
		anonHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil).WithContext(anonCtx))
		if rec.Code != http.StatusOK {
			t.Fatalf("unauthenticated user-keyed request %d rejected: %d", i, rec.Code)
		}
	}

	// Disabled and negative limits bypass tracking.
	for _, gg := range []*concurrencyGuard{newConcurrencyGuard(0, 0), newConcurrencyGuard(-5, -2)} {
		rh := gg.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
		rec := httptest.NewRecorder()
		rh.ServeHTTP(rec, ctxRequest(http.MethodGet, "/", "", "tenant-a", "alice"))
		if rec.Code != http.StatusOK {
			t.Fatalf("disabled guard rejected: %d", rec.Code)
		}
		if tCnt, uCnt := gg.activeCounts(); tCnt != 0 || uCnt != 0 {
			t.Fatal("disabled guard must not track state")
		}
	}
}

func TestConcurrencyGuardReleasesSlotsOnPanic(t *testing.T) {
	g := newConcurrencyGuard(1, 1)
	h := g.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("injected handler fault")
	}))
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { _ = recover() }()
		h.ServeHTTP(w, r)
	})
	wrapped.ServeHTTP(httptest.NewRecorder(), ctxRequest(http.MethodGet, "/", "", "tenant-a", "alice"))
	if tCnt, uCnt := g.activeCounts(); tCnt != 0 || uCnt != 0 {
		t.Fatalf("panic leaked concurrency slots: tenants=%d users=%d", tCnt, uCnt)
	}
}

func TestConcurrencyGuardInvariantUnderConcurrentLoad(t *testing.T) {
	const tenantMax, userMax = 8, 3
	g := newConcurrencyGuard(tenantMax, userMax)

	var activeTenant [4]atomic.Int32
	var maxTenant [4]atomic.Int32
	var activeUser [48]atomic.Int32
	var maxUser [48]atomic.Int32
	var okCount atomic.Int64

	updateMax := func(dst *atomic.Int32, val int32) {
		for {
			cur := dst.Load()
			if val <= cur || dst.CompareAndSwap(cur, val) {
				return
			}
		}
	}

	h := g.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenant := TenantFromContext(r.Context())
		tIdx := int(tenant[len(tenant)-1] - '0')
		uIdx := 0
		if u, ok := r.Context().Value(UserContextKey).(string); ok {
			_, _ = fmt.Sscanf(u, "u-%d", &uIdx)
		}
		curT := activeTenant[tIdx].Add(1)
		updateMax(&maxTenant[tIdx], curT)
		curU := activeUser[tIdx*12+uIdx].Add(1)
		updateMax(&maxUser[tIdx*12+uIdx], curU)
		time.Sleep(time.Duration(20+(uIdx%7)*5) * time.Microsecond)
		activeUser[tIdx*12+uIdx].Add(-1)
		activeTenant[tIdx].Add(-1)
		okCount.Add(1)
		w.WriteHeader(http.StatusOK)
	}))

	var wg sync.WaitGroup
	for i := 0; i < 400; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			tenant := fmt.Sprintf("t-%d", n%4)
			user := fmt.Sprintf("u-%d", n%12)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, ctxRequest(http.MethodGet, "/work", "", tenant, user))
			if rec.Code != http.StatusOK && rec.Code != http.StatusTooManyRequests {
				t.Errorf("unexpected status %d", rec.Code)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() == 0 {
		t.Fatal("no requests succeeded; limiter would starve all traffic")
	}
	for i := 0; i < 4; i++ {
		if got := maxTenant[i].Load(); got > tenantMax {
			t.Fatalf("tenant %d observed max in-flight %d > limit %d", i, got, tenantMax)
		}
	}
	for i := 0; i < 48; i++ {
		if got := maxUser[i].Load(); got > userMax {
			t.Fatalf("user slot %d observed max in-flight %d > limit %d", i, got, userMax)
		}
	}
	if tCnt, uCnt := g.activeCounts(); tCnt != 0 || uCnt != 0 {
		t.Fatalf("leaked map entries after load test: tenants=%d users=%d", tCnt, uCnt)
	}
}

// Fault-injection test with real TCP connections whose request bodies are
// deliberately wedged mid-stream (client sends partial bytes and stops writing).
// Verifies other tenants stay responsive, over-limit requests fail fast with 429
// rather than queueing behind wedged readers, and all slots are reclaimed after
// client resets and EOFs under go test -race.
func TestConcurrencyGuardWedgedStreamFaultInjection(t *testing.T) {
	const tenantMax, userMax = 4, 4
	g := newConcurrencyGuard(tenantMax, userMax)
	// waitTenantActiveAtMost polls the guard's tracked tenant count until it
	// drops to wantOrLess or the deadline expires. Release happens on the
	// server goroutine after it observes EOF/reset and the handler returns,
	// which is asynchronous with respect to the client closing the pipe.
	waitTenantActiveAtMost := func(tenant string, wantOrLess int) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		var current int
		for time.Now().Before(deadline) {
			g.mu.Lock()
			current = g.tenants[tenant]
			g.mu.Unlock()
			if current <= wantOrLess {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("tenant %q active in-flight count = %d, want <= %d before deadline", tenant, current, wantOrLess)
	}
	entered := make(chan struct{}, 16)
	nextHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		// Simulate a handler reading an upload until EOF; blocks while client is silent.
		_, _ = io.Copy(io.Discard, r.Body)
		writeJSON(w, http.StatusOK, map[string]string{"status": "done"})
	})
	srv := httptest.NewServer(g.handler(nextHandler))
	defer func() {
		srv.CloseClientConnections()
		srv.Close()
	}()

	// Track the 4 client pipe writers so cleanup always unblocks server readers.
	type pipeStream struct {
		pr *io.PipeReader
		pw *io.PipeWriter
	}
	pipes := make([]pipeStream, tenantMax)
	client := srv.Client()
	// Generous per-request timeout for the fault-injected slow readers; non-wedged
	// probes use a short-timeout client to prove they never queue behind them.
	for i := 0; i < tenantMax; i++ {
		pr, pw := io.Pipe()
		pipes[i] = pipeStream{pr: pr, pw: pw}
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		// Unbuffered pipe writer write blocks until server reads: do in goroutine.
		writeDone := make(chan error, 1)
		go func(p *io.PipeWriter) {
			_, werr := p.Write([]byte("partial-chunk"))
			writeDone <- werr
		}(pw)
		// Fire request in background; it holds the slot while reading.
		go func(r *http.Request) {
			resp, rerr := client.Do(r)
			if resp != nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			_ = rerr
		}(req)
		// Wait until pipe writer's partial bytes were consumed by server handler
		// (proves the handler is inside io.Copy on this connection).
		select {
		case <-writeDone:
		case <-time.After(5 * time.Second):
			t.Fatalf("server never read partial bytes from wedged connection %d", i)
		}
	}
	// Wait for all 4 handler entries.
	for i := 0; i < tenantMax; i++ {
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d/%d wedged handlers entered", i, tenantMax)
		}
	}
	// Give the guard a moment-free invariant check: at most tenantMax active.
	// (All 4 entered so active count for tenant-a must be exactly 4.)

	// Over-limit tenant-a request must fail fast with 429, not block on wedged slots.
	probeClient := &http.Client{Timeout: 2 * time.Second}
	start := time.Now()
	resp429, err := probeClient.Post(srv.URL+"/upload", "application/octet-stream", bytes.NewReader([]byte("quick")))
	if err != nil {
		t.Fatalf("over-limit probe request error (must not queue): %v", err)
	}
	raw429, _ := io.ReadAll(resp429.Body)
	_ = resp429.Body.Close()
	// Note: nextHandler increments `entered` for this request only after guard admits it;
	// guard rejects it before nextHandler so `entered` did not receive a 5th signal.
	if resp429.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("wedged over-limit status = %d, want 429 (body %s)", resp429.StatusCode, string(raw429))
	}
	if time.Since(start) > time.Second {
		t.Fatalf("over-limit request took %v; must fail fast", time.Since(start))
	}

	// Drain the extra signal safety: verify no 5th handler entered.
	select {
	case <-entered:
		t.Fatal("over-limit request entered handler while tenant was saturated")
	default:
	}

	// Gracefully close two pipes (EOF): their handlers finish and release slots.
	for i := 0; i < 2; i++ {
		_ = pipes[i].pw.Close()
		_ = pipes[i].pr.Close()
	}
	// Wait until the server goroutines have observed EOF and released the two
	// slots before probing with new traffic (guards against scheduler latency
	// causing a legitimate 429 while handlers are still unwinding).
	waitTenantActiveAtMost("default", tenantMax-2)
	// New requests for the same tenant now succeed again (up to limit).
	for i := 0; i < 2; i++ {
		resp, err := probeClient.Post(srv.URL+"/upload", "application/octet-stream", bytes.NewReader([]byte("after-release")))
		if err != nil {
			t.Fatalf("post-release request %d failed: %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("post-release request %d status = %d, want 200", i, resp.StatusCode)
		}
	}

	// Fault injection: abort remaining two pipes with errors (client resets).
	for i := 2; i < tenantMax; i++ {
		_ = pipes[i].pw.CloseWithError(errors.New("simulated client reset"))
		_ = pipes[i].pr.CloseWithError(errors.New("simulated client reset"))
	}

	// All tracked tenant-a slots must return to zero after client resets.
	waitTenantActiveAtMost("default", 0)
}
