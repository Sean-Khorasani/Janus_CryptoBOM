package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/janus-cbom/janus/server/internal/metrics"
	"github.com/janus-cbom/janus/server/internal/telemetry"
)

func newTraceCollector(t *testing.T) (*httptest.Server, *[]map[string]any, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var payloads []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode collector payload: %v", err)
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &payloads, &mu
}

func flattenOTLPSpans(payloads []map[string]any) []map[string]any {
	var out []map[string]any
	for _, p := range payloads {
		rs, _ := p["resourceSpans"].([]any)
		for _, r := range rs {
			rm, _ := r.(map[string]any)
			scopeSpans, _ := rm["scopeSpans"].([]any)
			for _, ss := range scopeSpans {
				sm, _ := ss.(map[string]any)
				spans, _ := sm["spans"].([]any)
				for _, sp := range spans {
					if m, ok := sp.(map[string]any); ok {
						out = append(out, m)
					}
				}
			}
		}
	}
	return out
}

func TestRequestLoggerRecordsTraceExemplar(t *testing.T) {
	collector, _, _ := newTraceCollector(t)
	tr, err := telemetry.New(collector.URL+"/v1/traces", "janus-server", 1)
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	defer tr.Shutdown(context.Background())
	handler := requestLogger(traceMiddleware(tr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	req := httptest.NewRequest(http.MethodGet, "/api/findings/abc", nil)
	req.Header.Set("traceparent", "00-"+traceID+"-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	var sb strings.Builder
	metrics.WriteProcessMetrics(&sb)
	out := sb.String()
	needle := `janus_http_request_duration_seconds_bucket{path="/api/findings/*",le="+Inf"} `
	idx := strings.Index(out, needle)
	if idx < 0 {
		t.Fatalf("missing normalized path histogram:\n%s", out)
	}
	lineEnd := strings.IndexByte(out[idx:], '\n')
	if lineEnd < 0 {
		lineEnd = len(out) - idx
	}
	line := out[idx : idx+lineEnd]
	if !strings.Contains(line, `# {trace_id="`+traceID+`"}`) {
		t.Fatalf("histogram line missing trace exemplar: %q", line)
	}
}

func TestTraceMiddlewareContinuesTraceAndSetssHeader(t *testing.T) {
	collector, payloads, mu := newTraceCollector(t)
	tr, err := telemetry.New(collector.URL+"/v1/traces", "janus-server", 1)
	if err != nil {
		t.Fatalf("telemetry.New: %v", err)
	}
	handler := traceMiddleware(tr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/findings/123?secret=1", nil)
	req.Header.Set("traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("status = %d", rec.Code)
	}
	tp := rec.Header().Get("traceparent")
	if len(tp) < 55 || tp[:3] != "00-" || tp[3:35] != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("traceparent response header = %q", tp)
	}

	// 500 responses are marked as errors.
	errHandler := traceMiddleware(tr, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	rec2 := httptest.NewRecorder()
	errHandler.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/api/migrations/enqueue", nil))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("error handler status = %d", rec2.Code)
	}

	tr.Shutdown(context.Background())
	mu.Lock()
	spans := flattenOTLPSpans(*payloads)
	mu.Unlock()
	if len(spans) < 2 {
		t.Fatalf("exported spans = %d, want >=2", len(spans))
	}
	var sawContinue, sawError, sawRoute bool
	for _, sp := range spans {
		if sp["parentSpanId"] == "00f067aa0ba902b7" {
			sawContinue = true
		}
		if st, _ := sp["status"].(map[string]any); st != nil && st["code"] == float64(2) {
			sawError = true
		}
		attrs, _ := sp["attributes"].([]any)
		for _, a := range attrs {
			am, _ := a.(map[string]any)
			if am["key"] != "http.route" {
				continue
			}
			vm, _ := am["value"].(map[string]any)
			if vm["stringValue"] == "/api/findings/*" {
				sawRoute = true
			}
			// query string must never be exported
			if s, _ := vm["stringValue"].(string); len(s) > 0 && s[0] == '/' {
				if containsAny(s, "?", "secret") {
					t.Errorf("route attribute leaked query data: %q", s)
				}
			}
		}
	}
	if !sawContinue || !sawError || !sawRoute {
		t.Fatalf("sawContinue=%v sawError=%v sawRoute=%v spans=%v", sawContinue, sawError, sawRoute, spans)
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
	}
	return false
}

func TestTraceMiddlewareDisabledIsNoop(t *testing.T) {
	handler := traceMiddleware(nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/overview", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("traceparent") != "" {
		t.Fatalf("disabled tracing changed response: code=%d header=%q", rec.Code, rec.Header().Get("traceparent"))
	}
}
