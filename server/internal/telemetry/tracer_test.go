package telemetry

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestParseTraceparent(t *testing.T) {
	traceID := "4bf92f3577b34da6a3ce929d0e0e4736"
	spanID := "00f067aa0ba902b7"
	gotTrace, gotSpan, sampled, ok := ParseTraceparent("00-" + traceID + "-" + spanID + "-01")
	if !ok || gotTrace != traceID || gotSpan != spanID || !sampled {
		t.Fatalf("parse valid = %q %q %v %v", gotTrace, gotSpan, sampled, ok)
	}
	if _, _, sampled, ok := ParseTraceparent("00-" + traceID + "-" + spanID + "-00"); !ok || sampled {
		t.Fatal("expected unsampled parse")
	}
	for _, bad := range []string{
		"", "00-x-y-01", "01-" + traceID + "-" + spanID + "-01",
		"00-00000000000000000000000000000000-" + spanID + "-01",
		"00-" + traceID + "-0000000000000000-01",
		"00-" + traceID + "-" + spanID + "-zz",
		"00-" + traceID + "-" + spanID,
	} {
		if _, _, _, ok := ParseTraceparent(bad); ok {
			t.Errorf("malformed traceparent accepted: %q", bad)
		}
	}
}

func TestTracerExportsOTLPAndContinuesTrace(t *testing.T) {
	var mu sync.Mutex
	var payloads []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected collector request: %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode OTLP body: %v", err)
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	tr, err := New(srv.URL+"/v1/traces", "janus-test", 1)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer tr.Shutdown(context.Background())

	ctx := ContextWithTraceparent(context.Background(), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	ctx, span := tr.StartSpan(ctx, "HTTP GET /api/overview", 2)
	if span == nil {
		t.Fatal("expected span")
	}
	if span.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || span.ParentID != "00f067aa0ba902b7" {
		t.Fatalf("span did not continue incoming trace: %+v", span)
	}
	if got := span.Traceparent(); got[:3] != "00-" || got[len(got)-3:] != "-01" {
		t.Fatalf("traceparent = %q", got)
	}
	span.SetAttr("http.method", "GET")
	span.SetAttr("http.route", "/api/overview")
	span.End("")
	// Second request creates a new root trace.
	_, root := tr.StartSpan(context.Background(), "HTTP GET /api/assets", 2)
	root.SetAttr("http.status_code", "200")
	root.End("")

	tr.Shutdown(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(payloads) == 0 {
		t.Fatal("collector received no payloads")
	}
	exported, failed, dropped := tr.Stats()
	if exported < 2 || failed != 0 || dropped != 0 {
		t.Fatalf("stats = exported %d failed %d dropped %d", exported, failed, dropped)
	}
	var spanCount int
	var sawParent, sawNewTrace bool
	for _, p := range payloads {
		rs, _ := p["resourceSpans"].([]any)
		for _, r := range rs {
			scopeSpans, _ := r.(map[string]any)["scopeSpans"].([]any)
			for _, ss := range scopeSpans {
				spans, _ := ss.(map[string]any)["spans"].([]any)
				for _, sp := range spans {
					m := sp.(map[string]any)
					spanCount++
					if m["parentSpanId"] == "00f067aa0ba902b7" {
						sawParent = true
					}
					if m["parentSpanId"] == nil {
						sawNewTrace = true
					}
					if m["startTimeUnixNano"] == "" || m["endTimeUnixNano"] == "" {
						t.Errorf("missing timestamps in span: %v", m)
					}
				}
			}
		}
	}
	if spanCount < 2 || !sawParent || !sawNewTrace {
		t.Fatalf("spanCount=%d sawParent=%v sawNewTrace=%v", spanCount, sawParent, sawNewTrace)
	}
}

func TestTracerErrorsAndUnsampledParent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	tr, err := New(srv.URL+"/v1/traces", "janus-test", 1)
	if err != nil {
		t.Fatal(err)
	}
	_, span := tr.StartSpan(context.Background(), "op", 2)
	if span == nil {
		t.Fatal("expected span")
	}
	span.End("boom")
	tr.Shutdown(context.Background())
	exported, failed, _ := tr.Stats()
	if exported != 0 || failed != 1 {
		t.Fatalf("failed collector: exported=%d failed=%d", exported, failed)
	}

	// Unsampled parent keeps trace ID but produces no exported span.
	var hits int
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer srv2.Close()
	tr2, _ := New(srv2.URL, "janus-test", 0.0000001)
	ctx := ContextWithTraceparent(context.Background(), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
	_, child := tr2.StartSpan(ctx, "child", 2)
	if child == nil {
		t.Fatal("expected child span")
	}
	if child.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("unsampled parent changed trace id: %+v", child)
	}
	child.End("")
	time.Sleep(10 * time.Millisecond)
	tr2.Shutdown(context.Background())
	if hits != 0 {
		t.Fatalf("unsampled child was exported (%d requests)", hits)
	}

	if tr, err := New("", "s", 1); err != nil || tr != nil {
		t.Fatalf("empty endpoint should disable tracing: tr=%v err=%v", tr, err)
	}
	if _, err := New("ftp://collector/v1/traces", "s", 1); err == nil {
		t.Fatal("unsupported scheme accepted")
	}
	if _, err := New("http://collector/v1/traces", "s", 2); err == nil {
		t.Fatal("invalid sample ratio accepted")
	}
}
