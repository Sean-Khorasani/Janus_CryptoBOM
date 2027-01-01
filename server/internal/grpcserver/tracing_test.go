package grpcserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/janus-cbom/janus/server/internal/telemetry"
)

func TestGRPCTraceInterceptors(t *testing.T) {
	var mu sync.Mutex
	var payloads []map[string]any
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		mu.Lock()
		payloads = append(payloads, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer collector.Close()

	tr, err := telemetry.New(collector.URL+"/v1/traces", "janus-server", 1)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{}
	srv.SetTracer(tr)
	t.Cleanup(func() {
		tr.Shutdown(context.Background())
		srv.SetTracer(nil)
	})

	unary := TraceUnaryInterceptor()
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"))
	called := false
	_, err = unary(ctx, "req", &grpc.UnaryServerInfo{FullMethod: "/janus.JanusTelemetry/RegisterAgent"},
		func(ctx context.Context, req any) (any, error) {
			called = true
			return "resp", nil
		})
	if err != nil || !called {
		t.Fatalf("unary success path: called=%v err=%v", called, err)
	}
	_, err = unary(context.Background(), "req", &grpc.UnaryServerInfo{FullMethod: "/janus.JanusTelemetry/StreamTelemetry"},
		func(ctx context.Context, req any) (any, error) {
			return nil, status.Error(codes.PermissionDenied, "denied")
		})
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("unary error path err = %v", err)
	}

	// Stream interceptor wraps the stream context with the incoming trace.
	stream := TraceStreamInterceptor()
	ss := &fakeServerStream{ctx: metadata.NewIncomingContext(context.Background(), metadata.Pairs(
		"traceparent", "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01"))}
	err = stream(srv, ss, &grpc.StreamServerInfo{FullMethod: "/janus.JanusTelemetry/StreamTelemetry"},
		func(_ any, s grpc.ServerStream) error {
			if _, ok := telemetry.SpanContextFromContext(s.Context()); !ok {
				t.Errorf("stream context missing span context")
			}
			return nil
		})
	if err != nil {
		t.Fatalf("stream handler: %v", err)
	}

	tr.Shutdown(context.Background())
	mu.Lock()
	defer mu.Unlock()
	var spans []map[string]any
	for _, p := range payloads {
		rs, _ := p["resourceSpans"].([]any)
		for _, r := range rs {
			ss, _ := r.(map[string]any)["scopeSpans"].([]any)
			for _, s := range ss {
				list, _ := s.(map[string]any)["spans"].([]any)
				for _, sp := range list {
					if m, ok := sp.(map[string]any); ok {
						spans = append(spans, m)
					}
				}
			}
		}
	}
	var continued, errored, streamContinued bool
	for _, sp := range spans {
		if sp["parentSpanId"] == "00f067aa0ba902b7" {
			continued = true
		}
		if sp["parentSpanId"] == "bbbbbbbbbbbbbbbb" {
			streamContinued = true
		}
		if st, _ := sp["status"].(map[string]any); st != nil && st["code"] == float64(2) {
			errored = true
		}
	}
	if !continued || !errored || !streamContinued {
		t.Fatalf("continued=%v errored=%v streamContinued=%v spans=%v", continued, errored, streamContinued, spans)
	}
}

type fakeServerStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (f *fakeServerStream) Context() context.Context { return f.ctx }
func (f *fakeServerStream) SendMsg(any) error        { return nil }
func (f *fakeServerStream) RecvMsg(any) error        { return nil }
