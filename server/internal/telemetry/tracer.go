// Package telemetry provides lightweight OpenTelemetry-compatible tracing with
// OTLP/HTTP JSON export and W3C trace-context propagation. It intentionally
// avoids external dependencies: spans are buffered in a bounded queue and
// exported in small batches to an operator-configured collector endpoint.
package telemetry

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultQueueSize = 1024
	defaultBatch     = 64
	defaultTimeout   = 5 * time.Second
)

type contextKey string

const spanContextKey contextKey = "janus_span_ctx"

// SpanContext is the active trace/span identity propagated via W3C traceparent.
type SpanContext struct {
	TraceID string
	SpanID  string
	Sampled bool
}

// Span is one recorded operation being timed.
type Span struct {
	tracer    *Tracer
	TraceID   string
	SpanID    string
	ParentID  string
	Name      string
	Kind      int
	Start     time.Time
	EndTime   time.Time
	Attrs     map[string]string
	StatusMsg string
	sampled   bool
	ended     *atomic.Bool
}

// Tracer buffers finished spans and exports them as OTLP/HTTP JSON.
type Tracer struct {
	endpoint  string
	service   string
	sample    float64
	client    *http.Client
	queue     chan Span
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
	dropped   atomic.Int64
	exported  atomic.Int64
	failed    atomic.Int64
}

// New validates the OTLP endpoint and creates a tracer. An empty endpoint
// returns nil (tracing disabled). A nil/zero sampleRatio defaults to 1.0.
func New(endpoint, service string, sampleRatio float64) (*Tracer, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, nil
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid OTLP endpoint %q: must be http(s)://host[:port]/path", endpoint)
	}
	if sampleRatio < 0 || sampleRatio > 1 {
		return nil, fmt.Errorf("trace sample ratio must be between 0 and 1, got %v", sampleRatio)
	}
	if sampleRatio == 0 {
		sampleRatio = 1
	}
	if strings.TrimSpace(service) == "" {
		service = "janus-server"
	}
	t := &Tracer{
		endpoint: endpoint,
		service:  service,
		sample:   sampleRatio,
		client: &http.Client{
			Timeout: defaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		queue: make(chan Span, defaultQueueSize),
	}
	t.wg.Add(1)
	go t.worker()
	return t, nil
}

// Enabled reports whether t is non-nil.
func (t *Tracer) Enabled() bool { return t != nil }

// Stats returns export/drop counters for metrics or tests.
func (t *Tracer) Stats() (exported, failed, dropped int64) {
	if t == nil {
		return 0, 0, 0
	}
	return t.exported.Load(), t.failed.Load(), t.dropped.Load()
}

func randomHex(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		// crypto/rand failure is unrecoverable for trace IDs; fall back to time.
		for i := range buf {
			buf[i] = byte(time.Now().UnixNano() >> (i % 8))
		}
	}
	return hex.EncodeToString(buf)
}

func validHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// ParseTraceparent parses a W3C traceparent header. Returns ok=false on any
// malformed value or all-zero identifiers.
func ParseTraceparent(raw string) (traceID, parentID string, sampled bool, ok bool) {
	parts := strings.Split(strings.TrimSpace(raw), "-")
	if len(parts) < 4 || parts[0] != "00" {
		return "", "", false, false
	}
	traceID, parentID, flags := parts[1], parts[2], parts[3]
	if !validHex(traceID, 32) || !validHex(parentID, 16) || len(flags) != 2 {
		return "", "", false, false
	}
	if traceID == strings.Repeat("0", 32) || parentID == strings.Repeat("0", 16) {
		return "", "", false, false
	}
	f, err := strconv.ParseUint(flags, 16, 8)
	if err != nil {
		return "", "", false, false
	}
	return strings.ToLower(traceID), strings.ToLower(parentID), f&1 == 1, true
}

// Traceparent formats a W3C traceparent for the span.
func (s *Span) Traceparent() string {
	flags := "00"
	if s != nil && s.sampled {
		flags = "01"
	}
	if s == nil {
		return ""
	}
	return "00-" + s.TraceID + "-" + s.SpanID + "-" + flags
}

// ContextWithTraceparent attaches an incoming traceparent to ctx.
func ContextWithTraceparent(ctx context.Context, header string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	traceID, spanID, sampled, ok := ParseTraceparent(header)
	if !ok {
		return ctx
	}
	return context.WithValue(ctx, spanContextKey, SpanContext{TraceID: traceID, SpanID: spanID, Sampled: sampled})
}

// SpanContextFromContext returns the active span/trace identity, if any.
func SpanContextFromContext(ctx context.Context) (SpanContext, bool) {
	if ctx == nil {
		return SpanContext{}, false
	}
	sc, ok := ctx.Value(spanContextKey).(SpanContext)
	return sc, ok
}

// StartSpan begins a server span. Incoming trace context on ctx (from an HTTP
// header or gRPC metadata) is continued; otherwise a new trace is created.
func (t *Tracer) StartSpan(ctx context.Context, name string, kind int) (context.Context, *Span) {
	if ctx == nil {
		ctx = context.Background()
	}
	if t == nil || t.closed.Load() {
		return ctx, nil
	}
	parentTrace, parentSpan, sampled, ok := "", "", false, false
	if sc, exists := SpanContextFromContext(ctx); exists {
		parentTrace, parentSpan, sampled, ok = sc.TraceID, sc.SpanID, sc.Sampled, true
	}
	s := &Span{
		tracer:   t,
		Name:     name,
		Kind:     kind,
		Start:    time.Now().UTC(),
		Attrs:    map[string]string{},
		ParentID: parentSpan,
		ended:    &atomic.Bool{},
	}
	if ok && parentTrace != "" {
		s.TraceID = parentTrace
		if !sampled {
			// Parent not sampled: continue the trace but skip recording/export.
			s.SpanID = randomHex(8)
			s.sampled = false
		} else {
			s.SpanID = randomHex(8)
			s.sampled = t.shouldSample()
		}
	} else {
		s.TraceID = randomHex(16)
		s.SpanID = randomHex(8)
		s.sampled = t.shouldSample()
	}
	ctx = context.WithValue(ctx, spanContextKey, SpanContext{TraceID: s.TraceID, SpanID: s.SpanID, Sampled: s.sampled})
	return ctx, s
}

// shouldSample applies a deterministic-by-random-draw ratio; 1.0 samples all.
func (t *Tracer) shouldSample() bool {
	return t.sample >= 1 || float64(time.Now().UnixNano()%1000)/1000 < t.sample
}

// SetAttr adds a string attribute to the span.
func (s *Span) SetAttr(key, value string) {
	if s == nil || s.Attrs == nil {
		return
	}
	if len(s.Attrs) < 32 {
		s.Attrs[key] = value
	}
}

// End finishes the span and enqueues it for export. Calling End twice is safe.
func (s *Span) End(errMsg string) {
	if s == nil || s.tracer == nil || s.ended == nil || s.ended.Swap(true) {
		return
	}
	if !s.sampled {
		return
	}
	s.EndTime = time.Now().UTC()
	s.StatusMsg = errMsg
	select {
	case s.tracer.queue <- *s:
	default:
		s.tracer.dropped.Add(1)
	}
}

// Shutdown stops accepting spans and flushes queued batches.
func (t *Tracer) Shutdown(ctx context.Context) {
	if t == nil {
		return
	}
	t.closeOnce.Do(func() {
		t.closed.Store(true)
		close(t.queue)
		done := make(chan struct{})
		go func() {
			t.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
		}
	})
}

func (t *Tracer) worker() {
	defer t.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]Span, 0, defaultBatch)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		out := append([]Span(nil), batch...)
		batch = batch[:0]
		if err := t.export(out); err != nil {
			t.failed.Add(int64(len(out)))
			slog.Warn("trace export failed", "endpoint", t.endpoint, "spans", len(out), "error", err)
			return
		}
		t.exported.Add(int64(len(out)))
	}
	for {
		select {
		case s, ok := <-t.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, s)
			if len(batch) >= defaultBatch {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

type otlpValue struct {
	StringValue string `json:"stringValue,omitempty"`
	IntValue    string `json:"intValue,omitempty"`
	BoolValue   *bool  `json:"boolValue,omitempty"`
}

type otlpAttribute struct {
	Key   string    `json:"key"`
	Value otlpValue `json:"value"`
}

func strAttr(k, v string) otlpAttribute {
	return otlpAttribute{Key: k, Value: otlpValue{StringValue: v}}
}
func intAttr(k string, v int64) otlpAttribute {
	return otlpAttribute{Key: k, Value: otlpValue{IntValue: strconv.FormatInt(v, 10)}}
}

func (t *Tracer) export(spans []Span) error {
	otlpSpans := make([]map[string]any, 0, len(spans))
	for i := range spans {
		s := &spans[i]
		attrs := []otlpAttribute{
			strAttr("service.name", t.service),
		}
		for k, v := range s.Attrs {
			attrs = append(attrs, strAttr(k, v))
		}
		code := 1 // STATUS_CODE_OK
		if s.StatusMsg != "" {
			code = 2 // STATUS_CODE_ERROR
		}
		payload := map[string]any{
			"traceId":           s.TraceID,
			"spanId":            s.SpanID,
			"name":              s.Name,
			"kind":              s.Kind,
			"startTimeUnixNano": strconv.FormatInt(s.Start.UnixNano(), 10),
			"endTimeUnixNano":   strconv.FormatInt(s.EndTime.UnixNano(), 10),
			"attributes":        attrs,
			"status":            map[string]any{"code": code},
		}
		if s.ParentID != "" {
			payload["parentSpanId"] = s.ParentID
		}
		if s.StatusMsg != "" {
			payload["status"].(map[string]any)["message"] = s.StatusMsg
		}
		otlpSpans = append(otlpSpans, payload)
	}
	body := map[string]any{
		"resourceSpans": []map[string]any{{
			"resource": map[string]any{
				"attributes": []otlpAttribute{strAttr("service.name", t.service)},
			},
			"scopeSpans": []map[string]any{{
				"scope": map[string]any{"name": "janus-server"},
				"spans": otlpSpans,
			}},
		}},
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.endpoint, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("collector returned HTTP %d", resp.StatusCode)
	}
	return nil
}
