package httpapi

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/telemetry"
)

const traceparentHeader = "traceparent"

// traceMiddleware starts a server span per HTTP request, continues an incoming
// W3C traceparent when present, and echoes the outgoing traceparent header.
// No-op when tracing is disabled (tracer == nil).
func traceMiddleware(tracer *telemetry.Tracer, next http.Handler) http.Handler {
	if tracer == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := telemetry.ContextWithTraceparent(r.Context(), r.Header.Get(traceparentHeader))
		route := normalizePath(r.URL.Path)
		ctx, span := tracer.StartSpan(ctx, "HTTP "+r.Method+" "+route, 2)
		if span == nil {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		span.SetAttr("http.method", r.Method)
		span.SetAttr("http.route", route)
		span.SetAttr("http.scheme", schemeOf(r))
		if r.TLS != nil {
			span.SetAttr("tls.version", tlsVersionName(r.TLS.Version))
		}
		if tenant := TenantFromContext(ctx); tenant != "" {
			span.SetAttr("janus.tenant", tenant)
		}
		w.Header().Set(traceparentHeader, span.Traceparent())
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r.WithContext(ctx))
		span.SetAttr("http.status_code", strconv.Itoa(rec.status))
		span.SetAttr("http.duration_ms", strconv.FormatInt(time.Since(start).Milliseconds(), 10))
		if rec.status >= 500 {
			span.End("HTTP " + strconv.Itoa(rec.status))
		} else {
			span.End("")
		}
	})
}

func schemeOf(r *http.Request) string {
	if r.TLS != nil {
		return "https"
	}
	if proto := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); proto == "https" {
		return "https"
	}
	return "http"
}

func tlsVersionName(v uint16) string {
	switch v {
	case 0x0301:
		return "1.0"
	case 0x0302:
		return "1.1"
	case 0x0303:
		return "1.2"
	case 0x0304:
		return "1.3"
	default:
		return "unknown"
	}
}
