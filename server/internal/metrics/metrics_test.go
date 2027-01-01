package metrics

import (
	"strings"
	"testing"
)

func TestProcessMetricsExposition(t *testing.T) {
	ObserveHTTP("GET", "/api/overview", 200, 0.02)
	ObserveHTTP("GET", "/api/overview", 200, 0.3)
	ObserveHTTP("POST", "/api/auth/login", 401, 0.001)
	ObserveWebhook("success")
	ObserveWebhook("failed")

	var sb strings.Builder
	WriteProcessMetrics(&sb)
	out := sb.String()

	want := []string{
		"# TYPE janus_http_requests_total counter",
		`janus_http_requests_total{method="GET",path="/api/overview",status="200"} 2`,
		`janus_http_requests_total{method="POST",path="/api/auth/login",status="401"} 1`,
		"# TYPE janus_http_request_duration_seconds histogram",
		`janus_http_request_duration_seconds_count{path="/api/overview"} 2`,
		`janus_http_request_duration_seconds_bucket{path="/api/overview",le="+Inf"} 2`,
		// cumulative buckets: 0.02 falls in le>=0.025; 0.3 falls in le>=0.5
		`janus_http_request_duration_seconds_bucket{path="/api/overview",le="0.025"} 1`,
		`janus_http_request_duration_seconds_bucket{path="/api/overview",le="0.5"} 2`,
		`janus_webhook_dispatches_total{status="success"} 1`,
		`janus_webhook_dispatches_total{status="failed"} 1`,
	}
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("metrics output missing line:\n  %s\n--- full output ---\n%s", w, out)
		}
	}
}

func TestMigrationAndAuthFailureMetrics(t *testing.T) {
	ObserveMigration("succeeded", 4.2)
	ObserveMigration("failed", 1.0)
	ObserveAuthFailure("invalid_token")
	ObserveAuthFailure("invalid_token")
	ObserveAuthFailure("forbidden")
	var sb strings.Builder
	WriteProcessMetrics(&sb)
	out := sb.String()
	for _, want := range []string{
		`janus_migrations_total{state="succeeded"} 1`,
		`janus_migrations_total{state="failed"} 1`,
		`janus_migration_duration_seconds_sum{state="succeeded"} 4.2`,
		`janus_auth_failures_total{reason="invalid_token"} 2`,
		`janus_auth_failures_total{reason="forbidden"} 1`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestHTTPLatencyExemplars(t *testing.T) {
	ObserveHTTP("GET", "/api/noexemplar", 200, 0.02)
	ObserveHTTPWithTrace("GET", "/api/traced", 200, 0.02, "4bf92f3577b34da6a3ce929d0e0e4736")
	var sb strings.Builder
	WriteProcessMetrics(&sb)
	out := sb.String()
	want := `janus_http_request_duration_seconds_bucket{path="/api/traced",le="0.025"} 1 # {trace_id="4bf92f3577b34da6a3ce929d0e0e4736"} 0.02 `
	if !strings.Contains(out, want) {
		t.Fatalf("missing exemplar on histogram bucket:\n%s", out)
	}
	if !strings.Contains(out, `janus_http_request_duration_seconds_bucket{path="/api/traced",le="+Inf"} 1 # {trace_id="4bf92f3577b34da6a3ce929d0e0e4736"} 0.02 `) {
		t.Fatalf("missing exemplar on +Inf bucket:\n%s", out)
	}
	if strings.Contains(out, `janus_http_request_duration_seconds_bucket{path="/api/traced",le="0.01"} 0 #`) {
		t.Fatalf("exemplar attached to a bucket above the observation:\n%s", out)
	}
	if strings.Contains(out, `janus_http_request_duration_seconds_bucket{path="/api/noexemplar",le="0.025"} 1 #`) {
		t.Fatalf("unexpected exemplar without trace id:\n%s", out)
	}
}

func TestAuditFailureMetric(t *testing.T) {
	ObserveAuditFailure()
	var sb strings.Builder
	WriteProcessMetrics(&sb)
	if !strings.Contains(sb.String(), `janus_audit_write_errors_total{kind="append"} 1`) {
		t.Fatalf("audit failure metric missing:\n%s", sb.String())
	}
}
