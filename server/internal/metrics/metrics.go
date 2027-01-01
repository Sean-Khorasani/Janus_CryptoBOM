// Package metrics is a tiny, dependency-free Prometheus-text registry for the
// in-process counters and latency histogram that can't be derived at scrape time
// (OPS-006). Scrape-time gauges (findings, agents, DB pool) are rendered by the
// HTTP /metrics handler; this package owns the request/webhook series that must be
// accumulated as events happen. Kept hand-rolled (no prometheus/client_golang) to
// match the existing /metrics endpoint and avoid a new dependency.
package metrics

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// latencyBuckets are cumulative upper bounds (seconds) for the request histogram.
var latencyBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

type httpKey struct {
	method, path, status string
}

type exemplar struct {
	traceID string
	value   float64
	ts      float64
}

var (
	mu           sync.Mutex
	httpReqs     = map[httpKey]uint64{}
	durBucket    = map[string][]uint64{} // path -> per-bucket cumulative counts
	durSum       = map[string]float64{}
	durCount     = map[string]uint64{}
	durExemplars = map[string][]exemplar{} // path -> per-bucket (+Inf) last exemplar
	webhook      = map[string]uint64{}     // status -> count

	webhookLatSum   float64 // FEAT-METRICS: webhook dispatch duration summary
	webhookLatCount uint64

	migrationDurSum   = map[string]float64{} // FEAT-METRICS: migration duration by terminal state
	migrationDurCount = map[string]uint64{}
	migrationTotal    = map[string]uint64{}
	authFailures      = map[string]uint64{}
	auditFailures     = map[string]uint64{}
)

// ObserveHTTP records one served HTTP request: bumps the request counter and the
// per-path latency histogram. path should be a low-cardinality route template.
func ObserveHTTP(method, path string, status int, seconds float64) {
	ObserveHTTPWithTrace(method, path, status, seconds, "")
}

// ObserveHTTPWithTrace is ObserveHTTP plus a sampled trace ID recorded as a
// Prometheus exemplar on the latency histogram buckets (trace-to-metric
// correlation in Grafana/Tempo).
func ObserveHTTPWithTrace(method, path string, status int, seconds float64, traceID string) {
	mu.Lock()
	defer mu.Unlock()
	httpReqs[httpKey{method, path, strconv.Itoa(status)}]++
	b := durBucket[path]
	if b == nil {
		b = make([]uint64, len(latencyBuckets))
	}
	ex := durExemplars[path]
	if ex == nil {
		ex = make([]exemplar, len(latencyBuckets)+1)
	}
	var exTs float64
	if traceID != "" && seconds >= 0 {
		exTs = float64(time.Now().UnixNano()) / 1e9
	}
	for i, ub := range latencyBuckets {
		if seconds <= ub {
			b[i]++ // cumulative: an observation counts in every bucket whose le >= it
			if traceID != "" && seconds >= 0 {
				ex[i] = exemplar{traceID: traceID, value: seconds, ts: exTs}
			}
		}
	}
	if traceID != "" && seconds >= 0 {
		ex[len(latencyBuckets)] = exemplar{traceID: traceID, value: seconds, ts: exTs}
	}
	durBucket[path] = b
	durExemplars[path] = ex
	durSum[path] += seconds
	durCount[path]++
}

// ObserveWebhook records one webhook dispatch outcome (success|failed|skipped).
func ObserveWebhook(status string) {
	mu.Lock()
	webhook[status]++
	mu.Unlock()
}

// ObserveWebhookLatency records the wall-clock duration (seconds) of one webhook
// dispatch, including retries (FEAT-METRICS). Exposed as a Prometheus summary.
func ObserveWebhookLatency(seconds float64) {
	mu.Lock()
	webhookLatSum += seconds
	webhookLatCount++
	mu.Unlock()
}

// ObserveMigration records the duration (seconds) of a migration that reached a
// terminal state ("succeeded"|"failed"), as a per-state summary (FEAT-METRICS).
func ObserveMigration(state string, seconds float64) {
	if seconds < 0 {
		seconds = 0
	}
	mu.Lock()
	migrationDurSum[state] += seconds
	migrationDurCount[state]++
	migrationTotal[state]++
	mu.Unlock()
}

// ObserveAuthFailure counts a rejected authentication/authorization attempt by
// reason (low-cardinality labels such as missing_header, invalid_token,
// agent_auth, forbidden, login_failed, revoked).
func ObserveAuthFailure(reason string) {
	mu.Lock()
	authFailures[reason]++
	mu.Unlock()
}

// ObserveAuditFailure counts a failed audit-log append (hash chain/lock or DB
// error) so compliance evidence gaps alert operators instead of failing silently.
func ObserveAuditFailure() {
	mu.Lock()
	auditFailures["append"]++
	mu.Unlock()
}

// escapeLabel escapes a Prometheus label value (backslash, quote, newline).
func escapeLabel(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatFloat(f float64) string { return strconv.FormatFloat(f, 'g', -1, 64) }

// WriteProcessMetrics writes the accumulated counters/histogram in Prometheus text
// exposition format. Output is deterministically ordered so diffs/tests are stable.
func WriteProcessMetrics(w io.Writer) {
	mu.Lock()
	defer mu.Unlock()

	fmt.Fprint(w, "# HELP janus_http_requests_total Total HTTP requests handled.\n")
	fmt.Fprint(w, "# TYPE janus_http_requests_total counter\n")
	hkeys := make([]httpKey, 0, len(httpReqs))
	for k := range httpReqs {
		hkeys = append(hkeys, k)
	}
	sort.Slice(hkeys, func(i, j int) bool {
		if hkeys[i].path != hkeys[j].path {
			return hkeys[i].path < hkeys[j].path
		}
		if hkeys[i].method != hkeys[j].method {
			return hkeys[i].method < hkeys[j].method
		}
		return hkeys[i].status < hkeys[j].status
	})
	for _, k := range hkeys {
		fmt.Fprintf(w, "janus_http_requests_total{method=\"%s\",path=\"%s\",status=\"%s\"} %d\n",
			escapeLabel(k.method), escapeLabel(k.path), escapeLabel(k.status), httpReqs[k])
	}

	fmt.Fprint(w, "\n# HELP janus_http_request_duration_seconds HTTP request latency.\n")
	fmt.Fprint(w, "# TYPE janus_http_request_duration_seconds histogram\n")
	paths := make([]string, 0, len(durCount))
	for p := range durCount {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		pl := escapeLabel(p)
		b := durBucket[p]
		ex := durExemplars[p]
		for i, ub := range latencyBuckets {
			fmt.Fprintf(w, "janus_http_request_duration_seconds_bucket{path=\"%s\",le=\"%s\"} %d", pl, formatFloat(ub), b[i])
			if ex != nil && i < len(ex) && ex[i].traceID != "" {
				fmt.Fprintf(w, " # {trace_id=\"%s\"} %s %s", escapeLabel(ex[i].traceID),
					formatFloat(ex[i].value), strconv.FormatFloat(ex[i].ts, 'f', 3, 64))
			}
			fmt.Fprintln(w)
		}
		fmt.Fprintf(w, "janus_http_request_duration_seconds_bucket{path=\"%s\",le=\"+Inf\"} %d", pl, durCount[p])
		if ex != nil && len(ex) > len(latencyBuckets) && ex[len(latencyBuckets)].traceID != "" {
			last := ex[len(latencyBuckets)]
			fmt.Fprintf(w, " # {trace_id=\"%s\"} %s %s", escapeLabel(last.traceID),
				formatFloat(last.value), strconv.FormatFloat(last.ts, 'f', 3, 64))
		}
		fmt.Fprintln(w)
		fmt.Fprintf(w, "janus_http_request_duration_seconds_sum{path=\"%s\"} %s\n", pl, formatFloat(durSum[p]))
		fmt.Fprintf(w, "janus_http_request_duration_seconds_count{path=\"%s\"} %d\n", pl, durCount[p])
	}

	fmt.Fprint(w, "\n# HELP janus_webhook_dispatches_total Webhook dispatch outcomes.\n")
	fmt.Fprint(w, "# TYPE janus_webhook_dispatches_total counter\n")
	wkeys := make([]string, 0, len(webhook))
	for s := range webhook {
		wkeys = append(wkeys, s)
	}
	sort.Strings(wkeys)
	for _, s := range wkeys {
		fmt.Fprintf(w, "janus_webhook_dispatches_total{status=\"%s\"} %d\n", escapeLabel(s), webhook[s])
	}

	fmt.Fprint(w, "\n# HELP janus_webhook_dispatch_duration_seconds Webhook dispatch duration including retries.\n")
	fmt.Fprint(w, "# TYPE janus_webhook_dispatch_duration_seconds summary\n")
	fmt.Fprintf(w, "janus_webhook_dispatch_duration_seconds_sum %s\n", formatFloat(webhookLatSum))
	fmt.Fprintf(w, "janus_webhook_dispatch_duration_seconds_count %d\n", webhookLatCount)

	fmt.Fprint(w, "\n# HELP janus_migration_duration_seconds Migration duration by terminal state.\n")
	fmt.Fprint(w, "# TYPE janus_migration_duration_seconds summary\n")
	mkeys := make([]string, 0, len(migrationDurCount))
	for st := range migrationDurCount {
		mkeys = append(mkeys, st)
	}
	sort.Strings(mkeys)
	for _, st := range mkeys {
		fmt.Fprintf(w, "janus_migration_duration_seconds_sum{state=\"%s\"} %s\n", escapeLabel(st), formatFloat(migrationDurSum[st]))
		fmt.Fprintf(w, "janus_migration_duration_seconds_count{state=\"%s\"} %d\n", escapeLabel(st), migrationDurCount[st])
	}

	fmt.Fprint(w, "\n# HELP janus_migrations_total Migration terminal outcomes.\n")
	fmt.Fprint(w, "# TYPE janus_migrations_total counter\n")
	tkeys := make([]string, 0, len(migrationTotal))
	for st := range migrationTotal {
		tkeys = append(tkeys, st)
	}
	sort.Strings(tkeys)
	for _, st := range tkeys {
		fmt.Fprintf(w, "janus_migrations_total{state=\"%s\"} %d\n", escapeLabel(st), migrationTotal[st])
	}

	fmt.Fprint(w, "\n# HELP janus_auth_failures_total Rejected authentication/authorization attempts by reason.\n")
	fmt.Fprint(w, "# TYPE janus_auth_failures_total counter\n")
	akeys := make([]string, 0, len(authFailures))
	for reason := range authFailures {
		akeys = append(akeys, reason)
	}
	sort.Strings(akeys)
	for _, reason := range akeys {
		fmt.Fprintf(w, "janus_auth_failures_total{reason=\"%s\"} %d\n", escapeLabel(reason), authFailures[reason])
	}

	fmt.Fprint(w, "\n# HELP janus_audit_write_errors_total Failed audit-log append attempts.\n")
	fmt.Fprint(w, "# TYPE janus_audit_write_errors_total counter\n")
	for kind, count := range auditFailures {
		fmt.Fprintf(w, "janus_audit_write_errors_total{kind=\"%s\"} %d\n", escapeLabel(kind), count)
	}
}
