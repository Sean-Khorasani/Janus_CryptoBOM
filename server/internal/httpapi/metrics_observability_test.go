package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type metricsObservabilityMock struct {
	handlerMockStore
}

func (m *metricsObservabilityMock) Overview(_ context.Context, _ string) (*store.Overview, error) {
	return &store.Overview{Assets: 3, Components: 7, Findings: 4, CriticalFindings: 1, HighFindings: 2, StalledAgents: 1, ReadinessScore: 70}, nil
}

func (m *metricsObservabilityMock) FindingSeverityStatusCounts(_ context.Context) ([]store.FindingStatusCount, error) {
	return []store.FindingStatusCount{{Severity: 5, Status: "open", Count: 1}}, nil
}

func (m *metricsObservabilityMock) PoolStat() store.PoolStats {
	return store.PoolStats{Acquired: 1, Idle: 2, Total: 3, Max: 10}
}

func (m *metricsObservabilityMock) GetLLMUsage(_ context.Context) (*store.LLMUsage, error) {
	return &store.LLMUsage{}, nil
}

func (m *metricsObservabilityMock) OperationalMetrics(_ context.Context) (*store.OperationalMetrics, error) {
	return &store.OperationalMetrics{
		Tenants: []store.TenantMetric{{TenantID: "acme", Assets: 2, OpenFindings: 3, CriticalOpen: 1, HighOpen: 1, NotificationRoutes: 2}},
		Queues: []store.QueueMetric{
			{Queue: "agent_commands", State: "queued", Count: 2},
			{Queue: "migration_commands", State: "pending", Count: 1},
			{Queue: "notification_deliveries", State: "retrying", Count: 3},
		},
		IngestLagSeconds:       12.5,
		ProgressEventsEstimate: 42,
	}, nil
}

func (m *metricsObservabilityMock) GetCertHealth(_ context.Context) (*store.CertHealth, error) {
	return &store.CertHealth{Expired: 1, Expiring30: 2, Expiring90: 4, TotalTracked: 9}, nil
}

func (m *metricsObservabilityMock) CrisisResponseMetrics(_ context.Context) ([]store.CrisisTenantMetrics, error) {
	return []store.CrisisTenantMetrics{
		{
			TenantID:          "acme",
			PlansByStatus:     map[string]int64{"active": 1},
			ActionsByStatus:   map[string]int64{"open": 2, "in_progress": 1, "blocked": 1, "done": 1},
			ContainmentActive: 1, AutoActionsPendingCommand: 2, CriticalBusinessServicesAffected: 3,
			PendingLinkedCases: 2, OldestOpenPlanAgeSeconds: 3600, SLABreachedActions: 2,
		},
	}, nil
}

func TestMetricsExposeTenantQueuesLagAndCertificates(t *testing.T) {
	api := newTestAPI(&handlerMockStore{})
	api.store = &metricsObservabilityMock{}
	rr := httptest.NewRecorder()
	api.metrics(rr, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rr.Code, rr.Body.String())
	}
	out := rr.Body.String()
	for _, want := range []string{
		"janus_build_info{version=",
		`janus_tenant_assets{tenant="acme"} 2`,
		`janus_tenant_open_findings{tenant="acme"} 3`,
		`janus_tenant_critical_findings{tenant="acme"} 1`,
		`janus_tenant_notification_routes{tenant="acme"} 2`,
		`janus_queue_depth{queue="agent_commands",state="queued"} 2`,
		`janus_queue_depth{queue="migration_commands",state="pending"} 1`,
		`janus_queue_depth{queue="notification_deliveries",state="retrying"} 3`,
		"janus_ingest_lag_seconds 12",
		"janus_progress_events_estimate 42",
		`janus_certificates_tracked{state="expired"} 1`,
		`janus_certificates_tracked{state="expiring_30d"} 2`,
		`janus_certificates_tracked{state="total"} 9`,
		`janus_crisis_plans{tenant="acme",status="active"} 1`,
		`janus_crisis_plans{tenant="acme",status="resolved"} 0`,
		`janus_crisis_actions{tenant="acme",status="open"} 2`,
		`janus_crisis_actions{tenant="acme",status="in_progress"} 1`,
		`janus_crisis_actions{tenant="acme",status="blocked"} 1`,
		`janus_crisis_actions{tenant="acme",status="done"} 1`,
		`janus_crisis_actions{tenant="acme",status="dismissed"} 0`,
		`janus_crisis_containment_active{tenant="acme"} 1`,
		`janus_crisis_auto_actions_pending_command{tenant="acme"} 2`,
		`janus_crisis_critical_business_services{tenant="acme"} 3`,
		`janus_crisis_pending_linked_cases{tenant="acme"} 2`,
		`janus_crisis_oldest_open_plan_age_seconds{tenant="acme"} 3600`,
		`janus_crisis_sla_breached_actions{tenant="acme"} 2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics missing %q\n%s", want, out)
		}
	}
}
