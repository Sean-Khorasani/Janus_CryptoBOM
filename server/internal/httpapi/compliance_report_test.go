package httpapi

import (
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

func TestComplianceReportHTMLShowsExceptions(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	html := complianceReportHTML(
		&store.Overview{ReadinessScore: 70},
		nil,
		nil,
		[]store.ComplianceException{{RuleID: "JANUS-PQC-001", AssetRef: "host-1", Reason: "approved waiver", Status: "active", ApprovedBy: "alice", ExpiresAt: &exp}},
		policy.Profile{Version: "test-profile"},
	)
	for _, want := range []string{"Compliance Exceptions", "JANUS-PQC-001", "approved waiver", "alice"} {
		if !strings.Contains(html, want) {
			t.Fatalf("report missing %q", want)
		}
	}
}

func TestComplianceReportExceptionSuppression(t *testing.T) {
	now := time.Now()
	findings := []store.Finding{
		{FindingID: "f1", Severity: 5, PolicyRuleID: "JANUS-PQC-001", AssetRef: "host-1"},
		{FindingID: "f2", Severity: 5, PolicyRuleID: "JANUS-PQC-001", AssetRef: "host-2"},
	}
	exceptions := []store.ComplianceException{{RuleID: "JANUS-PQC-001", AssetRef: "host-1", Status: "active"}}
	var effective []store.Finding
	for _, f := range findings {
		if store.ExceptionSuppresses(exceptions, f.PolicyRuleID, f.AssetRef, now) {
			continue
		}
		effective = append(effective, f)
	}
	if len(effective) != 1 || effective[0].FindingID != "f2" {
		t.Fatalf("effective findings = %+v", effective)
	}
}
