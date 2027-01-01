package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCaseSLAPoliciesAPIAndAutoDue(t *testing.T) {
	st := newSOCCaseMockStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Defaults for all four priorities when no overrides exist.
	w := httptest.NewRecorder()
	api.caseSLAPolicies(w, iamCtxRequest(http.MethodGet, "/api/cases/sla-policies", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "4" {
		t.Fatalf("GET SLA policies = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	var views []caseSLAPolicyView
	if err := json.Unmarshal(w.Body.Bytes(), &views); err != nil {
		t.Fatal(err)
	}
	if len(views) != 4 || views[0].Priority != "low" || views[3].Priority != "critical" ||
		views[2].ResolutionHours != 0 || views[2].EscalationCooldownMinutes != 240 || views[2].Configured {
		t.Fatalf("default SLA views = %+v", views)
	}
	w = httptest.NewRecorder()
	api.caseSLAPolicies(w, iamCtxRequest(http.MethodPost, "/api/cases/sla-policies", "{}", "root", "admin", "tenant-a"))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST SLA policies collection = %d", w.Code)
	}

	// Non-admin writes are forbidden.
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodPut, "/api/cases/sla-policies/high", `{"resolution_hours":24}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator PUT SLA policy = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/sla-policies/high", "", "op", "operator", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("operator DELETE SLA policy = %d %s", w.Code, w.Body.String())
	}

	// Validation matrix.
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPut, "/api/cases/sla-policies/urgent", `{"resolution_hours":24}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/sla-policies/high", `not-json`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/sla-policies/high", `{"resolution_hours":0}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/sla-policies/high", `{"resolution_hours":721}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/sla-policies/high", `{"resolution_hours":24,"escalation_cooldown_minutes":4}`, http.StatusBadRequest},
		{http.MethodPut, "/api/cases/sla-policies/high", `{"resolution_hours":24,"escalation_cooldown_minutes":1441}`, http.StatusBadRequest},
		{http.MethodDelete, "/api/cases/sla-policies/high", "", http.StatusNotFound},
		{http.MethodGet, "/api/cases/sla-policies/urgent", "", http.StatusBadRequest},
		{http.MethodPost, "/api/cases/sla-policies/high", "{}", http.StatusMethodNotAllowed},
	} {
		w = httptest.NewRecorder()
		api.caseSLAPolicyItem(w, iamCtxRequest(tc.method, tc.path, tc.body, "root", "admin", "tenant-a"))
		if w.Code != tc.want {
			t.Fatalf("%s %s body=%q = %d %s, want %d", tc.method, tc.path, tc.body, w.Code, w.Body.String(), tc.want)
		}
	}

	// Upsert a high-priority policy and read it back.
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodPut, "/api/cases/sla-policies/high",
		`{"resolution_hours":24,"escalation_cooldown_minutes":60}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("PUT high SLA policy = %d %s", w.Code, w.Body.String())
	}
	var saved caseSLAPolicyView
	if err := json.Unmarshal(w.Body.Bytes(), &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Priority != "high" || saved.ResolutionHours != 24 || saved.EscalationCooldownMinutes != 60 ||
		!saved.Configured || saved.UpdatedBy != "root" || saved.UpdatedAt == nil {
		t.Fatalf("saved high SLA policy = %+v", saved)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "CASE_SLA_POLICY_UPDATE" || !strings.Contains(lastAudit.Details, "priority=high") ||
		!strings.Contains(lastAudit.Details, "resolution_hours=24") || !strings.Contains(lastAudit.Details, "escalation_cooldown_minutes=60") {
		t.Fatalf("SLA policy update audit = %+v", lastAudit)
	}
	// Cooldown 0 defaults to 240 minutes.
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodPut, "/api/cases/sla-policies/medium",
		`{"resolution_hours":8}`, "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"escalation_cooldown_minutes":240`) {
		t.Fatalf("PUT medium SLA policy default cooldown = %d %s", w.Code, w.Body.String())
	}
	// Tenant isolation: tenant-b sees defaults only.
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodGet, "/api/cases/sla-policies/high", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatalf("tenant-b SLA policy = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	api.caseSLAPolicies(w, iamCtxRequest(http.MethodGet, "/api/cases/sla-policies", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"priority":"high"`) ||
		!strings.Contains(w.Body.String(), `"resolution_hours":24`) ||
		!strings.Contains(w.Body.String(), `"configured":true`) {
		t.Fatalf("tenant-a SLA policies = %d %s", w.Code, w.Body.String())
	}

	// Case creation applies the matching policy when due_at is omitted.
	before := time.Now().UTC()
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"Policy case","priority":"high","queue":"incident"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create policy case = %d %s", w.Code, w.Body.String())
	}
	var created store.SOCCase
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.DueAt == nil {
		t.Fatalf("policy case missing due_at: %+v", created)
	}
	wantDue := before.Add(24 * time.Hour)
	if created.DueAt.Before(wantDue.Add(-2*time.Second)) || created.DueAt.After(wantDue.Add(2*time.Second)) {
		t.Fatalf("policy due_at = %v, want around %v", created.DueAt, wantDue)
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_CREATE" || !strings.Contains(last.Details, "sla_policy=true") {
		t.Fatalf("policy case audit = %+v", last)
	}
	// Explicit due_at overrides the policy and does not mark sla_policy.
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"Explicit due","priority":"high","queue":"incident","due_at":"2030-01-01T00:00:00Z"}`,
		"op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated || !strings.Contains(w.Body.String(), `"due_at":"2030-01-01T00:00:00Z"`) {
		t.Fatalf("create explicit due case = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; strings.Contains(last.Details, "sla_policy=true") {
		t.Fatalf("explicit due case audit unexpectedly set sla_policy: %+v", last)
	}
	// A priority without a configured policy keeps due_at unset.
	w = httptest.NewRecorder()
	api.socCases(w, iamCtxRequest(http.MethodPost, "/api/cases",
		`{"title":"No policy","priority":"low","queue":"triage"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusCreated {
		t.Fatalf("create no-policy case = %d %s", w.Code, w.Body.String())
	}
	var noPolicy store.SOCCase
	if err := json.Unmarshal(w.Body.Bytes(), &noPolicy); err != nil {
		t.Fatal(err)
	}
	if noPolicy.DueAt != nil || strings.Contains(st.audits[len(st.audits)-1].Details, "sla_policy=true") {
		t.Fatalf("no-policy case = %+v audit=%+v", noPolicy, st.audits[len(st.audits)-1])
	}

	// Deleting the policy returns to defaults.
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodDelete, "/api/cases/sla-policies/high", "", "root", "admin", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":true`) {
		t.Fatalf("DELETE high SLA policy = %d %s", w.Code, w.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "CASE_SLA_POLICY_DELETE" || !strings.Contains(last.Details, "priority=high") {
		t.Fatalf("SLA policy delete audit = %+v", last)
	}
	w = httptest.NewRecorder()
	api.caseSLAPolicyItem(w, iamCtxRequest(http.MethodGet, "/api/cases/sla-policies/high", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"configured":false`) ||
		!strings.Contains(w.Body.String(), `"escalation_cooldown_minutes":240`) {
		t.Fatalf("GET reset SLA policy = %d %s", w.Code, w.Body.String())
	}
}
