package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/crisis"
	"github.com/janus-cbom/janus/server/internal/store"
)

func TestCrisisTrafficBlocksLifecycleValidationAndAgentPolicy(t *testing.T) {
	st := newCrisisMockStore()
	api := newCrisisTestAPI(st)
	rec := httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"qday_public_key"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	base := "/api/crisis/plans/" + plan.PlanID + "/traffic-blocks"
	do := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		api.crisisPlanByID(r, iamCtxRequest(method, path, body, "op-a", "operator", "tenant-a"))
		return r
	}
	decodeView := func(r *httptest.ResponseRecorder) crisisTrafficBlocksView {
		t.Helper()
		var view crisisTrafficBlocksView
		if err := json.Unmarshal(r.Body.Bytes(), &view); err != nil {
			t.Fatalf("decode view: %v (%s)", err, r.Body.String())
		}
		return view
	}

	r := do(http.MethodGet, base, "")
	if r.Code != http.StatusOK {
		t.Fatalf("GET traffic blocks = %d %s", r.Code, r.Body.String())
	}
	view := decodeView(r)
	if view.PlanID != plan.PlanID || len(view.Rules) != 0 || view.PolicyVersion != crisis.TrafficPolicyNone ||
		view.ContainmentActive || view.Effective {
		t.Fatalf("initial traffic view = %+v", view)
	}
	if r := do(http.MethodPatch, base, `{"rules":[]}`); r.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PATCH traffic blocks = %d", r.Code)
	}
	if r := do(http.MethodGet, "/api/crisis/plans/missing/traffic-blocks", ""); r.Code != http.StatusNotFound {
		t.Fatalf("missing plan = %d %s", r.Code, r.Body.String())
	}
	cross := httptest.NewRecorder()
	api.crisisPlanByID(cross, iamCtxRequest(http.MethodGet, base, "", "op-b", "operator", "tenant-b"))
	if cross.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant GET = %d %s", cross.Code, cross.Body.String())
	}

	var tooMany strings.Builder
	tooMany.WriteString(`{"rules":[`)
	for i := 0; i < crisis.MaxTrafficBlocks+1; i++ {
		if i > 0 {
			tooMany.WriteString(",")
		}
		tooMany.WriteString(`{"cidr":"203.0.113.7"}`)
	}
	tooMany.WriteString(`]}`)
	for _, tc := range []struct {
		body string
		msg  string
	}{
		{`{bad`, "invalid JSON body"},
		{`{}`, "rules array is required"},
		{`{"rules":null}`, "rules array is required"},
		{`{"rules":[{"cidr":"203.0.113.7","bogus":true}]}`, "invalid JSON body"},
		{`{"rules":[]} trailing`, "invalid JSON body"},
		{`{"rules":[{"cidr":"0.0.0.0/0"}]}`, "too broad"},
		{`{"rules":[{"cidr":"127.0.0.1"}]}`, "loopback"},
		{`{"rules":[{"cidr":"203.0.113.7","protocol":"tcp","port":70000}]}`, "port must be"},
		{`{"rules":[{"cidr":"203.0.113.7","port":443}]}`, "port requires protocol"},
		{tooMany.String(), "at most 64"},
	} {
		r := do(http.MethodPut, base, tc.body)
		if r.Code != http.StatusBadRequest || !strings.Contains(r.Body.String(), tc.msg) {
			t.Fatalf("validation %q = %d %s, want 400 containing %q", tc.body[:min(len(tc.body), 60)], r.Code, r.Body.String(), tc.msg)
		}
	}

	validBody := `{"rules":[{"cidr":"203.0.113.9","direction":"inbound","protocol":"tcp","port":443},{"cidr":"198.51.100.0/24"}]}`
	r = do(http.MethodPut, base, validBody)
	if r.Code != http.StatusOK {
		t.Fatalf("PUT traffic blocks = %d %s", r.Code, r.Body.String())
	}
	view = decodeView(r)
	wantRules := []crisis.TrafficBlock{
		{CIDR: "198.51.100.0/24", Direction: "both", Protocol: "any", Port: 0},
		{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443},
	}
	if len(view.Rules) != 2 || view.Rules[0] != wantRules[0] || view.Rules[1] != wantRules[1] ||
		view.PolicyVersion != crisis.TrafficPolicyVersion(wantRules) || view.Effective || view.ContainmentActive {
		t.Fatalf("updated traffic view = %+v", view)
	}
	updateAudits := 0
	var lastAudit store.AuditLog
	for _, audit := range st.audits {
		if audit.Action == "CRISIS_TRAFFIC_BLOCKS_UPDATE" {
			updateAudits++
			lastAudit = audit
		}
	}
	if updateAudits != 1 || !strings.Contains(lastAudit.Details, "rules=2") ||
		!strings.Contains(lastAudit.Details, "effective=false") ||
		!strings.Contains(lastAudit.Details, "policy_version="+view.PolicyVersion) {
		t.Fatalf("audits = %+v", st.audits)
	}

	// Rules stay staged (not agent-effective) until containment is active.
	version, activeRules, err := api.activeCrisisTrafficPolicyForTenant(context.Background(), "tenant-a")
	if err != nil || version != crisis.TrafficPolicyNone || len(activeRules) != 0 {
		t.Fatalf("staged active traffic policy = %q %+v err=%v", version, activeRules, err)
	}
	// Create a second plan with an IPv6 rule and activate both.
	rec = httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"rsa_broken"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create second plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan2 crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan2); err != nil {
		t.Fatal(err)
	}
	if r := do(http.MethodPut, "/api/crisis/plans/"+plan2.PlanID+"/traffic-blocks", `{"rules":[{"cidr":"2001:db8::1"}]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT plan2 traffic blocks = %d %s", r.Code, r.Body.String())
	}
	for _, id := range []string{plan.PlanID, plan2.PlanID} {
		r := httptest.NewRecorder()
		api.crisisPlanByID(r, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+id+"/containment/activate", "", "op-a", "operator", "tenant-a"))
		if r.Code != http.StatusOK {
			t.Fatalf("activate containment %s = %d %s", id, r.Code, r.Body.String())
		}
	}
	version, activeRules, err = api.activeCrisisTrafficPolicyForTenant(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	wantMerged := []crisis.TrafficBlock{
		{CIDR: "198.51.100.0/24", Direction: "both", Protocol: "any", Port: 0},
		{CIDR: "2001:db8::1/128", Direction: "both", Protocol: "any", Port: 0},
		{CIDR: "203.0.113.9/32", Direction: "inbound", Protocol: "tcp", Port: 443},
	}
	if version != crisis.TrafficPolicyVersion(wantMerged) || len(activeRules) != 3 ||
		activeRules[0] != wantMerged[0] || activeRules[1] != wantMerged[1] || activeRules[2] != wantMerged[2] {
		t.Fatalf("merged active traffic policy = %q %+v want %+v", version, activeRules, wantMerged)
	}
	if r := do(http.MethodGet, base, ""); r.Code != http.StatusOK || !decodeView(r).Effective || !decodeView(r).ContainmentActive {
		t.Fatalf("active view = %d %+v", r.Code, decodeView(r))
	}
	// Plan GET includes rule set and derived active flag.
	r = do(http.MethodGet, "/api/crisis/plans/"+plan.PlanID, "")
	if r.Code != http.StatusOK {
		t.Fatalf("GET plan = %d %s", r.Code, r.Body.String())
	}
	var loaded crisis.Plan
	if err := json.Unmarshal(r.Body.Bytes(), &loaded); err != nil {
		t.Fatal(err)
	}
	if len(loaded.TrafficBlocks) != 2 || loaded.TrafficPolicyVersion != crisis.TrafficPolicyVersion(wantRules) || !loaded.TrafficBlockingActive {
		t.Fatalf("loaded plan traffic state = %+v", loaded)
	}
	// Resolving one plan removes its rules from the active policy.
	r = httptest.NewRecorder()
	api.crisisPlanByID(r, iamCtxRequest(http.MethodPut, "/api/crisis/plans/"+plan.PlanID, `{"status":"resolved"}`, "op-a", "operator", "tenant-a"))
	if r.Code != http.StatusOK {
		t.Fatalf("resolve plan = %d %s", r.Code, r.Body.String())
	}
	version, activeRules, err = api.activeCrisisTrafficPolicyForTenant(context.Background(), "tenant-a")
	if err != nil || version != crisis.TrafficPolicyVersion([]crisis.TrafficBlock{{CIDR: "2001:db8::1", Direction: "both", Protocol: "any", Port: 0}}) ||
		len(activeRules) != 1 || activeRules[0].CIDR != "2001:db8::1/128" {
		t.Fatalf("after resolve active policy = %q %+v err=%v", version, activeRules, err)
	}
	if r := do(http.MethodPut, base, `{"rules":[]}`); r.Code != http.StatusConflict ||
		!strings.Contains(r.Body.String(), "resolved") {
		t.Fatalf("PUT resolved plan = %d %s", r.Code, r.Body.String())
	}
	// Reopening/reverting containment clears effective rules; staged rules stay.
	r = httptest.NewRecorder()
	api.crisisPlanByID(r, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan2.PlanID+"/containment/revert", "", "op-a", "operator", "tenant-a"))
	if r.Code != http.StatusOK {
		t.Fatalf("revert containment = %d %s", r.Code, r.Body.String())
	}
	version, activeRules, err = api.activeCrisisTrafficPolicyForTenant(context.Background(), "tenant-a")
	if err != nil || version != crisis.TrafficPolicyNone || len(activeRules) != 0 {
		t.Fatalf("after revert active policy = %q %+v err=%v", version, activeRules, err)
	}
	// Clearing rules on an active plan is supported.
	rec = httptest.NewRecorder()
	api.crisisPlans(rec, iamCtxRequest(http.MethodPost, "/api/crisis/plans", `{"scenario_id":"sha1_broken"}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("create third plan = %d %s", rec.Code, rec.Body.String())
	}
	var plan3 crisis.Plan
	if err := json.Unmarshal(rec.Body.Bytes(), &plan3); err != nil {
		t.Fatal(err)
	}
	base3 := "/api/crisis/plans/" + plan3.PlanID + "/traffic-blocks"
	if r := do(http.MethodPut, base3, `{"rules":[{"cidr":"203.0.113.10","direction":"outbound","protocol":"udp","port":53}]}`); r.Code != http.StatusOK {
		t.Fatalf("PUT plan3 traffic blocks = %d %s", r.Code, r.Body.String())
	}
	r = httptest.NewRecorder()
	api.crisisPlanByID(r, iamCtxRequest(http.MethodPost, "/api/crisis/plans/"+plan3.PlanID+"/containment/activate", "", "op-a", "operator", "tenant-a"))
	if r.Code != http.StatusOK {
		t.Fatalf("activate plan3 = %d %s", r.Code, r.Body.String())
	}
	if r := do(http.MethodPut, base3, `{"rules":[]}`); r.Code != http.StatusOK {
		t.Fatalf("clear plan3 rules = %d %s", r.Code, r.Body.String())
	}
	version, activeRules, err = api.activeCrisisTrafficPolicyForTenant(context.Background(), "tenant-a")
	if err != nil || version != crisis.TrafficPolicyNone || len(activeRules) != 0 {
		t.Fatalf("cleared active rules = %q %+v err=%v", version, activeRules, err)
	}
	if got := fmt.Sprintf("%d", len(st.audits)); got == "0" {
		t.Fatal("expected audits")
	}
}
