package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

type testSCIMBulkResult struct {
	Method   string          `json:"method"`
	BulkID   string          `json:"bulkId"`
	Location string          `json:"location"`
	Status   string          `json:"status"`
	Response json.RawMessage `json:"response"`
}

type testSCIMBulkResponse struct {
	Schemas    []string             `json:"schemas"`
	Operations []testSCIMBulkResult `json:"operations"`
}

func runSCIMBulk(t *testing.T, h http.Handler, body, user, role, tenant string) (testSCIMBulkResponse, string) {
	t.Helper()
	rec := scimDo(t, h, http.MethodPost, "/scim/v2/Bulk", body, user, role, tenant)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /Bulk = %d %s", rec.Code, rec.Body.String())
	}
	var out testSCIMBulkResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode bulk response: %v (%s)", err, rec.Body.String())
	}
	return out, rec.Body.String()
}

func TestSCIMBulkDiscoveryValidationAndRoleGate(t *testing.T) {
	st := newSCIMMockStore()
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	for _, role := range []string{"viewer", "operator"} {
		rec := scimDo(t, h, http.MethodPost, "/scim/v2/Bulk", `{"Operations":[]}`, "u", role, "tenant-a")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s bulk request = %d, want 403", role, rec.Code)
		}
	}
	rec := scimDo(t, h, http.MethodGet, "/scim/v2/ServiceProviderConfig", "", "admin-a", "admin", "tenant-a")
	var cfg map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cfg); err != nil {
		t.Fatal(err)
	}
	bulkCfg := cfg["bulk"].(map[string]any)
	if bulkCfg["supported"] != true || bulkCfg["maxOperations"] != float64(scimBulkMaxOps) || bulkCfg["maxPayloadSize"] != float64(scimBulkMaxPayloadBytes) {
		t.Fatalf("ServiceProviderConfig bulk = %v", bulkCfg)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Bulk", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /Bulk = %d, want 405", rec.Code)
	}
	for _, tc := range []struct {
		body string
		code int
		text string
	}{
		{"not-json", http.StatusBadRequest, "invalidSyntax"},
		{`{"Operations":[]}`, http.StatusBadRequest, "at least one operation"},
		{`{"failOnErrors":-1,"Operations":[{"method":"POST","path":"/Users","data":{"userName":"x"}}]}`, http.StatusBadRequest, "failOnErrors"},
		{`{"Operations":[{"method":"POST","bulkId":"u1","path":"/Users","data":{"userName":"a"}},{"method":"POST","bulkId":"u1","path":"/Users","data":{"userName":"b"}}]}`, http.StatusBadRequest, "duplicate bulkId"},
		{`{"Operations":[{"method":"POST","bulkId":"bad id","path":"/Users","data":{"userName":"a"}}]}`, http.StatusBadRequest, "bulkId must be"},
		{fmt.Sprintf(`{"Operations":[%s]}`, strings.TrimSuffix(strings.Repeat(`{"method":"POST","path":"/Users","data":{"userName":"x"}},`, scimBulkMaxOps+1), ",")), http.StatusRequestEntityTooLarge, "at most 100 operations"},
	} {
		rec := scimDo(t, h, http.MethodPost, "/scim/v2/Bulk", tc.body, "admin-a", "admin", "tenant-a")
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("invalid bulk request %.80s = %d %s, want %d containing %q", tc.body, rec.Code, rec.Body.String(), tc.code, tc.text)
		}
	}

	// Per-operation validation errors do not abort the bulk request.
	body := `{"Operations":[
		{"method":"GET","path":"/Users"},
		{"method":"POST","path":"/Widgets","data":{}},
		{"method":"PATCH","path":"/Users/bulkId:missing","data":{"Operations":[]}},
		{"method":"POST","path":"/Users","data":{"userName":"valid-after-errors"}}
	]}`
	out, raw := runSCIMBulk(t, h, body, "admin-a", "admin", "tenant-a")
	if len(out.Schemas) != 1 || out.Schemas[0] != scimBulkResponseSchema {
		t.Fatalf("bulk response schemas = %v raw=%s", out.Schemas, raw)
	}
	if len(out.Operations) != 4 {
		t.Fatalf("bulk operations = %d raw=%s", len(out.Operations), raw)
	}
	if out.Operations[0].Status != "400" || !strings.Contains(string(out.Operations[0].Response), "invalidSyntax") {
		t.Fatalf("GET op result = %+v", out.Operations[0])
	}
	if out.Operations[1].Status != "400" || !strings.Contains(string(out.Operations[1].Response), "invalidPath") {
		t.Fatalf("bad path op result = %+v", out.Operations[1])
	}
	if out.Operations[2].Status != "400" || !strings.Contains(string(out.Operations[2].Response), "unknown bulkId") {
		t.Fatalf("unknown bulkId op result = %+v", out.Operations[2])
	}
	if out.Operations[3].Status != "201" {
		t.Fatalf("valid-after-errors op result = %+v", out.Operations[3])
	}
	if u, _ := st.GetLocalUser(context.Background(), "valid-after-errors"); u == nil {
		t.Fatal("valid operation after per-op errors did not execute")
	}
	last := st.audit[len(st.audit)-1]
	if last.Action != "SCIM_BULK" || !strings.Contains(last.Details, "tenant=tenant-a operations=4 processed=4 errors=3") {
		t.Fatalf("SCIM_BULK audit = %+v", last)
	}
}

func TestSCIMBulkWorkflowBulkIDFailOnErrorsAndIsolation(t *testing.T) {
	st := newSCIMMockStore()
	adminSeed := &store.LocalUser{Username: "root-a", PasswordHash: "!sso", Role: "admin", TenantID: "tenant-a", Status: "active"}
	if err := st.UpsertLocalUser(context.Background(), adminSeed); err != nil {
		t.Fatal(err)
	}
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	body := `{"schemas":["urn:ietf:params:scim:api:messages:2.0:BulkRequest"],"Operations":[
		{"method":"POST","bulkId":"u1","path":"/Users","data":{"schemas":["urn:ietf:params:scim:api:messages:2.0:User"],"userName":"bulk-alice","emails":[{"value":"bulk-alice@example.test","primary":true}]}},
		{"method":"PATCH","path":"/Groups/operator","data":{"Operations":[{"op":"add","path":"members","value":[{"value":"bulkId:u1"}]}]}},
		{"method":"PATCH","path":"/Users/bulkId:u1","data":{"Operations":[{"op":"replace","path":"active","value":false},{"op":"replace","path":"externalId","value":"ext-bulk"}]}},
		{"method":"POST","bulkId":"u2","path":"/Users","data":{"userName":"bulk-bob"}},
		{"method":"DELETE","path":"/Users/bulkId:u2"},
		{"method":"POST","path":"/Users","data":{"userName":"bulk-alice"}}
	]}`
	out, raw := runSCIMBulk(t, h, body, "admin-a", "admin", "tenant-a")
	if len(out.Operations) != 6 {
		t.Fatalf("bulk ops = %d raw=%s", len(out.Operations), raw)
	}
	wantStatuses := []string{"201", "200", "200", "201", "204", "409"}
	for i, want := range wantStatuses {
		if out.Operations[i].Status != want {
			t.Fatalf("op %d status = %q, want %q (result=%+v raw=%s)", i, out.Operations[i].Status, want, out.Operations[i], raw)
		}
	}
	if out.Operations[0].BulkID != "u1" || !strings.Contains(out.Operations[0].Location, "/scim/v2/Users/") {
		t.Fatalf("create u1 result = %+v", out.Operations[0])
	}
	if out.Operations[3].BulkID != "u2" {
		t.Fatalf("create u2 result = %+v", out.Operations[3])
	}
	if !strings.Contains(string(out.Operations[5].Response), "uniqueness") {
		t.Fatalf("duplicate create error body = %s", string(out.Operations[5].Response))
	}
	alice, _ := st.GetLocalUser(context.Background(), "bulk-alice")
	if alice == nil || alice.Role != "operator" || alice.Status != "disabled" || alice.TenantID != "tenant-a" || alice.PasswordHash != scimPlaceholderPW {
		t.Fatalf("bulk-alice after bulk = %+v", alice)
	}
	if bob, _ := st.GetLocalUser(context.Background(), "bulk-bob"); bob != nil {
		t.Fatalf("bulk-bob should have been deleted: %+v", bob)
	}
	if profile, err := st.GetSCIMProfile(context.Background(), "bulk-alice"); err != nil || profile.ExternalID != "ext-bulk" || profile.Email != "bulk-alice@example.test" {
		t.Fatalf("bulk-alice profile = %+v err=%v", profile, err)
	}
	last := st.audit[len(st.audit)-1]
	if last.Action != "SCIM_BULK" || !strings.Contains(last.Details, "operations=6 processed=6 errors=1") {
		t.Fatalf("SCIM_BULK audit = %+v", last)
	}
	actions := map[string]int{}
	for _, al := range st.audit {
		actions[al.Action]++
	}
	if actions["SCIM_USER_CREATE"] != 2 || actions["SCIM_USER_UPDATE"] != 1 || actions["SCIM_USER_DELETE"] != 1 || actions["SCIM_GROUP_PATCH"] != 1 {
		t.Fatalf("nested SCIM audit actions = %v", actions)
	}

	// failOnErrors stops after the first failing operation.
	stopBody := `{"failOnErrors":1,"Operations":[
		{"method":"POST","path":"/Users","data":{"userName":"bulk-alice"}},
		{"method":"POST","path":"/Users","data":{"userName":"should-not-exist"}}
	]}`
	stopOut, _ := runSCIMBulk(t, h, stopBody, "admin-a", "admin", "tenant-a")
	if len(stopOut.Operations) != 1 || stopOut.Operations[0].Status != "409" {
		t.Fatalf("failOnErrors response = %+v", stopOut.Operations)
	}
	if u, _ := st.GetLocalUser(context.Background(), "should-not-exist"); u != nil {
		t.Fatal("failOnErrors did not stop before later operations")
	}

	// Without failOnErrors later operations run after errors.
	continueBody := `{"Operations":[
		{"method":"POST","path":"/Users","data":{"userName":"bulk-alice"}},
		{"method":"POST","path":"/Users","data":{"userName":"bulk-carol"}}
	]}`
	contOut, _ := runSCIMBulk(t, h, continueBody, "admin-a", "admin", "tenant-a")
	if len(contOut.Operations) != 2 || contOut.Operations[0].Status != "409" || contOut.Operations[1].Status != "201" {
		t.Fatalf("continue-on-error response = %+v", contOut.Operations)
	}
	carol, _ := st.GetLocalUser(context.Background(), "bulk-carol")
	if carol == nil {
		t.Fatal("bulk-carol not created")
	}

	// Cross-tenant bulk operations cannot touch tenant-a users.
	crossBody := fmt.Sprintf(`{"Operations":[{"method":"PATCH","path":"/Users/%s","data":{"Operations":[{"op":"replace","path":"active","value":false}]}}]}`, carol.UserID)
	crossOut, _ := runSCIMBulk(t, h, crossBody, "admin-b", "admin", "tenant-b")
	if len(crossOut.Operations) != 1 || crossOut.Operations[0].Status != "404" {
		t.Fatalf("cross-tenant bulk result = %+v", crossOut.Operations)
	}
	if still, _ := st.GetLocalUser(context.Background(), "bulk-carol"); still == nil || still.Status != "active" {
		t.Fatalf("cross-tenant bulk modified carol: %+v", still)
	}
}
