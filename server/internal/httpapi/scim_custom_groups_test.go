package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func seedSCIMUsers(t *testing.T, st *scimMockStore) {
	t.Helper()
	users := []*store.LocalUser{
		{Username: "admin1", PasswordHash: "!sso", Role: "admin", TenantID: "tenant-a", Status: "active"},
		{Username: "alice", PasswordHash: "!sso", Role: "viewer", TenantID: "tenant-a", Status: "active"},
		{Username: "bob", PasswordHash: "!sso", Role: "operator", TenantID: "tenant-a", Status: "active"},
		{Username: "carol", PasswordHash: "!sso", Role: "viewer", TenantID: "tenant-a", Status: "active"},
		{Username: "other-admin", PasswordHash: "!sso", Role: "admin", TenantID: "tenant-b", Status: "active"},
		{Username: "other-viewer", PasswordHash: "!sso", Role: "viewer", TenantID: "tenant-b", Status: "active"},
	}
	for _, u := range users {
		if err := st.UpsertLocalUser(context.Background(), u); err != nil {
			t.Fatal(err)
		}
	}
}

func scimUserGroupID(t *testing.T, st *scimMockStore, username string) string {
	t.Helper()
	u, err := st.GetLocalUser(context.Background(), username)
	if err != nil || u == nil {
		t.Fatalf("load user %s: %v", username, err)
	}
	if u.PermissionGroupID == nil {
		return ""
	}
	return *u.PermissionGroupID
}

func TestSCIMCustomGroupLifecycleAndMembership(t *testing.T) {
	st := newSCIMMockStore()
	seedSCIMUsers(t, st)
	api := &API{store: st, revoked: newRevocationCache()}
	h := RequireRole([]string{"admin"})(http.HandlerFunc(api.scimDispatch))

	// Validation and role gates.
	rec := scimDo(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"SOC Analysts"}`, "admin-a", "operator", "tenant-a")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("operator POST group = %d, want 403", rec.Code)
	}
	for _, tc := range []struct {
		body string
		code int
		text string
	}{
		{`not-json`, 400, "invalidSyntax"},
		{`{"displayName":""}`, 400, "displayName"},
		{fmt.Sprintf(`{"displayName":"%s"}`, strings.Repeat("n", 65)), 400, "displayName"},
		{`{"displayName":"operator"}`, 409, "conflicts with a fixed role group"},
		{`{"displayName":"Bad Perm","urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"permissions":["unknown:perm"]}}`, 400, "unknown permission"},
		{`{"displayName":"Bad Dept","urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"departmentId":"missing-dept","permissions":["inventory:read"]}}`, 400, "unknown department_id"},
		{`{"displayName":"Dept Bad Perm","urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"departmentId":"dept-root","permissions":["policies:read"]}}`, 400, "only support inventory"},
		{`{"displayName":"Admin Member","members":[{"value":"admin1"}]}`, 400, "cannot be assigned to admin users"},
		{`{"displayName":"Missing Member","members":[{"value":"missing-user"}]}`, 400, "member not found"},
	} {
		rec = scimDo(t, h, http.MethodPost, "/scim/v2/Groups", tc.body, "admin-a", "admin", "tenant-a")
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("bad POST group %q = %d %s, want %d containing %q", tc.body, rec.Code, rec.Body.String(), tc.code, tc.text)
		}
	}
	st.departments["tenant-a|dept-root"] = &store.Department{DepartmentID: "dept-root", TenantID: "tenant-a", Code: "eng", Name: "Engineering"}

	// Create custom group with members + extension permissions (sorted/deduped).
	createBody := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group","urn:janus:params:scim:schemas:extension:janus:2.0:Group"],"displayName":"SOC Analysts","members":[{"value":"alice"}],"urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"description":"Triage tier","permissions":["cases:read","findings:read","cases:read"]}}`
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Groups", createBody, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create custom group = %d %s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); !strings.HasSuffix(loc, "/scim/v2/Groups/pg-1") {
		t.Fatalf("create group Location = %q", loc)
	}
	var created scimGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID != "pg-1" || created.DisplayName != "SOC Analysts" || len(created.Members) != 1 || created.Members[0].Display != "alice" ||
		created.Extension == nil || created.Extension.Description != "Triage tier" ||
		strings.Join(created.Extension.Permissions, ",") != "cases:read,findings:read" ||
		len(created.Schemas) != 2 || created.Schemas[1] != scimJanusGroupExtension {
		t.Fatalf("created custom group = %+v", created)
	}
	if got := scimUserGroupID(t, st, "alice"); got != "pg-1" {
		t.Fatalf("alice permission group = %q, want pg-1", got)
	}
	if st.overrideTime.IsZero() {
		t.Fatal("membership change did not revoke alice sessions")
	}
	// Duplicate displayName conflicts.
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Groups", `{"displayName":"SOC Analysts"}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate custom group = %d %s", rec.Code, rec.Body.String())
	}

	// Department-scoped custom group is accepted with scoped permissions.
	rec = scimDo(t, h, http.MethodPost, "/scim/v2/Groups",
		`{"displayName":"Inventory Eng","urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"departmentId":"dept-root","permissions":["inventory:read","cases:read"]}}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create department-scoped group = %d %s", rec.Code, rec.Body.String())
	}
	var deptGroup scimGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &deptGroup); err != nil {
		t.Fatal(err)
	}
	if deptGroup.Extension == nil || deptGroup.Extension.DepartmentID != "dept-root" || strings.Join(deptGroup.Extension.Permissions, ",") != "cases:read,inventory:read" {
		t.Fatalf("department group extension = %+v", deptGroup.Extension)
	}

	// List includes fixed roles + custom groups; filter works; cross-tenant isolation.
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups", "", "admin-a", "admin", "tenant-a")
	var list scimListResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 5 {
		t.Fatalf("tenant-a groups total = %d, want 5 (%s)", list.TotalResults, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "other-viewer") || strings.Contains(rec.Body.String(), "tenant-b") {
		t.Fatalf("group list leaked tenant-b: %s", rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Groups?filter=displayName%20eq%20%22SOC%20Analysts%22`, "", "admin-a", "admin", "tenant-a")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 1 || !strings.Contains(rec.Body.String(), `"id":"pg-1"`) {
		t.Fatalf("filtered custom group = %d %s", list.TotalResults, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, `/scim/v2/Groups?filter=id%20eq%20%22`+deptGroup.ID+`%22`, "", "admin-a", "admin", "tenant-a")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 1 {
		t.Fatalf("id filtered custom group = %+v", list)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/pg-1", "", "admin-b", "admin", "tenant-b")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant get custom group = %d", rec.Code)
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups", "", "admin-b", "admin", "tenant-b")
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if list.TotalResults != 3 {
		t.Fatalf("tenant-b groups total = %d, want 3", list.TotalResults)
	}

	// GET custom group.
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET custom group = %d", rec.Code)
	}
	var got scimGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.ID != "pg-1" || len(got.Members) != 1 || got.Members[0].Display != "alice" || len(got.Extension.Permissions) != 2 {
		t.Fatalf("GET custom group body = %+v", got)
	}

	// PUT renames without extension (preserves permission/dept/description) and replaces members.
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/pg-1",
		`{"displayName":"SOC Analysts Updated","members":[{"value":"bob"}]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT custom group = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "SOC Analysts Updated" || got.Extension == nil ||
		strings.Join(got.Extension.Permissions, ",") != "cases:read,findings:read" || got.Extension.Description != "Triage tier" ||
		len(got.Members) != 1 || got.Members[0].Display != "bob" {
		t.Fatalf("PUT custom group result = %+v", got)
	}
	if scimUserGroupID(t, st, "alice") != "" || scimUserGroupID(t, st, "bob") != "pg-1" {
		t.Fatalf("PUT membership alice=%q bob=%q", scimUserGroupID(t, st, "alice"), scimUserGroupID(t, st, "bob"))
	}
	// PUT duplicate or reserved fixed-role names conflict.
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/pg-1", `{"displayName":"Inventory Eng","members":[]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("PUT duplicate group name = %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/pg-1", `{"displayName":"operator","members":[]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "conflicts with a fixed role group") {
		t.Fatalf("PUT reserved group name = %d %s", rec.Code, rec.Body.String())
	}
	// PUT with extension updates permissions/description/department.
	rec = scimDo(t, h, http.MethodPut, "/scim/v2/Groups/pg-1",
		`{"displayName":"SOC Analysts Updated","members":[{"value":"bob"}],"urn:janus:params:scim:schemas:extension:janus:2.0:Group":{"description":"Updated","permissions":["inventory:read"],"departmentId":"dept-root"}}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT custom group extension = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Extension == nil || got.Extension.DepartmentID != "dept-root" || got.Extension.Description != "Updated" || strings.Join(got.Extension.Permissions, ",") != "inventory:read" {
		t.Fatalf("PUT extension result = %+v", got.Extension)
	}

	// PATCH membership add/remove/replace, rename and extension attribute updates.
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/pg-1",
		`{"Operations":[
			{"op":"add","path":"members","value":[{"value":"carol"}]},
			{"op":"replace","path":"displayName","value":"SOC Tier 1"},
			{"op":"replace","path":"urn:janus:params:scim:schemas:extension:janus:2.0:Group:permissions","value":["findings:write","inventory:read"]}
		]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH custom group = %d %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "SOC Tier 1" || len(got.Members) != 2 || strings.Join(got.Extension.Permissions, ",") != "findings:write,inventory:read" {
		t.Fatalf("PATCH custom group result = %+v", got)
	}
	if scimUserGroupID(t, st, "carol") != "pg-1" || scimUserGroupID(t, st, "bob") != "pg-1" {
		t.Fatalf("PATCH add membership bob=%q carol=%q", scimUserGroupID(t, st, "bob"), scimUserGroupID(t, st, "carol"))
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/pg-1",
		`{"Operations":[{"op":"remove","path":"members[value eq \"`+scimUserIDForTest(t, st, "carol")+`\"]"}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH remove member = %d %s", rec.Code, rec.Body.String())
	}
	if scimUserGroupID(t, st, "carol") != "" || scimUserGroupID(t, st, "bob") != "pg-1" {
		t.Fatalf("PATCH remove membership bob=%q carol=%q", scimUserGroupID(t, st, "bob"), scimUserGroupID(t, st, "carol"))
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/pg-1",
		`{"Operations":[{"op":"replace","value":{"members":[{"value":"alice"}],"displayName":"SOC Tier 1b"}}]}`,
		"admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH pathless value = %d %s", rec.Code, rec.Body.String())
	}
	if scimUserGroupID(t, st, "bob") != "" || scimUserGroupID(t, st, "alice") != "pg-1" {
		t.Fatalf("PATCH replace membership alice=%q bob=%q", scimUserGroupID(t, st, "alice"), scimUserGroupID(t, st, "bob"))
	}
	// Invalid patch values leave the group unchanged.
	for _, tc := range []struct {
		body string
		code int
		text string
	}{
		{`{"Operations":[{"op":"add","path":"members","value":[{"value":"admin1"}]}]}`, 400, "cannot be assigned to admin users"},
		{`{"Operations":[{"op":"replace","path":"urn:janus:params:scim:schemas:extension:janus:2.0:Group:permissions","value":["unknown:perm"]}]}`, 400, "unknown permission"},
		{`{"Operations":[{"op":"replace","path":"unknown","value":"x"}]}`, 400, "can be patched"},
		{`{"Operations":[{"op":"remove","path":"displayName"}]}`, 400, "cannot be removed"},
		{`{"Operations":[{"op":"replace","path":"displayName","value":"admin"}]}`, 409, "conflicts with a fixed role group"},
		{`{"Operations":[{"op":"bogus","path":"members","value":[]}]}`, 400, "op must be"},
	} {
		rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/pg-1", tc.body, "admin-a", "admin", "tenant-a")
		if rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.text) {
			t.Fatalf("bad custom PATCH %q = %d %s, want %d containing %q", tc.body, rec.Code, rec.Body.String(), tc.code, tc.text)
		}
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.DisplayName != "SOC Tier 1b" || strings.Join(got.Extension.Permissions, ",") != "findings:write,inventory:read" || len(got.Members) != 1 || got.Members[0].Display != "alice" {
		t.Fatalf("group changed after invalid PATCH: %+v", got)
	}

	// DELETE blocked while assigned to users or active API tokens.
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "assigned to users or API tokens") {
		t.Fatalf("DELETE assigned group = %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodPatch, "/scim/v2/Groups/pg-1", `{"Operations":[{"op":"replace","path":"members","value":[]}]}`, "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusOK || scimUserGroupID(t, st, "alice") != "" {
		t.Fatalf("PATCH clear members = %d %s alice=%q", rec.Code, rec.Body.String(), scimUserGroupID(t, st, "alice"))
	}
	groupID := "pg-1"
	st.tokensByID["tok-pg"] = &store.APIToken{TokenID: "tok-pg", TenantID: "tenant-a", Role: "viewer", PermissionGroupID: &groupID}
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusConflict {
		t.Fatalf("DELETE group with active token = %d %s", rec.Code, rec.Body.String())
	}
	revoked := time.Now()
	st.tokensByID["tok-pg"].RevokedAt = &revoked
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE unassigned custom group = %d %s", rec.Code, rec.Body.String())
	}
	rec = scimDo(t, h, http.MethodGet, "/scim/v2/Groups/pg-1", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET deleted custom group = %d", rec.Code)
	}
	// Fixed role group deletion remains 405; unknown custom group 404.
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/admin", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE fixed role group = %d", rec.Code)
	}
	rec = scimDo(t, h, http.MethodDelete, "/scim/v2/Groups/pg-missing", "", "admin-a", "admin", "tenant-a")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("DELETE missing custom group = %d", rec.Code)
	}

	// Audit trail covers custom group lifecycle without cross-tenant leakage.
	actions := map[string]int{}
	for _, al := range st.audit {
		actions[al.Action]++
		if strings.Contains(al.Details, "tenant-b") || strings.Contains(al.Details, "other-admin") {
			t.Fatalf("custom group audit leaked tenant-b: %+v", al)
		}
	}
	for _, action := range []string{"SCIM_GROUP_CREATE", "SCIM_GROUP_REPLACE", "SCIM_GROUP_PATCH", "SCIM_GROUP_DELETE"} {
		if actions[action] == 0 {
			t.Fatalf("missing audit action %s: %v", action, actions)
		}
	}
}

func scimUserIDForTest(t *testing.T, st *scimMockStore, username string) string {
	t.Helper()
	u, err := st.GetLocalUser(context.Background(), username)
	if err != nil || u == nil {
		t.Fatalf("load user %s: %v", username, err)
	}
	return u.UserID
}
