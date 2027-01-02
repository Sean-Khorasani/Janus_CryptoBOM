package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type fleetGroupMockStore struct {
	store.Store
	profiles map[string][]store.ConfigProfile
	groups   map[string]map[string]store.AgentGroup
	members  map[string][]store.AgentGroupMember
	audits   []store.AuditLog
	seq      int
}

func newFleetGroupMockStore() *fleetGroupMockStore {
	return &fleetGroupMockStore{
		profiles: map[string][]store.ConfigProfile{
			"tenant-a": {
				{ProfileID: "p-group", TenantID: "tenant-a", Name: "Group profile"},
				{ProfileID: "p-base", TenantID: "tenant-a", Name: "Base profile"},
			},
			"tenant-b": {{ProfileID: "p-other", TenantID: "tenant-b", Name: "Other tenant"}},
		},
		groups:  map[string]map[string]store.AgentGroup{},
		members: map[string][]store.AgentGroupMember{},
	}
}

func (m *fleetGroupMockStore) GetConfigProfilesForTenant(_ context.Context, tenantID string) ([]store.ConfigProfile, error) {
	return append([]store.ConfigProfile(nil), m.profiles[tenantID]...), nil
}

func (m *fleetGroupMockStore) ListAgentGroupsForTenant(_ context.Context, tenantID string) ([]store.AgentGroup, error) {
	out := []store.AgentGroup{}
	for _, g := range m.groups[tenantID] {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func (m *fleetGroupMockStore) GetAgentGroupForTenant(_ context.Context, tenantID, groupID string) (*store.AgentGroup, error) {
	if g, ok := m.groups[tenantID][groupID]; ok {
		cp := g
		return &cp, nil
	}
	return nil, pgx.ErrNoRows
}

func (m *fleetGroupMockStore) profileExists(tenantID, profileID string) bool {
	for _, p := range m.profiles[tenantID] {
		if p.ProfileID == profileID {
			return true
		}
	}
	return false
}

func (m *fleetGroupMockStore) CreateAgentGroupForTenant(_ context.Context, tenantID string, g *store.AgentGroup) error {
	if m.groups[tenantID] == nil {
		m.groups[tenantID] = map[string]store.AgentGroup{}
	}
	if g.GroupID == "" {
		m.seq++
		g.GroupID = fmt.Sprintf("grp-%d", m.seq)
	}
	if g.ProfileID != "" && !m.profileExists(tenantID, g.ProfileID) {
		return pgx.ErrNoRows
	}
	now := time.Now().UTC()
	existing, exists := m.groups[tenantID][g.GroupID]
	if exists {
		g.CreatedAt = existing.CreatedAt
		g.CreatedBy = existing.CreatedBy
	} else {
		g.CreatedAt = now
	}
	g.UpdatedAt = now
	g.TenantID = tenantID
	cp := *g
	m.groups[tenantID][g.GroupID] = cp
	return nil
}

func (m *fleetGroupMockStore) DeleteAgentGroupForTenant(_ context.Context, tenantID, groupID string) (bool, error) {
	if _, ok := m.groups[tenantID][groupID]; !ok {
		return false, nil
	}
	delete(m.groups[tenantID], groupID)
	return true, nil
}

func (m *fleetGroupMockStore) ListAgentGroupMembersForTenant(_ context.Context, tenantID, groupID string) ([]store.AgentGroupMember, error) {
	if _, ok := m.groups[tenantID][groupID]; !ok {
		return nil, pgx.ErrNoRows
	}
	return append([]store.AgentGroupMember(nil), m.members[tenantID+"|"+groupID]...), nil
}

func (m *fleetGroupMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFleetGroupsValidationRBACAndCRUD(t *testing.T) {
	st := newFleetGroupMockStore()
	api := &API{store: st}
	serve := func(method, path, body, user, role, tenant string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := iamCtxRequest(method, path, body, user, role, tenant)
		if strings.HasPrefix(path, "/api/fleet/groups/members") {
			api.fleetGroupMembers(rec, req)
		} else {
			api.fleetGroups(rec, req)
		}
		return rec
	}

	// Viewer can list but cannot mutate.
	rec := serve(http.MethodGet, "/api/fleet/groups", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" || rec.Header().Get("X-Total-Count") != "0" {
		t.Fatalf("empty list = %d %s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec := serve(http.MethodPost, "/api/fleet/groups", `{"name":"x","match_os":["linux"]}`, "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d, want 403", rec.Code)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/groups?id=grp-1", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE = %d, want 403", rec.Code)
	}
	if rec := serve(http.MethodPut, "/api/fleet/groups", `{}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT groups = %d, want 405", rec.Code)
	}

	// Validation matrix.
	for _, tc := range []struct {
		name string
		body string
		want int
		msg  string
	}{
		{"bad json", `{`, http.StatusBadRequest, "invalid JSON"},
		{"blank name", `{"name":"  ","match_os":["linux"]}`, http.StatusBadRequest, "name is required"},
		{"no selectors", `{"name":"Empty"}`, http.StatusBadRequest, "at least one selector"},
		{"blank selectors only", `{"name":"Empty","match_tags":[" ",""]}`, http.StatusBadRequest, "at least one selector"},
		{"priority high", `{"name":"P","priority":1001,"match_os":["linux"]}`, http.StatusBadRequest, "priority must be"},
		{"priority negative", `{"name":"P","priority":-3,"match_os":["linux"]}`, http.StatusBadRequest, "priority must be"},
		{"control tag", `{"name":"P","match_tags":["bad\u0007"]}`, http.StatusBadRequest, "control characters"},
		{"long os", `{"name":"P","match_os":["` + strings.Repeat("a", 129) + `"]}`, http.StatusBadRequest, "at most 128"},
		{"other tenant profile", `{"name":"P","profile_id":"p-other","match_os":["linux"]}`, http.StatusNotFound, "profile not found"},
		{"unknown profile", `{"name":"P","profile_id":"nope","match_os":["linux"]}`, http.StatusNotFound, "profile not found"},
		{"unknown group update", `{"group_id":"missing","name":"P","match_os":["linux"]}`, http.StatusNotFound, "agent group not found"},
	} {
		rec := serve(http.MethodPost, "/api/fleet/groups", tc.body, "op-a", "operator", "tenant-a")
		if rec.Code != tc.want || !strings.Contains(rec.Body.String(), tc.msg) {
			t.Fatalf("%s = %d %s, want %d containing %q", tc.name, rec.Code, rec.Body.String(), tc.want, tc.msg)
		}
	}

	// Create with normalization, default enabled, deduped selectors and audit.
	body := `{"name":" Finance Windows ","description":" Critical servers ","priority":25,"profile_id":"p-group",
		"match_tags":["Prod","prod"," Finance "],"match_business_services":["Finance","finance"],
		"match_os":["Windows","windows"],"match_criticalities":["critical"],
		"static_host_uuids":["host-static","host-static"]}`
	rec = serve(http.MethodPost, "/api/fleet/groups", body, "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("create group = %d %s", rec.Code, rec.Body.String())
	}
	var created store.AgentGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.GroupID == "" || created.Name != "Finance Windows" || created.Description != "Critical servers" ||
		created.Priority != 25 || !created.Enabled || created.ProfileID != "p-group" ||
		strings.Join(created.MatchTags, ",") != "Prod,Finance" ||
		strings.Join(created.MatchBusinessServices, ",") != "Finance" ||
		strings.Join(created.MatchOS, ",") != "Windows" ||
		strings.Join(created.StaticHostUUIDs, ",") != "host-static" ||
		created.CreatedBy != "op-a" || created.CreatedAt.IsZero() || created.UpdatedAt.IsZero() || created.TenantID != "tenant-a" {
		t.Fatalf("created group = %+v", created)
	}
	lastAudit := st.audits[len(st.audits)-1]
	if lastAudit.Action != "FLEET_GROUP_SAVE" || lastAudit.Username != "op-a" ||
		!strings.Contains(lastAudit.Details, "group_id="+created.GroupID) ||
		!strings.Contains(lastAudit.Details, "name=Finance Windows priority=25 enabled=true profile_id=p-group") ||
		!strings.Contains(lastAudit.Details, "tags=2 services=1 criticalities=1 os=1 static_hosts=1 tenant=tenant-a") {
		t.Fatalf("save audit = %+v", lastAudit)
	}

	// Duplicate name (case-insensitive) is rejected.
	if rec := serve(http.MethodPost, "/api/fleet/groups", `{"name":"finance windows","match_os":["linux"]}`, "op-b", "operator", "tenant-a"); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already exists") {
		t.Fatalf("duplicate name = %d %s", rec.Code, rec.Body.String())
	}

	// Update preserves created metadata and replaces fields; omitted priority
	// defaults to 100 and enabled defaults to true unless specified.
	update := `{"group_id":"` + created.GroupID + `","name":"Finance Linux","enabled":false,"priority":30,"match_os":["linux"]}`
	rec = serve(http.MethodPost, "/api/fleet/groups", update, "op-b", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("update group = %d %s", rec.Code, rec.Body.String())
	}
	var updated store.AgentGroup
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.GroupID != created.GroupID || updated.Name != "Finance Linux" || updated.Enabled || updated.Priority != 30 ||
		updated.CreatedBy != "op-a" || updated.ProfileID != "" || len(updated.MatchTags) != 0 ||
		!updated.CreatedAt.Equal(created.CreatedAt) || updated.UpdatedAt.Before(created.UpdatedAt) {
		t.Fatalf("updated group = %+v", updated)
	}
	rec = serve(http.MethodPost, "/api/fleet/groups", `{"group_id":"`+created.GroupID+`","name":"Default Priority","match_os":["linux"]}`, "op-b", "operator", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("update default priority = %d %s", rec.Code, rec.Body.String())
	}
	var defaulted store.AgentGroup
	_ = json.Unmarshal(rec.Body.Bytes(), &defaulted)
	if defaulted.Priority != 100 || !defaulted.Enabled {
		t.Fatalf("defaults not applied = %+v", defaulted)
	}

	// Tenant isolation for list/update/delete.
	rec = serve(http.MethodPost, "/api/fleet/groups", `{"name":"Other","match_tags":["prod"]}`, "op-b", "operator", "tenant-b")
	if rec.Code != http.StatusOK {
		t.Fatalf("tenant-b create = %d %s", rec.Code, rec.Body.String())
	}
	var otherGroup store.AgentGroup
	_ = json.Unmarshal(rec.Body.Bytes(), &otherGroup)
	rec = serve(http.MethodGet, "/api/fleet/groups", "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), created.GroupID) || strings.Contains(rec.Body.String(), otherGroup.GroupID) || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("tenant-a list = %d %s headers=%v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec := serve(http.MethodPost, "/api/fleet/groups", `{"group_id":"`+otherGroup.GroupID+`","name":"Hijack","match_os":["linux"]}`, "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant update = %d %s", rec.Code, rec.Body.String())
	}
	if rec := serve(http.MethodDelete, "/api/fleet/groups?id="+otherGroup.GroupID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant delete = %d %s", rec.Code, rec.Body.String())
	}

	// Member preview endpoints.
	if rec := serve(http.MethodGet, "/api/fleet/groups/members", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("members missing id = %d", rec.Code)
	}
	if rec := serve(http.MethodGet, "/api/fleet/groups/members?id=missing", "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("members unknown id = %d", rec.Code)
	}
	if rec := serve(http.MethodPost, "/api/fleet/groups/members?id="+created.GroupID, "", "viewer-a", "viewer", "tenant-a"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("members POST = %d", rec.Code)
	}
	st.members["tenant-a|"+created.GroupID] = []store.AgentGroupMember{
		{HostUUID: "h-win", Hostname: "fin-win", OSName: "windows", BusinessService: "Finance", Criticality: "critical", Tags: []string{"prod"}},
	}
	rec = serve(http.MethodGet, "/api/fleet/groups/members?id="+created.GroupID, "", "viewer-a", "viewer", "tenant-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("members = %d %s", rec.Code, rec.Body.String())
	}
	var membersResp fleetGroupMembersResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &membersResp); err != nil {
		t.Fatal(err)
	}
	if membersResp.GroupID != created.GroupID || membersResp.Count != 1 || len(membersResp.Members) != 1 ||
		membersResp.Members[0].HostUUID != "h-win" || rec.Header().Get("X-Total-Count") != "1" {
		t.Fatalf("members response = %+v headers=%v", membersResp, rec.Header())
	}

	// Delete validation and audit.
	if rec := serve(http.MethodDelete, "/api/fleet/groups", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusBadRequest {
		t.Fatalf("delete missing id = %d", rec.Code)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/groups?id=missing", "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("delete unknown = %d", rec.Code)
	}
	rec = serve(http.MethodDelete, "/api/fleet/groups?id="+created.GroupID, "", "op-a", "operator", "tenant-a")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"deleted":true`) {
		t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if last := st.audits[len(st.audits)-1]; last.Action != "FLEET_GROUP_DELETE" ||
		!strings.Contains(last.Details, "group_id="+created.GroupID+" tenant=tenant-a") {
		t.Fatalf("delete audit = %+v", last)
	}
	if rec := serve(http.MethodDelete, "/api/fleet/groups?id="+created.GroupID, "", "op-a", "operator", "tenant-a"); rec.Code != http.StatusNotFound {
		t.Fatalf("second delete = %d", rec.Code)
	}
}
