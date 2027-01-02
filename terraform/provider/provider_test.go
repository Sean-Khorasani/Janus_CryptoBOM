package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

type fakeTerraformServer struct {
	mu           sync.Mutex
	server       *httptest.Server
	plugins      map[string]map[string]any
	groups       map[string]map[string]any
	lastAuth     string
	loginSeen    bool
	redirectHits int
	nextPluginID int
	nextGroupID  int
	requireToken string
}

func newFakeTerraformServer(t *testing.T) *fakeTerraformServer {
	t.Helper()
	f := &fakeTerraformServer{
		plugins:      map[string]map[string]any{},
		groups:       map[string]map[string]any{},
		nextPluginID: 1,
		nextGroupID:  1,
		requireToken: "test-provider-token",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		if f.requireToken != "" && r.Header.Get("Authorization") != "Bearer "+f.requireToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"assets": 2, "components": 5, "findings": 3, "critical_findings": 1,
			"high_findings": 1, "medium_findings": 1, "low_findings": 0,
			"open_migrations": 0, "stalled_agents": 1, "readiness_score": 78,
			"readiness_formula":   "test-formula",
			"readiness_breakdown": map[string]int{"assets": 2},
			"algorithm_histogram": map[string]int64{"RSA": 4, "AES-256": 1},
		})
	})
	mux.HandleFunc("/api/auth/login", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["username"] == "alice" && body["password"] == "pw" && body["totp_code"] == "123456" {
			f.mu.Lock()
			f.loginSeen = true
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "test-provider-token", "role": "operator"})
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid credentials"})
	})
	mux.HandleFunc("/api/fleet/plugins", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lastAuth = r.Header.Get("Authorization")
		if f.requireToken != "" && r.Header.Get("Authorization") != "Bearer "+f.requireToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			out := make([]map[string]any, 0, len(f.plugins))
			for _, p := range f.plugins {
				out = append(out, p)
			}
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id, _ := body["plugin_id"].(string)
			if id == "" {
				id = fmt.Sprintf("plugin-%d", f.nextPluginID)
				f.nextPluginID++
			}
			body["plugin_id"] = id
			body["health"] = "healthy"
			body["agents_reporting"] = 2
			body["last_reported_at"] = "2027-01-01T00:00:00Z"
			f.plugins[id] = body
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodDelete:
			delete(f.plugins, r.URL.Query().Get("id"))
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		}
	})
	mux.HandleFunc("/api/fleet/groups", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.requireToken != "" && r.Header.Get("Authorization") != "Bearer "+f.requireToken {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "unauthorized"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			out := make([]map[string]any, 0, len(f.groups))
			for _, g := range f.groups {
				out = append(out, g)
			}
			_ = json.NewEncoder(w).Encode(out)
		case http.MethodPost:
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			id, _ := body["group_id"].(string)
			if id == "" {
				id = fmt.Sprintf("group-%d", f.nextGroupID)
				f.nextGroupID++
			}
			body["group_id"] = id
			f.groups[id] = body
			_ = json.NewEncoder(w).Encode(body)
		case http.MethodDelete:
			delete(f.groups, r.URL.Query().Get("id"))
			_ = json.NewEncoder(w).Encode(map[string]any{"deleted": true})
		}
	})
	mux.HandleFunc("/api/redirect", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.redirectHits++
		f.mu.Unlock()
		http.Redirect(w, r, "/api/health", http.StatusFound)
	})
	mux.HandleFunc("/api/forbidden", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "forbidden", "code": "permission_scope"})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func configureProviderForTest(t *testing.T, f *fakeTerraformServer, raw map[string]any) *janusClient {
	t.Helper()
	config := map[string]any{"url": f.server.URL}
	for k, v := range raw {
		config[k] = v
	}
	d := schema.TestResourceDataRaw(t, Provider().Schema, config)
	meta, diags := configureProvider(context.Background(), d)
	if diags.HasError() {
		t.Fatalf("configure provider: %v", diags)
	}
	return meta.(*janusClient)
}

func TestProviderInternalValidateAndBaseURL(t *testing.T) {
	if err := Provider().InternalValidate(); err != nil {
		t.Fatalf("provider schema invalid: %v", err)
	}
	cases := []struct{ raw, prefix, want string }{
		{"http://localhost:8080", "", "http://localhost:8080/api"},
		{"http://localhost:8080/", "", "http://localhost:8080/api"},
		{"http://localhost:8080/api", "", "http://localhost:8080/api"},
		{"http://localhost:8080/api/v1", "", "http://localhost:8080/api/v1"},
		{"http://localhost:8080/api/v1", "/api", "http://localhost:8080/api"},
		{"http://localhost:8080", "api/v1/", "http://localhost:8080/api/v1"},
	}
	for _, tc := range cases {
		got, err := normalizeProviderBaseURL(tc.raw, tc.prefix)
		if err != nil || got != tc.want {
			t.Fatalf("normalize %q/%q = %q err=%v, want %q", tc.raw, tc.prefix, got, err, tc.want)
		}
	}
	for _, bad := range []string{"", "ftp://example.test", "not-a-url", "http://localhost:8080?x=1", "http://localhost:8080#f"} {
		if _, err := normalizeProviderBaseURL(bad, ""); err == nil {
			t.Fatalf("normalize %q expected error", bad)
		}
	}
	if _, err := newJanusClient(providerConfig{URL: "http://localhost:8080"}); err == nil {
		t.Fatal("newJanusClient without token or username should fail")
	}
}

func TestProviderLoginAndOverviewDataSource(t *testing.T) {
	f := newFakeTerraformServer(t)
	client := configureProviderForTest(t, f, map[string]any{
		"username": "alice", "password": "pw", "totp_code": "123456",
	})
	if client.token != "test-provider-token" {
		t.Fatalf("login token = %q", client.token)
	}
	if !f.loginSeen {
		t.Fatal("login endpoint was not called")
	}
	ds := dataSourceOverview()
	d := schema.TestResourceDataRaw(t, ds.Schema, map[string]any{})
	if diags := ds.ReadContext(context.Background(), d, client); diags.HasError() {
		t.Fatalf("read overview: %v", diags)
	}
	if d.Id() != "janus-overview" || d.Get("assets").(int) != 2 || d.Get("readiness_score").(int) != 78 ||
		d.Get("health_status").(string) != "ok" || d.Get("stalled_agents").(int) != 1 {
		t.Fatalf("overview resource data = id=%q assets=%v score=%v health=%v", d.Id(), d.Get("assets"), d.Get("readiness_score"), d.Get("health_status"))
	}
	hist, ok := d.Get("algorithm_histogram").(map[string]interface{})
	if !ok || hist["RSA"] != 4 || hist["AES-256"] != 1 {
		t.Fatalf("algorithm histogram = %#v", d.Get("algorithm_histogram"))
	}
	if !strings.Contains(f.lastAuth, "Bearer test-provider-token") && f.lastAuth != "" {
		// Groups/plugins set lastAuth; overview auth was verified by the server's 200 response.
		t.Fatalf("unexpected auth header %q", f.lastAuth)
	}
}

func TestPluginResourceCRUD(t *testing.T) {
	f := newFakeTerraformServer(t)
	client := configureProviderForTest(t, f, map[string]any{"token": f.requireToken})
	res := resourcePlugin()
	ctx := context.Background()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]any{
		"name": "cng-probe", "version": "1.2.0", "description": "Windows probe",
		"command": "/usr/bin/certutil", "args": []interface{}{"-csplist", "-v"},
		"timeout_seconds": 45, "max_memory_mb": 1024, "max_cpu_percent": 75, "enabled": true,
	})
	if diags := res.CreateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("create plugin: %v", diags)
	}
	if d.Id() != "plugin-1" || d.Get("plugin_id").(string) != "plugin-1" || d.Get("health").(string) != "healthy" ||
		d.Get("agents_reporting").(int) != 2 || d.Get("last_reported_at").(string) != "2027-01-01T00:00:00Z" {
		t.Fatalf("created plugin data = id=%q health=%v agents=%v", d.Id(), d.Get("health"), d.Get("agents_reporting"))
	}
	stored := f.plugins["plugin-1"]
	if stored["name"] != "cng-probe" || stored["command"] != "/usr/bin/certutil" ||
		fmt.Sprint(stored["args"]) != "[-csplist -v]" || stored["timeout_seconds"] != float64(45) {
		t.Fatalf("stored plugin = %#v", stored)
	}
	if f.lastAuth != "Bearer "+f.requireToken {
		t.Fatalf("plugin request auth = %q", f.lastAuth)
	}

	if err := d.Set("args", []interface{}{"-b"}); err != nil {
		t.Fatal(err)
	}
	if err := d.Set("enabled", false); err != nil {
		t.Fatal(err)
	}
	if diags := res.UpdateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("update plugin: %v", diags)
	}
	stored = f.plugins["plugin-1"]
	if fmt.Sprint(stored["args"]) != "[-b]" || stored["enabled"] != false || stored["plugin_id"] != "plugin-1" {
		t.Fatalf("updated plugin = %#v", stored)
	}

	// Read of a vanished plugin clears state.
	missing := schema.TestResourceDataRaw(t, res.Schema, map[string]any{"name": "x", "version": "1", "command": "/bin/x"})
	missing.SetId("plugin-missing")
	if diags := res.ReadContext(ctx, missing, client); diags.HasError() || missing.Id() != "" {
		t.Fatalf("missing plugin read id=%q diags=%v", missing.Id(), diags)
	}

	if diags := res.DeleteContext(ctx, d, client); diags.HasError() {
		t.Fatalf("delete plugin: %v", diags)
	}
	if _, exists := f.plugins["plugin-1"]; exists {
		t.Fatal("plugin not deleted")
	}
}

func TestAgentGroupResourceCRUD(t *testing.T) {
	f := newFakeTerraformServer(t)
	client := configureProviderForTest(t, f, map[string]any{"token": f.requireToken})
	res := resourceAgentGroup()
	ctx := context.Background()
	d := schema.TestResourceDataRaw(t, res.Schema, map[string]any{
		"name": "Finance Windows", "description": "Windows servers", "priority": 10, "enabled": true,
		"profile_id": "", "match_tags": []interface{}{"prod", "pci"},
		"match_business_services": []interface{}{"Finance"}, "match_criticalities": []interface{}{},
		"match_os": []interface{}{"Windows"}, "static_host_uuids": []interface{}{},
	})
	if diags := res.CreateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("create group: %v", diags)
	}
	if d.Id() != "group-1" || d.Get("group_id").(string) != "group-1" || d.Get("name").(string) != "Finance Windows" ||
		d.Get("priority").(int) != 10 {
		t.Fatalf("created group data = id=%q name=%v priority=%v", d.Id(), d.Get("name"), d.Get("priority"))
	}
	stored := f.groups["group-1"]
	if fmt.Sprint(stored["match_tags"]) != "[prod pci]" || fmt.Sprint(stored["match_os"]) != "[Windows]" ||
		stored["priority"] != float64(10) {
		t.Fatalf("stored group = %#v", stored)
	}
	if err := d.Set("priority", 20); err != nil {
		t.Fatal(err)
	}
	if err := d.Set("match_os", []interface{}{"Windows", "Linux"}); err != nil {
		t.Fatal(err)
	}
	if diags := res.UpdateContext(ctx, d, client); diags.HasError() {
		t.Fatalf("update group: %v", diags)
	}
	stored = f.groups["group-1"]
	if stored["priority"] != float64(20) || fmt.Sprint(stored["match_os"]) != "[Windows Linux]" || stored["group_id"] != "group-1" {
		t.Fatalf("updated group = %#v", stored)
	}

	missing := schema.TestResourceDataRaw(t, res.Schema, map[string]any{"name": "missing"})
	missing.SetId("group-missing")
	if diags := res.ReadContext(ctx, missing, client); diags.HasError() || missing.Id() != "" {
		t.Fatalf("missing group read id=%q diags=%v", missing.Id(), diags)
	}
	if diags := res.DeleteContext(ctx, d, client); diags.HasError() {
		t.Fatalf("delete group: %v", diags)
	}
	if _, exists := f.groups["group-1"]; exists {
		t.Fatal("group not deleted")
	}
}

func TestClientErrorMappingAndRedirectRefusal(t *testing.T) {
	f := newFakeTerraformServer(t)
	client := configureProviderForTest(t, f, map[string]any{"token": f.requireToken})
	ctx := context.Background()

	var out map[string]any
	err := client.doJSON(ctx, http.MethodGet, "/forbidden", nil, nil, nil, &out)
	var apiErr *apiError
	if err == nil || !asAPIError(err, &apiErr) || apiErr.Status != 403 || apiErr.Code != "permission_scope" || apiErr.Message != "forbidden" {
		t.Fatalf("forbidden error = %#v", err)
	}
	before := len(f.plugins)
	err = client.doJSON(ctx, http.MethodGet, "/redirect", nil, nil, nil, &out)
	if err == nil || !asAPIError(err, &apiErr) || apiErr.Status != 302 {
		t.Fatalf("redirect error = %#v", err)
	}
	if f.redirectHits != 1 || len(f.plugins) != before {
		t.Fatalf("redirect was followed or state changed: hits=%d", f.redirectHits)
	}
}

func asAPIError(err error, target **apiError) bool {
	if e, ok := err.(*apiError); ok {
		*target = e
		return true
	}
	return false
}
