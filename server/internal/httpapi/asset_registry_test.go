package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/store"
)

func registryTestStore() *assetMetadataMockStore {
	st := newAssetMetadataMockStore()
	st.hostTenants["host-a1"] = "tenant-a"
	st.hostTenants["host-a2"] = "tenant-a"
	st.hostTenants["host-b1"] = "tenant-b"
	st.meta["host-a1"] = &store.AssetMetadata{
		HostUUID: "host-a1", Hostname: "web-a1", Owner: "alice", BusinessService: "payments",
		Criticality: "high", Tags: []string{"pci", "prod"}, LifecycleStatus: "active",
	}
	st.meta["host-a2"] = &store.AssetMetadata{
		HostUUID: "host-a2", Hostname: "api-a2", Owner: "bob", BusinessService: "core",
		Criticality: "medium", Tags: []string{}, LifecycleStatus: "active",
	}
	st.meta["host-b1"] = &store.AssetMetadata{
		HostUUID: "host-b1", Hostname: "db-b1", Owner: "carol", BusinessService: "finance",
		Criticality: "critical", Tags: []string{"prod"}, LifecycleStatus: "active",
	}
	return st
}

func TestAssetRegistryExportScopeAndAudit(t *testing.T) {
	st := registryTestStore()
	api := &API{store: st, revoked: newRevocationCache()}

	rec := httptest.NewRecorder()
	api.assetRegistryExport(rec, iamCtxRequest(http.MethodGet, "/api/assets/registry/export", "", "viewer-a", "viewer", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Total-Count"); got != "2" {
		t.Fatalf("export X-Total-Count = %q, want 2", got)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("export Cache-Control = %q, want no-store", cc)
	}
	var entries []store.AssetRegistryEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || strings.Contains(rec.Body.String(), "db-b1") || strings.Contains(rec.Body.String(), "tenant-b") {
		t.Fatalf("export leaked other tenant or wrong count: %s", rec.Body.String())
	}
	byID := map[string]store.AssetRegistryEntry{}
	for _, e := range entries {
		byID[e.HostUUID] = e
	}
	a1 := byID["host-a1"]
	if a1.Hostname != "web-a1" || a1.Owner != "alice" || a1.BusinessService != "payments" ||
		a1.Criticality != "high" || a1.LifecycleStatus != "active" || len(a1.Tags) != 2 ||
		a1.Tags[0] != "pci" || a1.Tags[1] != "prod" || a1.OSName != "linux" {
		t.Fatalf("host-a1 export = %+v", a1)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "ASSET_REGISTRY_EXPORT" || st.audits[0].Username != "viewer-a" ||
		!strings.Contains(st.audits[0].Details, "tenant=tenant-a") || !strings.Contains(st.audits[0].Details, "count=2") {
		t.Fatalf("export audit = %+v", st.audits)
	}
	rec = httptest.NewRecorder()
	api.assetRegistryExport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/export", "{}", "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST export: got %d, want 405", rec.Code)
	}
}

func TestAssetRegistryImportValidationDryRunAndApply(t *testing.T) {
	st := registryTestStore()
	api := &API{store: st, revoked: newRevocationCache()}

	// Role and method gates.
	for _, tc := range []struct {
		method, body, role string
		want               int
	}{
		{http.MethodGet, "", "admin", http.StatusMethodNotAllowed},
		{http.MethodPost, `{"assets":[{"host_uuid":"host-a1","owner":"x"}]}`, "viewer", http.StatusForbidden},
		{http.MethodPost, `not-json`, "operator", http.StatusBadRequest},
		{http.MethodPost, `{"assets":[]}`, "operator", http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		api.assetRegistryImport(rec, iamCtxRequest(tc.method, "/api/assets/registry/import", tc.body, "u-"+tc.role, tc.role, "tenant-a"))
		if rec.Code != tc.want {
			t.Fatalf("%s as %s body=%q: got %d, want %d (%s)", tc.method, tc.role, tc.body, rec.Code, tc.want, rec.Body.String())
		}
	}
	// More than 1000 entries rejected.
	var many []string
	for i := 0; i < 1001; i++ {
		many = append(many, `{"host_uuid":"h"}`)
	}
	rec := httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", `{"assets":[`+strings.Join(many, ",")+`]}`, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "at most 1000") {
		t.Fatalf("1001 entries: %d %s", rec.Code, rec.Body.String())
	}

	// Batch validation errors are reported per entry and nothing is written.
	badBody := `{"assets":[
		{"host_uuid":"","owner":"x"},
		{"host_uuid":"host-a1","owner":"x"},
		{"host_uuid":"host-a1","owner":"y"},
		{"host_uuid":"host-b1","owner":"evil"},
		{"host_uuid":"missing-host","owner":"x"}
	]}`
	beforeAudits := len(st.audits)
	beforeMeta := *st.meta["host-a1"]
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", badBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("bad import: %d %s", rec.Code, rec.Body.String())
	}
	var badResp struct {
		Error  string                `json:"error"`
		Errors []registryImportError `json:"errors"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &badResp); err != nil {
		t.Fatal(err)
	}
	if len(badResp.Errors) != 4 {
		t.Fatalf("import errors = %d, want 4: %s", len(badResp.Errors), rec.Body.String())
	}
	checkErr := func(idx int, host, substr string) {
		t.Helper()
		for _, e := range badResp.Errors {
			if e.Index == idx {
				if e.HostUUID != host || !strings.Contains(e.Error, substr) {
					t.Fatalf("error[%d] = %+v, want host=%q containing %q", idx, e, host, substr)
				}
				return
			}
		}
		t.Fatalf("missing error for index %d: %+v", idx, badResp.Errors)
	}
	checkErr(0, "", "host_uuid is required")
	checkErr(2, "host-a1", "duplicate host_uuid")
	checkErr(3, "host-b1", "asset not found in caller tenant")
	checkErr(4, "missing-host", "asset not found in caller tenant")
	// Field validation for a single entry.
	for _, tc := range []struct{ body, want string }{
		{`{"host_uuid":"host-a2","criticality":"extreme"}`, "criticality"},
		{`{"host_uuid":"host-a2","lifecycle_status":"retired"}`, "lifecycle_status"},
		{`{"host_uuid":"host-a2","owner":"` + strings.Repeat("o", 129) + `"}`, "owner must be"},
		{`{"host_uuid":"host-a2","business_service":"` + strings.Repeat("s", 129) + `"}`, "business_service"},
		{`{"host_uuid":"host-a2","tags":["` + strings.Repeat("t", 65) + `"]}`, "each tag"},
		{`{"host_uuid":"host-a2","tags":["` + strings.Join(makeTags(33), `","`) + `"]}`, "at most 32 tags"},
		{`{"host_uuid":"host-a2","decommission_reason":"` + strings.Repeat("r", 257) + `"}`, "decommission_reason"},
	} {
		rec = httptest.NewRecorder()
		api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", `{"assets":[`+tc.body+`]}`, "op-a", "operator", "tenant-a"))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("invalid entry %s: %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}
	if len(st.audits) != beforeAudits {
		t.Fatalf("failed import wrote audits: %+v", st.audits[beforeAudits:])
	}
	if st.meta["host-a1"].Owner != beforeMeta.Owner || st.meta["host-a1"].Criticality != beforeMeta.Criticality ||
		len(st.meta["host-a1"].Tags) != len(beforeMeta.Tags) {
		t.Fatalf("failed import modified host-a1: %+v", st.meta["host-a1"])
	}
	if st.meta["host-b1"].Owner != "carol" || st.meta["host-b1"].LifecycleStatus != "active" {
		t.Fatalf("cross-tenant import modified host-b1: %+v", st.meta["host-b1"])
	}

	// Dry-run validates and reports changes without writing or auditing.
	dryBody := `{"dry_run":true,"assets":[
		{"host_uuid":"host-a1","owner":" Alice ", "business_service":" Payments ","criticality":"CRITICAL","tags":[" prod ","PCI","prod"],"lifecycle_status":"quarantined"},
		{"host_uuid":"host-a2"}
	]}`
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", dryBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("dry-run import: %d %s", rec.Code, rec.Body.String())
	}
	var dryResp struct {
		DryRun    bool                   `json:"dry_run"`
		Total     int                    `json:"total"`
		Changed   int                    `json:"changed"`
		Applied   int                    `json:"applied"`
		Unchanged int                    `json:"unchanged"`
		Items     []registryImportResult `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if !dryResp.DryRun || dryResp.Total != 2 || dryResp.Changed != 1 || dryResp.Applied != 0 || dryResp.Unchanged != 1 ||
		len(dryResp.Items) != 2 || !dryResp.Items[0].Changed || dryResp.Items[1].Changed {
		t.Fatalf("dry-run response = %+v", dryResp)
	}
	if st.meta["host-a1"].Owner != "alice" || st.meta["host-a1"].Criticality != "high" || len(st.audits) != beforeAudits {
		t.Fatalf("dry-run modified state/audits: %+v audits=%+v", st.meta["host-a1"], st.audits[beforeAudits:])
	}

	// Apply: partial merge keeps omitted fields, normalizes, audits and records
	// decommission + summary import entries.
	applyBody := `{"assets":[
		{"host_uuid":"host-a1","owner":" Alice ","business_service":" Payments ","criticality":"CRITICAL","tags":[" prod ","PCI","prod",""],"lifecycle_status":"quarantined"},
		{"host_uuid":"host-a2","lifecycle_status":"decommissioned","decommission_reason":" end of life "},
		{"host_uuid":"host-a2"}
	]}`
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", applyBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("duplicate host in apply body should fail: %d %s", rec.Code, rec.Body.String())
	}
	applyBody = `{"assets":[
		{"host_uuid":"host-a1","owner":" Alice ","business_service":" Payments ","criticality":"CRITICAL","tags":[" prod ","PCI","prod",""],"lifecycle_status":"quarantined"},
		{"host_uuid":"host-a2","lifecycle_status":"decommissioned","decommission_reason":" end of life "}
	]}`
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", applyBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("apply import: %d %s", rec.Code, rec.Body.String())
	}
	dryResp = struct {
		DryRun    bool                   `json:"dry_run"`
		Total     int                    `json:"total"`
		Changed   int                    `json:"changed"`
		Applied   int                    `json:"applied"`
		Unchanged int                    `json:"unchanged"`
		Items     []registryImportResult `json:"items"`
	}{}
	if err := json.Unmarshal(rec.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if dryResp.DryRun || dryResp.Total != 2 || dryResp.Changed != 2 || dryResp.Applied != 2 || dryResp.Unchanged != 0 {
		t.Fatalf("apply response = %+v", dryResp)
	}
	a1 := st.meta["host-a1"]
	if a1.Owner != "Alice" || a1.BusinessService != "Payments" || a1.Criticality != "critical" ||
		len(a1.Tags) != 2 || a1.Tags[0] != "PCI" || a1.Tags[1] != "prod" || a1.LifecycleStatus != "quarantined" ||
		a1.UpdatedBy != "op-a" {
		t.Fatalf("imported host-a1 = %+v", a1)
	}
	a2 := st.meta["host-a2"]
	if a2.LifecycleStatus != "decommissioned" || a2.DecommissionReason != "end of life" ||
		a2.Owner != "bob" || a2.BusinessService != "core" || a2.Criticality != "medium" || a2.UpdatedBy != "op-a" {
		t.Fatalf("imported host-a2 = %+v", a2)
	}
	auditActions := []string{}
	for _, al := range st.audits[beforeAudits:] {
		auditActions = append(auditActions, al.Action)
		if al.Action != "ASSET_REGISTRY_IMPORT" && (!strings.Contains(al.Details, "source=registry_import") || !strings.Contains(al.Details, "tenant=tenant-a")) {
			t.Fatalf("import audit missing metadata source/tenant: %+v", al)
		}
	}
	if strings.Join(auditActions, ",") != "ASSET_METADATA_UPDATE,ASSET_DECOMMISSION,ASSET_REGISTRY_IMPORT" {
		t.Fatalf("import audit actions = %v", auditActions)
	}
	last := st.audits[len(st.audits)-1]
	if !strings.Contains(last.Details, "tenant=tenant-a") || !strings.Contains(last.Details, "total=2") ||
		!strings.Contains(last.Details, "changed=2") || !strings.Contains(last.Details, "unchanged=0") ||
		!strings.Contains(last.Details, "applied=2") {
		t.Fatalf("import summary audit = %+v", last)
	}
	assertNoDecommissionOnActive := st.meta["host-b1"]
	if assertNoDecommissionOnActive.LifecycleStatus != "active" {
		t.Fatalf("host-b1 modified: %+v", assertNoDecommissionOnActive)
	}

	// Re-importing the same entries is a no-op.
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", applyBody, "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"changed":0`) || !strings.Contains(rec.Body.String(), `"applied":0`) {
		t.Fatalf("no-op reimport: %d %s", rec.Code, rec.Body.String())
	}

	// Export -> import round-trip reports no changes.
	rec = httptest.NewRecorder()
	api.assetRegistryExport(rec, iamCtxRequest(http.MethodGet, "/api/assets/registry/export", "", "op-a", "operator", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("export roundtrip: %d %s", rec.Code, rec.Body.String())
	}
	var exported []store.AssetRegistryEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	roundtrip := make([]map[string]any, 0, len(exported))
	for _, e := range exported {
		roundtrip = append(roundtrip, map[string]any{
			"host_uuid": e.HostUUID, "owner": e.Owner, "business_service": e.BusinessService,
			"criticality": e.Criticality, "tags": e.Tags, "lifecycle_status": e.LifecycleStatus,
			"decommission_reason": e.DecommissionReason,
		})
	}
	rtBody, _ := json.Marshal(map[string]any{"assets": roundtrip})
	rec = httptest.NewRecorder()
	api.assetRegistryImport(rec, iamCtxRequest(http.MethodPost, "/api/assets/registry/import", string(rtBody), "admin-a", "admin", "tenant-a"))
	if rec.Code != http.StatusOK {
		t.Fatalf("roundtrip import: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"changed":0`) || !strings.Contains(rec.Body.String(), `"unchanged":2`) {
		t.Fatalf("roundtrip import should be no-op: %s", rec.Body.String())
	}
}
