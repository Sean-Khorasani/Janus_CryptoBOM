package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/store"
)

type findingBaselineMockStore struct {
	*handlerMockStore
	baselines map[string][]store.FindingBaseline
	audits    []store.AuditLog
	nextID    int
}

func newFindingBaselineMockStore() *findingBaselineMockStore {
	return &findingBaselineMockStore{
		handlerMockStore: &handlerMockStore{},
		baselines:        map[string][]store.FindingBaseline{},
	}
}

func (m *findingBaselineMockStore) ListFindingBaselines(_ context.Context, tenantID string) ([]store.FindingBaseline, error) {
	now := time.Now().UTC()
	out := append([]store.FindingBaseline(nil), m.baselines[tenantID]...)
	for i := range out {
		if out[i].RevokedAt != nil {
			out[i].Status = "revoked"
		} else if out[i].ExpiresAt != nil && !out[i].ExpiresAt.After(now) {
			out[i].Status = "expired"
		} else {
			out[i].Status = "active"
		}
	}
	return out, nil
}

func (m *findingBaselineMockStore) UpsertFindingBaseline(_ context.Context, b *store.FindingBaseline, createdBy string) (*store.FindingBaseline, error) {
	rows := m.baselines[b.TenantID]
	now := time.Now().UTC()
	for i := range rows {
		if rows[i].AssetRef == b.AssetRef && rows[i].PolicyRuleID == b.PolicyRuleID && rows[i].Algorithm == b.Algorithm {
			rows[i].Fingerprint = b.Fingerprint
			rows[i].Reason = b.Reason
			rows[i].ExpiresAt = b.ExpiresAt
			rows[i].CreatedBy = createdBy
			rows[i].CreatedAt = now
			rows[i].RevokedAt = nil
			rows[i].RevokedBy = ""
			m.baselines[b.TenantID] = rows
			copyRow := rows[i]
			copyRow.Status = "active"
			return &copyRow, nil
		}
	}
	m.nextID++
	saved := *b
	saved.BaselineID = fmt.Sprintf("baseline-%d", m.nextID)
	saved.CreatedBy = createdBy
	saved.CreatedAt = now
	saved.Status = "active"
	m.baselines[b.TenantID] = append(rows, saved)
	return &saved, nil
}

func (m *findingBaselineMockStore) RevokeFindingBaseline(_ context.Context, tenantID, baselineID, revokedBy string) (*store.FindingBaseline, error) {
	rows := m.baselines[tenantID]
	for i := range rows {
		if rows[i].BaselineID == baselineID {
			if rows[i].RevokedAt == nil {
				now := time.Now().UTC()
				rows[i].RevokedAt = &now
				rows[i].RevokedBy = revokedBy
			}
			rows[i].Status = "revoked"
			m.baselines[tenantID] = rows
			copyRow := rows[i]
			return &copyRow, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (m *findingBaselineMockStore) InsertAuditLog(_ context.Context, al *store.AuditLog) error {
	m.audits = append(m.audits, *al)
	return nil
}

func TestFindingBaselinesListValidationAndAudit(t *testing.T) {
	st := newFindingBaselineMockStore()
	future := time.Now().UTC().Add(24 * time.Hour)
	past := time.Now().UTC().Add(-time.Hour)
	st.baselines["tenant-a"] = []store.FindingBaseline{
		{BaselineID: "b-active", TenantID: "tenant-a", AssetRef: "app.go", PolicyRuleID: "R1", Algorithm: "RSA", Reason: "accepted", ExpiresAt: &future},
		{BaselineID: "b-expired", TenantID: "tenant-a", AssetRef: "old.go", PolicyRuleID: "R2", Algorithm: "RSA", Reason: "expired", ExpiresAt: &past},
		{BaselineID: "b-revoked", TenantID: "tenant-a", AssetRef: "rev.go", PolicyRuleID: "R3", Algorithm: "RSA", Reason: "revoked", RevokedAt: &past},
	}
	st.baselines["tenant-b"] = []store.FindingBaseline{{BaselineID: "other", TenantID: "tenant-b", AssetRef: "other.go", PolicyRuleID: "R9", Algorithm: "RSA", Reason: "other"}}
	api := &API{store: st}

	w := httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodGet, "/api/finding-baselines", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "3" || strings.Contains(w.Body.String(), "other.go") {
		t.Fatalf("list = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodGet, "/api/finding-baselines?status=expired", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), `"b-expired"`) {
		t.Fatalf("expired filter = %d %q %s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}
	w = httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodGet, "/api/finding-baselines?status=bogus", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("bad status filter = %d", w.Code)
	}

	// Viewer cannot create or revoke.
	w = httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines", `{"asset_ref":"a","policy_rule_id":"R","algorithm":"RSA","reason":"x"}`, "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer POST = %d", w.Code)
	}
	w = httptest.NewRecorder()
	api.findingBaselineItem(w, iamCtxRequest(http.MethodDelete, "/api/finding-baselines/b-active", "", "viewer-a", "viewer", "tenant-a"))
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer DELETE = %d", w.Code)
	}

	// Validation matrix.
	pastBody := fmt.Sprintf(`{"asset_ref":"a.go","policy_rule_id":"R","algorithm":"RSA","reason":"x","expires_at":%q}`, past.Format(time.RFC3339))
	bothBody := fmt.Sprintf(`{"asset_ref":"a.go","policy_rule_id":"R","algorithm":"RSA","reason":"x","expires_at":%q,"ttl_hours":2}`, future.Format(time.RFC3339))
	for _, bad := range []string{
		`not-json`,
		`{"asset_ref":" ","policy_rule_id":"R","algorithm":"RSA","reason":"x"}`,
		`{"asset_ref":"a.go","policy_rule_id":"","algorithm":"RSA","reason":"x"}`,
		`{"asset_ref":"a.go","policy_rule_id":"R","algorithm":"RSA","reason":"` + strings.Repeat("x", 257) + `"}`,
		`{"asset_ref":"a.go","policy_rule_id":"R","algorithm":"RSA","reason":"x","ttl_hours":-1}`,
		`{"asset_ref":"a.go","policy_rule_id":"R","algorithm":"RSA","reason":"x","ttl_hours":8761}`,
		pastBody,
		bothBody,
	} {
		w = httptest.NewRecorder()
		api.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines", bad, "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid body %q = %d %s", bad, w.Code, w.Body.String())
		}
	}

	// Operator creates/upserts with normalized asset_ref and fingerprint; TTL expires.
	body := `{"asset_ref":"C:\\src\\app.go#L42","policy_rule_id":"JANUS-PQC-002","algorithm":"RSA-1024","reason":"accepted legacy","ttl_hours":24}`
	w = httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines", body, "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("POST = %d %s", w.Code, w.Body.String())
	}
	var created store.FindingBaseline
	if err := json.Unmarshal(w.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	wantFP := findingBaselineFingerprint("C:/src/app.go", "JANUS-PQC-002", "RSA-1024")
	if created.BaselineID == "" || created.AssetRef != "C:/src/app.go" || created.Fingerprint != wantFP ||
		created.Status != "active" || created.CreatedBy != "op-a" || created.ExpiresAt == nil ||
		created.ExpiresAt.Before(time.Now().UTC().Add(23*time.Hour)) {
		t.Fatalf("created baseline = %+v (want fp %s)", created, wantFP)
	}
	if len(st.audits) != 1 || st.audits[0].Action != "FINDING_BASELINE_SAVE" ||
		!strings.Contains(st.audits[0].Details, "baseline_id="+created.BaselineID) ||
		strings.Contains(st.audits[0].Details, "accepted legacy") {
		t.Fatalf("save audit = %+v", st.audits)
	}
	// Re-post same identity updates same row and does not duplicate.
	w = httptest.NewRecorder()
	api.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines",
		`{"asset_ref":"C:/src/app.go","policy_rule_id":"JANUS-PQC-002","algorithm":"RSA-1024","reason":"updated"}`,
		"admin-a", "admin", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("update baseline = %d %s", w.Code, w.Body.String())
	}
	var updated store.FindingBaseline
	if err := json.Unmarshal(w.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.BaselineID != created.BaselineID || updated.Reason != "updated" || updated.ExpiresAt != nil || len(st.baselines["tenant-a"]) != 4 {
		t.Fatalf("updated baseline = %+v rows=%d", updated, len(st.baselines["tenant-a"]))
	}

	// Revoke is tenant-scoped, idempotent and audited.
	w = httptest.NewRecorder()
	api.findingBaselineItem(w, iamCtxRequest(http.MethodDelete, "/api/finding-baselines/"+created.BaselineID, "", "op-b", "operator", "tenant-b"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant revoke = %d %s", w.Code, w.Body.String())
	}
	for i := 0; i < 2; i++ {
		w = httptest.NewRecorder()
		api.findingBaselineItem(w, iamCtxRequest(http.MethodDelete, "/api/finding-baselines/"+created.BaselineID, "", "op-a", "operator", "tenant-a"))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"status":"revoked"`) {
			t.Fatalf("revoke %d = %d %s", i, w.Code, w.Body.String())
		}
	}
	if st.audits[len(st.audits)-1].Action != "FINDING_BASELINE_REVOKE" {
		t.Fatalf("last audit = %+v", st.audits[len(st.audits)-1])
	}
	w = httptest.NewRecorder()
	api.findingBaselineItem(w, iamCtxRequest(http.MethodDelete, "/api/finding-baselines/missing", "", "op-a", "operator", "tenant-a"))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing revoke = %d", w.Code)
	}

	// Cap blocks new identities but allows updating existing ones.
	limit := newFindingBaselineMockStore()
	for i := 0; i < maxFindingBaselinesPerTenant; i++ {
		limit.baselines["tenant-a"] = append(limit.baselines["tenant-a"], store.FindingBaseline{
			BaselineID: fmt.Sprintf("b-%d", i), TenantID: "tenant-a", AssetRef: fmt.Sprintf("f-%d.go", i),
			PolicyRuleID: "R", Algorithm: "RSA", Reason: "seed",
		})
	}
	limitAPI := &API{store: limit}
	w = httptest.NewRecorder()
	limitAPI.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines",
		`{"asset_ref":"new.go","policy_rule_id":"R","algorithm":"RSA","reason":"x"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusConflict {
		t.Fatalf("limit POST = %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	limitAPI.findingBaselines(w, iamCtxRequest(http.MethodPost, "/api/finding-baselines",
		`{"asset_ref":"f-0.go","policy_rule_id":"R","algorithm":"RSA","reason":"update"}`, "op", "operator", "tenant-a"))
	if w.Code != http.StatusOK {
		t.Fatalf("limit update = %d %s", w.Code, w.Body.String())
	}
}
