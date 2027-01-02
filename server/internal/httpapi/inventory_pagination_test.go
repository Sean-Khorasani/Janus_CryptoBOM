package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/store"
)

func TestKMSKeyInventoryKeysetPagination(t *testing.T) {
	st := newKMSMockStore()
	keys := []store.TenantKMSKey{
		{KeyID: "key-d", Provider: "vault_transit"},
		{KeyID: "key-b", Provider: "aws_kms"},
		{KeyID: "key-c", Provider: "vault_transit"},
		{KeyID: "key-a", Provider: "aws_kms"},
		{KeyID: "key-c", Provider: "aws_kms"},
	}
	st.kmsKeys["tenant-a"] = keys
	api := &API{store: st, revoked: newRevocationCache()}

	// Default returns the full cached inventory (still deterministic by key_id, provider).
	w := httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" || w.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("default KMS list = %d total=%q next=%q body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Header().Get("X-Next-Cursor"), w.Body.String())
	}
	var all []store.TenantKMSKey
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	wantIDs := []string{"key-a", "key-b", "key-c", "key-c", "key-d"}
	if len(all) != len(wantIDs) {
		t.Fatalf("default KMS keys = %d, want %d", len(all), len(wantIDs))
	}
	for i, id := range wantIDs {
		if all[i].KeyID != id {
			t.Fatalf("default KMS order[%d] = %s, want %s", i, all[i].KeyID, id)
		}
	}
	if all[2].Provider != "aws_kms" || all[3].Provider != "vault_transit" {
		t.Fatalf("duplicate key_id provider order = %q, %q", all[2].Provider, all[3].Provider)
	}

	// Page through with limit=2 using X-Next-Cursor until exhausted.
	var collected []store.TenantKMSKey
	cursor := ""
	pages := 0
	for {
		target := "/api/kms/keys?limit=2"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		w = httptest.NewRecorder()
		api.listKMSKeys(w, iamCtxRequest(http.MethodGet, target, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" {
			t.Fatalf("KMS page %d = %d total=%q body=%s", pages, w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
		}
		var page []store.TenantKMSKey
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		collected = append(collected, page...)
		pages++
		cursor = w.Header().Get("X-Next-Cursor")
		if cursor == "" {
			break
		}
		if pages > 5 {
			t.Fatal("KMS pagination did not terminate")
		}
	}
	if pages != 3 || len(collected) != 5 {
		t.Fatalf("KMS pages=%d rows=%d, want 3 pages / 5 rows", pages, len(collected))
	}
	for i, id := range wantIDs {
		if collected[i].KeyID != id {
			t.Fatalf("KMS paged order[%d] = %s, want %s", i, collected[i].KeyID, id)
		}
	}
	if collected[2].Provider != "aws_kms" || collected[3].Provider != "vault_transit" {
		t.Fatalf("KMS paged duplicate key provider order = %q, %q", collected[2].Provider, collected[3].Provider)
	}

	// Identifier is deterministic for the same page boundary.
	first := httptest.NewRecorder()
	api.listKMSKeys(first, iamCtxRequest(http.MethodGet, "/api/kms/keys?limit=2", "", "viewer", "viewer", "tenant-a"))
	second := httptest.NewRecorder()
	api.listKMSKeys(second, iamCtxRequest(http.MethodGet, "/api/kms/keys?limit=2", "", "viewer", "viewer", "tenant-a"))
	if first.Header().Get("X-Next-Cursor") == "" || first.Header().Get("X-Next-Cursor") != second.Header().Get("X-Next-Cursor") {
		t.Fatalf("KMS cursor not deterministic: %q vs %q", first.Header().Get("X-Next-Cursor"), second.Header().Get("X-Next-Cursor"))
	}

	// Tenant isolation: tenant-b sees an empty page and no cursor.
	w = httptest.NewRecorder()
	api.listKMSKeys(w, iamCtxRequest(http.MethodGet, "/api/kms/keys?limit=2", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || w.Header().Get("X-Next-Cursor") != "" || w.Body.String() != "[]\n" {
		t.Fatalf("tenant-b KMS list = %d %q %q %q", w.Code, w.Header().Get("X-Total-Count"), w.Header().Get("X-Next-Cursor"), w.Body.String())
	}

	// Validation errors for limit and cursor.
	for _, target := range []string{
		"/api/kms/keys?limit=0",
		"/api/kms/keys?limit=501",
		"/api/kms/keys?limit=abc",
		"/api/kms/keys?cursor=not-base64!!",
		"/api/kms/keys?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)),
		"/api/kms/keys?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1","key_id":"k","provider":""}`)),
	} {
		w = httptest.NewRecorder()
		api.listKMSKeys(w, iamCtxRequest(http.MethodGet, target, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d %s, want 400", target, w.Code, w.Body.String())
		}
	}
}

func TestPKICertificateInventoryKeysetPagination(t *testing.T) {
	st := newPKIMockStore()
	expiry := func(offset time.Duration) *time.Time {
		t := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).Add(offset)
		return &t
	}
	certs := []store.TenantPKICertificate{
		{Provider: "vault", SerialNumber: "5", NotAfter: nil},
		{Provider: "vault", SerialNumber: "2", NotAfter: expiry(2 * time.Hour)},
		{Provider: "vault", SerialNumber: "4", NotAfter: nil},
		{Provider: "venafi", SerialNumber: "1", NotAfter: expiry(time.Hour)},
		{Provider: "vault", SerialNumber: "3", NotAfter: expiry(2 * time.Hour)},
	}
	st.certs["tenant-a"] = certs
	api := &API{store: st, revoked: newRevocationCache()}

	// Default returns all five in deterministic order: soonest expiry, serial,
	// provider; unknown expiry last ordered by serial/provider.
	w := httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates", "", "viewer", "viewer", "tenant-a"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" || w.Header().Get("X-Next-Cursor") != "" {
		t.Fatalf("default PKI list = %d total=%q next=%q body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Header().Get("X-Next-Cursor"), w.Body.String())
	}
	var all []store.TenantPKICertificate
	if err := json.Unmarshal(w.Body.Bytes(), &all); err != nil {
		t.Fatal(err)
	}
	wantSerials := []string{"1", "2", "3", "4", "5"}
	if len(all) != len(wantSerials) {
		t.Fatalf("default PKI rows = %d, want %d", len(all), len(wantSerials))
	}
	for i, serial := range wantSerials {
		if all[i].SerialNumber != serial {
			t.Fatalf("default PKI order[%d] = %s, want %s", i, all[i].SerialNumber, serial)
		}
	}

	var collected []store.TenantPKICertificate
	cursor := ""
	pages := 0
	for {
		target := "/api/pki/certificates?limit=2"
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		w = httptest.NewRecorder()
		api.listPKICertificates(w, iamCtxRequest(http.MethodGet, target, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "5" {
			t.Fatalf("PKI page %d = %d total=%q body=%s", pages, w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
		}
		var page []store.TenantPKICertificate
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		collected = append(collected, page...)
		pages++
		cursor = w.Header().Get("X-Next-Cursor")
		if cursor == "" {
			break
		}
		if pages > 5 {
			t.Fatal("PKI pagination did not terminate")
		}
	}
	if pages != 3 || len(collected) != 5 {
		t.Fatalf("PKI pages=%d rows=%d, want 3 pages / 5 rows", pages, len(collected))
	}
	for i, serial := range wantSerials {
		if collected[i].SerialNumber != serial {
			t.Fatalf("PKI paged order[%d] = %s, want %s", i, collected[i].SerialNumber, serial)
		}
	}

	// Tenant isolation: tenant-b sees an empty page and no cursor.
	w = httptest.NewRecorder()
	api.listPKICertificates(w, iamCtxRequest(http.MethodGet, "/api/pki/certificates?limit=2", "", "viewer", "viewer", "tenant-b"))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "0" || w.Header().Get("X-Next-Cursor") != "" || w.Body.String() != "[]\n" {
		t.Fatalf("tenant-b PKI list = %d %q %q %q", w.Code, w.Header().Get("X-Total-Count"), w.Header().Get("X-Next-Cursor"), w.Body.String())
	}

	// Validation errors for limit and cursor.
	for _, target := range []string{
		"/api/pki/certificates?limit=0",
		"/api/pki/certificates?limit=501",
		"/api/pki/certificates?limit=abc",
		"/api/pki/certificates?cursor=not-base64!!",
		"/api/pki/certificates?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(`{"v":"v1"}`)),
		"/api/pki/certificates?cursor=" + base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"v":"v1","provider":"vault","serial_number":"%s"}`, strings.Repeat("a", 300)))),
	} {
		w = httptest.NewRecorder()
		api.listPKICertificates(w, iamCtxRequest(http.MethodGet, target, "", "viewer", "viewer", "tenant-a"))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("GET %s = %d %s, want 400", target, w.Code, w.Body.String())
		}
	}
}
