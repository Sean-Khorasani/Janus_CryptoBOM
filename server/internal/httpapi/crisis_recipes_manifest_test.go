package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/janus-cbom/janus/server/internal/recipes"
)

func TestCrisisRecipeCatalogManifest(t *testing.T) {
	api := &API{}
	if w := httptest.NewRecorder(); true {
		api.crisisRecipeManifest(w, httptest.NewRequest(http.MethodPost, "/api/crisis/recipes/manifest", nil))
		if w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST manifest = %d, want 405", w.Code)
		}
	}
	w := httptest.NewRecorder()
	api.crisisRecipeManifest(w, httptest.NewRequest(http.MethodGet, "/api/crisis/recipes/manifest", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "signing key is not configured") {
		t.Fatalf("unsigned manifest = %d %s, want 503", w.Code, w.Body.String())
	}

	key := []byte(strings.Repeat("k", 32))
	api.cfg.CommandSigningKey = key
	w = httptest.NewRecorder()
	api.crisisRecipeManifest(w, httptest.NewRequest(http.MethodGet, "/api/crisis/recipes/manifest", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("manifest = %d %s", w.Code, w.Body.String())
	}
	var manifest crisisRecipeCatalogManifest
	if err := json.Unmarshal(w.Body.Bytes(), &manifest); err != nil {
		t.Fatal(err)
	}
	catalog := recipes.Catalog()
	if manifest.SchemaVersion != crisisRecipeCatalogSchemaVersion || manifest.RecipeCount != len(catalog) ||
		len(catalog) != 10 || manifest.SignatureAlgorithm != "hmac-sha256" || manifest.KeySource != "command_signing_key" ||
		manifest.SignedAt.IsZero() || len(manifest.SHA256) != 64 || len(manifest.Signature) != 64 ||
		manifest.CatalogVersion == "" || !strings.HasPrefix(manifest.CatalogVersion, "recipes-") ||
		manifest.CatalogVersion != "recipes-"+manifest.SHA256[:16] {
		t.Fatalf("manifest metadata = %+v", manifest)
	}
	sum := sha256.Sum256([]byte(manifest.CatalogJSON))
	if hex.EncodeToString(sum[:]) != manifest.SHA256 {
		t.Fatalf("manifest sha256 mismatch: %s != %x", manifest.SHA256, sum)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(manifest.CatalogJSON))
	if !hmac.Equal([]byte(manifest.Signature), []byte(hex.EncodeToString(mac.Sum(nil)))) {
		t.Fatalf("manifest signature mismatch: %s", manifest.Signature)
	}
	var doc crisisRecipeCatalogDocument
	if err := json.Unmarshal([]byte(manifest.CatalogJSON), &doc); err != nil {
		t.Fatalf("catalog JSON invalid: %v", err)
	}
	if doc.SchemaVersion != crisisRecipeCatalogSchemaVersion || len(doc.Recipes) != len(catalog) {
		t.Fatalf("catalog document = %+v", doc)
	}
	for i, recipe := range catalog {
		got := doc.Recipes[i]
		if got.ID != recipe.ID || got.Version != recipe.Version || got.Title != recipe.Title ||
			got.Service != recipe.Service || got.PayloadSchema != recipe.PayloadSchema || got.Description == "" || got.AppliesWhen == "" {
			t.Fatalf("catalog recipe %d = %+v, want %+v", i, got, recipe)
		}
	}
	// Deterministic catalog version/content across calls (signed_at may vary).
	w2 := httptest.NewRecorder()
	api.crisisRecipeManifest(w2, httptest.NewRequest(http.MethodGet, "/api/crisis/recipes/manifest", nil))
	if w2.Code != http.StatusOK {
		t.Fatalf("second manifest = %d", w2.Code)
	}
	var second crisisRecipeCatalogManifest
	if err := json.Unmarshal(w2.Body.Bytes(), &second); err != nil {
		t.Fatal(err)
	}
	if second.CatalogJSON != manifest.CatalogJSON || second.CatalogVersion != manifest.CatalogVersion ||
		second.SHA256 != manifest.SHA256 || second.Signature != manifest.Signature {
		t.Fatalf("manifest not deterministic: first=%+v second=%+v", manifest, second)
	}
	// Any tampering invalidates the signature.
	tampered := strings.Replace(manifest.CatalogJSON, `"version":1`, `"version":2`, 1)
	if tampered == manifest.CatalogJSON {
		t.Fatal("test setup: catalog JSON did not contain expected version field")
	}
	tamperedMac := hmac.New(sha256.New, key)
	_, _ = tamperedMac.Write([]byte(tampered))
	if hex.EncodeToString(tamperedMac.Sum(nil)) == manifest.Signature {
		t.Fatal("tampered catalog unexpectedly matched signature")
	}
}
