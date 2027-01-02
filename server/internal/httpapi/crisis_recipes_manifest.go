package httpapi

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"time"

	"github.com/janus-cbom/janus/server/internal/recipes"
)

const crisisRecipeCatalogSchemaVersion = "janus-recipe-catalog-v1"

type crisisRecipeCatalogDocument struct {
	SchemaVersion string               `json:"schema_version"`
	Recipes       []recipes.RecipeInfo `json:"recipes"`
}

type crisisRecipeCatalogManifest struct {
	SchemaVersion      string    `json:"schema_version"`
	CatalogVersion     string    `json:"catalog_version"`
	RecipeCount        int       `json:"recipe_count"`
	CatalogJSON        string    `json:"catalog_json"`
	SHA256             string    `json:"sha256"`
	Signature          string    `json:"signature"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	KeySource          string    `json:"key_source"`
	SignedAt           time.Time `json:"signed_at"`
}

// crisisRecipeManifest handles GET /api/crisis/recipes/manifest: returns the
// deterministic recipe catalog as canonical JSON signed with the server command
// signing key (HMAC-SHA256). The signature covers the exact catalog_json bytes
// and catalog_version/sha256 identify the deterministic catalog content.
func (a *API) crisisRecipeManifest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	doc := crisisRecipeCatalogDocument{
		SchemaVersion: crisisRecipeCatalogSchemaVersion,
		Recipes:       recipes.Catalog(),
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		writeError(w, err)
		return
	}
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	if len(a.cfg.CommandSigningKey) == 0 {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "recipe catalog signing key is not configured"})
		return
	}
	mac := hmac.New(sha256.New, a.cfg.CommandSigningKey)
	_, _ = mac.Write(raw)
	writeJSON(w, http.StatusOK, crisisRecipeCatalogManifest{
		SchemaVersion:      crisisRecipeCatalogSchemaVersion,
		CatalogVersion:     "recipes-" + digest[:16],
		RecipeCount:        len(doc.Recipes),
		CatalogJSON:        string(raw),
		SHA256:             digest,
		Signature:          hex.EncodeToString(mac.Sum(nil)),
		SignatureAlgorithm: "hmac-sha256",
		KeySource:          "command_signing_key",
		SignedAt:           time.Now().UTC(),
	})
}
