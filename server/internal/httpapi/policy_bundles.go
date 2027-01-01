package httpapi

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/policy"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	policyBundleVersion   = 1
	policyBundleAlgorithm = "ed25519"
)

// policyBundlePayload is the canonical signed body of a policy bundle. Field
// order is fixed and the signature covers json.Marshal(payload).
type policyBundlePayload struct {
	BundleVersion int            `json:"bundle_version"`
	Algorithm     string         `json:"algorithm"`
	KeyID         string         `json:"key_id"`
	CreatedAt     time.Time      `json:"created_at"`
	TenantID      string         `json:"tenant_id"`
	Version       string         `json:"version"`
	Profile       policy.Profile `json:"profile"`
	ProfileSHA256 string         `json:"profile_sha256"`
}

// PolicyBundle is a signed tenant policy profile bundle.
type PolicyBundle struct {
	policyBundlePayload
	Signature string `json:"signature"`
}

func derivePolicyBundleKeys(material []byte) (ed25519.PrivateKey, ed25519.PublicKey, string) {
	h := sha256.New()
	h.Write([]byte("janus-policy-bundle-key-v1\x00"))
	h.Write(material)
	seed := h.Sum(nil)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	keyHash := sha256.Sum256(pub)
	return priv, pub, hex.EncodeToString(keyHash[:8])
}

func (a *API) policyBundleKeys() (ed25519.PrivateKey, ed25519.PublicKey, string, error) {
	if len(a.cfg.CommandSigningKey) == 0 {
		return nil, nil, "", errors.New("policy signing key unavailable")
	}
	priv, pub, keyID := derivePolicyBundleKeys(a.cfg.CommandSigningKey)
	return priv, pub, keyID, nil
}

func signPolicyBundle(priv ed25519.PrivateKey, keyID, tenant string, profile policy.Profile, createdAt time.Time) (*PolicyBundle, error) {
	profileJSON, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(profileJSON)
	payload := policyBundlePayload{
		BundleVersion: policyBundleVersion, Algorithm: policyBundleAlgorithm, KeyID: keyID,
		CreatedAt: createdAt.UTC().Truncate(time.Second), TenantID: tenant,
		Version: profile.Version, Profile: profile, ProfileSHA256: hex.EncodeToString(sum[:]),
	}
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	signature := ed25519.Sign(priv, payloadBytes)
	return &PolicyBundle{policyBundlePayload: payload, Signature: base64.StdEncoding.EncodeToString(signature)}, nil
}

func verifyPolicyBundle(pub ed25519.PublicKey, bundle *PolicyBundle) error {
	if bundle.BundleVersion != policyBundleVersion || bundle.Algorithm != policyBundleAlgorithm {
		return errors.New("unsupported policy bundle version or algorithm")
	}
	if bundle.Version == "" || bundle.Profile.Version != bundle.Version || !policyVersionValid(bundle.Version) {
		return errors.New("policy bundle version is invalid or does not match its profile")
	}
	if bundle.TenantID == "" || bundle.KeyID == "" || bundle.Signature == "" {
		return errors.New("policy bundle is missing required fields")
	}
	profileJSON, err := json.Marshal(bundle.Profile)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(profileJSON)
	if !strings.EqualFold(bundle.ProfileSHA256, hex.EncodeToString(sum[:])) {
		return errors.New("policy bundle profile digest mismatch")
	}
	signature, err := base64.StdEncoding.DecodeString(bundle.Signature)
	if err != nil || len(signature) != ed25519.SignatureSize {
		return errors.New("policy bundle signature is malformed")
	}
	payloadBytes, err := json.Marshal(bundle.policyBundlePayload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payloadBytes, signature) {
		return errors.New("policy bundle signature is invalid")
	}
	return nil
}

// policyBundle handles GET /api/policies/{version}/bundle.
func (a *API) policyBundle(w http.ResponseWriter, r *http.Request, version string) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	profile, ok := a.tenantPolicyProfile(r.Context(), tenant, version)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	priv, _, keyID, err := a.policyBundleKeys()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	bundle, err := signPolicyBundle(priv, keyID, tenant, profile, time.Now().UTC())
	if err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "POLICY_BUNDLE_EXPORT",
		Details: fmt.Sprintf("version=%s key_id=%s tenant=%s", version, keyID, tenant),
	})
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s.bundle.json", sanitizePolicyFilename(version)))
	writeJSON(w, http.StatusOK, bundle)
}

// policySigningKey handles GET /api/policy-signing-key.
func (a *API) policySigningKey(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	_, pub, keyID, err := a.policyBundleKeys()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"algorithm":  policyBundleAlgorithm,
		"key_id":     keyID,
		"public_key": base64.StdEncoding.EncodeToString(pub),
	})
}

// importPolicyBundle handles POST /api/policies/import-bundle. A valid signed
// bundle is staged as a pending maker-checker proposal rather than applied directly.
func (a *API) importPolicyBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor := auditActor(r)
	var bundle PolicyBundle
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&bundle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid policy bundle JSON"})
		return
	}
	_, pub, keyID, err := a.policyBundleKeys()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
		return
	}
	if bundle.KeyID != keyID {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy bundle key_id does not match this server's policy signing key"})
		return
	}
	if err := verifyPolicyBundle(pub, &bundle); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if bundle.TenantID != tenant {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "policy bundle tenant_id does not match caller tenant"})
		return
	}
	action := "import"
	if _, gErr := a.store.GetTenantPolicyProfile(r.Context(), tenant, bundle.Version); gErr == nil {
		action = "update"
	} else if !errors.Is(gErr, pgx.ErrNoRows) {
		writeError(w, gErr)
		return
	}
	pending, err := a.store.ListTenantPolicyProposals(r.Context(), tenant, bundle.Version, "pending")
	if err != nil {
		writeError(w, err)
		return
	}
	if len(pending) >= maxPendingPolicyProposals {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "pending policy proposal limit reached (50)"})
		return
	}
	profileJSON, err := json.Marshal(bundle.Profile)
	if err != nil {
		writeError(w, err)
		return
	}
	note := truncateRunes(fmt.Sprintf("signed policy bundle key_id=%s created_at=%s", bundle.KeyID, bundle.CreatedAt.UTC().Format(time.RFC3339)), 256)
	created, err := a.store.CreateTenantPolicyProposal(r.Context(), &store.TenantPolicyProposal{
		TenantID: tenant, Version: bundle.Version, Action: action,
		ProfileJSON: string(profileJSON), Note: note, RequestedBy: actor,
	})
	if err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "POLICY_BUNDLE_IMPORT",
		Details: fmt.Sprintf("version=%s action=%s key_id=%s proposal_id=%s tenant=%s",
			bundle.Version, action, bundle.KeyID, created.ProposalID, tenant),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":   "pending_approval",
		"key_id":   bundle.KeyID,
		"proposal": policyProposalViewFor(*created),
	})
}
