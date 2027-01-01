package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

type vaultTransitKeyResponse struct {
	Data struct {
		Name               string           `json:"name"`
		Type               string           `json:"type"`
		LatestVersion      int              `json:"latest_version"`
		Keys               map[string]int64 `json:"keys"`
		SupportsDecryption bool             `json:"supports_decryption"`
		SupportsSigning    bool             `json:"supports_signing"`
		SupportsDerivation bool             `json:"supports_derivation"`
		DeletionAllowed    bool             `json:"deletion_allowed"`
	} `json:"data"`
}

func vaultTransitCreationDate(versions map[string]int64) *time.Time {
	var earliest int64
	for _, ts := range versions {
		if ts <= 0 {
			continue
		}
		if earliest == 0 || ts < earliest {
			earliest = ts
		}
	}
	if earliest == 0 {
		return nil
	}
	t := time.Unix(earliest, 0).UTC()
	return &t
}

func vaultTransitKeyMapping(name string, mount string, resp vaultTransitKeyResponse) store.TenantKMSKey {
	keyName := strings.TrimSpace(resp.Data.Name)
	if keyName == "" {
		keyName = name
	}
	keyUsage := "ENCRYPT_DECRYPT"
	if resp.Data.SupportsSigning {
		keyUsage = "SIGN_VERIFY"
	}
	return store.TenantKMSKey{
		Provider:      "vault_transit",
		KeyID:         keyName,
		Description:   "Vault Transit key in mount " + mount,
		KeyManager:    "vault_transit",
		KeyState:      "Enabled",
		KeySpec:       strings.TrimSpace(resp.Data.Type),
		KeyUsage:      keyUsage,
		Origin:        "vault",
		Enabled:       true,
		MultiRegion:   false,
		LatestVersion: resp.Data.LatestVersion,
		CreationDate:  vaultTransitCreationDate(resp.Data.Keys),
	}
}

// syncVaultTransitKMS lists keys from a tenant's Vault Transit mount, reads
// each key's metadata and atomically replaces the cached tenant inventory.
func (a *API) syncVaultTransitKMS(w http.ResponseWriter, r *http.Request, tenant, actor string, cfg *store.TenantKMSConfig, limit int) {
	if len(cfg.SecretCiphertext) == 0 {
		a.recordKMSFailure(r.Context(), r, tenant, "stored Vault transit token is missing")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Vault transit token is missing"})
		return
	}
	token, dErr := a.decryptTenantField(r.Context(), tenant, cfg.SecretCiphertext)
	if dErr != nil {
		a.recordKMSFailure(r.Context(), r, tenant, "stored Vault transit token could not be decrypted")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Vault transit token could not be decrypted"})
		return
	}
	baseURL, problem := validatePKIBaseURL(cfg.BaseURL)
	if problem != "" {
		a.recordKMSFailure(r.Context(), r, tenant, problem)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	mount := strings.Trim(cfg.Mount, "/")
	if mount == "" {
		mount = "transit"
	}
	client := a.kmsClient
	if client == nil {
		client = netguard.NewSafeClient(15 * time.Second)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	doVaultGET := func(endpoint string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "janus-kms-inventory")
		req.Header.Set("X-Vault-Token", token)
		if cfg.Namespace != "" {
			req.Header.Set("X-Vault-Namespace", cfg.Namespace)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
		return raw, resp.StatusCode, readErr
	}
	listURL := fmt.Sprintf("%s/v1/%s/keys?list=true", baseURL, escapeGitPath(mount))
	rawList, status, err := doVaultGET(listURL)
	if err != nil {
		a.recordKMSFailure(r.Context(), r, tenant, "vault transit list request failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Vault Transit"})
		return
	}
	if status != http.StatusOK {
		msg := fmt.Sprintf("vault returned HTTP %d listing transit keys", status)
		a.recordKMSFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	var listWrapper struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawList, &listWrapper); err != nil {
		a.recordKMSFailure(r.Context(), r, tenant, "invalid Vault transit key list response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Vault transit key list response"})
		return
	}
	seenNames := map[string]bool{}
	allNames := make([]string, 0, len(listWrapper.Data.Keys))
	for _, name := range listWrapper.Data.Keys {
		name = strings.TrimSpace(name)
		if name == "" || strings.HasSuffix(name, "/") || seenNames[name] {
			continue
		}
		seenNames[name] = true
		allNames = append(allNames, name)
	}
	sort.Strings(allNames)
	totalKeys := len(allNames)
	selected := allNames
	truncated := false
	if len(selected) > limit {
		selected = selected[:limit]
		truncated = true
	}
	keys := make([]store.TenantKMSKey, 0, len(selected))
	for _, name := range selected {
		keyURL := fmt.Sprintf("%s/v1/%s/keys/%s", baseURL, escapeGitPath(mount), url.PathEscape(name))
		rawKey, keyStatus, keyErr := doVaultGET(keyURL)
		if keyErr != nil {
			a.recordKMSFailure(r.Context(), r, tenant, "vault transit key read request failed for "+name)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Vault Transit"})
			return
		}
		if keyStatus != http.StatusOK {
			msg := fmt.Sprintf("vault returned HTTP %d reading transit key %s", keyStatus, name)
			a.recordKMSFailure(r.Context(), r, tenant, msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		var keyResp vaultTransitKeyResponse
		if err := json.Unmarshal(rawKey, &keyResp); err != nil || strings.TrimSpace(keyResp.Data.Type) == "" {
			msg := fmt.Sprintf("invalid Vault transit key response for %s", name)
			a.recordKMSFailure(r.Context(), r, tenant, msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		keys = append(keys, vaultTransitKeyMapping(name, mount, keyResp))
	}
	syncedAt := time.Now().UTC()
	if err := a.store.ReplaceTenantKMSKeys(r.Context(), tenant, "vault_transit", keys, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RecordTenantKMSSync(r.Context(), tenant, "synced", "", len(keys), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "KMS_INVENTORY_SYNC",
		Details: fmt.Sprintf("success=true provider=vault_transit mount=%s namespace=%s count=%d total_keys=%d truncated=%t tenant=%s",
			mount, cfg.Namespace, len(keys), totalKeys, truncated, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "vault_transit", "count": len(keys),
		"total_keys": totalKeys, "truncated": truncated, "synced_at": syncedAt,
	})
}
