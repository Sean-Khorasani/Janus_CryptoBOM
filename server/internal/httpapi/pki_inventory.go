package httpapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

const defaultPKIInventoryLimit = 200

type pkiInventorySyncRequest struct {
	Limit int `json:"limit"`
}

func (a *API) recordPKIInventoryFailure(ctx context.Context, r *http.Request, tenant, message string) {
	message = truncateRunes(message, 256)
	_ = a.store.RecordTenantPKIInventorySync(ctx, tenant, "error", message, 0, time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Action:  "PKI_INVENTORY_SYNC",
		Details: "success=false error=" + message + " tenant=" + tenant,
	})
}

func pkiCertificateFromPEM(serial, certPEM string, revokedAt *time.Time) (*store.TenantPKICertificate, error) {
	block, _ := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("vault returned a non-certificate PEM for %s", serial)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("vault returned an invalid certificate for %s", serial)
	}
	notBefore := cert.NotBefore.UTC()
	notAfter := cert.NotAfter.UTC()
	commonName := strings.TrimSpace(cert.Subject.CommonName)
	return &store.TenantPKICertificate{
		Provider: "vault", SerialNumber: serial, CommonName: commonName,
		Subject: cert.Subject.String(), Issuer: cert.Issuer.String(),
		NotBefore: &notBefore, NotAfter: &notAfter, RevokedAt: revokedAt,
		CertificatePEM: strings.TrimSpace(certPEM),
	}, nil
}

// adminPKISync handles POST /api/admin/pki/sync: list certificates from the
// tenant's Vault PKI mount, fetch details, and replace the cached inventory.
func (a *API) adminPKISync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	cfg, err := a.store.GetTenantPKIConfig(r.Context(), tenant)
	if err != nil {
		if errorsIsNoRows(err) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "PKI issuance is not configured"})
			return
		}
		writeError(w, err)
		return
	}
	reqBody := pkiInventorySyncRequest{Limit: defaultPKIInventoryLimit}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&reqBody); err != nil && !errorsIsEOF(err) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	if reqBody.Limit == 0 {
		reqBody.Limit = defaultPKIInventoryLimit
	}
	if reqBody.Limit < 1 || reqBody.Limit > 500 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be 1-500"})
		return
	}
	if cfg.Provider == "venafi" {
		a.syncVenafiPKI(w, r, tenant, actor, cfg, reqBody.Limit)
		return
	}
	if cfg.Provider == "keyfactor" {
		a.syncKeyfactorPKI(w, r, tenant, actor, cfg, reqBody.Limit)
		return
	}
	if cfg.Provider != "" && cfg.Provider != "vault" {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "unsupported PKI provider")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported PKI provider"})
		return
	}
	token := ""
	if cfg.TokenCiphertext != "" {
		plain, dErr := a.decryptTenantField(r.Context(), tenant, cfg.TokenCiphertext)
		if dErr != nil {
			a.recordPKIInventoryFailure(r.Context(), r, tenant, "stored Vault token could not be decrypted")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Vault token could not be decrypted"})
			return
		}
		token = plain
	}
	baseURL, problem := validatePKIBaseURL(cfg.BaseURL)
	if problem != "" {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, problem)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	client := a.pkiClient
	if client == nil {
		client = netguard.NewSafeClient(15 * time.Second)
	}
	doVaultGET := func(ctx context.Context, endpoint string) ([]byte, int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "janus-pki-inventory")
		if token != "" {
			req.Header.Set("X-Vault-Token", token)
		}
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
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	listURL := fmt.Sprintf("%s/v1/%s/certs?list=true", baseURL, escapeGitPath(cfg.Mount))
	rawList, status, err := doVaultGET(ctx, listURL)
	if err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "vault certificate list request failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Vault PKI"})
		return
	}
	if status != http.StatusOK {
		msg := fmt.Sprintf("vault returned HTTP %d listing certificates", status)
		a.recordPKIInventoryFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	var listWrapper struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rawList, &listWrapper); err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Vault certificate list response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Vault certificate list response"})
		return
	}
	keys := listWrapper.Data.Keys
	sort.Strings(keys)
	totalKeys := len(keys)
	truncated := false
	if len(keys) > reqBody.Limit {
		keys = keys[:reqBody.Limit]
		truncated = true
	}
	certs := make([]store.TenantPKICertificate, 0, len(keys))
	for _, key := range keys {
		key = strings.TrimSpace(key)
		if key == "" {
			continue
		}
		certURL := fmt.Sprintf("%s/v1/%s/cert/%s", baseURL, escapeGitPath(cfg.Mount), url.PathEscape(key))
		rawCert, certStatus, certErr := doVaultGET(ctx, certURL)
		if certErr != nil {
			a.recordPKIInventoryFailure(r.Context(), r, tenant, "vault certificate fetch failed for "+key)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Vault PKI"})
			return
		}
		if certStatus != http.StatusOK {
			msg := fmt.Sprintf("vault returned HTTP %d fetching certificate %s", certStatus, key)
			a.recordPKIInventoryFailure(r.Context(), r, tenant, msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		var certWrapper struct {
			Data struct {
				Certificate           string  `json:"certificate"`
				RevocationTime        float64 `json:"revocation_time"`
				RevocationTimeRFC3339 string  `json:"revocation_time_rfc3339"`
			} `json:"data"`
		}
		if err := json.Unmarshal(rawCert, &certWrapper); err != nil || strings.TrimSpace(certWrapper.Data.Certificate) == "" {
			a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Vault certificate response for "+key)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Vault certificate response"})
			return
		}
		var revokedAt *time.Time
		if certWrapper.Data.RevocationTimeRFC3339 != "" {
			if parsed, pErr := time.Parse(time.RFC3339, certWrapper.Data.RevocationTimeRFC3339); pErr == nil {
				t := parsed.UTC()
				revokedAt = &t
			}
		}
		if revokedAt == nil && certWrapper.Data.RevocationTime > 0 {
			t := time.Unix(int64(certWrapper.Data.RevocationTime), 0).UTC()
			revokedAt = &t
		}
		cert, cErr := pkiCertificateFromPEM(key, certWrapper.Data.Certificate, revokedAt)
		if cErr != nil {
			a.recordPKIInventoryFailure(r.Context(), r, tenant, cErr.Error())
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": cErr.Error()})
			return
		}
		cert.TenantID = tenant
		certs = append(certs, *cert)
	}
	syncedAt := time.Now().UTC()
	if err := a.store.ReplaceTenantPKICertificates(r.Context(), tenant, "vault", certs, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RecordTenantPKIInventorySync(r.Context(), tenant, "synced", "", len(certs), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "PKI_INVENTORY_SYNC",
		Details: fmt.Sprintf("success=true provider=vault count=%d total_keys=%d truncated=%t tenant=%s",
			len(certs), totalKeys, truncated, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "vault", "count": len(certs),
		"total_keys": totalKeys, "truncated": truncated, "synced_at": syncedAt,
	})
}

// listPKICertificates handles GET /api/pki/certificates: cached tenant external
// PKI certificate inventory from the last sync.
func (a *API) listPKICertificates(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := normalizeTenant(TenantFromContext(r.Context()))
	query := r.URL.Query()
	limit, err := parseInventoryPageLimit(query)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var cursor *pkiCertificateCursor
	if rawCursor := strings.TrimSpace(query.Get("cursor")); rawCursor != "" {
		decoded, err := decodePKICertificateCursor(rawCursor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cursor = decoded
	}
	certs, err := a.store.ListTenantPKICertificates(r.Context(), tenant, "")
	if err != nil {
		writeError(w, err)
		return
	}
	items := make([]store.TenantPKICertificate, len(certs))
	copy(items, certs)
	sort.SliceStable(items, func(i, j int) bool {
		return pkiCertificateInventoryBefore(items[i], items[j])
	})
	total := len(items)
	filtered := make([]store.TenantPKICertificate, 0, len(items))
	for _, c := range items {
		if cursor == nil || pkiCertificateAfterCursor(c, *cursor) {
			filtered = append(filtered, c)
		}
	}
	end := limit
	if end > len(filtered) {
		end = len(filtered)
	}
	page := filtered[:end]
	w.Header().Set("X-Total-Count", fmt.Sprintf("%d", total))
	if end < len(filtered) && len(page) > 0 {
		last := page[len(page)-1]
		w.Header().Set("X-Next-Cursor", encodePKICertificateCursor(last.NotAfter, last.Provider, last.SerialNumber))
	}
	writeJSON(w, http.StatusOK, page)
}

func errorsIsNoRows(err error) bool { return err == pgx.ErrNoRows }
func errorsIsEOF(err error) bool    { return err == io.EOF }
