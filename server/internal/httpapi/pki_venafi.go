package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

const defaultVenafiBaseURL = "https://api.venafi.cloud"

type venafiCertificateResponse struct {
	ID                string   `json:"id"`
	CertificateName   string   `json:"certificateName"`
	SubjectCN         []string `json:"subjectCN"`
	SubjectDN         string   `json:"subjectDN"`
	IssuerDN          string   `json:"issuerDN"`
	IssuerCN          []string `json:"issuerCN"`
	ValidityStart     string   `json:"validityStart"`
	ValidityEnd       string   `json:"validityEnd"`
	SerialNumber      string   `json:"serialNumber"`
	Fingerprint       string   `json:"fingerprint"`
	CertificateStatus string   `json:"certificateStatus"`
	ModificationDate  string   `json:"modificationDate"`
}

type venafiCertificateListResponse struct {
	Count        int                         `json:"count"`
	Certificates []venafiCertificateResponse `json:"certificates"`
}

func parseVenafiTimestamp(raw string) (*time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.000-0700",
		"2006-01-02T15:04:05-0700",
		"2006-01-02T15:04:05.000Z0700",
	} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			t := parsed.UTC()
			return &t, nil
		}
	}
	return nil, fmt.Errorf("unsupported timestamp %q", raw)
}

func venafiFirstString(values []string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func venafiCertificateMapping(rec venafiCertificateResponse) (*store.TenantPKICertificate, error) {
	serial := strings.TrimSpace(rec.SerialNumber)
	if serial == "" {
		serial = strings.TrimSpace(rec.ID)
	}
	if serial == "" {
		serial = strings.TrimSpace(rec.Fingerprint)
	}
	if serial == "" {
		return nil, fmt.Errorf("invalid Venafi certificate record (missing serial number)")
	}
	commonName := venafiFirstString(rec.SubjectCN)
	if commonName == "" {
		commonName = strings.TrimSpace(rec.CertificateName)
	}
	subject := strings.TrimSpace(rec.SubjectDN)
	if subject == "" && commonName != "" {
		subject = "CN=" + commonName
	}
	issuer := strings.TrimSpace(rec.IssuerDN)
	if issuer == "" {
		if issuerCN := venafiFirstString(rec.IssuerCN); issuerCN != "" {
			issuer = "CN=" + issuerCN
		}
	}
	notBefore, err := parseVenafiTimestamp(rec.ValidityStart)
	if err != nil {
		return nil, fmt.Errorf("invalid Venafi certificate timestamp for %s", serial)
	}
	notAfter, err := parseVenafiTimestamp(rec.ValidityEnd)
	if err != nil {
		return nil, fmt.Errorf("invalid Venafi certificate timestamp for %s", serial)
	}
	var revokedAt *time.Time
	switch strings.ToUpper(strings.TrimSpace(rec.CertificateStatus)) {
	case "RETIRED", "REVOKED":
		if parsed, parseErr := parseVenafiTimestamp(rec.ModificationDate); parseErr == nil && parsed != nil {
			revokedAt = parsed
		}
	}
	return &store.TenantPKICertificate{
		Provider: "venafi", SerialNumber: serial, CommonName: commonName,
		Subject: subject, Issuer: issuer, NotBefore: notBefore, NotAfter: notAfter,
		RevokedAt: revokedAt,
	}, nil
}

// syncVenafiPKI lists certificates from Venafi TLS Protect Cloud and replaces
// the tenant's cached Venafi certificate inventory.
func (a *API) syncVenafiPKI(w http.ResponseWriter, r *http.Request, tenant, actor string, cfg *store.TenantPKIConfig, limit int) {
	if len(cfg.TokenCiphertext) == 0 {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "stored Venafi API key is missing")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Venafi API key is missing"})
		return
	}
	token, dErr := decryptTenantSecret(a.tenantSecretKey(), cfg.TokenCiphertext)
	if dErr != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "stored Venafi API key could not be decrypted")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Venafi API key could not be decrypted"})
		return
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultVenafiBaseURL
	}
	baseURL, problem := validatePKIBaseURL(baseURL)
	if problem != "" {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, problem)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	client := a.pkiClient
	if client == nil {
		client = netguard.NewSafeClient(15 * time.Second)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	endpoint := fmt.Sprintf("%s/outagedetection/v1/certificates?limit=%d", baseURL, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Venafi request URL")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Venafi request URL"})
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-pki-inventory")
	req.Header.Set("tppl-api-key", token)
	resp, err := client.Do(req)
	if err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "venafi certificate list request failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Venafi"})
		return
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if readErr != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "venafi certificate list read failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read Venafi response"})
		return
	}
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("venafi returned HTTP %d listing certificates", resp.StatusCode)
		a.recordPKIInventoryFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	var payload venafiCertificateListResponse
	if err := json.Unmarshal(raw, &payload); err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Venafi certificate list response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Venafi certificate list response"})
		return
	}
	seen := map[string]int{}
	certs := make([]store.TenantPKICertificate, 0, len(payload.Certificates))
	for _, rec := range payload.Certificates {
		cert, mapErr := venafiCertificateMapping(rec)
		if mapErr != nil {
			a.recordPKIInventoryFailure(r.Context(), r, tenant, mapErr.Error())
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": mapErr.Error()})
			return
		}
		cert.TenantID = tenant
		if idx, exists := seen[cert.SerialNumber]; exists {
			certs[idx] = *cert
			continue
		}
		seen[cert.SerialNumber] = len(certs)
		certs = append(certs, *cert)
	}
	totalKeys := len(certs)
	if payload.Count > totalKeys {
		totalKeys = payload.Count
	}
	truncated := totalKeys > len(certs)
	if len(certs) > limit {
		certs = certs[:limit]
		truncated = true
	}
	syncedAt := time.Now().UTC()
	if err := a.store.ReplaceTenantPKICertificates(r.Context(), tenant, "venafi", certs, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RecordTenantPKIInventorySync(r.Context(), tenant, "synced", "", len(certs), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "PKI_INVENTORY_SYNC",
		Details: fmt.Sprintf("success=true provider=venafi count=%d total_keys=%d truncated=%t tenant=%s",
			len(certs), totalKeys, truncated, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "venafi", "count": len(certs),
		"total_keys": totalKeys, "truncated": truncated, "synced_at": syncedAt,
	})
}
