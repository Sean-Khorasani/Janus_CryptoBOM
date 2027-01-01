package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

type keyfactorCertificateResponse struct {
	ID                       int64  `json:"Id"`
	IssuedCN                 string `json:"IssuedCN"`
	IssuedDN                 string `json:"IssuedDN"`
	IssuerDN                 string `json:"IssuerDN"`
	CertificateAuthorityName string `json:"CertificateAuthorityName"`
	NotBefore                string `json:"NotBefore"`
	NotAfter                 string `json:"NotAfter"`
	SerialNumber             string `json:"SerialNumber"`
	Thumbprint               string `json:"Thumbprint"`
	CertState                int    `json:"CertState"`
	CertStateString          string `json:"CertStateString"`
	RevocationDate           string `json:"RevocationDate"`
	KeyAlgorithm             string `json:"KeyAlgorithm"`
	KeySizeInBits            int    `json:"KeySizeInBits"`
}

func keyfactorCertificatesEndpoint(baseURL string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if strings.HasSuffix(strings.ToLower(base), "/keyfactorapi") {
		return base + "/Certificates"
	}
	return base + "/KeyfactorAPI/Certificates"
}

func keyfactorCertificateMapping(rec keyfactorCertificateResponse) (*store.TenantPKICertificate, error) {
	serial := strings.TrimSpace(rec.SerialNumber)
	if serial == "" {
		serial = strings.TrimSpace(rec.Thumbprint)
	}
	if serial == "" && rec.ID > 0 {
		serial = strconv.FormatInt(rec.ID, 10)
	}
	if serial == "" {
		return nil, fmt.Errorf("invalid Keyfactor certificate record (missing serial number)")
	}
	commonName := strings.TrimSpace(rec.IssuedCN)
	subject := strings.TrimSpace(rec.IssuedDN)
	if subject == "" && commonName != "" {
		subject = "CN=" + commonName
	}
	issuer := strings.TrimSpace(rec.IssuerDN)
	if issuer == "" {
		if caName := strings.TrimSpace(rec.CertificateAuthorityName); caName != "" {
			issuer = "CN=" + caName
		}
	}
	notBefore, err := parsePKITimestamp(rec.NotBefore)
	if err != nil {
		return nil, fmt.Errorf("invalid Keyfactor certificate timestamp for %s", serial)
	}
	notAfter, err := parsePKITimestamp(rec.NotAfter)
	if err != nil {
		return nil, fmt.Errorf("invalid Keyfactor certificate timestamp for %s", serial)
	}
	var revokedAt *time.Time
	revoked := rec.CertState == 2 || strings.EqualFold(strings.TrimSpace(rec.CertStateString), "Revoked")
	if revoked && strings.TrimSpace(rec.RevocationDate) != "" {
		parsed, parseErr := parsePKITimestamp(rec.RevocationDate)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid Keyfactor certificate timestamp for %s", serial)
		}
		revokedAt = parsed
	}
	return &store.TenantPKICertificate{
		Provider: "keyfactor", SerialNumber: serial, CommonName: commonName,
		Subject: subject, Issuer: issuer, NotBefore: notBefore, NotAfter: notAfter,
		RevokedAt: revokedAt,
	}, nil
}

// syncKeyfactorPKI lists certificates from Keyfactor Command and replaces the
// tenant's cached Keyfactor certificate inventory.
func (a *API) syncKeyfactorPKI(w http.ResponseWriter, r *http.Request, tenant, actor string, cfg *store.TenantPKIConfig, limit int) {
	if len(cfg.TokenCiphertext) == 0 {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "stored Keyfactor token is missing")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Keyfactor token is missing"})
		return
	}
	token, dErr := a.decryptTenantField(r.Context(), tenant, cfg.TokenCiphertext)
	if dErr != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "stored Keyfactor token could not be decrypted")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Keyfactor token could not be decrypted"})
		return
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
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	query := url.Values{}
	query.Set("PageReturned", "1")
	query.Set("ReturnLimit", strconv.Itoa(limit))
	query.Set("includeRevoked", "true")
	query.Set("includeExpired", "true")
	query.Set("includeLocations", "false")
	query.Set("includeMetadata", "false")
	query.Set("includeHasPrivateKey", "false")
	endpoint := keyfactorCertificatesEndpoint(baseURL) + "?" + query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Keyfactor request URL")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Keyfactor request URL"})
		return
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-pki-inventory")
	req.Header.Set("x-keyfactor-requested-with", "APIClient")
	if cfg.Username != "" {
		req.SetBasicAuth(cfg.Username, token)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "keyfactor certificate list request failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Keyfactor"})
		return
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if readErr != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "keyfactor certificate list read failed")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to read Keyfactor response"})
		return
	}
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("keyfactor returned HTTP %d listing certificates", resp.StatusCode)
		a.recordPKIInventoryFailure(r.Context(), r, tenant, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	var records []keyfactorCertificateResponse
	if err := json.Unmarshal(raw, &records); err != nil {
		a.recordPKIInventoryFailure(r.Context(), r, tenant, "invalid Keyfactor certificate list response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Keyfactor certificate list response"})
		return
	}
	seen := map[string]int{}
	certs := make([]store.TenantPKICertificate, 0, len(records))
	for _, rec := range records {
		cert, mapErr := keyfactorCertificateMapping(rec)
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
	truncated := false
	if len(certs) > limit {
		certs = certs[:limit]
		truncated = true
	}
	syncedAt := time.Now().UTC()
	if err := a.store.ReplaceTenantPKICertificates(r.Context(), tenant, "keyfactor", certs, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RecordTenantPKIInventorySync(r.Context(), tenant, "synced", "", len(certs), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "PKI_INVENTORY_SYNC",
		Details: fmt.Sprintf("success=true provider=keyfactor count=%d total_keys=%d truncated=%t tenant=%s",
			len(certs), totalKeys, truncated, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "keyfactor", "count": len(certs),
		"total_keys": totalKeys, "truncated": truncated, "synced_at": syncedAt,
	})
}
