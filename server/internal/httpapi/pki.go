package httpapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

type pkiConfigRequest struct {
	Provider      string `json:"provider"`
	BaseURL       string `json:"base_url"`
	Mount         string `json:"mount"`
	Role          string `json:"role"`
	Username      string `json:"username"`
	Namespace     string `json:"namespace"`
	Token         string `json:"token"`
	ClearToken    bool   `json:"clear_token"`
	ClearUsername bool   `json:"clear_username"`
}

type pkiConfigView struct {
	Configured            bool       `json:"configured"`
	TenantID              string     `json:"tenant_id,omitempty"`
	Provider              string     `json:"provider,omitempty"`
	BaseURL               string     `json:"base_url,omitempty"`
	Mount                 string     `json:"mount,omitempty"`
	Role                  string     `json:"role,omitempty"`
	Username              string     `json:"username,omitempty"`
	Namespace             string     `json:"namespace,omitempty"`
	TokenConfigured       bool       `json:"token_configured"`
	UpdatedBy             string     `json:"updated_by,omitempty"`
	UpdatedAt             *time.Time `json:"updated_at,omitempty"`
	LastIssuedAt          *time.Time `json:"last_issued_at,omitempty"`
	LastIssuedSerial      string     `json:"last_issued_serial,omitempty"`
	LastIssuedCommonName  string     `json:"last_issued_common_name,omitempty"`
	LastIssueStatus       string     `json:"last_issue_status,omitempty"`
	LastIssueError        string     `json:"last_issue_error,omitempty"`
	LastInventorySyncedAt *time.Time `json:"last_inventory_synced_at,omitempty"`
	LastInventoryStatus   string     `json:"last_inventory_status,omitempty"`
	LastInventoryError    string     `json:"last_inventory_error,omitempty"`
	LastInventoryCount    int        `json:"last_inventory_count"`
}

func pkiConfigViewFor(c *store.TenantPKIConfig) pkiConfigView {
	if c == nil {
		return pkiConfigView{Configured: false}
	}
	updated := c.UpdatedAt
	return pkiConfigView{
		Configured: true, TenantID: c.TenantID, Provider: c.Provider, BaseURL: c.BaseURL,
		Mount: c.Mount, Role: c.Role, Username: c.Username, Namespace: c.Namespace,
		TokenConfigured: c.TokenCiphertext != "",
		UpdatedBy:       c.UpdatedBy, UpdatedAt: &updated, LastIssuedAt: c.LastIssuedAt,
		LastIssuedSerial: c.LastIssuedSerial, LastIssuedCommonName: c.LastIssuedCommonName,
		LastIssueStatus: c.LastIssueStatus, LastIssueError: c.LastIssueError,
		LastInventorySyncedAt: c.LastInventorySyncedAt, LastInventoryStatus: c.LastInventoryStatus,
		LastInventoryError: c.LastInventoryError, LastInventoryCount: c.LastInventoryCount,
	}
}

func validPKIPath(value string) bool {
	if value == "" || len(value) > 128 || strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") ||
		strings.Contains(value, "//") || strings.Contains(value, "..") {
		return false
	}
	for _, seg := range strings.Split(value, "/") {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
				return false
			}
		}
	}
	return true
}

func validatePKIBaseURL(raw string) (string, string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", "base_url is required"
	}
	if err := validateWebhookURL(raw); err != nil {
		return "", "base_url must be an HTTPS URL (or localhost HTTP)"
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "base_url must be a valid URL without query or fragment"
	}
	return raw, ""
}

// adminPKI handles GET/PUT/DELETE /api/admin/pki.
func (a *API) adminPKI(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetTenantPKIConfig(r.Context(), tenant)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				writeJSON(w, http.StatusOK, pkiConfigViewFor(nil))
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, pkiConfigViewFor(cfg))
	case http.MethodPut:
		var req pkiConfigRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		if req.Provider != "vault" && req.Provider != "venafi" && req.Provider != "keyfactor" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider must be vault, venafi or keyfactor"})
			return
		}
		rawBaseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
		if req.Provider == "venafi" && rawBaseURL == "" {
			rawBaseURL = "https://api.venafi.cloud"
		}
		baseURL, problem := validatePKIBaseURL(rawBaseURL)
		if problem != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
			return
		}
		if req.Provider == "vault" {
			req.Mount = strings.Trim(strings.TrimSpace(req.Mount), "/")
			if req.Mount == "" {
				req.Mount = "pki"
			}
			if !validPKIPath(req.Mount) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mount must be a safe Vault mount path (letters, digits, '.', '_', '-', '/')"})
				return
			}
			req.Role = strings.TrimSpace(req.Role)
			if !validPKIPath(req.Role) || strings.Contains(req.Role, "/") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role is required and must use letters, digits, '.', '_' or '-'"})
				return
			}
			req.Namespace = strings.Trim(strings.TrimSpace(req.Namespace), "/")
			if req.Namespace != "" && !validPKIPath(req.Namespace) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "namespace must be a safe Vault namespace path"})
				return
			}
			req.Username = ""
		} else if req.Provider == "venafi" {
			req.Mount = ""
			req.Role = ""
			req.Namespace = ""
			req.Username = ""
		} else {
			req.Mount = ""
			req.Role = ""
			req.Namespace = ""
			req.Username = strings.TrimSpace(req.Username)
			if len(req.Username) > 256 || strings.ContainsAny(req.Username, "\r\n") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username must be at most 256 characters without control characters"})
				return
			}
		}
		req.Token = strings.TrimSpace(req.Token)
		if len(req.Token) > 512 || strings.ContainsAny(req.Token, "\r\n") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token must be at most 512 characters without control characters"})
			return
		}
		existing, err := a.store.GetTenantPKIConfig(r.Context(), tenant)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, err)
			return
		}
		sameProvider := existing != nil && existing.Provider == req.Provider
		cfg := &store.TenantPKIConfig{
			TenantID: tenant, Provider: req.Provider, BaseURL: baseURL, Mount: req.Mount,
			Role: req.Role, Username: req.Username, Namespace: req.Namespace, UpdatedBy: actor,
		}
		if req.Provider == "keyfactor" {
			switch {
			case req.ClearUsername:
				cfg.Username = ""
			case req.Username != "":
				cfg.Username = req.Username
			case sameProvider:
				cfg.Username = existing.Username
			}
		}
		switch {
		case req.ClearToken:
			cfg.TokenCiphertext = ""
		case req.Token != "":
			encrypted, err := a.encryptTenantField(r.Context(), tenant, req.Token)
			if err != nil {
				writeError(w, err)
				return
			}
			cfg.TokenCiphertext = encrypted
		case sameProvider:
			cfg.TokenCiphertext = existing.TokenCiphertext
		}
		if !sameProvider && cfg.TokenCiphertext == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required when creating a PKI configuration"})
			return
		}
		saved, err := a.store.UpsertTenantPKIConfig(r.Context(), cfg)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "PKI_CONFIG_UPDATE",
			Details: fmt.Sprintf("provider=%s base_url=%s mount=%s role=%s namespace=%s username_configured=%t token_configured=%t tenant=%s",
				saved.Provider, saved.BaseURL, saved.Mount, saved.Role, saved.Namespace,
				saved.Username != "", saved.TokenCiphertext != "", tenant),
		})
		writeJSON(w, http.StatusOK, pkiConfigViewFor(saved))
	case http.MethodDelete:
		deleted, err := a.store.DeleteTenantPKIConfig(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "PKI configuration not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "PKI_CONFIG_DELETE", Details: "tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (a *API) recordPKIIssueFailure(ctx context.Context, r *http.Request, tenant, commonName, message string) {
	message = truncateRunes(message, 256)
	_ = a.store.RecordTenantPKIIssue(ctx, tenant, "error", message, "", commonName, time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Action:  "PKI_ISSUE",
		Details: fmt.Sprintf("success=false error=%s common_name=%s tenant=%s", message, commonName, tenant),
	})
}

type pkiIssueRequest struct {
	CSRPEM string `json:"csr_pem"`
}

// issueCertificate handles POST /api/certificates/issue: sign a PEM CSR through
// the tenant's configured HashiCorp Vault PKI mount/role.
func (a *API) issueCertificate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	var req pkiIssueRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 96<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
		return
	}
	req.CSRPEM = strings.TrimSpace(req.CSRPEM)
	if req.CSRPEM == "" || len(req.CSRPEM) > 64<<10 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "csr_pem is required (max 64 KiB)"})
		return
	}
	block, _ := pem.Decode([]byte(req.CSRPEM))
	if block == nil || (block.Type != "CERTIFICATE REQUEST" && block.Type != "NEW CERTIFICATE REQUEST") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "csr_pem must be a PEM-encoded certificate request"})
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "csr_pem is not a valid signed certificate request"})
		return
	}
	commonName := strings.TrimSpace(csr.Subject.CommonName)
	cfg, err := a.store.GetTenantPKIConfig(r.Context(), tenant)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "PKI issuance is not configured"})
			return
		}
		writeError(w, err)
		return
	}
	if cfg.Provider != "vault" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "certificate issuance is only supported for Vault PKI configurations"})
		return
	}
	token := ""
	if cfg.TokenCiphertext != "" {
		plain, dErr := a.decryptTenantField(r.Context(), tenant, cfg.TokenCiphertext)
		if dErr != nil {
			a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "stored Vault token could not be decrypted")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored Vault token could not be decrypted"})
			return
		}
		token = plain
	}
	baseURL, problem := validatePKIBaseURL(cfg.BaseURL)
	if problem != "" {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, problem)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
		return
	}
	requestURL := fmt.Sprintf("%s/v1/%s/sign/%s", baseURL, escapeGitPath(cfg.Mount), url.PathEscape(cfg.Role))
	payload, _ := json.Marshal(map[string]string{"csr": req.CSRPEM, "format": "pem"})
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, requestURL, bytes.NewReader(payload))
	if err != nil {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "invalid Vault request URL")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid Vault request URL"})
		return
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("User-Agent", "janus-pki-issue")
	if token != "" {
		httpReq.Header.Set("X-Vault-Token", token)
	}
	if cfg.Namespace != "" {
		httpReq.Header.Set("X-Vault-Namespace", cfg.Namespace)
	}
	client := a.pkiClient
	if client == nil {
		client = netguard.NewSafeClient(15 * time.Second)
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "vault request failed: "+err.Error())
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach Vault PKI"})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		msg := fmt.Sprintf("vault returned HTTP %d", resp.StatusCode)
		var vaultErr struct {
			Errors []string `json:"errors"`
		}
		if json.Unmarshal(body, &vaultErr) == nil && len(vaultErr.Errors) > 0 && strings.TrimSpace(vaultErr.Errors[0]) != "" {
			msg += ": " + truncateRunes(strings.TrimSpace(vaultErr.Errors[0]), 160)
		}
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, msg)
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
		return
	}
	var wrapper struct {
		Data struct {
			Certificate  string   `json:"certificate"`
			IssuingCA    string   `json:"issuing_ca"`
			CAChain      []string `json:"ca_chain"`
			SerialNumber string   `json:"serial_number"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapper); err != nil || strings.TrimSpace(wrapper.Data.Certificate) == "" {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "invalid Vault PKI response")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid Vault PKI response"})
		return
	}
	certBlock, _ := pem.Decode([]byte(wrapper.Data.Certificate))
	if certBlock == nil || certBlock.Type != "CERTIFICATE" {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "Vault returned a non-certificate PEM")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Vault returned a non-certificate PEM"})
		return
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "Vault returned an invalid certificate")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Vault returned an invalid certificate"})
		return
	}
	csrKey, csrErr := x509.MarshalPKIXPublicKey(csr.PublicKey)
	certKey, certErr := x509.MarshalPKIXPublicKey(cert.PublicKey)
	if csrErr != nil || certErr != nil || !bytes.Equal(csrKey, certKey) {
		a.recordPKIIssueFailure(r.Context(), r, tenant, commonName, "issued certificate public key does not match CSR")
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "issued certificate public key does not match CSR"})
		return
	}
	serial := strings.TrimSpace(wrapper.Data.SerialNumber)
	if serial == "" {
		serial = cert.SerialNumber.Text(16)
	}
	if cert.Subject.CommonName != "" {
		commonName = strings.TrimSpace(cert.Subject.CommonName)
	}
	issuedAt := time.Now().UTC()
	if err := a.store.RecordTenantPKIIssue(r.Context(), tenant, "issued", "", serial, commonName, issuedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "PKI_ISSUE",
		Details: fmt.Sprintf("success=true provider=vault mount=%s role=%s serial=%s common_name=%s tenant=%s",
			cfg.Mount, cfg.Role, serial, commonName, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate":   wrapper.Data.Certificate,
		"issuing_ca":    wrapper.Data.IssuingCA,
		"ca_chain":      wrapper.Data.CAChain,
		"serial_number": serial,
		"common_name":   commonName,
		"not_before":    cert.NotBefore.UTC(),
		"not_after":     cert.NotAfter.UTC(),
		"issued_at":     issuedAt,
	})
}
