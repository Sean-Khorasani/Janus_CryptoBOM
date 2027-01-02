package httpapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
	"github.com/janus-cbom/janus/server/internal/store"
)

const defaultKMSInventoryLimit = 200

var (
	kmsRegionRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,30}[a-z0-9]$`)
	kmsAccessKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)
)

type kmsConfigRequest struct {
	Provider          string `json:"provider"`
	BaseURL           string `json:"base_url"`
	Region            string `json:"region"`
	AccessKeyID       string `json:"access_key_id"`
	SecretAccessKey   string `json:"secret_access_key"`
	SessionToken      string `json:"session_token"`
	Mount             string `json:"mount"`
	Namespace         string `json:"namespace"`
	Token             string `json:"token"`
	ClearSecret       bool   `json:"clear_secret"`
	ClearSessionToken bool   `json:"clear_session_token"`
	ClearToken        bool   `json:"clear_token"`
}

type kmsConfigView struct {
	Configured             bool       `json:"configured"`
	TenantID               string     `json:"tenant_id,omitempty"`
	Provider               string     `json:"provider,omitempty"`
	BaseURL                string     `json:"base_url,omitempty"`
	Region                 string     `json:"region,omitempty"`
	AccessKeyID            string     `json:"access_key_id,omitempty"`
	Mount                  string     `json:"mount,omitempty"`
	Namespace              string     `json:"namespace,omitempty"`
	SecretConfigured       bool       `json:"secret_configured"`
	TokenConfigured        bool       `json:"token_configured"`
	SessionTokenConfigured bool       `json:"session_token_configured"`
	UpdatedBy              string     `json:"updated_by,omitempty"`
	UpdatedAt              *time.Time `json:"updated_at,omitempty"`
	LastSyncAt             *time.Time `json:"last_sync_at,omitempty"`
	LastSyncStatus         string     `json:"last_sync_status,omitempty"`
	LastSyncError          string     `json:"last_sync_error,omitempty"`
	LastSyncCount          int        `json:"last_sync_count"`
}

func kmsConfigViewFor(c *store.TenantKMSConfig) kmsConfigView {
	if c == nil {
		return kmsConfigView{Configured: false}
	}
	updated := c.UpdatedAt
	return kmsConfigView{
		Configured: true, TenantID: c.TenantID, Provider: c.Provider, BaseURL: c.BaseURL,
		Region: c.Region, AccessKeyID: c.AccessKeyID, Mount: c.Mount, Namespace: c.Namespace,
		SecretConfigured:       c.SecretCiphertext != "" && c.Provider == "aws_kms",
		TokenConfigured:        c.SecretCiphertext != "" && c.Provider == "vault_transit",
		SessionTokenConfigured: c.SessionTokenCiphertext != "",
		UpdatedBy:              c.UpdatedBy, UpdatedAt: &updated,
		LastSyncAt: c.LastSyncAt, LastSyncStatus: c.LastSyncStatus,
		LastSyncError: c.LastSyncError, LastSyncCount: c.LastSyncCount,
	}
}

// adminKMS handles GET/PUT/DELETE /api/admin/kms.
func (a *API) adminKMS(w http.ResponseWriter, r *http.Request) {
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	switch r.Method {
	case http.MethodGet:
		cfg, err := a.store.GetTenantKMSConfig(r.Context(), tenant)
		if err != nil {
			if errorsIsNoRows(err) {
				writeJSON(w, http.StatusOK, kmsConfigViewFor(nil))
				return
			}
			writeError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, kmsConfigViewFor(cfg))
	case http.MethodPut:
		var req kmsConfigRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		if req.Provider != "aws_kms" && req.Provider != "vault_transit" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "provider must be aws_kms or vault_transit"})
			return
		}
		baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
		switch req.Provider {
		case "aws_kms":
			if baseURL != "" {
				validated, problem := validatePKIBaseURL(baseURL)
				if problem != "" {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
					return
				}
				baseURL = validated
			}
			req.Region = strings.ToLower(strings.TrimSpace(req.Region))
			if !kmsRegionRE.MatchString(req.Region) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "region is required (for example us-east-1)"})
				return
			}
			req.AccessKeyID = strings.TrimSpace(req.AccessKeyID)
			if !kmsAccessKeyRE.MatchString(req.AccessKeyID) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "access_key_id must be 8-128 letters, digits, '_' or '-'"})
				return
			}
			req.SecretAccessKey = strings.TrimSpace(req.SecretAccessKey)
			if len(req.SecretAccessKey) > 256 || strings.ContainsAny(req.SecretAccessKey, "\r\n") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret_access_key must be at most 256 characters without control characters"})
				return
			}
			req.SessionToken = strings.TrimSpace(req.SessionToken)
			if len(req.SessionToken) > 2048 || strings.ContainsAny(req.SessionToken, "\r\n") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "session_token must be at most 2048 characters without control characters"})
				return
			}
		case "vault_transit":
			validated, problem := validatePKIBaseURL(baseURL)
			if problem != "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": problem})
				return
			}
			baseURL = validated
			req.Mount = strings.Trim(strings.TrimSpace(req.Mount), "/")
			if req.Mount == "" {
				req.Mount = "transit"
			}
			if !validPKIPath(req.Mount) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "mount must be a safe Vault mount path (letters, digits, '.', '_', '-', '/')"})
				return
			}
			req.Namespace = strings.Trim(strings.TrimSpace(req.Namespace), "/")
			if req.Namespace != "" && !validPKIPath(req.Namespace) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "namespace must be a safe Vault namespace path"})
				return
			}
			req.Token = strings.TrimSpace(req.Token)
			if len(req.Token) > 512 || strings.ContainsAny(req.Token, "\r\n") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token must be at most 512 characters without control characters"})
				return
			}
		}
		existing, err := a.store.GetTenantKMSConfig(r.Context(), tenant)
		if err != nil && !errorsIsNoRows(err) {
			writeError(w, err)
			return
		}
		sameProvider := existing != nil && existing.Provider == req.Provider
		cfg := &store.TenantKMSConfig{
			TenantID: tenant, Provider: req.Provider, BaseURL: baseURL,
			Region: req.Region, AccessKeyID: req.AccessKeyID, UpdatedBy: actor,
		}
		if req.Provider == "aws_kms" {
			switch {
			case req.ClearSecret:
				cfg.SecretCiphertext = ""
			case req.SecretAccessKey != "":
				encrypted, err := a.encryptTenantField(r.Context(), tenant, req.SecretAccessKey)
				if err != nil {
					writeError(w, err)
					return
				}
				cfg.SecretCiphertext = encrypted
			case sameProvider:
				cfg.SecretCiphertext = existing.SecretCiphertext
			}
			if !sameProvider && cfg.SecretCiphertext == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "secret_access_key is required when creating a KMS configuration"})
				return
			}
			switch {
			case req.ClearSessionToken:
				cfg.SessionTokenCiphertext = ""
			case req.SessionToken != "":
				encrypted, err := a.encryptTenantField(r.Context(), tenant, req.SessionToken)
				if err != nil {
					writeError(w, err)
					return
				}
				cfg.SessionTokenCiphertext = encrypted
			case sameProvider:
				cfg.SessionTokenCiphertext = existing.SessionTokenCiphertext
			}
		} else {
			cfg.Region = ""
			cfg.AccessKeyID = ""
			cfg.Mount = req.Mount
			cfg.Namespace = req.Namespace
			switch {
			case req.ClearToken:
				cfg.SecretCiphertext = ""
			case req.Token != "":
				encrypted, err := a.encryptTenantField(r.Context(), tenant, req.Token)
				if err != nil {
					writeError(w, err)
					return
				}
				cfg.SecretCiphertext = encrypted
			case sameProvider:
				cfg.SecretCiphertext = existing.SecretCiphertext
			}
			if !sameProvider && cfg.SecretCiphertext == "" {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required when creating a Vault Transit KMS configuration"})
				return
			}
		}
		saved, err := a.store.UpsertTenantKMSConfig(r.Context(), cfg)
		if err != nil {
			writeError(w, err)
			return
		}
		a.insertAudit(r, &store.AuditLog{
			Username: actor, Action: "KMS_CONFIG_UPDATE",
			Details: fmt.Sprintf("provider=%s region=%s base_url=%s access_key_id=%s mount=%s namespace=%s secret_configured=%t token_configured=%t session_token_configured=%t tenant=%s",
				saved.Provider, saved.Region, saved.BaseURL, saved.AccessKeyID, saved.Mount, saved.Namespace,
				saved.SecretCiphertext != "" && saved.Provider == "aws_kms",
				saved.SecretCiphertext != "" && saved.Provider == "vault_transit",
				saved.SessionTokenCiphertext != "", tenant),
		})
		writeJSON(w, http.StatusOK, kmsConfigViewFor(saved))
	case http.MethodDelete:
		deleted, err := a.store.DeleteTenantKMSConfig(r.Context(), tenant)
		if err != nil {
			writeError(w, err)
			return
		}
		if !deleted {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "KMS configuration not found"})
			return
		}
		a.insertAudit(r, &store.AuditLog{Username: actor, Action: "KMS_CONFIG_DELETE", Details: "tenant=" + tenant})
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func awsKMSDefaultEndpoint(region string) string {
	if strings.HasPrefix(region, "cn-") {
		return "https://kms." + region + ".amazonaws.com.cn"
	}
	return "https://kms." + region + ".amazonaws.com"
}

func awsKMSEndpoint(cfg *store.TenantKMSConfig) string {
	if cfg.BaseURL != "" {
		return strings.TrimRight(cfg.BaseURL, "/")
	}
	return awsKMSDefaultEndpoint(cfg.Region)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(data))
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// signAWSKMSRequest signs an AWS KMS JSON API request with AWS Signature
// Version 4 (service "kms"). Request body must be the exact payload sent.
func signAWSKMSRequest(req *http.Request, body []byte, region, accessKey, secretKey, sessionToken string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	dateStamp := now.UTC().Format("20060102")
	headers := map[string]string{
		"content-type": "application/x-amz-json-1.1",
		"host":         req.URL.Host,
		"x-amz-date":   amzDate,
		"x-amz-target": req.Header.Get("X-Amz-Target"),
	}
	if sessionToken != "" {
		headers["x-amz-security-token"] = sessionToken
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, name := range names {
		canonicalHeaders.WriteString(name)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headers[name]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(names, ";")
	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		req.URL.Query().Encode(),
		canonicalHeaders.String(),
		signedHeaders,
		sha256Hex(body),
	}, "\n")
	scope := dateStamp + "/" + region + "/kms/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "kms")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Date", amzDate)
	if sessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", sessionToken)
	}
	req.Header.Set("Authorization",
		"AWS4-HMAC-SHA256 Credential="+accessKey+"/"+scope+
			", SignedHeaders="+signedHeaders+", Signature="+signature)
}

func (a *API) awsKMSCall(ctx context.Context, client *http.Client, cfg *store.TenantKMSConfig,
	secret, sessionToken, target string, payload any) ([]byte, int, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, awsKMSEndpoint(cfg)+"/", bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("invalid aws kms request URL")
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "janus-kms-inventory")
	req.Header.Set("X-Amz-Target", "TrentService."+target)
	signAWSKMSRequest(req, body, cfg.Region, cfg.AccessKeyID, secret, sessionToken, time.Now().UTC())
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("aws kms request failed: %v", err)
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if readErr != nil {
		return nil, resp.StatusCode, fmt.Errorf("aws kms response read failed")
	}
	return raw, resp.StatusCode, nil
}

func (a *API) recordKMSFailure(ctx context.Context, r *http.Request, tenant, message string) {
	message = truncateRunes(message, 256)
	_ = a.store.RecordTenantKMSSync(ctx, tenant, "error", message, 0, time.Now().UTC())
	a.insertAudit(r, &store.AuditLog{
		Action:  "KMS_INVENTORY_SYNC",
		Details: "success=false error=" + message + " tenant=" + tenant,
	})
}

type kmsInventorySyncRequest struct {
	Limit int `json:"limit"`
}

func awsKSMMetadataTime(seconds *float64) *time.Time {
	if seconds == nil || *seconds <= 0 {
		return nil
	}
	t := time.Unix(int64(*seconds), 0).UTC()
	return &t
}

// adminKMSSync handles POST /api/admin/kms/sync: list AWS KMS keys via
// SigV4-signed ListKeys/DescribeKey calls and replace the tenant key cache.
func (a *API) adminKMSSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	actor, _ := r.Context().Value(UserContextKey).(string)
	cfg, err := a.store.GetTenantKMSConfig(r.Context(), tenant)
	if err != nil {
		if errorsIsNoRows(err) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "KMS inventory is not configured"})
			return
		}
		writeError(w, err)
		return
	}
	reqBody := kmsInventorySyncRequest{Limit: defaultKMSInventoryLimit}
	if r.Body != nil {
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&reqBody); err != nil && !errorsIsEOF(err) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON body"})
			return
		}
	}
	if reqBody.Limit == 0 {
		reqBody.Limit = defaultKMSInventoryLimit
	}
	if reqBody.Limit < 1 || reqBody.Limit > 500 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be 1-500"})
		return
	}
	if cfg.Provider == "vault_transit" {
		a.syncVaultTransitKMS(w, r, tenant, actor, cfg, reqBody.Limit)
		return
	}
	if cfg.Provider != "aws_kms" {
		a.recordKMSFailure(r.Context(), r, tenant, "unsupported KMS provider")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported KMS provider"})
		return
	}
	if len(cfg.SecretCiphertext) == 0 {
		a.recordKMSFailure(r.Context(), r, tenant, "stored AWS secret access key is missing")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored AWS secret access key is missing"})
		return
	}
	secret, dErr := a.decryptTenantField(r.Context(), tenant, cfg.SecretCiphertext)
	if dErr != nil {
		a.recordKMSFailure(r.Context(), r, tenant, "stored AWS secret access key could not be decrypted")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored AWS secret access key could not be decrypted"})
		return
	}
	sessionToken := ""
	if cfg.SessionTokenCiphertext != "" {
		plain, tErr := a.decryptTenantField(r.Context(), tenant, cfg.SessionTokenCiphertext)
		if tErr != nil {
			a.recordKMSFailure(r.Context(), r, tenant, "stored AWS session token could not be decrypted")
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "stored AWS session token could not be decrypted"})
			return
		}
		sessionToken = plain
	}
	client := a.kmsClient
	if client == nil {
		client = netguard.NewSafeClient(15 * time.Second)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	type keyRef struct {
		KeyID  string `json:"KeyId"`
		KeyArn string `json:"KeyArn"`
	}
	refsByID := map[string]keyRef{}
	pageCount := 0
	marker := ""
	for {
		if pageCount >= 100 {
			a.recordKMSFailure(r.Context(), r, tenant, "aws kms list keys pagination limit reached")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "aws kms list keys pagination limit reached"})
			return
		}
		pageCount++
		payload := map[string]any{"Limit": 1000}
		if marker != "" {
			payload["Marker"] = marker
		}
		raw, status, callErr := a.awsKMSCall(ctx, client, cfg, secret, sessionToken, "ListKeys", payload)
		if callErr != nil {
			a.recordKMSFailure(r.Context(), r, tenant, "aws kms list keys request failed")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach AWS KMS"})
			return
		}
		if status != http.StatusOK {
			msg := fmt.Sprintf("aws kms returned HTTP %d listing keys", status)
			a.recordKMSFailure(r.Context(), r, tenant, msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		var listResp struct {
			Keys       []keyRef `json:"Keys"`
			NextMarker string   `json:"NextMarker"`
			Truncated  bool     `json:"Truncated"`
		}
		if err := json.Unmarshal(raw, &listResp); err != nil {
			a.recordKMSFailure(r.Context(), r, tenant, "invalid aws kms list keys response")
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid aws kms list keys response"})
			return
		}
		for _, key := range listResp.Keys {
			key.KeyID = strings.TrimSpace(key.KeyID)
			if key.KeyID == "" {
				continue
			}
			refsByID[key.KeyID] = key
		}
		if !listResp.Truncated || strings.TrimSpace(listResp.NextMarker) == "" {
			break
		}
		marker = listResp.NextMarker
	}
	allIDs := make([]string, 0, len(refsByID))
	for id := range refsByID {
		allIDs = append(allIDs, id)
	}
	sort.Strings(allIDs)
	totalKeys := len(allIDs)
	selectedIDs := allIDs
	truncated := false
	if len(selectedIDs) > reqBody.Limit {
		selectedIDs = selectedIDs[:reqBody.Limit]
		truncated = true
	}
	keys := make([]store.TenantKMSKey, 0, len(selectedIDs))
	for _, keyID := range selectedIDs {
		raw, status, callErr := a.awsKMSCall(ctx, client, cfg, secret, sessionToken, "DescribeKey", map[string]any{"KeyId": keyID})
		if callErr != nil {
			a.recordKMSFailure(r.Context(), r, tenant, "aws kms describe key request failed for "+keyID)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to reach AWS KMS"})
			return
		}
		if status != http.StatusOK {
			msg := fmt.Sprintf("aws kms returned HTTP %d describing key %s", status, keyID)
			a.recordKMSFailure(r.Context(), r, tenant, msg)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": msg})
			return
		}
		var describeResp struct {
			KeyMetadata struct {
				AWSAccountID          string   `json:"AWSAccountId"`
				KeyID                 string   `json:"KeyId"`
				Arn                   string   `json:"Arn"`
				CreationDate          *float64 `json:"CreationDate"`
				Enabled               bool     `json:"Enabled"`
				Description           string   `json:"Description"`
				KeyUsage              string   `json:"KeyUsage"`
				KeyState              string   `json:"KeyState"`
				Origin                string   `json:"Origin"`
				KeyManager            string   `json:"KeyManager"`
				KeySpec               string   `json:"KeySpec"`
				CustomerMasterKeySpec string   `json:"CustomerMasterKeySpec"`
				DeletionDate          *float64 `json:"DeletionDate"`
				MultiRegion           bool     `json:"MultiRegion"`
			} `json:"KeyMetadata"`
		}
		if err := json.Unmarshal(raw, &describeResp); err != nil || describeResp.KeyMetadata.KeyID == "" && describeResp.KeyMetadata.Arn == "" {
			a.recordKMSFailure(r.Context(), r, tenant, "invalid aws kms describe key response for "+keyID)
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "invalid aws kms describe key response"})
			return
		}
		meta := describeResp.KeyMetadata
		resolvedID := strings.TrimSpace(meta.KeyID)
		if resolvedID == "" {
			resolvedID = keyID
		}
		arn := strings.TrimSpace(meta.Arn)
		if arn == "" {
			arn = strings.TrimSpace(refsByID[keyID].KeyArn)
		}
		keySpec := strings.TrimSpace(meta.KeySpec)
		if keySpec == "" {
			keySpec = strings.TrimSpace(meta.CustomerMasterKeySpec)
		}
		keys = append(keys, store.TenantKMSKey{
			Provider: "aws_kms", KeyID: resolvedID, ARN: arn,
			AccountID:   strings.TrimSpace(meta.AWSAccountID),
			Description: truncateRunes(meta.Description, 512),
			KeyManager:  meta.KeyManager, KeyState: meta.KeyState, KeySpec: keySpec,
			KeyUsage: meta.KeyUsage, Origin: meta.Origin, Enabled: meta.Enabled,
			MultiRegion:  meta.MultiRegion,
			CreationDate: awsKSMMetadataTime(meta.CreationDate),
			DeletionDate: awsKSMMetadataTime(meta.DeletionDate),
		})
	}
	syncedAt := time.Now().UTC()
	if err := a.store.ReplaceTenantKMSKeys(r.Context(), tenant, "aws_kms", keys, syncedAt); err != nil {
		writeError(w, err)
		return
	}
	if err := a.store.RecordTenantKMSSync(r.Context(), tenant, "synced", "", len(keys), syncedAt); err != nil {
		writeError(w, err)
		return
	}
	a.insertAudit(r, &store.AuditLog{
		Username: actor, Action: "KMS_INVENTORY_SYNC",
		Details: fmt.Sprintf("success=true provider=aws_kms count=%d total_keys=%d truncated=%t tenant=%s",
			len(keys), totalKeys, truncated, tenant),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "synced", "provider": "aws_kms", "count": len(keys),
		"total_keys": totalKeys, "truncated": truncated, "synced_at": syncedAt,
	})
}

// listKMSKeys handles GET /api/kms/keys: cached tenant external KMS key inventory.
func (a *API) listKMSKeys(w http.ResponseWriter, r *http.Request) {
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
	var cursor *kmsKeyCursor
	if rawCursor := strings.TrimSpace(query.Get("cursor")); rawCursor != "" {
		decoded, err := decodeKMSKeyCursor(rawCursor)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		cursor = decoded
	}
	keys, err := a.store.ListTenantKMSKeys(r.Context(), tenant, "")
	if err != nil {
		writeError(w, err)
		return
	}
	items := make([]store.TenantKMSKey, len(keys))
	copy(items, keys)
	sortKMSKeys(items)
	total := len(items)
	filtered := make([]store.TenantKMSKey, 0, len(items))
	for _, k := range items {
		if cursor == nil || kmsKeyAfterCursor(k, *cursor) {
			filtered = append(filtered, k)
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
		w.Header().Set("X-Next-Cursor", encodeKMSKeyCursor(last.KeyID, last.Provider))
	}
	writeJSON(w, http.StatusOK, page)
}
