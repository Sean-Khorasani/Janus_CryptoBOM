// Package oidc implements the OpenID Connect authorization-code + PKCE flow
// with ID-token JWKS verification, JIT claims mapping and SSRF-safe metadata/
// token requests. It relies only on the Go standard library.
package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
)

// Config is the per-tenant OIDC provider configuration.
type Config struct {
	TenantID       string    `json:"tenant_id"`
	Enabled        bool      `json:"enabled"`
	IssuerURL      string    `json:"issuer_url"`
	ClientID       string    `json:"client_id"`
	ClientSecret   string    `json:"client_secret,omitempty"`
	RedirectURL    string    `json:"redirect_url"`
	Scopes         []string  `json:"scopes,omitempty"`
	AllowedDomains []string  `json:"allowed_domains,omitempty"`
	GroupClaim     string    `json:"group_claim,omitempty"`
	AdminGroup     string    `json:"admin_group,omitempty"`
	OperatorGroup  string    `json:"operator_group,omitempty"`
	DefaultRole    string    `json:"default_role"`
	UpdatedBy      string    `json:"updated_by,omitempty"`
	UpdatedAt      time.Time `json:"updated_at,omitempty"`
}

// RedirectURI is kept out of JSON config echoes but persisted/used by the flow.
func (c Config) RedirectURI() string { return c.RedirectURL }

// DefaultConfig returns sane OIDC defaults for a tenant.
func DefaultConfig() Config {
	return Config{
		Enabled:     true,
		Scopes:      []string{"openid", "profile", "email"},
		GroupClaim:  "groups",
		DefaultRole: "viewer",
	}
}

// ValidateConfig checks the operator-supplied OIDC configuration before saving.
func ValidateConfig(cfg Config) error {
	if !cfg.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.IssuerURL) == "" {
		return fmt.Errorf("issuer_url is required")
	}
	if err := netguard.ValidateURL(cfg.IssuerURL); err != nil {
		return fmt.Errorf("issuer_url: %w", err)
	}
	if strings.TrimSpace(cfg.ClientID) == "" {
		return fmt.Errorf("client_id is required")
	}
	if strings.TrimSpace(cfg.RedirectURL) == "" {
		return fmt.Errorf("redirect_url is required")
	}
	if err := netguard.ValidateURL(cfg.RedirectURL); err != nil {
		return fmt.Errorf("redirect_url: %w", err)
	}
	switch cfg.DefaultRole {
	case "", "viewer", "operator", "admin":
	default:
		return fmt.Errorf("default_role must be viewer, operator or admin")
	}
	for _, d := range cfg.AllowedDomains {
		if strings.ContainsAny(d, " /@") || strings.TrimSpace(d) == "" {
			return fmt.Errorf("invalid allowed domain %q", d)
		}
	}
	return nil
}

// Discovery is the subset of the OIDC discovery document Janus needs.
type Discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSUri               string `json:"jwks_uri"`
}

// FetchDiscovery downloads and validates an issuer's discovery document.
func FetchDiscovery(ctx context.Context, client *http.Client, issuerURL string) (*Discovery, error) {
	issuerURL = strings.TrimSpace(issuerURL)
	if err := netguard.ValidateURL(issuerURL); err != nil {
		return nil, fmt.Errorf("issuer_url: %w", err)
	}
	wellKnown := strings.TrimRight(issuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OIDC discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var d Discovery
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("invalid OIDC discovery JSON: %w", err)
	}
	if d.Issuer == "" || d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSUri == "" {
		return nil, fmt.Errorf("OIDC discovery missing required endpoints")
	}
	if strings.TrimRight(d.Issuer, "/") != strings.TrimRight(issuerURL, "/") {
		return nil, fmt.Errorf("OIDC discovery issuer %q does not match configured issuer %q", d.Issuer, issuerURL)
	}
	for name, raw := range map[string]string{
		"authorization_endpoint": d.AuthorizationEndpoint,
		"token_endpoint":         d.TokenEndpoint,
		"jwks_uri":               d.JWKSUri,
	} {
		if err := netguard.ValidateURL(raw); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return &d, nil
}

// RandomToken returns a URL-safe random string with n bytes of entropy.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// PKCEChallenge computes the S256 code challenge for a verifier.
func PKCEChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthCodeURL builds the authorization endpoint redirect URL with PKCE, state and nonce.
func AuthCodeURL(d *Discovery, cfg Config, state, nonce, codeVerifier string) (string, error) {
	u, err := url.Parse(d.AuthorizationEndpoint)
	if err != nil {
		return "", err
	}
	scopes := cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	if !containsString(scopes, "openid") {
		scopes = append([]string{"openid"}, scopes...)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", cfg.ClientID)
	q.Set("redirect_uri", cfg.RedirectURI())
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", PKCEChallenge(codeVerifier))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type tokenResponse struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	Error       string `json:"error"`
	ErrorDesc   string `json:"error_description"`
}

// ExchangeCode exchanges an authorization code at the token endpoint.
func ExchangeCode(ctx context.Context, client *http.Client, d *Discovery, cfg Config, code, codeVerifier string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", cfg.RedirectURI())
	form.Set("client_id", cfg.ClientID)
	if cfg.ClientSecret != "" {
		form.Set("client_secret", cfg.ClientSecret)
	}
	form.Set("code_verifier", codeVerifier)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("OIDC token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", err
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return "", fmt.Errorf("invalid token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || tr.Error != "" {
		msg := tr.Error
		if tr.ErrorDesc != "" {
			msg += ": " + tr.ErrorDesc
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return "", fmt.Errorf("OIDC token exchange rejected (%s)", msg)
	}
	if tr.IDToken == "" {
		return "", fmt.Errorf("OIDC token response did not include id_token")
	}
	return tr.IDToken, nil
}

// JWK is one JSON Web Key from a JWKS document.
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// FetchJWKS downloads the provider signing keys.
func FetchJWKS(ctx context.Context, client *http.Client, jwksURI string) ([]JWK, error) {
	if err := netguard.ValidateURL(jwksURI); err != nil {
		return nil, fmt.Errorf("jwks_uri: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []JWK `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("invalid JWKS JSON: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, fmt.Errorf("JWKS contained no keys")
	}
	return doc.Keys, nil
}

// Claims are the validated identity claims from an OIDC ID token.
type Claims struct {
	Issuer            string
	Subject           string
	Email             string
	Name              string
	PreferredUsername string
	Nonce             string
	Audience          []string
	ExpiresAt         time.Time
	Raw               map[string]any
}

// ErrInvalidToken wraps ID-token verification failures.
var ErrInvalidToken = fmt.Errorf("invalid ID token")

func invalid(reason string) error { return fmt.Errorf("%w: %s", ErrInvalidToken, reason) }

func decodeSegment(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(seg)
}

// VerifyIDToken verifies the JWS signature with the provider JWKS and validates
// iss/aud/exp/nonce/sub claims.
func VerifyIDToken(raw string, keys []JWK, issuer, clientID, expectedNonce string, now time.Time) (*Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, invalid("not a compact JWS")
	}
	headerBytes, err := decodeSegment(parts[0])
	if err != nil {
		return nil, invalid("bad header encoding")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, invalid("bad header JSON")
	}
	if header.Alg == "" || strings.EqualFold(header.Alg, "none") || strings.HasPrefix(header.Alg, "HS") {
		return nil, invalid("unsupported or insecure algorithm " + header.Alg)
	}
	sig, err := decodeSegment(parts[2])
	if err != nil {
		return nil, invalid("bad signature encoding")
	}
	signingInput := parts[0] + "." + parts[1]
	verified := false
	for _, key := range keys {
		if header.Kid != "" && key.Kid != "" && header.Kid != key.Kid {
			continue
		}
		if key.Use != "" && key.Use != "sig" {
			continue
		}
		if verifyWithJWK(key, header.Alg, []byte(signingInput), sig) {
			verified = true
			break
		}
	}
	if !verified {
		return nil, invalid("signature verification failed")
	}
	payloadBytes, err := decodeSegment(parts[1])
	if err != nil {
		return nil, invalid("bad payload encoding")
	}
	var rawClaims map[string]any
	if err := json.Unmarshal(payloadBytes, &rawClaims); err != nil {
		return nil, invalid("bad payload JSON")
	}
	claims := &Claims{Raw: rawClaims}
	claims.Issuer, _ = rawClaims["iss"].(string)
	claims.Subject, _ = rawClaims["sub"].(string)
	claims.Email, _ = rawClaims["email"].(string)
	claims.Name, _ = rawClaims["name"].(string)
	claims.PreferredUsername, _ = rawClaims["preferred_username"].(string)
	claims.Nonce, _ = rawClaims["nonce"].(string)
	if claims.Issuer == "" || claims.Subject == "" {
		return nil, invalid("missing iss or sub")
	}
	if strings.TrimRight(claims.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return nil, invalid("issuer mismatch")
	}
	switch aud := rawClaims["aud"].(type) {
	case string:
		claims.Audience = []string{aud}
	case []any:
		for _, v := range aud {
			if s, ok := v.(string); ok {
				claims.Audience = append(claims.Audience, s)
			}
		}
	}
	if !containsString(claims.Audience, clientID) {
		return nil, invalid("audience mismatch")
	}
	exp, ok := numericDate(rawClaims["exp"])
	if !ok {
		return nil, invalid("missing exp")
	}
	claims.ExpiresAt = exp
	if now.After(exp.Add(60 * time.Second)) {
		return nil, invalid("token expired")
	}
	if nbf, ok := numericDate(rawClaims["nbf"]); ok && now.Add(60*time.Second).Before(nbf) {
		return nil, invalid("token not yet valid")
	}
	if expectedNonce != "" {
		if subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
			return nil, invalid("nonce mismatch")
		}
	}
	return claims, nil
}

func numericDate(v any) (time.Time, bool) {
	f, ok := v.(float64)
	if !ok {
		return time.Time{}, false
	}
	sec := int64(f)
	nsec := int64((f - float64(sec)) * 1e9)
	return time.Unix(sec, nsec), true
}

func verifyWithJWK(key JWK, alg string, signingInput, sig []byte) bool {
	switch alg {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		if key.Kty != "RSA" {
			return false
		}
		nb, err := decodeSegment(key.N)
		if err != nil {
			return false
		}
		eb, err := decodeSegment(key.E)
		if err != nil || len(eb) == 0 {
			return false
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		h, digest := hashForAlg(alg, signingInput)
		if h == 0 {
			return false
		}
		if strings.HasPrefix(alg, "PS") {
			return rsa.VerifyPSS(pub, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(pub, h, digest, sig) == nil
	case "ES256", "ES384", "ES512":
		if key.Kty != "EC" {
			return false
		}
		var curve elliptic.Curve
		switch key.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return false
		}
		xb, err1 := decodeSegment(key.X)
		yb, err2 := decodeSegment(key.Y)
		if err1 != nil || err2 != nil {
			return false
		}
		pub := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		_, digest := hashForAlg(alg, signingInput)
		if digest == nil {
			return false
		}
		keyBytes := (curve.Params().BitSize + 7) / 8
		if len(sig) != 2*keyBytes {
			return false
		}
		r := new(big.Int).SetBytes(sig[:keyBytes])
		s := new(big.Int).SetBytes(sig[keyBytes:])
		return ecdsa.Verify(pub, digest, r, s)
	case "EdDSA":
		if key.Kty != "OKP" || key.Crv != "Ed25519" {
			return false
		}
		xb, err := decodeSegment(key.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return false
		}
		return ed25519.Verify(ed25519.PublicKey(xb), signingInput, sig)
	}
	return false
}

func hashForAlg(alg string, input []byte) (crypto.Hash, []byte) {
	switch alg {
	case "RS256", "PS256", "ES256":
		sum := sha256.Sum256(input)
		return crypto.SHA256, sum[:]
	case "RS384", "PS384", "ES384":
		sum := sha512.Sum384(input)
		return crypto.SHA384, sum[:]
	case "RS512", "PS512", "ES512":
		sum := sha512.Sum512(input)
		return crypto.SHA512, sum[:]
	}
	return 0, nil
}

// RoleForClaims maps IdP group/role claims to a Janus role.
func RoleForClaims(cfg Config, claims *Claims) string {
	if claims != nil {
		groupsClaim := cfg.GroupClaim
		if groupsClaim == "" {
			groupsClaim = "groups"
		}
		if cfg.AdminGroup != "" && claimContains(claims.Raw, groupsClaim, cfg.AdminGroup) {
			return "admin"
		}
		if cfg.OperatorGroup != "" && claimContains(claims.Raw, groupsClaim, cfg.OperatorGroup) {
			return "operator"
		}
		// Explicit role names in a roles claim.
		for _, role := range []string{"admin", "operator", "viewer"} {
			if claimContains(claims.Raw, "roles", role) {
				return role
			}
		}
	}
	switch cfg.DefaultRole {
	case "admin", "operator", "viewer":
		return cfg.DefaultRole
	default:
		return "viewer"
	}
}

func claimContains(raw map[string]any, claimName, want string) bool {
	if raw == nil || want == "" {
		return false
	}
	switch v := raw[claimName].(type) {
	case string:
		return strings.EqualFold(v, want)
	case []string:
		for _, s := range v {
			if strings.EqualFold(s, want) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && strings.EqualFold(s, want) {
				return true
			}
		}
	}
	return false
}

// DomainAllowed checks allowed email domains (empty list allows all).
func DomainAllowed(cfg Config, email string) bool {
	if len(cfg.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndex(email, "@")
	if at < 0 || at == len(email)-1 {
		return false
	}
	domain := strings.ToLower(email[at+1:])
	for _, allowed := range cfg.AllowedDomains {
		if strings.ToLower(strings.TrimSpace(allowed)) == domain {
			return true
		}
	}
	return false
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
