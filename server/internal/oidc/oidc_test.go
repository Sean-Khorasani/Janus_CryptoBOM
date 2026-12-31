package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/janus-cbom/janus/server/internal/netguard"
)

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }

func rsaJWK(pub *rsa.PublicKey, kid string) JWK {
	return JWK{
		Kty: "RSA", Kid: kid, Alg: "RS256", Use: "sig",
		N: b64(pub.N.Bytes()),
		E: b64(big.NewInt(int64(pub.E)).Bytes()),
	}
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(payload)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	width := 32
	sig := make([]byte, width*2)
	r.FillBytes(sig[:width])
	s.FillBytes(sig[width:])
	return input + "." + b64(sig)
}

func TestOIDCDiscoveryAuthURLExchangeAndVerify(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const kid = "key-1"
	now := time.Now()
	claims := map[string]any{
		"iss":                "",
		"sub":                "user-123",
		"aud":                "janus-client",
		"exp":                now.Add(10 * time.Minute).Unix(),
		"iat":                now.Unix(),
		"nonce":              "nonce-abc",
		"email":              "alice@example.com",
		"name":               "Alice Example",
		"preferred_username": "alice",
		"groups":             []string{"janus-operators", "other"},
	}
	var issuer string
	var seenForm url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(Discovery{
				Issuer:                issuer,
				AuthorizationEndpoint: issuer + "/authorize",
				TokenEndpoint:         issuer + "/token",
				JWKSUri:               issuer + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []JWK{rsaJWK(&key.PublicKey, kid)}})
		case "/token":
			_ = r.ParseForm()
			seenForm = r.PostForm
			claims["iss"] = issuer
			_ = json.NewEncoder(w).Encode(map[string]any{"id_token": signRS256(t, key, kid, claims), "token_type": "Bearer"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	issuer = server.URL

	client := netguard.NewSafeClient(5 * time.Second)
	ctx := context.Background()
	discovery, err := FetchDiscovery(ctx, client, issuer)
	if err != nil {
		t.Fatalf("FetchDiscovery: %v", err)
	}
	if discovery.TokenEndpoint != issuer+"/token" || discovery.JWKSUri != issuer+"/jwks" {
		t.Fatalf("discovery = %+v", discovery)
	}

	cfg := DefaultConfig()
	cfg.IssuerURL = issuer
	cfg.ClientID = "janus-client"
	cfg.ClientSecret = "shh-secret"
	cfg.RedirectURL = "http://127.0.0.1:8080/api/auth/oidc/callback"
	cfg.OperatorGroup = "janus-operators"
	cfg.AdminGroup = "janus-admins"
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("config: %v", err)
	}
	authURL, err := AuthCodeURL(discovery, cfg, "state-xyz", "nonce-abc", "verifier-123")
	if err != nil {
		t.Fatalf("AuthCodeURL: %v", err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "janus-client" ||
		q.Get("state") != "state-xyz" || q.Get("nonce") != "nonce-abc" ||
		q.Get("code_challenge") != PKCEChallenge("verifier-123") || q.Get("code_challenge_method") != "S256" ||
		!strings.Contains(q.Get("scope"), "openid") {
		t.Fatalf("unexpected auth URL query: %v", q)
	}

	idToken, err := ExchangeCode(ctx, client, discovery, cfg, "auth-code-1", "verifier-123")
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if seenForm.Get("grant_type") != "authorization_code" || seenForm.Get("code") != "auth-code-1" ||
		seenForm.Get("code_verifier") != "verifier-123" || seenForm.Get("client_secret") != "shh-secret" ||
		seenForm.Get("redirect_uri") != cfg.RedirectURL {
		t.Fatalf("token form = %v", seenForm)
	}
	keys, err := FetchJWKS(ctx, client, discovery.JWKSUri)
	if err != nil {
		t.Fatalf("FetchJWKS: %v", err)
	}
	verified, err := VerifyIDToken(idToken, keys, discovery.Issuer, cfg.ClientID, "nonce-abc", time.Now())
	if err != nil {
		t.Fatalf("VerifyIDToken: %v", err)
	}
	if verified.Subject != "user-123" || verified.Email != "alice@example.com" || verified.Name != "Alice Example" {
		t.Fatalf("claims = %+v", verified)
	}
	if got := RoleForClaims(cfg, verified); got != "operator" {
		t.Fatalf("role = %q, want operator", got)
	}
	if !DomainAllowed(cfg, "alice@example.com") {
		t.Fatal("empty allowed domains should allow any domain")
	}
	cfg.AllowedDomains = []string{"example.com"}
	if !DomainAllowed(cfg, "alice@example.com") || DomainAllowed(cfg, "alice@evil.example") {
		t.Fatal("allowed domain check failed")
	}

	// Negative claim/signature cases.
	if _, err := VerifyIDToken(idToken, keys, discovery.Issuer, cfg.ClientID, "wrong-nonce", time.Now()); err == nil {
		t.Fatal("wrong nonce verified")
	}
	if _, err := VerifyIDToken(idToken, keys, discovery.Issuer, "other-client", "nonce-abc", time.Now()); err == nil {
		t.Fatal("wrong audience verified")
	}
	if _, err := VerifyIDToken(idToken, keys, "https://other-issuer.example", cfg.ClientID, "nonce-abc", time.Now()); err == nil {
		t.Fatal("wrong issuer verified")
	}
	if _, err := VerifyIDToken(idToken, keys, discovery.Issuer, cfg.ClientID, "nonce-abc", time.Now().Add(20*time.Minute)); err == nil {
		t.Fatal("expired token verified")
	}
	parts := strings.Split(idToken, ".")
	tampered := parts[0] + "." + parts[1] + "." + b64([]byte("tampered-signature"))
	if _, err := VerifyIDToken(tampered, keys, discovery.Issuer, cfg.ClientID, "nonce-abc", time.Now()); err == nil {
		t.Fatal("tampered signature verified")
	}
	noneHeader := b64([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := VerifyIDToken(noneHeader+"."+parts[1]+".", keys, discovery.Issuer, cfg.ClientID, "nonce-abc", time.Now()); err == nil {
		t.Fatal("alg=none verified")
	}
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := VerifyIDToken(idToken, []JWK{rsaJWK(&otherKey.PublicKey, kid)}, discovery.Issuer, cfg.ClientID, "nonce-abc", time.Now()); err == nil {
		t.Fatal("token verified with wrong JWK")
	}
	cfg.AdminGroup = ""
	cfg.OperatorGroup = ""
	// Role mapping reads the Raw claims map; patch it on the verified claims copy.
	verified.Raw["roles"] = []string{"admin"}
	if got := RoleForClaims(cfg, verified); got != "admin" {
		t.Fatalf("roles claim fallback did not map admin: %q", got)
	}
	delete(verified.Raw, "roles")
	cfg.DefaultRole = "viewer"
	if got := RoleForClaims(cfg, verified); got != "viewer" {
		t.Fatalf("default role = %q", got)
	}
}

func TestOIDCES256AndValidation(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk := JWK{
		Kty: "EC", Kid: "ec1", Alg: "ES256", Use: "sig", Crv: "P-256",
		X: b64(ecKey.X.Bytes()), Y: b64(ecKey.Y.Bytes()),
	}
	claims := map[string]any{
		"iss": "https://idp.example", "sub": "s1", "aud": []string{"client-a"},
		"exp": time.Now().Add(time.Minute).Unix(), "nonce": "n1",
	}
	token := signES256(t, ecKey, "ec1", claims)
	if _, err := VerifyIDToken(token, []JWK{jwk}, "https://idp.example", "client-a", "n1", time.Now()); err != nil {
		t.Fatalf("ES256 verification failed: %v", err)
	}
	if _, err := VerifyIDToken(token, []JWK{jwk}, "https://idp.example", "client-b", "n1", time.Now()); err == nil {
		t.Fatal("ES256 wrong audience verified")
	}

	bad := DefaultConfig()
	bad.IssuerURL = "http://idp.example"
	bad.ClientID = "x"
	bad.RedirectURL = "http://127.0.0.1/cb"
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("remote plaintext issuer should be rejected")
	}
	bad.IssuerURL = "https://idp.example"
	bad.DefaultRole = "superuser"
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("invalid default role accepted")
	}
	bad.DefaultRole = "viewer"
	bad.AllowedDomains = []string{"bad domain"}
	if err := ValidateConfig(bad); err == nil {
		t.Fatal("invalid allowed domain accepted")
	}
}
