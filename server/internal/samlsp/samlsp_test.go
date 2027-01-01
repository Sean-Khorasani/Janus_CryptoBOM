package samlsp

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"
)

type samlFixture struct {
	certPEM string
	certDER []byte
	key     *rsa.PrivateKey
}

func newSAMLFixture(t *testing.T, now time.Time) *samlFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Janus Test IdP"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &samlFixture{
		certPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		certDER: der, key: key,
	}
}

func samlTestConfig(fixture *samlFixture) Config {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.IDPEntityID = "https://idp.example/metadata"
	cfg.IDPSSOURL = "https://idp.example/sso"
	cfg.IDPCertificatePEM = fixture.certPEM
	cfg.SPEntityID = "https://janus.example/saml"
	cfg.ACSURL = "https://janus.example/api/auth/saml/acs"
	cfg.AllowedDomains = []string{"example.com"}
	cfg.AdminGroup = "SOC Admins"
	cfg.OperatorGroup = "Operators"
	return cfg
}

func buildSignedResponse(t *testing.T, cfg Config, fixture *samlFixture, reqID string, now time.Time, sign bool, signResponse bool, audience string) string {
	t.Helper()
	if audience == "" {
		audience = cfg.SPEntityID
	}
	issue := now.UTC().Format(time.RFC3339)
	notBefore := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	notOnOrAfter := now.Add(30 * time.Minute).UTC().Format(time.RFC3339)
	assertionXML := fmt.Sprintf(`<saml:Assertion xmlns:saml="%s" ID="assert-1" Version="2.0" IssueInstant="%s">
    <saml:Issuer>%s</saml:Issuer>
    <saml:Subject>
      <saml:NameID>alice@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="%s" Recipient="%s" InResponseTo="%s"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="%s" NotOnOrAfter="%s">
      <saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>alice@example.com</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue>Alice Smith</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue>SOC Admins</saml:AttributeValue><saml:AttributeValue>Operators</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>`,
		AssertionNS, issue, cfg.IDPEntityID,
		notOnOrAfter, cfg.ACSURL, reqID, notBefore, notOnOrAfter, audience)
	outputAssertion := assertionXML
	if sign && !signResponse {
		assertionDoc := etree.NewDocument()
		if err := assertionDoc.ReadFromString(assertionXML); err != nil {
			t.Fatal(err)
		}
		ks := dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{fixture.certDER}, PrivateKey: fixture.key})
		signingCtx := dsig.NewDefaultSigningContext(&ks)
		if err := signingCtx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
			t.Fatal(err)
		}
		signed, err := signingCtx.SignEnveloped(assertionDoc.Root())
		if err != nil {
			t.Fatal(err)
		}
		signedDoc := etree.NewDocument()
		signedDoc.SetRoot(signed)
		var errWrite error
		outputAssertion, errWrite = signedDoc.WriteToString()
		if errWrite != nil {
			t.Fatal(errWrite)
		}
	}
	responseXML := fmt.Sprintf(`<samlp:Response xmlns:samlp="%s" xmlns:saml="%s" ID="resp-1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">
  <saml:Issuer>%s</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  %s
</samlp:Response>`, ProtocolNS, AssertionNS, issue, cfg.ACSURL, reqID, cfg.IDPEntityID, outputAssertion)
	output := responseXML
	if sign && signResponse {
		responseDoc := etree.NewDocument()
		if err := responseDoc.ReadFromString(responseXML); err != nil {
			t.Fatal(err)
		}
		ks := dsig.TLSCertKeyStore(tls.Certificate{Certificate: [][]byte{fixture.certDER}, PrivateKey: fixture.key})
		signingCtx := dsig.NewDefaultSigningContext(&ks)
		if err := signingCtx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
			t.Fatal(err)
		}
		signed, err := signingCtx.SignEnveloped(responseDoc.Root())
		if err != nil {
			t.Fatal(err)
		}
		signedDoc := etree.NewDocument()
		signedDoc.SetRoot(signed)
		var errWrite error
		output, errWrite = signedDoc.WriteToString()
		if errWrite != nil {
			t.Fatal(errWrite)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(output))
}

func TestSAMLConfigValidationAndAuthnRequest(t *testing.T) {
	now := time.Now().UTC()
	fixture := newSAMLFixture(t, now)
	if err := ValidateConfig(Config{}); err != nil {
		t.Fatalf("disabled empty SAML config should validate: %v", err)
	}
	valid := samlTestConfig(fixture)
	if err := ValidateConfig(valid); err != nil {
		t.Fatalf("valid SAML config: %v", err)
	}
	normalized := NormalizeConfig(valid)
	if normalized.GroupAttribute != "groups" || normalized.EmailAttribute != "email" ||
		normalized.DisplayNameAttribute != "displayName" || normalized.DefaultRole != "viewer" {
		t.Fatalf("normalized SAML config = %+v", normalized)
	}
	for name, mutate := range map[string]func(*Config){
		"missing idp entity": func(c *Config) { c.IDPEntityID = "" },
		"missing sso url":    func(c *Config) { c.IDPSSOURL = "" },
		"bad sso url":        func(c *Config) { c.IDPSSOURL = "ftp://idp.example" },
		"bad cert":           func(c *Config) { c.IDPCertificatePEM = "not-a-cert" },
		"missing sp entity":  func(c *Config) { c.SPEntityID = "" },
		"bad acs url":        func(c *Config) { c.ACSURL = "http://janus.example/acs" },
		"bad domain":         func(c *Config) { c.AllowedDomains = []string{"bad domain"} },
		"bad role":           func(c *Config) { c.DefaultRole = "owner" },
		"bad group attr":     func(c *Config) { c.GroupAttribute = "bad\nattr" },
	} {
		cfg := valid
		mutate(&cfg)
		if err := ValidateConfig(cfg); err == nil {
			t.Fatalf("expected SAML validation error for %s", name)
		}
	}

	requestURL, err := AuthnRequestURL(valid, "id-request-1", "relay-state-1", now)
	if err != nil {
		t.Fatalf("AuthnRequestURL: %v", err)
	}
	parsed, err := url.Parse(requestURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host != "idp.example" || parsed.Path != "/sso" {
		t.Fatalf("redirect URL = %q err=%v", requestURL, err)
	}
	if parsed.Query().Get("RelayState") != "relay-state-1" {
		t.Fatalf("RelayState = %q", parsed.Query().Get("RelayState"))
	}
	compressed, err := base64.StdEncoding.DecodeString(parsed.Query().Get("SAMLRequest"))
	if err != nil {
		t.Fatalf("decode SAMLRequest: %v", err)
	}
	reader := flate.NewReader(bytes.NewReader(compressed))
	xmlBytes, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("inflate SAMLRequest: %v", err)
	}
	requestXML := string(xmlBytes)
	for _, want := range []string{
		"SAML:2.0:protocol", `ID="id-request-1"`, `Destination="https://idp.example/sso"`,
		`AssertionConsumerServiceURL="https://janus.example/api/auth/saml/acs"`,
		"<saml:Issuer>https://janus.example/saml</saml:Issuer>",
	} {
		if !strings.Contains(requestXML, want) {
			t.Fatalf("AuthnRequest missing %q: %s", want, requestXML)
		}
	}
}

func TestValidateSAMLResponseSignedAssertionAndFailures(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	fixture := newSAMLFixture(t, now)
	cfg := samlTestConfig(fixture)

	// Valid signed Assertion (unsigned Response envelope).
	response := buildSignedResponse(t, cfg, fixture, "req-1", now, true, false, "")
	claims, err := ValidateResponse(cfg, response, "req-1", now)
	if err != nil {
		t.Fatalf("validate signed assertion: %v", err)
	}
	if claims.Subject != "alice@example.com" || claims.NameID != "alice@example.com" ||
		claims.Email != "alice@example.com" || claims.DisplayName != "Alice Smith" ||
		strings.Join(claims.Groups, ",") != "SOC Admins,Operators" {
		t.Fatalf("claims = %+v", claims)
	}
	if role := RoleForClaims(cfg, claims); role != "admin" {
		t.Fatalf("admin group role = %q", role)
	}
	operatorClaims := *claims
	operatorClaims.Groups = []string{"Operators"}
	if role := RoleForClaims(cfg, &operatorClaims); role != "operator" {
		t.Fatalf("operator group role = %q", role)
	}
	viewerClaims := *claims
	viewerClaims.Groups = nil
	if role := RoleForClaims(cfg, &viewerClaims); role != "viewer" {
		t.Fatalf("default role = %q", role)
	}
	if !DomainAllowed(cfg, "alice@example.com") || DomainAllowed(cfg, "alice@other.example") || DomainAllowed(cfg, "no-email") {
		t.Fatalf("domain allowed behavior unexpected")
	}

	// Valid signed Response envelope (unsigned Assertion).
	responseSigned := buildSignedResponse(t, cfg, fixture, "req-2", now, true, true, "")
	if _, err := ValidateResponse(cfg, responseSigned, "req-2", now); err != nil {
		t.Fatalf("validate signed response envelope: %v", err)
	}

	// Tampering with the signed assertion content invalidates the signature.
	raw, _ := base64.StdEncoding.DecodeString(response)
	tampered := strings.Replace(string(raw), "alice@example.com</saml:AttributeValue>", "mallory@example.com</saml:AttributeValue>", 1)
	if _, err := ValidateResponse(cfg, base64.StdEncoding.EncodeToString([]byte(tampered)), "req-1", now); err == nil {
		t.Fatal("tampered assertion should fail validation")
	}
	// Wrong request ID, audience, issuer, destination and expiry fail validation.
	if _, err := ValidateResponse(cfg, response, "req-other", now); err == nil {
		t.Fatal("wrong InResponseTo should fail")
	}
	wrongAudience := buildSignedResponse(t, cfg, fixture, "req-1", now, true, false, "https://other.example/sp")
	if _, err := ValidateResponse(cfg, wrongAudience, "req-1", now); err == nil {
		t.Fatal("wrong audience should fail")
	}
	_, err = ValidateResponse(cfg, response, "req-1", now.Add(2*time.Hour))
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired assertion err = %v", err)
	}
	wrongCfg := cfg
	wrongCfg.IDPEntityID = "https://other-idp.example/metadata"
	if _, err := ValidateResponse(wrongCfg, response, "req-1", now); err == nil {
		t.Fatal("wrong issuer should fail")
	}
	wrongCfg = cfg
	wrongCfg.SPEntityID = "https://other-sp.example"
	if _, err := ValidateResponse(wrongCfg, response, "req-1", now); err == nil {
		t.Fatal("wrong SP entity/audience should fail")
	}
	wrongCfg = cfg
	wrongCfg.ACSURL = "https://other.example/acs"
	if _, err := ValidateResponse(wrongCfg, response, "req-1", now); err == nil {
		t.Fatal("wrong ACS destination should fail")
	}
	// Unsigned response/assertion is rejected.
	unsigned := buildSignedResponse(t, cfg, fixture, "req-1", now, false, false, "")
	if _, err := ValidateResponse(cfg, unsigned, "req-1", now); err == nil {
		t.Fatal("unsigned response should fail")
	}
	// Signature from an untrusted key/cert is rejected.
	other := newSAMLFixture(t, now)
	otherSigned := buildSignedResponse(t, cfg, other, "req-1", now, true, false, "")
	if _, err := ValidateResponse(cfg, otherSigned, "req-1", now); err == nil {
		t.Fatal("untrusted signing cert should fail")
	}
	// Invalid base64/XML inputs fail.
	if _, err := ValidateResponse(cfg, "not-base64!!", "req-1", now); err == nil {
		t.Fatal("invalid base64 should fail")
	}
	if _, err := ValidateResponse(cfg, base64.StdEncoding.EncodeToString([]byte("<not-saml/>")), "req-1", now); err == nil {
		t.Fatal("invalid XML root should fail")
	}
}
