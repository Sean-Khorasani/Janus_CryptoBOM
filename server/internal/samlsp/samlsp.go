// Package samlsp implements a minimal SAML 2.0 Service Provider: SP-initiated
// AuthnRequest redirect generation and signed Response/Assertion validation
// using goxmldsig, with group-to-role mapping and JIT claim extraction.
package samlsp

import (
	"bytes"
	"compress/flate"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	dsig "github.com/russellhaering/goxmldsig"

	"github.com/janus-cbom/janus/server/internal/netguard"
)

const (
	ProtocolNS   = "urn:oasis:names:tc:SAML:2.0:protocol"
	AssertionNS  = "urn:oasis:names:tc:SAML:2.0:assertion"
	MetadataNS   = "urn:oasis:names:tc:SAML:2.0:metadata"
	DSigNS       = "http://www.w3.org/2000/09/xmldsig#"
	statusOKPath = "urn:oasis:names:tc:SAML:2.0:status:Success"
	clockSkew    = 2 * time.Minute
)

// ErrInvalidResponse marks assertion/signature validation failures.
var ErrInvalidResponse = errors.New("invalid SAML response")

var validRoles = map[string]bool{"viewer": true, "operator": true, "admin": true}

// Config is a tenant's SAML 2.0 Service Provider / IdP trust configuration.
type Config struct {
	TenantID             string    `json:"tenant_id"`
	Enabled              bool      `json:"enabled"`
	IDPEntityID          string    `json:"idp_entity_id"`
	IDPSSOURL            string    `json:"idp_sso_url"`
	IDPCertificatePEM    string    `json:"idp_certificate_pem"`
	SPEntityID           string    `json:"sp_entity_id"`
	ACSURL               string    `json:"acs_url"`
	AllowedDomains       []string  `json:"allowed_domains,omitempty"`
	GroupAttribute       string    `json:"group_attribute,omitempty"`
	AdminGroup           string    `json:"admin_group,omitempty"`
	OperatorGroup        string    `json:"operator_group,omitempty"`
	EmailAttribute       string    `json:"email_attribute,omitempty"`
	DisplayNameAttribute string    `json:"display_name_attribute,omitempty"`
	DefaultRole          string    `json:"default_role,omitempty"`
	UpdatedBy            string    `json:"updated_by,omitempty"`
	UpdatedAt            time.Time `json:"updated_at,omitempty"`
}

// DefaultConfig returns SAML SP defaults.
func DefaultConfig() Config {
	return Config{
		Enabled:              true,
		GroupAttribute:       "groups",
		EmailAttribute:       "email",
		DisplayNameAttribute: "displayName",
		DefaultRole:          "viewer",
	}
}

func hasControlChars(value string) bool {
	return strings.ContainsAny(value, "\r\n\x00")
}

// ValidateConfig validates operator-supplied SAML configuration.
func ValidateConfig(cfg Config) error {
	if !cfg.Enabled {
		return nil
	}
	if strings.TrimSpace(cfg.IDPEntityID) == "" || len(cfg.IDPEntityID) > 512 || hasControlChars(cfg.IDPEntityID) {
		return fmt.Errorf("idp_entity_id is required and must be at most 512 characters")
	}
	sso := strings.TrimSpace(cfg.IDPSSOURL)
	if sso == "" || len(sso) > 2048 || hasControlChars(sso) {
		return fmt.Errorf("idp_sso_url is required")
	}
	if err := netguard.ValidateURL(sso); err != nil {
		return fmt.Errorf("idp_sso_url: %w", err)
	}
	if _, err := ParseCertificate(cfg.IDPCertificatePEM); err != nil {
		return fmt.Errorf("idp_certificate_pem: %w", err)
	}
	if strings.TrimSpace(cfg.SPEntityID) == "" || len(cfg.SPEntityID) > 512 || hasControlChars(cfg.SPEntityID) {
		return fmt.Errorf("sp_entity_id is required and must be at most 512 characters")
	}
	acs := strings.TrimSpace(cfg.ACSURL)
	if acs == "" || len(acs) > 2048 || hasControlChars(acs) {
		return fmt.Errorf("acs_url is required")
	}
	if err := netguard.ValidateURL(acs); err != nil {
		return fmt.Errorf("acs_url: %w", err)
	}
	for _, d := range cfg.AllowedDomains {
		if strings.TrimSpace(d) == "" || strings.ContainsAny(d, " /@") {
			return fmt.Errorf("invalid allowed domain %q", d)
		}
	}
	for name, value := range map[string]string{
		"group_attribute":        cfg.GroupAttribute,
		"email_attribute":        cfg.EmailAttribute,
		"display_name_attribute": cfg.DisplayNameAttribute,
	} {
		if len(strings.TrimSpace(value)) > 512 || hasControlChars(value) {
			return fmt.Errorf("%s must be at most 512 characters without control characters", name)
		}
	}
	if len(strings.TrimSpace(cfg.AdminGroup)) > 512 || hasControlChars(cfg.AdminGroup) ||
		len(strings.TrimSpace(cfg.OperatorGroup)) > 512 || hasControlChars(cfg.OperatorGroup) {
		return fmt.Errorf("group names must be at most 512 characters without control characters")
	}
	role := strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if role == "" {
		role = "viewer"
	}
	if !validRoles[role] {
		return fmt.Errorf("default_role must be viewer, operator or admin")
	}
	return nil
}

// NormalizeConfig trims and fills defaults on a validated config.
func NormalizeConfig(cfg Config) Config {
	cfg.IDPEntityID = strings.TrimSpace(cfg.IDPEntityID)
	cfg.IDPSSOURL = strings.TrimSpace(cfg.IDPSSOURL)
	cfg.SPEntityID = strings.TrimSpace(cfg.SPEntityID)
	cfg.ACSURL = strings.TrimSpace(cfg.ACSURL)
	cfg.IDPCertificatePEM = strings.TrimSpace(cfg.IDPCertificatePEM)
	cfg.GroupAttribute = strings.TrimSpace(cfg.GroupAttribute)
	if cfg.GroupAttribute == "" {
		cfg.GroupAttribute = "groups"
	}
	cfg.EmailAttribute = strings.TrimSpace(cfg.EmailAttribute)
	if cfg.EmailAttribute == "" {
		cfg.EmailAttribute = "email"
	}
	cfg.DisplayNameAttribute = strings.TrimSpace(cfg.DisplayNameAttribute)
	if cfg.DisplayNameAttribute == "" {
		cfg.DisplayNameAttribute = "displayName"
	}
	cfg.AdminGroup = strings.TrimSpace(cfg.AdminGroup)
	cfg.OperatorGroup = strings.TrimSpace(cfg.OperatorGroup)
	cfg.DefaultRole = strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if cfg.DefaultRole == "" {
		cfg.DefaultRole = "viewer"
	}
	domains := make([]string, 0, len(cfg.AllowedDomains))
	for _, d := range cfg.AllowedDomains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			domains = append(domains, d)
		}
	}
	cfg.AllowedDomains = domains
	return cfg
}

// ParseCertificate parses the first PEM certificate from the configured IdP cert.
func ParseCertificate(pemText string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(strings.TrimSpace(pemText)))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("must be a PEM-encoded X.509 certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid X.509 certificate")
	}
	return cert, nil
}

// RandomToken returns a URL-safe random token with n bytes of entropy.
func RandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// NewRequestID returns a SAML-safe request identifier.
func NewRequestID() (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "id-" + hex.EncodeToString(buf), nil
}

func xmlEscape(value string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(value))
	return buf.String()
}

// AuthnRequestURL builds a Redirect-binding SAML AuthnRequest URL.
func AuthnRequestURL(cfg Config, requestID, relayState string, now time.Time) (string, error) {
	if cfg.IDPSSOURL == "" || cfg.SPEntityID == "" || cfg.ACSURL == "" || requestID == "" {
		return "", fmt.Errorf("incomplete SAML SP/IdP configuration")
	}
	issueInstant := now.UTC().Format(time.RFC3339)
	requestXML := fmt.Sprintf(`<samlp:AuthnRequest xmlns:samlp="%s" xmlns:saml="%s" ID="%s" Version="2.0" IssueInstant="%s" Destination="%s" AssertionConsumerServiceURL="%s" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"><saml:Issuer>%s</saml:Issuer></samlp:AuthnRequest>`,
		ProtocolNS, AssertionNS, xmlEscape(requestID), issueInstant, xmlEscape(cfg.IDPSSOURL), xmlEscape(cfg.ACSURL), xmlEscape(cfg.SPEntityID))
	var compressed bytes.Buffer
	zw, err := flate.NewWriter(&compressed, flate.DefaultCompression)
	if err != nil {
		return "", err
	}
	if _, err := zw.Write([]byte(requestXML)); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	parsed, err := url.Parse(cfg.IDPSSOURL)
	if err != nil {
		return "", err
	}
	q := parsed.Query()
	q.Set("SAMLRequest", base64.StdEncoding.EncodeToString(compressed.Bytes()))
	if relayState != "" {
		q.Set("RelayState", relayState)
	}
	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// Claims are the identity attributes extracted from a validated SAML assertion.
type Claims struct {
	Subject     string
	NameID      string
	Email       string
	DisplayName string
	Groups      []string
}

func directChild(el *etree.Element, ns, tag string) *etree.Element {
	if el == nil {
		return nil
	}
	for _, child := range el.ChildElements() {
		if child.Tag == tag && (ns == "" || child.NamespaceURI() == ns) {
			return child
		}
	}
	return nil
}

func directChildren(el *etree.Element, ns, tag string) []*etree.Element {
	out := []*etree.Element{}
	if el == nil {
		return out
	}
	for _, child := range el.ChildElements() {
		if child.Tag == tag && (ns == "" || child.NamespaceURI() == ns) {
			out = append(out, child)
		}
	}
	return out
}

func parseSAMLTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, fmt.Errorf("missing timestamp")
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if parsed, err := time.Parse(layout, raw); err == nil {
			return parsed.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q", raw)
}

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidResponse, fmt.Sprintf(format, args...))
}

func firstNonEmpty(values []string) string {
	for _, value := range values {
		if trimmed := strings.TrimSpace(value); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

// ValidateResponse verifies the XML signature, issuer, destination, audience,
// timing, subject/request correlation and extracts assertion claims.
func ValidateResponse(cfg Config, samlResponseB64, requestID string, now time.Time) (*Claims, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(samlResponseB64))
	if err != nil {
		// Allow URL-safe base64 variants.
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(samlResponseB64))
		if err != nil {
			return nil, invalid("response is not valid base64")
		}
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		return nil, invalid("response is not valid XML")
	}
	response := doc.Root()
	if response == nil || response.Tag != "Response" || response.NamespaceURI() != ProtocolNS {
		return nil, invalid("root element is not a SAML Response")
	}
	assertion := directChild(response, AssertionNS, "Assertion")
	if assertion == nil {
		return nil, invalid("response has no Assertion")
	}
	cert, err := ParseCertificate(cfg.IDPCertificatePEM)
	if err != nil {
		return nil, invalid("IdP certificate is invalid")
	}
	validationCtx := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: []*x509.Certificate{cert}})
	validationCtx.IdAttribute = "ID"
	responseSigned := directChild(response, DSigNS, "Signature") != nil
	assertionSigned := directChild(assertion, DSigNS, "Signature") != nil
	if !responseSigned && !assertionSigned {
		return nil, invalid("response and assertion are unsigned")
	}
	validatedResponse := response
	validatedAssertion := assertion
	if responseSigned {
		validated, err := validationCtx.Validate(response)
		if err != nil {
			return nil, invalid("response signature validation failed: %v", err)
		}
		validatedResponse = validated
		validatedAssertion = directChild(validatedResponse, AssertionNS, "Assertion")
		if validatedAssertion == nil {
			return nil, invalid("validated response has no Assertion")
		}
	}
	if assertionSigned {
		validated, err := validationCtx.Validate(validatedAssertion)
		if err != nil {
			return nil, invalid("assertion signature validation failed: %v", err)
		}
		validatedAssertion = validated
	}
	// Response status must be Success.
	status := directChild(validatedResponse, ProtocolNS, "Status")
	if status == nil {
		return nil, invalid("response status is missing")
	}
	statusCode := directChild(status, ProtocolNS, "StatusCode")
	if statusCode == nil || statusCode.SelectAttrValue("Value", "") != statusOKPath {
		return nil, invalid("SAML response status is not Success")
	}
	if issuerEl := directChild(validatedResponse, AssertionNS, "Issuer"); issuerEl != nil {
		if strings.TrimSpace(issuerEl.Text()) != cfg.IDPEntityID {
			return nil, invalid("response issuer mismatch")
		}
	}
	if destination := strings.TrimSpace(validatedResponse.SelectAttrValue("Destination", "")); destination != "" && destination != cfg.ACSURL {
		return nil, invalid("response destination mismatch")
	}
	inResponseTo := strings.TrimSpace(validatedResponse.SelectAttrValue("InResponseTo", ""))
	if requestID == "" || inResponseTo != requestID {
		return nil, invalid("response InResponseTo mismatch")
	}
	assertionIssuer := directChild(validatedAssertion, AssertionNS, "Issuer")
	if assertionIssuer == nil || strings.TrimSpace(assertionIssuer.Text()) != cfg.IDPEntityID {
		return nil, invalid("assertion issuer mismatch")
	}
	subject := directChild(validatedAssertion, AssertionNS, "Subject")
	if subject == nil {
		return nil, invalid("assertion subject is missing")
	}
	nameIDEl := directChild(subject, AssertionNS, "NameID")
	if nameIDEl == nil || strings.TrimSpace(nameIDEl.Text()) == "" {
		return nil, invalid("assertion NameID is missing")
	}
	nameID := strings.TrimSpace(nameIDEl.Text())
	subjectConfirmation := directChild(subject, AssertionNS, "SubjectConfirmation")
	if subjectConfirmation == nil {
		return nil, invalid("subject confirmation is missing")
	}
	confirmationData := directChild(subjectConfirmation, AssertionNS, "SubjectConfirmationData")
	if confirmationData == nil {
		return nil, invalid("subject confirmation data is missing")
	}
	if recipient := strings.TrimSpace(confirmationData.SelectAttrValue("Recipient", "")); recipient != "" && recipient != cfg.ACSURL {
		return nil, invalid("subject confirmation recipient mismatch")
	}
	if confResponseTo := strings.TrimSpace(confirmationData.SelectAttrValue("InResponseTo", "")); confResponseTo != "" && confResponseTo != requestID {
		return nil, invalid("subject confirmation InResponseTo mismatch")
	}
	if notOnOrAfterRaw := strings.TrimSpace(confirmationData.SelectAttrValue("NotOnOrAfter", "")); notOnOrAfterRaw != "" {
		notOnOrAfter, err := parseSAMLTime(notOnOrAfterRaw)
		if err != nil {
			return nil, invalid("invalid subject confirmation NotOnOrAfter")
		}
		if now.After(notOnOrAfter.Add(clockSkew)) {
			return nil, invalid("subject confirmation has expired")
		}
	}
	conditions := directChild(validatedAssertion, AssertionNS, "Conditions")
	if conditions == nil {
		return nil, invalid("assertion conditions are missing")
	}
	if raw := strings.TrimSpace(conditions.SelectAttrValue("NotBefore", "")); raw != "" {
		notBefore, err := parseSAMLTime(raw)
		if err != nil {
			return nil, invalid("invalid conditions NotBefore")
		}
		if now.Add(clockSkew).Before(notBefore) {
			return nil, invalid("assertion is not yet valid")
		}
	}
	notOnOrAfterRaw := strings.TrimSpace(conditions.SelectAttrValue("NotOnOrAfter", ""))
	if notOnOrAfterRaw == "" {
		return nil, invalid("conditions NotOnOrAfter is missing")
	}
	notOnOrAfter, err := parseSAMLTime(notOnOrAfterRaw)
	if err != nil {
		return nil, invalid("invalid conditions NotOnOrAfter")
	}
	if now.After(notOnOrAfter.Add(clockSkew)) {
		return nil, invalid("assertion has expired")
	}
	audienceRestriction := directChild(conditions, AssertionNS, "AudienceRestriction")
	if audienceRestriction == nil {
		return nil, invalid("audience restriction is missing")
	}
	audienceMatched := false
	for _, audience := range directChildren(audienceRestriction, AssertionNS, "Audience") {
		if strings.TrimSpace(audience.Text()) == cfg.SPEntityID {
			audienceMatched = true
			break
		}
	}
	if !audienceMatched {
		return nil, invalid("assertion audience mismatch")
	}
	attrs := map[string][]string{}
	if stmt := directChild(validatedAssertion, AssertionNS, "AttributeStatement"); stmt != nil {
		for _, attr := range directChildren(stmt, AssertionNS, "Attribute") {
			name := strings.TrimSpace(attr.SelectAttrValue("Name", ""))
			if name == "" {
				continue
			}
			for _, val := range directChildren(attr, AssertionNS, "AttributeValue") {
				attrs[name] = append(attrs[name], strings.TrimSpace(val.Text()))
			}
		}
	}
	email := firstNonEmpty(attrs[cfg.EmailAttribute])
	if email == "" && strings.Contains(nameID, "@") {
		email = nameID
	}
	displayName := firstNonEmpty(attrs[cfg.DisplayNameAttribute])
	groups := []string{}
	for _, group := range attrs[cfg.GroupAttribute] {
		if group != "" {
			groups = append(groups, group)
		}
	}
	return &Claims{
		Subject: nameID, NameID: nameID, Email: email, DisplayName: displayName, Groups: groups,
	}, nil
}

// RoleForClaims maps SAML group claims to the highest matching configured role.
func RoleForClaims(cfg Config, claims *Claims) string {
	role := strings.ToLower(strings.TrimSpace(cfg.DefaultRole))
	if !validRoles[role] {
		role = "viewer"
	}
	if claims == nil {
		return role
	}
	adminGroup := strings.TrimSpace(cfg.AdminGroup)
	operatorGroup := strings.TrimSpace(cfg.OperatorGroup)
	if adminGroup != "" {
		for _, group := range claims.Groups {
			if strings.EqualFold(strings.TrimSpace(group), adminGroup) {
				return "admin"
			}
		}
	}
	if operatorGroup != "" && role != "admin" {
		for _, group := range claims.Groups {
			if strings.EqualFold(strings.TrimSpace(group), operatorGroup) {
				return "operator"
			}
		}
	}
	return role
}

// DomainAllowed reports whether the email domain is allowed by the tenant config.
func DomainAllowed(cfg Config, email string) bool {
	if len(cfg.AllowedDomains) == 0 {
		return true
	}
	at := strings.LastIndex(strings.TrimSpace(email), "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	domain := strings.ToLower(strings.TrimSpace(email[at+1:]))
	for _, allowed := range cfg.AllowedDomains {
		if strings.EqualFold(strings.TrimSpace(allowed), domain) {
			return true
		}
	}
	return false
}
