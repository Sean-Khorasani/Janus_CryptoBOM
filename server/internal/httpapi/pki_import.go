package httpapi

import (
	"bytes"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	pkiImportMaxBytes     = 4 << 20
	pkiImportMaxCerts     = 200
	pkiImportExpiringDays = 30
	pkiIssueMigrationProf = "pqc-certificate-migration"
)

func importPKISourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-pki:" + source))
	return "pki-" + hex.EncodeToString(sum[:6])
}

type pkiImportIssue struct {
	Rule        string
	Severity    int32
	Title       string
	Description string
	AssetRef    string
	Algorithm   string
}

type pkiImportResult struct {
	Certificates   int
	Components     []*pb.CbomComponent
	Issues         []pkiImportIssue
	WeakKeys       int
	WeakSignatures int
	Expired        int
	ExpiringSoon   int
	ChainErrors    int
	IgnoredBlocks  int
}

type pkiPublicKeyInfo struct {
	Name              string
	Family            string
	Bits              uint32
	Curve             string
	Weak              bool
	QuantumVulnerable bool
}

func pkiPublicKeyDetails(cert *x509.Certificate) pkiPublicKeyInfo {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := uint32(pub.N.BitLen())
		return pkiPublicKeyInfo{
			Name: fmt.Sprintf("RSA-%d", bits), Family: "asymmetric", Bits: bits,
			Weak: bits < 2048, QuantumVulnerable: true,
		}
	case *ecdsa.PublicKey:
		bits := uint32(pub.Curve.Params().BitSize)
		curve := pub.Curve.Params().Name
		return pkiPublicKeyInfo{
			Name: "ECDSA-" + curve, Family: "asymmetric", Bits: bits, Curve: curve,
			Weak: bits < 256, QuantumVulnerable: true,
		}
	case ed25519.PublicKey:
		return pkiPublicKeyInfo{Name: "Ed25519", Family: "signature", Bits: 256, Curve: "Ed25519", QuantumVulnerable: true}
	case *dsa.PublicKey:
		bits := uint32(pub.P.BitLen())
		return pkiPublicKeyInfo{
			Name: fmt.Sprintf("DSA-%d", bits), Family: "asymmetric", Bits: bits,
			Weak: true, QuantumVulnerable: true,
		}
	default:
		name := strings.TrimSpace(cert.PublicKeyAlgorithm.String())
		if name == "" || name == "0" {
			name = "Unknown"
		}
		return pkiPublicKeyInfo{Name: name, Family: "asymmetric"}
	}
}

func pkiSignatureName(cert *x509.Certificate) string {
	name := strings.TrimSpace(cert.SignatureAlgorithm.String())
	if name == "" || name == "0" {
		return "Unknown"
	}
	return name
}

func pkiWeakSignature(cert *x509.Certificate) bool {
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return true
	default:
		return false
	}
}

func pkiQuantumVulnerableSignature(name string) bool {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "MLDSA") || strings.Contains(upper, "SLH-DSA") || strings.Contains(upper, "SLHDSA") {
		return false
	}
	return true
}

func pkiIssueID(hostUUID string, issue pkiImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "pki-" + hex.EncodeToString(sum[:8])
}

func pkiSubjectLabel(cert *x509.Certificate) string {
	if cert.Subject.CommonName != "" {
		return cert.Subject.CommonName
	}
	subject := strings.TrimSpace(cert.Subject.String())
	if subject == "" {
		return "unnamed certificate"
	}
	return subject
}

func pkiComponentName(cert *x509.Certificate) string {
	name := pkiSubjectLabel(cert)
	runes := []rune(name)
	if len(runes) > 200 {
		name = string(runes[:200])
	}
	return name
}

func (r *pkiImportResult) addIssue(issue pkiImportIssue) {
	r.Issues = append(r.Issues, issue)
	switch issue.Rule {
	case "PKI-WEAK-KEY-SIZE":
		r.WeakKeys++
	case "PKI-WEAK-SIGNATURE-HASH":
		r.WeakSignatures++
	case "PKI-CERT-EXPIRED":
		r.Expired++
	case "PKI-CERT-EXPIRING-SOON":
		r.ExpiringSoon++
	case "PKI-CHAIN-SIGNATURE-INVALID":
		r.ChainErrors++
	}
}

func scanPKICertificates(certs []*x509.Certificate, now time.Time) pkiImportResult {
	result := pkiImportResult{Components: []*pb.CbomComponent{}, Issues: []pkiImportIssue{}}
	seen := map[string]bool{}
	bySubject := map[string][]*x509.Certificate{}
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		subjectKey := string(cert.RawSubject)
		bySubject[subjectKey] = append(bySubject[subjectKey], cert)
	}
	for _, cert := range certs {
		if cert == nil {
			continue
		}
		fingerprint := sha256.Sum256(cert.Raw)
		ref := "pki:" + hex.EncodeToString(fingerprint[:])
		if seen[ref] {
			continue
		}
		seen[ref] = true
		result.Certificates++

		keyInfo := pkiPublicKeyDetails(cert)
		sigName := pkiSignatureName(cert)
		quantumSig := pkiQuantumVulnerableSignature(sigName)
		comp := &pb.CbomComponent{
			BomRef: ref, Name: pkiComponentName(cert), Version: cert.SerialNumber.Text(16),
			ComponentType: "certificate", FilePath: "x509:" + pkiSubjectLabel(cert), Language: "x509",
			Reachable: true,
			Algorithms: []*pb.CryptoAlgorithm{
				{
					Name: keyInfo.Name, Family: keyInfo.Family, Role: pb.CryptoRoleCertPublicKey,
					Status: "present", KeyBits: keyInfo.Bits, Curve: keyInfo.Curve,
					Confidence: 1.0, QuantumVulnerable: keyInfo.QuantumVulnerable,
				},
				{
					Name: sigName, Family: "signature", Role: pb.CryptoRoleCertSignature,
					Status: "present", Confidence: 1.0, QuantumVulnerable: quantumSig,
				},
			},
		}
		result.Components = append(result.Components, comp)

		subjectLabel := pkiSubjectLabel(cert)
		if keyInfo.Weak {
			result.addIssue(pkiImportIssue{
				Rule: "PKI-WEAK-KEY-SIZE", Severity: 5,
				Title:       "Weak certificate public key size",
				Description: fmt.Sprintf("Certificate %q uses %s (%d-bit), below modern key-size minimums. Reissue with ML-DSA/ML-KEM or stronger hybrid parameters.", subjectLabel, keyInfo.Name, keyInfo.Bits),
				AssetRef:    ref, Algorithm: keyInfo.Name,
			})
		} else if keyInfo.QuantumVulnerable {
			result.addIssue(pkiImportIssue{
				Rule: "PKI-QUANTUM-VULNERABLE-KEY", Severity: 4,
				Title:       "Certificate public key is not quantum-resistant",
				Description: fmt.Sprintf("Certificate %q uses %s. Plan migration to ML-DSA/ML-KEM certificate algorithms.", subjectLabel, keyInfo.Name),
				AssetRef:    ref, Algorithm: keyInfo.Name,
			})
		}
		if pkiWeakSignature(cert) {
			result.addIssue(pkiImportIssue{
				Rule: "PKI-WEAK-SIGNATURE-HASH", Severity: 5,
				Title:       "Certificate uses a weak signature hash",
				Description: fmt.Sprintf("Certificate %q is signed with %s. Reissue with SHA-256 or stronger and plan PQC signatures.", subjectLabel, sigName),
				AssetRef:    ref, Algorithm: sigName,
			})
		} else if quantumSig {
			result.addIssue(pkiImportIssue{
				Rule: "PKI-QUANTUM-VULNERABLE-SIGNATURE", Severity: 3,
				Title:       "Certificate signature is not quantum-resistant",
				Description: fmt.Sprintf("Certificate %q is signed with %s. Plan migration to ML-DSA/SLH-DSA signatures.", subjectLabel, sigName),
				AssetRef:    ref, Algorithm: sigName,
			})
		}
		switch {
		case now.After(cert.NotAfter):
			result.addIssue(pkiImportIssue{
				Rule: "PKI-CERT-EXPIRED", Severity: 4,
				Title:       "Certificate is expired",
				Description: fmt.Sprintf("Certificate %q expired at %s. Reissue a current certificate with PQC migration in mind.", subjectLabel, cert.NotAfter.UTC().Format(time.RFC3339)),
				AssetRef:    ref, Algorithm: "X.509",
			})
		case now.Before(cert.NotBefore):
			result.addIssue(pkiImportIssue{
				Rule: "PKI-CERT-NOT-YET-VALID", Severity: 3,
				Title:       "Certificate is not yet valid",
				Description: fmt.Sprintf("Certificate %q becomes valid at %s. Check issuance clock/configuration.", subjectLabel, cert.NotBefore.UTC().Format(time.RFC3339)),
				AssetRef:    ref, Algorithm: "X.509",
			})
		case cert.NotAfter.Sub(now) <= pkiImportExpiringDays*24*time.Hour:
			result.addIssue(pkiImportIssue{
				Rule: "PKI-CERT-EXPIRING-SOON", Severity: 3,
				Title:       "Certificate expires soon",
				Description: fmt.Sprintf("Certificate %q expires at %s. Schedule renewal before expiry.", subjectLabel, cert.NotAfter.UTC().Format(time.RFC3339)),
				AssetRef:    ref, Algorithm: "X.509",
			})
		}
		// Validate certificate signatures when the issuing certificate is in the bundle.
		if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
			for _, issuer := range bySubject[string(cert.RawIssuer)] {
				if err := cert.CheckSignatureFrom(issuer); err != nil {
					result.addIssue(pkiImportIssue{
						Rule: "PKI-CHAIN-SIGNATURE-INVALID", Severity: 4,
						Title:       "Certificate chain signature verification failed",
						Description: fmt.Sprintf("Certificate %q signature does not verify against bundled issuer %q.", subjectLabel, pkiSubjectLabel(issuer)),
						AssetRef:    ref, Algorithm: sigName,
					})
					break
				}
			}
		}
	}
	return result
}

func decodePKICertificates(raw []byte) ([]*x509.Certificate, int, int, string) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, 0, 0, "PEM bundle is empty"
	}
	pemText := trimmed
	if strings.HasPrefix(trimmed, "{") {
		var bundle struct {
			PEM          string   `json:"pem"`
			Certificates []string `json:"certificates"`
		}
		if err := json.Unmarshal([]byte(trimmed), &bundle); err != nil {
			return nil, 0, 0, "invalid JSON certificate bundle"
		}
		parts := []string{}
		if strings.TrimSpace(bundle.PEM) != "" {
			parts = append(parts, bundle.PEM)
		}
		for _, certPEM := range bundle.Certificates {
			if strings.TrimSpace(certPEM) != "" {
				parts = append(parts, certPEM)
			}
		}
		pemText = strings.Join(parts, "\n")
	}
	rest := []byte(pemText)
	certs := []*x509.Certificate{}
	blocks := 0
	ignored := 0
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		blockType := strings.ToUpper(strings.TrimSpace(block.Type))
		if strings.Contains(blockType, "PRIVATE KEY") {
			return nil, 0, 0, "PEM bundle contains private key material; submit certificates only"
		}
		if blockType != "CERTIFICATE" {
			ignored++
			continue
		}
		blocks++
		if blocks > pkiImportMaxCerts {
			return nil, 0, 0, fmt.Sprintf("too many certificates (max %d)", pkiImportMaxCerts)
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, 0, "invalid X.509 certificate in PEM bundle"
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, 0, 0, "no certificates found in input"
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, 0, 0, "invalid trailing PEM data"
	}
	return certs, ignored, 0, ""
}

// importPKI handles POST /api/imports/pki: parses PEM or JSON certificate
// bundles (certificates only; private key blocks are rejected) and ingests
// tenant-scoped certificate inventory components and PKI findings.
func (a *API) importPKI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	hostUUID := strings.TrimSpace(r.URL.Query().Get("host_uuid"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	if hostUUID != "" {
		clean, ok := sanitizeImportLabel(hostUUID)
		if !ok || len(clean) > 120 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid must be 1-120 printable characters without control characters"})
			return
		}
		hostUUID = clean
		if owner, err := a.store.AssetTenant(r.Context(), hostUUID); err == nil && owner != "" && owner != tenant {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "asset not found"})
			return
		}
	} else if source != "" {
		cleanSource, ok := sanitizeImportLabel(source)
		if !ok || len(cleanSource) > cyclonedxImportSourceMax {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "source must be 1-128 printable characters without control characters"})
			return
		}
		source = cleanSource
		hostUUID = importPKISourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "pki-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "pki-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, pkiImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	certs, ignored, _, msg := decodePKICertificates(raw)
	if msg != "" {
		if strings.Contains(msg, "too many certificates") {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": msg})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": msg})
		return
	}
	scan := scanPKICertificates(certs, time.Now().UTC())
	scan.IgnoredBlocks = ignored
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "pki", OsVersion: "x509",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "pki-import",
		Capabilities: []string{"pki-import"},
	}
	if err := a.store.UpsertAgent(r.Context(), reg, "", tenant); err != nil {
		writeError(w, err)
		return
	}
	payload := &pb.CbomTelemetryPayload{
		TelemetryId:      uuid.NewString(),
		HostUuid:         hostUUID,
		ScanStartedUnix:  now.Unix(),
		ScanFinishedUnix: now.Unix(),
		Components:       scan.Components,
	}
	for _, issue := range scan.Issues {
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: pkiIssueID(hostUUID, issue), Severity: issue.Severity,
			Title: issue.Title, Description: issue.Description,
			AssetRef: issue.AssetRef, Algorithm: issue.Algorithm,
			PolicyRuleId: issue.Rule, MigrationProfile: pkiIssueMigrationProf,
		})
	}
	if a.engine != nil {
		a.engine.AssessWithProfile(payload, a.activeProfileForTenant(r.Context()))
	}
	if err := a.store.InsertTelemetry(r.Context(), payload); err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "PKI_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s certificates=%d components=%d weak_keys=%d weak_signatures=%d expired=%d expiring_soon=%d chain_errors=%d ignored_blocks=%d findings=%d",
			tenant, hostUUID, source, scan.Certificates, len(scan.Components), scan.WeakKeys, scan.WeakSignatures,
			scan.Expired, scan.ExpiringSoon, scan.ChainErrors, scan.IgnoredBlocks, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":          "imported",
		"tenant_id":       tenant,
		"host_uuid":       hostUUID,
		"hostname":        hostname,
		"format":          "pki",
		"certificates":    scan.Certificates,
		"components":      len(scan.Components),
		"weak_keys":       scan.WeakKeys,
		"weak_signatures": scan.WeakSignatures,
		"expired":         scan.Expired,
		"expiring_soon":   scan.ExpiringSoon,
		"chain_errors":    scan.ChainErrors,
		"ignored_blocks":  scan.IgnoredBlocks,
		"findings":        len(payload.Findings),
	})
}
