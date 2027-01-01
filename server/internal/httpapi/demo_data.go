package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
	"github.com/janus-cbom/janus/server/internal/version"
)

func demoHostUUID(tenant string) string {
	sum := sha256.Sum256([]byte("janus-demo:" + tenant))
	return "janus-demo-" + hex.EncodeToString(sum[:6])
}

// adminDemoData handles POST /api/admin/demo-data: seeds a deterministic sample
// asset with representative cryptographic findings/components/network evidence
// for the caller tenant so new operators can explore the dashboard immediately.
func (a *API) adminDemoData(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	tenant := TenantFromContext(r.Context())
	if tenant == "" {
		tenant = "default"
	}
	host := demoHostUUID(tenant)
	now := time.Now().UTC()
	nowUnix := now.Unix()
	reg := &pb.AgentRegistration{
		HostUuid: host, Hostname: "janus-demo-sample",
		OsName: "linux", OsVersion: "demo", Arch: "amd64",
		ExecutionMode: 1, AgentVersion: version.Version,
		Capabilities: []string{"static-source", "structured-config", "network"},
	}
	if err := a.store.UpsertAgent(r.Context(), reg, "127.0.0.1", tenant); err != nil {
		writeError(w, err)
		return
	}
	file := "demo/legacy-web/crypto.go"
	compAlgorithms := []*pb.CryptoAlgorithm{
		{Name: "RSA-2048", Family: "RSA", Status: "active", KeyBits: 2048, SourceFile: file, SourceLine: 42, SourceColumn: 12, Symbol: "rsa.GenerateKey", Confidence: 0.94, QuantumVulnerable: true, ContextSnippet: "rsa.GenerateKey(rand.Reader, 2048)"},
		{Name: "SHA-1", Family: "SHA-1", Status: "active", SourceFile: file, SourceLine: 57, SourceColumn: 20, Symbol: "sha1.New", Confidence: 0.92, QuantumVulnerable: true, ContextSnippet: "h := sha1.New()"},
		{Name: "ECDSA-P256", Family: "ECDSA", Status: "active", KeyBits: 256, Curve: "P-256", SourceFile: file, SourceLine: 71, SourceColumn: 10, Symbol: "ecdsa.SignASN1", Confidence: 0.90, QuantumVulnerable: true, ContextSnippet: "ecdsa.SignASN1(rand.Reader, key, digest)"},
	}
	payload := &pb.CbomTelemetryPayload{
		TelemetryId:      uuid.NewString(),
		HostUuid:         host,
		ScanStartedUnix:  nowUnix - 45,
		ScanFinishedUnix: nowUnix - 5,
		Components: []*pb.CbomComponent{
			{
				BomRef: "file:" + file, Name: "legacy-web", Version: "1.0.0",
				ComponentType: "application", FilePath: file, Language: "go",
				Algorithms: compAlgorithms, Reachable: true,
			},
			{
				BomRef: "pkg:golang/legacy-tls@1.0.0", Name: "legacy-tls", Version: "1.0.0",
				ComponentType: "library", Purl: "pkg:golang/legacy-tls@1.0.0",
				FilePath: "demo/legacy-web/vendor/legacy-tls/tls.go", Language: "go",
				Algorithms: []*pb.CryptoAlgorithm{
					{Name: "AES-128-CBC", Family: "AES", Status: "active", KeyBits: 128, SourceFile: "demo/legacy-web/vendor/legacy-tls/tls.go", SourceLine: 18, Confidence: 0.88, QuantumVulnerable: false},
					{Name: "X25519", Family: "ECDH", Status: "active", KeyBits: 256, Curve: "X25519", SourceFile: "demo/legacy-web/vendor/legacy-tls/tls.go", SourceLine: 33, Confidence: 0.86, QuantumVulnerable: true},
				},
			},
		},
		Findings: []*pb.CryptoFinding{
			{
				FindingId: uuid.NewString(), Severity: pb.RiskSeverityHigh,
				Title: "Demo: RSA-2048 key transport", Description: "Demo sample finding: 2048-bit RSA key transport is classical and quantum-vulnerable; plan migration to ML-KEM hybrid key establishment.",
				AssetRef: "file:" + file, Algorithm: "RSA-2048", PolicyRuleId: "JANUS-PQC-002", MigrationProfile: "hybrid-tls13-mlkem-mldsa",
			},
			{
				FindingId: uuid.NewString(), Severity: pb.RiskSeverityCritical,
				Title: "Demo: SHA-1 signature", Description: "Demo sample finding: SHA-1 is collision-broken and must be replaced with SHA-256/384 or a PQC signature scheme.",
				AssetRef: "file:" + file, Algorithm: "SHA-1", PolicyRuleId: "JANUS-CLASSICAL-003", MigrationProfile: "hybrid-tls13-mlkem-mldsa",
			},
			{
				FindingId: uuid.NewString(), Severity: pb.RiskSeverityMedium,
				Title: "Demo: ECDSA P-256 signature", Description: "Demo sample finding: ECDSA P-256 is not quantum-resistant; plan a transition to ML-DSA alongside classical signatures.",
				AssetRef: "file:" + file, Algorithm: "ECDSA-P256", PolicyRuleId: "JANUS-PQC-005", MigrationProfile: "hybrid-tls13-mlkem-mldsa",
			},
		},
		NetworkObservations: []*pb.NetworkObservation{
			{
				Endpoint: "demo.example.test:443", Protocol: "https", TlsVersion: "TLS1.2",
				CipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA", SignatureAlgorithm: "RSA-SHA1",
				CertificateSubject: "CN=demo.example.test", CertificateIssuer: "CN=Demo Legacy CA",
				CertificateNotAfterUnix: now.AddDate(0, 0, 45).Unix(), PqcHybrid: false,
			},
		},
	}
	if err := a.store.InsertTelemetry(r.Context(), payload); err != nil {
		writeError(w, err)
		return
	}
	actor := auditActor(r)
	a.insertAudit(r, &store.AuditLog{
		Username: actor,
		Action:   "DEMO_DATA_SEED",
		Details:  "tenant=" + tenant + " host_uuid=" + host + " components=2 findings=3",
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":     "seeded",
		"tenant_id":  tenant,
		"host_uuid":  host,
		"hostname":   reg.Hostname,
		"components": len(payload.Components),
		"findings":   len(payload.Findings),
		"message":    "Sample asset and findings created for this tenant.",
	})
}
