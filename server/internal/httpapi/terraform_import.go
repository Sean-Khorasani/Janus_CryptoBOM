package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/janus-cbom/janus/server/internal/pb"
	"github.com/janus-cbom/janus/server/internal/store"
)

const (
	terraformImportMaxBytes       = 4 << 20
	terraformImportMaxResources   = 1000
	terraformImportTLSMigration   = "enable-tls13-hybrid"
	terraformImportKeyMigration   = "pqc-certificate-migration"
	terraformImportMaxSettingPath = 160
)

var errTerraformTooManyResources = errors.New("too many Terraform planned resources (max 1000)")

func importTerraformSourceHostUUID(source string) string {
	sum := sha256.Sum256([]byte("janus-terraform:" + source))
	return "tf-" + hex.EncodeToString(sum[:6])
}

type terraformImportIssue struct {
	Rule             string
	Severity         int32
	Title            string
	Description      string
	AssetRef         string
	Algorithm        string
	MigrationProfile string
}

type terraformImportResult struct {
	Resources         int
	Components        []*pb.CbomComponent
	Issues            []terraformImportIssue
	WeakSettings      int
	QuantumVulnerable int
}

type terraformPlannedResource struct {
	Address string
	Type    string
	Name    string
	Values  map[string]any
}

func terraformIssueID(hostUUID string, issue terraformImportIssue) string {
	sum := sha256.Sum256([]byte(hostUUID + "|" + issue.Rule + "|" + issue.AssetRef + "|" + issue.Algorithm))
	return "tf-" + hex.EncodeToString(sum[:8])
}

func (r *terraformImportResult) addComponent(ref, address, resourceType string) *pb.CbomComponent {
	for _, comp := range r.Components {
		if comp.BomRef == ref {
			return comp
		}
	}
	comp := &pb.CbomComponent{
		BomRef: ref, Name: address, Version: resourceType,
		ComponentType: strings.ToLower(resourceType), FilePath: ref,
		Language: "terraform", Reachable: true,
	}
	r.Components = append(r.Components, comp)
	return comp
}

func (r *terraformImportResult) addAlgorithm(comp *pb.CbomComponent, name, family string, weak, quantumVulnerable bool) {
	if comp == nil || name == "" {
		return
	}
	for _, alg := range comp.Algorithms {
		if strings.EqualFold(alg.Name, name) {
			return
		}
	}
	status := "present"
	if weak {
		status = "weak-config"
	}
	comp.Algorithms = append(comp.Algorithms, &pb.CryptoAlgorithm{
		Name: name, Family: family, Status: status, Confidence: 0.9,
		QuantumVulnerable: quantumVulnerable,
	})
}

func (r *terraformImportResult) addIssue(issue terraformImportIssue) {
	r.WeakSettings++
	if issue.Rule == "TF-QUANTUM-VULNERABLE-KEY" {
		r.QuantumVulnerable++
	}
	r.Issues = append(r.Issues, issue)
}

func terraformVerifyDisabled(key, value string) bool {
	lowerKey := strings.ToLower(strings.TrimSpace(key))
	lower := strings.ToLower(strings.TrimSpace(value))
	switch lowerKey {
	case "insecure", "skip_tls_verify", "tls_skip_verify", "insecure_skip_verify", "skip_verify":
		return lower == "true" || lower == "1" || lower == "yes"
	case "verify", "tls_verify", "verify_tls", "verify_ssl", "strict_ssl":
		return lower == "false" || lower == "0" || lower == "no"
	}
	return false
}

func terraformKeyResource(resourceType string) bool {
	lower := strings.ToLower(resourceType)
	switch lower {
	case "aws_kms_key", "aws_acm_certificate", "azurerm_key_vault_key",
		"google_kms_crypto_key", "tls_private_key", "tls_self_signed_cert",
		"tls_locally_signed_cert":
		return true
	}
	return false
}

func terraformIntValue(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case float32:
		return int(typed)
	case int:
		return typed
	case int64:
		return int(typed)
	case json.Number:
		if n, err := typed.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(typed)); err == nil {
			return n
		}
	}
	return 0
}

func terraformCurveKeyName(value string) (string, bool, bool) {
	upper := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(value), "-", ""))
	switch upper {
	case "P224", "SECP224R1":
		return "ECDSA-P224", true, true
	case "P256", "SECP256R1", "PRIME256V1":
		return "ECDSA-P256", false, true
	case "P384", "SECP384R1":
		return "ECDSA-P384", false, true
	case "P521", "SECP521R1":
		return "ECDSA-P521", false, true
	case "SECP256K1":
		return "ECDSA-secp256k1", false, true
	}
	return "", false, false
}

func terraformEmitKeyIssue(result *terraformImportResult, comp *pb.CbomComponent, ref, settingPath, name string, weak, quantumVulnerable bool) {
	setting := cfnClip(settingPath, terraformImportMaxSettingPath)
	assetRef := ref + "#" + setting
	result.addAlgorithm(comp, name, "asymmetric", weak, quantumVulnerable)
	if weak {
		result.addIssue(terraformImportIssue{
			Rule: "TF-WEAK-KEY-SIZE", Severity: 4,
			Title: "Terraform resource uses an undersized crypto key",
			Description: fmt.Sprintf(
				"%s configures undersized key %s via %s. Use >=2048-bit RSA/256-bit ECC or migrate to PQC.",
				ref, name, setting),
			AssetRef: assetRef, Algorithm: name, MigrationProfile: terraformImportKeyMigration,
		})
	}
	if quantumVulnerable {
		result.addIssue(terraformImportIssue{
			Rule: "TF-QUANTUM-VULNERABLE-KEY", Severity: 4,
			Title: "Terraform resource configures a classical public key",
			Description: fmt.Sprintf(
				"%s configures classical key %s via %s. Plan migration to PQC algorithms (ML-KEM/ML-DSA/SLH-DSA).",
				ref, name, setting),
			AssetRef: assetRef, Algorithm: name, MigrationProfile: terraformImportKeyMigration,
		})
	}
}

func scanTerraformKeyResource(result *terraformImportResult, comp *pb.CbomComponent, ref, resourceType string, values map[string]any) {
	if !terraformKeyResource(resourceType) || len(values) == 0 {
		return
	}
	algorithm := ""
	for _, key := range []string{"key_spec", "key_algorithm", "kty", "algorithm"} {
		if raw, ok := values[key]; ok {
			if v := strings.TrimSpace(k8sString(raw)); v != "" {
				algorithm = v
				if name, weak, vuln := cfnClassicalKey(v); name != "" {
					terraformEmitKeyIssue(result, comp, ref, "values."+key, name, weak, vuln)
					return
				}
				break
			}
		}
	}
	bits := 0
	for _, key := range []string{"rsa_bits", "key_size", "key_bits"} {
		if raw, ok := values[key]; ok {
			if n := terraformIntValue(raw); n > 0 {
				bits = n
				break
			}
		}
	}
	upperAlg := strings.ToUpper(strings.TrimSpace(algorithm))
	if upperAlg == "RSA" || (upperAlg == "" && bits > 0) {
		name := "RSA"
		if bits > 0 {
			name = fmt.Sprintf("RSA-%d", bits)
		}
		terraformEmitKeyIssue(result, comp, ref, "values.rsa_bits", name, bits > 0 && bits < 2048, true)
		return
	}
	if upperAlg == "ECDSA" || upperAlg == "EC" || upperAlg == "" {
		curveKey := ""
		for _, key := range []string{"ecdsa_curve", "curve", "curve_name"} {
			if raw, ok := values[key]; ok {
				if v := strings.TrimSpace(k8sString(raw)); v != "" {
					curveKey = key
					if name, weak, vuln := terraformCurveKeyName(v); name != "" {
						terraformEmitKeyIssue(result, comp, ref, "values."+curveKey, name, weak, vuln)
					}
					return
				}
			}
		}
		if upperAlg == "ECDSA" || upperAlg == "EC" {
			terraformEmitKeyIssue(result, comp, ref, "values.algorithm", "ECDSA", false, true)
		}
		return
	}
	switch upperAlg {
	case "ED25519":
		terraformEmitKeyIssue(result, comp, ref, "values.algorithm", "Ed25519", false, true)
	case "SM2":
		terraformEmitKeyIssue(result, comp, ref, "values.algorithm", "SM2", false, true)
	}
}

func scanTerraformSetting(result *terraformImportResult, comp *pb.CbomComponent, ref, resourceType, settingPath, key, value string) {
	setting := cfnClip(settingPath, terraformImportMaxSettingPath)
	if setting == "" {
		setting = cfnClip(key, terraformImportMaxSettingPath)
	}
	assetBase := ref + "#" + setting
	if terraformVerifyDisabled(key, value) {
		result.addIssue(terraformImportIssue{
			Rule: "TF-TLS-VERIFY-DISABLED", Severity: 4,
			Title: "Terraform resource disables TLS certificate verification",
			Description: fmt.Sprintf(
				"%s disables TLS certificate verification via %s. Remove the override and trust an approved CA bundle.",
				ref, setting),
			AssetRef: assetBase, Algorithm: key, MigrationProfile: terraformImportTLSMigration,
		})
	}
	if !cfnTLSKey(key) {
		return
	}
	for _, token := range cfnWeakProtocols(key, value) {
		result.addAlgorithm(comp, token, "tls", true, false)
		result.addIssue(terraformImportIssue{
			Rule: "TF-TLS-WEAK-PROTOCOL", Severity: 4,
			Title: "Terraform resource allows weak TLS protocol",
			Description: fmt.Sprintf(
				"%s configures %s allowing %s. Enforce TLS 1.3 with hybrid PQC key exchange.",
				ref, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: terraformImportTLSMigration,
		})
	}
	for _, token := range cfnWeakCiphers(value) {
		result.addAlgorithm(comp, token, "tls", true, false)
		result.addIssue(terraformImportIssue{
			Rule: "TF-TLS-WEAK-CIPHER", Severity: 4,
			Title: "Terraform resource allows weak TLS cipher",
			Description: fmt.Sprintf(
				"%s configures %s allowing %s. Remove legacy/export/null ciphers and use TLS 1.3 AEAD suites.",
				ref, setting, token),
			AssetRef: assetBase, Algorithm: token, MigrationProfile: terraformImportTLSMigration,
		})
	}
	if legacy := cfnLegacyTLSPolicy(key, value); legacy != "" {
		result.addAlgorithm(comp, legacy, "tls", true, false)
		result.addIssue(terraformImportIssue{
			Rule: "TF-LEGACY-TLS-POLICY", Severity: 4,
			Title: "Terraform resource uses legacy AWS TLS policy",
			Description: fmt.Sprintf(
				"%s uses legacy AWS TLS policy %s. Migrate to a TLS 1.3-capable policy.",
				ref, legacy),
			AssetRef: assetBase + "#" + legacy, Algorithm: legacy,
			MigrationProfile: terraformImportTLSMigration,
		})
	}
}

func walkTerraformValues(result *terraformImportResult, comp *pb.CbomComponent, ref, resourceType, path string, value any) {
	switch typed := value.(type) {
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			if cfnSensitiveKey(key) {
				continue
			}
			childPath := key
			if path != "" {
				childPath = path + "." + key
			}
			child := typed[key]
			switch nested := child.(type) {
			case map[string]any, []any:
				walkTerraformValues(result, comp, ref, resourceType, childPath, nested)
			default:
				if scalar := k8sString(child); scalar != "" {
					scanTerraformSetting(result, comp, ref, resourceType, childPath, key, scalar)
				}
			}
		}
	case []any:
		for i, item := range typed {
			itemPath := fmt.Sprintf("%s[%d]", path, i)
			switch nested := item.(type) {
			case map[string]any, []any:
				walkTerraformValues(result, comp, ref, resourceType, itemPath, nested)
			default:
				lastKey := path
				if dot := strings.LastIndex(path, "."); dot >= 0 {
					lastKey = path[dot+1:]
				}
				if bracket := strings.Index(lastKey, "["); bracket > 0 {
					lastKey = lastKey[:bracket]
				}
				if scalar := k8sString(item); scalar != "" {
					scanTerraformSetting(result, comp, ref, resourceType, itemPath, lastKey, scalar)
				}
			}
		}
	}
}

func collectTerraformModuleResources(module map[string]any, out *[]terraformPlannedResource) error {
	if module == nil {
		return nil
	}
	if items, ok := module["resources"].([]any); ok {
		for _, raw := range items {
			obj, ok := raw.(map[string]any)
			if !ok || obj == nil {
				return errors.New("Terraform planned resource must be an object")
			}
			resourceType := k8sString(obj["type"])
			if resourceType == "" {
				return errors.New("Terraform planned resource is missing type")
			}
			name := k8sString(obj["name"])
			address := k8sString(obj["address"])
			if address == "" {
				address = resourceType
				if name != "" {
					address += "." + name
				}
			}
			values := k8sMap(obj["values"])
			if values == nil {
				values = map[string]any{}
			}
			if len(*out) >= terraformImportMaxResources {
				return errTerraformTooManyResources
			}
			*out = append(*out, terraformPlannedResource{
				Address: address, Type: resourceType, Name: name, Values: values,
			})
		}
	}
	if children, ok := module["child_modules"].([]any); ok {
		for _, rawChild := range children {
			child, ok := rawChild.(map[string]any)
			if !ok || child == nil {
				return errors.New("Terraform child_modules entry must be an object")
			}
			if err := collectTerraformModuleResources(child, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func parseTerraformPlanJSON(raw []byte) ([]terraformPlannedResource, error) {
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errors.New("invalid Terraform plan JSON")
	}
	normalized := normalizeYAMLValue(doc)
	root, ok := normalized.(map[string]any)
	if !ok || root == nil {
		return nil, errors.New("Terraform plan must be a JSON object")
	}
	out := []terraformPlannedResource{}
	if planned := k8sMap(root["planned_values"]); planned != nil {
		rootModule := k8sMap(planned["root_module"])
		if rootModule == nil {
			return nil, errors.New("Terraform planned_values is missing root_module")
		}
		if err := collectTerraformModuleResources(rootModule, &out); err != nil {
			return nil, err
		}
	} else if resources, ok := root["resources"].([]any); ok {
		if err := collectTerraformModuleResources(map[string]any{"resources": resources}, &out); err != nil {
			return nil, err
		}
	} else {
		return nil, errors.New("Terraform plan is missing planned_values.root_module.resources")
	}
	if len(out) == 0 {
		return nil, errors.New("Terraform plan contains no planned resources")
	}
	return out, nil
}

func scanTerraformResources(resources []terraformPlannedResource) terraformImportResult {
	result := terraformImportResult{Components: []*pb.CbomComponent{}, Issues: []terraformImportIssue{}}
	for _, resource := range resources {
		ref := "terraform:" + resource.Address
		comp := result.addComponent(ref, resource.Address, resource.Type)
		result.Resources++
		scanTerraformKeyResource(&result, comp, ref, resource.Type, resource.Values)
		walkTerraformValues(&result, comp, ref, resource.Type, "values", resource.Values)
	}
	return result
}

// importTerraform handles POST /api/imports/terraform: parses a Terraform plan
// JSON document and ingests synthetic crypto configuration components/findings
// for the caller tenant.
func (a *API) importTerraform(w http.ResponseWriter, r *http.Request) {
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
		hostUUID = importTerraformSourceHostUUID(source)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host_uuid or source query parameter is required"})
		return
	}
	hostname := source
	if hostname == "" {
		hostname = strings.TrimSpace(r.URL.Query().Get("hostname"))
		if hostname == "" {
			hostname = "terraform-import"
		}
		if clean, ok := sanitizeImportLabel(hostname); ok && len(clean) <= 120 {
			hostname = clean
		} else {
			hostname = "terraform-import"
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, terraformImportMaxBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, err)
		return
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Terraform plan is empty"})
		return
	}
	resources, err := parseTerraformPlanJSON(raw)
	if err != nil {
		if errors.Is(err, errTerraformTooManyResources) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	scan := scanTerraformResources(resources)
	now := time.Now().UTC()
	reg := &pb.AgentRegistration{
		HostUuid: hostUUID, Hostname: hostname, OsName: "terraform", OsVersion: "plan",
		Arch: "unknown", ExecutionMode: 1, AgentVersion: "terraform-import",
		Capabilities: []string{"terraform-import"},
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
	sort.SliceStable(scan.Issues, func(i, j int) bool {
		if scan.Issues[i].Rule != scan.Issues[j].Rule {
			return scan.Issues[i].Rule < scan.Issues[j].Rule
		}
		if scan.Issues[i].AssetRef != scan.Issues[j].AssetRef {
			return scan.Issues[i].AssetRef < scan.Issues[j].AssetRef
		}
		return scan.Issues[i].Algorithm < scan.Issues[j].Algorithm
	})
	for _, issue := range scan.Issues {
		profile := issue.MigrationProfile
		if profile == "" {
			profile = terraformImportTLSMigration
		}
		payload.Findings = append(payload.Findings, &pb.CryptoFinding{
			FindingId: terraformIssueID(hostUUID, issue), Severity: issue.Severity,
			Title: issue.Title, Description: issue.Description,
			AssetRef: issue.AssetRef, Algorithm: issue.Algorithm,
			PolicyRuleId: issue.Rule, MigrationProfile: profile,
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
		Action:   "TERRAFORM_IMPORT",
		Details: fmt.Sprintf("tenant=%s host_uuid=%s source=%s resources=%d components=%d weak_settings=%d quantum_vulnerable=%d findings=%d",
			tenant, hostUUID, source, scan.Resources, len(scan.Components), scan.WeakSettings, scan.QuantumVulnerable, len(payload.Findings)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"status":             "imported",
		"tenant_id":          tenant,
		"host_uuid":          hostUUID,
		"hostname":           hostname,
		"format":             "terraform",
		"resources":          scan.Resources,
		"components":         len(scan.Components),
		"weak_settings":      scan.WeakSettings,
		"quantum_vulnerable": scan.QuantumVulnerable,
		"findings":           len(payload.Findings),
	})
}
