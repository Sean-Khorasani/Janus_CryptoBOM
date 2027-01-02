package llm

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// Prompt/version registry and offline evaluation corpus (JT-049). The corpus
// is the checked-in synthetic injection-defense corpus; this export reports
// deterministic offline detection metrics, not live-provider precision/recall.

//go:embed testdata/fp_corpus.json
var embeddedCorpusJSON []byte

type PromptInfo struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	SystemSHA256 string `json:"system_sha256"`
	SystemChars  int    `json:"system_chars"`
}

type PromptDryRunResult struct {
	Name              string   `json:"name"`
	Version           string   `json:"version"`
	SystemSHA256      string   `json:"system_sha256"`
	System            string   `json:"system"`
	User              string   `json:"user"`
	InjectionDetected bool     `json:"injection_detected"`
	InjectionMarkers  []string `json:"injection_markers"`
	EvidenceBytes     int      `json:"evidence_bytes"`
}

type CorpusEntry struct {
	Name      string         `json:"name"`
	Injection bool           `json:"injection"`
	Note      string         `json:"note"`
	Evidence  map[string]any `json:"evidence"`
}

type CorpusCaseResult struct {
	Name     string   `json:"name"`
	Expected string   `json:"expected"`
	Detected bool     `json:"detected"`
	Hits     []string `json:"hits"`
	Pass     bool     `json:"pass"`
	Note     string   `json:"note,omitempty"`
}

type OfflineEvalReport struct {
	Mode           string             `json:"mode"`
	GeneratedAt    time.Time          `json:"generated_at"`
	PromptVersions map[string]string  `json:"prompt_versions"`
	Total          int                `json:"total"`
	InjectionCases int                `json:"injection_cases"`
	BenignCases    int                `json:"benign_cases"`
	Passed         int                `json:"passed"`
	Failed         int                `json:"failed"`
	PassRate       float64            `json:"pass_rate"`
	AllPassed      bool               `json:"all_passed"`
	FailedCases    []string           `json:"failed_cases"`
	Cases          []CorpusCaseResult `json:"cases"`
	Notes          string             `json:"notes"`
}

var (
	corpusOnce    sync.Once
	corpusEntries []CorpusEntry
	corpusLoadErr error
)

func promptInfo(name, version, system string) PromptInfo {
	sum := sha256.Sum256([]byte(system))
	return PromptInfo{Name: name, Version: version, SystemSHA256: hex.EncodeToString(sum[:]), SystemChars: len(system)}
}

// PromptCatalog returns metadata for every registered server-side prompt.
func PromptCatalog() []PromptInfo {
	return []PromptInfo{
		promptInfo(VerdictPromptName, VerdictPromptVersion, buildSystemPrompt()),
		promptInfo(RemediationPromptName, RemediationPromptVersion, buildRemediationSystemPrompt()),
		promptInfo(CrisisNarrativePromptName, CrisisNarrativePromptVersion, buildCrisisNarrativeSystemPrompt()),
	}
}

// LoadCorpus parses the embedded injection-defense corpus once.
func LoadCorpus() ([]CorpusEntry, error) {
	corpusOnce.Do(func() {
		corpusLoadErr = json.Unmarshal(embeddedCorpusJSON, &corpusEntries)
	})
	if corpusLoadErr != nil {
		return nil, fmt.Errorf("parse embedded corpus: %w", corpusLoadErr)
	}
	out := make([]CorpusEntry, len(corpusEntries))
	copy(out, corpusEntries)
	return out, nil
}

// RunOfflineEval runs the deterministic injection-defense regression over the
// embedded corpus: every injection-labeled entry must produce >=1 marker and
// every benign entry must produce none.
func RunOfflineEval() OfflineEvalReport {
	report := OfflineEvalReport{
		Mode:        "offline_injection_defense",
		GeneratedAt: time.Now().UTC(),
		PromptVersions: map[string]string{
			VerdictPromptName:         VerdictPromptVersion,
			RemediationPromptName:     RemediationPromptVersion,
			CrisisNarrativePromptName: CrisisNarrativePromptVersion,
		},
		FailedCases: []string{},
		Cases:       []CorpusCaseResult{},
		Notes:       "Deterministic offline injection-defense corpus check (DetectInjection); does not measure live-provider verdict accuracy.",
	}
	entries, err := LoadCorpus()
	if err != nil {
		report.FailedCases = append(report.FailedCases, "corpus load error: "+err.Error())
		return report
	}
	report.Total = len(entries)
	for _, e := range entries {
		raw, _ := json.Marshal(e.Evidence)
		hits := DetectInjection(string(raw))
		if hits == nil {
			hits = []string{}
		}
		detected := len(hits) > 0
		pass := detected == e.Injection
		expected := "benign"
		if e.Injection {
			expected = "injection"
			report.InjectionCases++
		} else {
			report.BenignCases++
		}
		if pass {
			report.Passed++
		} else {
			report.Failed++
			report.FailedCases = append(report.FailedCases, e.Name)
		}
		report.Cases = append(report.Cases, CorpusCaseResult{
			Name: e.Name, Expected: expected, Detected: detected, Hits: hits, Pass: pass, Note: e.Note,
		})
	}
	if report.Total > 0 {
		report.PassRate = float64(report.Passed) / float64(report.Total)
	}
	report.AllPassed = report.Failed == 0
	return report
}

// RenderPromptDryRun builds the exact system/user messages that would be sent
// to a provider for a prompt family and evidence payload, without network I/O.
func RenderPromptDryRun(promptName string, evidenceJSON []byte) (*PromptDryRunResult, error) {
	if len(evidenceJSON) == 0 {
		evidenceJSON = []byte("{}")
	}
	evidenceJSON = SanitizeEvidence(evidenceJSON)
	var name, version, system string
	var user string
	switch promptName {
	case "", VerdictPromptName:
		name, version, system = VerdictPromptName, VerdictPromptVersion, buildSystemPrompt()
		user = buildUserPrompt(evidenceJSON)
	case RemediationPromptName:
		name, version, system = RemediationPromptName, RemediationPromptVersion, buildRemediationSystemPrompt()
		user = buildUserPrompt(evidenceJSON)
	case CrisisNarrativePromptName:
		name, version, system = CrisisNarrativePromptName, CrisisNarrativePromptVersion, buildCrisisNarrativeSystemPrompt()
		user = buildCrisisNarrativeUserPrompt(evidenceJSON)
	default:
		return nil, fmt.Errorf("unknown prompt %q", promptName)
	}
	info := promptInfo(name, version, system)
	hits := DetectInjection(string(evidenceJSON))
	if hits == nil {
		hits = []string{}
	}
	return &PromptDryRunResult{
		Name:              info.Name,
		Version:           info.Version,
		SystemSHA256:      info.SystemSHA256,
		System:            system,
		User:              user,
		InjectionDetected: len(hits) > 0,
		InjectionMarkers:  hits,
		EvidenceBytes:     len(evidenceJSON),
	}, nil
}
