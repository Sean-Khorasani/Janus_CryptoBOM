//! Offline `janus-agent check` report builders (JT-029 / JT-023).
//!
//! `janus-agent check` historically printed "Rule ID: ..." lines and exited
//! 0/1. CI consumers and the public docs also expect structured output:
//! SARIF (`--format sarif --output ...`), CycloneDX CBOM (`--format cyclonedx`),
//! and a machine-readable JSON report that includes a **negative-evidence
//! coverage summary** (what was scanned, clean components, skipped files,
//! test-only classifications) so a zero-finding result is evidence-backed.
//!
//! Building the report as plain data keeps it deterministic and unit-testable
//! without running a scan or touching the filesystem.

use crate::proto::CbomTelemetryPayload;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

pub const CHECK_REPORT_SCHEMA: &str = "janus-check-report-v1";
/// Cap on clean component paths embedded in the JSON report so huge
/// monorepos do not produce unbounded output; the summary counts stay exact.
pub const CLEAN_COMPONENT_SAMPLE_LIMIT: usize = 100;

/// Lowercase severity label used in JSON output.
pub fn severity_label(severity: i32) -> &'static str {
    match severity {
        5.. => "critical",
        4 => "high",
        3 => "medium",
        2 => "low",
        1 => "info",
        _ => "unspecified",
    }
}

/// Human-readable title matching the legacy `check` output.
pub fn severity_title(severity: i32) -> &'static str {
    match severity {
        5.. => "Critical",
        4 => "High",
        3 => "Medium",
        2 => "Low",
        1 => "Info",
        _ => "Unspecified",
    }
}

/// Builds the machine-readable check report including the negative-evidence
/// coverage section. `source_files_scanned` is the number of candidate
/// source/config files read by the static scanner (including unchanged-cache
/// hits); `unchanged_files_skipped` is the subset skipped as unchanged.
pub fn build_check_report(
    scan_root: &str,
    payload: &CbomTelemetryPayload,
    source_files_scanned: usize,
    unchanged_files_skipped: usize,
) -> Value {
    let mut findings_by_severity: BTreeMap<&str, u64> = BTreeMap::new();
    let mut findings_by_rule: BTreeMap<&str, u64> = BTreeMap::new();
    let mut finding_refs: BTreeSet<&str> = BTreeSet::new();
    for finding in &payload.findings {
        *findings_by_severity
            .entry(severity_label(finding.severity))
            .or_insert(0) += 1;
        if !finding.policy_rule_id.is_empty() {
            *findings_by_rule
                .entry(finding.policy_rule_id.as_str())
                .or_insert(0) += 1;
        }
        if !finding.asset_ref.is_empty() {
            finding_refs.insert(finding.asset_ref.as_str());
        }
    }

    let mut languages: BTreeMap<&str, u64> = BTreeMap::new();
    let mut component_types: BTreeMap<&str, u64> = BTreeMap::new();
    let mut clean_paths: Vec<&str> = Vec::new();
    let mut source_component_paths: BTreeSet<&str> = BTreeSet::new();
    let mut components_with_findings = 0u64;
    let mut components_test_only = 0u64;
    let mut algorithms_total = 0u64;
    let mut algorithms_test_only = 0u64;
    let mut algorithms_quantum_vulnerable = 0u64;
    for component in &payload.components {
        let lang = if component.language.is_empty() {
            "unknown"
        } else {
            component.language.as_str()
        };
        *languages.entry(lang).or_insert(0) += 1;
        let kind = if component.component_type.is_empty() {
            "unknown"
        } else {
            component.component_type.as_str()
        };
        *component_types.entry(kind).or_insert(0) += 1;

        // Components emitted by the static source/config scanner carry type
        // "file" (source) or "config"; used to express file-level negative
        // evidence against the scanner's candidate file count.
        if (component.component_type == "file" || component.component_type == "config")
            && !component.file_path.is_empty()
        {
            source_component_paths.insert(component.file_path.as_str());
        }
        let has_finding = finding_refs.contains(component.bom_ref.as_str());
        if has_finding {
            components_with_findings += 1;
        } else if clean_paths.len() < CLEAN_COMPONENT_SAMPLE_LIMIT {
            clean_paths.push(component.file_path.as_str());
        }

        let mut all_test_only = !component.algorithms.is_empty();
        for alg in &component.algorithms {
            algorithms_total += 1;
            if alg.quantum_vulnerable {
                algorithms_quantum_vulnerable += 1;
            }
            if alg.status == "test-only" {
                algorithms_test_only += 1;
            } else {
                all_test_only = false;
            }
        }
        if all_test_only {
            components_test_only += 1;
        }
    }

    let components_total = payload.components.len() as u64;
    let components_without_findings = components_total.saturating_sub(components_with_findings);
    let clean_paths_total = components_without_findings as usize;
    let truncated = clean_paths_total > clean_paths.len();

    let files_analyzed = source_files_scanned.saturating_sub(unchanged_files_skipped);
    let files_with_inventory = source_component_paths.len();
    let files_without_inventory = files_analyzed.saturating_sub(files_with_inventory);
    let negative_evidence = components_without_findings > 0
        || files_without_inventory > 0
        || (files_analyzed > 0 && payload.findings.is_empty());

    let findings_json: Vec<Value> = payload
        .findings
        .iter()
        .map(|f| {
            json!({
                "finding_id": f.finding_id,
                "policy_rule_id": f.policy_rule_id,
                "title": f.title,
                "severity": f.severity,
                "severity_name": severity_label(f.severity),
                "asset_ref": f.asset_ref,
                "algorithm": f.algorithm,
                "migration_profile": f.migration_profile,
            })
        })
        .collect();

    json!({
        "schema": CHECK_REPORT_SCHEMA,
        "scan_root": scan_root,
        "generated_at_unix": crate::discovery::now_fn(),
        "findings_total": payload.findings.len(),
        "findings_by_severity": findings_by_severity,
        "findings_by_rule": findings_by_rule,
        "findings": findings_json,
        "coverage": {
            "components_total": components_total,
            "components_with_findings": components_with_findings,
            "components_without_findings": components_without_findings,
            "components_test_only": components_test_only,
            "algorithms_total": algorithms_total,
            "algorithms_test_only": algorithms_test_only,
            "algorithms_quantum_vulnerable": algorithms_quantum_vulnerable,
            "languages": languages,
            "component_types": component_types,
            "evidence_records": payload.evidence.len(),
            "network_observations": payload.network_observations.len(),
            "source_files_scanned": source_files_scanned,
            "source_files_analyzed": files_analyzed,
            "source_files_with_inventory": files_with_inventory,
            "source_files_without_inventory": files_without_inventory,
            "unchanged_files_skipped": unchanged_files_skipped,
            "clean_component_paths": clean_paths,
            "clean_component_paths_truncated": truncated,
            "negative_evidence": negative_evidence,
        }
    })
}

/// Builds the legacy human-readable `check` output augmented with a one-line
/// coverage summary. Preserves the exact `Rule ID: ...` lines and the
/// `No vulnerable cryptography found. Check passed.` sentinel used by
/// existing scripts and the Linux E2E fixture check.
pub fn build_check_text(
    scan_root: &str,
    payload: &CbomTelemetryPayload,
    source_files_scanned: usize,
    unchanged_files_skipped: usize,
) -> String {
    let report = build_check_report(
        scan_root,
        payload,
        source_files_scanned,
        unchanged_files_skipped,
    );
    let coverage = &report["coverage"];
    let mut lines: Vec<String> = payload
        .findings
        .iter()
        .map(|f| {
            format!(
                "Rule ID: {}, Title: {}, Severity: {}, Asset Ref: {}",
                f.policy_rule_id,
                f.title,
                severity_title(f.severity),
                f.asset_ref
            )
        })
        .collect();
    lines.push(format!(
        "Coverage: {} source file(s) analyzed ({} unchanged skipped, {} without crypto inventory); {} component(s) across {} language(s); {} finding(s) in {} component(s); {} component(s) without findings; {} test-only algorithm(s).",
        coverage["source_files_analyzed"],
        coverage["unchanged_files_skipped"],
        coverage["source_files_without_inventory"],
        coverage["components_total"],
        coverage["languages"].as_object().map(|m| m.len()).unwrap_or(0),
        report["findings_total"],
        coverage["components_with_findings"],
        coverage["components_without_findings"],
        coverage["algorithms_test_only"],
    ));
    if payload.findings.is_empty() {
        lines.push("No vulnerable cryptography found. Check passed.".to_string());
    }
    lines.join("\n")
}

/// Minimum finding severity (1..=5) required to fail for a `--fail-on` value.
/// `"any"` maps to 0 (any finding fails); unknown values fall back to any.
pub fn fail_threshold(fail_on: &str) -> i32 {
    match fail_on.trim().to_ascii_lowercase().as_str() {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// True when at least one finding meets or exceeds the requested threshold.
pub fn exceeds_fail_threshold(payload: &CbomTelemetryPayload, fail_on: &str) -> bool {
    let threshold = fail_threshold(fail_on);
    payload.findings.iter().any(|f| f.severity >= threshold)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{CbomComponent, CryptoAlgorithm, CryptoFinding, Evidence};

    fn algorithm(name: &str, status: &str, qv: bool) -> CryptoAlgorithm {
        CryptoAlgorithm {
            name: name.to_string(),
            family: "test".to_string(),
            role: 0,
            status: status.to_string(),
            key_bits: 0,
            curve: String::new(),
            implementation_library: String::new(),
            source_file: String::new(),
            source_line: 0,
            source_column: 0,
            symbol: String::new(),
            confidence: 0.9,
            quantum_vulnerable: qv,
            context_snippet: String::new(),
        }
    }

    fn component(
        bom_ref: &str,
        path: &str,
        lang: &str,
        kind: &str,
        algs: Vec<CryptoAlgorithm>,
    ) -> CbomComponent {
        CbomComponent {
            bom_ref: bom_ref.to_string(),
            name: path.rsplit('/').next().unwrap_or(path).to_string(),
            version: String::new(),
            component_type: kind.to_string(),
            purl: String::new(),
            file_path: path.to_string(),
            language: lang.to_string(),
            algorithms: algs,
            dependencies: Vec::new(),
            reachable: true,
        }
    }

    fn payload() -> CbomTelemetryPayload {
        CbomTelemetryPayload {
            telemetry_id: "tel-1".to_string(),
            host_uuid: "host-1".to_string(),
            scan_started_unix: 1,
            scan_finished_unix: 2,
            components: vec![
                component(
                    "file:src/sign.go",
                    "src/sign.go",
                    "go",
                    "file",
                    vec![algorithm("RSA", "detected", true)],
                ),
                component(
                    "file:web/app.tsx",
                    "web/app.tsx",
                    "javascript",
                    "file",
                    vec![algorithm("WebCrypto", "detected", false)],
                ),
                component(
                    "file:src/rsa_test.go",
                    "src/rsa_test.go",
                    "go",
                    "file",
                    vec![algorithm("RSA", "test-only", true)],
                ),
                component(
                    "file:etc/nginx.conf",
                    "etc/nginx.conf",
                    "config",
                    "config",
                    vec![algorithm("X25519MLKEM768", "negotiate", false)],
                ),
            ],
            findings: vec![CryptoFinding {
                finding_id: "f-1".to_string(),
                severity: 4,
                title: "Classical public-key cryptography is quantum-vulnerable".to_string(),
                description: "desc".to_string(),
                asset_ref: "file:src/sign.go".to_string(),
                algorithm: "RSA".to_string(),
                policy_rule_id: "JANUS-PQC-001".to_string(),
                evidence_ids: Vec::new(),
                migration_profile: "nist-pqc-2026.1".to_string(),
            }],
            network_observations: Vec::new(),
            evidence: vec![Evidence {
                evidence_id: "ev-1".to_string(),
                source_type: "source".to_string(),
                source_tool: "janus-source-scanner".to_string(),
                target: "src/sign.go".to_string(),
                collection_time_unix: 2,
                raw_artifact_sha256: String::new(),
                confidence: 0.9,
                sensitivity_class: "metadata-only".to_string(),
            }],
            cyclone_dx_json: "{}".to_string(),
        }
    }

    #[test]
    fn json_report_includes_findings_and_negative_evidence_coverage() {
        let report = build_check_report("./repo", &payload(), 14, 7);
        assert_eq!(report["schema"], CHECK_REPORT_SCHEMA);
        assert_eq!(report["scan_root"], "./repo");
        assert_eq!(report["findings_total"], 1);
        assert_eq!(report["findings_by_severity"]["high"], 1);
        assert_eq!(report["findings_by_rule"]["JANUS-PQC-001"], 1);
        assert_eq!(report["findings"][0]["severity_name"], "high");
        assert_eq!(report["findings"][0]["asset_ref"], "file:src/sign.go");

        let coverage = &report["coverage"];
        assert_eq!(coverage["components_total"], 4);
        assert_eq!(coverage["components_with_findings"], 1);
        assert_eq!(coverage["components_without_findings"], 3);
        assert_eq!(coverage["components_test_only"], 1);
        assert_eq!(coverage["algorithms_total"], 4);
        assert_eq!(coverage["algorithms_test_only"], 1);
        assert_eq!(coverage["algorithms_quantum_vulnerable"], 2);
        assert_eq!(coverage["languages"]["go"], 2);
        assert_eq!(coverage["component_types"]["file"], 3);
        assert_eq!(coverage["component_types"]["config"], 1);
        assert_eq!(coverage["evidence_records"], 1);
        assert_eq!(coverage["source_files_scanned"], 14);
        assert_eq!(coverage["source_files_analyzed"], 7);
        assert_eq!(coverage["source_files_with_inventory"], 4);
        assert_eq!(coverage["source_files_without_inventory"], 3);
        assert_eq!(coverage["unchanged_files_skipped"], 7);
        assert_eq!(coverage["negative_evidence"], true);
        assert_eq!(coverage["clean_component_paths_truncated"], false);
        let clean: Vec<&str> = coverage["clean_component_paths"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(
            clean,
            vec!["web/app.tsx", "src/rsa_test.go", "etc/nginx.conf"]
        );
    }

    #[test]
    fn clean_scan_reports_negative_evidence_flag_false_when_no_clean_components() {
        let mut p = payload();
        p.components = vec![payload().components[0].clone()];
        let report = build_check_report(".", &p, 1, 0);
        assert_eq!(report["coverage"]["components_without_findings"], 0);
        assert_eq!(report["coverage"]["source_files_without_inventory"], 0);
        assert_eq!(report["coverage"]["negative_evidence"], false);

        let mut empty = payload();
        empty.components.clear();
        empty.findings.clear();
        let empty_report = build_check_report(".", &empty, 0, 0);
        assert_eq!(empty_report["findings_total"], 0);
        assert_eq!(empty_report["coverage"]["components_total"], 0);
        assert_eq!(empty_report["coverage"]["negative_evidence"], false);
    }

    #[test]
    fn clean_component_sample_is_capped_and_marked_truncated() {
        let mut p = payload();
        p.findings.clear();
        p.components.clear();
        for i in 0..(CLEAN_COMPONENT_SAMPLE_LIMIT + 5) {
            p.components.push(component(
                &format!("file:src/f{i}.go"),
                &format!("src/f{i}.go"),
                "go",
                "file",
                vec![],
            ));
        }
        let report = build_check_report(".", &p, 105, 0);
        assert_eq!(
            report["coverage"]["components_without_findings"],
            (CLEAN_COMPONENT_SAMPLE_LIMIT + 5) as u64
        );
        assert_eq!(
            report["coverage"]["clean_component_paths"]
                .as_array()
                .unwrap()
                .len(),
            CLEAN_COMPONENT_SAMPLE_LIMIT
        );
        assert_eq!(report["coverage"]["clean_component_paths_truncated"], true);
    }

    #[test]
    fn text_output_preserves_legacy_lines_and_adds_coverage() {
        let text = build_check_text("./repo", &payload(), 14, 2);
        assert!(text.contains("Rule ID: JANUS-PQC-001, Title: Classical public-key cryptography is quantum-vulnerable, Severity: High, Asset Ref: file:src/sign.go"));
        assert!(text.contains("Coverage: 12 source file(s) analyzed (2 unchanged skipped, 8 without crypto inventory); 4 component(s) across 3 language(s); 1 finding(s) in 1 component(s); 3 component(s) without findings; 1 test-only algorithm(s)."));
        assert!(!text.contains("Check passed."));

        let mut clean = payload();
        clean.findings.clear();
        let clean_text = build_check_text("./repo", &clean, 10, 0);
        assert!(clean_text.contains("No vulnerable cryptography found. Check passed."));
        assert!(!clean_text.contains("Rule ID:"));
        assert!(clean_text.contains("Coverage: 10 source file(s) analyzed (0 unchanged skipped, 6 without crypto inventory); 4 component(s) across 3 language(s); 0 finding(s) in 0 component(s); 4 component(s) without findings;"));
    }

    #[test]
    fn fail_threshold_maps_severities() {
        assert_eq!(fail_threshold("any"), 0);
        assert_eq!(fail_threshold("critical"), 5);
        assert_eq!(fail_threshold("high"), 4);
        assert_eq!(fail_threshold("medium"), 3);
        assert_eq!(fail_threshold("low"), 2);
        assert_eq!(fail_threshold("info"), 1);
        assert_eq!(fail_threshold("unknown"), 0);
        assert_eq!(fail_threshold(" HIGH "), 4);

        // payload has one High (4) finding.
        assert!(exceeds_fail_threshold(&payload(), "any"));
        assert!(exceeds_fail_threshold(&payload(), "high"));
        assert!(!exceeds_fail_threshold(&payload(), "critical"));
        let mut critical = payload();
        critical.findings[0].severity = 5;
        assert!(exceeds_fail_threshold(&critical, "critical"));
    }
}
