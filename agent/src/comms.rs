use crate::{
    config::{AgentConfig, PluginCommandConfig},
    mutation::MutationEngine,
    proto::{
        janus_telemetry_client::JanusTelemetryClient, AgentRegistration, MigrationStatusReport,
    },
    storage::OfflineStore,
};
use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use tokio_stream::iter;

pub struct SyncSummary {
    pub registered: bool,
    pub uploaded: usize,
    pub commands: usize,
    pub scan_requested: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemoteScanConfig {
    #[serde(default)]
    pub configured: bool,
    #[serde(default)]
    pub version: i64,
    #[serde(default)]
    pub scan_roots: Vec<String>,
    #[serde(default)]
    pub exclude_dirs: Vec<String>,
    #[serde(default)]
    pub include_extensions: Vec<String>,
    pub scan_interval_seconds: Option<u64>,
    pub max_file_bytes: Option<u64>,
    pub max_binary_bytes: Option<u64>,
    #[serde(default)]
    pub network_targets: Vec<String>,
    pub enable_binary_analysis: Option<bool>,
    pub enable_runtime_discovery: Option<bool>,
    pub enable_process_memory_scraping: Option<bool>,
    pub enable_plugin_discovery: Option<bool>,
    pub enable_active_tls_probing: Option<bool>,
    #[serde(default)]
    pub policy_version: String,
    #[serde(default)]
    pub denied_algorithms: Vec<String>,
    #[serde(default)]
    pub quarantined: bool,
    #[serde(default)]
    pub quarantine_reason: String,
    #[serde(default)]
    pub traffic_policy_version: String,
    #[serde(default)]
    pub traffic_blocks: Vec<crate::firewall::TrafficBlockRule>,
    #[serde(default)]
    pub plugin_registry_version: String,
    #[serde(default)]
    pub plugins: Vec<RemotePluginManifest>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RemotePluginManifest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub manifest_toml: String,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub signature: String,
}

/// A scan-control command as returned by GET /api/agent/scan-command.
/// Mirrors the subset of the server MigrationCommand JSON the agent needs.
#[derive(Debug, Clone, Deserialize)]
pub struct ControlCommand {
    #[serde(default)]
    pub command_id: String,
    #[serde(default)]
    pub target_service: String,
    #[serde(default)]
    pub migration_profile: String,
    #[serde(default)]
    pub config_path: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ControlAction {
    None,
    ScanNow,
    UpdateNow,
    RollbackUpdate,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ControlOutcome {
    pub success: bool,
    pub output: String,
    pub action: ControlAction,
}

/// Apply a scan-control verb to the cooperative scan state. Returns None when
/// the command is not addressed to the agent control plane (e.g. a real
/// migration command delivered on the gRPC stream). Unknown agent verbs are
/// acknowledged as failures so they do not remain queued forever.
pub fn apply_control_command(command: &ControlCommand) -> Option<ControlOutcome> {
    if command.target_service != "janus-agent" {
        return None;
    }
    let outcome = match command.migration_profile.as_str() {
        "scan-now" => {
            crate::discovery::status::clear_cancel();
            crate::discovery::status::request_scan();
            ControlOutcome {
                success: true,
                output: "Scan command accepted; collection is starting".to_string(),
                action: ControlAction::ScanNow,
            }
        }
        "scan-target" => {
            let path = command.config_path.trim();
            if path.is_empty() {
                ControlOutcome {
                    success: false,
                    output: "scan-target requires a non-empty path".to_string(),
                    action: ControlAction::None,
                }
            } else {
                crate::discovery::status::clear_cancel();
                crate::discovery::status::set_scan_root_override(path.to_string());
                crate::discovery::status::request_scan();
                ControlOutcome {
                    success: true,
                    output: format!("Targeted scan accepted; restricting roots to {path}"),
                    action: ControlAction::ScanNow,
                }
            }
        }
        "scan-pause" => {
            crate::discovery::status::set_paused(true);
            ControlOutcome {
                success: true,
                output: "Scan paused".to_string(),
                action: ControlAction::None,
            }
        }
        "scan-resume" => {
            crate::discovery::status::set_paused(false);
            ControlOutcome {
                success: true,
                output: "Scan resumed".to_string(),
                action: ControlAction::None,
            }
        }
        "scan-cancel" => {
            crate::discovery::status::request_cancel();
            ControlOutcome {
                success: true,
                output: "Scan cancellation requested".to_string(),
                action: ControlAction::None,
            }
        }
        "upgrade" => {
            crate::discovery::status::request_update();
            ControlOutcome {
                success: true,
                output: "Update check requested; the agent will verify the signed update manifest and rollout policy".to_string(),
                action: ControlAction::UpdateNow,
            }
        }
        "rollback-upgrade" => {
            crate::discovery::status::request_rollback();
            ControlOutcome {
                success: true,
                output: "Rollback requested; the agent will restore the previous binary and hold the rolled-back version".to_string(),
                action: ControlAction::RollbackUpdate,
            }
        }
        other => ControlOutcome {
            success: false,
            output: format!("unsupported scan-control verb: {other}"),
            action: ControlAction::None,
        },
    };
    Some(outcome)
}

pub const MAX_CONTAINMENT_PATTERNS: usize = 64;
pub const MAX_CONTAINMENT_PATTERN_LEN: usize = 128;
pub const MAX_POLICY_VERSION_LEN: usize = 128;

/// Validate and normalize a containment deny list: trim entries, drop empties,
/// dedupe case-insensitively, bound count/length and reject control characters.
pub fn normalize_denied_algorithms(
    patterns: &[String],
) -> std::result::Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in patterns {
        let pattern = raw.trim();
        if pattern.is_empty() {
            continue;
        }
        if pattern.chars().count() > MAX_CONTAINMENT_PATTERN_LEN {
            return Err(format!(
                "containment pattern exceeds {MAX_CONTAINMENT_PATTERN_LEN} characters"
            ));
        }
        if pattern.chars().any(|c| c.is_control()) {
            return Err("containment pattern contains a control character".to_string());
        }
        if seen.insert(pattern.to_ascii_uppercase()) {
            out.push(pattern.to_string());
        }
    }
    if out.len() > MAX_CONTAINMENT_PATTERNS {
        return Err(format!(
            "containment policy has more than {MAX_CONTAINMENT_PATTERNS} patterns"
        ));
    }
    Ok(out)
}

/// Apply the server-pushed containment policy to `candidate`. A response with
/// an empty `policy_version` is treated as not-authoritative (backward
/// compatible) and leaves the candidate unchanged. Validation happens before
/// mutation so an invalid policy never clears an active deny list.
pub fn apply_remote_containment(
    candidate: &mut AgentConfig,
    remote: &RemoteScanConfig,
) -> std::result::Result<(), String> {
    let version = remote.policy_version.trim();
    if version.is_empty() {
        return Ok(());
    }
    if version.chars().count() > MAX_POLICY_VERSION_LEN {
        return Err(format!(
            "containment policy version exceeds {MAX_POLICY_VERSION_LEN} characters"
        ));
    }
    if version.chars().any(|c| c.is_control()) {
        return Err("containment policy version contains a control character".to_string());
    }
    let patterns = normalize_denied_algorithms(&remote.denied_algorithms)?;
    candidate.denied_algorithms = patterns;
    candidate.containment_policy_version = version.to_string();
    Ok(())
}

pub const MAX_QUARANTINE_REASON_LEN: usize = 512;

/// Apply the server-pushed runtime quarantine (local containment) state.
/// Quarantine is authoritative when the server responds; reasons are trimmed
/// and validated so malformed states do not replace the active state.
pub fn apply_remote_quarantine(
    candidate: &mut AgentConfig,
    remote: &RemoteScanConfig,
) -> std::result::Result<(), String> {
    let reason = remote.quarantine_reason.trim();
    if remote.quarantined {
        if reason.chars().count() > MAX_QUARANTINE_REASON_LEN {
            return Err(format!(
                "quarantine reason exceeds {MAX_QUARANTINE_REASON_LEN} characters"
            ));
        }
        if reason.chars().any(|c| c.is_control()) {
            return Err("quarantine reason contains a control character".to_string());
        }
    }
    candidate.quarantined = remote.quarantined;
    candidate.quarantine_reason = if remote.quarantined {
        reason.to_string()
    } else {
        String::new()
    };
    Ok(())
}

/// Apply the server-pushed crisis traffic-blocking policy. An empty policy
/// version is treated as not-authoritative (backward compatible) and leaves
/// the candidate unchanged. Rules are validated and normalized before mutation
/// so invalid updates preserve the previously active firewall policy.
pub fn apply_remote_traffic_blocks(
    candidate: &mut AgentConfig,
    remote: &RemoteScanConfig,
) -> std::result::Result<(), String> {
    let version = remote.traffic_policy_version.trim();
    if version.is_empty() {
        return Ok(());
    }
    if version.chars().count() > crate::firewall::MAX_TRAFFIC_POLICY_VERSION_LEN {
        return Err(format!(
            "traffic policy version exceeds {} characters",
            crate::firewall::MAX_TRAFFIC_POLICY_VERSION_LEN
        ));
    }
    if version.chars().any(|c| c.is_control())
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
    {
        return Err("traffic policy version is invalid".to_string());
    }
    let blocks = crate::firewall::normalize_traffic_blocks(&remote.traffic_blocks)?;
    if version == crate::firewall::TRAFFIC_POLICY_NONE && !blocks.is_empty() {
        return Err("traffic policy version none cannot carry rules".to_string());
    }
    candidate.traffic_policy_version = version.to_string();
    candidate.traffic_blocks = blocks;
    Ok(())
}

pub const MAX_REMOTE_PLUGINS: usize = 64;

/// Apply signed remote plugin manifests from the server config response.
///
/// Empty `plugin_registry_version` means local `plugin_commands` are
/// authoritative; if remote plugins were previously applied they are reverted
/// to `local_plugins`. A non-empty version requires every manifest to match its
/// SHA-256, pass HMAC-SHA256 verification with the agent command signing key,
/// parse as a valid `PluginCommandConfig` TOML document, and match the advertised
/// name and resource bounds. Validation happens before mutation so an invalid
/// update preserves the previously applied plugin set.
pub fn apply_remote_plugins(
    candidate: &mut AgentConfig,
    local_plugins: &[PluginCommandConfig],
    remote: &RemoteScanConfig,
) -> std::result::Result<(), String> {
    let version = remote.plugin_registry_version.trim();
    if version.is_empty() {
        if !candidate.plugin_registry_version.is_empty() {
            candidate.plugin_commands = local_plugins.to_vec();
            candidate.plugin_registry_version.clear();
        }
        return Ok(());
    }
    if version.chars().count() > 128 || version.chars().any(|c| c.is_control()) {
        return Err("plugin registry version is invalid".to_string());
    }
    if candidate.plugin_registry_version == version {
        return Ok(());
    }
    if remote.plugins.len() > MAX_REMOTE_PLUGINS {
        return Err(format!(
            "remote plugin registry exceeds {MAX_REMOTE_PLUGINS} entries"
        ));
    }
    if candidate.command_signing_key.trim().is_empty() {
        return Err("agent has no command signing key to verify remote plugins".to_string());
    }
    let mut parsed_plugins = Vec::with_capacity(remote.plugins.len());
    let mut seen_names = HashSet::new();
    for plugin in &remote.plugins {
        let name = plugin.name.trim();
        if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
            return Err("remote plugin name is invalid".to_string());
        }
        if !seen_names.insert(name.to_string()) {
            return Err(format!("duplicate remote plugin name {name}"));
        }
        let plugin_version = plugin.version.trim();
        if plugin_version.is_empty()
            || plugin_version.chars().count() > 32
            || plugin_version.chars().any(|c| c.is_control())
        {
            return Err(format!("remote plugin {name} version is invalid"));
        }
        if plugin.manifest_toml.trim().is_empty() {
            return Err(format!("remote plugin {name} manifest is empty"));
        }
        let digest = Sha256::digest(plugin.manifest_toml.as_bytes());
        if format!("{digest:x}") != plugin.sha256.trim().to_ascii_lowercase() {
            return Err(format!("remote plugin {name} manifest checksum mismatch"));
        }
        if !crate::command_sig::verify_blob_hmac(
            candidate.command_signing_key.as_bytes(),
            plugin.manifest_toml.as_bytes(),
            &plugin.signature,
        ) {
            return Err(format!(
                "remote plugin {name} manifest signature verification failed"
            ));
        }
        let parsed: PluginCommandConfig = toml::from_str(&plugin.manifest_toml)
            .map_err(|err| format!("remote plugin {name} manifest parse failed: {err}"))?;
        if parsed.name.trim().is_empty() || parsed.name != name {
            return Err(format!("remote plugin {name} manifest name mismatch"));
        }
        if parsed.command.trim().is_empty() {
            return Err(format!("remote plugin {name} manifest command is empty"));
        }
        if parsed.timeout_seconds == 0
            || parsed.timeout_seconds > 3600
            || parsed.max_memory_mb < 64
            || parsed.max_memory_mb > 65536
            || parsed.max_cpu_percent < 1
            || parsed.max_cpu_percent > 100
        {
            return Err(format!("remote plugin {name} manifest limits out of range"));
        }
        parsed_plugins.push(parsed);
    }
    if parsed_plugins.is_empty() {
        return Err("remote plugin registry has no manifests".to_string());
    }
    candidate.plugin_commands = parsed_plugins;
    candidate.plugin_registry_version = version.to_string();
    Ok(())
}

/// Validate and apply a remote scan configuration to `candidate` (normally a
/// clone of the local startup config). Returns a human-readable error on
/// invalid values so the agent can report the failure through config-ack
/// instead of silently ignoring fields.
pub fn apply_remote_scan_config(
    candidate: &mut AgentConfig,
    remote: &RemoteScanConfig,
) -> std::result::Result<(), String> {
    use crate::config::{
        MAX_SCAN_BYTES, MAX_SCAN_INTERVAL_SECONDS, MIN_SCAN_BYTES, MIN_SCAN_INTERVAL_SECONDS,
    };
    if remote.scan_roots.is_empty() || remote.scan_roots.iter().any(|root| root.trim().is_empty()) {
        return Err("scan_roots must contain at least one non-empty path".to_string());
    }
    if let Some(value) = remote.scan_interval_seconds {
        if !(MIN_SCAN_INTERVAL_SECONDS..=MAX_SCAN_INTERVAL_SECONDS).contains(&value) {
            return Err(format!(
                "scan_interval_seconds {value} outside allowed range {MIN_SCAN_INTERVAL_SECONDS}..={MAX_SCAN_INTERVAL_SECONDS}"
            ));
        }
    }
    if let Some(value) = remote.max_file_bytes {
        if !(MIN_SCAN_BYTES..=MAX_SCAN_BYTES).contains(&value) {
            return Err(format!(
                "max_file_bytes {value} outside allowed range {MIN_SCAN_BYTES}..={MAX_SCAN_BYTES}"
            ));
        }
    }
    if let Some(value) = remote.max_binary_bytes {
        if !(MIN_SCAN_BYTES..=MAX_SCAN_BYTES).contains(&value) {
            return Err(format!(
                "max_binary_bytes {value} outside allowed range {MIN_SCAN_BYTES}..={MAX_SCAN_BYTES}"
            ));
        }
    }
    candidate.scan_roots = remote.scan_roots.clone();
    candidate.exclude_dirs = remote.exclude_dirs.clone();
    candidate.include_extensions = remote.include_extensions.clone();
    if let Some(value) = remote.scan_interval_seconds {
        candidate.scan_interval_seconds = value;
    }
    if let Some(value) = remote.max_file_bytes {
        candidate.max_file_bytes = value;
    }
    if let Some(value) = remote.max_binary_bytes {
        candidate.max_binary_bytes = value;
    }
    candidate.network_targets = remote.network_targets.clone();
    if let Some(value) = remote.enable_binary_analysis {
        candidate.enable_binary_analysis = value;
    }
    if let Some(value) = remote.enable_runtime_discovery {
        candidate.enable_runtime_discovery = value;
    }
    let memory = remote
        .enable_process_memory_scraping
        .unwrap_or(candidate.enable_process_memory_scraping);
    candidate.enable_process_memory_scraping = memory && candidate.enable_runtime_discovery;
    if let Some(value) = remote.enable_plugin_discovery {
        candidate.enable_plugin_discovery = value;
    }
    if let Some(value) = remote.enable_active_tls_probing {
        candidate.enable_active_tls_probing = value;
    }
    Ok(())
}

pub(crate) fn agent_token(host_uuid: &str, key: &str) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes())?;
    mac.update(host_uuid.as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

// per_agent_token mirrors the server's agentauth.Token: hex HMAC-SHA256 over
// agentID\nmethod\npath\nts with the per-agent key (WP-029 P1).
fn per_agent_token(
    agent_id: &str,
    agent_key_hex: &str,
    method: &str,
    path: &str,
    ts: i64,
) -> Result<String> {
    let key = hex::decode(agent_key_hex.trim()).context("decode agent_key")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&key)?;
    mac.update(format!("{agent_id}\n{method}\n{path}\n{ts}").as_bytes());
    Ok(hex::encode(mac.finalize().into_bytes()))
}

// with_per_agent_auth attaches the X-Janus-Agent-{Id,Ts,Auth} headers when a per-agent
// identity is configured; otherwise the request is returned unchanged (legacy shared mode).
pub(crate) fn with_per_agent_auth(
    req: reqwest::RequestBuilder,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    method: &str,
    path: &str,
) -> reqwest::RequestBuilder {
    if let (Some(id), Some(key)) = (agent_id, agent_key) {
        if !id.is_empty() && !key.is_empty() {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if let Ok(tok) = per_agent_token(id, key, method, path, ts) {
                return req
                    .header("X-Janus-Agent-Id", id)
                    .header("X-Janus-Agent-Ts", ts.to_string())
                    .header("X-Janus-Agent-Auth", tok);
            }
        }
    }
    req
}

// with_grpc_agent_auth attaches janus-agent-{id,ts,auth} metadata to a tonic request when
// a per-agent identity is configured (WP-029 P1). The token binds to the fixed GRPC
// method/path the server's PerAgent*Interceptor expects (agentauth.GRPCMethod/GRPCPath).
// In legacy shared mode the request is returned unchanged.
fn with_grpc_agent_auth<T>(
    mut req: tonic::Request<T>,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
) -> tonic::Request<T> {
    if let (Some(id), Some(key)) = (agent_id, agent_key) {
        if !id.is_empty() && !key.is_empty() {
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            if let Ok(tok) = per_agent_token(id, key, "GRPC", "janus.telemetry", ts) {
                if let (Ok(idv), Ok(tsv), Ok(tokv)) =
                    (id.parse(), ts.to_string().parse(), tok.parse())
                {
                    let md = req.metadata_mut();
                    md.insert("janus-agent-id", idv);
                    md.insert("janus-agent-ts", tsv);
                    md.insert("janus-agent-auth", tokv);
                }
            }
        }
    }
    req
}

// http_client builds a reqwest client that trusts the bundled Root CA (in addition to the
// system trust store) when tls_ca_cert is configured, so the agent can reach a controller
// served with a private PQC/ECDSA PKI over one-way TLS (WP-029 P2). Falls back to a default
// client if the CA file is missing/unreadable/unparseable — plain-HTTP and publicly-trusted
// deployments keep working unchanged.
pub(crate) fn http_client(ca_cert: Option<&str>) -> reqwest::Client {
    if let Some(path) = ca_cert {
        if let Ok(pem) = std::fs::read(path) {
            if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
                if let Ok(client) = reqwest::Client::builder()
                    .add_root_certificate(cert)
                    .build()
                {
                    return client;
                }
            }
        }
    }
    reqwest::Client::new()
}

#[derive(Debug, Deserialize)]
pub struct EnrollmentResult {
    pub agent_id: String,
    pub agent_key: String,
    #[serde(default)]
    pub host_uuid: String,
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub key_mode: String,
}

/// Exchange a one-time enrollment token for a unique per-agent identity plus
/// derived key. Called once at startup when agent_id/agent_key are absent.
pub async fn enroll_agent(
    addr: &str,
    token: &str,
    host_uuid: &str,
    label: &str,
    ca_cert: Option<&str>,
) -> Result<EnrollmentResult> {
    let body = serde_json::json!({
        "enrollment_token": token,
        "host_uuid": host_uuid,
        "label": label,
    });
    let response = http_client(ca_cert)
        .post(format!("{}/api/agent/enroll", addr.trim_end_matches('/')))
        .json(&body)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await?;
    if !response.status().is_success() {
        let status = response.status();
        let detail = response.text().await.unwrap_or_default();
        anyhow::bail!(
            "agent enrollment rejected (HTTP {status}): {}",
            detail.trim()
        );
    }
    let result: EnrollmentResult = response.json().await?;
    if result.agent_id.trim().is_empty() || result.agent_key.trim().is_empty() {
        anyhow::bail!("agent enrollment response did not include agent credentials");
    }
    Ok(result)
}

pub async fn fetch_agent_config(
    addr: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
) -> Result<RemoteScanConfig> {
    let req = http_client(ca_cert)
        .get(format!("{}/api/agent/config", addr.trim_end_matches('/')))
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", agent_token(host_uuid, key)?)
        .timeout(std::time::Duration::from_secs(3));
    let req = with_per_agent_auth(req, agent_id, agent_key, "GET", "/api/agent/config");
    Ok(req.send().await?.error_for_status()?.json().await?)
}

pub async fn poll_agent_commands(
    addr: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
) -> Result<Vec<ControlCommand>> {
    let req = http_client(ca_cert)
        .get(format!(
            "{}/api/agent/scan-command",
            addr.trim_end_matches('/')
        ))
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", agent_token(host_uuid, key)?)
        .timeout(std::time::Duration::from_secs(3));
    let req = with_per_agent_auth(req, agent_id, agent_key, "GET", "/api/agent/scan-command");
    let response = req.send().await?;
    if response.status() == reqwest::StatusCode::NO_CONTENT {
        return Ok(Vec::new());
    }
    let response = response.error_for_status()?;
    Ok(response.json::<Vec<ControlCommand>>().await?)
}

#[allow(clippy::too_many_arguments)]
pub async fn ack_agent_command(
    addr: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
    command_id: &str,
    success: bool,
    output: &str,
) -> Result<()> {
    let body = serde_json::json!({
        "command_id": command_id,
        "success": success,
        "output": output,
    });
    let req = http_client(ca_cert)
        .post(format!(
            "{}/api/agent/command-ack",
            addr.trim_end_matches('/')
        ))
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", agent_token(host_uuid, key)?)
        .json(&body)
        .timeout(std::time::Duration::from_secs(3));
    let req = with_per_agent_auth(req, agent_id, agent_key, "POST", "/api/agent/command-ack");
    req.send().await?.error_for_status()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn ack_agent_config(
    addr: &str,
    host_uuid: &str,
    key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
    version: i64,
    ack_error: Option<&str>,
) -> Result<()> {
    let body = serde_json::json!({
        "version": version,
        "error": ack_error.unwrap_or(""),
    });
    let req = http_client(ca_cert)
        .post(format!(
            "{}/api/agent/config-ack",
            addr.trim_end_matches('/')
        ))
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", agent_token(host_uuid, key)?)
        .json(&body)
        .timeout(std::time::Duration::from_secs(3));
    let req = with_per_agent_auth(req, agent_id, agent_key, "POST", "/api/agent/config-ack");
    req.send().await?.error_for_status()?;
    Ok(())
}

/// Background control loop: polls the controller for scan-control verbs every
/// few seconds (well inside one heartbeat) and acknowledges each one over HTTP.
/// Running independently of the scan thread lets pause/cancel interrupt an
/// in-progress scan through the cooperative checkpoint flags.
pub async fn start_control_loop(
    http_endpoint: String,
    host_uuid: String,
    signing_key: String,
    agent_id: Option<String>,
    agent_key: Option<String>,
    ca_cert: Option<String>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let poll_interval_secs = std::env::var("JANUS_CONTROL_POLL_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.clamp(1, 60))
            .unwrap_or(3);
        loop {
            if shutdown_rx.has_changed().unwrap_or(false) && *shutdown_rx.borrow() {
                break;
            }
            match poll_agent_commands(
                &http_endpoint,
                &host_uuid,
                &signing_key,
                agent_id.as_deref(),
                agent_key.as_deref(),
                ca_cert.as_deref(),
            )
            .await
            {
                Ok(commands) => {
                    for command in commands {
                        let outcome = apply_control_command(&command);
                        if let Some(outcome) = outcome {
                            crate::logging::info(format!(
                                "scan-control command {} verb={} success={}",
                                command.command_id, command.migration_profile, outcome.success
                            ));
                            if !command.command_id.is_empty() {
                                if let Err(err) = ack_agent_command(
                                    &http_endpoint,
                                    &host_uuid,
                                    &signing_key,
                                    agent_id.as_deref(),
                                    agent_key.as_deref(),
                                    ca_cert.as_deref(),
                                    &command.command_id,
                                    outcome.success,
                                    &outcome.output,
                                )
                                .await
                                {
                                    crate::logging::warn(format!(
                                        "command ack failed for {}: {err}",
                                        command.command_id
                                    ));
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    crate::logging::debug(format!("control poll deferred: {err}"));
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(std::time::Duration::from_secs(poll_interval_secs)) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

pub async fn sync_once(
    cfg: &AgentConfig,
    db: &OfflineStore,
    reg: &AgentRegistration,
    active: &MutationEngine,
) -> Result<SyncSummary> {
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

    let mut endpoint = Channel::from_shared(cfg.controller_endpoint.clone())
        .with_context(|| format!("invalid controller endpoint: {}", cfg.controller_endpoint))?;

    if let Some(ref ca_path) = cfg.tls_ca_cert {
        let ca_pem =
            std::fs::read(ca_path).with_context(|| format!("read ca cert: {}", ca_path))?;
        let ca_cert = Certificate::from_pem(ca_pem);
        let mut tls_config = ClientTlsConfig::new().ca_certificate(ca_cert);

        if let (Some(ref client_cert_path), Some(ref client_key_path)) =
            (&cfg.tls_client_cert, &cfg.tls_client_key)
        {
            let cert_pem = std::fs::read(client_cert_path)
                .with_context(|| format!("read client cert: {}", client_cert_path))?;
            let key_pem = std::fs::read(client_key_path)
                .with_context(|| format!("read client key: {}", client_key_path))?;
            let identity = Identity::from_pem(cert_pem, key_pem);
            tls_config = tls_config.identity(identity);
        }

        endpoint = endpoint
            .tls_config(tls_config)
            .with_context(|| "failed to configure tls config for gRPC channel")?;
    }

    let channel = endpoint
        .connect()
        .await
        .with_context(|| format!("connect {}", cfg.controller_endpoint))?;

    let mut client = JanusTelemetryClient::new(channel);

    let aid = cfg.agent_id.as_deref();
    let akey = cfg.agent_key.as_deref();

    let ack = client
        .register_agent(with_grpc_agent_auth(
            tonic::Request::new(reg.clone()),
            aid,
            akey,
        ))
        .await
        .context("register agent")?
        .into_inner();
    if !ack.accepted {
        anyhow::bail!("controller rejected registration: {}", ack.message);
    }

    let payloads = db.pending_payloads(256).context("load pending telemetry")?;
    let payload_ids: Vec<String> = payloads.iter().map(|p| p.telemetry_id.clone()).collect();
    let response = client
        .stream_telemetry(with_grpc_agent_auth(
            tonic::Request::new(iter(payloads)),
            aid,
            akey,
        ))
        .await
        .context("stream telemetry")?;
    let mut command_stream = response.into_inner();

    let mut reports = Vec::<MigrationStatusReport>::new();
    let mut scan_requested = false;
    while let Some(command) = command_stream.message().await.context("receive command")? {
        // UX-001 scan-control verbs are addressed to "janus-agent" and never reach
        // the HMAC-signed mutation path. Share the verb handler with the HTTP
        // control loop so pause/cancel/target/now behave identically on both paths.
        let control = ControlCommand {
            command_id: command.command_id.clone(),
            target_service: command.target_service.clone(),
            migration_profile: command.migration_profile.clone(),
            config_path: command.config_path.clone(),
        };
        if let Some(outcome) = apply_control_command(&control) {
            let success = outcome.success;
            reports.push(MigrationStatusReport {
                command_id: command.command_id,
                host_uuid: reg.host_uuid.clone(),
                state: if success {
                    crate::proto::MigrationState::Applying as i32
                } else {
                    crate::proto::MigrationState::Failed as i32
                },
                success,
                error_vector: if success {
                    String::new()
                } else {
                    outcome.output.clone()
                },
                output: outcome.output,
                validation_signatures: Vec::new(),
                observed_tls: None,
                reported_at_unix: crate::discovery::now_fn(),
            });
            if outcome.action == ControlAction::ScanNow {
                scan_requested = true;
            }
            continue;
        }
        let report = active.execute(command).await;
        reports.push(report);
    }
    // A scan-now/scan-target processed by the background HTTP loop may have set
    // the shared request flag; propagate it to the daemon loop.
    let scan_requested = scan_requested || crate::discovery::status::take_scan_request();

    if !reports.is_empty() {
        client
            .report_migration_status(with_grpc_agent_auth(
                tonic::Request::new(iter(reports.clone())),
                aid,
                akey,
            ))
            .await
            .context("report migration status")?;
    }

    for id in &payload_ids {
        db.delete_payload(id)?;
    }
    db.audit(
        "sync",
        &format!(
            "host_uuid={} uploaded={} telemetry_ids=[{}] commands={}",
            reg.host_uuid,
            payload_ids.len(),
            payload_ids.join(","),
            reports.len()
        ),
    )?;
    // Emit the telemetry IDs so an upload can be correlated with the server-side
    // "telemetry received" log and the DB audit trail (OPS-004).
    if !payload_ids.is_empty() {
        crate::logging::info(format!(
            "telemetry uploaded: host_uuid={} count={} telemetry_ids=[{}]",
            reg.host_uuid,
            payload_ids.len(),
            payload_ids.join(",")
        ));
    }

    Ok(SyncSummary {
        registered: true,
        uploaded: payload_ids.len(),
        commands: reports.len() + usize::from(scan_requested),
        scan_requested,
    })
}

/// Adaptive heartbeat cadence: slower when idle, faster while scanning. Values
/// are clamped to [5s, 1h] idle and [1s, 60s] active.
pub fn heartbeat_interval(phase: &str, idle_secs: u64, active_secs: u64) -> std::time::Duration {
    if phase.eq_ignore_ascii_case("Idle") {
        std::time::Duration::from_secs(idle_secs.clamp(5, 3600))
    } else {
        std::time::Duration::from_secs(active_secs.clamp(1, 60))
    }
}

pub async fn start_heartbeat_loop(
    http_endpoint: String,
    host_uuid: String,
    signing_key: String,
    agent_id: Option<String>,
    agent_key: Option<String>,
    ca_cert: Option<String>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        use crate::discovery::status::SharedScanState;
        use std::sync::atomic::Ordering;
        use sysinfo::{ProcessesToUpdate, System};

        let idle_secs = std::env::var("JANUS_HEARTBEAT_IDLE_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(30);
        let active_secs = std::env::var("JANUS_HEARTBEAT_ACTIVE_SECONDS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(1);
        let mut sys = System::new_all();
        let pid_opt = sysinfo::get_current_pid().ok();

        loop {
            // Check for shutdown signal (--once mode completes)
            if shutdown_rx.has_changed().unwrap_or(false) && *shutdown_rx.borrow() {
                break;
            }
            let mut cpu_usage = 0.0;
            let mut mem_usage = 0.0;

            if let Some(pid) = pid_opt {
                sys.refresh_processes(ProcessesToUpdate::Some(&[pid]), true);
                if let Some(proc) = sys.process(pid) {
                    cpu_usage = proc.cpu_usage() as f64;
                    mem_usage = (proc.memory() as f64) / (1024.0 * 1024.0);
                }
            }

            let state = SharedScanState::global();
            let phase = state
                .current_phase
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let path = state
                .current_path
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let progress = state.scan_progress.load(Ordering::SeqCst);
            let total_files = state.total_files_scanned.load(Ordering::SeqCst);

            let body = serde_json::json!({
                "host_uuid": host_uuid,
                "scan_progress": progress,
                "current_scan_path": path,
                "cpu_usage": cpu_usage,
                "mem_usage": mem_usage,
                "status": phase,
                "total_files_scanned": total_files,
                "files_skipped": state.files_skipped.load(Ordering::SeqCst),
                "metrics_present": true
            });

            if let Ok(payload) = serde_json::to_string(&body) {
                if let Err(error) = post_heartbeat(
                    &http_endpoint,
                    &host_uuid,
                    &payload,
                    &signing_key,
                    agent_id.as_deref(),
                    agent_key.as_deref(),
                    ca_cert.as_deref(),
                )
                .await
                {
                    crate::discovery::status::log_event(&format!(
                        "Heartbeat delivery failed: {}",
                        error
                    ));
                }
            }

            let diag_logs = if let Ok(logs) = state.logs_buffer.lock() {
                logs.join("\n")
            } else {
                String::new()
            };

            if !diag_logs.is_empty() {
                match post_diagnostics(
                    &http_endpoint,
                    &host_uuid,
                    &diag_logs,
                    &signing_key,
                    agent_id.as_deref(),
                    agent_key.as_deref(),
                    ca_cert.as_deref(),
                )
                .await
                {
                    Ok(_) => {
                        // Clear buffer after successful delivery to prevent retransmission
                        if let Ok(mut logs) = state.logs_buffer.lock() {
                            logs.clear();
                        }
                    }
                    Err(e) => {
                        // Keep logs for retry on next heartbeat
                        crate::discovery::status::log_event(&format!(
                            "Diagnostics upload failed: {}",
                            e
                        ));
                    }
                }
            }

            // Adaptive heartbeat cadence (JT-025): idle fleets report infrequently while a
            // scanning agent reports progress every second. Values are clamped to safe
            // bounds, and scan-control commands still poll on their own faster loop.
            let heartbeat_delay = heartbeat_interval(&phase, idle_secs, active_secs);
            tokio::select! {
                _ = tokio::time::sleep(heartbeat_delay) => {},
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
}

pub async fn publish_scan_state(
    addr: &str,
    host_uuid: &str,
    signing_key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
) -> Result<()> {
    use crate::discovery::status::SharedScanState;
    use std::sync::atomic::Ordering;

    let state = SharedScanState::global();
    let body = serde_json::json!({
        "host_uuid": host_uuid,
        "scan_progress": state.scan_progress.load(Ordering::SeqCst),
        "current_scan_path": state.current_path.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "cpu_usage": 0,
        "mem_usage": 0,
        "status": state.current_phase.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "total_files_scanned": state.total_files_scanned.load(Ordering::SeqCst),
        "files_skipped": state.files_skipped.load(Ordering::SeqCst),
        "metrics_present": false
    });
    post_heartbeat(
        addr,
        host_uuid,
        &body.to_string(),
        signing_key,
        agent_id,
        agent_key,
        ca_cert,
    )
    .await
}

fn with_agent_http_auth(
    req: reqwest::RequestBuilder,
    host_uuid: &str,
    signing_key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    method: &str,
    path: &str,
) -> Result<reqwest::RequestBuilder> {
    let token = agent_token(host_uuid, signing_key)?;
    let req = req
        .query(&[("host_uuid", host_uuid)])
        .header("X-Janus-Agent-Token", token);
    Ok(with_per_agent_auth(req, agent_id, agent_key, method, path))
}

async fn post_heartbeat(
    addr: &str,
    host_uuid: &str,
    body: &str,
    signing_key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
) -> anyhow::Result<()> {
    let req = http_client(ca_cert).post(format!(
        "{}/api/agent/heartbeat",
        addr.trim_end_matches('/')
    ));
    let req = with_agent_http_auth(
        req,
        host_uuid,
        signing_key,
        agent_id,
        agent_key,
        "POST",
        "/api/agent/heartbeat",
    )?;
    req.header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_owned())
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

async fn post_diagnostics(
    addr: &str,
    host_uuid: &str,
    logs: &str,
    signing_key: &str,
    agent_id: Option<&str>,
    agent_key: Option<&str>,
    ca_cert: Option<&str>,
) -> anyhow::Result<()> {
    // reqwest (not a hand-rolled raw TCP request) so the diagnostics channel honors the
    // bundled Root CA over one-way TLS like the other HTTP endpoints (WP-029 P2).
    let payload = serde_json::json!({
        "host_uuid": host_uuid,
        "logs": logs
    })
    .to_string();
    let req = http_client(ca_cert).post(format!(
        "{}/api/agent/diagnostics",
        addr.trim_end_matches('/')
    ));
    let req = with_agent_http_auth(
        req,
        host_uuid,
        signing_key,
        agent_id,
        agent_key,
        "POST",
        "/api/agent/diagnostics",
    )?;
    req.header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload)
        .timeout(std::time::Duration::from_secs(3))
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Cross-language parity (WP-029 P1): per_agent_token must produce the exact same
    // token as the server's agentauth.Token for the gRPC binding. The expected value
    // was generated from the Go agentauth package with the same key/inputs; if either
    // side's canonical string changes, this vector breaks and flags the mismatch.
    #[test]
    fn grpc_token_matches_server_vector() {
        let key_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let tok = per_agent_token("agent-7", key_hex, "GRPC", "janus.telemetry", 1_700_000_000)
            .expect("token");
        assert_eq!(
            tok,
            "3b1199d017cb9a112aa080df716724a6ae916918a5935cf07875014b41f2175d"
        );
    }

    #[test]
    fn per_agent_token_is_deterministic() {
        let k = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let a = per_agent_token("a1", k, "GET", "/api/agent/config", 42).unwrap();
        let b = per_agent_token("a1", k, "GET", "/api/agent/config", 42).unwrap();
        assert_eq!(a, b);
        // Distinct binding inputs yield distinct tokens.
        let c = per_agent_token("a1", k, "GRPC", "/api/agent/config", 42).unwrap();
        assert_ne!(a, c);
    }
}

#[cfg(test)]
mod remote_config_tests {
    use super::*;
    use crate::config::AgentConfig;

    #[test]
    fn remote_config_validation_rejects_invalid_values() {
        let mut candidate = AgentConfig::default();
        let base = RemoteScanConfig {
            configured: true,
            version: 3,
            scan_roots: vec!["/srv/app".to_string()],
            exclude_dirs: vec![".git".to_string()],
            include_extensions: vec!["rs".to_string()],
            scan_interval_seconds: Some(300),
            max_file_bytes: Some(1024 * 1024),
            max_binary_bytes: Some(8 * 1024 * 1024),
            network_targets: vec![],
            enable_binary_analysis: Some(false),
            enable_runtime_discovery: Some(false),
            enable_process_memory_scraping: Some(true),
            enable_plugin_discovery: Some(false),
            enable_active_tls_probing: Some(false),
            policy_version: String::new(),
            denied_algorithms: vec![],
            quarantined: false,
            quarantine_reason: String::new(),
            traffic_policy_version: String::new(),
            traffic_blocks: vec![],
            plugin_registry_version: String::new(),
            plugins: vec![],
        };
        apply_remote_scan_config(&mut candidate, &base).expect("valid config");
        assert_eq!(candidate.scan_roots, vec!["/srv/app".to_string()]);
        assert_eq!(candidate.scan_interval_seconds, 300);
        assert_eq!(candidate.exclude_dirs, vec![".git".to_string()]);
        assert!(!candidate.enable_binary_analysis);
        assert!(!candidate.enable_process_memory_scraping);

        let mut empty_roots = base.clone();
        empty_roots.scan_roots.clear();
        assert!(apply_remote_scan_config(&mut candidate, &empty_roots).is_err());

        let mut bad_interval = base.clone();
        bad_interval.scan_interval_seconds = Some(1);
        assert!(apply_remote_scan_config(&mut candidate, &bad_interval).is_err());

        let mut bad_sizes = base;
        bad_sizes.max_file_bytes = Some(10);
        assert!(apply_remote_scan_config(&mut candidate, &bad_sizes).is_err());
    }

    #[test]
    fn remote_containment_policy_normalizes_and_preserves_on_invalid() {
        let mut cfg = AgentConfig::default();
        let mut remote = RemoteScanConfig {
            configured: false,
            version: 0,
            scan_roots: vec![],
            exclude_dirs: vec![],
            include_extensions: vec![],
            scan_interval_seconds: None,
            max_file_bytes: None,
            max_binary_bytes: None,
            network_targets: vec![],
            enable_binary_analysis: None,
            enable_runtime_discovery: None,
            enable_process_memory_scraping: None,
            enable_plugin_discovery: None,
            enable_active_tls_probing: None,
            policy_version: " crisis-plan-1 ".to_string(),
            denied_algorithms: vec![
                " RSA ".to_string(),
                "ecdsa".to_string(),
                "".to_string(),
                "RSA".to_string(),
            ],
            quarantined: false,
            quarantine_reason: String::new(),
            traffic_policy_version: String::new(),
            traffic_blocks: vec![],
            plugin_registry_version: String::new(),
            plugins: vec![],
        };
        apply_remote_containment(&mut cfg, &remote).expect("apply containment");
        assert_eq!(cfg.containment_policy_version, "crisis-plan-1");
        assert_eq!(
            cfg.denied_algorithms,
            vec!["RSA".to_string(), "ecdsa".to_string()]
        );

        // Inputs with no policy version are backward-compatible no-ops.
        let mut legacy = remote.clone();
        legacy.policy_version.clear();
        legacy.denied_algorithms = vec!["TLSv1.0".to_string()];
        apply_remote_containment(&mut cfg, &legacy).expect("legacy no-op");
        assert_eq!(cfg.containment_policy_version, "crisis-plan-1");
        assert_eq!(cfg.denied_algorithms.len(), 2);

        // Invalid policy leaves the previously applied containment intact.
        let mut bad = remote.clone();
        bad.policy_version = "crisis-plan-2".to_string();
        bad.denied_algorithms = vec!["bad\npattern".to_string()];
        assert!(apply_remote_containment(&mut cfg, &bad).is_err());
        assert_eq!(cfg.containment_policy_version, "crisis-plan-1");
        assert_eq!(cfg.denied_algorithms.len(), 2);

        let mut too_many = remote.clone();
        too_many.denied_algorithms = (0..=MAX_CONTAINMENT_PATTERNS)
            .map(|i| format!("ALG-{i}"))
            .collect();
        assert!(apply_remote_containment(&mut cfg, &too_many).is_err());

        // A valid replacement (including an empty deny list) clears containment.
        remote.policy_version = "baseline-1".to_string();
        remote.denied_algorithms.clear();
        apply_remote_containment(&mut cfg, &remote).expect("clear containment");
        assert_eq!(cfg.containment_policy_version, "baseline-1");
        assert!(cfg.denied_algorithms.is_empty());
    }

    #[test]
    fn remote_traffic_blocks_normalize_clear_and_preserve_on_invalid() {
        use crate::firewall::{TrafficBlockRule, TRAFFIC_POLICY_NONE};
        let mut cfg = AgentConfig::default();
        let mut remote = RemoteScanConfig {
            configured: false,
            version: 0,
            scan_roots: vec![],
            exclude_dirs: vec![],
            include_extensions: vec![],
            scan_interval_seconds: None,
            max_file_bytes: None,
            max_binary_bytes: None,
            network_targets: vec![],
            enable_binary_analysis: None,
            enable_runtime_discovery: None,
            enable_process_memory_scraping: None,
            enable_plugin_discovery: None,
            enable_active_tls_probing: None,
            policy_version: String::new(),
            denied_algorithms: vec![],
            quarantined: false,
            quarantine_reason: String::new(),
            traffic_policy_version: " crisis-traffic-v1 ".to_string(),
            traffic_blocks: vec![TrafficBlockRule {
                cidr: " 203.0.113.9 ".to_string(),
                direction: String::new(),
                protocol: String::new(),
                port: 0,
            }],
            plugin_registry_version: String::new(),
            plugins: vec![],
        };
        apply_remote_traffic_blocks(&mut cfg, &remote).expect("apply traffic policy");
        assert_eq!(cfg.traffic_policy_version, "crisis-traffic-v1");
        assert_eq!(
            cfg.traffic_blocks,
            vec![TrafficBlockRule {
                cidr: "203.0.113.9/32".to_string(),
                direction: "both".to_string(),
                protocol: "any".to_string(),
                port: 0,
            }]
        );

        let mut legacy = remote.clone();
        legacy.traffic_policy_version.clear();
        legacy.traffic_blocks = vec![TrafficBlockRule {
            cidr: "bad".to_string(),
            ..TrafficBlockRule::default()
        }];
        apply_remote_traffic_blocks(&mut cfg, &legacy).expect("legacy no-op");
        assert_eq!(cfg.traffic_policy_version, "crisis-traffic-v1");
        assert_eq!(cfg.traffic_blocks.len(), 1);

        let mut bad = remote.clone();
        bad.traffic_policy_version = "crisis-traffic-v2".to_string();
        bad.traffic_blocks = vec![TrafficBlockRule {
            cidr: "0.0.0.0/0".to_string(),
            ..TrafficBlockRule::default()
        }];
        assert!(apply_remote_traffic_blocks(&mut cfg, &bad).is_err());
        assert_eq!(cfg.traffic_policy_version, "crisis-traffic-v1");
        assert_eq!(cfg.traffic_blocks.len(), 1);

        let mut bad_version = remote.clone();
        bad_version.traffic_policy_version = "bad version\n".to_string();
        assert!(apply_remote_traffic_blocks(&mut cfg, &bad_version).is_err());
        let mut long_version = remote.clone();
        long_version.traffic_policy_version = "x".repeat(129);
        assert!(apply_remote_traffic_blocks(&mut cfg, &long_version).is_err());
        let mut contradictory = remote.clone();
        contradictory.traffic_policy_version = TRAFFIC_POLICY_NONE.to_string();
        assert!(apply_remote_traffic_blocks(&mut cfg, &contradictory).is_err());
        assert_eq!(cfg.traffic_policy_version, "crisis-traffic-v1");

        // A valid empty policy clears previously applied rules.
        remote.traffic_policy_version = TRAFFIC_POLICY_NONE.to_string();
        remote.traffic_blocks.clear();
        apply_remote_traffic_blocks(&mut cfg, &remote).expect("clear traffic policy");
        assert_eq!(cfg.traffic_policy_version, TRAFFIC_POLICY_NONE);
        assert!(cfg.traffic_blocks.is_empty());
    }

    fn sign_plugin_manifest(key: &[u8], manifest: &str) -> String {
        let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(key).expect("hmac key");
        mac.update(manifest.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn signed_plugin(
        key: &[u8],
        name: &str,
        version: &str,
        manifest: &str,
    ) -> RemotePluginManifest {
        RemotePluginManifest {
            name: name.to_string(),
            version: version.to_string(),
            manifest_toml: manifest.to_string(),
            sha256: hex::encode(Sha256::digest(manifest.as_bytes())),
            signature: sign_plugin_manifest(key, manifest),
        }
    }

    fn plugin_remote(version: &str, plugins: Vec<RemotePluginManifest>) -> RemoteScanConfig {
        let mut remote = RemoteScanConfig {
            configured: false,
            version: 0,
            scan_roots: vec![],
            exclude_dirs: vec![],
            include_extensions: vec![],
            scan_interval_seconds: None,
            max_file_bytes: None,
            max_binary_bytes: None,
            network_targets: vec![],
            enable_binary_analysis: None,
            enable_runtime_discovery: None,
            enable_process_memory_scraping: None,
            enable_plugin_discovery: None,
            enable_active_tls_probing: None,
            policy_version: String::new(),
            denied_algorithms: vec![],
            quarantined: false,
            quarantine_reason: String::new(),
            traffic_policy_version: String::new(),
            traffic_blocks: vec![],
            plugin_registry_version: String::new(),
            plugins: vec![],
        };
        remote.plugin_registry_version = version.to_string();
        remote.plugins = plugins;
        remote
    }

    #[test]
    fn remote_plugins_verify_signature_and_revert_to_local() {
        let key = b"agent-plugin-signing-key-0123456789";
        let manifest = "name = \"cng-probe\"\ncommand = \"/usr/bin/certutil\"\nargs = [\"-csplist\", \"-v\"]\ntimeout_seconds = 45\nmax_memory_mb = 1024\nmax_cpu_percent = 75\n";
        let local = vec![PluginCommandConfig {
            name: "local-probe".to_string(),
            command: "/usr/local/bin/local-probe".to_string(),
            args: vec![],
            timeout_seconds: 30,
            max_memory_mb: 256,
            max_cpu_percent: 25,
        }];
        let mut cfg = AgentConfig {
            command_signing_key: String::from_utf8(key.to_vec()).expect("utf8 key"),
            plugin_commands: local.clone(),
            ..AgentConfig::default()
        };

        let remote = plugin_remote(
            "plugins-abc",
            vec![signed_plugin(key, "cng-probe", "1.2.0", manifest)],
        );
        apply_remote_plugins(&mut cfg, &local, &remote).expect("valid remote plugins");
        assert_eq!(cfg.plugin_registry_version, "plugins-abc");
        assert_eq!(cfg.plugin_commands.len(), 1);
        assert_eq!(cfg.plugin_commands[0].name, "cng-probe");
        assert_eq!(cfg.plugin_commands[0].args, vec!["-csplist", "-v"]);
        assert_eq!(cfg.plugin_commands[0].timeout_seconds, 45);
        assert_eq!(cfg.plugin_commands[0].max_memory_mb, 1024);

        // Same version is idempotent even if the payload is omitted on a re-poll.
        let same = plugin_remote("plugins-abc", vec![]);
        apply_remote_plugins(&mut cfg, &local, &same).expect("same version skipped");
        assert_eq!(cfg.plugin_commands[0].name, "cng-probe");

        // Empty registry version clears remote plugins and restores local ones.
        let cleared = plugin_remote("", vec![]);
        apply_remote_plugins(&mut cfg, &local, &cleared).expect("clear remote plugins");
        assert!(cfg.plugin_registry_version.is_empty());
        assert_eq!(cfg.plugin_commands.len(), 1);
        assert_eq!(cfg.plugin_commands[0].name, "local-probe");
    }

    #[test]
    fn remote_plugins_reject_tampering_and_preserve_applied_set() {
        let key = b"agent-plugin-signing-key-0123456789";
        let manifest = "name = \"good\"\ncommand = \"/bin/good\"\ntimeout_seconds = 30\nmax_memory_mb = 256\nmax_cpu_percent = 25\n";
        let local: Vec<PluginCommandConfig> = vec![];
        let mut cfg = AgentConfig {
            command_signing_key: String::from_utf8(key.to_vec()).expect("utf8 key"),
            ..AgentConfig::default()
        };
        let good = plugin_remote(
            "plugins-1",
            vec![signed_plugin(key, "good", "1.0.0", manifest)],
        );
        apply_remote_plugins(&mut cfg, &local, &good).expect("initial apply");

        let mut tampered = good.plugins[0].clone();
        tampered.manifest_toml = manifest.replace("/bin/good", "/bin/evil");
        let err = apply_remote_plugins(
            &mut cfg,
            &local,
            &plugin_remote("plugins-2", vec![tampered]),
        )
        .expect_err("tampered manifest");
        assert!(err.contains("checksum mismatch"), "{err}");

        let mut bad_sig = good.plugins[0].clone();
        bad_sig.signature = "00".repeat(32);
        let err =
            apply_remote_plugins(&mut cfg, &local, &plugin_remote("plugins-2", vec![bad_sig]))
                .expect_err("bad signature");
        assert!(err.contains("signature verification failed"), "{err}");

        // Invalid limits, duplicate names, empty registry and too many entries all fail closed.
        let bad_limits = "name = \"limit\"\ncommand = \"/bin/x\"\ntimeout_seconds = 0\nmax_memory_mb = 256\nmax_cpu_percent = 25\n";
        let err = apply_remote_plugins(
            &mut cfg,
            &local,
            &plugin_remote(
                "plugins-2",
                vec![signed_plugin(key, "limit", "1.0.0", bad_limits)],
            ),
        )
        .expect_err("out of range limits");
        assert!(err.contains("limits out of range"), "{err}");

        let bad_toml = "not = [valid";
        let err = apply_remote_plugins(
            &mut cfg,
            &local,
            &plugin_remote(
                "plugins-2",
                vec![signed_plugin(key, "not-valid", "1.0.0", bad_toml)],
            ),
        )
        .expect_err("invalid toml");
        assert!(err.contains("manifest parse failed"), "{err}");

        let name_mismatch = manifest.replace("good", "spoofed");
        let err = apply_remote_plugins(
            &mut cfg,
            &local,
            &plugin_remote(
                "plugins-2",
                vec![signed_plugin(key, "good", "1.0.0", &name_mismatch)],
            ),
        )
        .expect_err("name mismatch");
        assert!(err.contains("name mismatch"), "{err}");

        let entry = signed_plugin(key, "good", "1.0.0", manifest);
        let err = apply_remote_plugins(
            &mut cfg,
            &local,
            &plugin_remote("plugins-2", vec![entry.clone(), entry]),
        )
        .expect_err("duplicate plugin");
        assert!(err.contains("duplicate remote plugin"), "{err}");

        let err = apply_remote_plugins(&mut cfg, &local, &plugin_remote("plugins-2", vec![]))
            .expect_err("empty registry");
        assert!(err.contains("no manifests"), "{err}");

        let many: Vec<RemotePluginManifest> = (0..=MAX_REMOTE_PLUGINS)
            .map(|i| {
                let m = manifest.replace("good", &format!("plugin-{i}"));
                signed_plugin(key, &format!("plugin-{i}"), "1.0.0", &m)
            })
            .collect();
        let err = apply_remote_plugins(&mut cfg, &local, &plugin_remote("plugins-2", many))
            .expect_err("too many");
        assert!(err.contains("exceeds"), "{err}");

        // Every rejection above preserved the previously applied plugin set.
        assert_eq!(cfg.plugin_registry_version, "plugins-1");
        assert_eq!(cfg.plugin_commands.len(), 1);
        assert_eq!(cfg.plugin_commands[0].name, "good");

        // Missing signing key rejects remote plugins.
        let mut unsigned = AgentConfig::default();
        let err =
            apply_remote_plugins(&mut unsigned, &local, &good).expect_err("missing signing key");
        assert!(err.contains("no command signing key"), "{err}");
    }

    #[test]
    fn remote_quarantine_state_applies_clears_and_validates() {
        let mut cfg = AgentConfig::default();
        let remote: RemoteScanConfig = serde_json::from_str(
            r#"{"quarantined":true,"quarantine_reason":"  suspicious process activity  "}"#,
        )
        .expect("parse quarantine config");
        apply_remote_quarantine(&mut cfg, &remote).expect("apply quarantine");
        assert!(cfg.quarantined);
        assert_eq!(cfg.quarantine_reason, "suspicious process activity");

        let invalid: RemoteScanConfig =
            serde_json::from_str(r#"{"quarantined":true,"quarantine_reason":"bad\nreason"}"#)
                .expect("parse invalid quarantine");
        assert!(apply_remote_quarantine(&mut cfg, &invalid).is_err());
        assert!(cfg.quarantined);
        assert_eq!(cfg.quarantine_reason, "suspicious process activity");

        let long: RemoteScanConfig = serde_json::from_str(&format!(
            r#"{{"quarantined":true,"quarantine_reason":"{}"}}"#,
            "x".repeat(MAX_QUARANTINE_REASON_LEN + 1)
        ))
        .expect("parse long quarantine reason");
        assert!(apply_remote_quarantine(&mut cfg, &long).is_err());

        let cleared: RemoteScanConfig =
            serde_json::from_str(r#"{"quarantined":false,"quarantine_reason":"stale"}"#)
                .expect("parse cleared config");
        apply_remote_quarantine(&mut cfg, &cleared).expect("clear quarantine");
        assert!(!cfg.quarantined);
        assert!(cfg.quarantine_reason.is_empty());
    }

    #[test]
    fn control_command_json_tolerates_omitted_fields() {
        let parsed: Vec<ControlCommand> = serde_json::from_str(
            r#"[{"command_id":"c1","target_service":"janus-agent","migration_profile":"scan-now"}]"#,
        )
        .expect("parse command");
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].command_id, "c1");
        assert!(parsed[0].config_path.is_empty());
    }

    #[test]
    fn control_command_scope_and_empty_target_validation() {
        let migration = ControlCommand {
            command_id: "m1".to_string(),
            target_service: "nginx".to_string(),
            migration_profile: "upgrade".to_string(),
            config_path: String::new(),
        };
        assert!(apply_control_command(&migration).is_none());

        let empty_target = ControlCommand {
            command_id: "c2".to_string(),
            target_service: "janus-agent".to_string(),
            migration_profile: "scan-target".to_string(),
            config_path: "   ".to_string(),
        };
        let outcome = apply_control_command(&empty_target).expect("agent command");
        assert!(!outcome.success);
        assert_eq!(outcome.action, ControlAction::None);

        let unsupported = ControlCommand {
            migration_profile: "bogus".to_string(),
            ..empty_target
        };
        let outcome = apply_control_command(&unsupported).expect("agent command");
        assert!(!outcome.success);
        assert!(outcome.output.contains("unsupported"));
    }

    #[test]
    fn control_commands_update_scan_state() {
        let command = |verb: &str, path: &str| ControlCommand {
            command_id: format!("c-{verb}"),
            target_service: "janus-agent".to_string(),
            migration_profile: verb.to_string(),
            config_path: path.to_string(),
        };

        let targeted = apply_control_command(&command("scan-target", "/srv/only")).unwrap();
        assert!(targeted.success);
        assert_eq!(targeted.action, ControlAction::ScanNow);
        assert_eq!(
            crate::discovery::status::take_scan_root_override().as_deref(),
            Some("/srv/only")
        );
        assert_eq!(crate::discovery::status::take_scan_root_override(), None);

        let paused = apply_control_command(&command("scan-pause", "")).unwrap();
        assert!(paused.success);
        assert!(crate::discovery::status::is_paused());
        let resumed = apply_control_command(&command("scan-resume", "")).unwrap();
        assert!(resumed.success);
        assert!(!crate::discovery::status::is_paused());

        let cancelled = apply_control_command(&command("scan-cancel", "")).unwrap();
        assert!(cancelled.success);
        assert!(crate::discovery::status::is_cancelled());
        crate::discovery::status::clear_cancel();
        crate::discovery::status::set_paused(false);

        let upgrade = apply_control_command(&command("upgrade", "")).unwrap();
        assert!(upgrade.success);
        assert_eq!(upgrade.action, ControlAction::UpdateNow);
        assert!(upgrade.output.contains("Update check requested"));
        assert!(crate::discovery::status::take_update_request());
        assert!(!crate::discovery::status::take_update_request());

        let rollback = apply_control_command(&command("rollback-upgrade", "")).unwrap();
        assert!(rollback.success);
        assert_eq!(rollback.action, ControlAction::RollbackUpdate);
        assert!(rollback.output.contains("restore the previous binary"));
        assert!(crate::discovery::status::take_rollback_request());
        assert!(!crate::discovery::status::take_rollback_request());
    }
}

#[cfg(test)]
mod heartbeat_tests {
    use super::heartbeat_interval;
    use std::time::Duration;

    #[test]
    fn adaptive_heartbeat_is_slower_idle_and_bounded() {
        assert_eq!(heartbeat_interval("Idle", 30, 1), Duration::from_secs(30));
        assert_eq!(
            heartbeat_interval("Static Source Analysis", 30, 1),
            Duration::from_secs(1)
        );
        // Clamps protect against misconfiguration extremes.
        assert_eq!(heartbeat_interval("Idle", 1, 1), Duration::from_secs(5));
        assert_eq!(
            heartbeat_interval("Idle", 99999, 1),
            Duration::from_secs(3600)
        );
        assert_eq!(
            heartbeat_interval("Scanning", 30, 0),
            Duration::from_secs(1)
        );
        assert_eq!(
            heartbeat_interval("Scanning", 30, 999),
            Duration::from_secs(60)
        );
    }
}
