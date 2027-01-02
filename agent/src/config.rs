use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{env, fs, path::Path};

const ENV_CONTROLLER_ENDPOINT: &str = "JANUS_CONTROLLER_ENDPOINT";
const ENV_HTTP_CONTROLLER_ENDPOINT: &str = "JANUS_HTTP_CONTROLLER_ENDPOINT";
const ENV_CACHE_PATH: &str = "JANUS_CACHE_PATH";
const ENV_HOST_UUID_PATH: &str = "JANUS_HOST_UUID_PATH";
const ENV_REPORT_PATH: &str = "JANUS_REPORT_PATH";
const ENV_SARIF_PATH: &str = "JANUS_SARIF_PATH";
const ENV_EXECUTION_MODE: &str = "JANUS_EXECUTION_MODE";
const ENV_SCAN_ROOTS: &str = "JANUS_SCAN_ROOTS";
const ENV_COMMAND_SIGNING_KEY: &str = "JANUS_COMMAND_SIGNING_KEY";
const ENV_COMMAND_SIGNING_KEY_FILE: &str = "JANUS_COMMAND_SIGNING_KEY_FILE";
const ENV_ENROLLMENT_TOKEN: &str = "JANUS_ENROLLMENT_TOKEN";
const ENV_ENROLLMENT_TOKEN_FILE: &str = "JANUS_ENROLLMENT_TOKEN_FILE";
const ENV_AGENT_CREDENTIALS_FILE: &str = "JANUS_AGENT_CREDENTIALS_FILE";
const ENV_AUTO_UPDATE: &str = "JANUS_AUTO_UPDATE";
const ENV_UPDATE_CHECK_INTERVAL_SECONDS: &str = "JANUS_UPDATE_CHECK_INTERVAL_SECONDS";
const ENV_UPDATE_CHANNEL: &str = "JANUS_UPDATE_CHANNEL";

pub const DEFAULT_SCAN_INTERVAL_SECONDS: u64 = 15 * 60;
pub const MIN_SCAN_INTERVAL_SECONDS: u64 = 10;
pub const MAX_SCAN_INTERVAL_SECONDS: u64 = 7 * 24 * 60 * 60;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_MAX_BINARY_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_SCAN_BYTES: u64 = 1024;
pub const MAX_SCAN_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// On-disk per-agent credentials written after enrollment-token exchange.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct StoredAgentCredentials {
    pub agent_id: String,
    pub agent_key: String,
    #[serde(default)]
    pub tenant_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AgentConfig {
    pub controller_endpoint: String,
    pub http_controller_endpoint: Option<String>,
    pub tls_ca_cert: Option<String>,
    pub tls_client_cert: Option<String>,
    pub tls_client_key: Option<String>,
    pub execution_mode: String,
    pub cache_path: String,
    pub host_uuid_path: String,
    #[serde(default = "default_report_path")]
    pub report_path: String,
    #[serde(default = "default_sarif_path")]
    pub sarif_path: String,
    pub scan_interval_seconds: u64,
    pub max_file_bytes: u64,
    pub max_binary_bytes: u64,
    /// OPS-007 incremental scan: a file is skipped when its content hash matches the
    /// scan_state cache and that cache entry is younger than this many hours.
    #[serde(default = "default_max_cache_age_hours")]
    pub max_cache_age_hours: u64,
    /// Required in shared mode (either inline here or via `command_signing_key_file`
    /// / `JANUS_COMMAND_SIGNING_KEY[_FILE]`); empty at parse time is validated later.
    #[serde(default)]
    pub command_signing_key: String,
    /// Optional path to a file containing the command signing key (trailing CR/LF
    /// stripped). Relative paths resolve against the config file directory. When
    /// set, it supplies `command_signing_key`; environment overrides still win.
    #[serde(default)]
    pub command_signing_key_file: Option<String>,
    /// Optional: hex SHA-256 fingerprint of the server's ML-DSA command-signing public
    /// key. When set, migration commands must ALSO carry a valid ML-DSA signature from
    /// the key with this fingerprint (additional layer + downgrade protection). Obtain it
    /// from `janus-server hsm pubkey` / the server startup log. Empty = HMAC baseline only.
    #[serde(default)]
    pub command_pqc_fingerprint: String,
    /// Path to the bundled ML-DSA command Root CA certificate (PEM or DER), the trust anchor
    /// for CA-chained command signing (WP-029 P3, `janus-sig-v2`). When set, commands MUST
    /// carry a v2 envelope whose leaf command cert chains to this root (the fingerprint-pin
    /// model is bypassed). Fail-closed: if set but unreadable/invalid, commands are rejected.
    /// Unset = fall back to `command_pqc_fingerprint` / HMAC baseline.
    #[serde(default)]
    pub command_root_ca: Option<String>,
    /// Reject migration commands whose `issued_at_unix` is older (or more than this far
    /// in the future) than this many seconds — a replay-window guard (REM-3). 0 disables
    /// the check. Default 300.
    #[serde(default = "default_max_command_age_seconds")]
    pub max_command_age_seconds: i64,
    /// Per-agent identity (WP-029 P1), provisioned by `janus-server agent enroll`. When both
    /// are set the agent authenticates to the server's agent endpoints with a per-agent HMAC
    /// token (X-Janus-Agent-{Id,Ts,Auth}) in addition to the legacy shared token.
    #[serde(default)]
    pub agent_id: Option<String>,
    #[serde(default)]
    pub agent_key: Option<String>,
    /// One-time enrollment token (or path to a file containing it) used once at
    /// startup to exchange for per-agent credentials when agent_id/agent_key are
    /// absent. Prefer JANUS_ENROLLMENT_TOKEN[_FILE] so the token isn't persisted.
    #[serde(default)]
    pub enrollment_token: Option<String>,
    #[serde(default)]
    pub enrollment_token_file: Option<String>,
    /// Where enrolled per-agent credentials are stored. Defaults to
    /// `agent-credentials.json` beside cache_path (inside the writable state dir).
    #[serde(default)]
    pub agent_credentials_path: Option<String>,
    /// Opt-in signed auto-update: when true the agent verifies the server's
    /// HMAC-signed update manifest, enforces artifact SHA-256, atomically swaps
    /// its binary with backup/rollback and re-execs on Unix. Off by default.
    #[serde(default)]
    pub auto_update: bool,
    /// How often (seconds) the agent checks for a signed update while idling.
    #[serde(default = "default_update_check_interval_seconds")]
    pub update_check_interval_seconds: u64,
    /// Update channel/ring requested from the server's signed update manifest
    /// (matched against the tenant rollout policy; default "stable").
    #[serde(default = "default_update_channel")]
    pub update_channel: String,
    pub scan_roots: Vec<String>,
    pub exclude_dirs: Vec<String>,
    #[serde(default)]
    pub include_extensions: Vec<String>,
    pub network_targets: Vec<String>,
    #[serde(default = "default_true")]
    pub enable_binary_analysis: bool,
    #[serde(default)]
    pub enable_runtime_discovery: bool,
    #[serde(default)]
    pub enable_process_memory_scraping: bool,
    #[serde(default)]
    pub enable_plugin_discovery: bool,
    #[serde(default)]
    pub enable_active_tls_probing: bool,
    /// Crisis containment deny patterns (case-insensitive substrings) synced
    /// from the active tenant policy via `/api/agent/config` or set locally.
    /// Used by local assessment findings and the mutation runtime guard.
    #[serde(default)]
    pub denied_algorithms: Vec<String>,
    /// Version of the containment policy currently applied to this agent.
    #[serde(default)]
    pub containment_policy_version: String,
    /// Server-pushed runtime containment (agent quarantine). When true the
    /// daemon skips scans/updates and the mutation engine refuses changes while
    /// still heartbeating and polling config so operators can release it.
    #[serde(default)]
    pub quarantined: bool,
    /// Human-readable reason for the active runtime quarantine state.
    #[serde(default)]
    pub quarantine_reason: String,
    /// Version of the active crisis traffic-blocking policy pushed via
    /// `/api/agent/config`. Empty means no server policy has been received.
    #[serde(default)]
    pub traffic_policy_version: String,
    /// Firewall block rules applied while the crisis traffic-blocking policy is
    /// active (pushed via `/api/agent/config`, validated before use).
    #[serde(default)]
    pub traffic_blocks: Vec<crate::firewall::TrafficBlockRule>,
    /// Version of the signed remote plugin registry applied from
    /// `/api/agent/config` (empty = local `plugin_commands` are authoritative).
    #[serde(default)]
    pub plugin_registry_version: String,
    #[serde(default)]
    pub plugin_dirs: Vec<String>,
    #[serde(default)]
    pub plugin_commands: Vec<PluginCommandConfig>,
    /// Optional hex HMAC-SHA256 key (SEC-02 / FEAT-PLUGIN-SIG). When set, every plugin
    /// manifest discovered under `plugin_dirs` must have a matching `plugin.toml.sig`
    /// (hex HMAC of the manifest bytes with this key) or the agent refuses to load it.
    /// Empty/unset = no plugin signature requirement (current behaviour).
    #[serde(default)]
    pub plugin_signing_key: Option<String>,
    #[serde(default = "default_intercept_mode")]
    pub intercept_mode: String,
    /// Directory containing versioned prompt YAML templates.
    /// Defaults to "config/prompts" relative to the working directory.
    #[serde(default = "default_prompts_dir")]
    pub prompts_dir: String,
    /// LLM-07: Per-agent binary analysis LLM policy.
    /// Off by default — must be explicitly opted in per agent.
    #[serde(default)]
    pub binary_llm_policy: BinaryLLMPolicy,
    pub active: ActiveConfig,
}

/// LLM-07: Controls opt-in LLM-assisted binary analysis.
/// Binary analysis via LLM requires explicit operator consent because it involves
/// sending bounded binary context (strings, imports, hexdump windows) to an external
/// provider. Disabled by default to prevent accidental data exposure.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BinaryLLMPolicy {
    /// Master switch — must be true for any LLM binary analysis to occur.
    #[serde(default)]
    pub enabled: bool,
    /// Allow sending extracted strings from PE/ELF/Mach-O to LLM (bounded).
    #[serde(default)]
    pub allow_string_extraction: bool,
    /// Allow sending import/export table entries to LLM.
    #[serde(default = "default_true")]
    pub allow_import_table: bool,
    /// Allow sending a hexdump window (bounded) around a suspicious pattern.
    #[serde(default)]
    pub allow_hexdump_window: bool,
    /// Maximum bytes to send per binary section/window to LLM (default 1024).
    #[serde(default = "default_binary_llm_max_bytes")]
    pub max_context_bytes: usize,
    /// Require explicit operator consent logged to audit trail before first use.
    #[serde(default = "default_true")]
    pub require_audit_consent: bool,
}

fn default_true() -> bool {
    true
}

fn default_binary_llm_max_bytes() -> usize {
    1024
}

impl Default for BinaryLLMPolicy {
    fn default() -> Self {
        BinaryLLMPolicy {
            enabled: false,
            allow_string_extraction: false,
            allow_import_table: true,
            allow_hexdump_window: false,
            max_context_bytes: 1024,
            require_audit_consent: true,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PluginCommandConfig {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default = "default_plugin_timeout")]
    pub timeout_seconds: u64,
    #[serde(default = "default_plugin_max_memory")]
    pub max_memory_mb: u64,
    #[serde(default = "default_plugin_max_cpu")]
    pub max_cpu_percent: u8,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ActiveConfig {
    pub allowed_services: Vec<String>,
    pub allowed_config_roots: Vec<String>,
    pub backup_dir: String,
}

fn default_report_path() -> String {
    "janus-agent-report.html".to_string()
}

fn default_sarif_path() -> String {
    "janus-agent.sarif".to_string()
}

fn default_intercept_mode() -> String {
    "passive".to_string()
}

fn default_max_cache_age_hours() -> u64 {
    24
}

fn default_update_check_interval_seconds() -> u64 {
    crate::update::DEFAULT_UPDATE_CHECK_INTERVAL_SECONDS
}

fn default_update_channel() -> String {
    "stable".to_string()
}

fn default_prompts_dir() -> String {
    std::env::var("JANUS_PROMPTS_DIR").unwrap_or_else(|_| "config/prompts".to_string())
}

fn default_plugin_timeout() -> u64 {
    30
}

fn default_plugin_max_memory() -> u64 {
    512
}

fn default_plugin_max_cpu() -> u8 {
    50
}

fn default_max_command_age_seconds() -> i64 {
    300
}

impl Default for AgentConfig {
    fn default() -> Self {
        AgentConfig {
            controller_endpoint: "localhost:9443".to_string(),
            http_controller_endpoint: None,
            tls_ca_cert: None,
            tls_client_cert: None,
            tls_client_key: None,
            execution_mode: "passive".to_string(),
            cache_path: "janus-agent.sqlite3".to_string(),
            host_uuid_path: "janus-host-id".to_string(),
            report_path: "".to_string(),
            sarif_path: "".to_string(),
            scan_interval_seconds: DEFAULT_SCAN_INTERVAL_SECONDS,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_binary_bytes: DEFAULT_MAX_BINARY_BYTES,
            max_cache_age_hours: default_max_cache_age_hours(),
            command_signing_key: String::new(), // must be set explicitly - no insecure default
            command_signing_key_file: None,
            command_pqc_fingerprint: String::new(), // empty = HMAC baseline only
            command_root_ca: None,                  // unset = fingerprint-pin / HMAC baseline
            max_command_age_seconds: default_max_command_age_seconds(),
            agent_id: None,
            agent_key: None,
            enrollment_token: None,
            enrollment_token_file: None,
            agent_credentials_path: None,
            auto_update: false,
            update_check_interval_seconds: default_update_check_interval_seconds(),
            update_channel: default_update_channel(),
            scan_roots: vec![".".to_string()],
            exclude_dirs: vec![],
            include_extensions: vec![],
            network_targets: vec![],
            enable_binary_analysis: true,
            enable_runtime_discovery: false,
            enable_process_memory_scraping: false,
            enable_plugin_discovery: false,
            enable_active_tls_probing: false,
            denied_algorithms: vec![],
            containment_policy_version: String::new(),
            quarantined: false,
            quarantine_reason: String::new(),
            traffic_policy_version: String::new(),
            traffic_blocks: vec![],
            plugin_registry_version: String::new(),
            plugin_dirs: vec![],
            plugin_commands: vec![],
            plugin_signing_key: None,
            intercept_mode: "passive".to_string(),
            prompts_dir: default_prompts_dir(),
            binary_llm_policy: BinaryLLMPolicy::default(),
            active: ActiveConfig {
                allowed_services: vec![],
                allowed_config_roots: vec![],
                backup_dir: "backup".to_string(),
            },
        }
    }
}

impl AgentConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = fs::read_to_string(path.as_ref())
            .with_context(|| format!("read {}", path.as_ref().display()))?;
        let mut cfg: AgentConfig = toml::from_str(&raw).context("parse TOML")?;
        cfg.resolve_signing_key_file(path.as_ref())?;
        cfg.apply_environment_overrides()?;
        cfg.resolve_enrollment_token_file()?;
        if cfg.command_signing_key.starts_with("dpapi:")
            || cfg.command_signing_key.starts_with("plain:")
        {
            if let Ok(decrypted) = crate::storage::unprotect(&cfg.command_signing_key) {
                if let Ok(dec_str) = String::from_utf8(decrypted) {
                    cfg.command_signing_key = dec_str;
                }
            }
        }
        cfg.load_agent_credentials()?;
        cfg.load_plugin_manifests()?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Path where enrolled per-agent credentials are stored. Uses an explicit
    /// `agent_credentials_path` or JANUS_AGENT_CREDENTIALS_FILE, otherwise
    /// `agent-credentials.json` in the cache directory (writable state dir).
    pub fn resolved_credentials_path(&self) -> std::path::PathBuf {
        if let Some(path) = self
            .agent_credentials_path
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            return std::path::PathBuf::from(path);
        }
        if let Ok(env_path) = env::var(ENV_AGENT_CREDENTIALS_FILE) {
            if !env_path.trim().is_empty() {
                return std::path::PathBuf::from(env_path);
            }
        }
        match std::path::Path::new(&self.cache_path).parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join("agent-credentials.json"),
            _ => std::path::PathBuf::from("agent-credentials.json"),
        }
    }

    fn resolve_enrollment_token_file(&mut self) -> Result<()> {
        if let Some(path) = self
            .enrollment_token_file
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let token = fs::read_to_string(path)
                .with_context(|| format!("read enrollment_token_file {path}"))?;
            let token = token.trim().to_string();
            if !token.is_empty() {
                self.enrollment_token = Some(token);
            }
        }
        if let Some(token) = self.enrollment_token.as_mut() {
            *token = token.trim().to_string();
            if token.is_empty() {
                self.enrollment_token = None;
            }
        }
        Ok(())
    }

    fn load_agent_credentials(&mut self) -> Result<()> {
        if self.agent_id.is_some() && self.agent_key.is_some() {
            return Ok(());
        }
        let path = self.resolved_credentials_path();
        let Ok(raw) = fs::read_to_string(&path) else {
            return Ok(());
        };
        let creds: StoredAgentCredentials = serde_json::from_str(&raw)
            .with_context(|| format!("parse agent credentials {}", path.display()))?;
        if self.agent_id.is_none() && !creds.agent_id.trim().is_empty() {
            self.agent_id = Some(creds.agent_id.trim().to_string());
        }
        if self.agent_key.is_none() && !creds.agent_key.trim().is_empty() {
            self.agent_key = Some(creds.agent_key.trim().to_string());
        }
        Ok(())
    }

    /// Persist enrolled per-agent credentials to the resolved credentials file
    /// (mode 0600 on Unix; the state directory ACL protects it on Windows).
    pub fn save_agent_credentials(
        &self,
        agent_id: &str,
        agent_key: &str,
        tenant_id: &str,
    ) -> Result<()> {
        let path = self.resolved_credentials_path();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)
                .with_context(|| format!("create credentials directory {}", parent.display()))?;
        }
        let body = serde_json::to_vec_pretty(&StoredAgentCredentials {
            agent_id: agent_id.to_string(),
            agent_key: agent_key.to_string(),
            tenant_id: tenant_id.to_string(),
        })?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, &body)
            .with_context(|| format!("write temp credentials {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("chmod credentials {}", tmp.display()))?;
        }
        #[cfg(windows)]
        {
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
        }
        fs::rename(&tmp, &path)
            .with_context(|| format!("replace credentials {}", path.display()))?;
        Ok(())
    }

    pub fn has_agent_identity(&self) -> bool {
        self.agent_id
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
            && self
                .agent_key
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
    }

    pub fn passive(&self) -> bool {
        !self.execution_mode.eq_ignore_ascii_case("active")
    }

    fn validate(&self) -> Result<()> {
        if self.controller_endpoint.is_empty() {
            anyhow::bail!("controller_endpoint is required");
        }
        if self.scan_roots.is_empty() {
            anyhow::bail!("at least one scan_root is required");
        }
        if !(MIN_SCAN_INTERVAL_SECONDS..=MAX_SCAN_INTERVAL_SECONDS)
            .contains(&self.scan_interval_seconds)
        {
            anyhow::bail!(
                "scan_interval_seconds must be between {} and {}",
                MIN_SCAN_INTERVAL_SECONDS,
                MAX_SCAN_INTERVAL_SECONDS
            );
        }
        if !(crate::update::MIN_UPDATE_CHECK_INTERVAL_SECONDS
            ..=crate::update::MAX_UPDATE_CHECK_INTERVAL_SECONDS)
            .contains(&self.update_check_interval_seconds)
        {
            anyhow::bail!(
                "update_check_interval_seconds must be between {} and {}",
                crate::update::MIN_UPDATE_CHECK_INTERVAL_SECONDS,
                crate::update::MAX_UPDATE_CHECK_INTERVAL_SECONDS
            );
        }
        let channel = self.update_channel.as_str();
        let channel_ok = !channel.is_empty()
            && channel.len() <= 32
            && channel
                .chars()
                .next()
                .map(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                .unwrap_or(false)
            && channel
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !channel_ok {
            anyhow::bail!("update_channel must match ^[a-z0-9][a-z0-9_-]{{0,31}}$");
        }
        if !(MIN_SCAN_BYTES..=MAX_SCAN_BYTES).contains(&self.max_file_bytes)
            || !(MIN_SCAN_BYTES..=MAX_SCAN_BYTES).contains(&self.max_binary_bytes)
        {
            anyhow::bail!(
                "max_file_bytes and max_binary_bytes must be between {} and {}",
                MIN_SCAN_BYTES,
                MAX_SCAN_BYTES
            );
        }
        let has_identity = self.has_agent_identity();
        let has_enrollment_token = self
            .enrollment_token
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let one_credential_missing = self
            .agent_id
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty())
            != self
                .agent_key
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty());
        if one_credential_missing && !has_enrollment_token {
            anyhow::bail!(
                "agent_id and agent_key must be set together (or provide enrollment_token)"
            );
        }
        if self.command_signing_key.is_empty() {
            // Per-agent mode: an enrolled identity (or a pending enrollment token
            // that will produce one) authenticates agent requests without copying
            // the fleet-wide signing key. The key is still required for shared
            // mode and for verifying HMAC-signed migration commands.
            if !has_identity && !has_enrollment_token {
                anyhow::bail!("command_signing_key is required - generate a 32-byte random key and set it in agent config");
            }
        } else if self.command_signing_key.len() < 16 {
            anyhow::bail!("command_signing_key must be at least 16 bytes (recommended: 32 bytes)");
        }
        if self.enable_process_memory_scraping && !self.enable_runtime_discovery {
            anyhow::bail!(
                "enable_process_memory_scraping requires enable_runtime_discovery = true"
            );
        }
        // REM-5: a malformed fingerprint would silently reject every command, so fail loudly.
        let fp = self.command_pqc_fingerprint.trim();
        if !fp.is_empty() && (fp.len() != 64 || !fp.chars().all(|c| c.is_ascii_hexdigit())) {
            anyhow::bail!(
                "command_pqc_fingerprint must be empty or a 64-character hex SHA-256 fingerprint"
            );
        }
        if self.max_command_age_seconds < 0 {
            anyhow::bail!(
                "max_command_age_seconds must be >= 0 (0 disables the replay-window check)"
            );
        }
        if let Some(key) = &self.plugin_signing_key {
            if key.trim().is_empty() {
                anyhow::bail!("plugin_signing_key, if set, must be a non-empty hex key");
            }
        }
        Ok(())
    }

    fn resolve_signing_key_file(&mut self, config_path: &Path) -> Result<()> {
        let Some(raw_path) = self.command_signing_key_file.clone() else {
            return Ok(());
        };
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let candidate = Path::new(trimmed);
        let resolved = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(candidate)
        };
        let raw = fs::read_to_string(&resolved)
            .with_context(|| format!("read command_signing_key_file {}", resolved.display()))?;
        self.command_signing_key = raw.trim_end_matches(['\r', '\n']).to_string();
        Ok(())
    }

    fn apply_environment_overrides(&mut self) -> Result<()> {
        override_string(ENV_CONTROLLER_ENDPOINT, &mut self.controller_endpoint)?;
        if let Some(value) = environment_value(ENV_HTTP_CONTROLLER_ENDPOINT)? {
            self.http_controller_endpoint = Some(value);
        }
        override_string(ENV_CACHE_PATH, &mut self.cache_path)?;
        override_string(ENV_HOST_UUID_PATH, &mut self.host_uuid_path)?;
        override_string(ENV_REPORT_PATH, &mut self.report_path)?;
        override_string(ENV_SARIF_PATH, &mut self.sarif_path)?;
        override_string(ENV_EXECUTION_MODE, &mut self.execution_mode)?;

        if let Some(value) = environment_value(ENV_SCAN_ROOTS)? {
            self.scan_roots = value
                .split(',')
                .map(str::trim)
                .filter(|root| !root.is_empty())
                .map(str::to_string)
                .collect();
        }

        override_string(ENV_COMMAND_SIGNING_KEY, &mut self.command_signing_key)?;
        if let Some(path) = environment_value(ENV_COMMAND_SIGNING_KEY_FILE)? {
            self.command_signing_key = fs::read_to_string(&path)
                .with_context(|| format!("read {ENV_COMMAND_SIGNING_KEY_FILE} {}", path))?
                .trim_end_matches(['\r', '\n'])
                .to_string();
        }
        if let Some(value) = environment_value(ENV_ENROLLMENT_TOKEN)? {
            if !value.trim().is_empty() {
                self.enrollment_token = Some(value.trim().to_string());
            }
        }
        if let Some(path) = environment_value(ENV_ENROLLMENT_TOKEN_FILE)? {
            let token = fs::read_to_string(&path)
                .with_context(|| format!("read {ENV_ENROLLMENT_TOKEN_FILE} {}", path))?;
            let token = token.trim().to_string();
            if !token.is_empty() {
                self.enrollment_token = Some(token);
            }
        }
        if let Some(path) = environment_value(ENV_AGENT_CREDENTIALS_FILE)? {
            if !path.trim().is_empty() {
                self.agent_credentials_path = Some(path);
            }
        }
        if let Some(value) = environment_value(ENV_AUTO_UPDATE)? {
            let trimmed = value.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                self.auto_update = matches!(trimmed.as_str(), "1" | "true" | "yes" | "on");
            }
        }
        if let Some(value) = environment_value(ENV_UPDATE_CHECK_INTERVAL_SECONDS)? {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                self.update_check_interval_seconds = trimmed
                    .parse::<u64>()
                    .with_context(|| format!("parse {ENV_UPDATE_CHECK_INTERVAL_SECONDS}"))?;
            }
        }
        if let Some(value) = environment_value(ENV_UPDATE_CHANNEL)? {
            let trimmed = value.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                self.update_channel = trimmed;
            }
        }
        Ok(())
    }

    fn load_plugin_manifests(&mut self) -> Result<()> {
        for dir in &self.plugin_dirs {
            let root = Path::new(dir);
            if !root.exists() {
                continue;
            }
            for entry in
                fs::read_dir(root).with_context(|| format!("read plugin dir {}", root.display()))?
            {
                let entry = entry?;
                if !entry.file_type()?.is_dir() {
                    continue;
                }
                let manifest = entry.path().join("plugin.toml");
                if !manifest.exists() {
                    continue;
                }
                let raw = fs::read_to_string(&manifest)
                    .with_context(|| format!("read plugin manifest {}", manifest.display()))?;
                // SEC-02: when a signing key is configured, the manifest must carry a valid
                // detached HMAC signature (plugin.toml.sig) or we refuse to load it.
                if let Some(key) = &self.plugin_signing_key {
                    let sig_path = entry.path().join("plugin.toml.sig");
                    let sig = fs::read_to_string(&sig_path).with_context(|| {
                        format!(
                            "plugin signing is enabled but signature {} is missing",
                            sig_path.display()
                        )
                    })?;
                    if !crate::command_sig::verify_blob_hmac(key.as_bytes(), raw.as_bytes(), &sig) {
                        anyhow::bail!(
                            "plugin manifest signature mismatch for {}; refusing to load unverified plugin",
                            manifest.display()
                        );
                    }
                }
                let mut plugin: PluginCommandConfig = toml::from_str(&raw)
                    .with_context(|| format!("parse {}", manifest.display()))?;
                if plugin.name.is_empty() {
                    plugin.name = entry.file_name().to_string_lossy().to_string();
                }
                let plugin_root = entry.path();
                for arg in &mut plugin.args {
                    let candidate = plugin_root.join(&arg);
                    if candidate.exists() {
                        *arg = candidate.canonicalize()?.display().to_string();
                    }
                }
                self.plugin_commands.push(plugin);
            }
        }
        Ok(())
    }

    pub fn http_endpoint(&self) -> String {
        if let Some(ref ep) = self.http_controller_endpoint {
            return ep.clone();
        }
        if self.controller_endpoint.contains(":9443") {
            self.controller_endpoint.replace(":9443", ":8080")
        } else {
            "http://127.0.0.1:8080".to_string()
        }
    }
}

fn environment_value(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => anyhow::bail!("{name} contains non-Unicode data"),
    }
}

fn override_string(name: &str, target: &mut String) -> Result<()> {
    if let Some(value) = environment_value(name)? {
        *target = value;
    }
    Ok(())
}

#[cfg(test)]
static TEST_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, sync::MutexGuard};
    use uuid::Uuid;

    const OVERRIDE_ENVIRONMENT: [&str; 16] = [
        ENV_CONTROLLER_ENDPOINT,
        ENV_HTTP_CONTROLLER_ENDPOINT,
        ENV_CACHE_PATH,
        ENV_HOST_UUID_PATH,
        ENV_REPORT_PATH,
        ENV_SARIF_PATH,
        ENV_EXECUTION_MODE,
        ENV_SCAN_ROOTS,
        ENV_COMMAND_SIGNING_KEY,
        ENV_COMMAND_SIGNING_KEY_FILE,
        ENV_ENROLLMENT_TOKEN,
        ENV_ENROLLMENT_TOKEN_FILE,
        ENV_AGENT_CREDENTIALS_FILE,
        ENV_AUTO_UPDATE,
        ENV_UPDATE_CHECK_INTERVAL_SECONDS,
        ENV_UPDATE_CHANNEL,
    ];
    struct EnvironmentGuard {
        _lock: MutexGuard<'static, ()>,
        original: Vec<(&'static str, Option<OsString>)>,
    }

    impl EnvironmentGuard {
        fn clean() -> Self {
            let lock = super::TEST_ENV_LOCK.lock().expect("lock environment");
            let original = OVERRIDE_ENVIRONMENT
                .iter()
                .map(|name| (*name, env::var_os(name)))
                .collect();
            for name in OVERRIDE_ENVIRONMENT {
                env::remove_var(name);
            }
            Self {
                _lock: lock,
                original,
            }
        }

        fn set(&self, name: &str, value: impl AsRef<std::ffi::OsStr>) {
            env::set_var(name, value);
        }
    }

    impl Drop for EnvironmentGuard {
        fn drop(&mut self) {
            for (name, value) in &self.original {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    }

    struct TestFiles {
        root: std::path::PathBuf,
    }

    impl TestFiles {
        fn new() -> Self {
            let root = env::temp_dir().join(format!("janus-config-test-{}", Uuid::new_v4()));
            fs::create_dir_all(&root).expect("create test directory");
            Self { root }
        }

        fn write(&self, name: &str, content: &str) -> std::path::PathBuf {
            let path = self.root.join(name);
            fs::write(&path, content).expect("write test file");
            path
        }

        fn config(&self, mut cfg: AgentConfig) -> std::path::PathBuf {
            cfg.plugin_dirs.clear();
            let raw = toml::to_string(&cfg).expect("serialize config");
            self.write("agent.toml", &raw)
        }
    }

    impl Drop for TestFiles {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn valid_config() -> AgentConfig {
        AgentConfig {
            command_signing_key: "toml-signing-key".to_string(),
            ..AgentConfig::default()
        }
    }

    #[test]
    fn discovery_opt_ins_default_to_disabled() {
        let cfg = AgentConfig::default();

        assert!(cfg.passive());
        assert!(cfg.enable_binary_analysis);
        assert!(!cfg.enable_runtime_discovery);
        assert!(!cfg.enable_process_memory_scraping);
        assert!(!cfg.enable_plugin_discovery);
        assert!(!cfg.enable_active_tls_probing);
    }

    #[test]
    fn discovery_stages_require_explicit_opt_in() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let mut cfg = valid_config();
        cfg.enable_runtime_discovery = true;
        cfg.enable_process_memory_scraping = true;
        cfg.enable_plugin_discovery = true;
        cfg.enable_active_tls_probing = true;
        let config_path = files.config(cfg);

        let cfg = AgentConfig::load(config_path).expect("load explicit discovery opt-ins");

        assert!(cfg.passive());
        assert!(cfg.enable_runtime_discovery);
        assert!(cfg.enable_process_memory_scraping);
        assert!(cfg.enable_plugin_discovery);
        assert!(cfg.enable_active_tls_probing);
        drop(env);
    }

    #[test]
    fn missing_discovery_opt_ins_deserialize_as_disabled() {
        let raw = r#"
controller_endpoint = "http://127.0.0.1:9443"
execution_mode = "passive"
cache_path = "janus-agent.sqlite3"
host_uuid_path = "janus-host-id"
scan_interval_seconds = 900
max_file_bytes = 2097152
max_binary_bytes = 16777216
command_signing_key = "local-development-command-signing-key"
scan_roots = ["."]
exclude_dirs = []
network_targets = []

[active]
allowed_services = []
allowed_config_roots = []
backup_dir = ".janus-backups"
"#;

        let cfg: AgentConfig = toml::from_str(raw).expect("deserialize legacy config");

        assert!(!cfg.enable_runtime_discovery);
        assert!(!cfg.enable_process_memory_scraping);
        assert!(!cfg.enable_plugin_discovery);
        assert!(!cfg.enable_active_tls_probing);
    }

    #[test]
    fn process_memory_scraping_requires_runtime_discovery() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let mut cfg = valid_config();
        cfg.enable_process_memory_scraping = true;
        let config_path = files.config(cfg);

        let error =
            AgentConfig::load(config_path).expect_err("invalid discovery opt-ins must fail");

        assert!(error
            .to_string()
            .contains("enable_process_memory_scraping requires enable_runtime_discovery"));
        drop(env);
    }

    #[test]
    fn scan_limits_reject_values_outside_the_supported_contract() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let mut cfg = valid_config();
        cfg.scan_interval_seconds = MIN_SCAN_INTERVAL_SECONDS - 1;
        let config_path = files.config(cfg);

        let error = AgentConfig::load(config_path).expect_err("short interval must fail");

        assert!(error
            .to_string()
            .contains("scan_interval_seconds must be between"));
        drop(env);
    }

    #[test]
    fn environment_values_override_toml_values() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let config_path = files.config(valid_config());

        env.set(ENV_CONTROLLER_ENDPOINT, "http://controller:50051");
        env.set(ENV_HTTP_CONTROLLER_ENDPOINT, "http://controller:8080");
        env.set(ENV_CACHE_PATH, "/var/lib/janus/cache.sqlite3");
        env.set(ENV_HOST_UUID_PATH, "/var/lib/janus/host-id");
        env.set(ENV_REPORT_PATH, "/var/lib/janus/report.html");
        env.set(ENV_SARIF_PATH, "/var/lib/janus/report.sarif");
        env.set(ENV_EXECUTION_MODE, "active");
        env.set(ENV_SCAN_ROOTS, " /srv/one, /srv/two ,,/srv/three ");
        env.set(ENV_COMMAND_SIGNING_KEY, "environment-signing-key");
        env.set(ENV_AUTO_UPDATE, "true");
        env.set(ENV_UPDATE_CHECK_INTERVAL_SECONDS, "300");
        env.set(ENV_UPDATE_CHANNEL, "CANARY");

        let cfg = AgentConfig::load(config_path).expect("load overridden config");

        assert_eq!(cfg.controller_endpoint, "http://controller:50051");
        assert_eq!(
            cfg.http_controller_endpoint.as_deref(),
            Some("http://controller:8080")
        );
        assert_eq!(cfg.cache_path, "/var/lib/janus/cache.sqlite3");
        assert_eq!(cfg.host_uuid_path, "/var/lib/janus/host-id");
        assert_eq!(cfg.report_path, "/var/lib/janus/report.html");
        assert_eq!(cfg.sarif_path, "/var/lib/janus/report.sarif");
        assert_eq!(cfg.execution_mode, "active");
        assert_eq!(cfg.scan_roots, ["/srv/one", "/srv/two", "/srv/three"]);
        assert_eq!(cfg.command_signing_key, "environment-signing-key");
        assert!(cfg.auto_update);
        assert_eq!(cfg.update_check_interval_seconds, 300);
        assert_eq!(cfg.update_channel, "canary");
    }

    #[test]
    fn auto_update_defaults_off_and_invalid_interval_is_rejected() {
        let _env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let config_path = files.config(valid_config());
        let cfg = AgentConfig::load(&config_path).expect("default config");
        assert!(!cfg.auto_update);
        assert_eq!(
            cfg.update_check_interval_seconds,
            crate::update::DEFAULT_UPDATE_CHECK_INTERVAL_SECONDS
        );
        assert_eq!(cfg.update_channel, "stable");

        let mut bad = valid_config();
        bad.update_check_interval_seconds = 5;
        let bad_path = files.config(bad);
        let err = AgentConfig::load(&bad_path).expect_err("interval below minimum must fail");
        assert!(err.to_string().contains("update_check_interval_seconds"));

        for bad_channel in ["", "Canary", "bad channel", "-leading", "x/y"] {
            let mut bad = valid_config();
            bad.update_channel = bad_channel.to_string();
            let bad_path = files.config(bad);
            let err = AgentConfig::load(&bad_path).expect_err("invalid update_channel must fail");
            assert!(
                err.to_string().contains("update_channel"),
                "unexpected error for {bad_channel:?}: {err}"
            );
        }
    }

    #[test]
    fn signing_key_file_takes_precedence_and_strips_line_endings() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let config_path = files.config(valid_config());
        let key_path = files.write("signing-key", "file-signing-key  \r\n");

        env.set(ENV_COMMAND_SIGNING_KEY, "environment-signing-key");
        env.set(ENV_COMMAND_SIGNING_KEY_FILE, &key_path);

        let cfg = AgentConfig::load(config_path).expect("load file signing key");

        assert_eq!(cfg.command_signing_key, "file-signing-key  ");
    }

    #[test]
    fn signing_key_file_in_toml_resolves_relative_to_config() {
        let _env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let _key_path = files.write("signing-key", "toml-file-signing-key\r\n");
        let mut cfg = valid_config();
        cfg.command_signing_key.clear();
        cfg.command_signing_key_file = Some("signing-key".to_string());
        let config_path = files.config(cfg);

        let loaded = AgentConfig::load(config_path).expect("load TOML signing key file");
        assert_eq!(loaded.command_signing_key, "toml-file-signing-key");
    }

    #[test]
    fn toml_can_omit_inline_key_when_signing_key_file_is_set() {
        let _env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let _key_path = files.write("signing-key", "file-only-signing-key\r\n");
        let mut cfg = valid_config();
        cfg.command_signing_key.clear();
        cfg.command_signing_key_file = Some("signing-key".to_string());
        let raw = toml::to_string(&cfg).expect("serialize config");
        let raw = raw
            .lines()
            .filter(|line| !line.starts_with("command_signing_key = "))
            .collect::<Vec<_>>()
            .join("\n");
        let config_path = files.write("agent-file-only.toml", &raw);
        let loaded =
            AgentConfig::load(config_path).expect("load config with only command_signing_key_file");
        assert_eq!(loaded.command_signing_key, "file-only-signing-key");
    }

    #[test]
    fn missing_toml_signing_key_file_is_reported() {
        let _env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let mut cfg = valid_config();
        cfg.command_signing_key.clear();
        cfg.command_signing_key_file = Some("missing-signing-key".to_string());
        let config_path = files.config(cfg);

        let err = AgentConfig::load(config_path).expect_err("missing TOML key file must fail");
        assert!(err.to_string().contains("read command_signing_key_file"));
    }

    #[test]
    fn overrides_are_applied_before_validation() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let mut cfg = valid_config();
        cfg.controller_endpoint.clear();
        cfg.command_signing_key.clear();
        cfg.scan_roots.clear();
        let config_path = files.config(cfg);

        env.set(ENV_CONTROLLER_ENDPOINT, "http://controller:50051");
        env.set(ENV_COMMAND_SIGNING_KEY, "environment-signing-key");
        env.set(ENV_SCAN_ROOTS, "/srv/source");

        AgentConfig::load(config_path).expect("environment repairs invalid TOML values");
    }

    #[test]
    fn empty_scan_roots_override_is_rejected() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let config_path = files.config(valid_config());

        env.set(ENV_SCAN_ROOTS, " , , ");

        let error = AgentConfig::load(config_path).expect_err("empty scan roots must fail");

        assert!(error
            .to_string()
            .contains("at least one scan_root is required"));
    }

    #[test]
    fn missing_signing_key_file_is_reported() {
        let env = EnvironmentGuard::clean();
        let files = TestFiles::new();
        let config_path = files.config(valid_config());
        let missing = files.root.join("missing-key");

        env.set(ENV_COMMAND_SIGNING_KEY_FILE, &missing);

        let error = AgentConfig::load(config_path).expect_err("missing key file must fail");

        assert!(error
            .to_string()
            .contains("read JANUS_COMMAND_SIGNING_KEY_FILE"));
    }
}

#[cfg(test)]
mod enrollment_tests {
    use super::*;

    fn lock_env() -> std::sync::MutexGuard<'static, ()> {
        super::TEST_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn temp_dir() -> std::path::PathBuf {
        let dir = env::temp_dir().join(format!("janus-enroll-test-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn write_config(dir: &std::path::Path, cfg: &AgentConfig) -> std::path::PathBuf {
        let path = dir.join("agent.toml");
        fs::write(&path, toml::to_string(cfg).expect("serialize config")).expect("write config");
        path
    }

    fn base_config(dir: &std::path::Path) -> AgentConfig {
        AgentConfig {
            controller_endpoint: "https://127.0.0.1:29443".to_string(),
            cache_path: dir.join("state").join("agent.db").display().to_string(),
            host_uuid_path: dir.join("state").join("host-id").display().to_string(),
            scan_roots: vec![dir.display().to_string()],
            command_signing_key: String::new(),
            ..AgentConfig::default()
        }
    }

    #[test]
    fn credentials_file_allows_missing_shared_signing_key() {
        let _lock = lock_env();
        let dir = temp_dir();
        let cfg = AgentConfig {
            agent_credentials_path: Some(dir.join("creds.json").display().to_string()),
            ..base_config(&dir)
        };
        cfg.save_agent_credentials(
            "agent-123",
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "acme",
        )
        .expect("save credentials");
        let loaded = AgentConfig::load(write_config(&dir, &cfg)).expect("load config");
        assert_eq!(loaded.agent_id.as_deref(), Some("agent-123"));
        assert_eq!(
            loaded.agent_key.as_deref(),
            Some("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789")
        );
        assert!(loaded.command_signing_key.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_credentials_path_lives_beside_cache() {
        let _lock = lock_env();
        let dir = temp_dir();
        let cfg = base_config(&dir);
        let cfg = AgentConfig {
            agent_id: Some("agent-1".to_string()),
            agent_key: Some("key".to_string()),
            ..cfg
        };
        cfg.save_agent_credentials("agent-1", "key-material", "default")
            .expect("save creds");
        assert!(dir.join("state").join("agent-credentials.json").is_file());
        let reparsed = AgentConfig {
            agent_id: None,
            agent_key: None,
            ..base_config(&dir)
        };
        let loaded = AgentConfig::load(write_config(&dir, &reparsed)).expect("load config");
        assert_eq!(loaded.agent_id.as_deref(), Some("agent-1"));
        assert_eq!(loaded.agent_key.as_deref(), Some("key-material"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_signing_key_is_rejected_without_identity_or_token() {
        let _lock = lock_env();
        let dir = temp_dir();
        let cfg = base_config(&dir);
        let err = AgentConfig::load(write_config(&dir, &cfg)).expect_err("must fail");
        assert!(err.to_string().contains("command_signing_key is required"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enrollment_token_allows_startup_without_shared_key() {
        let _lock = lock_env();
        let dir = temp_dir();
        let token_file = dir.join("enroll.token");
        fs::write(&token_file, "one-time-token-value\n").expect("write token");
        let cfg = AgentConfig {
            enrollment_token_file: Some(token_file.display().to_string()),
            ..base_config(&dir)
        };
        let loaded = AgentConfig::load(write_config(&dir, &cfg)).expect("load config");
        assert_eq!(
            loaded.enrollment_token.as_deref(),
            Some("one-time-token-value")
        );
        assert!(loaded.command_signing_key.is_empty());
        assert!(!loaded.has_agent_identity());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_identity_requires_companion_or_token() {
        let _lock = lock_env();
        let dir = temp_dir();
        let cfg = AgentConfig {
            agent_id: Some("agent-only".to_string()),
            ..base_config(&dir)
        };
        let err = AgentConfig::load(write_config(&dir, &cfg)).expect_err("must fail");
        assert!(err.to_string().contains("agent_id and agent_key"));
        let _ = fs::remove_dir_all(&dir);
    }
}
