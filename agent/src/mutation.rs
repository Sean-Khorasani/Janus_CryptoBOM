use crate::discovery::network::{extract_named_group, parse_x509_der};
use crate::{
    config::AgentConfig,
    proto::{MigrationCommand, MigrationState, MigrationStatusReport},
};
use anyhow::{Context, Result};
use diffy::{apply, Patch};
#[cfg(target_os = "windows")]
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::process::Command;
use x509_parser::prelude::FromDer;

#[derive(Clone)]
pub struct MutationEngine {
    cfg: AgentConfig,
    adapter_command_dir: Option<PathBuf>,
    ledger: Option<crate::storage::OfflineStore>,
}

impl MutationEngine {
    pub fn new(cfg: AgentConfig) -> Self {
        Self {
            cfg,
            adapter_command_dir: None,
            ledger: None,
        }
    }

    pub fn with_command_ledger(mut self, ledger: crate::storage::OfflineStore) -> Self {
        self.ledger = Some(ledger);
        self
    }

    pub async fn execute(&self, cmd: MigrationCommand) -> MigrationStatusReport {
        if let Some(ledger) = &self.ledger {
            if ledger
                .command_already_executed(&cmd.command_id)
                .unwrap_or(false)
            {
                return report(
                    &cmd,
                    MigrationState::Failed,
                    false,
                    "command id was already executed (replay rejected)",
                    "",
                );
            }
        }
        let result = self.execute_inner(&cmd).await;
        let rep = match result {
            Ok(output) => {
                let mut rep = report(&cmd, MigrationState::Succeeded, true, "", &output);
                if !cmd.dry_run {
                    rep.observed_tls = verify_post_migration(&cmd.target_service, &self.cfg).await;
                }
                rep
            }
            Err(err) => report(&cmd, MigrationState::Failed, false, &format!("{err:#}"), ""),
        };
        if let Some(ledger) = &self.ledger {
            let outcome = if rep.success { "succeeded" } else { "failed" };
            let _ = ledger.mark_command_executed(&cmd.command_id, outcome);
        }
        rep
    }

    async fn execute_inner(&self, cmd: &MigrationCommand) -> Result<String> {
        if self.cfg.passive() {
            anyhow::bail!("agent is in passive mode; active mutation is disabled");
        }
        if self.cfg.quarantined {
            let detail = if self.cfg.quarantine_reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", self.cfg.quarantine_reason)
            };
            anyhow::bail!(
                "agent runtime containment is active{detail}; active mutation is disabled"
            );
        }
        if cmd.host_uuid.is_empty() {
            anyhow::bail!("migration command has no host_uuid");
        }
        if let Ok(local) = fs::read_to_string(&self.cfg.host_uuid_path) {
            let local = local.trim();
            if !local.is_empty() && local != cmd.host_uuid {
                anyhow::bail!(
                    "migration command host_uuid mismatch: command targets {}, this agent is {}",
                    cmd.host_uuid,
                    local
                );
            }
        }
        if !self.verify(cmd) {
            anyhow::bail!("migration command signature verification failed");
        }
        if let Some(reason) = self.command_too_old(cmd) {
            anyhow::bail!("{reason}");
        }
        if !self
            .cfg
            .active
            .allowed_services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(&cmd.target_service))
        {
            anyhow::bail!("target service {} is not allowed", cmd.target_service);
        }
        ensure_supported_service(&cmd.target_service)?;
        self.enforce_containment_targets(cmd)?;
        if cmd
            .target_service
            .eq_ignore_ascii_case("windows-trust-store")
        {
            return self.apply_windows_trust_store(cmd).await;
        }
        if cmd
            .target_service
            .eq_ignore_ascii_case("windows-schannel-policy")
        {
            return self.apply_windows_schannel_policy(cmd).await;
        }
        let config_path = self.checked_config_path(&cmd.config_path)?;
        let original = fs::read_to_string(&config_path)
            .with_context(|| format!("read {}", config_path.display()))?;

        // Config file checksum verification (drift detection)
        if let Some(expected_checksum_entry) = cmd
            .validation_checklist
            .iter()
            .find(|val| val.starts_with("checksum="))
        {
            let expected_sha = expected_checksum_entry.trim_start_matches("checksum=");
            if !expected_sha.is_empty() {
                let mut h = Sha256::new();
                h.update(original.as_bytes());
                let actual_sha = hex::encode(h.finalize());
                if actual_sha != expected_sha {
                    anyhow::bail!(
                        "config file checksum mismatch (detected drift): expected {}, found {}",
                        expected_sha,
                        actual_sha
                    );
                }
            }
        }

        let (patched, recipe_note) = if let Some(outcome) =
            crate::recipe::apply_if_recipe(&original, &cmd.patch_unified_diff)?
        {
            if cmd.dry_run {
                return Ok(format!(
                        "dry-run accepted: service={} config={} profile={} target_kem={} target_signature={} recipe={} version={} changes={}",
                        cmd.target_service,
                        config_path.display(),
                        cmd.migration_profile,
                        cmd.target_kem,
                        cmd.target_signature,
                        outcome.recipe_id,
                        outcome.version,
                        outcome.changed
                    ));
            }
            if !outcome.changed {
                return Ok(format!(
                    "recipe {} v{} already compliant: {}",
                    outcome.recipe_id, outcome.version, outcome.summary
                ));
            }
            (
                outcome.content,
                format!(" recipe={} version={}", outcome.recipe_id, outcome.version),
            )
        } else {
            let patch = Patch::from_str(&cmd.patch_unified_diff).context("parse unified diff")?;
            let applied = apply(&original, &patch).context("apply unified diff")?;
            self.enforce_containment_content(&original, &applied)?;
            (applied, String::new())
        };

        if cmd.dry_run {
            return Ok(format!(
                "dry-run accepted: service={} config={} profile={} target_kem={} target_signature={}",
                cmd.target_service,
                config_path.display(),
                cmd.migration_profile,
                cmd.target_kem,
                cmd.target_signature
            ));
        }

        fs::create_dir_all(&self.cfg.active.backup_dir).context("create backup directory")?;
        let backup_path = self.backup_path(&config_path, cmd);
        atomic_write(&backup_path, original.as_bytes(), Some(&config_path))
            .with_context(|| format!("write backup {}", backup_path.display()))?;
        atomic_write(&config_path, patched.as_bytes(), Some(&config_path))
            .with_context(|| format!("write patched {}", config_path.display()))?;

        if let Err(err) = self.validate(&cmd.target_service, &config_path).await {
            rollback_file(&config_path, &backup_path)?;
            anyhow::bail!("validation failed and rollback restored backup: {err:#}");
        }

        if let Err(err) = self.reload(&cmd.target_service).await {
            rollback_file(&config_path, &backup_path)?;
            self.reload(&cmd.target_service)
                .await
                .context("reload restored configuration after rollback")?;
            anyhow::bail!("reload failed and rollback restored backup: {err:#}");
        }

        if !cmd.dry_run && !self.cfg.network_targets.is_empty() {
            let has_tls_targets = self.cfg.network_targets.iter().any(|t| !t.ends_with(":80"));
            if has_tls_targets
                && verify_post_migration(&cmd.target_service, &self.cfg)
                    .await
                    .is_none()
            {
                rollback_file(&config_path, &backup_path)?;
                self.reload(&cmd.target_service)
                    .await
                    .context("reload restored configuration after rollback")?;
                anyhow::bail!(
                    "post-migration TLS handshake verification failed; rollback restored backup"
                );
            }
        }

        Ok(format!(
            "migration applied: service={} config={} backup={}{}",
            cmd.target_service,
            config_path.display(),
            backup_path.display(),
            recipe_note
        ))
    }

    fn verify(&self, cmd: &MigrationCommand) -> bool {
        let canonical = canonical_command(cmd);

        // CA-chained command trust (WP-029 P3) takes precedence when a command Root CA is
        // bundled: require a janus-sig-v2 envelope whose leaf cert chains to that root.
        // Fail closed if the configured root can't be loaded (rejects rather than downgrading).
        if let Some(path) = self
            .cfg
            .command_root_ca
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let root_der = match crate::command_cert::read_cert_der(path) {
                Some(d) => d,
                None => return false,
            };
            return crate::command_sig::verify_command_v2(
                &cmd.signed_directive,
                canonical.as_bytes(),
                self.cfg.command_signing_key.as_bytes(),
                &root_der,
            );
        }

        // HMAC baseline (mandatory) + optional ML-DSA layer when the operator pinned the
        // server's command-signing public-key fingerprint (command_pqc_fingerprint).
        let fp = self.cfg.command_pqc_fingerprint.trim();
        let pinned = if fp.is_empty() { None } else { Some(fp) };
        crate::command_sig::verify_command(
            &cmd.signed_directive,
            canonical.as_bytes(),
            self.cfg.command_signing_key.as_bytes(),
            pinned,
        )
    }

    /// Replay-window guard (REM-3): rejects a command whose `issued_at_unix` is older
    /// than `max_command_age_seconds`, or more than that far in the future (clock skew /
    /// forgery). Returns `Some(reason)` when the command should be rejected. A
    /// `max_command_age_seconds` of 0 disables the check. The signature already
    /// authenticates the command; this bounds how long a captured one stays usable.
    fn command_too_old(&self, cmd: &MigrationCommand) -> Option<String> {
        let max_age = self.cfg.max_command_age_seconds;
        if max_age <= 0 {
            return None;
        }
        if cmd.issued_at_unix <= 0 {
            return Some(
                "migration command has no issued_at_unix timestamp; rejecting (replay-window guard)"
                    .to_string(),
            );
        }
        let age = now() - cmd.issued_at_unix;
        if age > max_age {
            return Some(format!(
                "migration command is {age}s old (max {max_age}s); rejecting as possible replay"
            ));
        }
        if age < -max_age {
            return Some(format!(
                "migration command was issued {}s in the future (max skew {max_age}s); rejecting",
                -age
            ));
        }
        None
    }

    /// Enforces the active crisis-containment policy against the command's
    /// requested target algorithms (safe PQC tokens are exempt).
    fn enforce_containment_targets(&self, cmd: &MigrationCommand) -> Result<()> {
        if self.cfg.denied_algorithms.is_empty() {
            return Ok(());
        }
        for (field, value) in [
            ("target_kem", cmd.target_kem.as_str()),
            ("target_signature", cmd.target_signature.as_str()),
        ] {
            if containment_denied(value, &self.cfg.denied_algorithms) {
                anyhow::bail!(
                    "containment policy {} denies command {} {} (patterns: {})",
                    self.cfg.containment_policy_version,
                    field,
                    value,
                    self.cfg.denied_algorithms.join(",")
                );
            }
        }
        Ok(())
    }

    /// Enforces the active containment policy against configuration lines newly
    /// introduced by a unified-diff patch. Deterministic recipes are signed
    /// server-authored transformations and checked via their target algorithms
    /// only.
    fn enforce_containment_content(&self, original: &str, patched: &str) -> Result<()> {
        if self.cfg.denied_algorithms.is_empty() {
            return Ok(());
        }
        if let Some(pattern) = added_denied_pattern(original, patched, &self.cfg.denied_algorithms)
        {
            anyhow::bail!(
                "containment policy {} denies configuration change introducing {}",
                self.cfg.containment_policy_version,
                pattern
            );
        }
        Ok(())
    }

    fn checked_config_path(&self, raw: &str) -> Result<PathBuf> {
        let path = PathBuf::from(raw);
        let canonical = path
            .canonicalize()
            .with_context(|| format!("canonicalize {raw}"))?;

        // Allowlist, not blocklist (SEC): only known configuration file types may
        // be mutated. A blocklist silently permitted scripts/units with no
        // extension (e.g. ~/.bashrc) or unlisted dangerous types. The allowed
        // extensions cover the supported services (nginx/apache/ssh) plus common
        // config formats; ALLOWED_NO_EXT_NAMES covers config files that
        // legitimately have no extension (OpenSSH's sshd_config/ssh_config).
        const ALLOWED_EXTENSIONS: &[&str] = &[
            "conf",
            "config",
            "cnf",
            "json",
            "toml",
            "yaml",
            "yml",
            "xml",
            "ini",
            "properties",
        ];
        const ALLOWED_NO_EXT_NAMES: &[&str] = &["sshd_config", "ssh_config", "java.security"];
        let file_name = canonical.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let permitted = if ALLOWED_NO_EXT_NAMES.contains(&file_name) {
            true
        } else {
            match canonical.extension().and_then(|s| s.to_str()) {
                Some(ext) => ALLOWED_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()),
                None => false,
            }
        };
        if !permitted {
            anyhow::bail!(
                "mutation blocked: target {} is not an allowed configuration file type",
                canonical.display()
            );
        }

        for root in &self.cfg.active.allowed_config_roots {
            let root = PathBuf::from(root)
                .canonicalize()
                .with_context(|| format!("canonicalize root {root}"))?;
            if canonical.starts_with(root) {
                return Ok(canonical);
            }
        }
        anyhow::bail!("{raw} is outside allowed_config_roots")
    }

    fn backup_path(&self, config_path: &Path, cmd: &MigrationCommand) -> PathBuf {
        let safe_name = config_path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .replace(|c: char| !c.is_ascii_alphanumeric() && c != '.', "_");
        PathBuf::from(&self.cfg.active.backup_dir)
            .join(format!("{}.{}.bak", safe_name, cmd.command_id))
    }

    async fn validate(&self, service: &str, config_path: &Path) -> Result<String> {
        let config_path_display = config_path.display().to_string();
        let candidates: Vec<(&str, Vec<String>)> = match service.to_ascii_lowercase().as_str() {
            "java-security" => {
                let content = fs::read_to_string(config_path)
                    .with_context(|| format!("read {} for validation", config_path.display()))?;
                validate_java_security_properties(&content)?;
                return Ok("java security properties syntax OK".to_string());
            }
            "openssl" => {
                let content = fs::read_to_string(config_path)
                    .with_context(|| format!("read {} for validation", config_path.display()))?;
                validate_openssl_config(&content)?;
                return Ok("openssl configuration syntax OK".to_string());
            }
            "nginx" => vec![("nginx", vec!["-t".into(), "-c".into(), config_path_display])],
            "apache" => vec![
                ("apachectl", vec!["configtest".into()]),
                ("apache2ctl", vec!["configtest".into()]),
                ("httpd", vec!["-t".into()]),
            ],
            "ssh" => vec![("sshd", vec!["-t".into(), "-f".into(), config_path_display])],
            other => anyhow::bail!("no validator for service {other}"),
        };
        self.run_adapter_candidates(&candidates).await
    }

    async fn reload(&self, service: &str) -> Result<String> {
        let candidates: Vec<(&str, Vec<String>)> =
            match service.to_ascii_lowercase().as_str() {
                "java-security" => {
                    return Ok(
                        "java security properties written; restart Java processes to apply changes"
                            .to_string(),
                    )
                }
                "openssl" => return Ok(
                    "openssl configuration written; restart TLS services using it to apply changes"
                        .to_string(),
                ),
                "nginx" => vec![
                    ("nginx", vec!["-s".into(), "reload".into()]),
                    ("systemctl", vec!["reload".into(), "nginx".into()]),
                    ("service", vec!["nginx".into(), "reload".into()]),
                ],
                "apache" => vec![
                    ("apachectl", vec!["graceful".into()]),
                    ("apache2ctl", vec!["graceful".into()]),
                    ("systemctl", vec!["reload".into(), "apache2".into()]),
                    ("systemctl", vec!["reload".into(), "httpd".into()]),
                ],
                "ssh" if cfg!(target_os = "windows") => {
                    vec![("powershell", vec!["Restart-Service".into(), "sshd".into()])]
                }
                "ssh" => vec![
                    ("systemctl", vec!["reload".into(), "sshd".into()]),
                    ("systemctl", vec!["reload".into(), "ssh".into()]),
                    ("service", vec!["sshd".into(), "reload".into()]),
                    ("service", vec!["ssh".into(), "reload".into()]),
                ],
                other => anyhow::bail!("no reloader for service {other}"),
            };
        self.run_adapter_candidates(&candidates).await
    }

    async fn run_adapter_candidates(&self, candidates: &[(&str, Vec<String>)]) -> Result<String> {
        let mut failures = Vec::new();
        for (program, args) in candidates {
            match self.run_adapter(program, args).await {
                Ok(output) => return Ok(output),
                Err(err) => failures.push(format!("{program}: {err:#}")),
            }
        }
        anyhow::bail!("no adapter command succeeded: {}", failures.join("; "))
    }

    async fn run_adapter(&self, program: &str, args: &[String]) -> Result<String> {
        let program = self
            .adapter_command_dir
            .as_ref()
            .map(|dir| dir.join(program).display().to_string())
            .unwrap_or_else(|| program.to_string());
        run(&program, args).await
    }

    #[cfg(test)]
    fn with_adapter_command_dir(mut self, dir: PathBuf) -> Self {
        self.adapter_command_dir = Some(dir);
        self
    }

    async fn apply_windows_trust_store(&self, cmd: &MigrationCommand) -> Result<String> {
        let request = parse_windows_trust_store_request(&cmd.patch_unified_diff, &cmd.config_path)?;
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (&request, cmd, self);
            anyhow::bail!("windows-trust-store mutation is only available on Windows");
        }

        #[cfg(target_os = "windows")]
        {
            let store = request.store.clone();
            if cmd.dry_run {
                return Ok(match &request.replace_thumbprint {
                    Some(old) => format!(
                        "dry-run accepted: import certificate {} into Windows store {} and remove old thumbprint {}",
                        request.thumbprint_sha1, store, old
                    ),
                    None => format!(
                        "dry-run accepted: import certificate {} into Windows store {}",
                        request.thumbprint_sha1, store
                    ),
                });
            }

            fs::create_dir_all(&self.cfg.active.backup_dir).context("create backup directory")?;
            let cert_path = PathBuf::from(&self.cfg.active.backup_dir)
                .join(format!("janus-cert-{}.cer", cmd.command_id));
            fs::write(&cert_path, request.certificate_pem.as_bytes())
                .with_context(|| format!("write certificate payload {}", cert_path.display()))?;

            let import_script = format!(
                "$cert = Import-Certificate -FilePath '{}' -CertStoreLocation 'Cert:\\{}'; $cert.Thumbprint",
                ps_escape(&cert_path.display().to_string()),
                ps_escape(&store)
            );
            let thumbprint = run(
                "powershell",
                &[
                    "-NoProfile".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-Command".into(),
                    import_script,
                ],
            )
            .await?
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or_default()
            .to_string();

            if thumbprint.is_empty() {
                anyhow::bail!("certificate import did not return a thumbprint");
            }
            if !thumbprint.eq_ignore_ascii_case(&request.thumbprint_sha1) {
                let _ = rollback_windows_cert(&store, &thumbprint).await;
                anyhow::bail!(
                    "imported certificate thumbprint {} did not match expected {}",
                    thumbprint,
                    request.thumbprint_sha1
                );
            }

            let old_backup_path = PathBuf::from(&self.cfg.active.backup_dir)
                .join(format!("janus-cert-old-{}.cer", cmd.command_id));
            let mut removed_old: Option<String> = None;
            if let Some(old_thumb) = &request.replace_thumbprint {
                let export_script = format!(
                    "$old = Get-Item 'Cert:\\{}\\{}' -ErrorAction Stop; Export-Certificate -Cert $old -FilePath '{}' -Force | Out-Null; Remove-Item -Path 'Cert:\\{}\\{}' -Force; 'exported'",
                    ps_escape(&store),
                    ps_escape(old_thumb),
                    ps_escape(&old_backup_path.display().to_string()),
                    ps_escape(&store),
                    ps_escape(old_thumb)
                );
                if let Err(err) = run(
                    "powershell",
                    &[
                        "-NoProfile".into(),
                        "-ExecutionPolicy".into(),
                        "Bypass".into(),
                        "-Command".into(),
                        export_script,
                    ],
                )
                .await
                {
                    let _ = rollback_windows_cert(&store, &thumbprint).await;
                    anyhow::bail!(
                        "failed to export/remove old certificate {} and rolled back import: {err:#}",
                        old_thumb
                    );
                }
                removed_old = Some(old_thumb.clone());
            }

            let mut validate_script = format!(
                "$ok = Test-Path 'Cert:\\{}\\{}'",
                ps_escape(&store),
                ps_escape(&thumbprint)
            );
            if let Some(old_thumb) = &removed_old {
                validate_script.push_str(&format!(
                    "; if (Test-Path 'Cert:\\{}\\{}') {{ $ok = $false }}",
                    ps_escape(&store),
                    ps_escape(old_thumb)
                ));
            }
            validate_script.push_str("; if ($ok) { 'present' } else { exit 20 }");
            if let Err(err) = run(
                "powershell",
                &[
                    "-NoProfile".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-Command".into(),
                    validate_script,
                ],
            )
            .await
            {
                let _ = rollback_windows_cert(&store, &thumbprint).await;
                if removed_old.is_some() && old_backup_path.exists() {
                    let _ = restore_windows_cert_from_backup(&store, &old_backup_path).await;
                }
                anyhow::bail!("certificate validation failed and rollback was attempted: {err:#}");
            }

            if !self.cfg.network_targets.is_empty() {
                let has_tls_targets = self.cfg.network_targets.iter().any(|t| !t.ends_with(":80"));
                if has_tls_targets
                    && verify_post_migration(&cmd.target_service, &self.cfg)
                        .await
                        .is_none()
                {
                    let _ = rollback_windows_cert(&store, &thumbprint).await;
                    if removed_old.is_some() && old_backup_path.exists() {
                        let _ = restore_windows_cert_from_backup(&store, &old_backup_path).await;
                    }
                    anyhow::bail!("post-migration TLS handshake verification failed; certificate import rolled back");
                }
            }

            Ok(match removed_old {
                Some(old) => format!(
                    "certificate imported into Windows store {} with thumbprint {} and rotated out old thumbprint {}",
                    store, thumbprint, old
                ),
                None => format!(
                    "certificate imported into Windows store {} with thumbprint {}",
                    store, thumbprint
                ),
            })
        }
    }

    async fn apply_windows_schannel_policy(&self, cmd: &MigrationCommand) -> Result<String> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = cmd;
            anyhow::bail!("windows-schannel-policy mutation is only available on Windows");
        }

        #[cfg(target_os = "windows")]
        {
            let changes: Vec<RegistryDwordChange> = serde_json::from_str(&cmd.patch_unified_diff)
                .context("parse Schannel JSON payload")?;
            if changes.is_empty() {
                anyhow::bail!("Schannel JSON payload must include at least one registry change");
            }
            for change in &changes {
                validate_schannel_change(change)?;
            }
            if cmd.dry_run {
                return Ok(format!(
                    "dry-run accepted: {} Schannel registry changes",
                    changes.len()
                ));
            }

            let mut rollback = Vec::<RegistryDwordRollback>::new();
            for change in &changes {
                rollback.push(read_registry_dword(change).await.unwrap_or_else(|_| {
                    RegistryDwordRollback {
                        path: change.path.clone(),
                        name: change.name.clone(),
                        existed: false,
                        value: 0,
                    }
                }));
            }

            for change in &changes {
                if let Err(err) = write_registry_dword(change).await {
                    let _ = rollback_registry_dwords(&rollback).await;
                    anyhow::bail!(
                        "Schannel registry update failed and rollback was attempted: {err:#}"
                    );
                }
            }

            if !self.cfg.network_targets.is_empty() {
                let has_tls_targets = self.cfg.network_targets.iter().any(|t| !t.ends_with(":80"));
                if has_tls_targets {
                    if verify_post_migration(&cmd.target_service, &self.cfg)
                        .await
                        .is_none()
                    {
                        let _ = rollback_registry_dwords(&rollback).await;
                        anyhow::bail!("post-migration TLS handshake verification failed; Schannel registry update rolled back");
                    }
                }
            }

            Ok(format!(
                "applied {} Schannel registry changes",
                changes.len()
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsTrustStoreRequest {
    store: String,
    certificate_pem: String,
    thumbprint_sha1: String,
    replace_thumbprint: Option<String>,
}

fn normalize_windows_thumbprint(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':' && *c != '-')
        .collect();
    if cleaned.len() != 40 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        anyhow::bail!("replace_thumbprint must be a 40-character hex SHA-1 thumbprint");
    }
    Ok(cleaned.to_ascii_uppercase())
}

fn validate_windows_trust_store_pem(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 * 1024 {
        anyhow::bail!("windows-trust-store certificate PEM must be 1-65536 bytes");
    }
    if trimmed.to_ascii_uppercase().contains("PRIVATE KEY") {
        anyhow::bail!("windows-trust-store payload must not contain private key material");
    }
    if !trimmed.starts_with("-----BEGIN CERTIFICATE-----")
        || !trimmed.ends_with("-----END CERTIFICATE-----")
        || trimmed.matches("-----BEGIN ").count() != 1
        || trimmed.matches("-----END ").count() != 1
    {
        anyhow::bail!(
            "windows-trust-store certificate payload must contain exactly one PEM CERTIFICATE block"
        );
    }
    let (_, pem) = x509_parser::pem::parse_x509_pem(trimmed.as_bytes())
        .map_err(|err| anyhow::anyhow!("parse PEM certificate: {err:?}"))?;
    if !pem.label.eq_ignore_ascii_case("CERTIFICATE") {
        anyhow::bail!("windows-trust-store payload must be a CERTIFICATE PEM block");
    }
    x509_parser::certificate::X509Certificate::from_der(&pem.contents)
        .map_err(|err| anyhow::anyhow!("parse X.509 certificate: {err:?}"))?;
    let digest = Sha1::digest(&pem.contents);
    Ok((trimmed.to_string(), hex::encode_upper(digest)))
}

fn parse_windows_trust_store_request(
    payload: &str,
    config_path: &str,
) -> Result<WindowsTrustStoreRequest> {
    if payload.len() > 128 * 1024 {
        anyhow::bail!("windows-trust-store payload exceeds 131072 bytes");
    }
    let trimmed = payload.trim();
    if trimmed.starts_with('{') {
        let doc: serde_json::Value =
            serde_json::from_str(trimmed).context("parse windows trust store recipe")?;
        let schema = doc
            .get("schema")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        if schema != crate::recipe::RECIPE_SCHEMA_V1 {
            anyhow::bail!("unsupported recipe schema {schema:?}");
        }
        let recipe_id = doc
            .get("recipe_id")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("");
        let version = doc
            .get("version")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if recipe_id != "windows.trust_store_certificate" || version != 1 {
            anyhow::bail!("unsupported recipe {recipe_id} v{version}");
        }
        let params = doc
            .get("parameters")
            .and_then(serde_json::Value::as_object)
            .context("windows trust store recipe requires parameters")?;
        for key in params.keys() {
            if !matches!(
                key.as_str(),
                "store" | "certificate_pem" | "replace_thumbprint"
            ) {
                anyhow::bail!("unsupported windows trust store recipe parameter {key}");
            }
        }
        let store_raw = params
            .get("store")
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(config_path);
        let store = normalize_windows_store(store_raw)?;
        let cert_raw = params
            .get("certificate_pem")
            .and_then(serde_json::Value::as_str)
            .context("windows trust store recipe requires certificate_pem")?;
        let (pem, thumbprint_sha1) = validate_windows_trust_store_pem(cert_raw)?;
        let replace_thumbprint = match params.get("replace_thumbprint") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(raw)) if raw.trim().is_empty() => None,
            Some(serde_json::Value::String(raw)) => Some(normalize_windows_thumbprint(raw)?),
            _ => anyhow::bail!("replace_thumbprint must be a 40-character hex SHA-1 thumbprint"),
        };
        if replace_thumbprint.as_deref() == Some(thumbprint_sha1.as_str()) {
            anyhow::bail!(
                "replace_thumbprint must differ from the imported certificate thumbprint"
            );
        }
        Ok(WindowsTrustStoreRequest {
            store,
            certificate_pem: pem,
            thumbprint_sha1,
            replace_thumbprint,
        })
    } else {
        let store = normalize_windows_store(config_path)?;
        let (pem, thumbprint_sha1) = validate_windows_trust_store_pem(payload)?;
        Ok(WindowsTrustStoreRequest {
            store,
            certificate_pem: pem,
            thumbprint_sha1,
            replace_thumbprint: None,
        })
    }
}

fn ensure_supported_service(service: &str) -> Result<()> {
    match service.to_ascii_lowercase().as_str() {
        "nginx"
        | "apache"
        | "ssh"
        | "java-security"
        | "openssl"
        | "windows-trust-store"
        | "windows-schannel-policy" => Ok(()),
        other => anyhow::bail!("no migration adapter for service {other}"),
    }
}

fn validate_java_security_properties(content: &str) -> Result<()> {
    let mut continuation = false;
    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        if continuation {
            if line.trim().is_empty() {
                anyhow::bail!(
                    "java security properties line {} is empty inside a line continuation",
                    index + 1
                );
            }
            continuation = line.ends_with('\\');
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }
        match trimmed.find(|c: char| c == '=' || c == ':' || c.is_whitespace()) {
            None => anyhow::bail!(
                "java security properties line {} is missing a key/value separator",
                index + 1
            ),
            Some(0) => anyhow::bail!(
                "java security properties line {} has an empty key",
                index + 1
            ),
            Some(_) => {}
        }
        continuation = line.ends_with('\\');
    }
    if continuation {
        anyhow::bail!("java security properties end with a dangling line continuation");
    }
    Ok(())
}

fn validate_openssl_config(content: &str) -> Result<()> {
    for (index, raw) in content.lines().enumerate() {
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(include) = trimmed.strip_prefix(".include") {
            if include.trim().is_empty() {
                anyhow::bail!(
                    "openssl config line {} has an empty .include path",
                    index + 1
                );
            }
            continue;
        }
        if trimmed.starts_with('[') {
            if !trimmed.ends_with(']')
                || trimmed.len() < 3
                || trimmed[1..trimmed.len() - 1].trim().is_empty()
            {
                anyhow::bail!(
                    "openssl config line {} has an invalid section header",
                    index + 1
                );
            }
            continue;
        }
        match line.find('=') {
            Some(eq) if !line[..eq].trim().is_empty() => {}
            Some(_) => anyhow::bail!("openssl config line {} has an empty key", index + 1),
            None => anyhow::bail!(
                "openssl config line {} is neither a section header nor key = value",
                index + 1
            ),
        }
    }
    Ok(())
}

const CONTAINMENT_SAFE_TOKENS: &[&str] = &["ML-KEM", "ML-DSA", "SLH-DSA", "X25519MLKEM", "MLKEM"];

fn safe_containment_value(value: &str) -> bool {
    let upper = value.to_ascii_uppercase();
    CONTAINMENT_SAFE_TOKENS
        .iter()
        .any(|token| upper.contains(token))
}

fn containment_denied(value: &str, denied: &[String]) -> bool {
    let upper = value.trim().to_ascii_uppercase();
    if upper.is_empty() || safe_containment_value(&upper) {
        return false;
    }
    denied.iter().any(|pattern| {
        let p = pattern.trim().to_ascii_uppercase();
        !p.is_empty() && upper.contains(&p)
    })
}

fn line_denied_pattern(line: &str, denied: &[String]) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with(';')
        || trimmed.starts_with("//")
    {
        return None;
    }
    let upper = trimmed.to_ascii_uppercase();
    if safe_containment_value(&upper) {
        return None;
    }
    for raw in denied {
        let pattern = raw.trim();
        if pattern.is_empty() {
            continue;
        }
        let needle = pattern.to_ascii_uppercase();
        if safe_containment_value(&needle) {
            continue;
        }
        let mut offset = 0;
        while let Some(rel) = upper[offset..].find(&needle) {
            let abs = offset + rel;
            // OpenSSL cipher strings negate/remove algorithms with `!`/`-`.
            let negated = abs > 0 && matches!(upper.as_bytes()[abs - 1], b'!' | b'-');
            if !negated {
                return Some(pattern.to_string());
            }
            offset = abs + needle.len();
        }
    }
    None
}

fn added_denied_pattern(original: &str, patched: &str, denied: &[String]) -> Option<String> {
    let original_lines: std::collections::HashSet<&str> = original.lines().collect();
    for line in patched.lines() {
        if original_lines.contains(line) {
            continue;
        }
        if let Some(pattern) = line_denied_pattern(line, denied) {
            return Some(pattern);
        }
    }
    None
}

fn atomic_write(path: &Path, contents: &[u8], permission_source: Option<&Path>) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;

    let temp_path = parent.join(format!(
        ".{}.janus-{}.tmp",
        path.file_name().unwrap_or_default().to_string_lossy(),
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp_path)
            .with_context(|| format!("create {}", temp_path.display()))?;
        if let Some(source) = permission_source {
            let permissions = fs::metadata(source)
                .with_context(|| format!("read metadata {}", source.display()))?
                .permissions();
            file.set_permissions(permissions)
                .with_context(|| format!("set permissions {}", temp_path.display()))?;
        }
        file.write_all(contents)
            .with_context(|| format!("write {}", temp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync {}", temp_path.display()))?;
        drop(file);
        fs::rename(&temp_path, path).with_context(|| format!("replace {}", path.display()))?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn rollback_file(config_path: &Path, backup_path: &Path) -> Result<()> {
    let original = fs::read(backup_path)
        .with_context(|| format!("read rollback backup {}", backup_path.display()))?;
    atomic_write(config_path, &original, Some(backup_path))
        .with_context(|| format!("restore {}", config_path.display()))
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<()> {
    fs::File::open(path)
        .with_context(|| format!("open directory {}", path.display()))?
        .sync_all()
        .with_context(|| format!("sync directory {}", path.display()))
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(target_os = "windows")]
#[derive(Debug, Deserialize)]
struct RegistryDwordChange {
    path: String,
    name: String,
    value: u32,
}

#[cfg(target_os = "windows")]
struct RegistryDwordRollback {
    path: String,
    name: String,
    existed: bool,
    value: u32,
}

#[cfg(target_os = "windows")]
fn validate_schannel_change(change: &RegistryDwordChange) -> Result<()> {
    let path_upper = change.path.to_ascii_uppercase();
    if !path_upper
        .starts_with("HKLM\\SYSTEM\\CURRENTCONTROLSET\\CONTROL\\SECURITYPROVIDERS\\SCHANNEL")
    {
        anyhow::bail!("registry path is outside Schannel policy: {}", change.path);
    }
    if change.name != "Enabled" && change.name != "DisabledByDefault" {
        anyhow::bail!("only Enabled and DisabledByDefault DWORD values are supported");
    }
    if change.value > 1 {
        anyhow::bail!("Schannel DWORD value must be 0 or 1");
    }
    Ok(())
}

#[cfg(target_os = "windows")]
async fn read_registry_dword(change: &RegistryDwordChange) -> Result<RegistryDwordRollback> {
    let output = run(
        "reg",
        &[
            "query".into(),
            change.path.clone(),
            "/v".into(),
            change.name.clone(),
        ],
    )
    .await?;

    // Use regex for robust parsing across Windows versions and locales
    // Output format: "    Name    REG_DWORD    0x1"
    let re = regex::Regex::new(r"REG_DWORD\s+0x([0-9a-fA-F]+)").expect("valid regex");
    let value = re
        .captures(&output)
        .and_then(|caps| caps.get(1))
        .and_then(|m| u32::from_str_radix(m.as_str(), 16).ok())
        .unwrap_or(0);

    let existed = output.contains("REG_DWORD");
    Ok(RegistryDwordRollback {
        path: change.path.clone(),
        name: change.name.clone(),
        existed,
        value,
    })
}

#[cfg(target_os = "windows")]
async fn write_registry_dword(change: &RegistryDwordChange) -> Result<String> {
    run(
        "reg",
        &[
            "add".into(),
            change.path.clone(),
            "/v".into(),
            change.name.clone(),
            "/t".into(),
            "REG_DWORD".into(),
            "/d".into(),
            change.value.to_string(),
            "/f".into(),
        ],
    )
    .await
}

#[cfg(target_os = "windows")]
async fn rollback_registry_dwords(rollback: &[RegistryDwordRollback]) -> Result<()> {
    for item in rollback.iter().rev() {
        if item.existed {
            let _ = run(
                "reg",
                &[
                    "add".into(),
                    item.path.clone(),
                    "/v".into(),
                    item.name.clone(),
                    "/t".into(),
                    "REG_DWORD".into(),
                    "/d".into(),
                    item.value.to_string(),
                    "/f".into(),
                ],
            )
            .await;
        } else {
            let _ = run(
                "reg",
                &[
                    "delete".into(),
                    item.path.clone(),
                    "/v".into(),
                    item.name.clone(),
                    "/f".into(),
                ],
            )
            .await;
        }
    }
    Ok(())
}

#[cfg(target_os = "windows")]
async fn rollback_windows_cert(store: &str, thumbprint: &str) -> Result<String> {
    let script = format!(
        "if (Test-Path 'Cert:\\{}\\{}') {{ Remove-Item -Path 'Cert:\\{}\\{}' -Force; 'removed' }} else {{ 'already-absent' }}",
        ps_escape(store),
        ps_escape(thumbprint),
        ps_escape(store),
        ps_escape(thumbprint)
    );
    run(
        "powershell",
        &[
            "-NoProfile".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            script,
        ],
    )
    .await
}

fn normalize_windows_store(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_matches('\\').replace('/', "\\");
    let allowed = [
        "CurrentUser\\Root",
        "CurrentUser\\CA",
        "CurrentUser\\My",
        "LocalMachine\\Root",
        "LocalMachine\\CA",
        "LocalMachine\\My",
    ];
    if allowed.iter().any(|v| v.eq_ignore_ascii_case(&trimmed)) {
        return Ok(trimmed);
    }
    anyhow::bail!("Windows certificate store {} is not allowed", raw)
}

#[cfg(target_os = "windows")]
fn ps_escape(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(target_os = "windows")]
async fn restore_windows_cert_from_backup(store: &str, backup: &Path) -> Result<String> {
    let script = format!(
        "Import-Certificate -FilePath '{}' -CertStoreLocation 'Cert:\\{}' | Out-Null; 'restored'",
        ps_escape(&backup.display().to_string()),
        ps_escape(store)
    );
    run(
        "powershell",
        &[
            "-NoProfile".into(),
            "-ExecutionPolicy".into(),
            "Bypass".into(),
            "-Command".into(),
            script,
        ],
    )
    .await
}

async fn run(program: &str, args: &[String]) -> Result<String> {
    let output = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("execute {program}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let combined = format!("{stdout}{stderr}");
    if !output.status.success() {
        anyhow::bail!("{program} failed with {}: {combined}", output.status);
    }
    Ok(combined)
}

fn canonical_command(cmd: &MigrationCommand) -> String {
    let validation_checklist =
        serde_json::to_string(&cmd.validation_checklist).unwrap_or_else(|_| "[]".to_string());
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        cmd.command_id,
        cmd.host_uuid,
        cmd.target_service,
        cmd.migration_profile,
        cmd.target_kem,
        cmd.target_signature,
        cmd.config_path,
        validation_checklist,
        cmd.rollback_window_seconds,
        cmd.patch_unified_diff,
        cmd.issued_at_unix,
        cmd.dry_run
    )
}

fn report(
    cmd: &MigrationCommand,
    state: MigrationState,
    success: bool,
    error_vector: &str,
    output: &str,
) -> MigrationStatusReport {
    MigrationStatusReport {
        command_id: cmd.command_id.clone(),
        host_uuid: cmd.host_uuid.clone(),
        state: state as i32,
        success,
        error_vector: error_vector.to_string(),
        output: output.to_string(),
        validation_signatures: vec![
            format!("target_kem={}", cmd.target_kem),
            format!("target_signature={}", cmd.target_signature),
            format!("profile={}", cmd.migration_profile),
        ],
        observed_tls: None,
        reported_at_unix: now(),
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

async fn verify_post_migration(
    _service: &str,
    cfg: &AgentConfig,
) -> Option<crate::proto::NetworkObservation> {
    if cfg.network_targets.is_empty() {
        return None;
    }

    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let _ = provider.clone().install_default();

    #[derive(Debug)]
    struct NoCertificateVerification;
    impl rustls::client::danger::ServerCertVerifier for NoCertificateVerification {
        fn verify_server_cert(
            &self,
            _e: &rustls::pki_types::CertificateDer<'_>,
            _i: &[rustls::pki_types::CertificateDer<'_>],
            _s: &rustls::pki_types::ServerName<'_>,
            _o: &[u8],
            _n: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &rustls::pki_types::CertificateDer<'_>,
            _d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![
                rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                rustls::SignatureScheme::ED25519,
                rustls::SignatureScheme::RSA_PSS_SHA256,
                rustls::SignatureScheme::RSA_PSS_SHA384,
                rustls::SignatureScheme::RSA_PSS_SHA512,
                rustls::SignatureScheme::RSA_PKCS1_SHA256,
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                rustls::SignatureScheme::RSA_PKCS1_SHA512,
            ]
        }
    }

    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let config_arc = Arc::new(config);

    for target in &cfg.network_targets {
        if target.ends_with(":80") {
            continue;
        }

        let host = target.split(':').next().unwrap_or(target);
        let stream_res = tokio::time::timeout(
            Duration::from_millis(1500),
            tokio::net::TcpStream::connect(target),
        )
        .await;

        let mut stream = match stream_res {
            Ok(Ok(s)) => s,
            _ => continue,
        };

        let server_name = match rustls::pki_types::ServerName::try_from(host.to_string()) {
            Ok(sn) => sn,
            _ => continue,
        };

        let mut conn = match rustls::ClientConnection::new(config_arc.clone(), server_name) {
            Ok(c) => c,
            _ => continue,
        };

        let mut raw_bytes = Vec::new();
        let mut buf = [0u8; 4096];
        let mut handshake_failed = false;

        while conn.is_handshaking() {
            if conn.wants_write() {
                let mut wr = Vec::new();
                if conn.write_tls(&mut wr).is_err() {
                    handshake_failed = true;
                    break;
                }
                use tokio::io::AsyncWriteExt;
                if stream.write_all(&wr).await.is_err() {
                    handshake_failed = true;
                    break;
                }
            }
            if conn.wants_read() {
                use tokio::io::AsyncReadExt;
                match stream.read(&mut buf).await {
                    Ok(n) if n > 0 => {
                        raw_bytes.extend_from_slice(&buf[..n]);
                        if conn.read_tls(&mut std::io::Cursor::new(&buf[..n])).is_err() {
                            handshake_failed = true;
                            break;
                        }
                        if conn.process_new_packets().is_err() {
                            handshake_failed = true;
                            break;
                        }
                    }
                    _ => {
                        handshake_failed = true;
                        break;
                    }
                }
            }
        }

        if handshake_failed {
            continue;
        }

        let protocol = conn
            .protocol_version()
            .map(|v| format!("{:?}", v))
            .unwrap_or_else(|| "unknown".to_string());

        let cipher_suite = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()))
            .unwrap_or_default();

        let mut cert_subject = String::new();
        let mut cert_issuer = String::new();
        let mut cert_not_after = 0;

        if let Some(certs) = conn.peer_certificates() {
            if let Some(first_cert) = certs.first() {
                let (subj, iss, not_after, _) = parse_x509_der(first_cert.as_ref());
                cert_subject = subj;
                cert_issuer = iss;
                cert_not_after = not_after;
            }
        }

        let mut pqc_hybrid = false;
        let mut named_group = String::new();
        if let Some(group_id) = extract_named_group(&raw_bytes) {
            let (name, hybrid) = match group_id {
                4588 => ("X25519MLKEM768".to_string(), true),
                4605 => ("SecP256r1MLKEM768".to_string(), true),
                4590 => ("X448MLKEM1024".to_string(), true),
                29 => ("X25519".to_string(), false),
                23 => ("secp256r1".to_string(), false),
                24 => ("secp384r1".to_string(), false),
                g => (format!("Unknown group (0x{:04x})", g), false),
            };
            named_group = name;
            pqc_hybrid = hybrid;
        }

        return Some(crate::proto::NetworkObservation {
            endpoint: target.to_string(),
            protocol: "tls".to_string(),
            tls_version: protocol,
            cipher_suite,
            named_group,
            signature_algorithm: String::new(),
            certificate_subject: cert_subject,
            certificate_issuer: cert_issuer,
            certificate_not_after_unix: cert_not_after,
            pqc_hybrid,
            cleartext: false,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{
        atomic_write, canonical_command, parse_windows_trust_store_request, rollback_file,
        MutationEngine,
    };
    use crate::{
        config::AgentConfig,
        proto::{MigrationCommand, MigrationState},
    };
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    use sha2::Digest;
    use sha2::Sha256;
    use std::{fs, path::PathBuf};

    const ORIGINAL: &str = "original\n";
    const PATCH: &str = "--- original\n+++ modified\n@@ -1 +1 @@\n-original\n+mutated\n";
    #[cfg(unix)]
    const FAKE_ADAPTER: &str = include_str!("../../tests/linux-migration/fake-service-adapter.sh");

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("janus-mutation-test-{}", uuid::Uuid::new_v4()));
            fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn atomic_write_replaces_content_without_leaving_temp_files() {
        let dir = TestDir::new();
        let target = dir.0.join("service.conf");
        fs::write(&target, "original").expect("write original");

        atomic_write(&target, b"replacement", Some(&target)).expect("atomic replace");

        assert_eq!(
            fs::read_to_string(&target).expect("read target"),
            "replacement"
        );
        assert_eq!(
            fs::read_dir(&dir.0).expect("read directory").count(),
            1,
            "temporary files must be removed"
        );
    }

    #[test]
    fn rollback_restores_backup_content() {
        let dir = TestDir::new();
        let target = dir.0.join("service.conf");
        let backup = dir.0.join("service.conf.command.bak");
        fs::write(&target, "mutated").expect("write mutated target");
        fs::write(&backup, "original").expect("write backup");

        rollback_file(&target, &backup).expect("restore backup");

        assert_eq!(fs::read_to_string(target).expect("read target"), "original");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDir::new();
        let target = dir.0.join("service.conf");
        fs::write(&target, "original").expect("write original");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640))
            .expect("set target permissions");

        atomic_write(&target, b"replacement", Some(&target)).expect("atomic replace");

        let mode = fs::metadata(target)
            .expect("read metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o640);
    }

    fn active_engine(dir: &TestDir, service: &str) -> MutationEngine {
        let host_file = dir.0.join("host-id");
        fs::write(&host_file, "test-host").expect("write test host id");
        let cfg = AgentConfig {
            execution_mode: "active".to_string(),
            command_signing_key: "test-signing-key-long-enough".to_string(),
            host_uuid_path: host_file.display().to_string(),
            // Existing tests use placeholder issued_at_unix; disable the replay window
            // here and exercise it explicitly in command_too_old_* tests.
            max_command_age_seconds: 0,
            active: crate::config::ActiveConfig {
                allowed_services: vec![service.to_string()],
                allowed_config_roots: vec![dir.0.display().to_string()],
                backup_dir: dir.0.join("backups").display().to_string(),
            },
            ..Default::default()
        };
        MutationEngine::new(cfg).with_adapter_command_dir(dir.0.join("bin"))
    }

    fn signed_command(
        engine: &MutationEngine,
        service: &str,
        config: &std::path::Path,
    ) -> MigrationCommand {
        signed_command_with_payload(engine, service, config, PATCH, false)
    }

    fn signed_command_with_payload(
        engine: &MutationEngine,
        service: &str,
        config: &std::path::Path,
        payload: &str,
        dry_run: bool,
    ) -> MigrationCommand {
        let mut cmd = MigrationCommand {
            command_id: format!("test-{}", uuid::Uuid::new_v4()),
            host_uuid: "test-host".to_string(),
            target_service: service.to_string(),
            migration_profile: "test-profile".to_string(),
            target_kem: "ML-KEM-768".to_string(),
            target_signature: "ML-DSA-65".to_string(),
            config_path: config.display().to_string(),
            validation_checklist: vec![],
            rollback_window_seconds: 60,
            patch_unified_diff: payload.to_string(),
            signed_directive: vec![],
            issued_at_unix: 1,
            dry_run,
        };
        let mut mac = Hmac::<Sha256>::new_from_slice(engine.cfg.command_signing_key.as_bytes())
            .expect("create test HMAC");
        mac.update(canonical_command(&cmd).as_bytes());
        cmd.signed_directive = hex::encode(mac.finalize().into_bytes()).into_bytes();
        cmd
    }

    #[test]
    fn containment_policy_blocks_denied_patterns_and_preserves_safe_pqc() {
        let dir = TestDir::new();
        let mut engine = active_engine(&dir, "nginx");
        engine.cfg.denied_algorithms = vec!["RSA".to_string(), "TLSv1.0".to_string()];
        engine.cfg.containment_policy_version = "crisis-test-1".to_string();
        // Denied diff-introduced algorithm is refused.
        let err = engine
            .enforce_containment_content(
                "ssl_protocols TLSv1.2;\nssl_ciphers HIGH:!RC4;\n",
                "ssl_protocols TLSv1.0;\nssl_ciphers HIGH:!RC4;\n",
            )
            .expect_err("TLSv1.0 introduction must be denied");
        assert!(
            err.to_string().contains("TLSv1.0"),
            "unexpected error: {err}"
        );
        // Pre-existing denied values are allowed (not newly introduced).
        engine
            .enforce_containment_content(
                "ssl_protocols TLSv1.0;\nssl_ciphers HIGH;\n",
                "ssl_protocols TLSv1.0;\nssl_ciphers HIGH:!RC4;\n",
            )
            .expect("unchanged legacy line should not block unrelated remediation");
        // Exclusions (!RSA) and comments do not trigger the guard.
        engine
            .enforce_containment_content("ssl_ciphers HIGH;\n", "ssl_ciphers HIGH:!RSA;\n")
            .expect("negated cipher exclusion should be allowed");
        engine
            .enforce_containment_content("", "# TLSv1.0 removed\nssl_protocols TLSv1.3;\n")
            .expect("comment lines should be ignored");
        engine
            .enforce_containment_content("", "ssl_ciphers ECDHE+AESGCM:!aNULL\n")
            .expect("safe cipher line allowed");
        // Safe PQC tokens survive a broad denied pattern like DSA.
        engine.cfg.denied_algorithms = vec!["DSA".to_string()];
        engine
            .enforce_containment_content("", "HostKeyAlgorithms ML-DSA-65\n")
            .expect("ML-DSA must not be treated as denied DSA");
    }

    #[tokio::test]
    async fn containment_policy_blocks_denied_command_target_and_diff_execution() {
        let dir = TestDir::new();
        let config = dir.0.join("nginx.conf");
        let original = "ssl_protocols TLSv1.2;\nssl_ciphers HIGH:!RC4;\n";
        fs::write(&config, original).expect("write original config");
        let mut engine = active_engine(&dir, "nginx");
        engine.cfg.denied_algorithms = vec!["RSA".to_string(), "TLSv1.0".to_string()];
        engine.cfg.containment_policy_version = "crisis-test-1".to_string();

        let denied_patch = "--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1,2 +1,2 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.0;\n ssl_ciphers HIGH:!RC4;\n";
        let report = engine
            .execute(signed_command_with_payload(
                &engine,
                "nginx",
                &config,
                denied_patch,
                true,
            ))
            .await;
        assert_eq!(report.state, MigrationState::Failed as i32);
        assert!(
            report.error_vector.contains(
                "containment policy crisis-test-1 denies configuration change introducing TLSv1.0"
            ),
            "{}",
            report.error_vector
        );
        assert_eq!(fs::read_to_string(&config).expect("read config"), original);

        // Allowed patch still applies in dry-run.
        let allowed_patch = "--- a/nginx.conf\n+++ b/nginx.conf\n@@ -1,2 +1,2 @@\n-ssl_protocols TLSv1.2;\n+ssl_protocols TLSv1.3;\n ssl_ciphers HIGH:!RC4;\n";
        let ok = engine
            .execute(signed_command_with_payload(
                &engine,
                "nginx",
                &config,
                allowed_patch,
                true,
            ))
            .await;
        assert_eq!(
            ok.state,
            MigrationState::Succeeded as i32,
            "{}",
            ok.error_vector
        );

        // Denied command target algorithm is refused after signature verification.
        let mut cmd = signed_command_with_payload(&engine, "nginx", &config, allowed_patch, true);
        cmd.target_kem = "RSA-2048".to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(engine.cfg.command_signing_key.as_bytes())
            .expect("create test HMAC");
        mac.update(canonical_command(&cmd).as_bytes());
        cmd.signed_directive = hex::encode(mac.finalize().into_bytes()).into_bytes();
        let report = engine.execute(cmd).await;
        assert_eq!(report.state, MigrationState::Failed as i32);
        assert!(
            report
                .error_vector
                .contains("containment policy crisis-test-1 denies command target_kem RSA-2048"),
            "{}",
            report.error_vector
        );

        // Safe PQC target is accepted even when a broad pattern substring exists.
        engine.cfg.denied_algorithms = vec!["DSA".to_string()];
        let mut cmd = signed_command_with_payload(&engine, "nginx", &config, allowed_patch, true);
        cmd.target_signature = "ML-DSA-65".to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(engine.cfg.command_signing_key.as_bytes())
            .expect("create test HMAC");
        mac.update(canonical_command(&cmd).as_bytes());
        cmd.signed_directive = hex::encode(mac.finalize().into_bytes()).into_bytes();
        let report = engine.execute(cmd).await;
        assert_eq!(
            report.state,
            MigrationState::Succeeded as i32,
            "{}",
            report.error_vector
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn deterministic_recipe_dry_run_apply_and_idempotency() {
        let dir = TestDir::new();
        let config = dir.0.join("nginx.conf");
        let original = "server {\n    ssl_protocols TLSv1.1;\n}\n";
        fs::write(&config, original).expect("write original config");
        install_fake(&dir, "nginx", "success", &config);
        fs::write(
            dir.0.join("bin").join("nginx.expected"),
            "server {\n    ssl_protocols TLSv1.3;\n}\n",
        )
        .expect("write expected validation content");
        let engine = active_engine(&dir, "nginx");
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{"protocols":["TLSv1.3"]}}"#;

        let dry = engine
            .execute(signed_command_with_payload(
                &engine, "nginx", &config, payload, true,
            ))
            .await;
        assert_eq!(
            dry.state,
            MigrationState::Succeeded as i32,
            "{}",
            dry.error_vector
        );
        assert!(dry
            .output
            .contains("recipe=nginx.tls_protocols version=1 changes=true"));
        assert_eq!(
            fs::read_to_string(&config).expect("read config"),
            original,
            "dry-run must not modify config"
        );
        assert!(
            !dir.0.join("backups").exists(),
            "dry-run must not create backups"
        );

        let active = engine
            .execute(signed_command_with_payload(
                &engine, "nginx", &config, payload, false,
            ))
            .await;
        assert_eq!(
            active.state,
            MigrationState::Succeeded as i32,
            "{}",
            active.error_vector
        );
        assert!(active.output.contains("migration applied: service=nginx"));
        assert!(active
            .output
            .contains("recipe=nginx.tls_protocols version=1"));
        assert_eq!(
            fs::read_to_string(&config).expect("read updated config"),
            "server {\n    ssl_protocols TLSv1.3;\n}\n"
        );
        let backup_dir = dir.0.join("backups");
        assert_eq!(
            fs::read_dir(&backup_dir).expect("backups dir").count(),
            1,
            "active apply must write one backup"
        );

        let idempotent = engine
            .execute(signed_command_with_payload(
                &engine, "nginx", &config, payload, false,
            ))
            .await;
        assert_eq!(
            idempotent.state,
            MigrationState::Succeeded as i32,
            "{}",
            idempotent.error_vector
        );
        assert!(idempotent.output.contains("already compliant"));
        assert_eq!(
            fs::read_dir(&backup_dir).expect("backups dir").count(),
            1,
            "already-compliant recipe must not write another backup"
        );

        // Missing directive is a precondition failure before any write.
        let missing_config = dir.0.join("missing.conf");
        let missing_original = "server {\n    listen 443 ssl;\n}\n";
        fs::write(&missing_config, missing_original).expect("write missing config");
        let missing_payload = r#"{"schema":"janus-recipe-v1","recipe_id":"nginx.tls_protocols","version":1,"parameters":{}}"#;
        let missing = engine
            .execute(signed_command_with_payload(
                &engine,
                "nginx",
                &missing_config,
                missing_payload,
                false,
            ))
            .await;
        assert_eq!(missing.state, MigrationState::Failed as i32);
        assert!(missing.error_vector.contains("precondition failed"));
        assert_eq!(
            fs::read_to_string(&missing_config).expect("read config after failed recipe"),
            missing_original
        );
        assert_eq!(
            fs::read_dir(&backup_dir).expect("backups dir").count(),
            1,
            "precondition failure must not write a backup"
        );
    }

    #[tokio::test]
    async fn java_security_recipe_dry_run_apply_validate_and_idempotency() {
        let dir = TestDir::new();
        let config = dir.0.join("java.security");
        let original = "# Java security\r\njdk.tls.disabledAlgorithms=SSLv3, RC4\r\nsecurity.provider.1=sun.security.provider.Sun\r\n";
        fs::write(&config, original).expect("write java.security");
        let engine = active_engine(&dir, "java-security");
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"java.security_hardening","version":1,"parameters":{"tls_disabled_algorithms":"TLSv1.1, RC4, NULL","certpath_disabled_algorithms":"MD5, RSA keySize < 1024"}}"#;

        let dry = engine
            .execute(signed_command_with_payload(
                &engine,
                "java-security",
                &config,
                payload,
                true,
            ))
            .await;
        assert_eq!(
            dry.state,
            MigrationState::Succeeded as i32,
            "{}",
            dry.error_vector
        );
        assert!(dry
            .output
            .contains("recipe=java.security_hardening version=1 changes=true"));
        assert_eq!(
            fs::read_to_string(&config).expect("read java.security"),
            original
        );
        assert!(!dir.0.join("backups").exists(), "dry-run must not back up");

        let active = engine
            .execute(signed_command_with_payload(
                &engine,
                "java-security",
                &config,
                payload,
                false,
            ))
            .await;
        assert_eq!(
            active.state,
            MigrationState::Succeeded as i32,
            "{}",
            active.error_vector
        );
        assert!(active
            .output
            .contains("migration applied: service=java-security"));
        assert!(active.output.contains("recipe=java.security_hardening"));
        assert_eq!(
            fs::read_to_string(&config).expect("read updated java.security"),
            "# Java security\r\njdk.tls.disabledAlgorithms=TLSv1.1, RC4, NULL\r\nsecurity.provider.1=sun.security.provider.Sun\r\njdk.certpath.disabledAlgorithms=MD5, RSA keySize < 1024\r\n"
        );
        let backup_dir = dir.0.join("backups");
        assert_eq!(fs::read_dir(&backup_dir).expect("backups").count(), 1);

        let idempotent = engine
            .execute(signed_command_with_payload(
                &engine,
                "java-security",
                &config,
                payload,
                false,
            ))
            .await;
        assert_eq!(
            idempotent.state,
            MigrationState::Succeeded as i32,
            "{}",
            idempotent.error_vector
        );
        assert!(idempotent.output.contains("already compliant"));
        assert_eq!(fs::read_dir(&backup_dir).expect("backups").count(), 1);

        // A continuation on a target property fails before writing or backing up.
        let continuation_config = dir.0.join("security/java.security");
        fs::create_dir_all(continuation_config.parent().unwrap()).expect("create security dir");
        let continuation_original = "jdk.tls.disabledAlgorithms=SSLv3, \\\n  RC4\n";
        fs::write(&continuation_config, continuation_original).expect("write continuation file");
        let before_count = fs::read_dir(&backup_dir).expect("backups").count();
        let failed = engine
            .execute(signed_command_with_payload(
                &engine,
                "java-security",
                &continuation_config,
                payload,
                false,
            ))
            .await;
        assert_eq!(failed.state, MigrationState::Failed as i32);
        assert!(failed.error_vector.contains("precondition failed"));
        assert_eq!(
            fs::read_to_string(&continuation_config).expect("read continuation file"),
            continuation_original
        );
        assert_eq!(
            fs::read_dir(&backup_dir).expect("backups").count(),
            before_count
        );
    }

    #[tokio::test]
    async fn openssl_config_recipe_dry_run_apply_validate_and_idempotency() {
        let dir = TestDir::new();
        let config = dir.0.join("openssl.cnf");
        let original = "# OpenSSL\r\n[openssl_init]\r\nssl_conf = ssl_sect\r\n[system_default_sect]\r\nMinProtocol = TLSv1\r\nCipherString = DEFAULT:@SECLEVEL=1\r\n";
        fs::write(&config, original).expect("write openssl.cnf");
        let engine = active_engine(&dir, "openssl");
        let payload = r#"{"schema":"janus-recipe-v1","recipe_id":"openssl.config_hardening","version":1,"parameters":{"section":"system_default_sect","min_protocol":"TLSv1.2","cipher_string":"ECDHE+AESGCM:!RC4:!3DES","ciphersuites":"TLS_AES_256_GCM_SHA384"}}"#;

        let dry = engine
            .execute(signed_command_with_payload(
                &engine, "openssl", &config, payload, true,
            ))
            .await;
        assert_eq!(
            dry.state,
            MigrationState::Succeeded as i32,
            "{}",
            dry.error_vector
        );
        assert!(dry
            .output
            .contains("recipe=openssl.config_hardening version=1 changes=true"));
        assert_eq!(
            fs::read_to_string(&config).expect("read openssl.cnf"),
            original
        );
        assert!(!dir.0.join("backups").exists(), "dry-run must not back up");

        let active = engine
            .execute(signed_command_with_payload(
                &engine, "openssl", &config, payload, false,
            ))
            .await;
        assert_eq!(
            active.state,
            MigrationState::Succeeded as i32,
            "{}",
            active.error_vector
        );
        assert!(active.output.contains("migration applied: service=openssl"));
        assert!(active.output.contains("recipe=openssl.config_hardening"));
        assert_eq!(
            fs::read_to_string(&config).expect("read updated openssl.cnf"),
            "# OpenSSL\r\n[openssl_init]\r\nssl_conf = ssl_sect\r\n[system_default_sect]\r\nMinProtocol = TLSv1.2\r\nCipherString = ECDHE+AESGCM:!RC4:!3DES\r\nCiphersuites = TLS_AES_256_GCM_SHA384\r\n"
        );
        let backup_dir = dir.0.join("backups");
        assert_eq!(fs::read_dir(&backup_dir).expect("backups").count(), 1);

        let idempotent = engine
            .execute(signed_command_with_payload(
                &engine, "openssl", &config, payload, false,
            ))
            .await;
        assert_eq!(
            idempotent.state,
            MigrationState::Succeeded as i32,
            "{}",
            idempotent.error_vector
        );
        assert!(idempotent.output.contains("already compliant"));
        assert_eq!(fs::read_dir(&backup_dir).expect("backups").count(), 1);

        let missing_section = dir.0.join("missing-openssl.cnf");
        let missing_original = "[openssl_init]\nssl_conf = ssl_sect\n";
        fs::write(&missing_section, missing_original).expect("write missing section config");
        let failed = engine
            .execute(signed_command_with_payload(
                &engine,
                "openssl",
                &missing_section,
                payload,
                false,
            ))
            .await;
        assert_eq!(failed.state, MigrationState::Failed as i32);
        assert!(failed.error_vector.contains("precondition failed"));
        assert_eq!(
            fs::read_to_string(&missing_section).expect("read missing section config"),
            missing_original
        );
        assert_eq!(fs::read_dir(&backup_dir).expect("backups").count(), 1);
    }

    #[test]
    fn command_too_old_flags_stale_future_and_respects_disable() {
        let dir = TestDir::new();
        let mut engine = active_engine(&dir, "nginx");
        engine.cfg.max_command_age_seconds = 300;
        let target = dir.0.join("service.conf");
        fs::write(&target, "x").expect("write target");
        let mut cmd = signed_command(&engine, "nginx", &target);

        cmd.issued_at_unix = super::now();
        assert!(
            engine.command_too_old(&cmd).is_none(),
            "fresh command accepted"
        );

        cmd.issued_at_unix = 1; // 1970 — well outside the window
        assert!(
            engine.command_too_old(&cmd).is_some(),
            "stale command rejected"
        );

        cmd.issued_at_unix = super::now() + 10_000; // far future
        assert!(
            engine.command_too_old(&cmd).is_some(),
            "future command rejected"
        );

        cmd.issued_at_unix = 1;
        engine.cfg.max_command_age_seconds = 0; // disabled
        assert!(
            engine.command_too_old(&cmd).is_none(),
            "window disabled accepts anything"
        );
    }

    #[test]
    fn windows_trust_store_recipe_parsing_and_validation() {
        use base64::Engine;
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/ocsp_cert_vector.json"))
                .expect("fixture json");
        let der = base64::engine::general_purpose::STANDARD
            .decode(fixture["issuer_der_b64"].as_str().expect("issuer_der_b64"))
            .expect("decode fixture cert");
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----",
            base64::engine::general_purpose::STANDARD.encode(&der)
        );
        let expected_thumb = hex::encode_upper(Sha1::digest(&der));

        let legacy = parse_windows_trust_store_request(&pem, "LocalMachine\\Root")
            .expect("legacy raw PEM request");
        assert_eq!(legacy.store, "LocalMachine\\Root");
        assert_eq!(legacy.thumbprint_sha1, expected_thumb);
        assert!(legacy.replace_thumbprint.is_none());
        assert_eq!(legacy.certificate_pem, pem);

        let old_thumb = if expected_thumb == "00".repeat(20) {
            "11".repeat(20)
        } else {
            "00".repeat(20)
        };
        let recipe = serde_json::json!({
            "schema": crate::recipe::RECIPE_SCHEMA_V1,
            "recipe_id": "windows.trust_store_certificate",
            "version": 1,
            "parameters": {
                "store": "CurrentUser\\Root",
                "certificate_pem": pem,
                "replace_thumbprint": old_thumb
            }
        });
        let parsed = parse_windows_trust_store_request(&recipe.to_string(), "ignored")
            .expect("recipe request");
        assert_eq!(parsed.store, "CurrentUser\\Root");
        assert_eq!(
            parsed.replace_thumbprint.as_deref(),
            Some(old_thumb.as_str())
        );
        assert_eq!(parsed.thumbprint_sha1, expected_thumb);

        let spaced_old: Vec<String> = old_thumb
            .as_bytes()
            .chunks(2)
            .map(|chunk| String::from_utf8_lossy(chunk).to_string())
            .collect();
        let spaced_recipe = recipe.to_string().replace(
            &format!("\"{old_thumb}\""),
            &format!("\"{}\"", spaced_old.join(":")),
        );
        let spaced = parse_windows_trust_store_request(&spaced_recipe, "ignored")
            .expect("formatted old thumbprint");
        assert_eq!(spaced.replace_thumbprint, Some(old_thumb.clone()));

        // Legacy config_path cannot select arbitrary stores.
        assert!(parse_windows_trust_store_request(&pem, "LocalMachine\\Disallowed").is_err());
        // Recipe validation failures.
        let mut bad = recipe.clone();
        bad["schema"] = serde_json::json!("wrong-schema");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["recipe_id"] = serde_json::json!("windows.other");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["version"] = serde_json::json!(2);
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["extra"] = serde_json::json!(true);
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["store"] = serde_json::json!("LocalMachine\\Disallowed");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["certificate_pem"] =
            serde_json::json!("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["certificate_pem"] = serde_json::json!(format!("{pem}\n{pem}"));
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["certificate_pem"] =
            serde_json::json!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["replace_thumbprint"] = serde_json::json!(expected_thumb);
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
        let mut bad = recipe.clone();
        bad["parameters"]["replace_thumbprint"] = serde_json::json!("not-a-thumbprint");
        assert!(parse_windows_trust_store_request(&bad.to_string(), "ignored").is_err());
    }

    #[tokio::test]
    async fn quarantine_blocks_active_mutations_before_any_change() {
        let dir = TestDir::new();
        let config = dir.0.join("service.conf");
        fs::write(&config, ORIGINAL).expect("write original config");
        let mut engine = active_engine(&dir, "nginx");
        engine.cfg.quarantined = true;
        engine.cfg.quarantine_reason = "suspicious process activity".to_string();
        let cmd = signed_command(&engine, "nginx", &config);

        let report = engine.execute(cmd).await;

        assert_eq!(report.state, MigrationState::Failed as i32);
        assert!(
            report
                .error_vector
                .contains("runtime containment is active"),
            "error = {}",
            report.error_vector
        );
        assert!(
            report.error_vector.contains("suspicious process activity"),
            "error = {}",
            report.error_vector
        );
        assert_eq!(fs::read_to_string(&config).expect("read config"), ORIGINAL);
        assert!(
            !dir.0.join("backups").exists(),
            "backup must not be created while quarantined"
        );

        // Dry-run requests are also refused while contained.
        let dry = engine
            .execute(signed_command_with_payload(
                &engine, "nginx", &config, PATCH, true,
            ))
            .await;
        assert_eq!(dry.state, MigrationState::Failed as i32);
        assert!(dry.error_vector.contains("runtime containment is active"));
    }

    #[cfg(unix)]
    fn install_fake(dir: &TestDir, program: &str, mode: &str, config: &std::path::Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let bin = dir.0.join("bin");
        fs::create_dir_all(&bin).expect("create fake executable directory");
        let executable = bin.join(program);
        fs::write(&executable, FAKE_ADAPTER).expect("write fake adapter");
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
            .expect("make fake adapter executable");
        fs::write(bin.join(format!("{program}.mode")), mode).expect("write fake adapter mode");
        fs::write(
            bin.join(format!("{program}.config")),
            config.display().to_string(),
        )
        .expect("write fake adapter config path");
        executable
    }

    #[cfg(unix)]
    fn adapter_programs(service: &str) -> (&'static str, &'static str) {
        match service {
            "nginx" => ("nginx", "nginx"),
            "apache" => ("apachectl", "apachectl"),
            "ssh" => ("sshd", "systemctl"),
            _ => panic!("unsupported test service"),
        }
    }

    #[tokio::test]
    async fn unsupported_service_fails_before_any_mutation() {
        let dir = TestDir::new();
        let config = dir.0.join("service.conf");
        fs::write(&config, ORIGINAL).expect("write original config");
        let engine = active_engine(&dir, "unsupported-service");
        let cmd = signed_command(&engine, "unsupported-service", &config);

        let report = engine.execute(cmd).await;

        assert_eq!(report.state, MigrationState::Failed as i32);
        assert!(report.error_vector.contains("no migration adapter"));
        assert_eq!(fs::read_to_string(config).expect("read config"), ORIGINAL);
        assert!(
            !dir.0.join("backups").exists(),
            "backup must not be created"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn wrong_host_command_is_rejected_before_mutation() {
        let dir = TestDir::new();
        let config = dir.0.join("service.conf");
        fs::write(&config, ORIGINAL).expect("write original config");
        let engine = active_engine(&dir, "nginx");
        fs::write(dir.0.join("host-id"), "other-host").expect("overwrite host id");
        let cmd = signed_command(&engine, "nginx", &config);

        let report = engine.execute(cmd).await;

        assert_eq!(report.state, MigrationState::Failed as i32);
        assert!(report.error_vector.contains("host_uuid mismatch"));
        assert_eq!(fs::read_to_string(config).expect("read config"), ORIGINAL);
    }

    #[tokio::test]
    async fn replayed_command_is_rejected_by_ledger() {
        let dir = TestDir::new();
        let config = dir.0.join("service.conf");
        fs::write(&config, ORIGINAL).expect("write original config");
        let db_path = dir.0.join("ledger.sqlite3");
        let store = crate::storage::OfflineStore::open(&db_path.display().to_string())
            .expect("open ledger store");
        store.ensure_schema().expect("ensure ledger schema");
        let engine = active_engine(&dir, "nginx").with_command_ledger(store);
        let cmd = signed_command(&engine, "nginx", &config);

        let first = engine.execute(cmd.clone()).await;
        assert_eq!(first.state, MigrationState::Failed as i32); // no adapter in test dir
        let second = engine.execute(cmd).await;
        assert_eq!(second.state, MigrationState::Failed as i32);
        assert!(second.error_vector.contains("already executed"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linux_adapter_validation_failures_restore_original_configs() {
        for service in ["nginx", "apache", "ssh"] {
            let dir = TestDir::new();
            let config = dir.0.join(format!("{service}.conf"));
            fs::write(&config, ORIGINAL).expect("write original config");
            let (validator, reloader) = adapter_programs(service);
            install_fake(&dir, validator, "validation-fail", &config);
            if reloader != validator {
                install_fake(&dir, reloader, "success", &config);
            }
            let engine = active_engine(&dir, service);
            let cmd = signed_command(&engine, service, &config);

            let report = engine.execute(cmd).await;

            assert_eq!(report.state, MigrationState::Failed as i32, "{service}");
            assert!(
                report
                    .error_vector
                    .contains("validation failed and rollback restored backup"),
                "{service}: {}",
                report.error_vector
            );
            assert_eq!(
                fs::read_to_string(&config).expect("read restored config"),
                ORIGINAL,
                "{service}"
            );
            assert!(
                dir.0
                    .join("bin")
                    .join(format!("{validator}.validation-observed"))
                    .exists(),
                "{service}: validator must observe the patched config before failing"
            );
            assert!(
                !dir.0
                    .join("bin")
                    .join(format!("{reloader}.reload-count"))
                    .exists(),
                "{service}: validation failure must not invoke reload"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn linux_adapter_reload_failures_restore_original_configs_and_reload_them() {
        for service in ["nginx", "apache", "ssh"] {
            let dir = TestDir::new();
            let config = dir.0.join(format!("{service}.conf"));
            fs::write(&config, ORIGINAL).expect("write original config");
            let (validator, reloader) = adapter_programs(service);
            install_fake(&dir, validator, "success", &config);
            install_fake(&dir, reloader, "reload-fail-once", &config);
            let engine = active_engine(&dir, service);
            let cmd = signed_command(&engine, service, &config);

            let report = engine.execute(cmd).await;

            assert_eq!(report.state, MigrationState::Failed as i32, "{service}");
            assert!(
                report
                    .error_vector
                    .contains("reload failed and rollback restored backup"),
                "{service}: {}",
                report.error_vector
            );
            assert_eq!(
                fs::read_to_string(&config).expect("read restored config"),
                ORIGINAL,
                "{service}"
            );
            assert_eq!(
                fs::read_to_string(dir.0.join("bin").join(format!("{reloader}.reload-count")))
                    .expect("read reload count")
                    .trim(),
                if service == "ssh" { "3" } else { "2" },
                "{service}: failed reload and rollback reload must both run"
            );
            assert_eq!(
                fs::read_to_string(
                    dir.0
                        .join("bin")
                        .join(format!("{reloader}.reload-observed"))
                )
                .expect("read reload observations"),
                if service == "ssh" {
                    "mutated\nmutated\noriginal\n"
                } else {
                    "mutated\noriginal\n"
                },
                "{service}: reloads must observe patched then restored config"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn apache_adapter_discovers_debian_command_name() {
        let dir = TestDir::new();
        let config = dir.0.join("apache.conf");
        fs::write(&config, "mutated\n").expect("write validated config");
        install_fake(&dir, "apache2ctl", "success", &config);
        let engine = active_engine(&dir, "apache");

        engine
            .validate("apache", &config)
            .await
            .expect("discover apache2ctl validator");
        engine
            .reload("apache")
            .await
            .expect("discover apache2ctl reloader");
    }
}
