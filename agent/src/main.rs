mod baseline;
mod check_report;
mod command_cert;
mod command_sig;
mod comms;
mod config;
mod discovery;
pub mod evidence;
mod firewall;
mod host;
mod logging;
mod mutation;
mod policy;
mod proto;
mod recipe;
mod report;
mod revocation;
mod service;
mod storage;
mod update;
mod version;

use anyhow::{Context, Result};
use clap::Parser;
use config::AgentConfig;
use proto::CbomTelemetryPayload;
use std::time::Duration;

#[derive(Parser, Debug, Clone)]
#[command(name = "janus-agent")]
pub struct Args {
    #[arg(long, default_value = "janus-agent.toml")]
    pub config: String,

    #[arg(long)]
    pub once: bool,

    /// Run under the Windows Service Control Manager (used by install-agent-windows-service.ps1)
    #[arg(long)]
    pub service: bool,

    /// Also write JSON logs to this file with size-based rotation (10 MiB, one .1 backup)
    #[arg(long)]
    pub log_file: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(clap::Subcommand, Debug, Clone)]
pub enum Commands {
    Check {
        #[arg(default_value = ".")]
        path: String,
        /// Only scan files changed between this git ref and HEAD (OPS-007 incremental
        /// CI gate). Falls back to a full scan if git is unavailable.
        #[arg(long, value_name = "GIT_REF")]
        changed_since: Option<String>,
        /// Report format: text (human summary), json (findings + negative-evidence
        /// coverage summary), sarif (SARIF 2.1.0), or cyclonedx (CycloneDX CBOM).
        #[arg(long, default_value = "text", value_parser = ["text", "json", "sarif", "cyclonedx"])]
        format: String,
        /// Write the formatted report to this path (parent directories are created).
        /// Structured formats print to stdout when omitted; text always prints.
        #[arg(long, value_name = "PATH")]
        output: Option<String>,
        /// Exit 1 only when a finding meets or exceeds this severity
        /// (any|info|low|medium|high|critical; default any = exit 1 on any finding).
        #[arg(long, default_value = "any", value_parser = ["any", "info", "low", "medium", "high", "critical"])]
        fail_on: String,
    },
    /// Generate `.janusbaseline` side-channel fingerprints for a path
    Baseline {
        #[arg(default_value = ".")]
        path: String,
        /// Merge generated fingerprints into PATH/.janusbaseline instead of printing
        #[arg(long)]
        write: bool,
        /// Replace PATH/.janusbaseline with generated fingerprints (implies --write)
        #[arg(long, conflicts_with = "write")]
        replace: bool,
    },
}

/// OPS-007: absolute paths of files changed between `git_ref` and HEAD under `scan_path`.
/// Returns None when git is unavailable (caller does a full scan); Some(list) — possibly
/// empty — otherwise. Deleted files are excluded.
fn changed_files_since(scan_path: &str, git_ref: &str) -> Option<Vec<String>> {
    use std::process::Command;
    let root_out = Command::new("git")
        .args(["-C", scan_path, "rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !root_out.status.success() {
        return None;
    }
    let root = String::from_utf8_lossy(&root_out.stdout).trim().to_string();
    let diff = Command::new("git")
        .args([
            "-C",
            scan_path,
            "diff",
            "--name-only",
            "--diff-filter=d",
            git_ref,
            "HEAD",
        ])
        .output()
        .ok()?;
    if !diff.status.success() {
        return None;
    }
    let files = String::from_utf8_lossy(&diff.stdout)
        .lines()
        .map(|l| {
            std::path::Path::new(&root)
                .join(l)
                .to_string_lossy()
                .to_string()
        })
        .filter(|p| std::path::Path::new(p).is_file())
        .collect();
    Some(files)
}

#[tokio::main]
async fn main() -> Result<()> {
    // Handle --version before config loading so operators can identify a build
    // without a signing key or a valid janus-agent.toml.
    if let Some(arg) = std::env::args().nth(1) {
        if arg == "--version" || arg == "-V" {
            println!("janus-agent {}", version::full());
            return Ok(());
        }
    }
    let args = Args::parse();
    logging::init();
    logging::init_file(args.log_file.as_deref());

    if args.service {
        return service::run_service(args);
    }

    if let Some(Commands::Baseline {
        path,
        write,
        replace,
    }) = args.command.clone()
    {
        let mut cfg = if std::path::Path::new(&args.config).exists() {
            AgentConfig::load(&args.config).context("load config")?
        } else {
            AgentConfig::default()
        };
        cfg.scan_roots = vec![path.clone()];
        let entries = discovery::sidechannel::collect_baseline(&cfg)
            .context("collect baseline fingerprints")?;
        if !write && !replace {
            print!("{}", baseline::render_entries(&entries));
            return Ok(());
        }
        let baseline_path = std::path::Path::new(&path).join(".janusbaseline");
        let existing = if replace {
            String::new()
        } else {
            std::fs::read_to_string(&baseline_path).unwrap_or_default()
        };
        let content = baseline::merge_baseline_text(&existing, &entries);
        std::fs::write(&baseline_path, content)
            .with_context(|| format!("write {}", baseline_path.display()))?;
        println!(
            "Wrote {} baseline fingerprint(s) to {}",
            entries.len(),
            baseline_path.display()
        );
        return Ok(());
    }

    if let Some(Commands::Check {
        path,
        changed_since,
        format,
        output,
        fail_on,
    }) = args.command.clone()
    {
        let mut cfg = if std::path::Path::new(&args.config).exists() {
            AgentConfig::load(&args.config).context("load config")?
        } else {
            AgentConfig::default()
        };
        cfg.scan_roots = vec![path.clone()];
        cfg.report_path = String::new();
        cfg.sarif_path = String::new();

        // OPS-007: restrict the scan to files changed since a git ref, if requested.
        if let Some(git_ref) = &changed_since {
            match changed_files_since(&path, git_ref) {
                Some(files) => {
                    logging::info(format!(
                        "--changed-since {}: scanning {} changed file(s)",
                        git_ref,
                        files.len()
                    ));
                    cfg.scan_roots = files;
                }
                None => logging::warn(format!(
                    "--changed-since {}: git unavailable; scanning full path",
                    git_ref
                )),
            }
        }

        // Run comprehensive offline scan: source + binary + dependency analysis
        let started = discovery::now_fn();
        let mut components = Vec::new();
        let mut evidence = Vec::new();

        // Static source analysis
        let source_result =
            discovery::source::scan(&cfg, false, None, true).context("source scan")?;
        let source_files_scanned = source_result.files_scanned;
        let unchanged_files_skipped = source_result.skipped;
        components.extend(source_result.components);
        evidence.extend(source_result.evidence);

        // Binary PE/ELF/Mach-O inspection
        match discovery::binary::scan(&cfg) {
            Ok(result) => {
                components.extend(result.components);
                evidence.extend(result.evidence);
            }
            Err(e) => logging::warn(format!("Binary scan skipped: {e}")),
        }

        // Dependency manifest analysis
        match discovery::dependency::scan(&cfg) {
            Ok(result) => {
                components.extend(result.components);
                evidence.extend(result.evidence);
            }
            Err(e) => logging::warn(format!("Dependency scan skipped: {e}")),
        }

        let finished = discovery::now_fn();
        let cyclone_dx =
            discovery::cbom::render_cyclonedx(&components, &evidence, started, finished)
                .unwrap_or_default();

        let mut payload = CbomTelemetryPayload {
            telemetry_id: uuid::Uuid::new_v4().to_string(),
            host_uuid: "ci-cd-runner".to_string(),
            scan_started_unix: started,
            scan_finished_unix: finished,
            components,
            findings: Vec::new(),
            network_observations: Vec::new(),
            evidence,
            cyclone_dx_json: cyclone_dx,
        };
        policy::assess_with_denied(&mut payload, &cfg.denied_algorithms);

        // Render the requested report format. Text preserves the legacy line
        // format and adds a coverage summary; JSON includes the negative-evidence
        // coverage section; SARIF/CycloneDX reuse the daemon report renderers.
        let rendered = match format.as_str() {
            "json" => {
                let report = check_report::build_check_report(
                    &path,
                    &payload,
                    source_files_scanned,
                    unchanged_files_skipped,
                );
                serde_json::to_string_pretty(&report).context("render JSON check report")?
            }
            "sarif" => report::render_sarif(&payload).context("render SARIF report")?,
            "cyclonedx" => payload.cyclone_dx_json.clone(),
            _ => check_report::build_check_text(
                &path,
                &payload,
                source_files_scanned,
                unchanged_files_skipped,
            ),
        };

        match &output {
            Some(out_path) if !out_path.trim().is_empty() => {
                if let Some(parent) = std::path::Path::new(out_path).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent).with_context(|| {
                            format!("create report directory {}", parent.display())
                        })?;
                    }
                }
                std::fs::write(out_path, &rendered)
                    .with_context(|| format!("write {format} report to {out_path}"))?;
                if format == "text" {
                    println!("{rendered}");
                } else {
                    let label = match format.as_str() {
                        "json" => "JSON",
                        "sarif" => "SARIF",
                        "cyclonedx" => "CycloneDX",
                        other => other,
                    };
                    println!(
                        "Wrote {label} report to {out_path} ({} finding(s), {} component(s)).",
                        payload.findings.len(),
                        payload.components.len()
                    );
                }
            }
            _ => println!("{rendered}"),
        }

        let should_fail = check_report::exceeds_fail_threshold(&payload, &fail_on);
        if format == "text" && !should_fail && !payload.findings.is_empty() {
            println!("No findings at or above {fail_on} threshold.");
        }
        if should_fail {
            std::process::exit(1);
        }
        std::process::exit(0);
    }

    run_agent(&args).await
}

/// Run the agent daemon loop until `--once` completes, a stop is requested via
/// the Windows service control manager, or an unrecoverable error occurs.
pub(crate) async fn run_agent(args: &Args) -> Result<()> {
    let mut cfg = AgentConfig::load(&args.config).context("load config")?;
    // Keep the local TOML loaded config so rollback (server config cleared) can
    // restore exactly what the host started with.
    let local_cfg = cfg.clone();
    let mut remote_config_version: i64 = 0;
    let db = storage::OfflineStore::open(&cfg.cache_path).context("open offline cache")?;
    db.ensure_schema().context("ensure offline cache schema")?;
    db.perform_maintenance().ok();
    discovery::status::run_self_test(&cfg);

    if let Ok(prev) = db.get_stat("total_files_scanned") {
        if prev > 0 {
            discovery::status::PREVIOUS_TOTAL_FILES
                .store(prev, std::sync::atomic::Ordering::SeqCst);
        }
    }

    let reg = host::registration(&cfg).context("build registration")?;
    if !cfg.has_agent_identity() {
        if let Some(token) = cfg
            .enrollment_token
            .clone()
            .filter(|token| !token.trim().is_empty())
        {
            logging::info("exchanging one-time enrollment token for per-agent credentials");
            let enrolled = comms::enroll_agent(
                &cfg.http_endpoint(),
                token.trim(),
                &reg.host_uuid,
                &reg.hostname,
                cfg.tls_ca_cert.as_deref(),
            )
            .await
            .context("agent enrollment")?;
            if !enrolled.host_uuid.is_empty() && enrolled.host_uuid != reg.host_uuid {
                anyhow::bail!(
                    "agent enrollment returned host_uuid {} but this host is {}",
                    enrolled.host_uuid,
                    reg.host_uuid
                );
            }
            cfg.save_agent_credentials(
                &enrolled.agent_id,
                &enrolled.agent_key,
                &enrolled.tenant_id,
            )
            .context("persist enrolled agent credentials")?;
            cfg.agent_id = Some(enrolled.agent_id.clone());
            cfg.agent_key = Some(enrolled.agent_key.clone());
            cfg.enrollment_token = None;
            logging::info(format!(
                "agent enrolled: agent_id={} tenant={} key_mode={}",
                enrolled.agent_id, enrolled.tenant_id, enrolled.key_mode
            ));
        }
    }
    let active = mutation::MutationEngine::new(cfg.clone()).with_command_ledger(db.clone());

    // Heartbeat and scan-control loops with cancellation support for --once mode.
    let (hb_shutdown_tx, hb_shutdown_rx) = tokio::sync::watch::channel(false);
    comms::start_heartbeat_loop(
        cfg.http_endpoint(),
        reg.host_uuid.clone(),
        cfg.command_signing_key.clone(),
        cfg.agent_id.clone(),
        cfg.agent_key.clone(),
        cfg.tls_ca_cert.clone(),
        hb_shutdown_rx.clone(),
    )
    .await;
    comms::start_control_loop(
        cfg.http_endpoint(),
        reg.host_uuid.clone(),
        cfg.command_signing_key.clone(),
        cfg.agent_id.clone(),
        cfg.agent_key.clone(),
        cfg.tls_ca_cert.clone(),
        hb_shutdown_rx,
    )
    .await;

    let mut last_update_check_unix: i64 = 0;
    let mut traffic_state = firewall::TrafficRuntimeState::default();
    loop {
        if service::shutdown_requested() {
            logging::info("shutdown requested; stopping agent loop");
            let _ = hb_shutdown_tx.send(true);
            break;
        }
        let ctx = RemoteConfigContext {
            http_endpoint: cfg.http_endpoint().to_string(),
            host_uuid: reg.host_uuid.clone(),
            signing_key: cfg.command_signing_key.clone(),
            agent_id: cfg.agent_id.clone(),
            agent_key: cfg.agent_key.clone(),
            ca_cert: cfg.tls_ca_cert.clone(),
        };
        refresh_remote_config(
            &mut cfg,
            &local_cfg,
            &mut remote_config_version,
            &ctx,
            &mut traffic_state,
        )
        .await;
        let mut scan_requested = false;
        if cfg.quarantined {
            logging::warn(format!(
                "agent runtime containment active ({}); skipping scans, updates and mutations",
                if cfg.quarantine_reason.is_empty() {
                    "quarantined"
                } else {
                    cfg.quarantine_reason.as_str()
                }
            ));
            discovery::status::set_phase("Quarantined");
            let _ = comms::publish_scan_state(
                &cfg.http_endpoint(),
                &reg.host_uuid,
                &cfg.command_signing_key,
                cfg.agent_id.as_deref(),
                cfg.agent_key.as_deref(),
                cfg.tls_ca_cert.as_deref(),
            )
            .await;
        } else {
            if !discovery::status::is_paused() {
                discovery::status::clear_cancel();
            }
            discovery::status::SharedScanState::global()
                .total_files_scanned
                .store(0, std::sync::atomic::Ordering::SeqCst);
            discovery::status::SharedScanState::global()
                .scan_progress
                .store(0, std::sync::atomic::Ordering::SeqCst);
            discovery::status::set_phase("Starting scan");
            let _ = comms::publish_scan_state(
                &cfg.http_endpoint(),
                &reg.host_uuid,
                &cfg.command_signing_key,
                cfg.agent_id.as_deref(),
                cfg.agent_key.as_deref(),
                cfg.tls_ca_cert.as_deref(),
            )
            .await;

            // Daemon scans are incremental: skip files unchanged since the last scan
            // (scan_state cache). The server retains findings for skipped files (OPS-007).
            let mut payload = discovery::collect(&cfg, &reg.host_uuid, Some(&db), false)
                .await
                .context("collect telemetry")?;

            let total_scanned = discovery::status::SharedScanState::global()
                .total_files_scanned
                .load(std::sync::atomic::Ordering::SeqCst);
            db.set_stat("total_files_scanned", total_scanned).ok();
            discovery::status::set_scan_complete(total_scanned);
            let _ = comms::publish_scan_state(
                &cfg.http_endpoint(),
                &reg.host_uuid,
                &cfg.command_signing_key,
                cfg.agent_id.as_deref(),
                cfg.agent_key.as_deref(),
                cfg.tls_ca_cert.as_deref(),
            )
            .await;

            // Policy assessment is server-side during upload; only assess locally for check/offline
            // (assessment runs server-side in StreamTelemetry to avoid duplication)
            if !cfg.report_path.is_empty() {
                policy::assess_with_denied(&mut payload, &cfg.denied_algorithms);
                report::write_html_report(&cfg.report_path, &payload)
                    .context("write local report")?;
            }
            if !cfg.sarif_path.is_empty() {
                if payload.findings.is_empty() {
                    policy::assess_with_denied(&mut payload, &cfg.denied_algorithms);
                }
                report::write_sarif_report(&cfg.sarif_path, &payload)
                    .context("write SARIF report")?;
            }
            db.enqueue_payload(&payload).context("queue telemetry")?;
        }

        match comms::sync_once(&cfg, &db, &reg, &active).await {
            Ok(summary) => {
                scan_requested = summary.scan_requested;
                logging::info(format!(
                    "sync complete: registered={} uploaded={} commands={}",
                    summary.registered, summary.uploaded, summary.commands
                ));
            }
            Err(err) => {
                logging::warn(format!("sync deferred: {err:#}"));
            }
        }
        discovery::status::set_phase(if cfg.quarantined {
            "Quarantined"
        } else {
            "Idle"
        });
        let _ = comms::publish_scan_state(
            &cfg.http_endpoint(),
            &reg.host_uuid,
            &cfg.command_signing_key,
            cfg.agent_id.as_deref(),
            cfg.agent_key.as_deref(),
            cfg.tls_ca_cert.as_deref(),
        )
        .await;

        if args.once {
            // Signal heartbeat/control loops to stop gracefully
            let _ = hb_shutdown_tx.send(true);
            break;
        }
        scan_requested = scan_requested || discovery::status::take_scan_request();
        if scan_requested && !cfg.quarantined {
            continue;
        }
        if scan_requested && cfg.quarantined {
            logging::warn("scan request ignored while agent runtime containment is active");
        }
        let mut waited = 0u64;
        let mut stop = false;
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            if service::shutdown_requested() {
                stop = true;
                break;
            }
            if !discovery::status::is_paused() && !cfg.quarantined {
                waited += 5;
            }
            if discovery::status::take_scan_request() {
                if cfg.quarantined {
                    logging::warn("scan request ignored while agent runtime containment is active");
                } else {
                    break;
                }
            }
            let ctx = RemoteConfigContext {
                http_endpoint: cfg.http_endpoint().to_string(),
                host_uuid: reg.host_uuid.clone(),
                signing_key: cfg.command_signing_key.clone(),
                agent_id: cfg.agent_id.clone(),
                agent_key: cfg.agent_key.clone(),
                ca_cert: cfg.tls_ca_cert.clone(),
            };
            let was_quarantined = cfg.quarantined;
            refresh_remote_config(
                &mut cfg,
                &local_cfg,
                &mut remote_config_version,
                &ctx,
                &mut traffic_state,
            )
            .await;
            if was_quarantined && !cfg.quarantined {
                break;
            }
            if discovery::status::take_rollback_request() {
                if cfg.quarantined {
                    logging::warn(
                        "rollback request ignored while agent runtime containment is active",
                    );
                } else {
                    perform_rollback_update(&db, args.once);
                }
            }
            let update_requested = discovery::status::take_update_request();
            if cfg.quarantined {
                if update_requested {
                    logging::warn(
                        "upgrade request ignored while agent runtime containment is active",
                    );
                }
            } else if cfg.auto_update {
                let now = unix_now_secs();
                if update_requested
                    || last_update_check_unix == 0
                    || now - last_update_check_unix >= cfg.update_check_interval_seconds as i64
                {
                    last_update_check_unix = now;
                    maybe_apply_signed_update(&cfg, &reg.host_uuid, &db, args.once).await;
                }
            } else if update_requested {
                logging::warn(
                    "upgrade command requested but auto_update is disabled; ignoring update trigger",
                );
            }
            if waited >= cfg.scan_interval_seconds
                && !discovery::status::is_paused()
                && !cfg.quarantined
            {
                break;
            }
        }
        if stop {
            let _ = hb_shutdown_tx.send(true);
            break;
        }
    }

    Ok(())
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Restore the previous agent binary after an operator `rollback-upgrade`
/// control verb, hold the version rolled back from so automatic updates do not
/// immediately re-apply it, and re-exec on Unix (unless `--once` was requested).
fn perform_rollback_update(db: &storage::OfflineStore, once: bool) {
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            logging::warn(format!(
                "requested update rollback skipped: cannot resolve current executable: {err}"
            ));
            return;
        }
    };
    let rolled_back_from = version::VERSION.to_string();
    match update::rollback_installed_update(&exe) {
        Ok(()) => {
            if let Err(err) = db.set_meta("update_rollback_hold_version", &rolled_back_from) {
                logging::warn(format!("persist update rollback hold failed: {err}"));
            }
            logging::info(format!(
                "rolled back agent binary to previous version; holding {rolled_back_from} against automatic re-upgrade"
            ));
            if !once {
                #[cfg(unix)]
                restart_into_updated_binary();
                #[cfg(not(unix))]
                logging::warn("restart the Janus agent service to activate the rolled-back binary");
            }
        }
        Err(err) => logging::warn(format!("requested update rollback failed: {err:#}")),
    }
}

/// Check for a signed agent update when `auto_update` is enabled. Verification
/// failures and rollbacks are logged, never fatal; successful installs
/// re-exec the updated binary on Unix (unless `--once` was requested).
async fn maybe_apply_signed_update(
    cfg: &AgentConfig,
    host_uuid: &str,
    db: &storage::OfflineStore,
    once: bool,
) {
    let floor = db.get_stat("update_manifest_floor_unix").unwrap_or(0) as i64;
    let held_version = match db.get_meta("update_rollback_hold_version") {
        Ok(value) => value.filter(|v| !v.trim().is_empty()),
        Err(err) => {
            logging::warn(format!("read update rollback hold failed: {err}"));
            None
        }
    };
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            logging::warn(format!(
                "signed update check skipped: cannot resolve current executable: {err}"
            ));
            return;
        }
    };
    match update::check_and_install_update(
        cfg,
        host_uuid,
        true,
        unix_now_secs(),
        floor,
        &exe,
        held_version.as_deref(),
    )
    .await
    {
        Ok((outcome, new_floor)) => {
            if new_floor > floor {
                if let Err(err) = db.set_stat("update_manifest_floor_unix", new_floor as usize) {
                    logging::warn(format!("persist update manifest watermark failed: {err}"));
                }
            }
            let recommended = match &outcome {
                update::UpdateOutcome::UpToDate { recommended }
                | update::UpdateOutcome::Unavailable { recommended, .. }
                | update::UpdateOutcome::Available { recommended, .. } => recommended.clone(),
                update::UpdateOutcome::Applied { to, .. } => to.clone(),
            };
            if let Some(held) = held_version.as_deref() {
                if !recommended.trim().is_empty() && recommended.trim() != held.trim() {
                    match db.delete_meta("update_rollback_hold_version") {
                        Ok(()) => logging::info(format!(
                            "cleared rollback hold on {held}: server recommends {recommended}"
                        )),
                        Err(err) => {
                            logging::warn(format!("clear update rollback hold failed: {err}"))
                        }
                    }
                }
            }
            match outcome {
                update::UpdateOutcome::UpToDate { recommended } => {
                    logging::info(format!(
                        "update check: up to date (recommended {recommended})"
                    ));
                }
                update::UpdateOutcome::Unavailable {
                    recommended,
                    reason,
                } => {
                    logging::info(format!(
                        "update check: {reason} (recommended {recommended})"
                    ));
                }
                update::UpdateOutcome::Available {
                    recommended,
                    artifact,
                } => {
                    logging::info(format!(
                        "update check: {recommended} available ({})",
                        artifact.filename
                    ));
                }
                update::UpdateOutcome::Applied { from, to, backup } => {
                    logging::info(format!(
                        "applied signed agent update {from} -> {to}; previous binary kept at {}",
                        backup.display()
                    ));
                    if !once {
                        #[cfg(unix)]
                        restart_into_updated_binary();
                        #[cfg(not(unix))]
                        logging::warn(
                            "restart the Janus agent service to activate the updated binary",
                        );
                    }
                }
            }
        }
        Err(err) => logging::warn(format!("signed update check failed: {err:#}")),
    }
}

#[cfg(unix)]
fn restart_into_updated_binary() -> ! {
    use std::os::unix::process::CommandExt;
    let exe = match std::env::current_exe() {
        Ok(path) => path,
        Err(err) => {
            logging::warn(format!(
                "updated binary installed but re-exec path is unknown: {err}; exiting"
            ));
            std::process::exit(0);
        }
    };
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    logging::info(format!("re-executing agent binary {}", exe.display()));
    let err = std::process::Command::new(&exe).args(&args).exec();
    logging::warn(format!(
        "re-exec of updated agent failed: {err}; exiting for service restart"
    ));
    std::process::exit(0);
}

struct RemoteConfigContext {
    http_endpoint: String,
    host_uuid: String,
    signing_key: String,
    agent_id: Option<String>,
    agent_key: Option<String>,
    ca_cert: Option<String>,
}

fn apply_remote_quarantine_state(cfg: &mut AgentConfig, remote: &comms::RemoteScanConfig) {
    let was_quarantined = cfg.quarantined;
    match comms::apply_remote_quarantine(cfg, remote) {
        Ok(()) => {
            if !was_quarantined && cfg.quarantined {
                logging::warn(format!(
                    "agent runtime containment activated: {}",
                    if cfg.quarantine_reason.is_empty() {
                        "quarantined"
                    } else {
                        cfg.quarantine_reason.as_str()
                    }
                ));
            } else if was_quarantined && !cfg.quarantined {
                logging::info("agent runtime containment released");
            }
        }
        Err(err) => logging::warn(format!("remote quarantine state rejected: {err}")),
    }
}

fn apply_remote_non_scan_state(
    cfg: &mut AgentConfig,
    local_cfg: &AgentConfig,
    remote: &comms::RemoteScanConfig,
) {
    if let Err(err) = comms::apply_remote_containment(cfg, remote) {
        logging::warn(format!("remote containment policy rejected: {err}"));
    }
    apply_remote_quarantine_state(cfg, remote);
    if let Err(err) = comms::apply_remote_traffic_blocks(cfg, remote) {
        logging::warn(format!("remote traffic blocking policy rejected: {err}"));
    }
    if let Err(err) = comms::apply_remote_plugins(cfg, &local_cfg.plugin_commands, remote) {
        logging::warn(format!("remote plugin registry rejected: {err}"));
    }
}

fn reconcile_traffic_firewall(cfg: &AgentConfig, state: &mut firewall::TrafficRuntimeState) {
    match firewall::reconcile(cfg, state) {
        Ok(firewall::ReconcileOutcome::Skipped) => {}
        Ok(firewall::ReconcileOutcome::Applied { rule_count }) => {
            logging::warn(format!(
                "active traffic blocking applied: {rule_count} firewall rule(s)"
            ));
        }
        Ok(firewall::ReconcileOutcome::Cleaned) => {
            logging::info("active traffic blocking cleared");
        }
        Err(err) => {
            logging::warn(format!("active traffic blocking update failed: {err}"));
        }
    }
}

/// Fetch the server-side scan configuration, validate it against a clone of
/// the local config, apply it on success, and acknowledge the version/error
/// back to the controller. If the server config is cleared, restore the local
/// startup config (rollback).
async fn refresh_remote_config(
    cfg: &mut AgentConfig,
    local_cfg: &AgentConfig,
    applied_version: &mut i64,
    ctx: &RemoteConfigContext,
    traffic_state: &mut firewall::TrafficRuntimeState,
) {
    let remote = match comms::fetch_agent_config(
        &ctx.http_endpoint,
        &ctx.host_uuid,
        &ctx.signing_key,
        ctx.agent_id.as_deref(),
        ctx.agent_key.as_deref(),
        ctx.ca_cert.as_deref(),
    )
    .await
    {
        Ok(remote) => remote,
        Err(err) => {
            logging::debug(format!("remote config fetch deferred: {err}"));
            return;
        }
    };

    if !remote.configured {
        if *applied_version != 0 {
            // Restore local scan settings while retaining the remotely applied
            // containment policy (it is independent of scan config overrides).
            let denied = cfg.denied_algorithms.clone();
            let containment_version = cfg.containment_policy_version.clone();
            let quarantined = cfg.quarantined;
            let quarantine_reason = cfg.quarantine_reason.clone();
            let traffic_policy_version = cfg.traffic_policy_version.clone();
            let traffic_blocks = cfg.traffic_blocks.clone();
            *cfg = local_cfg.clone();
            cfg.denied_algorithms = denied;
            cfg.containment_policy_version = containment_version;
            cfg.quarantined = quarantined;
            cfg.quarantine_reason = quarantine_reason;
            cfg.traffic_policy_version = traffic_policy_version;
            cfg.traffic_blocks = traffic_blocks;
            discovery::status::set_exclusions(cfg.exclude_dirs.clone());
            *applied_version = 0;
            logging::info("remote scan config cleared; restored local configuration");
        }
        apply_remote_non_scan_state(cfg, local_cfg, &remote);
        reconcile_traffic_firewall(cfg, traffic_state);
        return;
    }
    if remote.version > 0 && remote.version == *applied_version {
        apply_remote_non_scan_state(cfg, local_cfg, &remote);
        reconcile_traffic_firewall(cfg, traffic_state);
        return;
    }

    let mut candidate = local_cfg.clone();
    match comms::apply_remote_scan_config(&mut candidate, &remote) {
        Ok(()) => {
            // Keep the currently applied containment policy unless this
            // response carries a valid replacement.
            candidate.denied_algorithms = cfg.denied_algorithms.clone();
            candidate.containment_policy_version = cfg.containment_policy_version.clone();
            candidate.quarantined = cfg.quarantined;
            candidate.quarantine_reason = cfg.quarantine_reason.clone();
            candidate.plugin_commands = cfg.plugin_commands.clone();
            candidate.plugin_registry_version = cfg.plugin_registry_version.clone();
            candidate.traffic_policy_version = cfg.traffic_policy_version.clone();
            candidate.traffic_blocks = cfg.traffic_blocks.clone();
            apply_remote_non_scan_state(&mut candidate, local_cfg, &remote);
            *cfg = candidate;
            reconcile_traffic_firewall(cfg, traffic_state);
            discovery::status::set_exclusions(cfg.exclude_dirs.clone());
            *applied_version = remote.version;
            if !cfg.containment_policy_version.is_empty() {
                logging::info(format!(
                    "containment policy version={} denied_patterns={}",
                    cfg.containment_policy_version,
                    cfg.denied_algorithms.len()
                ));
            }
            logging::info(format!(
                "applied remote scan config version={}",
                remote.version
            ));
            if remote.version > 0 {
                if let Err(err) = comms::ack_agent_config(
                    &ctx.http_endpoint,
                    &ctx.host_uuid,
                    &ctx.signing_key,
                    ctx.agent_id.as_deref(),
                    ctx.agent_key.as_deref(),
                    ctx.ca_cert.as_deref(),
                    remote.version,
                    None,
                )
                .await
                {
                    logging::warn(format!("config ack failed: {err}"));
                }
            }
        }
        Err(err) => {
            logging::warn(format!(
                "remote scan config version={} rejected: {err}",
                remote.version
            ));
            if remote.version > 0 {
                if let Err(ack_err) = comms::ack_agent_config(
                    &ctx.http_endpoint,
                    &ctx.host_uuid,
                    &ctx.signing_key,
                    ctx.agent_id.as_deref(),
                    ctx.agent_key.as_deref(),
                    ctx.ca_cert.as_deref(),
                    remote.version,
                    Some(&err),
                )
                .await
                {
                    logging::warn(format!("config error ack failed: {ack_err}"));
                }
            }
        }
    }
}
