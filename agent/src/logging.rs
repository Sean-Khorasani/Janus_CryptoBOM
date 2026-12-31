//! Minimal structured JSON logger for the agent (no extra runtime dependency).
//!
//! Controlled by `RUST_LOG` (`error|warn|info|debug|trace`, default `info`).
//! Each operational log line is one JSON object written to stderr, and optionally
//! to a size-rotated file (`--log-file` or `JANUS_AGENT_LOG_FILE`) for services
//! where stderr is not captured:
//! {"timestamp_unix":...,"level":"info","service":"janus-agent","message":"..."}

use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const ERROR: u8 = 1;
const WARN: u8 = 2;
const INFO: u8 = 3;
const DEBUG: u8 = 4;
const TRACE: u8 = 5;
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

static LEVEL: AtomicU8 = AtomicU8::new(INFO);

struct FileSink {
    path: PathBuf,
    file: File,
}

impl FileSink {
    fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    fn rotate_if_needed(&mut self) {
        let too_large = self
            .file
            .metadata()
            .map(|m| m.len() >= MAX_LOG_BYTES)
            .unwrap_or(false);
        if !too_large {
            return;
        }
        let rotated = self.path.with_extension(format!(
            "{}.1",
            self.path
                .extension()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_else(|| "log".to_string())
        ));
        let _ = fs::remove_file(&rotated);
        let _ = fs::rename(&self.path, &rotated);
        if let Ok(file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            self.file = file;
        }
    }

    fn write_line(&mut self, line: &str) {
        self.rotate_if_needed();
        let _ = writeln!(self.file, "{line}");
        let _ = self.file.flush();
    }
}

static FILE_SINK: OnceLock<Mutex<FileSink>> = OnceLock::new();

pub fn init() {
    let raw = std::env::var("RUST_LOG")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let level = if raw.contains("trace") {
        TRACE
    } else if raw.contains("debug") {
        DEBUG
    } else if raw.contains("warn") {
        WARN
    } else if raw.contains("error") {
        ERROR
    } else {
        INFO
    };
    LEVEL.store(level, Ordering::Relaxed);

    let log_file = std::env::var("JANUS_AGENT_LOG_FILE").ok();
    init_file(log_file.as_deref());
}

/// Open/configure optional file logging. Called after `init()` when
/// `--log-file` is provided on the command line.
pub fn init_file(path: Option<&str>) {
    let Some(path) = path.filter(|p| !p.trim().is_empty()) else {
        return;
    };
    if FILE_SINK.get().is_some() {
        return;
    }
    match FileSink::open(Path::new(path)) {
        Ok(sink) => {
            let _ = FILE_SINK.set(Mutex::new(sink));
        }
        Err(err) => {
            eprintln!("janus-agent: cannot open log file {path}: {err}");
        }
    }
}

fn emit(level: u8, name: &str, message: &str) {
    if level > LEVEL.load(Ordering::Relaxed) {
        return;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let line = json!({
        "timestamp_unix": ts,
        "level": name,
        "service": "janus-agent",
        "version": crate::version::full(),
        "message": message,
    });
    let rendered = line.to_string();
    eprintln!("{rendered}");
    if let Some(sink) = FILE_SINK.get() {
        if let Ok(mut sink) = sink.lock() {
            sink.write_line(&rendered);
        }
    }
}

#[allow(dead_code)]
pub fn error(message: impl AsRef<str>) {
    emit(ERROR, "error", message.as_ref());
}

pub fn warn(message: impl AsRef<str>) {
    emit(WARN, "warn", message.as_ref());
}

pub fn info(message: impl AsRef<str>) {
    emit(INFO, "info", message.as_ref());
}

#[allow(dead_code)]
pub fn debug(message: impl AsRef<str>) {
    emit(DEBUG, "debug", message.as_ref());
}
