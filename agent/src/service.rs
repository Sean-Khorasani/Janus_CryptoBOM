//! Windows Service Control Manager integration (`--service`).
//!
//! The SCM requires a process to call `StartServiceCtrlDispatcherW` promptly on
//! startup and report status through a registered handler. The actual agent
//! daemon runs on a worker thread with its own Tokio runtime; STOP/SHUTDOWN
//! control codes set the shared shutdown flag, which the daemon loop checks
//! during its wait/idle windows so it exits cleanly and SCM marks it STOPPED.

use anyhow::Result;
use std::sync::atomic::{AtomicBool, Ordering};

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// True when the service control manager (or an operator) requested shutdown.
pub fn shutdown_requested() -> bool {
    SHUTDOWN.load(Ordering::Relaxed)
}

#[cfg(not(target_os = "windows"))]
pub fn run_service(_args: crate::Args) -> Result<()> {
    anyhow::bail!("--service is only supported on Windows")
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use anyhow::anyhow;
    use std::ffi::c_void;
    use std::ptr;
    use std::sync::OnceLock;
    use windows_sys::Win32::System::Services::{
        RegisterServiceCtrlHandlerExW, SetServiceStatus, StartServiceCtrlDispatcherW,
        SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN,
        SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
        SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_STOP_PENDING, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS,
    };

    static SERVICE_ARGS: OnceLock<crate::Args> = OnceLock::new();
    static STATUS_HANDLE: OnceLock<usize> = OnceLock::new();
    const SERVICE_NAME: &str = "JanusCryptoBOMAgent";

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn handle() -> SERVICE_STATUS_HANDLE {
        STATUS_HANDLE
            .get()
            .map(|p| *p as SERVICE_STATUS_HANDLE)
            .unwrap_or(ptr::null_mut())
    }

    fn set_status(state: u32, accepted: u32, exit_code: u32) {
        let h = handle();
        if h.is_null() {
            return;
        }
        let status = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepted,
            dwWin32ExitCode: exit_code,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: 0,
        };
        unsafe {
            SetServiceStatus(h, &status);
        }
    }

    unsafe extern "system" fn control_handler(
        control: u32,
        _event_type: u32,
        _event_data: *mut c_void,
        _context: *mut c_void,
    ) -> u32 {
        match control {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                if !SHUTDOWN.swap(true, Ordering::SeqCst) {
                    crate::logging::info("service stop requested; shutting down");
                    set_status(SERVICE_STOP_PENDING, 0, 0);
                }
                0
            }
            // Interrogate and other controls are acknowledged by returning no error.
            _ => 0,
        }
    }

    unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
        let Some(args) = SERVICE_ARGS.get() else {
            return;
        };
        let name = wide(SERVICE_NAME);
        let h =
            RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(control_handler), ptr::null_mut());
        if h.is_null() {
            crate::logging::error("RegisterServiceCtrlHandlerExW failed");
            return;
        }
        STATUS_HANDLE.set(h as usize).ok();
        set_status(SERVICE_START_PENDING, 0, 0);

        let config_path = args.config.clone();
        let log_file = args.log_file.clone();
        let worker = std::thread::Builder::new()
            .name("janus-agent-worker".to_string())
            .spawn(move || {
                let worker_args = crate::Args {
                    config: config_path,
                    once: false,
                    service: true,
                    log_file,
                    command: None,
                };
                match tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt.block_on(crate::run_agent(&worker_args)),
                    Err(err) => Err(anyhow!("build service runtime: {err}")),
                }
            });

        match worker {
            Ok(handle) => {
                set_status(
                    SERVICE_RUNNING,
                    SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                    0,
                );
                crate::logging::info("service running");
                let result = handle.join();
                let exit_code = match result {
                    Ok(Ok(())) => 0,
                    Ok(Err(err)) => {
                        crate::logging::error(format!("agent daemon failed: {err:#}"));
                        1
                    }
                    Err(_) => {
                        crate::logging::error("agent worker thread panicked");
                        1
                    }
                };
                set_status(SERVICE_STOPPED, 0, exit_code);
            }
            Err(err) => {
                crate::logging::error(format!("failed to start agent worker thread: {err}"));
                set_status(SERVICE_STOPPED, 0, 1);
            }
        }
    }

    pub fn run_service(args: crate::Args) -> Result<()> {
        let _ = SERVICE_ARGS.set(args);
        let name = wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: name.as_ptr() as *mut u16,
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW {
                lpServiceName: ptr::null_mut(),
                lpServiceProc: None,
            },
        ];
        let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
        if ok == 0 {
            return Err(anyhow!(
                "StartServiceCtrlDispatcherW failed (run via SCM using --service): {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
pub use imp::run_service;
