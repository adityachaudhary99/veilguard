/// Anti-debug detection.
///
/// Detects common debuggers and analysis tools. On detection, the runtime
/// refuses to initialize — the obfuscated code won't run under a debugger.

/// Check if a debugger is currently attached to this process.
pub fn is_debugger_present() -> bool {
    // Platform-specific checks
    #[cfg(target_os = "windows")]
    {
        is_debugger_present_windows()
    }

    #[cfg(target_os = "linux")]
    {
        is_debugger_present_linux()
    }

    #[cfg(target_os = "macos")]
    {
        is_debugger_present_macos()
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        false
    }
}

#[cfg(target_os = "windows")]
fn is_debugger_present_windows() -> bool {
    // Check Windows API IsDebuggerPresent
    unsafe extern "system" {
        fn IsDebuggerPresent() -> i32;
    }
    let api_result = unsafe { IsDebuggerPresent() } != 0;

    // Also check environment for common Python debuggers
    let env_check = check_python_debugger_env();

    api_result || env_check
}

#[cfg(target_os = "linux")]
fn is_debugger_present_linux() -> bool {
    // Check /proc/self/status for TracerPid
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("TracerPid:") {
                let pid: i32 = rest.trim().parse().unwrap_or(0);
                if pid != 0 {
                    return true;
                }
            }
        }
    }
    check_python_debugger_env()
}

#[cfg(target_os = "macos")]
fn is_debugger_present_macos() -> bool {
    // Use sysctl to check P_TRACED flag
    use std::mem;

    #[repr(C)]
    struct KinfoProc {
        _pad: [u8; 32],
        p_flag: i32,
        _rest: [u8; 620],
    }

    unsafe extern "C" {
        fn sysctl(
            name: *const i32,
            namelen: u32,
            oldp: *mut std::ffi::c_void,
            oldlenp: *mut usize,
            newp: *const std::ffi::c_void,
            newlen: usize,
        ) -> i32;
    }

    let mut info: KinfoProc = unsafe { mem::zeroed() };
    let mut size = mem::size_of::<KinfoProc>();
    let mib = [1i32, 14, 1, std::process::id() as i32]; // CTL_KERN, KERN_PROC, KERN_PROC_PID

    let ret = unsafe {
        sysctl(
            mib.as_ptr(),
            4,
            &mut info as *mut _ as *mut std::ffi::c_void,
            &mut size,
            std::ptr::null(),
            0,
        )
    };

    if ret == 0 {
        const P_TRACED: i32 = 0x00000800;
        if info.p_flag & P_TRACED != 0 {
            return true;
        }
    }

    check_python_debugger_env()
}

/// Check for common Python debugging environment indicators.
fn check_python_debugger_env() -> bool {
    // Check for known debugger environment variables
    let debug_env_vars = [
        "PYDEVD_USE_FRAME_EVAL",
        "PYTHONBREAKPOINT",
        "_PYCHARM_HOSTED",
        "VSCODE_PID",
    ];

    for var in &debug_env_vars {
        if std::env::var(var).is_ok() {
            return true;
        }
    }

    // Check if sys.gettrace() would return something (via process name heuristics)
    let debug_processes = ["pydevd", "debugpy", "pdb"];
    if let Ok(cmdline) = std::env::var("_") {
        for proc in &debug_processes {
            if cmdline.contains(proc) {
                return true;
            }
        }
    }

    false
}
