#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "windows")]
fn ensure_single_instance() -> bool {
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    };
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };

    // 使用当前登录会话内的 Local 命名空间，避免普通权限与管理员权限实例间因 Global DACL 差异漏检
    let mutex_name: Vec<u16> = "Local\\WeigeVergeSingleInstanceMutex\0"
        .encode_utf16()
        .collect();
    let title: Vec<u16> = "Weige Verge\0".encode_utf16().collect();

    // 以管理员身份重启时，旧实例需要一点时间退出并释放互斥锁
    let wait_for_previous = std::env::args().any(|a| a == "--elevated-restart");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);

    loop {
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 1, mutex_name.as_ptr());
            let err = GetLastError();
            let already_running = (!handle.is_null() && err == ERROR_ALREADY_EXISTS)
                || (handle.is_null() && err == ERROR_ACCESS_DENIED);
            if already_running {
                if !handle.is_null() {
                    CloseHandle(handle);
                }
                if wait_for_previous && std::time::Instant::now() < deadline {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    continue;
                }
                let hwnd = FindWindowW(std::ptr::null(), title.as_ptr());
                if !hwnd.is_null() {
                    ShowWindow(hwnd, SW_RESTORE);
                    SetForegroundWindow(hwnd);
                }
                return false;
            }
            // Intentionally leak mutex handle for the lifetime of the process
        }
        return true;
    }
}

#[cfg(not(target_os = "windows"))]
fn ensure_single_instance_unix() -> Option<std::fs::File> {
    use std::io::Write;
    let base_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .or_else(|| std::env::var_os("TMPDIR"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let lock_path = base_dir.join("weige-verge.single-instance.lock");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&lock_path)
        else {
            return None;
        };
        let rc = unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            eprintln!("[instance] 检测到已有 Weige Verge 实例正在运行，本次启动退出");
            return None;
        }
        let _ = f.set_len(0);
        let _ = write!(f, "{}", std::process::id());
        Some(f)
    }
    #[cfg(not(unix))]
    {
        let _ = lock_path;
        None
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    if weige_verge_lib::try_auto_elevate_on_startup() {
        return;
    }

    #[cfg(target_os = "windows")]
    if !ensure_single_instance() {
        return;
    }

    #[cfg(not(target_os = "windows"))]
    let _instance_lock = match ensure_single_instance_unix() {
        Some(f) => f,
        None => return,
    };

    weige_verge_lib::run()
}
