//! Windows 管理员权限检测、提权重启与冲突客户端检测。
//! 虚拟网卡（wintun）在 Windows 上必须由管理员权限进程创建，否则内核只能以普通代理端口运行，
//! 不读取系统代理的程序（如 Antigravity 的 language_server、Claude Code CLI）将无法联网。

/// 当前进程是否以管理员权限运行（非 Windows 平台恒为 true）
#[cfg(target_os = "windows")]
pub fn is_elevated() -> bool {
    use std::sync::OnceLock;
    static CACHED: OnceLock<bool> = OnceLock::new();
    *CACHED.get_or_init(|| unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut core::ffi::c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    })
}

#[cfg(target_os = "macos")]
pub fn find_macos_core_binary() -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    let triple_bin = format!("weige-core-{}", env!("WEIGE_TARGET_TRIPLE"));
    for c in [
        exe_dir.join("weige-core"),
        exe_dir.join("sidecar").join("weige-core"),
        exe_dir.join(&triple_bin),
        exe_dir.join("sidecar").join(&triple_bin),
    ] {
        if let Ok(meta) = std::fs::metadata(&c) {
            if meta.is_file() && (meta.permissions().mode() & 0o002) == 0 {
                return Some(c);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub fn is_elevated() -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    if let Some(core) = find_macos_core_binary() {
        if let Ok(meta) = std::fs::metadata(&core) {
            return meta.uid() == 0
                && (meta.permissions().mode() & 0o4000) != 0
                && (meta.permissions().mode() & 0o002) == 0;
        }
    }
    false
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn is_elevated() -> bool {
    true
}

/// 最高权限计划任务名称（一次 UAC 授权注册后，后续免弹窗启动与开机自启共用）
#[cfg(target_os = "windows")]
pub const ELEVATED_TASK_NAME: &str = "WeigeVergeElevated";
#[cfg(target_os = "windows")]
pub const AUTO_LAUNCH_TASK_NAME: &str = "WeigeVergeAutoLaunch";
#[cfg(target_os = "windows")]
const ELEVATION_REG_KEY: &str = "Software\\WeigeVerge";
#[cfg(target_os = "windows")]
const ELEVATION_REG_VAL: &str = "ElevatedTaskExe";
#[cfg(target_os = "windows")]
const AUTO_LAUNCH_REG_VAL: &str = "AutoLaunchTaskExe";

#[cfg(target_os = "windows")]
fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

#[cfg(target_os = "windows")]
fn run_powershell_elevated_helper(script: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let out = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("调用 PowerShell 失败: {}", e))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        return Err(if !err.is_empty() { err } else { stdout });
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn read_recorded_reg_exe(val_name: &str) -> Option<String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu.open_subkey(ELEVATION_REG_KEY).ok()?;
    key.get_value::<String, _>(val_name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "windows")]
fn write_recorded_reg_exe(val_name: &str, exe: Option<&str>) {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    if let Some(path) = exe {
        if let Ok((key, _)) = hkcu.create_subkey(ELEVATION_REG_KEY) {
            let _ = key.set_value(val_name, &path);
        }
    } else if let Ok(key) = hkcu.open_subkey_with_flags(ELEVATION_REG_KEY, winreg::enums::KEY_WRITE) {
        let _ = key.delete_value(val_name);
    }
}

#[cfg(target_os = "windows")]
fn read_recorded_task_exe() -> Option<String> {
    read_recorded_reg_exe(ELEVATION_REG_VAL)
}

#[cfg(target_os = "windows")]
fn write_recorded_task_exe(exe: Option<&str>) {
    write_recorded_reg_exe(ELEVATION_REG_VAL, exe);
}

/// 在已取得管理员权限的实例中注册/更新最高权限计划任务（以后双击或开机自启均可免 UAC 直接提权）
#[cfg(target_os = "windows")]
pub fn ensure_elevated_task_registered() -> Result<(), String> {
    if !is_elevated() {
        return Err("需要管理员权限才可注册免弹窗提权任务".to_string());
    }
    let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径: {}", e))?;
    let exe_str = exe.to_string_lossy().to_string();
    if read_recorded_task_exe()
        .as_deref()
        .is_some_and(|recorded| recorded.eq_ignore_ascii_case(&exe_str))
    {
        // 已记录当前路径，仍快速检查任务是否存在（存在则跳过重建）
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let exists = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", ELEVATED_TASK_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .is_ok_and(|o| o.status.success());
        if exists {
            return Ok(());
        }
    }

    let escaped_exe = ps_single_quote(&exe_str);
    let script = format!(
        "$exe = '{exe}'; \
         $act = New-ScheduledTaskAction -Execute $exe -Argument '--from-task --elevated-restart'; \
         $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew; \
         $id = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         $pri = New-ScheduledTaskPrincipal -UserId $id -LogonType Interactive -RunLevel Highest; \
         Register-ScheduledTask -TaskName '{task}' -Action $act -Settings $set -Principal $pri -Force | Out-Null",
        exe = escaped_exe,
        task = ELEVATED_TASK_NAME
    );
    run_powershell_elevated_helper(&script)?;
    write_recorded_task_exe(Some(&exe_str));
    Ok(())
}

/// 注册或移除最高权限开机自启计划任务
#[cfg(target_os = "windows")]
pub fn set_elevated_auto_launch_task(enable: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    if !enable {
        let _ = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", AUTO_LAUNCH_TASK_NAME, "/F"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        write_recorded_reg_exe(AUTO_LAUNCH_REG_VAL, None);
        return Ok(());
    }
    if !is_elevated() {
        return Err("未处于管理员权限，暂无法创建最高权限开机自启任务".to_string());
    }
    let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径: {}", e))?;
    let exe_str = exe.to_string_lossy().to_string();
    let escaped_exe = ps_single_quote(&exe_str);
    let script = format!(
        "$exe = '{exe}'; \
         $act = New-ScheduledTaskAction -Execute $exe -Argument '--silent --from-task'; \
         $trg = New-ScheduledTaskTrigger -AtLogOn -User ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name); \
         $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -MultipleInstances IgnoreNew; \
         $id = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; \
         $pri = New-ScheduledTaskPrincipal -UserId $id -LogonType Interactive -RunLevel Highest; \
         Register-ScheduledTask -TaskName '{task}' -Action $act -Trigger $trg -Settings $set -Principal $pri -Force | Out-Null",
        exe = escaped_exe,
        task = AUTO_LAUNCH_TASK_NAME
    );
    run_powershell_elevated_helper(&script)?;
    write_recorded_reg_exe(AUTO_LAUNCH_REG_VAL, Some(&exe_str));
    Ok(())
}

#[cfg(target_os = "windows")]
pub fn is_elevated_auto_launch_task_enabled() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    std::process::Command::new("schtasks")
        .args(["/Query", "/TN", AUTO_LAUNCH_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

#[cfg(target_os = "windows")]
pub fn is_elevated_auto_launch_task_up_to_date() -> bool {
    if !is_elevated_auto_launch_task_enabled() {
        return false;
    }
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    read_recorded_reg_exe(AUTO_LAUNCH_REG_VAL)
        .as_deref()
        .is_some_and(|recorded| recorded.eq_ignore_ascii_case(&exe.to_string_lossy()))
}

/// 若已注册指向当前 exe 的免弹窗提权任务，尝试静默触发并返回 true
#[cfg(target_os = "windows")]
pub fn try_run_elevated_task_for_current_exe() -> bool {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let exe_str = exe.to_string_lossy();
    let Some(recorded) = read_recorded_task_exe() else {
        return false;
    };
    if !recorded.eq_ignore_ascii_case(&exe_str) {
        return false;
    }
    let ok = std::process::Command::new("schtasks")
        .args(["/Run", "/TN", ELEVATED_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success());
    if !ok {
        // 任务可能已被外部删除，清理陈旧标记避免后续启动重复尝试
        write_recorded_task_exe(None);
    }
    ok
}

/// 进程冷启动免 UAC 提权接力：仅在非管理员且未带防循环标记时触发已授权的最高权限计划任务
#[cfg(target_os = "windows")]
pub fn try_auto_elevate_on_startup() -> bool {
    if is_elevated() {
        return false;
    }
    if std::env::args().any(|a| a == "--from-task" || a == "--elevated-restart" || a == "--no-auto-elevate") {
        return false;
    }
    try_run_elevated_task_for_current_exe()
}

/// 以管理员身份重新启动当前程序（优先尝试免 UAC 计划任务，未注册或需透传参数时弹一次 UAC 授权框）
#[cfg(target_os = "windows")]
pub fn relaunch_as_admin(extra_args: &[String]) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    if extra_args.is_empty() && try_run_elevated_task_for_current_exe() {
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| format!("无法获取程序路径: {}", e))?;
    let to_w = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();

    let mut params = vec!["--elevated-restart".to_string()];
    for a in extra_args {
        params.push(format!("\"{}\"", a.replace('"', "")));
    }

    let verb = to_w("runas");
    let file = to_w(&exe.to_string_lossy());
    let params_w = to_w(&params.join(" "));

    let ret = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_w.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if (ret as isize) <= 32 {
        return Err("未获得管理员授权（已取消 UAC 提示或启动失败）".to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn grant_macos_tun_permission() -> Result<(), String> {
    let core_path = find_macos_core_binary()
        .ok_or_else(|| "未在应用目录找到 weige-core 内核文件，请确认已完整安装 Weige Verge.app".to_string())?;
    let path_str = core_path.to_string_lossy().to_string();
    if path_str.starts_with("/Volumes/") {
        return Err(
            "当前正在只读磁盘镜像 (.dmg) 中运行，请先把 Weige Verge 拖入「应用程序」(Applications) 文件夹并从那里打开后再授权 TUN。".to_string(),
        );
    }

    let out = std::process::Command::new("osascript")
        .args([
            "-e",
            "on run argv",
            "-e",
            "do shell script \"chown root:wheel \" & quoted form of item 1 of argv & \" && chmod 4755 \" & quoted form of item 1 of argv with administrator privileges",
            "-e",
            "end run",
            "--",
            &path_str,
        ])
        .output()
        .map_err(|e| format!("调用 macOS 管理员授权窗口失败: {}", e))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if err.contains("-128") || err.to_ascii_lowercase().contains("cancel") {
            return Err("已取消 macOS 管理员密码授权".to_string());
        }
        return Err(if err.is_empty() {
            "macOS 内核权限授权失败，请先将应用拖入「应用程序」文件夹后重试".to_string()
        } else {
            format!("macOS 内核权限授权失败: {}", err)
        });
    }

    if !is_elevated() {
        return Err("授权命令已执行，但未检测到 root SetUID 权限，请确认应用所在目录支持权限写入".to_string());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[allow(dead_code)]
pub fn relaunch_as_admin(_extra_args: &[String]) -> Result<(), String> {
    grant_macos_tun_permission()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn relaunch_as_admin(_extra_args: &[String]) -> Result<(), String> {
    Err("当前平台无需以管理员身份重启".to_string())
}

#[cfg(target_os = "windows")]
const SHARE_NODE_FW_PREFIX: &str = "WeigeVerge-ShareNode-";

/// 为共享出口节点自动配置或清理 Windows 入站防火墙规则（仅放行指定 TCP/UDP 端口）
#[cfg(target_os = "windows")]
pub fn sync_share_node_firewall(enable: bool, port: u16) -> Result<(), String> {
    let cleanup = format!(
        "Get-NetFirewallRule -DisplayName '{prefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue",
        prefix = SHARE_NODE_FW_PREFIX
    );
    if !enable || port == 0 {
        let _ = run_powershell_elevated_helper(&cleanup);
        return Ok(());
    }
    if !is_elevated() {
        return Err("未以管理员权限运行，请点击「以管理员身份重启」或在 Windows 防火墙手动放行该端口".to_string());
    }
    let script = format!(
        "{cleanup}; \
         New-NetFirewallRule -DisplayName '{prefix}TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -Profile Any | Out-Null; \
         New-NetFirewallRule -DisplayName '{prefix}UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {port} -Profile Any | Out-Null",
        cleanup = cleanup,
        prefix = SHARE_NODE_FW_PREFIX,
        port = port
    );
    run_powershell_elevated_helper(&script)
        .map_err(|e| format!("配置 Windows 防火墙入站放行失败: {}", e))
}

#[cfg(not(target_os = "windows"))]
pub fn sync_share_node_firewall(_enable: bool, _port: u16) -> Result<(), String> {
    Ok(())
}

/// 枚举本机可用于接入的 IPv4 地址（优先 Tailscale/CGNAT 100.64/10，其次局域网私网 IP，排除回环、APIPA 与 TUN 虚拟网段）
#[cfg(target_os = "windows")]
pub fn list_local_ipv4_candidates() -> Vec<(String, String)> {
    use std::net::Ipv4Addr;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let script = r#"@(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -notlike '198.18.*' -and $_.InterfaceAlias -notmatch '^(Weige|Clash|Mihomo|Meta|Wintun)' } | ForEach-Object { [PSCustomObject]@{ alias = [string]$_.InterfaceAlias; ip = [string]$_.IPAddress } }) | ConvertTo-Json -Compress"#;
    let Ok(out) = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().trim_start_matches('\u{feff}').to_string();
    if raw.is_empty() || raw == "null" {
        return Vec::new();
    }

    #[derive(serde::Deserialize)]
    struct Row {
        alias: String,
        ip: String,
    }
    let rows: Vec<Row> = if raw.starts_with('[') {
        serde_json::from_str(&raw).unwrap_or_default()
    } else if let Ok(one) = serde_json::from_str::<Row>(&raw) {
        vec![one]
    } else {
        Vec::new()
    };

    let mut parsed: Vec<(u8, String, String)> = rows
        .into_iter()
        .filter_map(|r| {
            let ip: Ipv4Addr = r.ip.trim().parse().ok()?;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                return None;
            }
            let oct = ip.octets();
            let tier = if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
                0 // Tailscale / CGNAT
            } else if ip.is_private() {
                1 // 局域网 IP
            } else {
                2 // 公网 IP
            };
            Some((tier, r.alias, r.ip))
        })
        .collect();
    parsed.sort_by_key(|x| (x.0, x.2.clone()));
    parsed.into_iter().map(|(_, a, ip)| (a, ip)).collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_ifconfig_ipv4(raw: &str) -> Vec<(String, String)> {
    use std::net::Ipv4Addr;

    let mut current_iface = String::new();
    let mut parsed: Vec<(u8, String, String)> = Vec::new();
    for line in raw.lines() {
        if !line.starts_with([' ', '\t']) {
            if let Some((iface, _)) = line.split_once(':') {
                current_iface = iface.trim().to_string();
            } else {
                current_iface.clear();
            }
            continue;
        }
        if current_iface.is_empty() || current_iface == "lo0" {
            continue;
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            let ip_str = rest.split_whitespace().next().unwrap_or("").trim();
            let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || ip.is_link_local() {
                continue;
            }
            let oct = ip.octets();
            if oct[0] == 198 && (oct[1] == 18 || oct[1] == 19) {
                continue;
            }
            let tier = if oct[0] == 100 && (oct[1] & 0xc0) == 64 {
                0
            } else if ip.is_private() {
                1
            } else {
                2
            };
            parsed.push((tier, current_iface.clone(), ip_str.to_string()));
        }
    }
    parsed.sort_by_key(|x| (x.0, x.2.clone()));
    parsed.dedup_by(|a, b| a.2 == b.2);
    parsed.into_iter().map(|(_, iface, ip)| (iface, ip)).collect()
}

#[cfg(target_os = "macos")]
pub fn list_local_ipv4_candidates() -> Vec<(String, String)> {
    let Ok(out) = std::process::Command::new("/sbin/ifconfig").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_macos_ifconfig_ipv4(&text)
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn list_local_ipv4_candidates() -> Vec<(String, String)> {
    Vec::new()
}

#[cfg(any(target_os = "macos", test))]
const KNOWN_MACOS_CONFLICTS: &[&str] = &[
    "clash verge",
    "verge-mihomo",
    "verge-mihomo-alpha",
    "clashx",
    "clashx pro",
    "clash-meta",
    "mihomo",
    "surge",
    "loon",
    "quantumult x",
    "shadowrocket",
    "v2rayu",
    "v2box",
    "sing-box",
    "nekoray",
    "flclash",
    "sparkle",
];

#[cfg(any(target_os = "macos", test))]
pub fn conflicting_macos_from_process_names(names: &[String]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for raw in names {
        let base = std::path::Path::new(raw.trim())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(raw.trim());
        let lower = base.to_ascii_lowercase();
        if KNOWN_MACOS_CONFLICTS.contains(&lower.as_str())
            && !found.iter().any(|f| f.eq_ignore_ascii_case(base))
        {
            found.push(base.to_string());
        }
    }
    found
}

#[cfg(target_os = "macos")]
pub fn detect_conflicting_clients_with_cache(force_refresh: bool) -> Vec<String> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    type TimedStringList = Option<(Instant, Vec<String>)>;
    static CACHE: OnceLock<Mutex<TimedStringList>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if !force_refresh {
        if let Some((ts, ref list)) = *cache.lock().unwrap_or_else(|e| e.into_inner()) {
            if ts.elapsed() < Duration::from_secs(5) {
                return list.clone();
            }
        }
    }

    let found = match std::process::Command::new("/bin/ps")
        .args(["-eo", "comm="])
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let names: Vec<String> = text
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            conflicting_macos_from_process_names(&names)
        }
        Err(_) => Vec::new(),
    };
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), found.clone()));
    found
}

#[cfg(target_os = "windows")]
pub fn detect_conflicting_clients_with_cache(force_refresh: bool) -> Vec<String> {
    use std::os::windows::process::CommandExt;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    type TimedStringList = Option<(Instant, Vec<String>)>;
    static CACHE: OnceLock<Mutex<TimedStringList>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if !force_refresh {
        if let Some((ts, ref list)) = *cache.lock().unwrap_or_else(|e| e.into_inner()) {
            if ts.elapsed() < Duration::from_secs(5) {
                return list.clone();
            }
        }
    }

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let found = match std::process::Command::new("tasklist")
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            let names: Vec<String> = text
                .lines()
                .filter_map(|l| l.split(',').next())
                .map(|s| s.trim().trim_matches('"').to_string())
                .collect();
            conflicting_from_process_names(&names)
        }
        Err(_) => Vec::new(),
    };
    *cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), found.clone()));
    found
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
pub fn detect_conflicting_clients_with_cache(_force_refresh: bool) -> Vec<String> {
    Vec::new()
}

#[cfg(any(target_os = "windows", test))]
const KNOWN_CONFLICTS: &[&str] = &[
    "clash-verge.exe",
    "verge-mihomo.exe",
    "verge-mihomo-alpha.exe",
    "clash for windows.exe",
    "clash-win64.exe",
    "clash-meta.exe",
    "mihomo.exe",
    "mihomo-windows-amd64.exe",
    "flclash.exe",
    "flclashcore.exe",
    "v2rayn.exe",
    "sing-box.exe",
    "nekoray.exe",
    "nekobox.exe",
    "claudelink.exe",
];

#[cfg(any(target_os = "windows", test))]
pub fn conflicting_from_process_names(names: &[String]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for n in names {
        let lower = n.to_ascii_lowercase();
        if KNOWN_CONFLICTS.contains(&lower.as_str()) && !found.iter().any(|f| f.eq_ignore_ascii_case(n)) {
            found.push(n.clone());
        }
    }
    found
}


#[cfg(any(target_os = "windows", test))]
fn is_valid_uwp_sid(sid: &str) -> bool {
    let clean = sid.trim();
    clean.starts_with("S-1-15-2-")
        && clean.len() > 10
        && clean.len() <= 128
        && clean
            .chars()
            .all(|c| c.is_ascii_digit() || c == 'S' || c == '-')
}

#[cfg(target_os = "windows")]
pub fn list_uwp_apps() -> Result<Vec<crate::models::UwpAppInfo>, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    let script = r#"
$exemptRaw = (& CheckNetIsolation.exe LoopbackExempt -s 2>$null) -join "`n"
$exemptSet = @{}
foreach ($m in [regex]::Matches($exemptRaw, 'S-1-15-2-[0-9-]+')) {
  $exemptSet[$m.Value] = $true
}
$rows = @()
$regPath = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppContainer\Mappings'
if (Test-Path $regPath) {
  Get-ChildItem $regPath -ErrorAction SilentlyContinue | ForEach-Object {
    $sid = [string]$_.PSChildName
    if ($sid -match '^S-1-15-2-[0-9-]+$') {
      $p = Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue
      $moniker = [string]$p.Moniker
      $disp = [string]$p.DisplayName
      $friendly = if ($disp -and -not $disp.StartsWith('@{')) { $disp } elseif ($moniker) { ($moniker -split '_')[0] } else { $sid }
      $rows += [PSCustomObject]@{
        sid = $sid
        name = if ($moniker) { $moniker } else { $sid }
        display_name = $friendly
        exempted = [bool]$exemptSet.ContainsKey($sid)
      }
    }
  }
}
$rows | Sort-Object @{E={$_.exempted};Descending=$true}, display_name | ConvertTo-Json -Compress
"#;
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("枚举 UWP 应用失败: {}", e))?;
    if !out.status.success() {
        return Err("读取本机 UWP 应用列表失败".to_string());
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().trim_start_matches('\u{feff}').to_string();
    if raw.is_empty() || raw == "null" {
        return Ok(Vec::new());
    }
    if raw.starts_with('[') {
        serde_json::from_str(&raw).map_err(|e| format!("解析 UWP 列表失败: {}", e))
    } else {
        let single: crate::models::UwpAppInfo =
            serde_json::from_str(&raw).map_err(|e| format!("解析 UWP 应用失败: {}", e))?;
        Ok(vec![single])
    }
}

#[cfg(not(target_os = "windows"))]
pub fn list_uwp_apps() -> Result<Vec<crate::models::UwpAppInfo>, String> {
    Ok(Vec::new())
}

#[cfg(target_os = "windows")]
pub fn set_uwp_loopback_exempt(sids: &[String], enable: bool) -> Result<usize, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x08000000;

    if !is_elevated() {
        return Err("修改 Windows UWP 回环豁免需要管理员权限，请先点击首页「以管理员身份重启」。".to_string());
    }
    let mode_flag = if enable { "-a" } else { "-d" };
    let mut updated = 0usize;
    for raw_sid in sids {
        let sid = raw_sid.trim();
        if !is_valid_uwp_sid(sid) {
            return Err(format!("包含非法的 UWP SID: {}", sid));
        }
        let param = format!("-p={}", sid);
        let out = std::process::Command::new("CheckNetIsolation.exe")
            .args(["LoopbackExempt", mode_flag, &param])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("调用 CheckNetIsolation.exe 失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Err(format!(
                "设置 UWP 回环豁免失败 ({}): {}",
                sid,
                if !err.is_empty() { err } else { stdout }
            ));
        }
        updated += 1;
    }
    Ok(updated)
}

#[cfg(not(target_os = "windows"))]
pub fn set_uwp_loopback_exempt(_sids: &[String], _enable: bool) -> Result<usize, String> {
    Err("UWP 回环代理豁免仅支持 Windows 平台".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_conflict_detection() {
        let names = vec![
            "explorer.exe".to_string(),
            "clash-verge-service.exe".to_string(),
            "verge-mihomo.exe".to_string(),
            "Clash-Verge.exe".to_string(),
            "weige-core.exe".to_string(),
            "verge-mihomo.exe".to_string(),
        ];
        let c = conflicting_from_process_names(&names);
        assert_eq!(c, vec!["verge-mihomo.exe".to_string(), "Clash-Verge.exe".to_string()]);
    }

    #[test]
    fn test_macos_ifconfig_and_conflict_detection() {
        let ifconfig_raw = "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\nen0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tinet 192.168.10.22 netmask 0xffffff00 broadcast 192.168.10.255\nutun4: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1280\n\tinet 100.70.143.118 --> 100.70.143.118 netmask 0xffffffff\nutun9: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500\n\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000\n";
        let ips = parse_macos_ifconfig_ipv4(ifconfig_raw);
        assert_eq!(
            ips,
            vec![
                ("utun4".to_string(), "100.70.143.118".to_string()),
                ("en0".to_string(), "192.168.10.22".to_string()),
            ]
        );

        let procs = vec![
            "/Applications/Clash Verge.app/Contents/MacOS/Clash Verge".to_string(),
            "/Applications/Surge.app/Contents/MacOS/Surge".to_string(),
            "/Applications/Weige Verge.app/Contents/MacOS/weige-core".to_string(),
        ];
        assert_eq!(
            conflicting_macos_from_process_names(&procs),
            vec!["Clash Verge".to_string(), "Surge".to_string()]
        );
    }

    #[test]
    fn test_uwp_sid_validation() {
        assert!(is_valid_uwp_sid("S-1-15-2-3624051433-2125758914-1423191267-1740899205-1073925389-3782572162-737981194"));
        assert!(!is_valid_uwp_sid("S-1-5-18"));
        assert!(!is_valid_uwp_sid("S-1-15-2-1234; calc.exe"));
    }
}
