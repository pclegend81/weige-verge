use crate::models::{sanitize_brand_text, AppConfig, CoreLogLine, RuntimeStatus};
use crate::profile;
#[cfg(not(target_os = "android"))]
use crate::sysproxy;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(target_os = "android")]
use serde::{Deserialize, Serialize};
#[cfg(target_os = "android")]
use tauri::plugin::PluginHandle;

#[cfg(not(target_os = "android"))]
use std::io::{BufRead, BufReader};
#[cfg(not(target_os = "android"))]
use std::process::{Child, Command, Stdio};

#[cfg(target_os = "windows")]
use std::os::windows::io::AsRawHandle;
#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 全局单例 Windows Job Object（带 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE），
/// 在子进程处于 CREATE_SUSPENDED 挂起态时完成入 Job，再由 NtResumeProcess 恢复运行，
/// 彻底消除“spawn 与入 Job 之间”的竞态窗口；且失败时绝不永久缓存无效句柄 0。
#[cfg(target_os = "windows")]
fn assign_child_to_kill_on_close_job(child: &Child) -> Result<(), String> {
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    static JOB_HANDLE: Mutex<Option<isize>> = Mutex::new(None);
    let mut guard = lock_unpoisoned(&JOB_HANDLE);
    let raw_job = if let Some(h) = *guard {
        h
    } else {
        let created = unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(format!(
                    "CreateJobObjectW 失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const core::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                let err = std::io::Error::last_os_error();
                windows_sys::Win32::Foundation::CloseHandle(job);
                return Err(format!("SetInformationJobObject 失败: {}", err));
            }
            job as isize
        };
        *guard = Some(created);
        created
    };

    let ok = unsafe { AssignProcessToJobObject(raw_job as HANDLE, child.as_raw_handle() as HANDLE) };
    if ok == 0 {
        return Err(format!(
            "AssignProcessToJobObject 失败: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn resume_suspended_child(child: &Child) -> Result<(), String> {
    use windows_sys::Win32::Foundation::HANDLE;
    #[link(name = "ntdll")]
    extern "system" {
        fn NtResumeProcess(ProcessHandle: HANDLE) -> i32;
    }
    let status = unsafe { NtResumeProcess(child.as_raw_handle() as HANDLE) };
    if status < 0 {
        return Err(format!("NtResumeProcess 恢复子进程失败 (NTSTATUS=0x{:08x})", status as u32));
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn sha256_file(path: &std::path::Path) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Some(hasher.finalize().into())
}

#[cfg(not(target_os = "android"))]
fn verify_binary_sha256(path: &std::path::Path, expected_hex: &str) -> Result<(), String> {
    let digest = sha256_file(path)
        .ok_or_else(|| format!("无法读取内核文件进行 SHA-256 校验: {}", path.display()))?;
    let got: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    if got.eq_ignore_ascii_case(expected_hex) {
        Ok(())
    } else {
        Err(format!(
            "Weige Core 二进制 {} SHA-256 校验失败（预期 {}, 实际 {}）",
            path.display(),
            expected_hex,
            got
        ))
    }
}

#[cfg(target_os = "android")]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct StartCorePayload {
    home_dir: String,
    config_path: String,
    tun_enabled: bool,
    secret: String,
}

#[cfg(target_os = "android")]
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AutoLaunchPayload {
    enabled: bool,
}

#[cfg(target_os = "android")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AndroidStatusResp {
    core_running: bool,
    vpn_active: bool,
    #[serde(default)]
    private_dns_active: bool,
    #[serde(default)]
    private_dns_server: Option<String>,
    last_error: Option<String>,
}

#[cfg(target_os = "android")]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AndroidBatteryResp {
    ignored: bool,
}

#[cfg(target_os = "android")]
#[derive(Debug, Deserialize)]
struct AndroidLogsResp {
    logs: Vec<CoreLogLine>,
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub config: Mutex<AppConfig>,
    pub config_tx_lock: Mutex<()>,
    pub profile_io_lock: Mutex<()>,
    pub logs: Arc<Mutex<VecDeque<CoreLogLine>>>,
    pub last_error: Mutex<Option<String>>,
    pub router_manager: Arc<crate::router::RouterManager>,
    #[cfg(not(target_os = "android"))]
    pub child: Mutex<Option<Child>>,
    pub desired_running: Arc<AtomicBool>,
    pub handover_exiting: AtomicBool,
    #[allow(dead_code)]
    pub exit_cleaned: AtomicBool,
    pub core_op_lock: Mutex<()>,
    #[cfg(target_os = "android")]
    pub android_plugin: Mutex<Option<PluginHandle<tauri::Wry>>>,
}

impl AppState {
    pub fn new(data_dir: PathBuf, config: AppConfig) -> Self {
        Self {
            data_dir,
            config: Mutex::new(config),
            config_tx_lock: Mutex::new(()),
            profile_io_lock: Mutex::new(()),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(500))),
            last_error: Mutex::new(None),
            router_manager: Arc::new(crate::router::RouterManager::new()),
            #[cfg(not(target_os = "android"))]
            child: Mutex::new(None),
            desired_running: Arc::new(AtomicBool::new(false)),
            handover_exiting: AtomicBool::new(false),
            exit_cleaned: AtomicBool::new(false),
            core_op_lock: Mutex::new(()),
            #[cfg(target_os = "android")]
            android_plugin: Mutex::new(None),
        }
    }

    /// 串行化全局配置的读-改-存事务，防止并发命令互相覆盖内存与磁盘配置
    pub fn mutate_config<F>(&self, f: F) -> Result<AppConfig, String>
    where
        F: FnOnce(&mut AppConfig) -> Result<(), String>,
    {
        let _tx = lock_unpoisoned(&self.config_tx_lock);
        let mut cfg = lock_unpoisoned(&self.config).clone();
        f(&mut cfg)?;
        profile::save_app_config(&self.data_dir, &cfg)?;
        *lock_unpoisoned(&self.config) = cfg.clone();
        Ok(cfg)
    }

    pub fn push_log(&self, level: &str, msg: &str) {
        let mut guard = lock_unpoisoned(&self.logs);
        push_log_to_deque(&mut guard, level, msg);
    }

    #[cfg(any(target_os = "windows", target_os = "macos"))]
    pub fn ensure_system_proxy_guard(&self) -> Result<bool, String> {
        if self.exit_cleaned.load(Ordering::SeqCst) || self.handover_exiting.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let _tx = lock_unpoisoned(&self.config_tx_lock);
        if self.exit_cleaned.load(Ordering::SeqCst) || self.handover_exiting.load(Ordering::SeqCst) {
            return Ok(false);
        }
        let cfg = lock_unpoisoned(&self.config).clone();
        if !cfg.system_proxy {
            return Ok(false);
        }
        let (sys_enabled, sys_server) = sysproxy::get_system_proxy();
        if sys_enabled && sysproxy::proxy_server_matches_port(&sys_server, cfg.mixed_port) {
            return Ok(false);
        }
        sysproxy::set_system_proxy(true, "127.0.0.1", cfg.mixed_port)?;
        self.push_log(
            "warning",
            &format!(
                "系统代理守卫：检测到系统代理被外部变更或关闭（原状态: {}, 原地址: {}），已自动恢复为 127.0.0.1:{}",
                if sys_enabled { "开启" } else { "关闭" },
                if sys_server.trim().is_empty() { "空" } else { sys_server.trim() },
                cfg.mixed_port
            ),
        );
        Ok(true)
    }

    pub fn start_watchdog(state_arc: Arc<AppState>) {
        std::thread::spawn(move || {
            let mut consecutive_failures: u32 = 0;
            loop {
                let sleep_secs = if consecutive_failures == 0 {
                    if cfg!(target_os = "android") { 5 } else { 3 }
                } else {
                    (3u64 * (1u64 << consecutive_failures.min(3))).min(20)
                };
                std::thread::sleep(std::time::Duration::from_secs(sleep_secs));
                if !state_arc.desired_running.load(Ordering::SeqCst) {
                    consecutive_failures = 0;
                    continue;
                }
                // 若正在执行启动/重启/入口优选，跳过本次巡检，避免将切换瞬间误判为内核崩溃
                let _try_op = match state_arc.core_op_lock.try_lock() {
                    Ok(g) => g,
                    Err(_) => continue,
                };
                #[cfg(not(target_os = "android"))]
                let alive = {
                    let mut guard = lock_unpoisoned(&state_arc.child);
                    match guard.as_mut() {
                        Some(c) => matches!(c.try_wait(), Ok(None)),
                        None => false,
                    }
                };
                #[cfg(target_os = "android")]
                let alive = {
                    let st = state_arc.get_status();
                    st.core_running && (!st.tun_mode || st.vpn_active)
                };
                drop(_try_op);
                if alive {
                    consecutive_failures = 0;
                    continue;
                }
                if state_arc.desired_running.load(Ordering::SeqCst) {
                    consecutive_failures += 1;
                    let max_retries = if cfg!(target_os = "android") { 3 } else { 5 };
                    if consecutive_failures > max_retries {
                        state_arc.desired_running.store(false, Ordering::SeqCst);
                        let msg = format!(
                            "Weige Core 连续多次异常退出（已重试 {} 次），已暂停自动重启，请查看日志排查配置或端口冲突。",
                            max_retries
                        );
                        *lock_unpoisoned(&state_arc.last_error) = Some(msg.clone());
                        state_arc.push_log("error", &msg);
                        continue;
                    }
                    state_arc.push_log(
                        "warning",
                        &format!(
                            "检测到 Weige Core 意外终止，后台保活守护正在自动重启（第 {}/{} 次）...",
                            consecutive_failures, max_retries
                        ),
                    );
                    let start_res = {
                        #[cfg(not(target_os = "android"))]
                        {
                            state_arc.start_core()
                        }
                        #[cfg(target_os = "android")]
                        {
                            state_arc.start_core_android()
                        }
                    };
                    if let Err(e) = start_res {
                        *lock_unpoisoned(&state_arc.last_error) = Some(e);
                    }
                }
            }
        });
    }

    #[cfg(not(target_os = "android"))]
    fn find_core_binary(&self) -> Result<PathBuf, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe_dir = exe.parent().ok_or("无法获取程序目录")?;

        #[cfg(target_os = "windows")]
        {
            const EMBEDDED_CORE: &[u8] =
                include_bytes!("../sidecar/weige-core-x86_64-pc-windows-msvc.exe");
            const EXPECTED_HEX: &str = env!("WEIGE_CORE_EXPECTED_SHA256");

            let hex_eq = |digest: [u8; 32]| -> bool {
                let got: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
                got.eq_ignore_ascii_case(EXPECTED_HEX)
            };

            // build.rs 已在编译期校验 sidecar 与 checksums.sha256 并锚定 WEIGE_CORE_EXPECTED_SHA256，
            // 直接比对磁盘二进制的 SHA-256（仅计算一次，避免每次重载重复哈希 70 MB 内存与磁盘文件）
            for c in [
                exe_dir.join("weige-core.exe"),
                exe_dir.join("weige-core-x86_64-pc-windows-msvc.exe"),
            ] {
                if c.exists() {
                    if sha256_file(&c).is_some_and(hex_eq) {
                        return Ok(c);
                    }
                    self.push_log(
                        "warning",
                        &format!("已跳过 SHA-256 校验不匹配的外部 sidecar: {}", c.display()),
                    );
                }
            }

            std::fs::create_dir_all(&self.data_dir)
                .map_err(|e| format!("创建内核运行目录失败: {}", e))?;
            let core_path = self.data_dir.join("weige-core.exe");
            let verified_existing = match std::fs::metadata(&core_path) {
                Ok(meta) if meta.len() == EMBEDDED_CORE.len() as u64 => {
                    sha256_file(&core_path).is_some_and(hex_eq)
                }
                _ => false,
            };
            if !verified_existing {
                let rand_suffix = profile::try_generate_random_secret()
                    .unwrap_or_else(|_| profile::next_unique_id("tmp"));
                let suffix = &rand_suffix[..rand_suffix.len().min(12)];
                let tmp_name = format!("weige-core.{}.tmp", suffix);
                let tmp_path = self.data_dir.join(tmp_name);
                std::fs::write(&tmp_path, EMBEDDED_CORE)
                    .map_err(|e| format!("释放内置 Weige Core 失败: {}", e))?;
                if core_path.exists() {
                    let _ = std::fs::remove_file(&core_path);
                }
                if let Err(e) = std::fs::rename(&tmp_path, &core_path) {
                    let _ = std::fs::remove_file(&tmp_path);
                    return Err(format!("安装内置 Weige Core 失败: {}", e));
                }
                verify_binary_sha256(&core_path, EXPECTED_HEX)?;
            }
            Ok(core_path)
        }

        #[cfg(not(target_os = "windows"))]
        {
            const EXPECTED_HEX: &str = env!("WEIGE_CORE_EXPECTED_SHA256");
            let triple_bin = format!("weige-core-{}", env!("WEIGE_TARGET_TRIPLE"));
            for c in [
                exe_dir.join("weige-core"),
                exe_dir.join("sidecar").join("weige-core"),
                exe_dir.join(&triple_bin),
                exe_dir.join("sidecar").join(&triple_bin),
            ] {
                if c.exists() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if let Ok(meta) = std::fs::metadata(&c) {
                            if (meta.permissions().mode() & 0o002) != 0 {
                                self.push_log(
                                    "warning",
                                    &format!("拒绝加载全局可写的内核文件: {}", c.display()),
                                );
                                continue;
                            }
                        }
                    }
                    if let Err(err_msg) = verify_binary_sha256(&c, EXPECTED_HEX) {
                        self.push_log("warning", &err_msg);
                        continue;
                    }
                    return Ok(c);
                }
            }
            Err("未找到通过 SHA-256 校验的 Weige Core 内核可执行文件 (weige-core)".to_string())
        }
    }

    #[cfg(not(target_os = "android"))]
    pub fn start_core(&self) -> Result<RuntimeStatus, String> {
        let _op_guard = lock_unpoisoned(&self.core_op_lock);

        let cfg = lock_unpoisoned(&self.config).clone();
        let effective_tun =
            cfg.tun_mode || (cfg.router.enabled && cfg.router.forward_mode != "nat");

        let bin_path = {
            // 必须在确认内核真正存活后再置位 desired_running，任何前置失败都不能残留期望运行状态
            self.desired_running.store(false, Ordering::SeqCst);
            // 先停止旧内核，并给 Windows Wintun 预留足够时间释放虚拟网卡与端口，避免重拉瞬间退出
            if self.stop_core_internal() {
                let settle_ms = if effective_tun { 250 } else { 90 };
                std::thread::sleep(std::time::Duration::from_millis(settle_ms));
            }
            self.find_core_binary()?
        };

        let runtime_yaml = profile::build_runtime_config(&self.data_dir, &cfg)?;

        {
            // 对齐 Clash Verge：不再通过探测写死短期 AWS/GeoDNS 入口 IP 到 hosts，
            // 完全交给 Mihomo 按原生短 TTL + 加密国内 proxy-server-nameserver 动态追踪新入口，
            // 同时避免启动/切换订阅时先停内核再额外等待数秒探测断网。

            let mut cmd = Command::new(&bin_path);
            cmd.arg("-d")
                .arg(&self.data_dir)
                .arg("-f")
                .arg(&runtime_yaml)
                .env("WEIGE_GRACEFUL_STDIN", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            if !cfg.secret.trim().is_empty() {
                // 通过子进程环境变量注入 RESTful API 密钥，避免在磁盘 weige-runtime.yaml 中明文落盘
                cmd.env("WEIGE_SECRET", &cfg.secret);
            }

            #[cfg(target_os = "windows")]
            {
                const CREATE_SUSPENDED: u32 = 0x00000004;
                const CREATE_NO_WINDOW: u32 = 0x08000000;
                cmd.creation_flags(CREATE_NO_WINDOW | CREATE_SUSPENDED);
            }

            let mut child = cmd
                .spawn()
                .map_err(|e| format!("启动 Weige Core 失败: {}", e))?;

            #[cfg(target_os = "windows")]
            {
                if let Err(e) = assign_child_to_kill_on_close_job(&child) {
                    let _ = child.kill();
                    let _ = child.wait();
                    let msg = format!("Windows Job Object 安全绑定失败，已中止启动以防孤儿进程泄漏: {}", e);
                    *lock_unpoisoned(&self.last_error) = Some(msg.clone());
                    self.push_log("error", &msg);
                    return Err(msg);
                }
                if let Err(e) = resume_suspended_child(&child) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            }

            if let Some(stdout) = child.stdout.take() {
                let logs = Arc::clone(&self.logs);
                std::thread::spawn(move || {
                    let reader = BufReader::new(stdout);
                    for line in reader.lines().map_while(Result::ok) {
                        let (lvl, msg) = parse_core_log_line(&line);
                        let mut guard = lock_unpoisoned(&logs);
                        push_log_to_deque(&mut guard, &lvl, &msg);
                    }
                });
            }

            if let Some(stderr) = child.stderr.take() {
                let logs = Arc::clone(&self.logs);
                std::thread::spawn(move || {
                    let reader = BufReader::new(stderr);
                    for line in reader.lines().map_while(Result::ok) {
                        let (lvl, msg) = parse_core_log_line(&line);
                        let mut guard = lock_unpoisoned(&logs);
                        push_log_to_deque(
                            &mut guard,
                            if lvl == "info" { "warning" } else { &lvl },
                            &msg,
                        );
                    }
                });
            }

            // 最长等待 2.5 秒完成早退检测与控制端口就绪探测（O7）
            let ctl_sock: Option<std::net::SocketAddr> = {
                let raw = cfg.external_controller.trim();
                let normalized = if raw.starts_with(':') {
                    format!("127.0.0.1{}", raw)
                } else if raw.starts_with("0.0.0.0:") {
                    raw.replacen("0.0.0.0:", "127.0.0.1:", 1)
                } else {
                    raw.to_string()
                };
                normalized.parse().ok()
            };
            let mut ctl_ready = ctl_sock.is_none();
            for step in 0..50 {
                if let Ok(Some(exit)) = child.try_wait() {
                    self.desired_running.store(false, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(45));
                    let err_detail = {
                        let guard = lock_unpoisoned(&self.logs);
                        guard
                            .iter()
                            .rev()
                            .take(8)
                            .find(|l| {
                                let lvl = l.level.to_ascii_lowercase();
                                (lvl == "error" || lvl == "warning")
                                    && !l.message.contains("启动后立即退出")
                            })
                            .map(|l| l.message.trim().to_string())
                            .filter(|s| !s.is_empty())
                    };
                    let err = match err_detail {
                        Some(detail) => format!(
                            "Weige Core 启动后立即退出 (code: {:?})：{}",
                            exit.code(),
                            detail
                        ),
                        None => format!("Weige Core 启动后立即退出 (code: {:?})", exit.code()),
                    };
                    *lock_unpoisoned(&self.last_error) = Some(err.clone());
                    self.push_log("error", &err);
                    return Err(err);
                }
                if let Some(addr) = ctl_sock {
                    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(50)).is_ok() {
                        ctl_ready = true;
                        break;
                    }
                } else if step >= 5 {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            if !ctl_ready {
                self.push_log(
                    "warning",
                    "Weige Core 进程已启动，但控制端口在 2.5s 内暂未就绪（可能仍在加载路由库）",
                );
            }

            *lock_unpoisoned(&self.child) = Some(child);
            self.desired_running.store(true, Ordering::SeqCst);
            *lock_unpoisoned(&self.last_error) = None;
            if effective_tun && !crate::elevation::is_elevated() {
                let warn_msg = if cfg!(target_os = "macos") {
                    "当前未授予虚拟网卡 (TUN) 内核权限，macOS utun 无法生效；请点击首页「授权并开启 TUN」输入开机密码一次。"
                } else {
                    "当前未以管理员身份运行，Windows 虚拟网卡 (TUN) 无法生效，请以管理员身份重启后开启 TUN。"
                };
                self.push_log("warning", warn_msg);
            }
            #[cfg(target_os = "windows")]
            if cfg.router.enabled && effective_tun && crate::elevation::is_elevated() {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    crate::router::ensure_tun_forwarding_windows();
                });
            }
            self.push_log(
                "info",
                &format!(
                    "Weige Core 已启动，混合端口 {}，控制接口 {}",
                    cfg.mixed_port, cfg.external_controller
                ),
            );
            Ok(self.get_status())
        }
    }

    #[cfg(target_os = "android")]
    pub fn start_core(&self) -> Result<RuntimeStatus, String> {
        self.start_core_android()
    }

    #[cfg(target_os = "android")]
    fn start_core_android(&self) -> Result<RuntimeStatus, String> {
        let _op_guard = lock_unpoisoned(&self.core_op_lock);
        let cfg = lock_unpoisoned(&self.config).clone();
        let runtime_yaml = profile::build_runtime_config(&self.data_dir, &cfg)?;
        let handle = lock_unpoisoned(&self.android_plugin)
            .clone()
            .ok_or_else(|| "Android WeigeVpnPlugin 尚未初始化".to_string())?;

        let resp = handle
            .run_mobile_plugin::<AndroidStatusResp>(
                "startCore",
                StartCorePayload {
                    home_dir: self.data_dir.to_string_lossy().to_string(),
                    config_path: runtime_yaml.to_string_lossy().to_string(),
                    tun_enabled: cfg.tun_mode,
                    secret: cfg.secret.clone(),
                },
            )
            .map_err(|e| format!("调用 Android 内核失败: {}", e))?;

        self.desired_running.store(resp.core_running, Ordering::SeqCst);
        *lock_unpoisoned(&self.last_error) = resp.last_error.clone();
        Ok(self.get_status_with_android(Some(resp)))
    }

    #[cfg(not(target_os = "android"))]
    fn stop_core_internal(&self) -> bool {
        use std::io::Write;
        let mut guard = lock_unpoisoned(&self.child);
        if let Some(mut c) = guard.take() {
            // 先通过 stdin 管道发送 quit 并关闭 EOF，让 Windows/Unix 内核都能优雅卸载 WinTun 与释放端口（H9）
            if let Some(mut stdin) = c.stdin.take() {
                let _ = stdin.write_all(b"quit\n");
                let _ = stdin.flush();
                drop(stdin);
            }
            #[cfg(unix)]
            unsafe {
                libc::kill(c.id() as libc::pid_t, libc::SIGTERM);
            }
            for _ in 0..40 {
                if let Ok(Some(_)) = c.try_wait() {
                    self.push_log("info", "Weige Core 已完成优雅退出");
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            self.push_log("warning", "Weige Core 优雅退出超时 (2000ms)，已强制终止子进程");
            let _ = c.kill();
            let _ = c.wait();
            true
        } else {
            false
        }
    }

    pub fn stop_core(&self) -> Result<RuntimeStatus, String> {
        #[cfg(not(target_os = "android"))]
        {
            let _op_guard = lock_unpoisoned(&self.core_op_lock);
            self.desired_running.store(false, Ordering::SeqCst);
            self.stop_core_internal();
            self.push_log("info", "Weige Core 已停止");
            Ok(self.get_status())
        }

        #[cfg(target_os = "android")]
        {
            let _op_guard = lock_unpoisoned(&self.core_op_lock);
            self.desired_running.store(false, Ordering::SeqCst);
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(handle) = handle {
                let resp = handle
                    .run_mobile_plugin::<AndroidStatusResp>("stopCore", ())
                    .map_err(|e| format!("停止 Android 内核失败: {}", e))?;
                return Ok(self.get_status_with_android(Some(resp)));
            }
            Ok(self.get_status())
        }
    }

    pub fn sync_android_auto_launch(&self, enabled: bool) -> Result<(), String> {
        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(h) = handle {
                let _ = h
                    .run_mobile_plugin::<serde_json::Value>(
                        "setAutoLaunch",
                        AutoLaunchPayload { enabled },
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
        #[cfg(not(target_os = "android"))]
        let _ = enabled;
        Ok(())
    }

    pub fn is_battery_optimization_ignored(&self) -> bool {
        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(h) = handle {
                if let Ok(resp) =
                    h.run_mobile_plugin::<AndroidBatteryResp>("isBatteryOptimizationIgnored", ())
                {
                    return resp.ignored;
                }
            }
            false
        }
        #[cfg(not(target_os = "android"))]
        true
    }

    pub fn request_ignore_battery_optimization(&self) -> Result<bool, String> {
        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(h) = handle {
                let resp = h
                    .run_mobile_plugin::<AndroidBatteryResp>(
                        "requestIgnoreBatteryOptimization",
                        (),
                    )
                    .map_err(|e| format!("请求忽略电池优化失败: {}", e))?;
                return Ok(resp.ignored);
            }
            Err("Android 插件尚未就绪".to_string())
        }
        #[cfg(not(target_os = "android"))]
        Ok(true)
    }

    pub fn get_status(&self) -> RuntimeStatus {
        #[cfg(not(target_os = "android"))]
        {
            let cfg = lock_unpoisoned(&self.config).clone();
            let effective_tun =
                cfg.tun_mode || (cfg.router.enabled && cfg.router.forward_mode != "nat");
            let running = {
                let mut guard = lock_unpoisoned(&self.child);
                match guard.as_mut() {
                    Some(c) => match c.try_wait() {
                        Ok(None) => true,
                        Ok(Some(_)) => {
                            *guard = None;
                            false
                        }
                        Err(e) => {
                            // try_wait 偶发系统调用错误时不丢弃 Child 句柄，避免变成孤儿进程
                            self.push_log("warning", &format!("检查内核进程状态异常: {}", e));
                            true
                        }
                    },
                    None => {
                        // 若内核正处于热重载/入口优选切换窗口（core_op_lock 占用且期望运行），不向前端闪烁“已停止”
                        self.desired_running.load(Ordering::SeqCst)
                            && self.core_op_lock.try_lock().is_err()
                    }
                }
            };
            let (sys_enabled, sys_server) = sysproxy::get_system_proxy();
            let weige_sys_proxy = sys_enabled
                && sysproxy::proxy_server_matches_port(&sys_server, cfg.mixed_port);
            let last_error = lock_unpoisoned(&self.last_error).clone();

            let is_admin = crate::elevation::is_elevated();
            let tun_effective = running && effective_tun && is_admin;

            RuntimeStatus {
                core_running: running,
                app_version: crate::models::APP_VERSION.to_string(),
                core_version: format!("Weige Core v{} (Mihomo 1.19.35)", crate::models::APP_VERSION),
                system_proxy: if cfg!(any(target_os = "windows", target_os = "macos")) {
                    weige_sys_proxy
                } else {
                    cfg.system_proxy
                },
                tun_mode: effective_tun,
                vpn_active: false,
                platform: std::env::consts::OS.to_string(),
                external_controller: cfg.external_controller,
                config_dir: self.data_dir.to_string_lossy().to_string(),
                last_error,
                is_admin,
                tun_effective,
                private_dns_active: false,
                private_dns_server: None,
            }
        }

        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            let mut plugin_err: Option<String> = None;
            let resp = match handle {
                Some(h) => match h.run_mobile_plugin::<AndroidStatusResp>("getStatus", ()) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        plugin_err = Some(format!("读取 Android 状态失败: {}", e));
                        None
                    }
                },
                None => None,
            };
            if let Some(err_msg) = plugin_err {
                let mut le = lock_unpoisoned(&self.last_error);
                if le.is_none() {
                    *le = Some(err_msg);
                }
            }
            self.get_status_with_android(resp)
        }
    }

    #[cfg(target_os = "android")]
    fn get_status_with_android(&self, resp: Option<AndroidStatusResp>) -> RuntimeStatus {
        let cfg = lock_unpoisoned(&self.config).clone();
        let last_error = resp
            .as_ref()
            .and_then(|r| r.last_error.clone())
            .or_else(|| lock_unpoisoned(&self.last_error).clone());
        let vpn_active = resp.as_ref().map(|r| r.vpn_active).unwrap_or(false);
        let private_dns_active = resp.as_ref().map(|r| r.private_dns_active).unwrap_or(false);
        let private_dns_server = resp.as_ref().and_then(|r| r.private_dns_server.clone());
        RuntimeStatus {
            core_running: resp.as_ref().map(|r| r.core_running).unwrap_or(false),
            app_version: crate::models::APP_VERSION.to_string(),
            core_version: format!("Weige Core v{} (Android)", crate::models::APP_VERSION),
            system_proxy: false,
            tun_mode: cfg.tun_mode,
            vpn_active,
            platform: "android".to_string(),
            external_controller: cfg.external_controller,
            config_dir: self.data_dir.to_string_lossy().to_string(),
            last_error,
            is_admin: true,
            tun_effective: vpn_active,
            private_dns_active,
            private_dns_server,
        }
    }

    pub fn get_logs(&self) -> Vec<CoreLogLine> {
        #[cfg(not(target_os = "android"))]
        {
            lock_unpoisoned(&self.logs).iter().cloned().collect()
        }
        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(h) = handle {
                if let Ok(resp) = h.run_mobile_plugin::<AndroidLogsResp>("getLogs", ()) {
                    return resp.logs;
                }
            }
            lock_unpoisoned(&self.logs).iter().cloned().collect()
        }
    }

    pub fn clear_logs(&self) {
        lock_unpoisoned(&self.logs).clear();
        #[cfg(target_os = "android")]
        {
            let handle = lock_unpoisoned(&self.android_plugin).clone();
            if let Some(h) = handle {
                let _ = h.run_mobile_plugin::<serde_json::Value>("clearLogs", ());
            }
        }
    }
}

fn push_log_to_deque(deque: &mut VecDeque<CoreLogLine>, level: &str, msg: &str) {
    if deque.len() >= 500 {
        deque.pop_front();
    }
    deque.push_back(CoreLogLine {
        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
        level: level.to_string(),
        message: sanitize_brand_text(msg),
    });
}

#[cfg(not(target_os = "android"))]
fn parse_core_log_line(raw: &str) -> (String, String) {
    let lower = raw.to_lowercase();
    let level = if lower.contains("level=error") || lower.contains("fatal") {
        "error"
    } else if lower.contains("level=warning") || lower.contains("level=warn") {
        "warning"
    } else if lower.contains("level=debug") {
        "debug"
    } else {
        "info"
    };

    let msg = if let Some(idx) = raw.find("msg=\"") {
        raw[idx + 5..].trim_end_matches('"').to_string()
    } else {
        raw.to_string()
    };
    (level.to_string(), sanitize_brand_text(&msg))
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    #[test]
    fn test_embedded_core_extraction() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige-core-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let state = AppState::new(tmp_dir.clone(), AppConfig::default());
        let core_bin = state.find_core_binary().expect("should extract embedded core");
        assert!(core_bin.exists());

        // 篡改已释放的 core 文件 1 个字节：必须校验失败并重新覆盖恢复正版二进制（H8）
        let mut tampered = std::fs::read(&core_bin).unwrap();
        tampered[0] ^= 0xff;
        std::fs::write(&core_bin, &tampered).unwrap();
        assert!(verify_binary_sha256(&core_bin, env!("WEIGE_CORE_EXPECTED_SHA256")).is_err());
        let restored = state.find_core_binary().expect("tampered core must be rejected & restored");
        assert!(verify_binary_sha256(&restored, env!("WEIGE_CORE_EXPECTED_SHA256")).is_ok());

        let output = Command::new(&core_bin)
            .arg("-v")
            .output()
            .expect("should execute extracted core");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("Weige Core"), "unexpected output: {}", stdout);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
