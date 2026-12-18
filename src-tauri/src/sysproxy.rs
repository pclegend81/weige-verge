#[cfg(target_os = "windows")]
mod imp {
    use std::ptr;
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    use winreg::enums::*;
    use winreg::RegKey;

    const INTERNET_SETTINGS_KEY: &str =
        "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    const RUN_KEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const APP_RUN_NAME: &str = "Weige Verge";
    const DEFAULT_BYPASS: &str = "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;192.168.*;<local>";
    const BACKUP_ENABLE_VAL: &str = "WeigeBackupProxyEnable";
    const BACKUP_SERVER_VAL: &str = "WeigeBackupProxyServer";
    const BACKUP_OVERRIDE_VAL: &str = "WeigeBackupProxyOverride";
    const BACKUP_PAC_VAL: &str = "WeigeBackupAutoConfigURL";
    const BACKUP_MARKER_VAL: &str = "WeigeBackupTimestamp";

    pub fn set_system_proxy(enable: bool, host: &str, port: u16) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(INTERNET_SETTINGS_KEY)
            .map_err(|e| format!("打开注册表失败: {}", e))?;

        let server = format!("{}:{}", host, port);
        if enable {
            // 仅当当前并非本软件自身配置（包括未启用、其他端口如 127.0.0.1:10808、企业代理或 PAC 脚本）且尚未备份时才写入快照
            let prev_enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            let prev_srv: String = key.get_value("ProxyServer").unwrap_or_default();
            let prev_ov: String = key.get_value("ProxyOverride").unwrap_or_default();
            let prev_pac: String = key.get_value("AutoConfigURL").unwrap_or_default();
            let already_weige_exact = prev_enable != 0
                && prev_srv.trim().eq_ignore_ascii_case(&server)
                && prev_pac.trim().is_empty();
            let has_backup = key.get_value::<u32, _>(BACKUP_ENABLE_VAL).is_ok();
            let wrote_backup = !already_weige_exact && !has_backup;
            if wrote_backup {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
                    .to_string();
                let sanitized_prev_srv = if prev_enable == 0
                    && prev_pac.trim().is_empty()
                    && super::is_loopback_proxy_server(&prev_srv)
                {
                    String::new()
                } else {
                    prev_srv.clone()
                };
                key.set_value(BACKUP_ENABLE_VAL, &prev_enable)
                    .map_err(|e| format!("备份 ProxyEnable 失败: {}", e))?;
                key.set_value(BACKUP_SERVER_VAL, &sanitized_prev_srv)
                    .map_err(|e| format!("备份 ProxyServer 失败: {}", e))?;
                key.set_value(BACKUP_OVERRIDE_VAL, &prev_ov)
                    .map_err(|e| format!("备份 ProxyOverride 失败: {}", e))?;
                key.set_value(BACKUP_PAC_VAL, &prev_pac)
                    .map_err(|e| format!("备份 AutoConfigURL 失败: {}", e))?;
                let _ = key.set_value(BACKUP_MARKER_VAL, &ts);
            }
            if !prev_pac.is_empty() {
                let _ = key.delete_value("AutoConfigURL");
            }
            if let Err(e) = (|| -> Result<(), String> {
                key.set_value("ProxyEnable", &1u32)
                    .map_err(|e| format!("写入 ProxyEnable 失败: {}", e))?;
                key.set_value("ProxyServer", &server)
                    .map_err(|e| format!("写入 ProxyServer 失败: {}", e))?;
                key.set_value("ProxyOverride", &DEFAULT_BYPASS)
                    .map_err(|e| format!("写入 ProxyOverride 失败: {}", e))?;
                Ok(())
            })() {
                let _ = key.set_value("ProxyEnable", &prev_enable);
                if prev_srv.trim().is_empty() {
                    let _ = key.delete_value("ProxyServer");
                } else {
                    let _ = key.set_value("ProxyServer", &prev_srv);
                }
                if prev_ov.trim().is_empty() {
                    let _ = key.delete_value("ProxyOverride");
                } else {
                    let _ = key.set_value("ProxyOverride", &prev_ov);
                }
                if prev_pac.trim().is_empty() {
                    let _ = key.delete_value("AutoConfigURL");
                } else {
                    let _ = key.set_value("AutoConfigURL", &prev_pac);
                }
                if wrote_backup {
                    let _ = key.delete_value(BACKUP_ENABLE_VAL);
                    let _ = key.delete_value(BACKUP_SERVER_VAL);
                    let _ = key.delete_value(BACKUP_OVERRIDE_VAL);
                    let _ = key.delete_value(BACKUP_PAC_VAL);
                    let _ = key.delete_value(BACKUP_MARKER_VAL);
                }
                return Err(e);
            }
        } else {
            let restore_enable: u32 = key.get_value(BACKUP_ENABLE_VAL).unwrap_or(0);
            key.set_value("ProxyEnable", &restore_enable)
                .map_err(|e| format!("写入 ProxyEnable 失败: {}", e))?;
            let _ = key.delete_value(BACKUP_ENABLE_VAL);
            let _ = key.delete_value(BACKUP_MARKER_VAL);

            if let Ok(bk_srv) = key.get_value::<String, _>(BACKUP_SERVER_VAL) {
                if bk_srv.trim().is_empty() {
                    let _ = key.delete_value("ProxyServer");
                } else {
                    let _ = key.set_value("ProxyServer", &bk_srv);
                }
                let _ = key.delete_value(BACKUP_SERVER_VAL);
            }
            if let Ok(bk_ov) = key.get_value::<String, _>(BACKUP_OVERRIDE_VAL) {
                if bk_ov.trim().is_empty() {
                    let _ = key.delete_value("ProxyOverride");
                } else {
                    let _ = key.set_value("ProxyOverride", &bk_ov);
                }
                let _ = key.delete_value(BACKUP_OVERRIDE_VAL);
            }
            if let Ok(bk_pac) = key.get_value::<String, _>(BACKUP_PAC_VAL) {
                if bk_pac.trim().is_empty() {
                    let _ = key.delete_value("AutoConfigURL");
                } else {
                    let _ = key.set_value("AutoConfigURL", &bk_pac);
                }
                let _ = key.delete_value(BACKUP_PAC_VAL);
            }
        }

        unsafe {
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, ptr::null(), 0);
            InternetSetOptionW(ptr::null_mut(), INTERNET_OPTION_REFRESH, ptr::null(), 0);
        }

        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_system_proxy() -> (bool, String) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(INTERNET_SETTINGS_KEY) {
            let enabled: u32 = key.get_value("ProxyEnable").unwrap_or(0);
            let server: String = key.get_value("ProxyServer").unwrap_or_default();
            return (enabled != 0, server);
        }
        (false, String::new())
    }

    pub fn set_auto_launch(enable: bool) -> Result<(), String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (key, _) = hkcu
            .create_subkey(RUN_KEY)
            .map_err(|e| format!("打开开机启动注册表失败: {}", e))?;

        if enable {
            if crate::elevation::is_elevated()
                && crate::elevation::set_elevated_auto_launch_task(true).is_ok()
            {
                // 已创建最高权限开机自启任务，清理普通权限 Run 注册表项避免登录时双启
                let _ = key.delete_value(APP_RUN_NAME);
                return Ok(());
            }
            let exe = std::env::current_exe().map_err(|e| format!("获取程序路径失败: {}", e))?;
            let cmd_val = format!("\"{}\" --silent", exe.display());
            key.set_value(APP_RUN_NAME, &cmd_val)
                .map_err(|e| format!("写入开机启动项失败: {}", e))?;
        } else {
            let _ = key.delete_value(APP_RUN_NAME);
            let _ = crate::elevation::set_elevated_auto_launch_task(false);
        }
        Ok(())
    }

    pub fn is_auto_launch_enabled() -> bool {
        if crate::elevation::is_elevated_auto_launch_task_enabled() {
            return true;
        }
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) = hkcu.open_subkey(RUN_KEY) {
            let val: Result<String, _> = key.get_value(APP_RUN_NAME);
            return val.map(|s| !s.trim().is_empty()).unwrap_or(false);
        }
        false
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
struct MacProxyEndpointBackup {
    enabled: bool,
    server: String,
    port: u16,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
struct MacAutoProxyBackup {
    enabled: bool,
    url: String,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, Default)]
struct MacServiceBackup {
    web: MacProxyEndpointBackup,
    secure: MacProxyEndpointBackup,
    socks: MacProxyEndpointBackup,
    autoproxy: MacAutoProxyBackup,
    bypass_domains: Vec<String>,
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_services(raw: &str) -> Vec<String> {
    raw.lines()
        .map(|l| l.trim())
        .filter(|l| {
            !l.is_empty()
                && !l.starts_with("An asterisk")
                && !l.starts_with('*')
        })
        .filter(|l| {
            let lower = l.to_ascii_lowercase();
            !lower.contains("tailscale")
                && !lower.contains("zerotier")
                && !lower.contains("weige")
                && !lower.starts_with("utun")
        })
        .map(|l| l.to_string())
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_endpoint(raw: &str) -> MacProxyEndpointBackup {
    let mut out = MacProxyEndpointBackup::default();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Enabled") {
                out.enabled = val.eq_ignore_ascii_case("Yes") || val == "1";
            } else if key.eq_ignore_ascii_case("Server") && !val.eq_ignore_ascii_case("(null)") {
                out.server = val.to_string();
            } else if key.eq_ignore_ascii_case("Port") {
                out.port = val.parse::<u16>().unwrap_or(0);
            }
        }
    }
    out
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_autoproxy(raw: &str) -> MacAutoProxyBackup {
    let mut out = MacAutoProxyBackup::default();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Enabled") {
                out.enabled = val.eq_ignore_ascii_case("Yes") || val == "1";
            } else if key.eq_ignore_ascii_case("URL")
                && !val.eq_ignore_ascii_case("(null)")
                && !val.eq_ignore_ascii_case("none")
            {
                out.url = val.to_string();
            }
        }
    }
    out
}

#[cfg(any(target_os = "macos", test))]
fn parse_networksetup_bypass_domains(raw: &str) -> Vec<String> {
    if raw.contains("There aren't any bypass domains") {
        return Vec::new();
    }
    raw.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect()
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
mod imp {
    use super::{
        parse_networksetup_autoproxy, parse_networksetup_bypass_domains,
        parse_networksetup_endpoint, parse_networksetup_services, xml_escape, MacServiceBackup,
    };
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;

    const LAUNCH_AGENT_LABEL: &str = "io.github.weige.verge";
    const DEFAULT_BYPASS_MACOS: &[&str] = &[
        "127.0.0.1",
        "localhost",
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
    ];

    fn home_dir() -> Result<PathBuf, String> {
        std::env::var("HOME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| "无法读取当前用户 HOME 目录".to_string())
    }

    fn backup_file_path() -> Option<PathBuf> {
        home_dir().ok().map(|h| {
            h.join("Library")
                .join("Application Support")
                .join("io.github.weige.verge")
                .join("macos-proxy-backup.json")
        })
    }

    fn launch_agent_path() -> Result<PathBuf, String> {
        Ok(home_dir()?
            .join("Library")
            .join("LaunchAgents")
            .join(format!("{}.plist", LAUNCH_AGENT_LABEL)))
    }

    fn run_networksetup(args: &[&str]) -> Result<String, String> {
        let out = Command::new("/usr/sbin/networksetup")
            .args(args)
            .output()
            .map_err(|e| format!("调用 networksetup 失败: {}", e))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Err(if !err.is_empty() { err } else { stdout });
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    fn service_has_ip(service: &str) -> bool {
        let Ok(info) = run_networksetup(&["-getinfo", service]) else {
            return false;
        };
        info.lines().any(|line| {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("IP address:") {
                let ip = rest.trim();
                !ip.is_empty() && !ip.eq_ignore_ascii_case("none") && ip != "0.0.0.0"
            } else {
                false
            }
        })
    }

    fn target_network_services() -> Result<Vec<String>, String> {
        let raw = run_networksetup(&["-listallnetworkservices"])?;
        let all = parse_networksetup_services(&raw);
        if all.is_empty() {
            return Err("未检测到可用的 macOS 网络服务".to_string());
        }
        let active: Vec<String> = all
            .iter()
            .filter(|svc| service_has_ip(svc))
            .cloned()
            .collect();
        if !active.is_empty() {
            Ok(active)
        } else {
            Ok(all)
        }
    }

    fn capture_service_backup(service: &str) -> MacServiceBackup {
        let web = run_networksetup(&["-getwebproxy", service])
            .map(|s| parse_networksetup_endpoint(&s))
            .unwrap_or_default();
        let secure = run_networksetup(&["-getsecurewebproxy", service])
            .map(|s| parse_networksetup_endpoint(&s))
            .unwrap_or_default();
        let socks = run_networksetup(&["-getsocksfirewallproxy", service])
            .map(|s| parse_networksetup_endpoint(&s))
            .unwrap_or_default();
        let autoproxy = run_networksetup(&["-getautoproxyurl", service])
            .map(|s| parse_networksetup_autoproxy(&s))
            .unwrap_or_default();
        let bypass_domains = run_networksetup(&["-getproxybypassdomains", service])
            .map(|s| parse_networksetup_bypass_domains(&s))
            .unwrap_or_default();
        MacServiceBackup {
            web,
            secure,
            socks,
            autoproxy,
            bypass_domains,
        }
    }

    pub fn set_system_proxy(enable: bool, host: &str, port: u16) -> Result<(), String> {
        let services = target_network_services()?;
        let backup_path = backup_file_path();

        if enable {
            if let Some(ref bp) = backup_path {
                if !bp.exists() {
                    let mut map = BTreeMap::new();
                    let mut all_already_weige = true;
                    for svc in &services {
                        let snap = capture_service_backup(svc);
                        let is_ours = snap.web.enabled
                            && snap.web.server.eq_ignore_ascii_case(host)
                            && snap.web.port == port
                            && !snap.autoproxy.enabled;
                        if !is_ours {
                            all_already_weige = false;
                        }
                        map.insert(svc.clone(), snap);
                    }
                    if !all_already_weige {
                        if let Some(parent) = bp.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        if let Ok(json) = serde_json::to_string_pretty(&map) {
                            let _ = std::fs::write(bp, json);
                        }
                    }
                }
            }

            let port_str = port.to_string();
            for svc in &services {
                let _ = run_networksetup(&["-setautoproxystate", svc, "off"]);
                run_networksetup(&["-setwebproxy", svc, host, &port_str])?;
                run_networksetup(&["-setwebproxystate", svc, "on"])?;
                run_networksetup(&["-setsecurewebproxy", svc, host, &port_str])?;
                run_networksetup(&["-setsecurewebproxystate", svc, "on"])?;
                run_networksetup(&["-setsocksfirewallproxy", svc, host, &port_str])?;
                run_networksetup(&["-setsocksfirewallproxystate", svc, "on"])?;

                let mut bypass_args = vec!["-setproxybypassdomains", svc.as_str()];
                bypass_args.extend_from_slice(DEFAULT_BYPASS_MACOS);
                let _ = run_networksetup(&bypass_args);
            }
            return Ok(());
        }

        let restored = if let Some(ref bp) = backup_path {
            if bp.exists() {
                let parsed = std::fs::read_to_string(bp)
                    .ok()
                    .and_then(|s| serde_json::from_str::<BTreeMap<String, MacServiceBackup>>(&s).ok());
                let _ = std::fs::remove_file(bp);
                if let Some(map) = parsed {
                    for (svc, snap) in &map {
                        if !snap.web.server.is_empty() && snap.web.port > 0 {
                            let p = snap.web.port.to_string();
                            let _ = run_networksetup(&["-setwebproxy", svc, &snap.web.server, &p]);
                        }
                        let _ = run_networksetup(&[
                            "-setwebproxystate",
                            svc,
                            if snap.web.enabled { "on" } else { "off" },
                        ]);

                        if !snap.secure.server.is_empty() && snap.secure.port > 0 {
                            let p = snap.secure.port.to_string();
                            let _ = run_networksetup(&["-setsecurewebproxy", svc, &snap.secure.server, &p]);
                        }
                        let _ = run_networksetup(&[
                            "-setsecurewebproxystate",
                            svc,
                            if snap.secure.enabled { "on" } else { "off" },
                        ]);

                        if !snap.socks.server.is_empty() && snap.socks.port > 0 {
                            let p = snap.socks.port.to_string();
                            let _ = run_networksetup(&["-setsocksfirewallproxy", svc, &snap.socks.server, &p]);
                        }
                        let _ = run_networksetup(&[
                            "-setsocksfirewallproxystate",
                            svc,
                            if snap.socks.enabled { "on" } else { "off" },
                        ]);

                        if !snap.autoproxy.url.is_empty() {
                            let _ = run_networksetup(&["-setautoproxyurl", svc, &snap.autoproxy.url]);
                        }
                        let _ = run_networksetup(&[
                            "-setautoproxystate",
                            svc,
                            if snap.autoproxy.enabled { "on" } else { "off" },
                        ]);

                        if snap.bypass_domains.is_empty() {
                            let _ = run_networksetup(&["-setproxybypassdomains", svc, "Empty"]);
                        } else {
                            let mut args: Vec<&str> = vec!["-setproxybypassdomains", svc.as_str()];
                            for d in &snap.bypass_domains {
                                args.push(d.as_str());
                            }
                            let _ = run_networksetup(&args);
                        }
                    }
                    true
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };

        if !restored {
            for svc in &services {
                let _ = run_networksetup(&["-setwebproxystate", svc, "off"]);
                let _ = run_networksetup(&["-setsecurewebproxystate", svc, "off"]);
                let _ = run_networksetup(&["-setsocksfirewallproxystate", svc, "off"]);
            }
        }
        Ok(())
    }

    pub fn get_system_proxy() -> (bool, String) {
        let Ok(services) = target_network_services() else {
            return (false, String::new());
        };
        for svc in services {
            if let Ok(raw) = run_networksetup(&["-getwebproxy", &svc]) {
                let ep = parse_networksetup_endpoint(&raw);
                if ep.enabled && !ep.server.is_empty() && ep.port > 0 {
                    return (true, format!("{}:{}", ep.server, ep.port));
                }
            }
        }
        (false, String::new())
    }

    pub fn set_auto_launch(enable: bool) -> Result<(), String> {
        let plist_path = launch_agent_path()?;
        if enable {
            let exe = std::env::current_exe().map_err(|e| format!("获取可执行文件路径失败: {}", e))?;
            let exe_esc = xml_escape(&exe.to_string_lossy());
            if let Some(parent) = plist_path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("创建 LaunchAgents 目录失败: {}", e))?;
            }
            let plist = format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{label}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe}</string>
        <string>--silent</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
</dict>
</plist>
"#,
                label = LAUNCH_AGENT_LABEL,
                exe = exe_esc
            );
            std::fs::write(&plist_path, plist)
                .map_err(|e| format!("写入 macOS 开机启动配置失败: {}", e))?;
        } else if plist_path.exists() {
            std::fs::remove_file(&plist_path)
                .map_err(|e| format!("移除 macOS 开机启动配置失败: {}", e))?;
        }
        Ok(())
    }

    pub fn is_auto_launch_enabled() -> bool {
        launch_agent_path().map(|p| p.exists()).unwrap_or(false)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod imp {
    pub fn set_system_proxy(_enable: bool, _host: &str, _port: u16) -> Result<(), String> {
        Ok(())
    }

    #[allow(dead_code)]
    pub fn get_system_proxy() -> (bool, String) {
        (false, String::new())
    }

    pub fn set_auto_launch(_enable: bool) -> Result<(), String> {
        Ok(())
    }

    #[allow(dead_code)]
    pub fn is_auto_launch_enabled() -> bool {
        false
    }
}

#[cfg(not(target_os = "android"))]
pub use imp::get_system_proxy;
#[cfg(any(target_os = "windows", target_os = "macos"))]
pub use imp::is_auto_launch_enabled;
pub use imp::{set_auto_launch, set_system_proxy};

#[allow(dead_code)]
pub fn proxy_server_matches_port(server: &str, port: u16) -> bool {
    let port_str = port.to_string();
    server.split([';', ',']).any(|part| {
        let endpoint = part.split('=').next_back().unwrap_or(part).trim();
        endpoint
            .rsplit_once(':')
            .is_some_and(|(_, p)| p.trim() == port_str)
    })
}

#[allow(dead_code)]
fn is_loopback_proxy_server(server: &str) -> bool {
    let clean = server.trim();
    if clean.is_empty() {
        return false;
    }
    clean.split([';', ',']).all(|part| {
        let endpoint = part.split('=').next_back().unwrap_or(part).trim();
        let host = endpoint
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(endpoint)
            .trim_matches(|c| c == '[' || c == ']');
        host.eq_ignore_ascii_case("127.0.0.1")
            || host.eq_ignore_ascii_case("localhost")
            || host == "::1"
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_macos_networksetup_outputs() {
        let raw_services = "An asterisk (*) denotes that a network service is disabled.\nWi-Fi\n*Bluetooth PAN\nTailscale\nUSB 10/100/1000 LAN\n";
        assert_eq!(
            parse_networksetup_services(raw_services),
            vec!["Wi-Fi".to_string(), "USB 10/100/1000 LAN".to_string()]
        );

        let web = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7897\nAuthenticated Proxy Enabled: 0\n";
        assert_eq!(
            parse_networksetup_endpoint(web),
            MacProxyEndpointBackup {
                enabled: true,
                server: "127.0.0.1".to_string(),
                port: 7897,
            }
        );

        let pac = "URL: (null)\nEnabled: No\n";
        assert_eq!(
            parse_networksetup_autoproxy(pac),
            MacAutoProxyBackup {
                enabled: false,
                url: String::new(),
            }
        );

        assert!(parse_networksetup_bypass_domains("There aren't any bypass domains set on Wi-Fi.").is_empty());
        assert_eq!(
            parse_networksetup_bypass_domains("127.0.0.1\nlocalhost\n*.local\n"),
            vec!["127.0.0.1".to_string(), "localhost".to_string(), "*.local".to_string()]
        );
        assert_eq!(xml_escape("/Applications/A&B's.app"), "/Applications/A&amp;B&apos;s.app");

        let snap = MacServiceBackup {
            web: parse_networksetup_endpoint(web),
            secure: MacProxyEndpointBackup::default(),
            socks: MacProxyEndpointBackup::default(),
            autoproxy: parse_networksetup_autoproxy(pac),
            bypass_domains: vec!["localhost".to_string()],
        };
        let encoded = serde_json::to_string(&snap).unwrap();
        let decoded: MacServiceBackup = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, snap);
    }

    #[test]
    fn test_proxy_server_matches_port_and_loopback() {
        assert!(proxy_server_matches_port("127.0.0.1:7897", 7897));
        assert!(proxy_server_matches_port(
            "http=127.0.0.1:7897;https=127.0.0.1:7897",
            7897
        ));
        assert!(!proxy_server_matches_port("127.0.0.1:78970", 7897));
        assert!(!proxy_server_matches_port("127.0.0.1:44046", 7897));

        assert!(is_loopback_proxy_server("127.0.0.1:44046"));
        assert!(is_loopback_proxy_server("http=localhost:7890"));
        assert!(!is_loopback_proxy_server("proxy.corp.local:8080"));
        assert!(!is_loopback_proxy_server(""));
    }
}
