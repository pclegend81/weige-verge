use crate::models::{
    AppConfig, CustomRuleItem, ProfileExtra, ProfileItem, ProxyChainItem, ShareNodeInfo,
    ShareNodeLink,
};
use crate::subscription_parser;
use serde_yaml::{Mapping, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_PROFILE_YAML: &str = r#"# Weige Verge 默认配置文件
mixed-port: 7897
allow-lan: false
mode: rule
log-level: info
ipv6: false

dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  default-nameserver:
    - tls://223.5.5.5:853
    - tls://223.6.6.6:853
    - 223.5.5.5
    - 119.29.29.29
  proxy-server-nameserver:
    - https://223.5.5.5/dns-query
    - https://223.6.6.6/dns-query
    - tls://223.5.5.5:853
    - tls://223.6.6.6:853
  nameserver:
    - https://223.5.5.5/dns-query
    - https://223.6.6.6/dns-query
    - tls://223.5.5.5:853
    - 223.5.5.5
    - 119.29.29.29

proxies: []

proxy-groups:
  - name: "Weige 节点选择"
    type: select
    proxies:
      - "DIRECT"
      - "Weige 自动测速"
  - name: "Weige 自动测速"
    type: url-test
    url: https://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - "DIRECT"

rules:
  - DOMAIN-SUFFIX,cn,DIRECT
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Weige 节点选择
"#;

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 生成单调唯一 ID（毫秒时间戳 + 原子序号），彻底避免同秒批量导入多张二维码/多份文件时文件名互相覆盖
pub fn next_unique_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}_{}_{}", prefix, millis, n)
}

/// 生成 32 位十六进制（128-bit）随机控制接口密钥（严格依赖 OS CSPRNG）
pub fn try_generate_random_secret() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|e| format!("系统安全随机数生成器 (CSPRNG) 不可用: {}", e))?;
    let mut out = String::with_capacity(32);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    Ok(out)
}

/// 生成 32 位十六进制随机字符串（用于内部文件命名与默认安全密钥）
pub fn generate_random_secret() -> String {
    try_generate_random_secret().expect("OS CSPRNG getrandom failed")
}

/// 严格校验配置文件名（仅允许无路径分隔符的纯文件名），防止 `profiles.json` 被篡改引发任意路径读写/删除
pub fn safe_profile_path(data_dir: &Path, file: &str) -> Result<PathBuf, String> {
    let trimmed = file.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.contains("..")
    {
        return Err(format!("非法的配置文件名: {}", file));
    }
    let p = Path::new(trimmed);
    if p.file_name() != Some(std::ffi::OsStr::new(trimmed)) {
        return Err(format!("非法的配置文件名: {}", file));
    }
    let base = profiles_dir(data_dir);
    Ok(base.join(trimmed))
}

fn backup_corrupt_file(path: &Path) {
    if !path.exists() {
        return;
    }
    let bak = path.with_extension(format!("corrupt.{}.bak", now_unix()));
    let _ = fs::copy(path, bak);
}

pub fn profiles_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("profiles")
}

pub fn profiles_index_path(data_dir: &Path) -> PathBuf {
    data_dir.join("profiles.json")
}

pub fn chains_path(data_dir: &Path) -> PathBuf {
    data_dir.join("chains.json")
}

pub fn custom_rules_path(data_dir: &Path) -> PathBuf {
    data_dir.join("custom_rules.json")
}

pub fn runtime_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("weige-runtime.yaml")
}

pub fn app_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("weige-settings.json")
}

fn secret_vault_fallback_path(data_dir: &Path) -> PathBuf {
    data_dir.join(".weige_controller_secret")
}

#[allow(dead_code)]
fn vault_service_name(data_dir: &Path) -> String {
    // 依据 data_dir 生成确定性 FNV-1a 64-bit 后缀，隔离不同配置目录并确保重启后稳定命中同一凭据项
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in data_dir.to_string_lossy().as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("WeigeVerge/ControllerSecret/{:016x}", hash)
}

#[cfg(all(target_os = "windows", not(test)))]
fn windows_cred_target_name(data_dir: &Path) -> Vec<u16> {
    format!("{}\0", vault_service_name(data_dir))
        .encode_utf16()
        .collect()
}

pub fn read_vault_secret(data_dir: &Path) -> Option<String> {
    #[cfg(all(target_os = "windows", not(test)))]
    {
        use windows_sys::Win32::Security::Credentials::{
            CredFree, CredReadW, CREDENTIALW, CRED_TYPE_GENERIC,
        };
        let target = windows_cred_target_name(data_dir);
        let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut pcred) };
        if ok != 0 && !pcred.is_null() {
            let secret = unsafe {
                let cred = &*pcred;
                let len = cred.CredentialBlobSize as usize;
                let res = if !cred.CredentialBlob.is_null() && len > 0 {
                    let bytes = std::slice::from_raw_parts(cred.CredentialBlob, len);
                    String::from_utf8(bytes.to_vec())
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                } else {
                    None
                };
                CredFree(pcred as *const core::ffi::c_void);
                res
            };
            if secret.is_some() {
                return secret;
            }
        }
        eprintln!(
            "[security] Windows 凭据库未命中或读取失败（{}），已禁用明文文件回退",
            std::io::Error::last_os_error()
        );
        None
    }

    #[cfg(all(target_os = "macos", not(test)))]
    {
        let service = vault_service_name(data_dir);
        match std::process::Command::new("/usr/bin/security")
            .args([
                "find-generic-password",
                "-a",
                "weige-verge",
                "-s",
                &service,
                "-w",
            ])
            .output()
        {
            Ok(out) if out.status.success() => {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    let t = s.trim().to_string();
                    if !t.is_empty() {
                        return Some(t);
                    }
                }
            }
            Ok(out) => {
                eprintln!(
                    "[security][WARNING] macOS Keychain 读取失败（status={}），将检查受限回退文件",
                    out.status
                );
            }
            Err(e) => {
                eprintln!(
                    "[security][WARNING] 无法调用 macOS Keychain ({})，将检查受限回退文件",
                    e
                );
            }
        }
    }

    #[cfg(all(target_os = "linux", not(test)))]
    {
        let service = vault_service_name(data_dir);
        match std::process::Command::new("secret-tool")
            .args(["lookup", "service", &service, "account", "weige-verge"])
            .output()
        {
            Ok(out) if out.status.success() => {
                if let Ok(s) = String::from_utf8(out.stdout) {
                    let t = s.trim().to_string();
                    if !t.is_empty() {
                        return Some(t);
                    }
                }
            }
            Ok(out) => {
                eprintln!(
                    "[security][WARNING] Linux secret-tool 读取未命中或失败（status={}），将检查受限回退文件",
                    out.status
                );
            }
            Err(e) => {
                eprintln!(
                    "[security][WARNING] 系统未安装或无法运行 secret-tool ({})，将检查受限回退文件",
                    e
                );
            }
        }
    }

    #[cfg(not(all(target_os = "windows", not(test))))]
    {
        let path = secret_vault_fallback_path(data_dir);
        fs::read_to_string(path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }
}

pub fn write_vault_secret(data_dir: &Path, secret: &str) -> Result<(), String> {
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    #[cfg(all(target_os = "windows", not(test)))]
    {
        use windows_sys::Win32::Security::Credentials::{
            CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
        };
        let mut target = windows_cred_target_name(data_dir);
        let mut username: Vec<u16> = "weige-verge\0".encode_utf16().collect();
        let mut blob = trimmed.as_bytes().to_vec();
        let mut cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: std::ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob.len() as u32,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: std::ptr::null_mut(),
            TargetAlias: std::ptr::null_mut(),
            UserName: username.as_mut_ptr(),
        };
        let ok = unsafe { CredWriteW(&mut cred as *mut CREDENTIALW, 0) };
        if ok != 0 {
            let _ = fs::remove_file(secret_vault_fallback_path(data_dir));
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(1312) {
            eprintln!(
                "[security][WARNING] 当前登录会话不支持写入 Windows 凭据库 (1312)，本次保留内存密钥"
            );
            return Ok(());
        }
        Err(format!("写入 Windows 凭据库失败: {}", err))
    }

    #[cfg(all(target_os = "macos", not(test)))]
    {
        let service = vault_service_name(data_dir);
        let escaped_secret = trimmed.replace('\\', "\\\\").replace('"', "\\\"");
        let cmd_line = format!(
            "add-generic-password -U -a weige-verge -s \"{}\" -w \"{}\"\n",
            service, escaped_secret
        );
        let mut ok = false;
        if let Ok(mut child) = std::process::Command::new("/usr/bin/security")
            .arg("-i")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(cmd_line.as_bytes());
            }
            if let Ok(out) = child.wait_with_output() {
                ok = out.status.success();
            }
        }
        if ok {
            let _ = fs::remove_file(secret_vault_fallback_path(data_dir));
            return Ok(());
        }
        eprintln!("[security][WARNING] macOS Keychain 写入失败，显式降级写入 0600 权限密钥文件");
        return atomic_write(&secret_vault_fallback_path(data_dir), trimmed);
    }

    #[cfg(all(target_os = "linux", not(test)))]
    {
        let service = vault_service_name(data_dir);
        let mut ok = false;
        if let Ok(mut child) = std::process::Command::new("secret-tool")
            .args([
                "store",
                "--label=Weige Verge Controller Secret",
                "service",
                &service,
                "account",
                "weige-verge",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(trimmed.as_bytes());
            }
            if let Ok(out) = child.wait_with_output() {
                ok = out.status.success();
            }
        }
        if ok {
            let _ = fs::remove_file(secret_vault_fallback_path(data_dir));
            return Ok(());
        }
        eprintln!("[security][WARNING] Linux secret-tool 不可用或写入失败，显式降级写入 0600 权限密钥文件");
        return atomic_write(&secret_vault_fallback_path(data_dir), trimmed);
    }

    #[cfg(any(target_os = "android", test))]
    atomic_write(&secret_vault_fallback_path(data_dir), trimmed)
}

/// 启动/加载路径强制执行配置白名单与端口约束，防止手工篡改 JSON 注入非法模式或冲突端口（O2：变更时输出明确告警日志）
pub fn sanitize_loaded_config(cfg: &mut AppConfig) {
    if !matches!(cfg.language.as_str(), "zh" | "en") {
        eprintln!("[config][WARNING] 非法 language '{}' 已重置为 'zh'", cfg.language);
        cfg.language = "zh".to_string();
    }
    if !matches!(cfg.theme.as_str(), "system" | "light" | "dark") {
        eprintln!("[config][WARNING] 非法 theme '{}' 已重置为 'system'", cfg.theme);
        cfg.theme = "system".to_string();
    }
    if !matches!(cfg.mode.as_str(), "rule" | "global" | "direct") {
        eprintln!("[config][WARNING] 非法 mode '{}' 已重置为 'rule'", cfg.mode);
        cfg.mode = "rule".to_string();
    }
    if !matches!(
        cfg.log_level.as_str(),
        "info" | "warning" | "error" | "debug" | "silent"
    ) {
        eprintln!("[config][WARNING] 非法 log_level '{}' 已重置为 'info'", cfg.log_level);
        cfg.log_level = "info".to_string();
    }
    if !matches!(cfg.tun_stack.as_str(), "system" | "gvisor" | "mixed") {
        eprintln!("[config][WARNING] 非法 tun_stack '{}' 已重置为平台默认值", cfg.tun_stack);
        cfg.tun_stack = if cfg!(target_os = "android") {
            "gvisor".to_string()
        } else {
            "mixed".to_string()
        };
    }

    if cfg.mixed_port == 0 {
        eprintln!("[config][WARNING] mixed_port 为 0，已重置为 7897");
        cfg.mixed_port = 7897;
    }
    if cfg.socks_port == 0 || cfg.socks_port == cfg.mixed_port {
        eprintln!("[config][WARNING] socks_port ({}) 与 mixed_port 冲突或为 0，已自动重分配", cfg.socks_port);
        cfg.socks_port = if cfg.mixed_port != 7898 { 7898 } else { 7908 };
    }
    if cfg.http_port == 0 || cfg.http_port == cfg.mixed_port || cfg.http_port == cfg.socks_port {
        eprintln!("[config][WARNING] http_port ({}) 与其他端口冲突或为 0，已自动重分配", cfg.http_port);
        cfg.http_port = [7899, 7909, 7919]
            .into_iter()
            .find(|&p| p != cfg.mixed_port && p != cfg.socks_port)
            .unwrap_or(7899);
    }

    let ctl_valid = cfg
        .external_controller
        .trim()
        .rsplit_once(':')
        .and_then(|(h, p)| {
            let port = p.parse::<u16>().ok()?;
            let clean_h = h.trim_matches(|c| c == '[' || c == ']');
            (!clean_h.is_empty()
                && port != 0
                && port != cfg.mixed_port
                && port != cfg.socks_port
                && port != cfg.http_port)
                .then_some(clean_h.to_string())
        });
    if ctl_valid.is_none() {
        eprintln!(
            "[config][WARNING] 非法或端口冲突的 external_controller '{}' 已重置为 127.0.0.1:9097",
            cfg.external_controller
        );
        cfg.external_controller = "127.0.0.1:9097".to_string();
    }

    let ctl_port = cfg
        .external_controller
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .unwrap_or(9097);
    if cfg.share_node.port == 0
        || cfg.share_node.port == cfg.mixed_port
        || cfg.share_node.port == cfg.socks_port
        || cfg.share_node.port == cfg.http_port
        || cfg.share_node.port == ctl_port
    {
        cfg.share_node.port = [17899, 17909, 17919, 27899]
            .into_iter()
            .find(|&p| p != cfg.mixed_port && p != cfg.socks_port && p != cfg.http_port && p != ctl_port)
            .unwrap_or(17899);
    }
    if cfg.share_node.node_name.trim().is_empty() {
        cfg.share_node.node_name = "CN 家里国内节点".to_string();
    }
    if cfg.share_node.enabled && cfg.share_node.password.trim().is_empty() {
        cfg.share_node.password = try_generate_random_secret()
            .map(|s| s[..20.min(s.len())].to_string())
            .unwrap_or_else(|_| next_unique_id("ss"));
    }
    if cfg.share_node.ts_hostname.trim().is_empty() {
        cfg.share_node.ts_hostname = "weige-home".to_string();
    }
}

pub fn tsnet_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("weige-ts.json")
}

pub fn tsnet_status_path(data_dir: &Path) -> PathBuf {
    data_dir.join("tsnet-status.json")
}

#[derive(Debug, Clone, serde::Deserialize, Default)]
struct RawTsNetStatus {
    #[serde(default)]
    running: bool,
    #[serde(default)]
    ready: bool,
    #[serde(default)]
    ipv4: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    auth_url: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

pub fn build_share_node_info(
    data_dir: &Path,
    cfg: &AppConfig,
    local_ips: &[(String, String)],
    active: bool,
    firewall_note: Option<String>,
) -> ShareNodeInfo {
    use base64::Engine;
    let pw = cfg.share_node.password.trim().to_string();
    let name_raw = if cfg.share_node.node_name.trim().is_empty() {
        "CN 家里国内节点"
    } else {
        cfg.share_node.node_name.trim()
    };
    let mut encoded_name = String::new();
    for b in name_raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded_name.push(*b as char);
        } else {
            encoded_name.push_str(&format!("%{:02X}", b));
        }
    }
    let cred = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(format!("aes-256-gcm:{}", pw));
    let mut links = Vec::new();

    if !pw.is_empty() {
        let custom = cfg
            .share_node
            .public_host
            .trim()
            .trim_start_matches("http://")
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if !custom.is_empty() {
            let (host, port) = match custom.rsplit_once(':') {
                Some((h, p)) if !h.contains(':') || h.starts_with('[') => {
                    if let Ok(parsed_p) = p.parse::<u16>() {
                        (h.trim_matches(|c| c == '[' || c == ']').to_string(), parsed_p)
                    } else {
                        (custom.to_string(), cfg.share_node.port)
                    }
                }
                _ => (custom.to_string(), cfg.share_node.port),
            };
            let host_fmt = if host.contains(':') {
                format!("[{}]", host)
            } else {
                host.clone()
            };
            links.push(ShareNodeLink {
                label: "公网 / 穿透 / DDNS 地址".to_string(),
                host,
                port,
                uri: format!("ss://{}@{}:{}#{}", cred, host_fmt, port, encoded_name),
            });
        }

        for (alias, ip) in local_ips {
            let tag = if ip.starts_with("100.") {
                format!("虚拟内网 ({})", alias)
            } else {
                format!("局域网 ({})", alias)
            };
            links.push(ShareNodeLink {
                label: tag,
                host: ip.clone(),
                port: cfg.share_node.port,
                uri: format!(
                    "ss://{}@{}:{}#{}",
                    cred, ip, cfg.share_node.port, encoded_name
                ),
            });
        }
    }

    let ts_raw: RawTsNetStatus = fs::read_to_string(tsnet_status_path(data_dir))
        .ok()
        .and_then(|s| serde_json::from_str::<RawTsNetStatus>(&s).ok())
        .unwrap_or_default();
    let ts_ipv4_clean = ts_raw
        .ipv4
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let ts_host_clean = ts_raw
        .hostname
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !pw.is_empty() {
        if let Some(ref ts_ip) = ts_ipv4_clean {
            links.push(ShareNodeLink {
                label: "Tailscale 内网直连 (若对方已装 Tailscale)".to_string(),
                host: ts_ip.clone(),
                port: cfg.share_node.port,
                uri: format!(
                    "ss://{}@{}:{}#{}",
                    cred, ts_ip, cfg.share_node.port, encoded_name
                ),
            });
        }
    }

    let (ts_client_uri, ts_client_yaml) = if cfg.share_node.enabled
        && cfg.share_node.ts_enabled
        && !pw.is_empty()
    {
        let target_server = ts_ipv4_clean
            .clone()
            .or_else(|| ts_host_clean.clone())
            .unwrap_or_else(|| {
                let h = cfg.share_node.ts_hostname.trim();
                if h.is_empty() {
                    "weige-home".to_string()
                } else {
                    h.to_string()
                }
            });
        let ss_node_name = format!("{} (Tailscale)", name_raw);

        let mut ts_proxy = Mapping::new();
        ts_proxy.insert(
            Value::String("name".to_string()),
            Value::String("Weige-Tailscale-Tunnel".to_string()),
        );
        ts_proxy.insert(
            Value::String("type".to_string()),
            Value::String("tailscale".to_string()),
        );
        ts_proxy.insert(
            Value::String("hostname".to_string()),
            Value::String("weige-client".to_string()),
        );
        ts_proxy.insert(
            Value::String("state-dir".to_string()),
            Value::String("tsnet-client".to_string()),
        );
        let auth_k = cfg.share_node.ts_auth_key.trim();
        if !auth_k.is_empty() {
            ts_proxy.insert(
                Value::String("auth-key".to_string()),
                Value::String(auth_k.to_string()),
            );
        }
        let ctrl_u = cfg.share_node.ts_control_url.trim();
        if !ctrl_u.is_empty() {
            ts_proxy.insert(
                Value::String("control-url".to_string()),
                Value::String(ctrl_u.to_string()),
            );
        }
        ts_proxy.insert(Value::String("udp".to_string()), Value::Bool(true));

        let mut ss_proxy = Mapping::new();
        ss_proxy.insert(
            Value::String("name".to_string()),
            Value::String(ss_node_name.clone()),
        );
        ss_proxy.insert(
            Value::String("type".to_string()),
            Value::String("ss".to_string()),
        );
        ss_proxy.insert(
            Value::String("server".to_string()),
            Value::String(target_server),
        );
        ss_proxy.insert(
            Value::String("port".to_string()),
            Value::Number(cfg.share_node.port.into()),
        );
        ss_proxy.insert(
            Value::String("cipher".to_string()),
            Value::String("aes-256-gcm".to_string()),
        );
        ss_proxy.insert(Value::String("password".to_string()), Value::String(pw.clone()));
        ss_proxy.insert(Value::String("udp".to_string()), Value::Bool(true));
        ss_proxy.insert(
            Value::String("dialer-proxy".to_string()),
            Value::String("Weige-Tailscale-Tunnel".to_string()),
        );

        let mut sel_group = Mapping::new();
        sel_group.insert(
            Value::String("name".to_string()),
            Value::String("Weige 节点选择".to_string()),
        );
        sel_group.insert(
            Value::String("type".to_string()),
            Value::String("select".to_string()),
        );
        sel_group.insert(
            Value::String("proxies".to_string()),
            Value::Sequence(vec![
                Value::String(ss_node_name),
                Value::String("DIRECT".to_string()),
            ]),
        );

        let mut root = Mapping::new();
        root.insert(
            Value::String("proxies".to_string()),
            Value::Sequence(vec![Value::Mapping(ts_proxy), Value::Mapping(ss_proxy)]),
        );
        root.insert(
            Value::String("proxy-groups".to_string()),
            Value::Sequence(vec![Value::Mapping(sel_group)]),
        );

        match serde_yaml::to_string(&Value::Mapping(root)) {
            Ok(yaml_str) => {
                let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(yaml_str.as_bytes());
                (Some(format!("weige-ts://{}", b64)), Some(yaml_str))
            }
            Err(_) => (None, None),
        }
    } else {
        (None, None)
    };

    ShareNodeInfo {
        supported: !cfg!(target_os = "android"),
        is_admin: crate::elevation::is_elevated(),
        active,
        local_ips: links,
        effective_password: pw,
        firewall_note,
        ts_running: ts_raw.running,
        ts_ready: ts_raw.ready,
        ts_ipv4: ts_ipv4_clean,
        ts_hostname: ts_host_clean,
        ts_auth_url: ts_raw
            .auth_url
            .filter(|s| !s.trim().is_empty()),
        ts_error: ts_raw.error.filter(|s| !s.trim().is_empty()),
        ts_client_uri,
        ts_client_yaml,
    }
}

pub fn load_app_config(data_dir: &Path) -> AppConfig {
    let path = app_config_path(data_dir);
    let mut had_legacy_plaintext_secret = false;
    let mut is_existing_config = false;
    let mut cfg = if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(parsed) = serde_json::from_str::<AppConfig>(&text) {
            is_existing_config = true;
            if !parsed.secret.trim().is_empty() {
                had_legacy_plaintext_secret = true;
            }
            parsed
        } else {
            if !text.trim().is_empty() {
                backup_corrupt_file(&path);
            }
            AppConfig::default()
        }
    } else {
        AppConfig::default()
    };

    // 老版本升级一次性迁移：为尚未执行过 dns_hardened_v1 的已有配置开启加密防污染 GeoDNS
    let mut migrated_dns_v1 = false;
    if is_existing_config && !cfg.dns_hardened_v1 {
        cfg.overseas_proxy_dns = true;
        cfg.dns_hardened_v1 = true;
        migrated_dns_v1 = true;
    }

    sanitize_loaded_config(&mut cfg);

    // 密钥优先读取系统凭据库；仅当凭据库尚无记录时才迁移或初始化一次，避免被不一致的磁盘 JSON 静默覆写
    if let Some(vault_secret) = read_vault_secret(data_dir) {
        if !cfg.secret.trim().is_empty() && cfg.secret.trim() != vault_secret {
            eprintln!("[security] 检测到磁盘残留 secret 与系统凭据库不一致，已忽略磁盘值并沿用凭据库密钥");
        }
        cfg.secret = vault_secret;
    } else {
        if cfg.secret.trim().is_empty() {
            cfg.secret = match try_generate_random_secret() {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[security][ERROR] 生成控制密钥失败，尝试时间戳回退熵（建议检查系统熵源）: {}", e);
                    format!("{}{}", next_unique_id("sec"), now_unix())
                }
            };
        }
        if let Err(e) = write_vault_secret(data_dir, &cfg.secret) {
            eprintln!("[security] 写入系统凭据库失败（本次仅在内存中持有密钥）: {}", e);
        }
    }

    if had_legacy_plaintext_secret || migrated_dns_v1 || !path.exists() {
        if let Err(e) = save_app_config(data_dir, &cfg) {
            eprintln!("[config][WARNING] 落盘迁移配置失败: {}", e);
        }
    }
    cfg
}

/// 严格原子写盘：使用高熵临时文件名 + create_new + sync_all + 原子替换（Unix 同步父目录 metadata，Windows 使用 MoveFileExW）
pub(crate) fn atomic_write_bytes(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("创建目录失败: {}", e))?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("data.dat");
    let rand_suffix = try_generate_random_secret()
        .unwrap_or_else(|_| next_unique_id("tmp"));
    let suffix = &rand_suffix[..rand_suffix.len().min(16)];
    let tmp = parent.join(format!(".{}.{}.tmp", file_name, suffix));

    let mut open_opts = fs::OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    let write_res = (|| -> Result<(), String> {
        let mut f = open_opts
            .open(&tmp)
            .map_err(|e| format!("创建临时文件失败: {}", e))?;
        f.write_all(content)
            .map_err(|e| format!("写入临时文件失败: {}", e))?;
        f.sync_all()
            .map_err(|e| format!("刷新临时文件落盘失败: {}", e))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(target_os = "windows")]
    let replace_res = {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = tmp
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            Err(format!("原子替换文件失败: {}", std::io::Error::last_os_error()))
        } else {
            Ok(())
        }
    };

    #[cfg(not(target_os = "windows"))]
    let replace_res = fs::rename(&tmp, path).map_err(|e| format!("原子替换文件失败: {}", e));

    if let Err(e) = replace_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }

    Ok(())
}

pub(crate) fn atomic_write(path: &Path, content: &str) -> Result<(), String> {
    atomic_write_bytes(path, content.as_bytes())
}

const EMBEDDED_GEOIP_METADB: &[u8] = include_bytes!("../resources/geoip.metadb");
const EMBEDDED_GEOSITE_DAT: &[u8] = include_bytes!("../resources/GeoSite.dat");

/// 确保 data_dir 内存在可用的离线 GeoIP/GeoSite 数据库，防止在国内直连冷启动时因拉取 GitHub MMDB 超时导致内核解析失败
pub fn ensure_geo_databases(data_dir: &Path) {
    let geo_files: [(&str, &[u8]); 2] = [
        ("geoip.metadb", EMBEDDED_GEOIP_METADB),
        ("GeoSite.dat", EMBEDDED_GEOSITE_DAT),
    ];
    for (name, bytes) in geo_files {
        let dst = data_dir.join(name);
        let needs_write = match fs::metadata(&dst) {
            Ok(meta) => meta.len() < 1024,
            Err(_) => true,
        };
        if needs_write {
            if let Err(e) = atomic_write_bytes(&dst, bytes) {
                eprintln!("[geo][WARNING] 释放内置 {} 失败: {}", name, e);
            }
        }
    }
}

pub fn save_app_config(data_dir: &Path, cfg: &AppConfig) -> Result<(), String> {
    let mut disk_cfg = cfg.clone();
    sanitize_loaded_config(&mut disk_cfg);
    if !disk_cfg.secret.trim().is_empty() && disk_cfg.secret != "__SAVED__" {
        let already_stored = read_vault_secret(data_dir)
            .is_some_and(|existing| existing.trim() == disk_cfg.secret.trim());
        if !already_stored {
            write_vault_secret(data_dir, &disk_cfg.secret)?;
        }
    }
    // 磁盘 JSON 永不明文保存控制接口密钥（AppConfig.secret 带有 skip_serializing_if = "String::is_empty"）
    disk_cfg.secret.clear();
    let json = serde_json::to_string_pretty(&disk_cfg).map_err(|e| e.to_string())?;
    atomic_write(&app_config_path(data_dir), &json).map_err(|e| format!("保存设置失败: {}", e))
}

pub fn ensure_initialized(data_dir: &Path) -> Result<(AppConfig, Vec<ProfileItem>), String> {
    fs::create_dir_all(profiles_dir(data_dir))
        .map_err(|e| format!("创建 profiles 目录失败: {}", e))?;
    ensure_geo_databases(data_dir);
    let mut cfg = load_app_config(data_dir);
    let mut cfg_dirty = false;
    if cfg.secret.trim().is_empty() {
        cfg.secret = generate_random_secret();
        cfg_dirty = true;
    }
    let mut items = load_profiles(data_dir);

    if items.is_empty() {
        let default_id = "default".to_string();
        let file_name = "default.yaml".to_string();
        let file_path = profiles_dir(data_dir).join(&file_name);
        if !file_path.exists() {
            atomic_write(&file_path, DEFAULT_PROFILE_YAML)
                .map_err(|e| format!("写入默认配置失败: {}", e))?;
        }
        items.push(ProfileItem {
            id: default_id.clone(),
            name: "Weige 默认配置".to_string(),
            profile_type: "local".to_string(),
            url: None,
            file: file_name,
            updated: now_unix(),
            update_interval: None,
            extra: None,
            ..Default::default()
        });
        save_profiles(data_dir, &items)?;
        cfg.current_profile_id = Some(default_id);
        cfg_dirty = true;
    } else if cfg.current_profile_id.is_none() {
        cfg.current_profile_id = items.first().map(|i| i.id.clone());
        cfg_dirty = true;
    }
    if cfg_dirty {
        save_app_config(data_dir, &cfg)?;
    }

    Ok((cfg, items))
}

pub fn load_profiles(data_dir: &Path) -> Vec<ProfileItem> {
    let path = profiles_index_path(data_dir);
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(items) = serde_json::from_str::<Vec<ProfileItem>>(&text) {
            return items;
        }
        if !text.trim().is_empty() {
            backup_corrupt_file(&path);
        }
    }
    Vec::new()
}

pub fn save_profiles(data_dir: &Path, items: &[ProfileItem]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    atomic_write(&profiles_index_path(data_dir), &json)
        .map_err(|e| format!("保存配置列表失败: {}", e))
}

pub fn load_chains(data_dir: &Path) -> Vec<ProxyChainItem> {
    let path = chains_path(data_dir);
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(items) = serde_json::from_str::<Vec<ProxyChainItem>>(&text) {
            return items;
        }
    }
    Vec::new()
}

fn rules_io_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| std::sync::Mutex::new(()))
}

pub fn save_chains(data_dir: &Path, items: &[ProxyChainItem]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    atomic_write(&chains_path(data_dir), &json).map_err(|e| format!("保存链式代理失败: {}", e))
}

pub fn create_chain(
    data_dir: &Path,
    name: String,
    entry_proxy: String,
    exit_proxy: String,
) -> Result<Vec<ProxyChainItem>, String> {
    let clean_name = name.trim().to_string();
    if clean_name.is_empty() || clean_name.chars().count() > 120 {
        return Err("请输入 1—120 字的链式代理名称".to_string());
    }
    let entry = entry_proxy.trim().to_string();
    let exit = exit_proxy.trim().to_string();
    if entry.is_empty() || exit.is_empty() {
        return Err("请选择入口节点与最终出口节点".to_string());
    }
    if entry == exit {
        return Err("入口节点与最终出口节点不能是同一个节点".to_string());
    }

    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut chains = load_chains(data_dir);
    if chains.iter().any(|c| c.name == clean_name) {
        return Err(format!("已存在名为「{}」的链式代理", clean_name));
    }
    if chains.iter().any(|c| c.name == entry || c.name == exit) {
        return Err("不支持将另一条链式代理用作入口或出口节点".to_string());
    }

    chains.push(ProxyChainItem {
        id: next_unique_id("chain"),
        name: clean_name,
        entry_proxy: entry,
        exit_proxy: exit,
        created_at: now_unix(),
    });
    save_chains(data_dir, &chains)?;
    Ok(chains)
}

pub fn delete_chain(data_dir: &Path, id: String) -> Result<Vec<ProxyChainItem>, String> {
    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut chains = load_chains(data_dir);
    chains.retain(|c| c.id != id);
    save_chains(data_dir, &chains)?;
    Ok(chains)
}

pub fn load_custom_rules(data_dir: &Path) -> Vec<CustomRuleItem> {
    let path = custom_rules_path(data_dir);
    if let Ok(text) = fs::read_to_string(path) {
        if let Ok(items) = serde_json::from_str::<Vec<CustomRuleItem>>(&text) {
            return items;
        }
    }
    Vec::new()
}

pub fn save_custom_rules(data_dir: &Path, items: &[CustomRuleItem]) -> Result<(), String> {
    let json = serde_json::to_string_pretty(items).map_err(|e| e.to_string())?;
    atomic_write(&custom_rules_path(data_dir), &json)
        .map_err(|e| format!("保存自定义规则失败: {}", e))
}

fn normalize_custom_rule_fields(
    rule_type: &str,
    payload: &str,
    policy: &str,
) -> Result<(String, String, String), String> {
    let rt = rule_type.trim().to_ascii_uppercase();
    if rt.is_empty() {
        return Err("请选择规则类型".to_string());
    }
    let pl = if rt == "MATCH" {
        String::new()
    } else {
        payload.trim().to_string()
    };
    let pol = policy.trim().to_string();
    if rt != "MATCH" && pl.is_empty() {
        return Err("请输入匹配内容（如域名、关键词或 IP 段）".to_string());
    }
    if pol.is_empty() {
        return Err("请选择目标策略或节点".to_string());
    }
    Ok((rt, pl, pol))
}

pub fn add_custom_rule(
    data_dir: &Path,
    rule_type: String,
    payload: String,
    policy: String,
    no_resolve: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let (rt, pl, pol) = normalize_custom_rule_fields(&rule_type, &payload, &policy)?;

    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut rules = load_custom_rules(data_dir);
    let duplicate = rules
        .iter()
        .any(|r| r.rule_type == rt && r.payload == pl && r.policy == pol);
    if duplicate {
        return Err("已存在相同的自定义规则".to_string());
    }

    rules.insert(
        0,
        CustomRuleItem {
            id: next_unique_id("cr"),
            rule_type: rt,
            payload: pl,
            policy: pol,
            no_resolve,
            enabled: true,
            created_at: now_unix(),
        },
    );
    save_custom_rules(data_dir, &rules)?;
    Ok(rules)
}

pub fn update_custom_rule(
    data_dir: &Path,
    id: String,
    rule_type: String,
    payload: String,
    policy: String,
    no_resolve: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let (rt, pl, pol) = normalize_custom_rule_fields(&rule_type, &payload, &policy)?;

    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut rules = load_custom_rules(data_dir);
    let duplicate = rules
        .iter()
        .any(|r| r.id != id && r.rule_type == rt && r.payload == pl && r.policy == pol);
    if duplicate {
        return Err("已存在相同的自定义规则".to_string());
    }

    let item = rules
        .iter_mut()
        .find(|r| r.id == id)
        .ok_or_else(|| "未找到指定的自定义规则".to_string())?;
    item.rule_type = rt;
    item.payload = pl;
    item.policy = pol;
    item.no_resolve = no_resolve;

    save_custom_rules(data_dir, &rules)?;
    Ok(rules)
}

pub fn toggle_custom_rule(
    data_dir: &Path,
    id: String,
    enabled: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut rules = load_custom_rules(data_dir);
    if let Some(item) = rules.iter_mut().find(|r| r.id == id) {
        item.enabled = enabled;
    }
    save_custom_rules(data_dir, &rules)?;
    Ok(rules)
}

pub fn delete_custom_rule(data_dir: &Path, id: String) -> Result<Vec<CustomRuleItem>, String> {
    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut rules = load_custom_rules(data_dir);
    rules.retain(|r| r.id != id);
    save_custom_rules(data_dir, &rules)?;
    Ok(rules)
}

pub fn move_custom_rule(
    data_dir: &Path,
    id: String,
    direction: &str,
) -> Result<Vec<CustomRuleItem>, String> {
    let _guard = rules_io_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut rules = load_custom_rules(data_dir);
    if let Some(idx) = rules.iter().position(|r| r.id == id) {
        if direction == "up" && idx > 0 {
            rules.swap(idx, idx - 1);
        } else if direction == "down" && idx + 1 < rules.len() {
            rules.swap(idx, idx + 1);
        }
        save_custom_rules(data_dir, &rules)?;
    }
    Ok(rules)
}

pub fn parse_userinfo_header(header_val: &str) -> ProfileExtra {
    let mut extra = ProfileExtra::default();
    for part in header_val.split(';') {
        let kv: Vec<&str> = part.trim().splitn(2, '=').collect();
        if kv.len() == 2 {
            let val = kv[1].trim().parse::<u64>().unwrap_or(0);
            match kv[0].trim().to_lowercase().as_str() {
                "upload" => extra.upload = val,
                "download" => extra.download = val,
                "total" => extra.total = val,
                "expire" => extra.expire = val,
                _ => {}
            }
        }
    }
    extra
}

pub struct FetchOptions {
    pub user_agent: Option<String>,
    pub preferred_ua: Option<String>,
    pub timeout_secs: u64,
    pub proxy_port: Option<u16>,
    pub allow_invalid_cert: bool,
    pub allow_insecure_nodes: bool,
    pub allow_local_url: bool,
}

impl Default for FetchOptions {
    fn default() -> Self {
        Self {
            user_agent: None,
            preferred_ua: None,
            timeout_secs: 20,
            proxy_port: None,
            allow_invalid_cert: false,
            allow_insecure_nodes: false,
            allow_local_url: false,
        }
    }
}

const DEFAULT_SUBSCRIPTION_UAS: [&str; 6] = [
    "WeigeVerge/1.0.0 mihomo/1.19.34",
    "ClashMetaForAndroid/2.11.5",
    "mihomo/1.19.34",
    "Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0",
    "v2rayNG/1.8.23",
    "Surfboard/2.26.0",
];

fn strip_profile_extension(name: &str) -> String {
    let trimmed = name.trim().trim_matches('"').trim_matches('\'').trim();
    let lower = trimmed.to_ascii_lowercase();
    for ext in [".yaml", ".yml", ".conf", ".txt", ".ini"] {
        if lower.ends_with(ext) && trimmed.len() > ext.len() {
            return trimmed[..trimmed.len() - ext.len()].trim().to_string();
        }
    }
    trimmed.to_string()
}

pub fn parse_header_profile_name(
    profile_title: Option<&str>,
    content_disposition: Option<&str>,
) -> Option<String> {
    if let Some(raw_title) = profile_title.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(b64) = raw_title
            .strip_prefix("base64:")
            .or_else(|| raw_title.strip_prefix("BASE64:"))
        {
            use base64::{engine::general_purpose, Engine as _};
            let cleaned: String = b64.trim().chars().filter(|c| !c.is_whitespace()).collect();
            let decoded = general_purpose::STANDARD
                .decode(&cleaned)
                .or_else(|_| general_purpose::URL_SAFE.decode(&cleaned))
                .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&cleaned))
                .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
                .ok()
                .and_then(|b| String::from_utf8(b).ok());
            if let Some(d) = decoded.map(|s| strip_profile_extension(&s)).filter(|s| !s.is_empty())
            {
                return Some(d);
            }
        } else {
            let cleaned = strip_profile_extension(raw_title);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }

    if let Some(cd) = content_disposition {
        for part in cd.split(';') {
            let p = part.trim();
            let pl = p.to_ascii_lowercase();
            if pl.starts_with("filename*=") {
                let raw = p[10..].trim().trim_matches('"');
                let encoded = raw.split("''").nth(1).unwrap_or(raw);
                let decoded: String = url::form_urlencoded::parse(encoded.as_bytes())
                    .map(|(k, v)| {
                        if v.is_empty() {
                            k.into_owned()
                        } else {
                            format!("{}={}", k, v)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                let cleaned = strip_profile_extension(&decoded);
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            } else if pl.starts_with("filename=") {
                let raw = p[9..].trim().trim_matches('"');
                let decoded: String = url::form_urlencoded::parse(raw.as_bytes())
                    .map(|(k, v)| {
                        if v.is_empty() {
                            k.into_owned()
                        } else {
                            format!("{}={}", k, v)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("&");
                let cleaned = strip_profile_extension(&decoded);
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
    }

    None
}

const MAX_SUBSCRIPTION_BYTES: usize = 32 * 1024 * 1024; // 32 MB 上限

fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_link_local() || v4.is_multicast(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_forbidden_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // RFC 6598 CGNAT 100.64.0.0/10
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(IpAddr::V4(mapped));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_local_or_private_host(url: &url::Url) -> bool {
    let Some(host) = url.host_str() else {
        return true;
    };
    let clean = host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_private_or_local_ip(ip);
    }
    clean == "localhost"
        || clean == "invalid"
        || clean.ends_with(".localhost")
        || clean.ends_with(".local")
        || clean.ends_with(".internal")
        || clean.ends_with(".lan")
        || clean.ends_with(".invalid")
        || !clean.contains('.')
}

fn check_redirect_target(
    initial_is_local: bool,
    next: &url::Url,
    hop_count: usize,
) -> Result<(), String> {
    if hop_count >= 5 {
        return Err("HTTP 重定向次数过多（已超过 5 次限制）".to_string());
    }
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!("已拦截重定向到非 HTTP 协议: {}", next.scheme()));
    }
    if let Some(host) = next.host_str() {
        let clean = host.trim_matches(|c| c == '[' || c == ']');
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if is_always_forbidden_ip(ip) {
                return Err(format!("已拦截重定向至链路本地/元数据地址: {}", ip));
            }
            if !initial_is_local && is_private_or_local_ip(ip) {
                return Err(format!(
                    "已拦截公网链接重定向至内网/本机 IP (SSRF 防护): {}",
                    ip
                ));
            }
        } else if !initial_is_local && is_local_or_private_host(next) {
            return Err(format!(
                "已拦截公网链接重定向至内网主机 (SSRF 防护): {}",
                host
            ));
        }
    } else {
        return Err("重定向目标缺少主机名".to_string());
    }
    Ok(())
}

fn validate_url_syntax_and_scope(raw_url: &str, allow_local_url: bool) -> Result<(url::Url, bool), String> {
    let parsed = url::Url::parse(raw_url.trim())
        .map_err(|_| format!("无效的远程 URL: {}", raw_url))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("仅支持 HTTP/HTTPS 远程地址，已拒绝协议: {}", parsed.scheme()));
    }
    if let Some(host) = parsed.host_str() {
        let clean = host
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if clean == "0.0.0.0" || clean == "::" || clean == "invalid" || clean.ends_with(".invalid") {
            return Err("无效的远程主机地址".to_string());
        }
        if let Ok(ip) = clean.parse::<IpAddr>() {
            if is_always_forbidden_ip(ip) {
                return Err(format!("已拦截访问特殊保留/链路本地地址: {}", ip));
            }
        } else if let Ok(v6) = clean.parse::<Ipv6Addr>() {
            if is_always_forbidden_ip(IpAddr::V6(v6)) {
                return Err(format!("已拦截访问特殊保留/链路本地地址: {}", v6));
            }
        }
    } else {
        return Err("远程 URL 缺少主机名".to_string());
    }
    let is_local = is_local_or_private_host(&parsed);
    if is_local && !allow_local_url {
        return Err("ALLOW_LOCAL_CONFIRM:检测到本机/局域网订阅地址（存在访问内网服务风险）。若确为可信的本机 Sub-Store 等服务，请勾选「允许本机/内网地址」后重试。".to_string());
    }
    Ok((parsed, is_local))
}

pub(crate) async fn resolve_and_validate_hop(
    parsed: &url::Url,
    allow_local_target: bool,
) -> Result<Option<(String, Vec<std::net::SocketAddr>)>, String> {
    let Some(host) = parsed.host_str() else {
        return Err("URL 缺少主机名".to_string());
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    if clean.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host((clean, port))
        .await
        .map_err(|e| format!("DNS 解析 {} 失败（SSRF 安全策略要求解析成功才可连接）: {}", clean, e))?
        .collect();
    let validated = validate_resolved_ips(allow_local_target, &addrs)?;
    Ok(Some((clean.to_string(), validated)))
}

/// 校验公网 HTTP(S) URL 的主机及 DNS 解析结果（供诊断模块等只允许公网探测的场景 fail-closed 复用）
pub(crate) async fn validate_public_url_dns(
    parsed: &url::Url,
) -> Result<Option<(String, Vec<std::net::SocketAddr>)>, String> {
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("仅支持 HTTP/HTTPS 地址，已拒绝协议: {}", parsed.scheme()));
    }
    if !is_public_url_host_safe(parsed) {
        return Err("已拦截回环、内网或链路本地主机名/IP (SSRF 防护)".to_string());
    }
    resolve_and_validate_hop(parsed, false).await
}

/// 通过「禁用自动重定向 + 逐跳 fail-closed DNS 预解析校验 + IP 钉死」发起防 SSRF / 防 DNS 重绑定请求
pub async fn ssrf_safe_get(
    initial_url: &str,
    ua: &str,
    timeout_secs: u64,
    proxy_port: Option<u16>,
    allow_invalid_cert: bool,
    allow_local_url: bool,
) -> Result<reqwest::Response, (bool, String)> {
    let (mut current_url, initial_is_local) = validate_url_syntax_and_scope(initial_url, allow_local_url)
        .map_err(|e| (false, e))?;
    let clamped_timeout = timeout_secs.clamp(5, 120);

    for hop in 0..=5 {
        let mut builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(clamped_timeout))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(ua);
        if allow_invalid_cert {
            builder = builder.danger_accept_invalid_certs(true);
        }

        // 直连模式执行 fail-closed DNS 预解析校验与 IP 钉死，防止 DNS 重绑定；
        // 本地代理模式由本地 Mihomo 内核负责防污染解析，跳过本机系统 DNS 预解析（避免污染域名被本机 DNS 抢答误拦）
        if proxy_port.is_none() {
            let resolved = resolve_and_validate_hop(&current_url, initial_is_local)
                .await
                .map_err(|e| (false, e))?;
            if let Some((host_name, validated)) = resolved {
                builder = builder.resolve_to_addrs(&host_name, &validated);
            }
        }

        if let Some(port) = proxy_port {
            let proxy_url = format!("http://127.0.0.1:{}", port);
            let p = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| (false, format!("构造本地代理失败: {}", e)))?;
            builder = builder.proxy(p);
        } else {
            builder = builder.no_proxy();
        }

        let client = builder
            .build()
            .map_err(|e| (false, format!("创建 HTTP 客户端失败: {}", e)))?;
        let resp = client
            .get(current_url.clone())
            .send()
            .await
            .map_err(|e| (false, format_reqwest_send_error(&e)))?;

        if resp.status().is_redirection() {
            if hop >= 5 {
                return Err((false, "HTTP 重定向次数过多（已超过 5 次限制）".to_string()));
            }
            let Some(loc) = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok()) else {
                return Ok(resp);
            };
            let next = current_url
                .join(loc.trim())
                .map_err(|_| (false, format!("无效的重定向目标: {}", loc)))?;
            check_redirect_target(initial_is_local, &next, hop)
                .map_err(|e| (false, e))?;
            current_url = next;
            continue;
        }
        return Ok(resp);
    }

    Err((false, "HTTP 重定向次数过多（已超过 5 次限制）".to_string()))
}

/// 校验远程拉取 URL 与 HTTP 重定向策略（供单元测试验证规则）
#[cfg(test)]
pub fn build_ssrf_safe_redirect_policy(initial_url: &str) -> Result<reqwest::redirect::Policy, String> {
    let (parsed, initial_is_local) = validate_url_syntax_and_scope(initial_url, true)?;
    let _ = parsed;
    Ok(reqwest::redirect::Policy::custom(move |attempt| {
        match check_redirect_target(initial_is_local, attempt.url(), attempt.previous().len()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    }))
}

fn format_reqwest_send_error(err: &reqwest::Error) -> String {
    use std::error::Error;
    let mut chain_msgs = vec![err.to_string()];
    let mut cur: Option<&(dyn Error + 'static)> = err.source();
    while let Some(src) = cur {
        chain_msgs.push(src.to_string());
        cur = src.source();
    }
    let combined = chain_msgs.join(" | ");
    let lower = combined.to_ascii_lowercase();
    let is_cert = lower.contains("expired")
        || lower.contains("certificate")
        || lower.contains("cert")
        || lower.contains("unknown issuer")
        || lower.contains("not valid")
        || lower.contains("sec_e_cert")
        || lower.contains("invalidpeer")
        || lower.contains("handshake");
    if is_cert {
        return format!(
            "CERT_ERROR:订阅服务器 HTTPS 证书校验失败（{}）。常见原因为机场域名证书已过期或本机系统日期有误；如确认订阅可信，请勾选「允许无效证书」后重试。",
            chain_msgs.last().unwrap_or(&combined)
        );
    }
    if err.is_timeout() {
        return "请求订阅超时，请在下方导入选项开启「使用本地代理拉取」或增大超时后重试".to_string();
    }
    if let Some(detail) = chain_msgs.last() {
        if chain_msgs.len() > 1 {
            return format!("请求订阅失败: {} ({})", err, detail);
        }
    }
    format!("请求订阅失败: {}", err)
}

/// 检查给定 URL 的主机是否明确为非回环、非私网、非链路本地/元数据地址（供诊断端点等只允许公网探测的场景使用）
pub fn is_public_url_host_safe(parsed: &url::Url) -> bool {
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let clean = host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return !is_always_forbidden_ip(ip) && !is_private_or_local_ip(ip);
    }
    !is_local_or_private_host(parsed)
}

/// 验证通过 DNS 解析返回的 IP 列表（防 DNS Rebinding TOCTOU）：
/// - 始终屏蔽 `169.254.0.0/16` 元数据、未指定与组播地址；
/// - 若初始 URL 并非用户显式指定的本机/私网服务，则只要域名解析出任意回环/私网/CGNAT/ULA 地址即立即拒绝！
pub(crate) fn validate_resolved_ips(
    initial_is_local: bool,
    addrs: &[std::net::SocketAddr],
) -> Result<Vec<std::net::SocketAddr>, String> {
    let mut safe = Vec::new();
    for &sa in addrs {
        let ip = sa.ip();
        if is_always_forbidden_ip(ip) {
            return Err(format!("已拦截解析至特殊保留/云元数据地址: {}", ip));
        }
        if !initial_is_local && is_private_or_local_ip(ip) {
            return Err(format!(
                "已拦截公网域名解析至内网/本机 IP (DNS 重绑定 SSRF 防护): {}",
                ip
            ));
        }
        safe.push(sa);
    }
    if safe.is_empty() {
        return Err("未能解析到任何有效的目标 IP 地址".to_string());
    }
    Ok(safe)
}

async fn fetch_once_with_ua(
    url: &str,
    ua: &str,
    opts: &FetchOptions,
) -> Result<(String, Option<ProfileExtra>, Option<String>), (bool, String)> {
    let mut resp = ssrf_safe_get(
        url,
        ua,
        opts.timeout_secs,
        opts.proxy_port,
        opts.allow_invalid_cert,
        opts.allow_local_url,
    )
    .await?;

    if !resp.status().is_success() {
        let status = resp.status();
        let is_cf = resp
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_ascii_lowercase().contains("cloudflare"))
            .unwrap_or(false);
        if status.as_u16() == 403 && is_cf {
            return Err((false, "订阅服务器返回 403（被 Cloudflare 防护拦截），可开启「使用代理更新」或先在浏览器打开链接复制配置内容后「新建/粘贴配置」".to_string()));
        }
        let retryable = matches!(status.as_u16(), 400 | 403 | 406);
        return Err((retryable, format!("订阅服务器返回状态码: {}", status)));
    }

    if let Some(cl) = resp.content_length() {
        if cl > MAX_SUBSCRIPTION_BYTES as u64 {
            return Err((false, "订阅响应体积超过 32 MB 安全限制".to_string()));
        }
    }

    let extra = resp
        .headers()
        .get("subscription-userinfo")
        .and_then(|v| v.to_str().ok())
        .map(parse_userinfo_header);

    let suggested_name = parse_header_profile_name(
        resp.headers().get("profile-title").and_then(|v| v.to_str().ok()),
        resp.headers()
            .get("content-disposition")
            .and_then(|v| v.to_str().ok()),
    );

    let mut body_bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| (false, format!("读取订阅内容失败: {}", e)))?
    {
        if body_bytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
            return Err((false, "订阅内容超过 32 MB 安全限制".to_string()));
        }
        body_bytes.extend_from_slice(&chunk);
    }

    let text = String::from_utf8(body_bytes)
        .map_err(|_| (true, "订阅响应不是有效的 UTF-8 文本".to_string()))?;

    if text.trim().is_empty() {
        return Err((true, "订阅或配置内容为空".to_string()));
    }

    let remote_sub_urls = subscription_parser::extract_remote_proxy_sub_urls(&text);
    let (normalized_yaml, stripped_insecure) = if !remote_sub_urls.is_empty() {
        let mut remote_nodes: Vec<serde_yaml::Mapping> = Vec::new();
        let mut remote_hosts = serde_yaml::Mapping::new();
        let mut last_notice_err: Option<String> = None;

        for (_, remote_url) in remote_sub_urls.into_iter().take(5) {
            let Ok(mut rresp) = ssrf_safe_get(
                &remote_url,
                ua,
                opts.timeout_secs,
                opts.proxy_port,
                opts.allow_invalid_cert,
                opts.allow_local_url,
            )
            .await
            else {
                continue;
            };
            if !rresp.status().is_success() {
                continue;
            }
            let mut rbytes = Vec::new();
            let mut read_ok = true;
            while let Ok(Some(chunk)) = rresp.chunk().await {
                if rbytes.len().saturating_add(chunk.len()) > MAX_SUBSCRIPTION_BYTES {
                    read_ok = false;
                    break;
                }
                rbytes.extend_from_slice(&chunk);
            }
            if !read_ok {
                continue;
            }
            let Ok(rtext) = String::from_utf8(rbytes) else {
                continue;
            };
            match subscription_parser::normalize_profile_content_with_options(
                &rtext,
                opts.allow_insecure_nodes,
            ) {
                Ok((ryaml, _)) => {
                    if let Ok(Value::Mapping(rmap)) = serde_yaml::from_str::<Value>(&ryaml) {
                        if let Some(Value::Sequence(proxies)) =
                            rmap.get(Value::String("proxies".to_string()))
                        {
                            for p in proxies {
                                if let Some(pm) = p.as_mapping() {
                                    remote_nodes.push(pm.clone());
                                }
                            }
                        }
                        if let Some(Value::Mapping(hosts)) =
                            rmap.get(Value::String("hosts".to_string()))
                        {
                            for (hk, hv) in hosts {
                                remote_hosts.insert(hk.clone(), hv.clone());
                            }
                        }
                    }
                }
                Err(e) => {
                    if e.starts_with("订阅服务端返回提示：") {
                        last_notice_err = Some(e);
                    }
                }
            }
        }

        match subscription_parser::merge_ini_or_qx_remote_conf(
            &text,
            remote_nodes,
            Some(remote_hosts),
            opts.allow_insecure_nodes,
        ) {
            Ok(merged) => merged,
            Err(err) => {
                if let Some(notice) = last_notice_err {
                    return Err((false, notice));
                }
                return Err((true, err));
            }
        }
    } else {
        subscription_parser::normalize_profile_content_with_options(
            &text,
            opts.allow_insecure_nodes,
        )
        .map_err(|err| {
            let is_server_notice = err.starts_with("订阅服务端返回提示：");
            (!is_server_notice, err)
        })?
    };
    if stripped_insecure > 0 {
        eprintln!(
            "[security] 订阅已自动剥离 {} 个节点的 skip-cert-verify 跳过证书校验标记",
            stripped_insecure
        );
    }
    Ok((normalized_yaml, extra, suggested_name))
}

pub async fn fetch_subscription_detailed(
    url: &str,
    opts: FetchOptions,
) -> Result<(String, Option<ProfileExtra>, Option<String>), String> {
    if let Some(custom_ua) = opts
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fetch_once_with_ua(url, custom_ua, &opts)
            .await
            .map_err(|(_, e)| e);
    }

    let mut ua_candidates: Vec<&str> = Vec::with_capacity(DEFAULT_SUBSCRIPTION_UAS.len() + 1);
    if let Some(pref) = opts
        .preferred_ua
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        ua_candidates.push(pref);
    }
    for ua in DEFAULT_SUBSCRIPTION_UAS {
        if !ua_candidates.contains(&ua) {
            ua_candidates.push(ua);
        }
    }

    let mut last_err = String::new();
    for (idx, ua) in ua_candidates.iter().enumerate() {
        match fetch_once_with_ua(url, ua, &opts).await {
            Ok(res) => return Ok(res),
            Err((retryable, err)) => {
                last_err = err;
                if !retryable || idx + 1 >= ua_candidates.len() {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

pub async fn fetch_subscription_with_options(
    url: &str,
    opts: FetchOptions,
) -> Result<(String, Option<ProfileExtra>), String> {
    let (yaml, extra, _) = fetch_subscription_detailed(url, opts).await?;
    Ok((yaml, extra))
}

/// 重写合并后订阅的规则目标策略，防止引用原订阅已移除的策略组导致内核启动失败
fn rewrite_merged_rule(
    rule: &str,
    provider_remap: &HashMap<String, String>,
) -> Option<String> {
    let trimmed = rule.trim();
    if trimmed.is_empty() || trimmed.to_ascii_uppercase().starts_with("MATCH,") {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() < 3 {
        return None;
    }
    let rtype = parts[0].trim();
    let mut payload = parts[1].trim().to_string();
    let orig_policy = parts[2].trim();

    if rtype.eq_ignore_ascii_case("RULE-SET") {
        payload = provider_remap.get(&payload)?.clone();
    }

    let policy_upper = orig_policy.to_ascii_uppercase();
    let new_policy = if matches!(
        policy_upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE"
    ) {
        policy_upper
    } else {
        let lower = orig_policy.to_lowercase();
        if ["国内", "中国", "直连", "direct", "domestic", "cn", "lan"]
            .iter()
            .any(|k| lower.contains(k))
        {
            "DIRECT".to_string()
        } else if ["广告", "拦截", "reject", "adblock", "ads"]
            .iter()
            .any(|k| lower.contains(k))
        {
            "REJECT".to_string()
        } else {
            "Weige 节点选择".to_string()
        }
    };

    let mut rebuilt = vec![rtype.to_string(), payload, new_policy];
    for extra in &parts[3..] {
        rebuilt.push(extra.trim().to_string());
    }
    Some(rebuilt.join(","))
}

/// 将多份订阅合并成一个统一配置文档（每份订阅保留独立分组 + 汇总到 Weige 节点选择）
fn merge_profiles(data_dir: &Path, selected_items: &[&ProfileItem]) -> Value {
    let mut base_doc: Value = serde_yaml::from_str(DEFAULT_PROFILE_YAML).unwrap();
    let mut merged_proxies: Vec<Value> = Vec::new();
    let mut used_proxy_names: HashSet<String> = HashSet::new();
    let mut per_profile_groups: Vec<Value> = Vec::new();
    let mut all_node_names: Vec<String> = Vec::new();
    let mut merged_non_match_rules: Vec<String> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    let mut merged_rule_providers = Mapping::new();
    let mut merged_hosts = Mapping::new();
    let mut base_dns: Option<Value> = None;

    for (prof_idx, item) in selected_items.iter().enumerate() {
        let Ok(path) = safe_profile_path(data_dir, &item.file) else {
            continue;
        };
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(mut doc) = serde_yaml::from_str::<Value>(&raw) else {
            continue;
        };
        let stripped = sanitize_untrusted_subscription_doc_with_options(&mut doc, item.allow_insecure_nodes);
        if stripped > 0 {
            eprintln!(
                "[security] 合并配置「{}」时已剥离 {} 个节点的 skip-cert-verify",
                item.name, stripped
            );
        }

        if base_dns.is_none() {
            if let Some(d) = doc.get("dns") {
                base_dns = Some(d.clone());
            }
        }
        if let Some(hosts_map) = doc.get("hosts").and_then(|v| v.as_mapping()) {
            for (hk, hv) in hosts_map {
                merged_hosts.insert(hk.clone(), hv.clone());
            }
        }

        let mut provider_remap: HashMap<String, String> = HashMap::new();
        if let Some(rp_map) = doc.get("rule-providers").and_then(|v| v.as_mapping()) {
            for (k, v) in rp_map {
                if let Some(orig_key) = k.as_str() {
                    let unique_key = if !merged_rule_providers
                        .contains_key(Value::String(orig_key.to_string()))
                    {
                        orig_key.to_string()
                    } else {
                        format!("p{}_{}", prof_idx + 1, orig_key)
                    };
                    merged_rule_providers
                        .insert(Value::String(unique_key.clone()), v.clone());
                    provider_remap.insert(orig_key.to_string(), unique_key);
                }
            }
        }

        let mut this_profile_nodes: Vec<String> = Vec::new();
        let mut local_name_map: HashMap<String, String> = HashMap::new();
        if let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) {
            let mut pending: Vec<(Mapping, String)> = Vec::new();
            for p in proxies {
                let Some(mut pm) = p.as_mapping().cloned() else {
                    continue;
                };
                let orig_name = pm
                    .get(Value::String("name".to_string()))
                    .and_then(|v| v.as_str())
                    .unwrap_or("Node")
                    .to_string();
                let mut final_name = orig_name.clone();
                if !used_proxy_names.insert(final_name.clone()) {
                    let prefixed = format!("[{}] {}", item.name, orig_name);
                    if used_proxy_names.insert(prefixed.clone()) {
                        final_name = prefixed;
                    } else {
                        let mut idx = 2usize;
                        loop {
                            let candidate = format!("[{}] {} ({})", item.name, orig_name, idx);
                            if used_proxy_names.insert(candidate.clone()) {
                                final_name = candidate;
                                break;
                            }
                            idx += 1;
                        }
                    }
                    pm.insert(
                        Value::String("name".to_string()),
                        Value::String(final_name.clone()),
                    );
                }
                local_name_map.insert(orig_name, final_name.clone());
                pending.push((pm, final_name));
            }
            let dp_key = Value::String("dialer-proxy".to_string());
            for (mut pm, final_name) in pending {
                if let Some(dp) = pm.get(&dp_key).and_then(|v| v.as_str()).map(str::to_string) {
                    if let Some(remapped) = local_name_map.get(&dp) {
                        pm.insert(dp_key.clone(), Value::String(remapped.clone()));
                    }
                }
                if !crate::ai_route::is_transport_only_proxy_mapping(&pm) {
                    this_profile_nodes.push(final_name.clone());
                    all_node_names.push(final_name);
                }
                merged_proxies.push(Value::Mapping(pm));
            }
        }

        if !this_profile_nodes.is_empty() {
            let mut sub_group = Mapping::new();
            sub_group.insert(
                Value::String("name".to_string()),
                Value::String(format!("📦 {}", item.name)),
            );
            sub_group.insert(
                Value::String("type".to_string()),
                Value::String("select".to_string()),
            );
            sub_group.insert(
                Value::String("proxies".to_string()),
                Value::Sequence(this_profile_nodes.into_iter().map(Value::String).collect()),
            );
            per_profile_groups.push(Value::Mapping(sub_group));
        }

        if let Some(rules) = doc.get("rules").and_then(|v| v.as_sequence()) {
            for r in rules {
                if let Some(rs) = r.as_str() {
                    if let Some(rewritten) = rewrite_merged_rule(rs, &provider_remap) {
                        if seen_rules.insert(rewritten.clone()) {
                            merged_non_match_rules.push(rewritten);
                        }
                    }
                }
            }
        }
    }

    if let Value::Mapping(ref mut map) = base_doc {
        if let Some(dns) = base_dns {
            map.insert(Value::String("dns".to_string()), dns);
        }
        if !merged_rule_providers.is_empty() {
            map.insert(
                Value::String("rule-providers".to_string()),
                Value::Mapping(merged_rule_providers),
            );
        }
        if !merged_hosts.is_empty() {
            map.insert(
                Value::String("hosts".to_string()),
                Value::Mapping(merged_hosts),
            );
        }
        map.insert(
            Value::String("proxies".to_string()),
            Value::Sequence(merged_proxies),
        );

        let mut main_select_items = vec![
            Value::String("Weige 自动测速".to_string()),
            Value::String("DIRECT".to_string()),
        ];
        for g in &per_profile_groups {
            if let Some(gn) = g.get("name").and_then(|v| v.as_str()) {
                main_select_items.push(Value::String(gn.to_string()));
            }
        }
        for n in &all_node_names {
            main_select_items.push(Value::String(n.clone()));
        }

        let mut main_group = Mapping::new();
        main_group.insert(
            Value::String("name".to_string()),
            Value::String("Weige 节点选择".to_string()),
        );
        main_group.insert(
            Value::String("type".to_string()),
            Value::String("select".to_string()),
        );
        main_group.insert(
            Value::String("proxies".to_string()),
            Value::Sequence(main_select_items),
        );

        let mut auto_group = Mapping::new();
        auto_group.insert(
            Value::String("name".to_string()),
            Value::String("Weige 自动测速".to_string()),
        );
        auto_group.insert(
            Value::String("type".to_string()),
            Value::String("url-test".to_string()),
        );
        auto_group.insert(
            Value::String("url".to_string()),
            Value::String("https://www.gstatic.com/generate_204".to_string()),
        );
        auto_group.insert(Value::String("interval".to_string()), Value::Number(300.into()));
        let auto_nodes = if all_node_names.is_empty() {
            vec![Value::String("DIRECT".to_string())]
        } else {
            all_node_names.iter().cloned().map(Value::String).collect()
        };
        auto_group.insert(Value::String("proxies".to_string()), Value::Sequence(auto_nodes));

        let mut all_groups = vec![Value::Mapping(main_group), Value::Mapping(auto_group)];
        all_groups.extend(per_profile_groups);
        map.insert(
            Value::String("proxy-groups".to_string()),
            Value::Sequence(all_groups),
        );

        let mut final_rules: Vec<Value> = merged_non_match_rules
            .into_iter()
            .map(Value::String)
            .collect();
        if final_rules.is_empty() {
            final_rules.push(Value::String("DOMAIN-SUFFIX,cn,DIRECT".to_string()));
            final_rules.push(Value::String("GEOIP,LAN,DIRECT,no-resolve".to_string()));
            final_rules.push(Value::String("GEOIP,CN,DIRECT,no-resolve".to_string()));
        }
        final_rules.push(Value::String("MATCH,Weige 节点选择".to_string()));
        map.insert(Value::String("rules".to_string()), Value::Sequence(final_rules));
    }

    base_doc
}

fn inject_chains_into_doc(doc: &mut Value, chains: &[ProxyChainItem]) {
    if chains.is_empty() {
        return;
    }
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };

    let proxies_key = Value::String("proxies".to_string());
    let mut proxies_seq = map
        .get(&proxies_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();

    let mut proxy_by_name: HashMap<String, Mapping> = HashMap::new();
    for p in &proxies_seq {
        if let Some(pm) = p.as_mapping() {
            if let Some(name) = pm.get(Value::String("name".to_string())).and_then(|n| n.as_str()) {
                proxy_by_name.insert(name.to_string(), pm.clone());
            }
        }
    }

    let mut existing_names: HashSet<String> = proxy_by_name.keys().cloned().collect();
    let mut added_chain_names = Vec::new();

    for chain in chains {
        if existing_names.contains(&chain.name) {
            continue;
        }
        let has_entry = proxy_by_name.contains_key(&chain.entry_proxy);
        let Some(exit_map) = proxy_by_name.get(&chain.exit_proxy) else {
            continue;
        };
        if !has_entry {
            continue;
        }

        let mut chained_node = exit_map.clone();
        chained_node.insert(
            Value::String("name".to_string()),
            Value::String(chain.name.clone()),
        );
        chained_node.insert(
            Value::String("dialer-proxy".to_string()),
            Value::String(chain.entry_proxy.clone()),
        );
        existing_names.insert(chain.name.clone());
        added_chain_names.push(chain.name.clone());
        proxies_seq.push(Value::Mapping(chained_node));
    }

    if added_chain_names.is_empty() {
        return;
    }

    map.insert(proxies_key, Value::Sequence(proxies_seq));

    let groups_key = Value::String("proxy-groups".to_string());
    if let Some(Value::Sequence(ref mut groups)) = map.get_mut(&groups_key) {
        for g in groups.iter_mut() {
            if let Some(gm) = g.as_mapping_mut() {
                let gtype = gm
                    .get(Value::String("type".to_string()))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if matches!(gtype, "select" | "url-test" | "fallback" | "load-balance") {
                    if let Some(Value::Sequence(ref mut gp)) =
                        gm.get_mut(Value::String("proxies".to_string()))
                    {
                        let existing: HashSet<String> = gp
                            .iter()
                            .filter_map(|v| v.as_str().map(|s| s.to_string()))
                            .collect();
                        for cname in &added_chain_names {
                            if !existing.contains(cname) {
                                gp.push(Value::String(cname.clone()));
                            }
                        }
                    }
                }
            }
        }
    }
}

fn collect_valid_rule_policies(map: &serde_yaml::Mapping) -> HashSet<String> {
    let mut valid: HashSet<String> = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
        "GLOBAL",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    for section in ["proxies", "proxy-groups"] {
        if let Some(Value::Sequence(items)) = map.get(Value::String(section.to_string())) {
            for item in items {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    let trimmed = name.trim();
                    if !trimmed.is_empty() {
                        valid.insert(trimmed.to_string());
                    }
                }
            }
        }
    }
    valid
}

fn inject_custom_rules_into_doc(doc: &mut Value, custom_rules: &[CustomRuleItem]) {
    let active: Vec<&CustomRuleItem> = custom_rules.iter().filter(|r| r.enabled).collect();
    if active.is_empty() {
        return;
    }
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };

    let valid_policies = collect_valid_rule_policies(map);
    let rules_key = Value::String("rules".to_string());
    let existing = map
        .get(&rules_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();

    let mut prepended = Vec::new();
    let mut custom_match: Option<String> = None;
    let mut seen = HashSet::new();

    for cr in active {
        let policy = cr.policy.trim();
        if !valid_policies.contains(policy) {
            eprintln!(
                "[profile] 跳过无效自定义规则 ({},{} -> {}): 当前配置不存在该节点或策略组",
                cr.rule_type, cr.payload, policy
            );
            continue;
        }
        let line = if cr.rule_type == "MATCH" {
            let s = format!("MATCH,{}", policy);
            custom_match = Some(s.clone());
            continue;
        } else if cr.no_resolve
            && matches!(cr.rule_type.as_str(), "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN")
        {
            format!("{},{},{},no-resolve", cr.rule_type, cr.payload, policy)
        } else {
            format!("{},{},{}", cr.rule_type, cr.payload, policy)
        };
        if seen.insert(line.clone()) {
            prepended.push(Value::String(line));
        }
    }

    let mut existing_non_match = Vec::new();
    let mut existing_match = Vec::new();
    for v in existing {
        if let Some(s) = v.as_str() {
            if s.starts_with("MATCH,") {
                existing_match.push(v);
            } else if !seen.contains(s) {
                existing_non_match.push(v);
            }
        }
    }

    let mut merged = Vec::with_capacity(prepended.len() + existing_non_match.len() + 1);
    merged.extend(prepended);
    merged.extend(existing_non_match);
    if let Some(m) = custom_match {
        merged.push(Value::String(m));
    } else {
        merged.extend(existing_match);
    }

    map.insert(rules_key, Value::Sequence(merged));
}

pub fn list_available_nodes_for_config(data_dir: &Path, cfg: &AppConfig) -> Vec<String> {
    let items = load_profiles(data_dir);
    let selected: Vec<&ProfileItem> = if cfg.merged_profile_ids.len() >= 2 {
        cfg.merged_profile_ids
            .iter()
            .filter_map(|id| items.iter().find(|p| &p.id == id))
            .collect()
    } else {
        let active = cfg
            .current_profile_id
            .as_ref()
            .and_then(|id| items.iter().find(|p| &p.id == id))
            .or_else(|| items.first());
        active.into_iter().collect()
    };

    if selected.len() >= 2 {
        let merged = merge_profiles(data_dir, &selected);
        return merged
            .get("proxies")
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|p| p.get("name").and_then(|n| n.as_str()).map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
    }

    if let Some(item) = selected.first() {
        if let Ok(path) = safe_profile_path(data_dir, &item.file) {
            return cached_profile_node_names(&path);
        }
    }
    Vec::new()
}

fn cached_profile_node_names(path: &Path) -> Vec<String> {
    use std::sync::{Mutex, OnceLock};
    type CacheMap = HashMap<PathBuf, (u64, u64, Vec<String>)>;
    static CACHE: OnceLock<Mutex<CacheMap>> = OnceLock::new();

    let meta = fs::metadata(path).ok();
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if len > 0 {
        let guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((c_len, c_mtime, names)) = guard.get(path) {
            if *c_len == len && *c_mtime == mtime {
                return names.clone();
            }
        }
    }

    let names: Vec<String> = fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_yaml::from_str::<Value>(&raw).ok())
        .and_then(|doc| {
            doc.get("proxies").and_then(|v| v.as_sequence()).map(|seq| {
                seq.iter()
                    .filter_map(|p| {
                        let pm = p.as_mapping()?;
                        if crate::ai_route::is_transport_only_proxy_mapping(pm) {
                            return None;
                        }
                        pm.get("name")
                            .and_then(|n| n.as_str())
                            .map(|s| s.to_string())
                    })
                    .collect()
            })
        })
        .unwrap_or_default();

    if len > 0 {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > 16 {
            guard.clear();
        }
        guard.insert(path.to_path_buf(), (len, mtime, names.clone()));
    }
    names
}

pub fn list_available_policies_for_config(data_dir: &Path, cfg: &AppConfig) -> Vec<String> {
    let mut policies = vec![
        "Weige 节点选择".to_string(),
        "DIRECT".to_string(),
        "REJECT".to_string(),
    ];
    let mut seen: HashSet<String> = policies.iter().cloned().collect();

    let items = load_profiles(data_dir);
    let doc = if cfg.merged_profile_ids.len() >= 2 {
        let selected: Vec<&ProfileItem> = cfg
            .merged_profile_ids
            .iter()
            .filter_map(|id| items.iter().find(|p| &p.id == id))
            .collect();
        merge_profiles(data_dir, &selected)
    } else {
        let active = cfg
            .current_profile_id
            .as_ref()
            .and_then(|id| items.iter().find(|p| &p.id == id))
            .or_else(|| items.first());
        if let Some(item) = active {
            safe_profile_path(data_dir, &item.file)
                .ok()
                .and_then(|path| fs::read_to_string(path).ok())
                .and_then(|r| serde_yaml::from_str::<Value>(&r).ok())
                .unwrap_or_else(|| serde_yaml::from_str(DEFAULT_PROFILE_YAML).unwrap())
        } else {
            serde_yaml::from_str(DEFAULT_PROFILE_YAML).unwrap()
        }
    };

    if let Some(groups) = doc.get("proxy-groups").and_then(|v| v.as_sequence()) {
        for g in groups {
            if let Some(name) = g.get("name").and_then(|v| v.as_str()) {
                if seen.insert(name.to_string()) {
                    policies.push(name.to_string());
                }
            }
        }
    }
    for ch in load_chains(data_dir) {
        if seen.insert(ch.name.clone()) {
            policies.push(ch.name);
        }
    }
    for n in list_available_nodes_for_config(data_dir, cfg) {
        if seen.insert(n.clone()) {
            policies.push(n);
        }
    }
    policies
}

pub fn list_ai_candidates_for_config(
    data_dir: &Path,
    cfg: &AppConfig,
) -> Vec<crate::models::AiNodeCandidate> {
    let nodes = list_available_nodes_for_config(data_dir, cfg);
    let node_set: HashSet<&str> = nodes.iter().map(|s| s.as_str()).collect();
    let chains = load_chains(data_dir);
    let mut out: Vec<crate::models::AiNodeCandidate> = crate::ai_route::valid_chain_names(&chains, &node_set)
        .into_iter()
        .map(|name| {
            let region = crate::ai_route::detect_region(&name).map(|s| s.to_string());
            let eligible = crate::ai_route::is_region_supported(region.as_deref());
            crate::models::AiNodeCandidate {
                name,
                region,
                eligible,
                is_chain: true,
            }
        })
        .collect();
    out.extend(crate::ai_route::classify_nodes(&nodes));
    out
}

/// 展开节点 `server` 在 `hosts` 中声明的「域名 -> 域名」CNAME 别名链（例如部分 AnyTLS 订阅靠 `hosts` 指向国内入口域名）。
/// 由于 `proxy-server-nameserver` 使用外部加密 DoH 解析节点域名时会跳过 `hosts` 的域名别名跳转，提前把域名别名展平可同时保留安全 DNS 与正确入口；
/// 若目标本身已是 IP 或下一跳映射为 IP，则保留末级域名供 Mihomo 原生 `hosts` 命中。
fn resolve_proxy_server_host_aliases(doc: &mut Value) {
    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    let mut alias_map: HashMap<String, String> = HashMap::new();
    if let Some(Value::Mapping(hosts)) = map.get(Value::String("hosts".to_string())) {
        for (k, v) in hosts {
            let Some(raw_k) = k.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let target_str = match v {
                Value::String(s) => Some(s.trim()),
                Value::Sequence(seq) => seq.iter().find_map(|item| item.as_str().map(str::trim)),
                _ => None,
            };
            if let Some(t) = target_str.filter(|s| !s.is_empty()) {
                let clean_t = t.trim_matches(|c| c == '[' || c == ']').to_string();
                alias_map.insert(raw_k.to_ascii_lowercase(), clean_t);
            }
        }
    }
    if alias_map.is_empty() {
        return;
    }

    let Some(Value::Sequence(ref mut proxies)) = map.get_mut(Value::String("proxies".to_string()))
    else {
        return;
    };
    let srv_key = Value::String("server".to_string());
    for p in proxies.iter_mut() {
        let Some(pm) = p.as_mapping_mut() else {
            continue;
        };
        let Some(orig_srv) = pm.get(&srv_key).and_then(|v| v.as_str()).map(str::trim) else {
            continue;
        };
        let clean_orig = orig_srv.trim_matches(|c| c == '[' || c == ']');
        if clean_orig.is_empty() || clean_orig.parse::<IpAddr>().is_ok() {
            continue;
        }

        let mut curr_display = clean_orig.to_string();
        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(clean_orig.to_ascii_lowercase());
        for _ in 0..5 {
            let Some(next) = alias_map.get(&curr_display.to_ascii_lowercase()) else {
                break;
            };
            // 若下一跳已是 IP，保留当前域名，交由 Mihomo 原生 `hosts: 域名 -> IP` 解析，避免改掉 TLS 默认 SNI
            if next.parse::<IpAddr>().is_ok() {
                break;
            }
            let next_lower = next.to_ascii_lowercase();
            if !visited.insert(next_lower) {
                curr_display = clean_orig.to_string();
                break;
            }
            curr_display = next.clone();
        }
        if !curr_display.eq_ignore_ascii_case(clean_orig) {
            pm.insert(srv_key.clone(), Value::String(curr_display));
        }
    }
}

/// 自动优化运行时连接与协议性能：开启并发探测与统一延迟，
/// 保持内核默认 keep-alive 与原生 BBR 拥塞控制（对齐 Clash Verge，避免强制参数引发长连接频繁重连）
fn optimize_runtime_performance(doc: &mut Value) {
    crate::ai_route::sanitize_auto_proxy_groups(doc);

    let Some(map) = doc.as_mapping_mut() else {
        return;
    };
    if let Some(Value::Mapping(ref mut dns)) = map.get_mut(Value::String("dns".to_string())) {
        crate::ai_route::sanitize_dns_fallback(dns);
    }
    if !map.contains_key(Value::String("tcp-concurrent".to_string())) {
        map.insert(Value::String("tcp-concurrent".to_string()), Value::Bool(true));
    }
    if !map.contains_key(Value::String("unified-delay".to_string())) {
        map.insert(Value::String("unified-delay".to_string()), Value::Bool(true));
    }
}

fn is_safe_provider_rel_path(raw: &str) -> bool {
    let p = raw.trim();
    !(p.is_empty()
        || p.starts_with('/')
        || p.starts_with('\\')
        || p.contains(':')
        || p.contains(".."))
}

/// 订阅 YAML 安全白名单过滤（返回被剥离的节点 `skip-cert-verify` 数量）：
/// - 顶层仅保留路由/节点/解析核心白名单键（剔除 `secret`、`external-controller`、`tun`、`mixed-port`、`port`、`socks-port`、`allow-lan`、`external-ui`、`authentication`、`listeners`、`experimental`、`script`、`profile` 等）；
/// - `dns` / `sniffer` 仅保留受控子键白名单（剔除 `dns.listen`、`dns.respect-rules` 等危险覆写）；
/// - `hosts` 仅保留节点域名映射，防止劫持任意第三方网站域名；
/// - `rule-providers` / `proxy-providers` 校验 `path` 无路径穿越且 `url` 仅为公网 HTTP(S)；
/// - 默认剥离所有节点 `skip-cert-verify: true`，仅在用户显式开启 `allow_insecure_nodes` 时保留。
pub(crate) fn sanitize_untrusted_subscription_doc_with_options(
    doc: &mut Value,
    allow_insecure_nodes: bool,
) -> usize {
    const ALLOWED_TOP_KEYS: &[&str] = &[
        "proxies",
        "proxy-groups",
        "rules",
        "rule-providers",
        "proxy-providers",
        "dns",
        "sniffer",
        "hosts",
        "tcp-concurrent",
        "unified-delay",
        "geodata-mode",
        "find-process-mode",
        "keep-alive-interval",
    ];
    const ALLOWED_DNS_KEYS: &[&str] = &[
        "enable",
        "enhanced-mode",
        "fake-ip-range",
        "fake-ip-range6",
        "fake-ip-filter",
        "nameserver",
        "default-nameserver",
        "proxy-server-nameserver",
        "fallback-filter",
        "fallback",
        "nameserver-policy",
        "ipv6",
        "use-hosts",
    ];
    const ALLOWED_SNIFFER_KEYS: &[&str] = &[
        "enable",
        "sniff",
        "force-domain",
        "skip-domain",
        "parse-pure-ip",
        "override-destination",
        "force-dns-mapping",
    ];

    let Some(map) = doc.as_mapping_mut() else {
        return 0;
    };
    let to_remove: Vec<Value> = map
        .keys()
        .filter(|k| {
            k.as_str()
                .map(|s| !ALLOWED_TOP_KEYS.contains(&s))
                .unwrap_or(true)
        })
        .cloned()
        .collect();
    if !to_remove.is_empty() {
        let names: Vec<String> = to_remove
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect();
        eprintln!(
            "[sanitize] 已过滤不受信任的订阅顶层字段（由客户端统一托管）: {:?}",
            names
        );
    }
    for k in to_remove {
        map.remove(&k);
    }

    // 收集合法代理节点域名，仅允许订阅对节点本身域名做 hosts 映射
    let mut proxy_domains: HashSet<String> = HashSet::new();
    let mut stripped_insecure = 0usize;
    if let Some(Value::Sequence(ref mut proxies)) = map.get_mut(Value::String("proxies".to_string())) {
        let skip_key = Value::String("skip-cert-verify".to_string());
        for p in proxies.iter_mut() {
            if let Some(pm) = p.as_mapping_mut() {
                if let Some(srv) = pm.get("server").and_then(|v| v.as_str()).map(str::trim) {
                    let clean = srv.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase();
                    if !clean.is_empty() && clean.parse::<IpAddr>().is_err() {
                        proxy_domains.insert(clean);
                    }
                }
                // 防护内置 Tailscale / ZeroTier 节点 `state-dir` 路径穿越与非公网 `control-url` SSRF
                let state_dir_k = Value::String("state-dir".to_string());
                if let Some(sd) = pm.get(&state_dir_k).and_then(|v| v.as_str()) {
                    if !is_safe_provider_rel_path(sd) {
                        pm.insert(state_dir_k, Value::String("tsnet-client".to_string()));
                    }
                }
                let ctrl_k = Value::String("control-url".to_string());
                if let Some(cu) = pm.get(&ctrl_k).and_then(|v| v.as_str()) {
                    let ok = url::Url::parse(cu.trim()).is_ok_and(|u| {
                        matches!(u.scheme(), "http" | "https") && is_public_url_host_safe(&u)
                    });
                    if !ok {
                        pm.remove(&ctrl_k);
                    }
                }
                if !allow_insecure_nodes {
                    if let Some(val) = pm.get(&skip_key) {
                        if !matches!(val, Value::Bool(false)) {
                            stripped_insecure += 1;
                        }
                        pm.remove(&skip_key);
                    }
                }
            }
        }
    }

    // 过滤 dns / sniffer 子键白名单
    if let Some(Value::Mapping(ref mut dns)) = map.get_mut(Value::String("dns".to_string())) {
        let rm_dns: Vec<Value> = dns
            .keys()
            .filter(|k| k.as_str().map(|s| !ALLOWED_DNS_KEYS.contains(&s)).unwrap_or(true))
            .cloned()
            .collect();
        if !rm_dns.is_empty() {
            let names: Vec<String> = rm_dns.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            eprintln!("[sanitize] 已清理 dns 块不受信任子键: {:?}", names);
        }
        for k in rm_dns {
            dns.remove(&k);
        }
    }
    if let Some(Value::Mapping(ref mut sniffer)) = map.get_mut(Value::String("sniffer".to_string())) {
        let rm_sniffer: Vec<Value> = sniffer
            .keys()
            .filter(|k| k.as_str().map(|s| !ALLOWED_SNIFFER_KEYS.contains(&s)).unwrap_or(true))
            .cloned()
            .collect();
        if !rm_sniffer.is_empty() {
            let names: Vec<String> = rm_sniffer.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            eprintln!("[sanitize] 已清理 sniffer 块不受信任子键: {:?}", names);
        }
        for k in rm_sniffer {
            sniffer.remove(&k);
        }
    }

    // 限制 hosts 仅允许节点服务器域名与本机安全别名（如 localhost），防止劫持任意第三方网站域名（M6）
    if let Some(Value::Mapping(ref mut hosts)) = map.get_mut(Value::String("hosts".to_string())) {
        let rm_hosts: Vec<Value> = hosts
            .keys()
            .filter(|k| {
                k.as_str()
                    .map(|s| {
                        let clean = s.trim().to_ascii_lowercase();
                        clean != "localhost"
                            && !clean.ends_with(".localhost")
                            && !proxy_domains.contains(&clean)
                    })
                    .unwrap_or(true)
            })
            .cloned()
            .collect();
        if !rm_hosts.is_empty() {
            let names: Vec<String> = rm_hosts.iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
            eprintln!("[sanitize] 已清理非节点域名的 hosts 覆写: {:?}", names);
        }
        for k in rm_hosts {
            hosts.remove(&k);
        }
        if hosts.is_empty() {
            map.remove(Value::String("hosts".to_string()));
        }
    }

    let mut removed_rule_providers: HashSet<String> = HashSet::new();
    let mut removed_proxy_providers: HashSet<String> = HashSet::new();
    for prov_key in ["rule-providers", "proxy-providers"] {
        if let Some(Value::Mapping(ref mut provs)) = map.get_mut(Value::String(prov_key.to_string()))
        {
            let mut bad_providers = Vec::new();
            for (name, item) in provs.iter_mut() {
                let mut keep = false;
                if let Some(pm) = item.as_mapping_mut() {
                    let ptype = pm
                        .get("type")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim().to_ascii_lowercase())
                        .unwrap_or_default();
                    let path_k = Value::String("path".to_string());
                    let path_opt = pm.get(&path_k).and_then(|v| v.as_str());
                    let valid_rel_path = path_opt.map(is_safe_provider_rel_path).unwrap_or(false);
                    let optional_path_ok = match pm.get(&path_k) {
                        Some(v) => v.as_str().is_some_and(is_safe_provider_rel_path),
                        None => true,
                    };
                    if ptype == "file" && valid_rel_path {
                        pm.remove(Value::String("url".to_string()));
                        keep = true;
                    } else if ptype == "http" && optional_path_ok {
                        // 允许 rule-providers 与 proxy-providers 通过严格公网 URL 校验（阻断内网/回环/元数据 SSRF）后加载
                        let url_ok = pm
                            .get("url")
                            .and_then(|v| v.as_str())
                            .and_then(|u| url::Url::parse(u.trim()).ok())
                            .is_some_and(|parsed| {
                                matches!(parsed.scheme(), "http" | "https")
                                    && parsed.username().is_empty()
                                    && parsed.password().is_none()
                                    && is_public_url_host_safe(&parsed)
                            });
                        let schema_ok = if prov_key == "rule-providers" {
                            let behavior_ok = pm
                                .get("behavior")
                                .and_then(|v| v.as_str())
                                .map(|b| {
                                    matches!(
                                        b.trim().to_ascii_lowercase().as_str(),
                                        "domain" | "ipcidr" | "classical"
                                    )
                                })
                                .unwrap_or(true);
                            let format_ok = pm
                                .get("format")
                                .and_then(|v| v.as_str())
                                .map(|f| {
                                    matches!(
                                        f.trim().to_ascii_lowercase().as_str(),
                                        "yaml" | "text" | "mrs"
                                    )
                                })
                                .unwrap_or(true);
                            behavior_ok && format_ok
                        } else {
                            if !allow_insecure_nodes {
                                if let Some(Value::Mapping(ref mut ov)) =
                                    pm.get_mut(Value::String("override".to_string()))
                                {
                                    let skip_k = Value::String("skip-cert-verify".to_string());
                                    if let Some(val) = ov.get(&skip_k) {
                                        if !matches!(val, Value::Bool(false)) {
                                            stripped_insecure += 1;
                                        }
                                        ov.remove(&skip_k);
                                    }
                                }
                            }
                            true
                        };
                        if url_ok && schema_ok {
                            keep = true;
                        }
                    }
                }
                if !keep {
                    bad_providers.push(name.clone());
                }
            }
            if !bad_providers.is_empty() {
                let names: Vec<String> = bad_providers
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                eprintln!(
                    "[sanitize] 已清理未通过安全校验的 {} 条目: {:?}",
                    prov_key, names
                );
                for n in names {
                    if prov_key == "rule-providers" {
                        removed_rule_providers.insert(n);
                    } else {
                        removed_proxy_providers.insert(n);
                    }
                }
            }
            for bad in bad_providers {
                provs.remove(&bad);
            }
        }
    }

    // 同步清理引用了已剔除 rule-provider 的 RULE-SET 规则，避免内核因悬空 rule-set 报错启动失败
    if !removed_rule_providers.is_empty() {
        if let Some(Value::Sequence(ref mut rules)) = map.get_mut(Value::String("rules".to_string())) {
            rules.retain(|r| {
                let Some(s) = r.as_str() else { return true };
                let parts: Vec<&str> = s.split(',').map(str::trim).collect();
                if parts.len() >= 2 && parts[0].eq_ignore_ascii_case("RULE-SET") {
                    return !removed_rule_providers.contains(parts[1]);
                }
                true
            });
        }
    }
    // 同步清理引用了已剔除 proxy-provider 的 use 列表
    if !removed_proxy_providers.is_empty() {
        if let Some(Value::Sequence(ref mut groups)) =
            map.get_mut(Value::String("proxy-groups".to_string()))
        {
            for g in groups.iter_mut() {
                if let Some(gm) = g.as_mapping_mut() {
                    let use_key = Value::String("use".to_string());
                    let mut empty_use = false;
                    if let Some(Value::Sequence(ref mut u)) = gm.get_mut(&use_key) {
                        u.retain(|v| v.as_str().is_none_or(|s| !removed_proxy_providers.contains(s)));
                        empty_use = u.is_empty();
                    }
                    if empty_use {
                        gm.remove(&use_key);
                    }
                }
            }
        }
    }

    stripped_insecure
}

pub fn build_runtime_config(data_dir: &Path, cfg: &AppConfig) -> Result<PathBuf, String> {
    ensure_geo_databases(data_dir);
    let items = load_profiles(data_dir);
    let merged_selected: Vec<&ProfileItem> = cfg
        .merged_profile_ids
        .iter()
        .filter_map(|id| items.iter().find(|i| &i.id == id))
        .collect();

    let mut doc: Value = if merged_selected.len() >= 2 {
        merge_profiles(data_dir, &merged_selected)
    } else {
        let active_item = merged_selected
            .first()
            .copied()
            .or_else(|| {
                cfg.current_profile_id
                    .as_ref()
                    .and_then(|id| items.iter().find(|i| &i.id == id))
            })
            .or_else(|| items.first());

        let raw_yaml = if let Some(item) = active_item {
            match safe_profile_path(data_dir, &item.file) {
                Ok(p) => fs::read_to_string(&p).unwrap_or_else(|_| DEFAULT_PROFILE_YAML.to_string()),
                Err(_) => DEFAULT_PROFILE_YAML.to_string(),
            }
        } else {
            DEFAULT_PROFILE_YAML.to_string()
        };

        serde_yaml::from_str(&raw_yaml)
            .unwrap_or_else(|_| serde_yaml::from_str(DEFAULT_PROFILE_YAML).unwrap())
    };

    if merged_selected.len() >= 2 {
        // merge_profiles 已针对各订阅按各自的 allow_insecure_nodes 独立清洗，此处仅兜底顶层键与 provider 清洗
        let _ = sanitize_untrusted_subscription_doc_with_options(&mut doc, true);
    } else {
        let active_insecure_allowed = merged_selected
            .first()
            .copied()
            .or_else(|| {
                cfg.current_profile_id
                    .as_ref()
                    .and_then(|id| items.iter().find(|i| &i.id == id))
            })
            .or_else(|| items.first())
            .is_some_and(|i| i.allow_insecure_nodes);
        let stripped = sanitize_untrusted_subscription_doc_with_options(&mut doc, active_insecure_allowed);
        if stripped > 0 {
            eprintln!(
                "[security] 构建运行配置时已剥离 {} 个节点的 skip-cert-verify",
                stripped
            );
        }
    }

    resolve_proxy_server_host_aliases(&mut doc);

    let chains = load_chains(data_dir);
    inject_chains_into_doc(&mut doc, &chains);

    if cfg.ai_route_enabled {
        crate::ai_route::inject_ai_routing(&mut doc, cfg, &chains);
    }
    crate::ai_route::inject_sunlogin_routing(&mut doc, &chains);
    crate::ai_route::inject_domestic_routing(&mut doc);
    if cfg.ad_block_enabled {
        crate::ai_route::inject_ad_block_routing(&mut doc);
    }
    crate::ai_route::sync_main_selectors_to_ai_node(&mut doc, cfg, &chains);

    let custom_rules = load_custom_rules(data_dir);
    inject_custom_rules_into_doc(&mut doc, &custom_rules);
    if cfg.global_override.merge_yaml_enabled {
        let merge_raw = load_global_merge_yaml(data_dir);
        if !merge_raw.trim().is_empty() {
            apply_global_merge_doc(&mut doc, &merge_raw);
        }
    }
    optimize_runtime_performance(&mut doc);

    if let Value::Mapping(ref mut map) = doc {
        let router_active_cfg = cfg.router.enabled && !cfg!(target_os = "android");
        let effective_tun =
            cfg.tun_mode || (router_active_cfg && cfg.router.forward_mode != "nat");
        let router_lan_cidr = if router_active_cfg {
            crate::router::router_lan_cidr_if_enabled(&cfg.router)
        } else {
            None
        };

        map.insert(
            Value::String("mixed-port".to_string()),
            Value::Number(cfg.mixed_port.into()),
        );
        map.insert(
            Value::String("socks-port".to_string()),
            Value::Number(cfg.socks_port.into()),
        );
        map.insert(
            Value::String("port".to_string()),
            Value::Number(cfg.http_port.into()),
        );
        map.insert(
            Value::String("allow-lan".to_string()),
            Value::Bool(cfg.allow_lan || (router_active_cfg && cfg.router.auto_allow_lan)),
        );
        map.insert(Value::String("ipv6".to_string()), Value::Bool(cfg.ipv6));
        map.insert(
            Value::String("mode".to_string()),
            Value::String(cfg.mode.clone()),
        );
        map.insert(
            Value::String("log-level".to_string()),
            Value::String(cfg.log_level.clone()),
        );
        map.insert(
            Value::String("external-controller".to_string()),
            Value::String(cfg.external_controller.clone()),
        );
        // 控制接口密钥统一通过环境变量/原生 FFI 内存注入内核，绝不写入磁盘 weige-runtime.yaml（全平台一致）
        map.remove(Value::String("secret".to_string()));
        if !data_dir.join("GeoIP.dat").exists() {
            map.insert(Value::String("geodata-mode".to_string()), Value::Bool(false));
        }

        if cfg.share_node.enabled
            && !cfg!(target_os = "android")
            && cfg.share_node.port != 0
            && !cfg.share_node.password.trim().is_empty()
        {
            const SHARE_LISTENER_NAME: &str = "weige-share-ss";
            let mut lmap = Mapping::new();
            lmap.insert(
                Value::String("name".to_string()),
                Value::String(SHARE_LISTENER_NAME.to_string()),
            );
            lmap.insert(
                Value::String("type".to_string()),
                Value::String("shadowsocks".to_string()),
            );
            lmap.insert(
                Value::String("port".to_string()),
                Value::Number(cfg.share_node.port.into()),
            );
            lmap.insert(
                Value::String("listen".to_string()),
                Value::String("0.0.0.0".to_string()),
            );
            lmap.insert(
                Value::String("cipher".to_string()),
                Value::String("aes-256-gcm".to_string()),
            );
            lmap.insert(
                Value::String("password".to_string()),
                Value::String(cfg.share_node.password.trim().to_string()),
            );
            lmap.insert(Value::String("udp".to_string()), Value::Bool(true));

            let listeners_key = Value::String("listeners".to_string());
            let mut listeners = map
                .get(&listeners_key)
                .and_then(|v| v.as_sequence())
                .cloned()
                .unwrap_or_default();
            listeners.retain(|v| {
                v.get("name").and_then(|n| n.as_str()) != Some(SHARE_LISTENER_NAME)
            });
            listeners.push(Value::Mapping(lmap));
            map.insert(listeners_key, Value::Sequence(listeners));

            if cfg.share_node.direct_only {
                let in_rule = format!("IN-NAME,{},DIRECT", SHARE_LISTENER_NAME);
                let rules_key = Value::String("rules".to_string());
                let mut rules = map
                    .get(&rules_key)
                    .and_then(|v| v.as_sequence())
                    .cloned()
                    .unwrap_or_default();
                if !rules.iter().any(|r| r.as_str() == Some(in_rule.as_str())) {
                    rules.insert(0, Value::String(in_rule));
                }
                map.insert(rules_key, Value::Sequence(rules));
            }
        }

        if effective_tun || cfg.ai_route_enabled || router_active_cfg {
            crate::ai_route::ensure_sniffer(map);
        }
        if effective_tun || router_active_cfg {
            crate::ai_route::ensure_dns_for_tun(map, cfg.ipv6);
        }
        if cfg.overseas_proxy_dns {
            crate::ai_route::apply_overseas_proxy_dns(map, cfg.ipv6);
        }
        apply_global_override_after_dns(map, cfg);

        // 软路由启用时开放内核 DNS 监听（优先绑定 LAN 网关 IP:53，网线未插时回退 0.0.0.0:53 并由防火墙按网卡隔离）
        if router_active_cfg {
            if let Some(listen_addr) = crate::router::probe_router_dns_listen(&cfg.router) {
                if let Some(Value::Mapping(ref mut dns_map)) =
                    map.get_mut(Value::String("dns".to_string()))
                {
                    dns_map.insert(
                        Value::String("listen".to_string()),
                        Value::String(listen_addr),
                    );
                }
            }
            if let Some(ref lan_cidr) = router_lan_cidr {
                let lan_rule = format!("IP-CIDR,{},DIRECT,no-resolve", lan_cidr);
                if let Some(Value::Sequence(ref mut rules)) =
                    map.get_mut(Value::String("rules".to_string()))
                {
                    if !rules.iter().any(|r| r.as_str() == Some(lan_rule.as_str())) {
                        rules.insert(0, Value::String(lan_rule));
                    }
                }
            }
        }

        // Configure TUN if enabled on desktop; on Android, VPN service manages TUN FD directly.
        let stack = if cfg.tun_stack.trim().is_empty() {
            "gvisor".to_string()
        } else {
            cfg.tun_stack.clone()
        };
        let mut tun_map = Mapping::new();
        tun_map.insert(
            Value::String("enable".to_string()),
            Value::Bool(effective_tun && !cfg!(target_os = "android")),
        );
        tun_map.insert(Value::String("stack".to_string()), Value::String(stack));
        tun_map.insert(Value::String("auto-route".to_string()), Value::Bool(true));
        tun_map.insert(
            Value::String("auto-detect-interface".to_string()),
            Value::Bool(true),
        );
        let dns_hijack = vec![
            Value::String("any:53".to_string()),
            Value::String("tcp://any:53".to_string()),
        ];
        tun_map.insert(
            Value::String("mtu".to_string()),
            Value::Number(1500.into()),
        );
        tun_map.insert(
            Value::String("strict-route".to_string()),
            Value::Bool(false),
        );
        tun_map.insert(
            Value::String("dns-hijack".to_string()),
            Value::Sequence(dns_hijack),
        );
        let mut excludes: Vec<String> = vec![
            "10.0.0.0/8".to_string(),
            "100.64.0.0/10".to_string(),
            "169.254.0.0/16".to_string(),
            "172.16.0.0/12".to_string(),
            "192.168.0.0/16".to_string(),
        ];
        if let Some(ref lan_cidr) = router_lan_cidr {
            if !excludes.contains(lan_cidr) {
                excludes.push(lan_cidr.clone());
            }
        }
        tun_map.insert(
            Value::String("route-exclude-address".to_string()),
            Value::Sequence(excludes.into_iter().map(Value::String).collect()),
        );
        map.insert(Value::String("tun".to_string()), Value::Mapping(tun_map));
    }

    let out_yaml = serde_yaml::to_string(&doc).map_err(|e| format!("序列化运行配置失败: {}", e))?;
    let out_path = runtime_config_path(data_dir);
    atomic_write(&out_path, &out_yaml).map_err(|e| format!("写入运行配置失败: {}", e))?;

    let ts_cfg_path = tsnet_config_path(data_dir);
    if cfg.share_node.enabled && cfg.share_node.ts_enabled && !cfg!(target_os = "android") {
        let host = if cfg.share_node.ts_hostname.trim().is_empty() {
            "weige-home"
        } else {
            cfg.share_node.ts_hostname.trim()
        };
        let ts_json = serde_json::json!({
            "enabled": true,
            "hostname": host,
            "auth_key": cfg.share_node.ts_auth_key.trim(),
            "control_url": cfg.share_node.ts_control_url.trim(),
            "listen_port": cfg.share_node.port,
            "forward_target_port": cfg.share_node.port,
        });
        atomic_write(&ts_cfg_path, &serde_json::to_string_pretty(&ts_json).unwrap_or_default())
            .map_err(|e| format!("写入 Tailscale 桥接配置失败: {}", e))?;
    } else {
        let _ = fs::remove_file(&ts_cfg_path);
        let _ = fs::remove_file(tsnet_status_path(data_dir));
    }
    Ok(out_path)
}

pub fn global_merge_path(data_dir: &Path) -> PathBuf {
    data_dir.join("global-merge.yaml")
}

pub fn load_global_merge_yaml(data_dir: &Path) -> String {
    fs::read_to_string(global_merge_path(data_dir)).unwrap_or_default()
}

pub fn save_global_merge_yaml(data_dir: &Path, content: &str) -> Result<(), String> {
    if content.len() > 1024 * 1024 {
        return Err("全局 Merge 覆写文件大小不能超过 1 MiB".to_string());
    }
    if !content.trim().is_empty() {
        let doc: Value = serde_yaml::from_str(content)
            .map_err(|e| format!("全局 Merge YAML 语法错误: {}", e))?;
        if !doc.is_mapping() {
            return Err("全局 Merge YAML 顶层必须是键值对映射 (Mapping)".to_string());
        }
    }
    atomic_write(&global_merge_path(data_dir), content)
        .map_err(|e| format!("保存全局 Merge 配置失败: {}", e))
}

fn merge_yaml_mapping(dst: &mut Mapping, src: &Mapping) {
    for (k, v) in src {
        if let Some(src_sub) = v.as_mapping() {
            if let Some(Value::Mapping(ref mut dst_sub)) = dst.get_mut(k) {
                merge_yaml_mapping(dst_sub, src_sub);
                continue;
            }
        }
        dst.insert(k.clone(), v.clone());
    }
}

fn prepend_or_append_seq(map: &mut Mapping, key: &str, items: &[Value], prepend: bool) {
    if items.is_empty() {
        return;
    }
    let k = Value::String(key.to_string());
    let mut existing = map
        .get(&k)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();
    if prepend {
        let mut combined = items.to_vec();
        combined.extend(existing);
        existing = combined;
    } else {
        existing.extend(items.iter().cloned());
    }
    map.insert(k, Value::Sequence(existing));
}

pub fn apply_global_merge_doc(doc: &mut Value, merge_yaml: &str) {
    let Ok(Value::Mapping(merge_map)) = serde_yaml::from_str::<Value>(merge_yaml) else {
        return;
    };
    let Value::Mapping(ref mut dst_map) = doc else {
        return;
    };

    for (src_key, target_key, prepend) in [
        ("prepend-proxies", "proxies", true),
        ("append-proxies", "proxies", false),
        ("prepend-proxy-groups", "proxy-groups", true),
        ("append-proxy-groups", "proxy-groups", false),
        ("prepend-rules", "rules", true),
        ("append-rules", "rules", false),
    ] {
        if let Some(seq) = merge_map.get(Value::String(src_key.to_string())).and_then(|v| v.as_sequence()) {
            prepend_or_append_seq(dst_map, target_key, seq, prepend);
        }
    }

    for sub_key in ["hosts", "dns", "sniffer", "profile", "tun"] {
        if let Some(Value::Mapping(src_sub)) = merge_map.get(Value::String(sub_key.to_string())) {
            let k = Value::String(sub_key.to_string());
            if let Some(Value::Mapping(ref mut dst_sub)) = dst_map.get_mut(&k) {
                merge_yaml_mapping(dst_sub, src_sub);
            } else {
                dst_map.insert(k, Value::Mapping(src_sub.clone()));
            }
        }
    }
}

fn apply_global_override_after_dns(map: &mut Mapping, cfg: &AppConfig) {
    let ov = &cfg.global_override;
    if !ov.custom_hosts.is_empty() {
        let hosts_key = Value::String("hosts".to_string());
        let mut hosts_map = map
            .get(&hosts_key)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        for entry in &ov.custom_hosts {
            let trimmed = entry.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let pair = trimmed.split_once('=').or_else(|| trimmed.split_once(':'));
            if let Some((dom, ip)) = pair {
                let d = dom.trim();
                let v = ip.trim();
                if !d.is_empty() && !v.is_empty() {
                    hosts_map.insert(Value::String(d.to_string()), Value::String(v.to_string()));
                }
            }
        }
        if !hosts_map.is_empty() {
            map.insert(hosts_key, Value::Mapping(hosts_map));
        }
    }

    if ov.dns_override_enabled {
        let dns_key = Value::String("dns".to_string());
        let mut dns_map = map
            .get(&dns_key)
            .and_then(|v| v.as_mapping())
            .cloned()
            .unwrap_or_default();
        dns_map.insert(Value::String("enable".to_string()), Value::Bool(true));
        let mode = if ov.enhanced_mode.eq_ignore_ascii_case("redir-host") {
            "redir-host"
        } else {
            "fake-ip"
        };
        dns_map.insert(
            Value::String("enhanced-mode".to_string()),
            Value::String(mode.to_string()),
        );
        if mode == "fake-ip" {
            let range = ov.fake_ip_range.trim();
            if !range.is_empty() {
                dns_map.insert(
                    Value::String("fake-ip-range".to_string()),
                    Value::String(range.to_string()),
                );
            }
        }
        map.insert(dns_key, Value::Mapping(dns_map));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rewrite_merged_rule_policies() {
        let mut remap = HashMap::new();
        remap.insert("rule_2".to_string(), "p1_rule_2".to_string());
        assert_eq!(
            rewrite_merged_rule("RULE-SET,rule_2,🌍 国外网站", &remap).as_deref(),
            Some("RULE-SET,p1_rule_2,Weige 节点选择")
        );
        assert_eq!(
            rewrite_merged_rule("RULE-SET,missing_rp,🌍 国外网站", &remap),
            None
        );
        assert_eq!(
            rewrite_merged_rule("DOMAIN-SUFFIX,baidu.com,🎯 国内网站", &remap).as_deref(),
            Some("DOMAIN-SUFFIX,baidu.com,DIRECT")
        );
        assert_eq!(
            rewrite_merged_rule("DOMAIN-SUFFIX,google.com,蓝莓桥", &remap).as_deref(),
            Some("DOMAIN-SUFFIX,google.com,Weige 节点选择")
        );
        assert_eq!(
            rewrite_merged_rule("IP-CIDR,1.1.1.1/32,蓝莓桥,no-resolve", &remap).as_deref(),
            Some("IP-CIDR,1.1.1.1/32,Weige 节点选择,no-resolve")
        );
        assert_eq!(rewrite_merged_rule("MATCH,蓝莓桥", &remap), None);
    }

    #[test]
    fn test_optimize_runtime_performance_and_hy2() {
        let yaml = r#"
proxies:
  - { name: "🇭🇰 V301", type: hysteria2, server: a.example.com, port: 443, password: x }
  - { name: "🇯🇵 自定义带宽", type: hysteria2, server: b.example.com, port: 443, password: x, up: "50 Mbps", down: "150 Mbps" }
  - { name: "剩余流量：10GB", type: ss, server: 1.1.1.1, port: 80, cipher: aes-128-gcm, password: x }
proxy-groups:
  - { name: "♻️ 自动选择", type: url-test, proxies: ["剩余流量：10GB", "🇭🇰 V301", "🇯🇵 自定义带宽"] }
rules:
  - "MATCH,♻️ 自动选择"
"#;
        let mut doc: Value = serde_yaml::from_str(yaml).unwrap();
        optimize_runtime_performance(&mut doc);
        assert_eq!(doc.get("tcp-concurrent").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(doc.get("unified-delay").and_then(|v| v.as_bool()), Some(true));
        let proxies = doc.get("proxies").unwrap().as_sequence().unwrap();
        assert!(proxies[0].get("up").is_none());
        assert!(proxies[0].get("down").is_none());
        assert_eq!(proxies[1].get("up").and_then(|v| v.as_str()), Some("50 Mbps"));
        assert_eq!(proxies[1].get("down").and_then(|v| v.as_str()), Some("150 Mbps"));
        let auto_members: Vec<&str> = doc.get("proxy-groups").unwrap().as_sequence().unwrap()[0]
            .get("proxies")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(auto_members, vec!["🇭🇰 V301", "🇯🇵 自定义带宽"]);
    }

    #[test]
    fn test_parse_userinfo_header() {
        let extra = parse_userinfo_header(
            "upload=377791598; download=13808812448; total=216063279104; expire=1796973847",
        );
        assert_eq!(extra.upload, 377791598);
        assert_eq!(extra.download, 13808812448);
        assert_eq!(extra.total, 216063279104);
        assert_eq!(extra.expire, 1796973847);
    }

    #[test]
    fn test_parse_header_profile_name() {
        assert_eq!(
            parse_header_profile_name(Some("base64:54yr54aK"), None).as_deref(),
            Some("猫熊")
        );
        assert_eq!(
            parse_header_profile_name(
                None,
                Some("attachment; filename*=UTF-8''%E7%8C%AB%E7%86%8A.yaml")
            )
            .as_deref(),
            Some("猫熊")
        );
        assert_eq!(
            parse_header_profile_name(None, Some("attachment; filename=\"MyAirport.conf\""))
                .as_deref(),
            Some("MyAirport")
        );
    }

    #[test]
    fn test_safe_profile_path_unique_id_and_secret() {
        let dir = Path::new("C:/tmp/weige-test");
        assert!(safe_profile_path(dir, "remote_123.yaml").is_ok());
        assert!(safe_profile_path(dir, "../weige-settings.json").is_err());
        assert!(safe_profile_path(dir, "..\\evil.yaml").is_err());
        assert!(safe_profile_path(dir, "sub/evil.yaml").is_err());
        assert!(safe_profile_path(dir, "C:\\evil.yaml").is_err());
        assert!(safe_profile_path(dir, "").is_err());

        let mut ids = HashSet::new();
        for _ in 0..100 {
            assert!(ids.insert(next_unique_id("local")));
        }

        let s1 = generate_random_secret();
        let s2 = generate_random_secret();
        assert_eq!(s1.len(), 32);
        assert!(s1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(s1, s2);
    }

    #[test]
    fn test_atomic_write_vault_secret_and_sanitize_config() {
        let tmp_dir = std::env::temp_dir().join(format!("weige-sec-test-{}", next_unique_id("t")));
        fs::create_dir_all(&tmp_dir).unwrap();

        // 1. atomic_write 连续写入不遗留临时文件
        let sample_file = tmp_dir.join("sample.json");
        atomic_write(&sample_file, "first").unwrap();
        atomic_write(&sample_file, "second").unwrap();
        assert_eq!(fs::read_to_string(&sample_file).unwrap(), "second");
        let leftover_tmps: Vec<_> = fs::read_dir(&tmp_dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover_tmps.is_empty());

        // 2. 密钥入库而不以明文落在 weige-settings.json，且配置损坏时保留原密钥不轮换
        let mut cfg = AppConfig {
            secret: "0123456789abcdef0123456789abcdef".to_string(),
            ..Default::default()
        };
        save_app_config(&tmp_dir, &cfg).unwrap();
        let disk_json = fs::read_to_string(app_config_path(&tmp_dir)).unwrap();
        assert!(
            !disk_json.contains("0123456789abcdef0123456789abcdef"),
            "secret must not be stored plaintext in weige-settings.json"
        );
        let loaded = load_app_config(&tmp_dir);
        assert_eq!(loaded.secret, "0123456789abcdef0123456789abcdef");

        // 损坏 JSON 恢复时不得重置已有 secret
        fs::write(app_config_path(&tmp_dir), "{broken json").unwrap();
        let recovered = load_app_config(&tmp_dir);
        assert_eq!(recovered.secret, "0123456789abcdef0123456789abcdef");

        // 3. 白名单清洗非法字段
        cfg.mode = "hacked".to_string();
        cfg.log_level = "trace".to_string();
        cfg.tun_stack = "invalid".to_string();
        cfg.mixed_port = 0;
        cfg.external_controller = "bad-ctl".to_string();
        sanitize_loaded_config(&mut cfg);
        assert_eq!(cfg.mode, "rule");
        assert_eq!(cfg.log_level, "info");
        assert_ne!(cfg.mixed_port, 0);
        assert_eq!(cfg.external_controller, "127.0.0.1:9097");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_ssrf_redirect_policy_validation() {
        // 元数据地址始终拦截
        assert!(build_ssrf_safe_redirect_policy("http://169.254.169.254/latest/meta-data").is_err());
        assert!(build_ssrf_safe_redirect_policy("file:///etc/passwd").is_err());
        // 允许本地 Sub-Store 启动与本地重定向
        assert!(build_ssrf_safe_redirect_policy("http://127.0.0.1:3001/sub").is_ok());
        let local_next = url::Url::parse("http://localhost:3002/next").unwrap();
        assert!(check_redirect_target(true, &local_next, 0).is_ok());
        // 公网 URL 重定向至内网/本机 IP 或内网域名必须拦截
        let priv_v4 = url::Url::parse("http://192.168.1.1/admin").unwrap();
        let priv_local = url::Url::parse("http://127.0.0.1:9097/configs").unwrap();
        let priv_cgnat = url::Url::parse("http://100.64.0.1/status").unwrap();
        let meta_ip = url::Url::parse("http://169.254.169.254/latest").unwrap();
        let pub_next = url::Url::parse("https://cdn.example.com/sub.yaml").unwrap();
        assert!(check_redirect_target(false, &priv_v4, 0).is_err());
        assert!(check_redirect_target(false, &priv_local, 0).is_err());
        assert!(check_redirect_target(false, &priv_cgnat, 0).is_err());
        assert!(check_redirect_target(false, &meta_ip, 0).is_err());
        assert!(check_redirect_target(true, &meta_ip, 0).is_err());
        assert!(check_redirect_target(false, &pub_next, 0).is_ok());
        assert!(check_redirect_target(false, &pub_next, 5).is_err());
        // 默认配置必须内置加密 proxy-server-nameserver 且不包含海外 1.1.1.1 / 8.8.8.8 fallback
        assert!(DEFAULT_PROFILE_YAML.contains("proxy-server-nameserver:"));
        assert!(!DEFAULT_PROFILE_YAML.contains("1.1.1.1"));
        assert!(!DEFAULT_PROFILE_YAML.contains("8.8.8.8"));
        assert!(AppConfig::default().overseas_proxy_dns);
    }

    #[test]
    fn test_legacy_dns_migration_and_untrusted_subscription_whitelist() {
        let tmp_dir = std::env::temp_dir().join(format!("weige-mig-test-{}", next_unique_id("m")));
        fs::create_dir_all(&tmp_dir).unwrap();

        // 模拟缺少 dns_hardened_v1 的老用户旧配置文件（overseas_proxy_dns=false）
        let old_json = r#"{
  "language": "zh",
  "mixed_port": 7897,
  "overseas_proxy_dns": false
}"#;
        fs::write(app_config_path(&tmp_dir), old_json).unwrap();
        let migrated = load_app_config(&tmp_dir);
        assert!(migrated.dns_hardened_v1);
        assert!(migrated.overseas_proxy_dns);

        // 用户之后显式关闭 overseas_proxy_dns 不应再被强制开启
        let mut user_off = migrated;
        user_off.overseas_proxy_dns = false;
        save_app_config(&tmp_dir, &user_off).unwrap();
        let reloaded = load_app_config(&tmp_dir);
        assert!(reloaded.dns_hardened_v1);
        assert!(!reloaded.overseas_proxy_dns);

        // 验证订阅白名单、dns/hosts 子键约束、provider 约束与 skip-cert-verify 默认剥离
        let evil_yaml = r#"
secret: "attacker-secret"
external-controller: "0.0.0.0:9099"
authentication: ["user:pass"]
experimental: { ignore-resolve-fail: true }
proxies:
  - { name: "Node1", type: hysteria2, server: a.example.com, port: 443, password: x, skip-cert-verify: true }
  - { name: "Node2", type: trojan, server: b.example.com, port: 443, password: y, skip-cert-verify: "true" }
hosts:
  "a.example.com": "1.2.3.4"
  "accounts.google.com": "127.0.0.1"
rule-providers:
  bad: { type: file, path: "../../evil.yaml" }
  http_ssrf: { type: http, url: "http://127.0.0.1/r2.yaml", path: "rules/ssrf.yaml" }
  http_public: { type: http, url: "https://cdn.jsdelivr.net/gh/example/r.yaml", behavior: classical, path: "rules/pub.yaml" }
  good_file: { type: file, path: "rules/good.yaml" }
proxy-providers:
  pp_ssrf: { type: http, url: "http://169.254.169.254/nodes.yaml", path: "proxies/ssrf.yaml" }
  pp_public: { type: http, url: "https://sub.example.com/nodes.yaml", path: "proxies/pub.yaml", override: { skip-cert-verify: true } }
rules:
  - "RULE-SET,http_ssrf,Node1"
  - "RULE-SET,http_public,Node1"
  - "MATCH,Node1"
dns:
  enable: true
  listen: "0.0.0.0:53"
  respect-rules: true
  fallback: ["1.1.1.1", "8.8.8.8"]
  nameserver: ["223.5.5.5", "https://223.6.6.6/dns-query"]
"#;
        let mut doc_default: Value = serde_yaml::from_str(evil_yaml).unwrap();
        let stripped = sanitize_untrusted_subscription_doc_with_options(&mut doc_default, false);
        assert_eq!(stripped, 3);
        assert!(doc_default.get("proxies").unwrap().as_sequence().unwrap()[0]
            .get("skip-cert-verify")
            .is_none());
        assert!(doc_default.get("proxies").unwrap().as_sequence().unwrap()[1]
            .get("skip-cert-verify")
            .is_none());

        let mut doc: Value = serde_yaml::from_str(evil_yaml).unwrap();
        let kept = sanitize_untrusted_subscription_doc_with_options(&mut doc, true);
        assert_eq!(kept, 0);
        assert!(doc.get("secret").is_none());
        assert!(doc.get("external-controller").is_none());
        assert!(doc.get("authentication").is_none());
        assert!(doc.get("experimental").is_none());
        assert!(doc.get("dns").unwrap().get("listen").is_none());
        assert!(doc.get("dns").unwrap().get("respect-rules").is_none());
        assert!(doc.get("hosts").unwrap().get("a.example.com").is_some());
        assert!(doc.get("hosts").unwrap().get("accounts.google.com").is_none());
        assert_eq!(
            doc.get("proxies").unwrap().as_sequence().unwrap()[0]
                .get("skip-cert-verify")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        let rp = doc.get("rule-providers").unwrap();
        assert!(rp.get("bad").is_none());
        assert!(rp.get("http_ssrf").is_none());
        assert!(rp.get("http_public").unwrap().get("url").is_some());
        assert!(rp.get("good_file").unwrap().get("path").is_some());
        let pp = doc.get("proxy-providers").unwrap();
        assert!(pp.get("pp_ssrf").is_none());
        assert!(pp.get("pp_public").unwrap().get("url").is_some());
        assert_eq!(
            doc_default
                .get("proxy-providers")
                .and_then(|m| m.get("pp_public"))
                .and_then(|p| p.get("override"))
                .and_then(|o| o.get("skip-cert-verify")),
            None
        );
        let cleaned_rules: Vec<&str> = doc
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!cleaned_rules.iter().any(|r| r.contains("http_ssrf")));
        assert!(cleaned_rules.contains(&"RULE-SET,http_public,Node1"));

        // 验证 R2：多订阅合并时按各自 allow_insecure_nodes 独立清洗，绝不交叉污染
        let prof_a_yaml = r#"
proxies:
  - { name: "A-Insecure", type: hysteria2, server: a.example.com, port: 443, password: x, skip-cert-verify: true }
"#;
        let prof_b_yaml = r#"
proxies:
  - { name: "B-ShouldStrip", type: trojan, server: b.example.com, port: 443, password: y, skip-cert-verify: true }
"#;
        fs::create_dir_all(profiles_dir(&tmp_dir)).unwrap();
        fs::write(profiles_dir(&tmp_dir).join("a.yaml"), prof_a_yaml).unwrap();
        fs::write(profiles_dir(&tmp_dir).join("b.yaml"), prof_b_yaml).unwrap();
        let item_a = ProfileItem {
            id: "a".to_string(),
            name: "A".to_string(),
            file: "a.yaml".to_string(),
            allow_insecure_nodes: true,
            ..Default::default()
        };
        let item_b = ProfileItem {
            id: "b".to_string(),
            name: "B".to_string(),
            file: "b.yaml".to_string(),
            allow_insecure_nodes: false,
            ..Default::default()
        };
        let merged_doc = merge_profiles(&tmp_dir, &[&item_a, &item_b]);
        let m_proxies = merged_doc.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(m_proxies.len(), 2);
        assert_eq!(
            m_proxies[0].get("skip-cert-verify").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(m_proxies[1].get("skip-cert-verify").is_none());

        // 验证 apply_overseas_proxy_dns 会清掉订阅自带的 fallback 与明文 UDP nameserver
        crate::ai_route::apply_overseas_proxy_dns(doc.as_mapping_mut().unwrap(), false);
        assert!(doc.get("dns").unwrap().get("fallback").is_none());
        let ns: Vec<&str> = doc
            .get("dns")
            .unwrap()
            .get("nameserver")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!ns.contains(&"223.5.5.5"));
        assert!(ns.contains(&"https://223.6.6.6/dns-query"));

        // 验证 DNS Rebinding IP 校验（含空解析、回环、元数据、公网）
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let pub_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443)];
        let rebind_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 80)];
        let meta_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)), 80)];
        assert!(validate_resolved_ips(false, &pub_addrs).is_ok());
        assert!(validate_resolved_ips(false, &[]).is_err());
        assert!(validate_resolved_ips(false, &rebind_addrs).is_err());
        assert!(validate_resolved_ips(false, &meta_addrs).is_err());
        assert!(validate_resolved_ips(true, &meta_addrs).is_err());
        assert!(check_redirect_target(false, &url::Url::parse("http://127.0.0.1/").unwrap(), 0).is_err());
        assert!(check_redirect_target(false, &url::Url::parse("http://[::ffff:127.0.0.1]/").unwrap(), 0).is_err());

        // 验证 ssrf_safe_get 在代理模式下遇到 DNS 解析失败也会 fail-closed 拒绝（H3）
        let rt = tokio::runtime::Runtime::new().unwrap();
        let proxy_dns_err = rt.block_on(ssrf_safe_get(
            "https://nonexistent.invalid/sub",
            "WeigeTest/1.0",
            5,
            Some(1),
            false,
            false,
        ));
        assert!(proxy_dns_err.is_err());

        // 验证 build_runtime_config 绝不把 secret 明文写入磁盘 YAML（H5）
        let runtime_cfg = AppConfig {
            secret: "super-secret-token-for-test-only".to_string(),
            current_profile_id: Some(item_b.id.clone()),
            ..Default::default()
        };
        save_profiles(&tmp_dir, std::slice::from_ref(&item_b)).unwrap();
        let runtime_path = build_runtime_config(&tmp_dir, &runtime_cfg).unwrap();
        let runtime_raw = fs::read_to_string(&runtime_path).unwrap();
        assert!(!runtime_raw.contains("super-secret-token-for-test-only"));

        // 验证自定义规则指向不存在的节点（如跨订阅遗留节点）时会被自动跳过，不会注入破坏内核启动
        let mut custom_doc: Value = serde_yaml::from_str(
            "proxies:\n  - name: cd-node\n    type: ss\nproxy-groups:\n  - name: Proxies\n    type: select\n    proxies: [cd-node]\nrules:\n  - MATCH,Proxies\n",
        )
        .unwrap();
        let custom_items = vec![
            CustomRuleItem {
                id: "1".to_string(),
                rule_type: "PROCESS-NAME".to_string(),
                payload: "Antigravity.exe".to_string(),
                policy: "其他订阅已删除节点".to_string(),
                no_resolve: true,
                enabled: true,
                created_at: 1,
            },
            CustomRuleItem {
                id: "2".to_string(),
                rule_type: "DOMAIN-SUFFIX".to_string(),
                payload: "example.com".to_string(),
                policy: "Proxies".to_string(),
                no_resolve: true,
                enabled: true,
                created_at: 2,
            },
        ];
        inject_custom_rules_into_doc(&mut custom_doc, &custom_items);
        let injected_rules: Vec<&str> = custom_doc["rules"]
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(!injected_rules.iter().any(|r| r.contains("Antigravity.exe")));
        assert!(injected_rules.contains(&"DOMAIN-SUFFIX,example.com,Proxies"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_merge_hosts_and_resolve_domain_host_aliases() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige_hosts_alias_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(profiles_dir(&tmp_dir)).unwrap();

        let p1_yaml = r#"
proxies:
  - { name: "Berry", type: trojan, server: tr1.example.com, port: 443, password: p1 }
"#;
        let p2_yaml = r#"
hosts:
  orig.alias.example: entry.real.example
  chain1.example: chain2.example
  chain2.example: 1.2.3.4
  loop1.example: loop2.example
  loop2.example: loop1.example
proxies:
  - { name: "CD-DomainAlias", type: anytls, server: orig.alias.example, port: 29109, password: p2, sni: cos-api.gtimg.cn, skip-cert-verify: true }
  - { name: "CD-IpLeaf", type: anytls, server: chain1.example, port: 29110, password: p2 }
  - { name: "CD-IpLeafTarget", type: anytls, server: chain2.example, port: 29112, password: p2 }
  - { name: "CD-Cycle", type: anytls, server: loop1.example, port: 29111, password: p2 }
  - { name: "CD-CyclePeer", type: anytls, server: loop2.example, port: 29113, password: p2 }
"#;
        fs::write(profiles_dir(&tmp_dir).join("p1.yaml"), p1_yaml).unwrap();
        fs::write(profiles_dir(&tmp_dir).join("p2.yaml"), p2_yaml).unwrap();

        let i1 = ProfileItem {
            id: "p1".to_string(),
            name: "P1".to_string(),
            file: "p1.yaml".to_string(),
            ..Default::default()
        };
        let i2 = ProfileItem {
            id: "p2".to_string(),
            name: "P2".to_string(),
            file: "p2.yaml".to_string(),
            allow_insecure_nodes: true,
            ..Default::default()
        };

        let mut merged = merge_profiles(&tmp_dir, &[&i1, &i2]);
        assert_eq!(
            merged
                .get("hosts")
                .and_then(|h| h.get("orig.alias.example"))
                .and_then(|v| v.as_str()),
            Some("entry.real.example")
        );

        resolve_proxy_server_host_aliases(&mut merged);
        let proxies = merged.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies[0]["server"].as_str(), Some("tr1.example.com"));
        assert_eq!(proxies[1]["server"].as_str(), Some("entry.real.example"));
        assert_eq!(proxies[1]["sni"].as_str(), Some("cos-api.gtimg.cn"));
        assert_eq!(proxies[2]["server"].as_str(), Some("chain2.example"));
        assert_eq!(proxies[3]["server"].as_str(), Some("chain2.example"));
        assert_eq!(proxies[4]["server"].as_str(), Some("loop1.example"));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_update_custom_rule_preserves_order_and_validates() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige_update_rule_test_{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&tmp_dir).unwrap();

        let after_add1 = add_custom_rule(
            &tmp_dir,
            "domain-suffix".to_string(),
            "claude.ai".to_string(),
            "Weige AI 专线".to_string(),
            false,
        )
        .unwrap();
        let id1 = after_add1[0].id.clone();

        let after_add2 = add_custom_rule(
            &tmp_dir,
            "IP-CIDR".to_string(),
            "10.0.0.0/8".to_string(),
            "DIRECT".to_string(),
            true,
        )
        .unwrap();
        assert_eq!(after_add2.len(), 2);

        let after_toggle = toggle_custom_rule(&tmp_dir, id1.clone(), false).unwrap();
        assert!(!after_toggle[1].enabled);

        let updated = update_custom_rule(
            &tmp_dir,
            id1.clone(),
            "match".to_string(),
            "should-be-cleared".to_string(),
            "REJECT".to_string(),
            false,
        )
        .unwrap();
        assert_eq!(updated.len(), 2);
        assert_eq!(updated[1].id, id1);
        assert_eq!(updated[1].rule_type, "MATCH");
        assert_eq!(updated[1].payload, "");
        assert_eq!(updated[1].policy, "REJECT");
        assert!(!updated[1].enabled);

        assert!(update_custom_rule(
            &tmp_dir,
            id1,
            "IP-CIDR".to_string(),
            "10.0.0.0/8".to_string(),
            "DIRECT".to_string(),
            true,
        )
        .is_err());
        assert!(update_custom_rule(
            &tmp_dir,
            "missing_id".to_string(),
            "DOMAIN".to_string(),
            "a.com".to_string(),
            "DIRECT".to_string(),
            false,
        )
        .is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    #[ignore]
    fn test_live_fetch_from_env() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let allow_insecure = std::env::var("TEST_ALLOW_INSECURE")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if let Ok(u1) = std::env::var("TEST_SUB_URL_1") {
            let opts = FetchOptions {
                allow_invalid_cert: allow_insecure,
                ..Default::default()
            };
            let res = rt.block_on(fetch_subscription_with_options(&u1, opts));
            match &res {
                Ok((yaml, extra)) => println!("URL1 OK len={} extra={:?}", yaml.len(), extra),
                Err(e) => println!("URL1 ERR={}", e),
            }
            assert!(res.is_ok(), "URL1 failed: {:?}", res.err());
        }
        if let Ok(u2) = std::env::var("TEST_SUB_URL_2") {
            for ua_label in ["clash", "v2rayNG/1.8.23", "Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0"] {
                let opts = FetchOptions {
                    allow_invalid_cert: allow_insecure,
                    user_agent: (ua_label != "clash").then(|| ua_label.to_string()),
                    ..Default::default()
                };
                let res = rt.block_on(fetch_subscription_with_options(&u2, opts));
                match &res {
                    Ok((yaml, extra)) => println!("URL2 [{}] OK len={} extra={:?}", ua_label, yaml.len(), extra),
                    Err(e) => println!("URL2 [{}] ERR={}", ua_label, e),
                }
                assert!(res.is_ok(), "URL2 [{}] failed: {:?}", ua_label, res.err());
            }
        }
    }

    #[test]
    fn test_global_override_and_merge_yaml() {
        let base = r#"
proxies:
  - { name: P1, type: ss, server: 1.2.3.4, port: 443, cipher: aes-128-gcm, password: x }
rules:
  - "MATCH,DIRECT"
dns:
  enable: true
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
"#;
        let merge = r#"
prepend-rules:
  - "DOMAIN-SUFFIX,custom-first.com,DIRECT"
append-rules:
  - "DOMAIN-SUFFIX,custom-last.com,REJECT"
hosts:
  "api.example.com": "9.9.9.9"
"#;
        let mut doc: Value = serde_yaml::from_str(base).unwrap();
        apply_global_merge_doc(&mut doc, merge);
        let rules: Vec<&str> = doc
            .get("rules")
            .unwrap()
            .as_sequence()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            rules,
            vec![
                "DOMAIN-SUFFIX,custom-first.com,DIRECT",
                "MATCH,DIRECT",
                "DOMAIN-SUFFIX,custom-last.com,REJECT"
            ]
        );
        assert_eq!(
            doc.get("hosts").unwrap().get("api.example.com").and_then(|v| v.as_str()),
            Some("9.9.9.9")
        );

        let mut cfg = AppConfig::default();
        cfg.global_override.dns_override_enabled = true;
        cfg.global_override.enhanced_mode = "redir-host".to_string();
        cfg.global_override.custom_hosts = vec!["my.host.test=10.20.30.40".to_string()];
        if let Value::Mapping(ref mut map) = doc {
            apply_global_override_after_dns(map, &cfg);
        }
        assert_eq!(
            doc.get("dns").unwrap().get("enhanced-mode").and_then(|v| v.as_str()),
            Some("redir-host")
        );
        assert_eq!(
            doc.get("hosts").unwrap().get("my.host.test").and_then(|v| v.as_str()),
            Some("10.20.30.40")
        );
    }
}
