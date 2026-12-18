use crate::models::{
    AppConfig, ContentTestResult, CoreLogLine, DiagnosticsReport, EndpointCheckResult,
    EnvironmentSnapshot, RegionSyncResult, RuntimeStatus, StrictCheckItem, TroubleshootIssue,
    TroubleshootReport,
};
use crate::profile::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct EnvJournal {
    pub ipv6_adapters: Vec<String>,
    pub original_timezone: Option<String>,
    pub applied_timezone: Option<String>,
    pub original_geo_id: Option<u32>,
    pub applied_geo_id: Option<u32>,
    pub restored: bool,
    pub updated_at: i64,
}

fn journal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("env-journal.json")
}

pub fn load_journal(data_dir: &Path) -> Option<EnvJournal> {
    let text = fs::read_to_string(journal_path(data_dir)).ok()?;
    serde_json::from_str::<EnvJournal>(&text).ok()
}

#[cfg(target_os = "windows")]
fn save_journal(data_dir: &Path, j: &EnvJournal) -> Result<(), String> {
    let json = serde_json::to_string_pretty(j).map_err(|e| e.to_string())?;
    crate::profile::atomic_write(&journal_path(data_dir), &json)
        .map_err(|e| format!("保存恢复记录失败: {}", e))
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn lock_unpoisoned<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn check_browsers_list() -> &'static std::sync::Mutex<Vec<std::process::Child>> {
    static BROWSERS: std::sync::OnceLock<std::sync::Mutex<Vec<std::process::Child>>> =
        std::sync::OnceLock::new();
    BROWSERS.get_or_init(|| std::sync::Mutex::new(Vec::new()))
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn build_check_browser_args(
    data_dir: &Path,
    mixed_port: u16,
    lang: &str,
    target_url: &str,
) -> Result<(Vec<String>, String), String> {
    let profile_dir = data_dir.join("check-browser-profile");
    fs::create_dir_all(&profile_dir).map_err(|e| e.to_string())?;

    let raw_lang = lang.trim();
    let clean_lang = if !raw_lang.is_empty()
        && raw_lang.len() <= 16
        && raw_lang.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    {
        raw_lang.to_string()
    } else {
        "en-US".to_string()
    };
    let raw_url = target_url.trim();
    let clean_url = if raw_url.is_empty() {
        "https://ip.net.coffee/claude/".to_string()
    } else if (raw_url.starts_with("https://") || raw_url.starts_with("http://"))
        && !raw_url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        raw_url.to_string()
    } else {
        return Err("目标检测 URL 必须以 https:// 或 http:// 开头".to_string());
    };

    let args = vec![
        format!("--user-data-dir={}", profile_dir.display()),
        format!("--proxy-server=http://127.0.0.1:{}", mixed_port),
        format!("--lang={}", clean_lang),
        "--no-first-run".to_string(),
        "--no-default-browser-check".to_string(),
        "--".to_string(),
        clean_url,
    ];
    Ok((args, clean_lang))
}

#[cfg(target_os = "windows")]
mod win_env {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::{Mutex, OnceLock};

    const CREATE_NO_WINDOW: u32 = 0x08000000;
    const GEOCLASS_NATION: u32 = 16;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserGeoID(geo_class: u32) -> i32;
        fn SetUserGeoID(geo_id: i32) -> i32;
    }

    pub fn journal_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    pub fn set_geo_id_native(geo_id: u32) -> Result<(), String> {
        let ok = unsafe { SetUserGeoID(geo_id as i32) };
        if ok != 0 {
            return Ok(());
        }
        // Fallback to PowerShell Set-WinHomeLocation if kernel32 call fails
        run_powershell(&format!("Set-WinHomeLocation -GeoId {}", geo_id)).map(|_| ())
    }

    fn run_powershell(script: &str) -> Result<String, String> {
        let out = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("调用 PowerShell 失败: {}", e))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if !err.is_empty() { err } else { stdout };
            if detail.to_lowercase().contains("access is denied") || detail.contains("拒绝访问") {
                return Err("权限不足：修改网卡 IPv6 需要以管理员身份运行 Weige Verge".to_string());
            }
            return Err(format!("PowerShell 执行失败: {}", detail));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    type TimedStringList = Option<(Instant, Vec<String>)>;

    fn ipv6_cache() -> &'static Mutex<TimedStringList> {
        static CACHE: OnceLock<Mutex<TimedStringList>> = OnceLock::new();
        CACHE.get_or_init(|| Mutex::new(None))
    }

    pub fn invalidate_ipv6_cache() {
        *lock_unpoisoned(ipv6_cache()) = None;
    }

    pub fn read_enabled_ipv6_adapters_cached() -> Result<Vec<String>, String> {
        if let Some((ts, ref ids)) = *lock_unpoisoned(ipv6_cache()) {
            if ts.elapsed() < Duration::from_secs(20) {
                return Ok(ids.clone());
            }
        }
        let ids = read_enabled_ipv6_adapters()?;
        *lock_unpoisoned(ipv6_cache()) = Some((Instant::now(), ids.clone()));
        Ok(ids)
    }

    pub fn read_enabled_ipv6_adapters() -> Result<Vec<String>, String> {
        let script = r#"$ids=@(Get-NetAdapter | Where-Object {$_.HardwareInterface -and $_.Status -eq 'Up'} | ForEach-Object {$a=$_;$b=$null;try{$b=Get-NetAdapterBinding -Name $a.Name -ComponentID ms_tcpip6 -ErrorAction Stop}catch{};if($b -and $b.Enabled){$a.InterfaceGuid.ToString()}});ConvertTo-Json -InputObject $ids -Compress"#;
        let out = run_powershell(script)?;
        let cleaned = out.trim().trim_start_matches('\u{feff}');
        if cleaned.is_empty() || cleaned == "null" {
            return Ok(Vec::new());
        }
        if cleaned.starts_with('"') {
            let single: String = serde_json::from_str(cleaned).map_err(|e| e.to_string())?;
            return Ok(vec![single]);
        }
        let ids: Vec<String> = serde_json::from_str(cleaned).map_err(|e| format!("解析网卡列表失败: {}", e))?;
        Ok(ids)
    }

    pub fn get_current_timezone() -> Option<String> {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey(r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")
        {
            if let Ok(tz) = key.get_value::<String, _>("TimeZoneKeyName") {
                let clean = tz.trim().to_string();
                if !clean.is_empty() {
                    return Some(clean);
                }
            }
        }
        let out = Command::new("tzutil.exe")
            .arg("/g")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let tz = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if tz.is_empty() { None } else { Some(tz) }
    }

    pub fn country_code_to_geo_id(code: &str) -> Option<(u32, &'static str, &'static str)> {
        match code.trim().to_ascii_uppercase().as_str() {
            "AU" => Some((12, "AU", "澳大利亚")),
            "BR" => Some((32, "BR", "巴西")),
            "CA" => Some((39, "CA", "加拿大")),
            "CN" => Some((45, "CN", "中国")),
            "DE" => Some((94, "DE", "德国")),
            "FR" => Some((84, "FR", "法国")),
            "GB" | "UK" => Some((242, "GB", "英国")),
            "HK" => Some((104, "HK", "中国香港")),
            "ID" => Some((111, "ID", "印度尼西亚")),
            "IN" => Some((113, "IN", "印度")),
            "JP" => Some((122, "JP", "日本")),
            "KR" => Some((134, "KR", "韩国")),
            "MO" => Some((151, "MO", "中国澳门")),
            "MY" => Some((167, "MY", "马来西亚")),
            "NL" => Some((176, "NL", "荷兰")),
            "RU" => Some((203, "RU", "俄罗斯")),
            "SG" => Some((215, "SG", "新加坡")),
            "TH" => Some((227, "TH", "泰国")),
            "TR" => Some((235, "TR", "土耳其")),
            "TW" => Some((237, "TW", "中国台湾")),
            "US" => Some((244, "US", "美国")),
            "VN" => Some((251, "VN", "越南")),
            _ => None,
        }
    }

    pub fn get_current_geo() -> Option<(u32, String)> {
        let native_id = unsafe { GetUserGeoID(GEOCLASS_NATION) };
        if native_id > 0 {
            let id = native_id as u32;
            let iso = geo_id_to_iso(id)
                .map(|s| s.to_string())
                .unwrap_or_default();
            return Some((id, iso));
        }
        let out = Command::new("reg.exe")
            .args(["query", r"HKCU\Control Panel\International\Geo"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut nation: Option<u32> = None;
        let mut iso: Option<String> = None;
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                if parts[0].eq_ignore_ascii_case("Nation") {
                    nation = parts.last().and_then(|s| s.parse::<u32>().ok());
                } else if parts[0].eq_ignore_ascii_case("Name") {
                    iso = parts.last().map(|s| s.to_ascii_uppercase());
                }
            }
        }
        nation.map(|id| (id, iso.unwrap_or_default()))
    }

    fn geo_id_to_iso(id: u32) -> Option<&'static str> {
        match id {
            12 => Some("AU"),
            32 => Some("BR"),
            39 => Some("CA"),
            45 => Some("CN"),
            84 => Some("FR"),
            94 => Some("DE"),
            104 => Some("HK"),
            111 => Some("ID"),
            113 => Some("IN"),
            122 => Some("JP"),
            134 => Some("KR"),
            151 => Some("MO"),
            167 => Some("MY"),
            176 => Some("NL"),
            203 => Some("RU"),
            215 => Some("SG"),
            227 => Some("TH"),
            235 => Some("TR"),
            237 => Some("TW"),
            242 => Some("GB"),
            244 => Some("US"),
            251 => Some("VN"),
            _ => None,
        }
    }

    pub fn map_iana_to_windows_tz(iana: &str) -> &'static str {
        let lower = iana.trim().to_ascii_lowercase();
        match lower.as_str() {
            "america/los_angeles" | "america/vancouver" | "america/tijuana" => "Pacific Standard Time",
            "america/denver" | "america/phoenix" => "Mountain Standard Time",
            "america/chicago" | "america/mexico_city" => "Central Standard Time",
            "america/new_york" | "america/toronto" | "america/detroit" => "Eastern Standard Time",
            "america/anchorage" => "Alaskan Standard Time",
            "america/sao_paulo" => "E. South America Standard Time",
            "pacific/honolulu" => "Hawaiian Standard Time",
            "europe/london" | "europe/dublin" | "europe/lisbon" => "GMT Standard Time",
            "europe/paris" | "europe/madrid" => "Romance Standard Time",
            "europe/berlin" | "europe/amsterdam" | "europe/rome" | "europe/zurich" => "W. Europe Standard Time",
            "europe/istanbul" | "asia/istanbul" => "Turkey Standard Time",
            "europe/moscow" => "Russian Standard Time",
            "asia/tokyo" => "Tokyo Standard Time",
            "asia/seoul" => "Korea Standard Time",
            "asia/shanghai" | "asia/hong_kong" | "asia/chongqing" | "asia/beijing" | "asia/macau" => "China Standard Time",
            "asia/taipei" => "Taipei Standard Time",
            "asia/singapore" | "asia/kuala_lumpur" => "Singapore Standard Time",
            "asia/bangkok" | "asia/ho_chi_minh" | "asia/jakarta" => "SE Asia Standard Time",
            "asia/kolkata" => "India Standard Time",
            "asia/dubai" => "Arabian Standard Time",
            "australia/sydney" | "australia/melbourne" => "AUS Eastern Standard Time",
            "pacific/auckland" => "New Zealand Standard Time",
            _ => {
                if lower.starts_with("america/") {
                    "Pacific Standard Time"
                } else if lower.starts_with("europe/") {
                    "W. Europe Standard Time"
                } else if lower.starts_with("asia/") {
                    "Singapore Standard Time"
                } else {
                    "UTC"
                }
            }
        }
    }

    pub fn apply_disable_ipv6(data_dir: &Path) -> Result<String, String> {
        let _guard = lock_unpoisoned(journal_lock());
        let ids = read_enabled_ipv6_adapters()?;
        if ids.is_empty() {
            return Ok("当前活动物理网卡的 IPv6 已经处于关闭状态".to_string());
        }

        let mut journal = load_journal(data_dir).unwrap_or_default();
        for id in &ids {
            if !journal.ipv6_adapters.contains(id) {
                journal.ipv6_adapters.push(id.clone());
            }
        }
        journal.restored = false;
        journal.updated_at = now_unix();
        save_journal(data_dir, &journal)?;

        for id in &ids {
            if !is_valid_guid(id) {
                continue;
            }
            let script = format!(
                "$adapter=Get-NetAdapter -IncludeHidden | Where-Object {{$_.InterfaceGuid.ToString() -eq '{}'}} | Select-Object -First 1; if(-not $adapter){{throw 'Adapter missing'}}; Disable-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 -Confirm:$false | Out-Null;",
                id
            );
            run_powershell(&script)?;
        }
        invalidate_ipv6_cache();

        Ok(format!("已临时关闭 {} 张活动物理网卡的 IPv6，退出或手动恢复时将还原", ids.len()))
    }

    pub fn apply_match_timezone(data_dir: &Path, iana_or_win_tz: &str) -> Result<String, String> {
        let res = apply_match_region(data_dir, None, Some(iana_or_win_tz))?;
        Ok(res.message)
    }

    fn is_valid_windows_tz_id(tz: &str) -> bool {
        use std::sync::OnceLock;
        static VALID_TZ_IDS: OnceLock<Vec<String>> = OnceLock::new();
        let t = tz.trim();
        if t.is_empty()
            || t.len() > 80
            || t.starts_with('-')
            || !t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '+' | '&' | '(' | ')' | '/'))
        {
            return false;
        }
        let known = VALID_TZ_IDS.get_or_init(|| {
            let mut list = Vec::new();
            if let Ok(out) = Command::new("tzutil.exe")
                .arg("/l")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    // tzutil /l 偶数行为显示名称，奇数行为标准 TimeZone ID（或行末为 Standard Time/UTC 等标识符）
                    for line in stdout.lines() {
                        let clean = line.trim();
                        if !clean.is_empty() && !clean.starts_with('(') {
                            list.push(clean.to_string());
                        }
                    }
                }
            }
            list
        });
        if known.is_empty() {
            return matches!(
                t,
                "UTC"
                    | "Pacific Standard Time"
                    | "Mountain Standard Time"
                    | "Central Standard Time"
                    | "Eastern Standard Time"
                    | "Alaskan Standard Time"
                    | "Hawaiian Standard Time"
                    | "E. South America Standard Time"
                    | "GMT Standard Time"
                    | "Romance Standard Time"
                    | "W. Europe Standard Time"
                    | "Turkey Standard Time"
                    | "Russian Standard Time"
                    | "Tokyo Standard Time"
                    | "Korea Standard Time"
                    | "China Standard Time"
                    | "Taipei Standard Time"
                    | "Singapore Standard Time"
                    | "SE Asia Standard Time"
                    | "India Standard Time"
                    | "Arabian Standard Time"
                    | "AUS Eastern Standard Time"
                    | "New Zealand Standard Time"
            );
        }
        known.iter().any(|x| x == t)
    }

    pub fn apply_match_region(
        data_dir: &Path,
        country_code: Option<&str>,
        iana_or_win_tz: Option<&str>,
    ) -> Result<RegionSyncResult, String> {
        let _guard = lock_unpoisoned(journal_lock());
        let mut journal = load_journal(data_dir).unwrap_or_default();
        let mut changed_any = false;
        let mut notes: Vec<String> = Vec::new();

        let mut out_code: Option<String> = None;
        let mut out_label: Option<String> = None;
        let mut out_geo_id: Option<u32> = None;
        let mut out_tz: Option<String> = None;

        if let Some(code) = country_code.and_then(country_code_to_geo_id) {
            let (target_geo, iso, label) = code;
            out_code = Some(iso.to_string());
            out_label = Some(label.to_string());
            out_geo_id = Some(target_geo);

            let cur_geo = get_current_geo();
            if cur_geo.as_ref().map(|g| g.0) != Some(target_geo) {
                if journal.original_geo_id.is_none() {
                    if let Some((orig, _)) = cur_geo {
                        journal.original_geo_id = Some(orig);
                    }
                }
                match set_geo_id_native(target_geo) {
                    Ok(_) => {
                        journal.applied_geo_id = Some(target_geo);
                        journal.restored = false;
                        changed_any = true;
                        notes.push(format!("地区已调整为 {} ({})", label, iso));
                    }
                    Err(e) => {
                        notes.push(format!("地区调整失败: {}", e));
                    }
                }
            } else {
                notes.push(format!("地区已匹配 {} ({})", label, iso));
            }
        }

        if let Some(raw_tz) = iana_or_win_tz.map(str::trim).filter(|s| !s.is_empty()) {
            let target_tz = if raw_tz.contains('/') {
                map_iana_to_windows_tz(raw_tz).to_string()
            } else {
                raw_tz.to_string()
            };
            if !is_valid_windows_tz_id(&target_tz) {
                if out_geo_id.is_none() {
                    return Err("目标时区标识格式不合法".to_string());
                }
                notes.push("跳过不合法的时区标识".to_string());
            } else {
            out_tz = Some(target_tz.clone());

            match get_current_timezone() {
                Some(current_tz) if current_tz == target_tz => {
                    notes.push(format!("时区已匹配 {}", target_tz));
                }
                Some(current_tz) => {
                    if journal.original_timezone.is_none() {
                        journal.original_timezone = Some(current_tz);
                    }
                    let out = Command::new("tzutil.exe")
                        .args(["/s", &target_tz])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                    match out {
                        Ok(o) if o.status.success() => {
                            journal.applied_timezone = Some(target_tz.clone());
                            journal.restored = false;
                            changed_any = true;
                            notes.push(format!("时区已调整为 {}", target_tz));
                        }
                        Ok(o) => {
                            let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                            if out_geo_id.is_none() {
                                return Err(format!("调整系统时区失败（可能需要管理员权限）: {}", err));
                            }
                            notes.push("时区调整需管理员权限（已仅切换地区）".to_string());
                        }
                        Err(e) => {
                            if out_geo_id.is_none() {
                                return Err(format!("执行 tzutil 失败: {}", e));
                            }
                            notes.push(format!("时区调整失败: {}", e));
                        }
                    }
                }
                None => {
                    if out_geo_id.is_none() {
                        return Err("无法读取当前 Windows 时区".to_string());
                    }
                }
            }
            }
        }

        if changed_any {
            journal.updated_at = now_unix();
            save_journal(data_dir, &journal)?;
        }

        Ok(RegionSyncResult {
            adjusted: changed_any,
            country_code: out_code,
            region_label: out_label,
            geo_id: out_geo_id,
            timezone: out_tz,
            message: if notes.is_empty() {
                "无需调整系统地区或时区".to_string()
            } else {
                notes.join(" · ")
            },
        })
    }

    fn restore_geo_and_tz_fields(
        journal: &mut EnvJournal,
        restored_items: &mut Vec<&'static str>,
        preserved_manual: &mut Vec<String>,
        errors: &mut Vec<String>,
    ) {
        if let Some(orig_geo) = journal.original_geo_id {
            let current_geo = get_current_geo().map(|g| g.0);
            let should_restore_geo = match journal.applied_geo_id {
                Some(applied) => current_geo == Some(applied),
                None => current_geo != Some(orig_geo),
            };
            if should_restore_geo {
                if let Err(e) = set_geo_id_native(orig_geo) {
                    errors.push(format!("恢复地区失败: {}", e));
                } else {
                    journal.original_geo_id = None;
                    journal.applied_geo_id = None;
                    restored_items.push("系统地区");
                }
            } else if current_geo != Some(orig_geo) {
                journal.applied_geo_id = None;
                journal.original_geo_id = None;
                preserved_manual.push("系统地区已被外部手动修改，已按安全策略保留用户当前设置".to_string());
            } else {
                journal.applied_geo_id = None;
                journal.original_geo_id = None;
            }
        }

        if let Some(orig) = journal.original_timezone.clone() {
            let current = get_current_timezone();
            let should_restore_tz = match journal.applied_timezone.as_deref() {
                Some(applied) => current.as_deref() == Some(applied),
                None => current.as_deref() != Some(orig.as_str()),
            };
            if should_restore_tz {
                if !is_valid_windows_tz_id(&orig) {
                    errors.push(format!("拒绝恢复不合法的时区记录: {}", orig));
                } else {
                    let out = Command::new("tzutil.exe")
                        .args(["/s", &orig])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output();
                    match out {
                        Ok(o) if o.status.success() => {
                            journal.original_timezone = None;
                            journal.applied_timezone = None;
                            restored_items.push("系统时区");
                        }
                        Ok(o) => errors.push(format!("恢复时区失败: {}", String::from_utf8_lossy(&o.stderr))),
                        Err(e) => errors.push(format!("恢复时区失败: {}", e)),
                    }
                }
            } else if current.as_deref() != Some(orig.as_str()) {
                journal.applied_timezone = None;
                journal.original_timezone = None;
                preserved_manual.push("系统时区已被外部手动修改，已按安全策略保留用户当前设置".to_string());
            } else {
                journal.applied_timezone = None;
                journal.original_timezone = None;
            }
        }
    }

    /// 仅恢复由 Weige 临时调整的系统地区与时区（保持 IPv6 与网卡状态不变）
    pub fn restore_region_and_timezone(data_dir: &Path) -> Result<String, String> {
        let _guard = lock_unpoisoned(journal_lock());
        let Some(mut journal) = load_journal(data_dir) else {
            return Ok("无需恢复系统地区或时区".to_string());
        };
        if journal.original_geo_id.is_none() && journal.original_timezone.is_none() {
            return Ok("无需恢复系统地区或时区".to_string());
        }
        let mut errors = Vec::new();
        let mut restored_items = Vec::new();
        let mut preserved_manual = Vec::new();
        restore_geo_and_tz_fields(
            &mut journal,
            &mut restored_items,
            &mut preserved_manual,
            &mut errors,
        );
        journal.restored = errors.is_empty()
            && journal.ipv6_adapters.is_empty()
            && journal.original_geo_id.is_none()
            && journal.original_timezone.is_none();
        journal.updated_at = now_unix();
        save_journal(data_dir, &journal)?;
        if !errors.is_empty() {
            return Err(errors.join("; "));
        }
        if !restored_items.is_empty() {
            Ok(format!("已恢复：{}", restored_items.join("、")))
        } else {
            Ok("系统地区与时区无需额外恢复".to_string())
        }
    }

    pub fn restore_temp_env(data_dir: &Path) -> Result<String, String> {
        let _guard = lock_unpoisoned(journal_lock());
        let Some(mut journal) = load_journal(data_dir) else {
            return Ok("当前没有待恢复的系统环境记录".to_string());
        };
        if journal.restored {
            return Ok("临时系统环境已处于恢复状态".to_string());
        }

        let mut errors = Vec::new();
        let mut restored_items = Vec::new();
        let mut preserved_manual = Vec::new();
        let mut remaining_ipv6 = Vec::new();

        for id in &journal.ipv6_adapters {
            if !is_valid_guid(id) {
                errors.push(format!("拒绝恢复不合法的网卡 GUID 记录: {}", id));
                continue;
            }
            let script = format!(
                "$adapter=Get-NetAdapter -IncludeHidden | Where-Object {{$_.InterfaceGuid.ToString() -eq '{}'}} | Select-Object -First 1; if($adapter){{ Enable-NetAdapterBinding -Name $adapter.Name -ComponentID ms_tcpip6 -Confirm:$false | Out-Null; }}",
                id
            );
            if let Err(e) = run_powershell(&script) {
                errors.push(e);
                remaining_ipv6.push(id.clone());
            }
        }
        if !journal.ipv6_adapters.is_empty() && remaining_ipv6.is_empty() {
            restored_items.push("IPv6 开关");
        }
        journal.ipv6_adapters = remaining_ipv6;

        restore_geo_and_tz_fields(
            &mut journal,
            &mut restored_items,
            &mut preserved_manual,
            &mut errors,
        );

        journal.restored = errors.is_empty();
        journal.updated_at = now_unix();
        save_journal(data_dir, &journal)?;
        invalidate_ipv6_cache();

        if !errors.is_empty() {
            return Err(format!("部分恢复未完成，记录已保留：{}", errors.join("; ")));
        }

        match (restored_items.is_empty(), preserved_manual.is_empty()) {
            (false, true) => Ok(format!("已成功恢复：{}", restored_items.join("、"))),
            (false, false) => Ok(format!(
                "已恢复：{}；另未覆盖外部变更（{}）",
                restored_items.join("、"),
                preserved_manual.join("；")
            )),
            (true, false) => Ok(format!(
                "本次未执行回滚（{}）",
                preserved_manual.join("；")
            )),
            (true, true) => Ok("系统环境已处于原始状态，无需额外变更".to_string()),
        }
    }

    pub fn open_check_browser(
        data_dir: &Path,
        mixed_port: u16,
        lang: &str,
        target_url: &str,
    ) -> Result<String, String> {
        reap_check_browsers();
        let candidates = [
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        ];
        let mut all_paths: Vec<PathBuf> = candidates.iter().map(PathBuf::from).collect();
        // 管理员权限运行时仅信任受保护的 Program Files 系统目录，防止执行普通权限可写目录中的二进制
        if !crate::elevation::is_elevated() {
            let local_app_data = std::env::var("LOCALAPPDATA").unwrap_or_default();
            if !local_app_data.is_empty() {
                all_paths.push(PathBuf::from(&local_app_data).join(r"Google\Chrome\Application\chrome.exe"));
                all_paths.push(PathBuf::from(&local_app_data).join(r"Microsoft\Edge\Application\msedge.exe"));
            }
        }

        let browser_exe = all_paths
            .into_iter()
            .find(|p| p.exists())
            .ok_or_else(|| "未检测到系统目录安装的 Chrome 或 Edge 浏览器".to_string())?;

        let (args, clean_lang) = build_check_browser_args(data_dir, mixed_port, lang, target_url)?;

        // 若当前以管理员权限运行，尝试复制桌面 Shell (explorer.exe) 的中等完整性令牌降权拉起浏览器，
        // 避免浏览器继承管理员令牌带来安全面扩大与 profile 目录权限污染。
        if crate::elevation::is_elevated() {
            if let Ok(()) = spawn_de_elevated(&browser_exe, &args) {
                return Ok(format!(
                    "已以普通用户权限启动独立核对浏览器 ({})，代理 127.0.0.1:{}，语言 {}",
                    browser_exe.file_name().and_then(|n| n.to_str()).unwrap_or("Browser"),
                    mixed_port,
                    clean_lang
                ));
            }
        }

        let child = Command::new(&browser_exe)
            .args(&args)
            .spawn()
            .map_err(|e| format!("启动核对浏览器失败: {}", e))?;
        {
            let mut guard = lock_unpoisoned(check_browsers_list());
            guard.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
            guard.push(child);
        }

        Ok(format!(
            "已启动独立核对浏览器 ({})，代理 127.0.0.1:{}，语言 {}",
            browser_exe.file_name().and_then(|n| n.to_str()).unwrap_or("Browser"),
            mixed_port,
            clean_lang
        ))
    }

    fn quote_win_arg(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        let mut out = String::from("\"");
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                out.push_str(&"\\".repeat(backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            } else {
                out.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                out.push(ch);
            }
        }
        out.push_str(&"\\".repeat(backslashes * 2));
        out.push('"');
        out
    }

    fn spawn_de_elevated(exe: &Path, args: &[String]) -> Result<(), String> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ASSIGN_PRIMARY,
            TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{
            CreateProcessWithTokenW, OpenProcess, OpenProcessToken, LOGON_WITH_PROFILE,
            PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetShellWindow, GetWindowThreadProcessId,
        };

        unsafe {
            let shell_hwnd = GetShellWindow();
            if shell_hwnd.is_null() {
                return Err("未找到桌面 Shell 窗口".to_string());
            }
            let mut shell_pid: u32 = 0;
            GetWindowThreadProcessId(shell_hwnd, &mut shell_pid);
            if shell_pid == 0 {
                return Err("无法获取桌面 Shell 进程 PID".to_string());
            }
            let proc_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
            if proc_handle.is_null() {
                return Err("无法打开桌面 Shell 进程句柄".to_string());
            }
            let mut shell_token: HANDLE = std::ptr::null_mut();
            let ok_open = OpenProcessToken(
                proc_handle,
                TOKEN_DUPLICATE | TOKEN_QUERY,
                &mut shell_token,
            );
            CloseHandle(proc_handle);
            if ok_open == 0 || shell_token.is_null() {
                return Err("无法读取桌面 Shell 进程令牌".to_string());
            }

            let mut primary_token: HANDLE = std::ptr::null_mut();
            let ok_dup = DuplicateTokenEx(
                shell_token,
                TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY,
                std::ptr::null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary_token,
            );
            CloseHandle(shell_token);
            if ok_dup == 0 || primary_token.is_null() {
                return Err("复制桌面用户主令牌失败".to_string());
            }

            let mut cmdline = quote_win_arg(&exe.to_string_lossy());
            for a in args {
                cmdline.push(' ');
                cmdline.push_str(&quote_win_arg(a));
            }
            let mut cmd_w: Vec<u16> = cmdline.encode_utf16().chain(std::iter::once(0)).collect();
            let app_w: Vec<u16> = exe.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

            let ok_proc = CreateProcessWithTokenW(
                primary_token,
                LOGON_WITH_PROFILE,
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                0,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            );
            CloseHandle(primary_token);
            if ok_proc == 0 {
                return Err(format!(
                    "CreateProcessWithTokenW 失败: {}",
                    std::io::Error::last_os_error()
                ));
            }
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            Ok(())
        }
    }

    fn is_valid_guid(s: &str) -> bool {
        let clean = s.trim();
        clean.len() == 36 && clean.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    }
}

#[cfg(target_os = "macos")]
mod mac_env {
    use super::*;
    use std::process::Command;

    pub fn get_current_timezone() -> Option<String> {
        let target = fs::read_link("/etc/localtime").ok()?;
        let s = target.to_string_lossy();
        s.split("zoneinfo/").nth(1).map(|z| z.to_string())
    }

    pub fn get_current_region() -> Option<String> {
        let out = Command::new("defaults")
            .args(["read", "-g", "AppleLocale"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if val.is_empty() { None } else { Some(val) }
    }

    pub fn open_check_browser(
        data_dir: &Path,
        mixed_port: u16,
        lang: &str,
        target_url: &str,
    ) -> Result<String, String> {
        reap_check_browsers();
        let mut candidates: Vec<PathBuf> = [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ]
        .iter()
        .map(PathBuf::from)
        .collect();
        if let Ok(home) = std::env::var("HOME") {
            let user_apps = PathBuf::from(home).join("Applications");
            candidates.push(user_apps.join("Google Chrome.app/Contents/MacOS/Google Chrome"));
            candidates.push(user_apps.join("Microsoft Edge.app/Contents/MacOS/Microsoft Edge"));
            candidates.push(user_apps.join("Brave Browser.app/Contents/MacOS/Brave Browser"));
            candidates.push(user_apps.join("Chromium.app/Contents/MacOS/Chromium"));
        }

        let browser_exe = candidates
            .into_iter()
            .find(|p| p.exists())
            .ok_or_else(|| "未检测到 Chrome / Edge / Brave / Chromium，请先安装其中之一后重试".to_string())?;

        let (args, clean_lang) = build_check_browser_args(data_dir, mixed_port, lang, target_url)?;
        let child = Command::new(&browser_exe)
            .args(&args)
            .spawn()
            .map_err(|e| format!("启动核对浏览器失败: {}", e))?;
        {
            let mut guard = lock_unpoisoned(check_browsers_list());
            guard.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
            guard.push(child);
        }

        Ok(format!(
            "已启动独立核对浏览器 ({})，代理 127.0.0.1:{}，语言 {}",
            browser_exe.file_name().and_then(|n| n.to_str()).unwrap_or("Browser"),
            mixed_port,
            clean_lang
        ))
    }
}

pub fn get_environment_snapshot(data_dir: &Path, status: &RuntimeStatus) -> EnvironmentSnapshot {
    let journal = load_journal(data_dir);
    let has_pending = journal.as_ref().map(|j| !j.restored).unwrap_or(false);
    let journal_summary = journal.as_ref().and_then(|j| {
        if j.restored {
            None
        } else {
            let mut parts = Vec::new();
            if !j.ipv6_adapters.is_empty() {
                parts.push(format!("{} 张网卡 IPv6 已临时关闭", j.ipv6_adapters.len()));
            }
            if let Some(geo) = j.applied_geo_id {
                parts.push(format!("地区 GeoID 已临时改为 {}", geo));
            }
            if let Some(ref tz) = j.applied_timezone {
                parts.push(format!("时区已临时改为 {}", tz));
            }
            if parts.is_empty() { None } else { Some(parts.join("；")) }
        }
    });

    #[cfg(target_os = "windows")]
    let (ipv6_enabled_adapters, current_region, current_timezone) = (
        win_env::read_enabled_ipv6_adapters_cached()
            .ok()
            .map(|v| v.len()),
        win_env::get_current_geo().map(|(id, iso)| {
            if iso.is_empty() {
                format!("GeoID {}", id)
            } else {
                format!("{} ({})", iso, id)
            }
        }),
        win_env::get_current_timezone(),
    );
    #[cfg(target_os = "macos")]
    let (ipv6_enabled_adapters, current_region, current_timezone) = (
        None,
        mac_env::get_current_region(),
        mac_env::get_current_timezone(),
    );
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let (ipv6_enabled_adapters, current_region, current_timezone) = (None, None, None);

    EnvironmentSnapshot {
        platform: status.platform.clone(),
        core_running: status.core_running,
        tun_active: status.tun_effective,
        system_proxy: status.system_proxy,
        ipv6_enabled_adapters,
        current_region,
        current_timezone,
        has_pending_restore: has_pending,
        journal_summary,
    }
}

pub fn apply_disable_ipv6(data_dir: &Path) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::apply_disable_ipv6(data_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = data_dir;
        Err("当前系统平台不支持修改底层物理网卡 IPv6（仅 Windows 支持）".to_string())
    }
}

pub fn apply_match_timezone(data_dir: &Path, target_tz: &str) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::apply_match_timezone(data_dir, target_tz)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (data_dir, target_tz);
        Err("当前系统平台不支持修改系统时区（仅 Windows 支持）".to_string())
    }
}

pub fn restore_region_and_timezone(data_dir: &Path) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::restore_region_and_timezone(data_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = data_dir;
        Ok("当前平台无需恢复系统地区/时区".to_string())
    }
}

pub fn apply_match_region(
    data_dir: &Path,
    country_code: Option<&str>,
    target_tz: Option<&str>,
) -> Result<RegionSyncResult, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::apply_match_region(data_dir, country_code, target_tz)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (data_dir, country_code, target_tz);
        Ok(RegionSyncResult {
            adjusted: false,
            country_code: country_code.map(|s| s.to_string()),
            region_label: None,
            geo_id: None,
            timezone: target_tz.map(|s| s.to_string()),
            message: "当前系统平台不支持自动修改系统地区/时区（仅 Windows 支持）".to_string(),
        })
    }
}

pub async fn probe_exit_country_and_tz(cfg: &AppConfig) -> Option<(Option<String>, Option<String>)> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(4))
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", cfg.mixed_port)).ok()?)
        .build()
        .ok()?;
    let resp = client.get("https://ipwho.is/").send().await.ok()?;
    let json = resp.json::<Value>().await.ok()?;
    let cc = json
        .get("country_code")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    let tz = json
        .get("timezone")
        .and_then(|t| t.get("id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if cc.is_none() && tz.is_none() {
        None
    } else {
        Some((cc, tz))
    }
}

pub fn restore_temp_env(data_dir: &Path) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::restore_temp_env(data_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = data_dir;
        Ok("当前平台无需恢复系统环境".to_string())
    }
}

pub fn open_check_browser(
    data_dir: &Path,
    mixed_port: u16,
    lang: &str,
    target_url: &str,
) -> Result<String, String> {
    #[cfg(target_os = "windows")]
    {
        win_env::open_check_browser(data_dir, mixed_port, lang, target_url)
    }
    #[cfg(target_os = "macos")]
    {
        mac_env::open_check_browser(data_dir, mixed_port, lang, target_url)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (data_dir, mixed_port, lang, target_url);
        Err("专用核对浏览器仅在桌面端支持".to_string())
    }
}

#[allow(dead_code)]
pub fn reap_check_browsers() {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    {
        let mut guard = lock_unpoisoned(check_browsers_list());
        guard.retain_mut(|c| matches!(c.try_wait(), Ok(None)));
    }
}

fn new_probe_client_builder(
    cfg: &AppConfig,
    use_proxy: bool,
) -> Result<reqwest::ClientBuilder, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .tcp_nodelay(true)
        .redirect(reqwest::redirect::Policy::none())
        // gemini.google.com 等站点的 CSP / Reporting 响应头超过 30 KB，大于 h2 默认 16 KB 上限会被服务端 RST_STREAM 断流
        .http2_max_header_list_size(512 * 1024)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36");

    if use_proxy {
        let proxy_url = format!("http://127.0.0.1:{}", cfg.mixed_port);
        let proxy = reqwest::Proxy::all(&proxy_url)
            .map_err(|e| format!("构建本地代理客户端失败: {}", e))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    Ok(builder)
}

fn build_probe_client(cfg: &AppConfig, use_proxy: bool) -> Result<reqwest::Client, String> {
    new_probe_client_builder(cfg, use_proxy)?
        .build()
        .map_err(|e| format!("创建诊断 HTTP 客户端失败: {}", e))
}

async fn validate_custom_check_url(raw: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| "无效的 HTTP/HTTPS URL".to_string())?;
    crate::profile::validate_public_url_dns(&parsed).await?;
    Ok(parsed)
}

fn format_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error;
    let mut parts = vec![err.to_string()];
    let mut cur: Option<&(dyn Error + 'static)> = err.source();
    while let Some(src) = cur {
        let s = src.to_string();
        if !parts.last().is_some_and(|prev| prev == &s) {
            parts.push(s);
        }
        cur = src.source();
    }
    parts.join(" -> ")
}

async fn probe_get_safe(
    cfg: &AppConfig,
    use_proxy: bool,
    initial_url: &str,
    strict_dns: bool,
) -> Result<reqwest::Response, String> {
    let mut current_url =
        url::Url::parse(initial_url.trim()).map_err(|_| format!("无效 URL: {}", initial_url))?;
    for hop in 0..=5 {
        if !matches!(current_url.scheme(), "http" | "https")
            || !crate::profile::is_public_url_host_safe(&current_url)
        {
            return Err("已拦截诊断请求访问内网或非 HTTP(S) 目标 (SSRF 防护)".to_string());
        }
        let mut builder = new_probe_client_builder(cfg, use_proxy)?;
        if strict_dns || !use_proxy {
            if let Some((host_name, validated)) =
                crate::profile::validate_public_url_dns(&current_url).await?
            {
                builder = builder.resolve_to_addrs(&host_name, &validated);
            }
        }
        let client = builder
            .build()
            .map_err(|e| format!("创建诊断 HTTP 客户端失败: {}", e))?;
        let resp = client
            .get(current_url.clone())
            .send()
            .await
            .map_err(|e| format_reqwest_error(&e))?;
        if resp.status().is_redirection() {
            if hop >= 5 {
                return Err("HTTP 重定向次数过多（已超过 5 次限制）".to_string());
            }
            let Some(loc) = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return Ok(resp);
            };
            let next = current_url
                .join(loc.trim())
                .map_err(|_| format!("无效的重定向目标: {}", loc))?;
            crate::profile::validate_public_url_dns(&next).await?;
            current_url = next;
            continue;
        }
        return Ok(resp);
    }
    Err("HTTP 重定向次数过多（已超过 5 次限制）".to_string())
}

async fn wait_for_local_proxy_ready(port: u16) {
    let addr = format!("127.0.0.1:{}", port);
    for _ in 0..16 {
        if tokio::net::TcpStream::connect(&addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn check_endpoint_once(
    cfg: &AppConfig,
    use_proxy: bool,
    name: &str,
    url: &str,
    strict_dns: bool,
) -> EndpointCheckResult {
    let start = Instant::now();
    match probe_get_safe(cfg, use_proxy, url, strict_dns).await {
        Ok(mut resp) => {
            let code = resp.status().as_u16();
            let mut body_bytes: Vec<u8> = Vec::new();
            while let Ok(Some(chunk)) = resp.chunk().await {
                body_bytes.extend_from_slice(&chunk);
                if body_bytes.len() >= 16384 {
                    break;
                }
            }
            let content_len = body_bytes.len() as u64;
            let latency = start.elapsed().as_millis() as u64;
            let is_api_or_cf_protected = url.contains("api.anthropic.com")
                || url.contains("generativelanguage.googleapis.com")
                || url.contains("daily-cloudcode-pa.googleapis.com")
                || url.contains("claude.ai")
                || url.contains("claude.com")
                || url.contains("platform.claude.com")
                || url.contains("chatgpt.com");

            let (reachable, detail) = if code < 400 {
                (
                    true,
                    format!("访问与内容校验正常 · HTTP {} ({} B)", code, content_len),
                )
            } else if is_api_or_cf_protected && matches!(code, 400 | 401 | 403 | 404 | 405) {
                let note = if code == 403 {
                    format!("HTTPS 连通 (站点安全校验 HTTP 403，{} B)", content_len)
                } else {
                    format!("HTTPS/TLS 握手正常 · HTTP {} ({} B)", code, content_len)
                };
                (true, note)
            } else if code == 403 {
                (false, format!("HTTP 403（目标拒绝探测，{} B）", content_len))
            } else {
                (false, format!("返回状态码 {} ({} B)", code, content_len))
            };
            EndpointCheckResult {
                name: name.to_string(),
                url: url.to_string(),
                reachable,
                status_code: Some(code),
                latency_ms: latency,
                content_bytes: Some(content_len),
                detail,
            }
        }
        Err(e) => EndpointCheckResult {
            name: name.to_string(),
            url: url.to_string(),
            reachable: false,
            status_code: None,
            latency_ms: start.elapsed().as_millis() as u64,
            content_bytes: None,
            detail: format!("连接失败: {}", e),
        },
    }
}

async fn check_endpoint(
    cfg: &AppConfig,
    use_proxy: bool,
    name: &str,
    url: &str,
    strict_dns: bool,
) -> EndpointCheckResult {
    let first = check_endpoint_once(cfg, use_proxy, name, url, strict_dns).await;
    if first.reachable || first.status_code.is_some() {
        return first;
    }
    tokio::time::sleep(Duration::from_millis(350)).await;
    check_endpoint_once(cfg, use_proxy, name, url, strict_dns).await
}

async fn run_content_speed_test(cfg: &AppConfig, use_proxy: bool) -> ContentTestResult {
    const TARGET_BYTES: u64 = 512 * 1024;
    let sources = [
        "https://speed.cloudflare.com/__down?bytes=524288",
        "https://dl.google.com/chrome/install/GoogleChromeStandaloneEnterprise64.msi",
    ];
    let mut last_err = String::new();
    for src in sources {
        let start = Instant::now();
        match probe_get_safe(cfg, use_proxy, src, false).await {
            Ok(mut resp) if resp.status().is_success() => {
                let mut total: u64 = 0;
                let mut stream_err: Option<String> = None;
                loop {
                    match resp.chunk().await {
                        Ok(Some(chunk)) => {
                            total += chunk.len() as u64;
                            if total >= TARGET_BYTES {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            stream_err = Some(e.to_string());
                            break;
                        }
                    }
                }
                let elapsed_ms = (start.elapsed().as_millis() as u64).max(1);
                let speed_kbps = (total / 1024).saturating_mul(1000) / elapsed_ms;
                if total >= 32 * 1024 {
                    return ContentTestResult {
                        url: src.to_string(),
                        success: true,
                        bytes_downloaded: total,
                        duration_ms: elapsed_ms,
                        speed_kbps,
                        detail: format!(
                            "实测下载 {} KB（耗时 {} ms，速率 {} KB/s）",
                            total / 1024,
                            elapsed_ms,
                            speed_kbps
                        ),
                    };
                }
                last_err = stream_err.unwrap_or_else(|| format!("仅返回 {} B", total));
            }
            Ok(resp) => {
                last_err = format!("HTTP {}", resp.status().as_u16());
            }
            Err(e) => {
                last_err = e.to_string();
            }
        }
    }
    ContentTestResult {
        url: sources[0].to_string(),
        success: false,
        bytes_downloaded: 0,
        duration_ms: 0,
        speed_kbps: 0,
        detail: format!("内容下载测试失败: {}", last_err),
    }
}

pub async fn run_network_diagnostics(
    data_dir: &Path,
    cfg: &AppConfig,
    status: &RuntimeStatus,
) -> Result<DiagnosticsReport, String> {
    let use_proxy = status.core_running;
    if use_proxy {
        wait_for_local_proxy_ready(cfg.mixed_port).await;
    }
    let client = build_probe_client(cfg, use_proxy)?;

    // Concurrent exit IP probes (ipify + ipwho.is + cloudflare trace)
    let f_ipify = client.get("https://api.ipify.org?format=json").send();
    let f_ipwho = client.get("https://ipwho.is/").send();
    let f_cf = client.get("https://1.1.1.1/cdn-cgi/trace").send();

    let f_api = check_endpoint(cfg, use_proxy, "Anthropic API", "https://api.anthropic.com/v1/messages", false);
    let f_login = check_endpoint(cfg, use_proxy, "Claude 登录页", "https://claude.ai/login", false);
    let f_web = check_endpoint(cfg, use_proxy, "Claude 主站", "https://claude.com", false);
    let f_oauth = check_endpoint(cfg, use_proxy, "Claude OAuth", "https://platform.claude.com", false);
    let f_gemini_web = check_endpoint(cfg, use_proxy, "Gemini 网页", "https://gemini.google.com/", false);
    let f_google_auth = check_endpoint(cfg, use_proxy, "Google 登录", "https://accounts.google.com/", false);
    let f_gemini = check_endpoint(
        cfg,
        use_proxy,
        "Gemini API",
        "https://generativelanguage.googleapis.com/",
        false,
    );
    let f_cloudcode = check_endpoint(
        cfg,
        use_proxy,
        "Antigravity 模型",
        "https://daily-cloudcode-pa.googleapis.com/",
        false,
    );
    let f_ag = check_endpoint(cfg, use_proxy, "Antigravity 主站", "https://antigravity.google/", false);
    let f_chatgpt = check_endpoint(cfg, use_proxy, "ChatGPT", "https://chatgpt.com/", false);
    let f_content = run_content_speed_test(cfg, use_proxy);

    let (
        r_ipify,
        r_ipwho,
        r_cf,
        c_api,
        c_login,
        c_web,
        c_oauth,
        c_gemini_web,
        c_google_auth,
        c_gemini,
        c_cloudcode,
        c_ag,
        c_chatgpt,
        content_test,
    ) = tokio::join!(
        f_ipify,
        f_ipwho,
        f_cf,
        f_api,
        f_login,
        f_web,
        f_oauth,
        f_gemini_web,
        f_google_auth,
        f_gemini,
        f_cloudcode,
        f_ag,
        f_chatgpt,
        f_content
    );

    let mut ips: Vec<String> = Vec::new();
    let mut exit_sources: Vec<String> = Vec::new();
    let mut exit_country_code: Option<String> = None;
    let mut exit_country: Option<String> = None;
    let mut exit_city: Option<String> = None;
    let mut exit_timezone: Option<String> = None;

    if let Ok(resp) = r_ipify {
        if let Ok(json) = resp.json::<Value>().await {
            if let Some(ip) = json.get("ip").and_then(|v| v.as_str()) {
                ips.push(ip.to_string());
                exit_sources.push(format!("ipify: {}", ip));
            }
        }
    }

    if let Ok(resp) = r_ipwho {
        if let Ok(json) = resp.json::<Value>().await {
            if let Some(ip) = json.get("ip").and_then(|v| v.as_str()) {
                ips.push(ip.to_string());
                exit_sources.push(format!("ipwho.is: {}", ip));
            }
            exit_country_code = json.get("country_code").and_then(|v| v.as_str()).map(|s| s.to_string());
            exit_country = json.get("country").and_then(|v| v.as_str()).map(|s| s.to_string());
            exit_city = json.get("city").and_then(|v| v.as_str()).map(|s| s.to_string());
            exit_timezone = json
                .get("timezone")
                .and_then(|t| t.get("id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
        }
    }

    if let Ok(resp) = r_cf {
        if let Ok(text) = resp.text().await {
            let mut cf_ip = None;
            let mut cf_loc = None;
            for line in text.lines() {
                if let Some(v) = line.strip_prefix("ip=") {
                    cf_ip = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("loc=") {
                    cf_loc = Some(v.trim().to_string());
                }
            }
            if let Some(ip) = cf_ip {
                ips.push(ip.clone());
                exit_sources.push(format!("Cloudflare: {}", ip));
            }
            if exit_country_code.is_none() {
                exit_country_code = cf_loc;
            }
        }
    }

    let unique_ips: HashSet<&String> = ips.iter().collect();
    let exit_consistent = !ips.is_empty() && unique_ips.len() == 1;
    let exit_ip = ips.first().cloned();

    let mut checks = vec![
        c_api,
        c_login,
        c_web,
        c_oauth,
        c_gemini_web,
        c_google_auth,
        c_gemini,
        c_cloudcode,
        c_ag,
        c_chatgpt,
    ];
    let mut tun_hijack_ok: Option<bool> = None;
    if status.tun_effective && status.platform != "android" {
        let direct_res = check_endpoint(
            cfg,
            false,
            "虚拟网卡直连 Antigravity (无代理)",
            "https://daily-cloudcode-pa.googleapis.com/",
            false,
        )
        .await;
        tun_hijack_ok = Some(direct_res.reachable);
        checks.push(direct_res);
    }
    for custom in &cfg.custom_check_urls {
        let trimmed = custom.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Err(reason) = validate_custom_check_url(trimmed).await {
            checks.push(EndpointCheckResult {
                name: "自定义端点".to_string(),
                url: trimmed.to_string(),
                reachable: false,
                status_code: None,
                latency_ms: 0,
                content_bytes: None,
                detail: reason,
            });
            continue;
        }
        checks.push(check_endpoint(cfg, use_proxy, "自定义端点", trimmed, true).await);
    }

    let env = get_environment_snapshot(data_dir, status);

    let mut strict_checks = Vec::new();
    strict_checks.push(StrictCheckItem {
        id: "exit_consistent".to_string(),
        label: "多出口 IPv4 一致性".to_string(),
        passed: exit_consistent,
        detail: if exit_consistent {
            format!("出口一致 ({})", exit_ip.as_deref().unwrap_or("-"))
        } else if ips.is_empty() {
            "未能探测到出口 IP".to_string()
        } else {
            format!("检测到多个不同出口: {}", exit_sources.join(", "))
        },
    });
    strict_checks.push(StrictCheckItem {
        id: "exit_region_us".to_string(),
        label: "出口参考国家为美国 (US)".to_string(),
        passed: exit_country_code.as_deref() == Some("US"),
        detail: match (&exit_country_code, &exit_country) {
            (Some(c), Some(n)) => format!("{} ({})", n, c),
            (Some(c), None) => c.clone(),
            _ => "未识别出口国家".to_string(),
        },
    });
    strict_checks.push(StrictCheckItem {
        id: "tun_enabled".to_string(),
        label: if status.platform == "android" { "VPN 接管已开启".to_string() } else { "TUN 虚拟网卡已启用".to_string() },
        passed: env.tun_active,
        detail: if env.tun_active { "已启用".to_string() } else { "未启用（当前仅本地代理端口或未接管）".to_string() },
    });
    if let Some(hijack) = tun_hijack_ok {
        strict_checks.push(StrictCheckItem {
            id: "tun_direct_hijack".to_string(),
            label: "虚拟网卡实际接管无代理流量 (Antigravity)".to_string(),
            passed: hijack,
            detail: if hijack {
                "直连无代理套接字已成功通过虚拟网卡抵达 Antigravity".to_string()
            } else {
                "未走代理端口时无法抵达 Antigravity，请检查 AI 专线节点是否可用或有其他代理冲突".to_string()
            },
        });
    }
    strict_checks.push(StrictCheckItem {
        id: "geodns_protection".to_string(),
        label: "国内加密 DNS 防 GeoDNS 偏移保护".to_string(),
        passed: cfg.overseas_proxy_dns || env.tun_active,
        detail: if cfg.overseas_proxy_dns {
            "已启用 AliDNS DoH/DoT 防污染解析，并清理境外 1.1.1.1 fallback".to_string()
        } else if env.tun_active {
            "虚拟网卡/VPN 接管已开启，已自动兜底过滤境外 fallback 并强制使用 fake-ip".to_string()
        } else {
            "未开启「节点防污染加密 DNS」且未使用 TUN/VPN，部分节点可能因本地 DNS 污染断连".to_string()
        },
    });
    if status.platform == "android" {
        strict_checks.push(StrictCheckItem {
            id: "android_private_dns".to_string(),
            label: "Android 私人 DNS 旁路检查".to_string(),
            passed: !status.private_dns_active,
            detail: if status.private_dns_active {
                format!(
                    "检测到系统私人 DNS（{}）已开启，DoT 853 可能绕过代理 DNS 导致外网超时",
                    status.private_dns_server.as_deref().unwrap_or("自动")
                )
            } else {
                "系统私人 DNS 未启用，所有域名解析均通过 TUN fake-ip".to_string()
            },
        });
    }

    #[cfg(target_os = "windows")]
    {
        let ipv6_off = env.ipv6_enabled_adapters.map(|c| c == 0).unwrap_or(false);
        strict_checks.push(StrictCheckItem {
            id: "ipv6_disabled".to_string(),
            label: "活动物理网卡 IPv6 已关闭".to_string(),
            passed: ipv6_off,
            detail: match env.ipv6_enabled_adapters {
                Some(0) => "已关闭".to_string(),
                Some(n) => format!("仍有 {} 张活动网卡启用了 IPv6", n),
                None => "未能读取网卡状态".to_string(),
            },
        });

        let region_matched = match (win_env::get_current_geo(), &exit_country_code) {
            (Some((_, cur_iso)), Some(exit_cc)) => cur_iso.eq_ignore_ascii_case(exit_cc),
            _ => false,
        };
        strict_checks.push(StrictCheckItem {
            id: "region_match".to_string(),
            label: "Windows 国家/地区匹配出口国家".to_string(),
            passed: region_matched,
            detail: format!(
                "当前: {} / 出口参考: {}",
                env.current_region.as_deref().unwrap_or("未知"),
                exit_country_code.as_deref().unwrap_or("未知")
            ),
        });

        let tz_matched = match (&env.current_timezone, &exit_timezone) {
            (Some(cur), Some(iana)) => cur == win_env::map_iana_to_windows_tz(iana),
            _ => false,
        };
        strict_checks.push(StrictCheckItem {
            id: "timezone_match".to_string(),
            label: "系统时区匹配出口参考时区".to_string(),
            passed: tz_matched,
            detail: format!(
                "当前: {} / 出口参考: {}",
                env.current_timezone.as_deref().unwrap_or("未知"),
                exit_timezone.as_deref().unwrap_or("未知")
            ),
        });
    }

    Ok(DiagnosticsReport {
        used_proxy: use_proxy,
        exit_ip,
        exit_country_code,
        exit_country,
        exit_city,
        exit_timezone,
        exit_consistent,
        exit_sources,
        checks,
        content_test: Some(content_test),
        strict_checks,
        env,
        checked_at: now_unix(),
    })
}

#[derive(Debug)]
struct DialLogInfo<'a> {
    proxy: &'a str,
    proc_name: Option<&'a str>,
    dest: &'a str,
    err: &'a str,
}

fn parse_dial_log(msg: &str) -> Option<DialLogInfo<'_>> {
    let dial_idx = msg.find("dial ")?;
    let after_dial = &msg[dial_idx + 5..];
    let (arrow_idx, arrow_len) = after_dial
        .find(" --> ")
        .map(|i| (i, 5))
        .or_else(|| after_dial.find(" -> ").map(|i| (i, 4)))?;
    let left = &after_dial[..arrow_idx];
    let right = &after_dial[arrow_idx + arrow_len..];

    let (dest, err) = match right.split_once(" error: ") {
        Some((d, e)) => (d.trim(), e.trim()),
        None => (right.trim(), ""),
    };

    let proxy = if let Some(match_idx) = left.find(" (match ") {
        left[..match_idx].trim()
    } else {
        left.split_whitespace().next().unwrap_or("").trim()
    };

    let proc_name = left
        .rfind('(')
        .and_then(|s| left[s + 1..].strip_suffix(')'))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with("match "));

    if proxy.is_empty() {
        return None;
    }

    Some(DialLogInfo {
        proxy,
        proc_name,
        dest,
        err,
    })
}

fn extract_external_dial_tcp_ip_port(err: &str) -> Option<(String, String)> {
    let idx = err.find("dial tcp ")?;
    let rest = &err[idx + 9..];
    let end = rest.find(": i/o timeout")?;
    let addr = rest[..end].trim();
    let (host_raw, port) = addr.rsplit_once(':')?;
    let host = host_raw.trim_start_matches('[').trim_end_matches(']');
    if port.parse::<u16>().is_err() {
        return None;
    }
    let ip: std::net::IpAddr = host.parse().ok()?;
    let is_private = match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    };
    if is_private {
        return None;
    }
    Some((ip.to_string(), addr.to_string()))
}

fn is_local_or_p2p_dest(dest: &str) -> bool {
    let (host_raw, port) = match dest.rsplit_once(':') {
        Some((h, p)) => (h.trim_start_matches('[').trim_end_matches(']'), p),
        None => (dest, ""),
    };
    if port == "7680" {
        // Windows 传递优化 P2P 探测端口，NAT 下直连失败属正常现象
        return true;
    }
    if let Ok(std::net::IpAddr::V4(v4)) = host_raw.parse::<std::net::IpAddr>() {
        return v4.is_private() || v4.is_loopback() || v4.is_link_local();
    }
    false
}

fn push_unique_limit(vec: &mut Vec<String>, val: String, limit: usize) {
    if vec.len() < limit && !vec.iter().any(|x| x == &val) {
        vec.push(val);
    }
}

fn format_startup_error_detail(raw_err: &str) -> (String, String, Option<String>, Option<String>) {
    let lower = raw_err.to_ascii_lowercase();
    if lower.contains("proxy [") && lower.contains("not found") {
        return (
            "规则或策略组引用了当前订阅中不存在的节点".to_string(),
            format!(
                "切换订阅或合并配置后，仍有分流规则指向旧节点（原始错误：{}）。",
                raw_err
            ),
            Some("goto_rules".to_string()),
            Some("去「规则」清理无效策略".to_string()),
        );
    }
    if lower.contains("address already in use") || lower.contains("only one usage of each socket address") {
        return (
            "本地代理端口或控制端口被其他程序占用".to_string(),
            format!("端口冲突导致内核退出（原始错误：{}）。", raw_err),
            Some("goto_logs".to_string()),
            Some("查看日志确认端口".to_string()),
        );
    }
    (
        "Weige Core 内核未能正常启动或已异常退出".to_string(),
        format!("内核启动失败或被意外中止（{}）。", raw_err),
        Some("start_core".to_string()),
        Some("重新启动内核".to_string()),
    )
}

#[derive(Debug, Clone, Default)]
pub struct ProxyGroupHealth {
    pub current_node_name: Option<String>,
    pub current_delay_ms: Option<u64>,
    pub tested_count: usize,
    pub ok_count: usize,
    pub timeout_count: usize,
    pub sample_timeout_nodes: Vec<String>,
}

pub fn summarize_proxies_health(proxies_resp: &Value, cfg: &AppConfig) -> Option<ProxyGroupHealth> {
    let proxies_map = proxies_resp.get("proxies")?.as_object()?;
    if proxies_map.is_empty() {
        return None;
    }

    let latest_delay = |name: &str| -> Option<u64> {
        let hist = proxies_map.get(name)?.get("history")?.as_array()?;
        hist.last()?.get("delay")?.as_u64()
    };

    let resolve_leaf = |start: &str| -> (String, Option<u64>) {
        let mut cur = start.to_string();
        for _ in 0..4 {
            if let Some(d) = latest_delay(&cur) {
                return (cur, Some(d));
            }
            if let Some(next) = proxies_map
                .get(&cur)
                .and_then(|v| v.get("now"))
                .and_then(|v| v.as_str())
            {
                if next == cur {
                    break;
                }
                cur = next.to_string();
            } else {
                break;
            }
        }
        let d = latest_delay(&cur);
        (cur, d)
    };

    let primary_group_key = if cfg.mode == "global" {
        "GLOBAL".to_string()
    } else if proxies_map.contains_key("Weige AI 专线") {
        "Weige AI 专线".to_string()
    } else if proxies_map.contains_key("Weige AI 自动优选") {
        "Weige AI 自动优选".to_string()
    } else {
        proxies_map
            .iter()
            .find(|(name, v)| {
                *name != "GLOBAL"
                    && v.get("type")
                        .and_then(|t| t.as_str())
                        .is_some_and(|t| t == "Selector" || t == "URLTest")
                    && v.get("all").and_then(|a| a.as_array()).is_some_and(|a| !a.is_empty())
            })
            .map(|(k, _)| k.clone())
            .unwrap_or_default()
    };

    let (current_node_name, current_delay_ms) = if let Some(ref custom_ai) = cfg.ai_node {
        if !custom_ai.trim().is_empty() && proxies_map.contains_key(custom_ai) {
            let (leaf, d) = resolve_leaf(custom_ai);
            (Some(leaf), d)
        } else if !primary_group_key.is_empty() {
            let (leaf, d) = resolve_leaf(&primary_group_key);
            (Some(leaf), d)
        } else {
            (None, None)
        }
    } else if !primary_group_key.is_empty() {
        let (leaf, d) = resolve_leaf(&primary_group_key);
        (Some(leaf), d)
    } else {
        (None, None)
    };

    // 优先检查「Weige AI 自动优选」或主组里的叶子节点延迟分布
    let candidate_list: Vec<String> = if let Some(auto_all) = proxies_map
        .get("Weige AI 自动优选")
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
    {
        auto_all
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    } else if let Some(grp_all) = (!primary_group_key.is_empty())
        .then(|| proxies_map.get(&primary_group_key))
        .flatten()
        .and_then(|v| v.get("all"))
        .and_then(|v| v.as_array())
    {
        grp_all
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect()
    } else {
        Vec::new()
    };

    let mut tested_count = 0usize;
    let mut ok_count = 0usize;
    let mut timeout_count = 0usize;
    let mut sample_timeout_nodes: Vec<String> = Vec::new();

    for name in candidate_list {
        if matches!(name.as_str(), "DIRECT" | "REJECT" | "Weige AI 自动优选") {
            continue;
        }
        let Some(info) = proxies_map.get(&name) else {
            continue;
        };
        let ptype = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(ptype, "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay" | "Direct" | "Reject") {
            continue;
        }
        if let Some(d) = latest_delay(&name) {
            tested_count += 1;
            if d > 0 {
                ok_count += 1;
            } else {
                timeout_count += 1;
                push_unique_limit(&mut sample_timeout_nodes, name, 4);
            }
        }
    }

    Some(ProxyGroupHealth {
        current_node_name,
        current_delay_ms,
        tested_count,
        ok_count,
        timeout_count,
        sample_timeout_nodes,
    })
}

pub fn analyze_troubleshoot_signals(
    cfg: &AppConfig,
    status: &RuntimeStatus,
    conflicts: &[String],
    has_active_profile: bool,
    logs: &[CoreLogLine],
    proxy_health: Option<&ProxyGroupHealth>,
) -> TroubleshootReport {
    let is_android = status.platform == "android";
    let is_windows = status.platform == "windows";
    let is_macos = status.platform == "macos";
    let mut issues: Vec<TroubleshootIssue> = Vec::new();

    // 1) 状态与环境硬性阻断
    if !has_active_profile {
        issues.push(TroubleshootIssue {
            id: "no_active_profile".to_string(),
            severity: "error".to_string(),
            title: "尚未激活任何可用订阅配置".to_string(),
            cause: "当前未选择订阅或所有订阅已被删除，内核没有可用的节点列表。".to_string(),
            suggestion: "请前往「订阅」页导入并点击激活一个可用的订阅或分享链接。".to_string(),
            evidence: Vec::new(),
            action_id: Some("goto_profiles".to_string()),
            action_label: Some("去「订阅」添加/切换".to_string()),
        });
    }

    if !status.core_running {
        if let Some(ref err) = status.last_error {
            let (title, cause, act_id, act_label) = format_startup_error_detail(err);
            issues.push(TroubleshootIssue {
                id: "core_error".to_string(),
                severity: "error".to_string(),
                title,
                cause,
                suggestion: "请先排除端口冲突或无效规则后重试启动；若日志仍报错，可将对应错误提示发给我。".to_string(),
                evidence: vec![err.clone()],
                action_id: act_id,
                action_label: act_label,
            });
        } else {
            issues.push(TroubleshootIssue {
                id: "core_stopped".to_string(),
                severity: "error".to_string(),
                title: "Weige Core 内核当前处于停止状态".to_string(),
                cause: "代理核心进程未运行，所有代理和 AI 专线分流均不会工作。".to_string(),
                suggestion: "请点击「启动内核」重新拉起代理核心。".to_string(),
                evidence: Vec::new(),
                action_id: Some("start_core".to_string()),
                action_label: Some("立即启动内核".to_string()),
            });
        }
    } else if let Some(ref err) = status.last_error {
        let (title, cause, _, _) = format_startup_error_detail(err);
        issues.push(TroubleshootIssue {
            id: "core_last_error".to_string(),
            severity: "warn".to_string(),
            title,
            cause,
            suggestion: "建议前往「日志」或「规则」核对配置后重启内核。".to_string(),
            evidence: vec![err.clone()],
            action_id: Some("goto_logs".to_string()),
            action_label: Some("查看内核日志".to_string()),
        });
    }

    if cfg.mode == "direct" {
        issues.push(TroubleshootIssue {
            id: "direct_mode".to_string(),
            severity: "error".to_string(),
            title: "当前处于「直连」模式，所有海外流量未走代理".to_string(),
            cause: "在直连模式下，Weige Core 会把所有访问都直接走本地宽带，海外网页与 AI 工具必然超时。".to_string(),
            suggestion: "建议切换回「规则」模式（国内直连、海外与 AI 自动走代理）。".to_string(),
            evidence: Vec::new(),
            action_id: Some("switch_rule_mode".to_string()),
            action_label: Some("一键切回规则模式".to_string()),
        });
    }

    if status.core_running && !status.system_proxy && !status.tun_effective && !status.vpn_active {
        issues.push(TroubleshootIssue {
            id: "no_traffic_takeover".to_string(),
            severity: "error".to_string(),
            title: "系统代理与虚拟网卡均未接管流量".to_string(),
            cause: "内核虽然在运行，但系统 HTTP 代理与 TUN 虚拟网卡/VPN 均处于关闭或未生效状态，软件发出的请求没有进入 Weige Verge。".to_string(),
            suggestion: if is_windows && !status.is_admin {
                "浏览器可先开启「系统代理」，或点击以管理员权限重启并开启 TUN 虚拟网卡。".to_string()
            } else if is_macos && !status.is_admin {
                "浏览器可先开启「系统代理」，或点击「授权并开启 TUN」输入开机密码授权内核。".to_string()
            } else {
                "请至少开启「系统代理」或「TUN 虚拟网卡」之一。".to_string()
            },
            evidence: Vec::new(),
            action_id: Some(if !is_android { "enable_system_proxy" } else { "goto_logs" }.to_string()),
            action_label: Some(if !is_android { "开启系统代理" } else { "查看日志" }.to_string()),
        });
    }

    if (is_windows || is_macos) && cfg.tun_mode && status.core_running && !status.is_admin {
        issues.push(TroubleshootIssue {
            id: "tun_need_admin".to_string(),
            severity: "warn".to_string(),
            title: "缺少管理员授权，TUN 虚拟网卡未生效".to_string(),
            cause: "普通权限下浏览器可走系统代理，但 Antigravity、Claude Code、终端 CLI 等直连 UDP/gRPC 程序不会走系统代理，可能提示无法联网或超时。".to_string(),
            suggestion: if is_macos {
                "点击「授权并开启 TUN」输入开机密码一次，即可接管所有命令行和桌面应用流量。".to_string()
            } else {
                "点击「以管理员重启并开启 TUN」即可接管所有命令行和桌面应用流量。".to_string()
            },
            evidence: Vec::new(),
            action_id: Some("restart_admin_tun".to_string()),
            action_label: Some(if is_macos {
                "授权并开启 TUN"
            } else {
                "以管理员重启并开启 TUN"
            }.to_string()),
        });
    }

    if !conflicts.is_empty() {
        issues.push(TroubleshootIssue {
            id: "proxy_conflict".to_string(),
            severity: "warn".to_string(),
            title: format!("检测到其他代理客户端正在运行（{}）", conflicts.join("、")),
            cause: "多个代理软件同时启用会抢占系统代理、本地端口和虚拟网卡路由，造成随机断网或分流失效。".to_string(),
            suggestion: "请先彻底退出其他代理软件后，点击首页「刷新状态」。".to_string(),
            evidence: conflicts.to_vec(),
            action_id: None,
            action_label: None,
        });
    }

    if cfg.mode == "global" && cfg.ai_route_enabled {
        issues.push(TroubleshootIssue {
            id: "global_skips_ai_route".to_string(),
            severity: "warn".to_string(),
            title: "当前「全局」模式会跳过 AI 专线分流规则".to_string(),
            cause: "全局模式下所有流量强制走主出口（包括国内应用和 AI 工具）；若当前主节点为香港或国内节点，Claude / Gemini / Antigravity 会因地区受限失败，且微信等国内软件也可能变慢。".to_string(),
            suggestion: "建议仅在临时排查直连 App 问题时使用全局，日常切回「规则」模式。".to_string(),
            evidence: Vec::new(),
            action_id: Some("switch_rule_mode".to_string()),
            action_label: Some("一键切回规则模式".to_string()),
        });
    }

    if is_android && status.private_dns_active {
        issues.push(TroubleshootIssue {
            id: "android_private_dns".to_string(),
            severity: "warn".to_string(),
            title: "Android 系统私人 DNS 可能旁路代理".to_string(),
            cause: format!(
                "检测到手机系统开启了私人 DNS（{}），DoT 853 端口可能绕过 VPN 导致海外网站解析失败或超时。",
                status.private_dns_server.as_deref().unwrap_or("自动")
            ),
            suggestion: "请在手机「系统设置 -> 网络和互联网 -> 私人 DNS」中改为关闭后重试。".to_string(),
            evidence: Vec::new(),
            action_id: None,
            action_label: None,
        });
    }

    // 2) 从最近一次内核启动边界起扫描日志
    let start_idx = logs
        .iter()
        .rposition(|l| l.message.contains("Weige Core 已启动"))
        .map(|i| {
            if status.core_running {
                i.saturating_add(1)
            } else {
                i.min(logs.len().saturating_sub(40))
            }
        })
        .unwrap_or_else(|| logs.len().saturating_sub(180));
    let recent_logs = if start_idx < logs.len() {
        &logs[start_idx..]
    } else {
        &[]
    };
    let tail_start = recent_logs.len().saturating_sub(250);
    let scope_logs = &recent_logs[tail_start..];

    let mut entry_block_addrs: Vec<String> = Vec::new();
    let mut entry_block_proxies: Vec<String> = Vec::new();
    let mut entry_block_evidence: Vec<String> = Vec::new();
    let mut entry_block_count: usize = 0;

    let mut proxy_fail_proxies: Vec<String> = Vec::new();
    let mut proxy_fail_targets: Vec<String> = Vec::new();
    let mut proxy_fail_evidence: Vec<String> = Vec::new();
    let mut proxy_fail_count: usize = 0;

    let mut direct_timeout_targets: Vec<String> = Vec::new();
    let mut direct_timeout_evidence: Vec<String> = Vec::new();
    let mut direct_timeout_count: usize = 0;

    let mut dns_fail_hosts: Vec<String> = Vec::new();
    let mut dns_fail_evidence: Vec<String> = Vec::new();
    let mut ipv6_dns_fail_count: usize = 0;
    let mut regular_dns_fail_count: usize = 0;

    let mut shut_down_count: usize = 0;

    for line in scope_logs {
        let msg = line.message.as_str();
        if msg.contains("Mihono shutting down") || msg.contains("检测到 Weige Core 意外终止") {
            shut_down_count += 1;
        }

        if msg.contains("dns resolve failed")
            || msg.contains("couldn't find ip")
            || msg.contains("no such host")
            || msg.contains("server misbehaving")
        {
            let is_ipv6_probe = msg.contains("ipv6.");
            let is_stun_probe = msg.contains(":3478") && msg.contains("stun.");
            if is_ipv6_probe {
                ipv6_dns_fail_count += 1;
            } else if !is_stun_probe {
                regular_dns_fail_count += 1;
                if let Some(d) = parse_dial_log(msg) {
                    push_unique_limit(&mut dns_fail_hosts, d.dest.to_string(), 4);
                }
                push_unique_limit(&mut dns_fail_evidence, msg.to_string(), 3);
            }
            continue;
        }

        if let Some(d) = parse_dial_log(msg) {
            if d.err.is_empty() {
                continue;
            }
            let err_lower = d.err.to_ascii_lowercase();
            let is_timeout_or_fail = err_lower.contains("i/o timeout")
                || err_lower.contains("context deadline exceeded")
                || err_lower.contains("connection reset")
                || err_lower.contains("connection refused")
                || err_lower.contains("eof")
                || err_lower.contains("handshake")
                || err_lower.contains("tls:")
                || err_lower.contains("rejected")
                || err_lower.contains("failed to create session");

            if !is_timeout_or_fail {
                continue;
            }

            if d.proxy == "DIRECT" {
                if is_local_or_p2p_dest(d.dest) {
                    continue;
                }
                direct_timeout_count += 1;
                let tag = match d.proc_name {
                    Some(p) => format!("{} -> {}", p, d.dest),
                    None => d.dest.to_string(),
                };
                push_unique_limit(&mut direct_timeout_targets, tag, 4);
                push_unique_limit(&mut direct_timeout_evidence, msg.to_string(), 3);
            } else if let Some((_ip, addr)) = extract_external_dial_tcp_ip_port(d.err) {
                entry_block_count += 1;
                push_unique_limit(&mut entry_block_addrs, addr, 4);
                push_unique_limit(&mut entry_block_proxies, d.proxy.to_string(), 3);
                push_unique_limit(&mut entry_block_evidence, msg.to_string(), 3);
            } else {
                proxy_fail_count += 1;
                push_unique_limit(&mut proxy_fail_proxies, d.proxy.to_string(), 3);
                let tag = match d.proc_name {
                    Some(p) => format!("{} -> {}", p, d.dest),
                    None => d.dest.to_string(),
                };
                push_unique_limit(&mut proxy_fail_targets, tag, 4);
                push_unique_limit(&mut proxy_fail_evidence, msg.to_string(), 3);
            }
        } else if let Some((_ip, addr)) = extract_external_dial_tcp_ip_port(msg) {
            entry_block_count += 1;
            push_unique_limit(&mut entry_block_addrs, addr, 4);
            push_unique_limit(&mut entry_block_proxies, "节点测速/探测".to_string(), 3);
            push_unique_limit(&mut entry_block_evidence, msg.to_string(), 3);
        } else {
            let lvl = line.level.to_ascii_lowercase();
            let lower = msg.to_ascii_lowercase();
            if (lvl == "warning" || lvl == "error")
                && !lower.contains("provider.health-check.url")
                && !lower.contains("failed to get the second response")
                && !msg.contains("generate_204")
                && !msg.contains(":7680")
                && (lower.contains("i/o timeout")
                    || lower.contains("context deadline exceeded")
                    || lower.contains("connection refused")
                    || lower.contains("connection reset")
                    || lower.contains("handshake"))
            {
                proxy_fail_count += 1;
                push_unique_limit(&mut proxy_fail_proxies, "内核连接".to_string(), 3);
                push_unique_limit(&mut proxy_fail_evidence, msg.to_string(), 3);
            }
        }
    }

    if let Some(ph) = proxy_health {
        if ph.tested_count >= 1 && ph.ok_count == 0 {
            let sample_txt = if ph.sample_timeout_nodes.is_empty() {
                String::new()
            } else {
                format!("（例如：{}）", ph.sample_timeout_nodes.join("、"))
            };
            issues.push(TroubleshootIssue {
                id: "all_nodes_timeout".to_string(),
                severity: "error".to_string(),
                title: format!(
                    "当前订阅已测节点全部超时（{}/{} 不可用）",
                    ph.timeout_count, ph.tested_count
                ),
                cause: format!(
                    "对当前订阅节点{}测速全部超时无响应，说明节点入口服务器在当前宽带下无法连通（如运营商阻断/丢包、机场入口故障或配置过期）。",
                    sample_txt
                ),
                suggestion: if !cfg.overseas_proxy_dns {
                    "若尚未开启「节点防污染加密 DNS」，请先开启重试；否则建议到「订阅」页切换其他可用机场，或连接手机热点对照验证。".to_string()
                } else {
                    "建议到「订阅」页切换其他可用机场（或更新订阅），也可切手机热点对照是否被当前宽带阻断。".to_string()
                },
                evidence: ph.sample_timeout_nodes.clone(),
                action_id: Some(if !cfg.overseas_proxy_dns {
                    "enable_overseas_dns".to_string()
                } else {
                    "goto_profiles".to_string()
                }),
                action_label: Some(if !cfg.overseas_proxy_dns {
                    "开启防污染 DNS".to_string()
                } else {
                    "去「订阅」切换机场".to_string()
                }),
            });
        } else if ph.current_delay_ms == Some(0) {
            let cur_name = ph.current_node_name.as_deref().unwrap_or("当前节点");
            issues.push(TroubleshootIssue {
                id: "current_node_timeout".to_string(),
                severity: "error".to_string(),
                title: format!("当前选中出口节点「{}」已超时", cur_name),
                cause: if ph.ok_count > 0 {
                    format!(
                        "当前指向的节点测速超时（组内仍有 {} 个绿节点可用），因此访问海外网站与 AI 工具会失败。",
                        ph.ok_count
                    )
                } else {
                    "当前指向的节点测速超时，请点击「测速与网站检测」或去「代理」页选择有效节点。".to_string()
                },
                suggestion: "前往「代理」页切换绿色低延迟节点，或在首页改回「自动优选」。".to_string(),
                evidence: vec![format!("当前节点：{}（延迟：超时）", cur_name)],
                action_id: Some("goto_proxies".to_string()),
                action_label: Some("去「代理」换节点".to_string()),
            });
        }
    }

    if entry_block_count >= 1 {
        issues.push(TroubleshootIssue {
            id: "isp_entry_blocked".to_string(),
            severity: "error".to_string(),
            title: "机场节点入口服务器连接超时（宽带阻断或入口失联）".to_string(),
            cause: format!(
                "近 {} 次向节点入口 IP 发起底层 TCP 握手均超时无响应（入口：{}，策略：{}）。这通常是当前宽带运营商拦截了该批入口 IP，或该机场入口服务器自身宕机，并非本地分流规则错误。",
                entry_block_count,
                entry_block_addrs.join("、"),
                entry_block_proxies.join("、")
            ),
            suggestion: "建议前往「订阅」页切换其他可用机场；也可连手机热点对比验证，或等另有一条可用宽带的 A 机配好后做跳板中转。".to_string(),
            evidence: entry_block_evidence,
            action_id: Some("goto_profiles".to_string()),
            action_label: Some("去「订阅」切换其他机场".to_string()),
        });
    }

    if proxy_fail_count >= 2 {
        let target_note = if proxy_fail_targets.is_empty() {
            String::new()
        } else {
            format!("（涉及：{}）", proxy_fail_targets.join("、"))
        };
        issues.push(TroubleshootIssue {
            id: "proxy_node_timeout".to_string(),
            severity: if proxy_fail_count >= 4 {
                "error".to_string()
            } else {
                "warn".to_string()
            },
            title: "当前所选代理节点响应超时或连接断开".to_string(),
            cause: format!(
                "经由代理策略（{}）的近期连接连续失败 {} 次{}，说明当前选中的节点延迟过高、已失效或 TLS 握手被干扰。",
                proxy_fail_proxies.join("、"),
                proxy_fail_count,
                target_note
            ),
            suggestion: "请点击首页「测速与网站检测」，或到「代理」页改选绿色低延迟节点 / 开启「自动优选」。".to_string(),
            evidence: proxy_fail_evidence,
            action_id: Some("goto_proxies".to_string()),
            action_label: Some("去「代理」切换节点".to_string()),
        });
    }

    if dns_fail_hosts.len() >= 2 || (dns_fail_hosts.is_empty() && regular_dns_fail_count >= 2) {
        issues.push(TroubleshootIssue {
            id: "dns_resolve_failed".to_string(),
            severity: "error".to_string(),
            title: "域名 DNS 解析失败（本地 DNS 污染或无响应）".to_string(),
            cause: format!(
                "近期发生 {} 次域名解析失败（如：{}），域名无法解析为 IP 地址。",
                regular_dns_fail_count,
                if dns_fail_hosts.is_empty() {
                    "请查看日志明细".to_string()
                } else {
                    dns_fail_hosts.join("、")
                }
            ),
            suggestion: if !cfg.overseas_proxy_dns {
                "建议立即开启「节点防污染加密 DNS（DoH / DoT）」，避免运营商明文 DNS 污染或丢包。".to_string()
            } else {
                "请检查当前网络是否断线，或前往「日志」查看具体解析失败的域名。".to_string()
            },
            evidence: dns_fail_evidence,
            action_id: if !cfg.overseas_proxy_dns {
                Some("enable_overseas_dns".to_string())
            } else {
                Some("goto_logs".to_string())
            },
            action_label: Some(
                if !cfg.overseas_proxy_dns {
                    "开启防污染 DNS"
                } else {
                    "查看日志详情"
                }
                .to_string(),
            ),
        });
    } else if ipv6_dns_fail_count >= 2 && is_windows {
        issues.push(TroubleshootIssue {
            id: "ipv6_probe_failed".to_string(),
            severity: "warn".to_string(),
            title: "检测到 IPv6 探测失败，可能拖慢浏览器或客户端连接".to_string(),
            cause: format!(
                "系统物理网卡仍开启 IPv6，但当前网络无可用 IPv6 出口（近期触发 {} 次 ipv6 解析失败），软件会反复等待 IPv6 超时再回退 IPv4。",
                ipv6_dns_fail_count
            ),
            suggestion: "建议前往「预检」页点击「临时关闭物理网卡 IPv6」，或开启「一键纯净模式」。".to_string(),
            evidence: Vec::new(),
            action_id: Some("goto_diagnostics".to_string()),
            action_label: Some("去「预检」关闭 IPv6".to_string()),
        });
    }

    if direct_timeout_count >= 2 {
        issues.push(TroubleshootIssue {
            id: "direct_timeout".to_string(),
            severity: "warn".to_string(),
            title: "部分「直连（DIRECT）」软件或域名访问超时".to_string(),
            cause: format!(
                "以下请求按当前规则直接走本地宽带（不经过代理）但连接超时（共 {} 次：{}）。如果对应软件实际需要海外链路（或像微信曾缓存到海外地区节点），直连就会一直转圈。",
                direct_timeout_count,
                direct_timeout_targets.join("、")
            ),
            suggestion: "如果是你正在用的软件打不开，可先切「全局」模式验证是否走代理就正常；若是某网站/进程被误判直连，可去「规则」页添加走代理规则。".to_string(),
            evidence: direct_timeout_evidence,
            action_id: Some("goto_rules".to_string()),
            action_label: Some("去「规则」查看调整".to_string()),
        });
    }

    if shut_down_count >= 3 {
        issues.push(TroubleshootIssue {
            id: "core_flap".to_string(),
            severity: "warn".to_string(),
            title: "近期网卡或 Wi-Fi 频繁切换导致内核多次重载".to_string(),
            cause: format!(
                "检测到近期已触发 {} 次内核关闭/重连（常见于 Wi-Fi 信号波动或物理网卡切换导致 TUN 监听重置）。",
                shut_down_count
            ),
            suggestion: "建议检查电脑 Wi-Fi/网线连接是否稳定，并确认未同时开启其他 VPN / 代理软件。".to_string(),
            evidence: Vec::new(),
            action_id: Some("goto_logs".to_string()),
            action_label: Some("查看重连日志".to_string()),
        });
    }

    let has_error = issues.iter().any(|i| i.severity == "error");
    let has_warn = issues.iter().any(|i| i.severity == "warn");
    let overall_level = if has_error {
        "error".to_string()
    } else if has_warn {
        "warn".to_string()
    } else {
        "ok".to_string()
    };

    let summary = if issues.is_empty() {
        format!(
            "运行状态正常：核心已接管流量，近 {} 条日志未发现节点阻断或批量超时",
            scope_logs.len()
        )
    } else {
        format!(
            "发现 {} 项可能导致断网或卡顿的原因（首要：{}）",
            issues.len(),
            issues[0].title
        )
    };

    TroubleshootReport {
        overall_level,
        summary,
        issues,
        analyzed_log_lines: scope_logs.len(),
        generated_at: now_unix(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_custom_check_url_ssrf_fail_closed() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        assert!(rt.block_on(super::validate_custom_check_url("http://127.0.0.1:8080/")).is_err());
        assert!(rt.block_on(super::validate_custom_check_url("http://169.254.169.254/latest/meta-data/")).is_err());
        assert!(rt.block_on(super::validate_custom_check_url("file:///etc/passwd")).is_err());
        assert!(rt.block_on(super::validate_custom_check_url("https://nonexistent.invalid/probe")).is_err());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_windows_region_and_tz_mapping() {
        use super::win_env::{country_code_to_geo_id, map_iana_to_windows_tz};
        assert_eq!(country_code_to_geo_id("us").map(|x| x.0), Some(244));
        assert_eq!(country_code_to_geo_id("JP").map(|x| x.0), Some(122));
        assert_eq!(country_code_to_geo_id("sg").map(|x| x.0), Some(215));
        assert_eq!(country_code_to_geo_id("TW").map(|x| x.0), Some(237));
        assert_eq!(map_iana_to_windows_tz("America/Los_Angeles"), "Pacific Standard Time");
        assert_eq!(map_iana_to_windows_tz("Asia/Tokyo"), "Tokyo Standard Time");
        assert_eq!(map_iana_to_windows_tz("America/Sao_Paulo"), "E. South America Standard Time");
    }

    #[test]
    fn test_analyze_troubleshoot_signals_detects_isp_block_and_direct_timeout_filters_p2p() {
        use super::analyze_troubleshoot_signals;
        use crate::models::{AppConfig, CoreLogLine, RuntimeStatus};

        let cfg = AppConfig {
            mode: "rule".to_string(),
            tun_mode: true,
            ..Default::default()
        };

        let status = RuntimeStatus {
            core_running: true,
            app_version: crate::models::APP_VERSION.to_string(),
            core_version: "test".to_string(),
            system_proxy: true,
            tun_mode: true,
            vpn_active: false,
            platform: "windows".to_string(),
            external_controller: "127.0.0.1:9097".to_string(),
            config_dir: String::new(),
            last_error: None,
            is_admin: true,
            tun_effective: true,
            private_dns_active: false,
            private_dns_server: None,
        };

        let logs = vec![
            // 旧运行周期的超时应当被本次启动分隔符忽略
            CoreLogLine {
                timestamp: "10:00:00".to_string(),
                level: "warning".to_string(),
                message: "[TCP] dial 老节点 --> x.com:443 error: context deadline exceeded".to_string(),
            },
            CoreLogLine {
                timestamp: "11:00:00".to_string(),
                level: "info".to_string(),
                message: "Weige Core 已启动，混合端口 7897，控制接口 127.0.0.1:9097".to_string(),
            },
            // 无害的 P2P 7680 应被忽略，不误报 DIRECT 超时
            CoreLogLine {
                timestamp: "11:05:00".to_string(),
                level: "warning".to_string(),
                message: "[TCP] dial DIRECT (match Match/) 198.18.0.1:60000(svchost.exe) --> 192.167.8.14:7680 error: i/o timeout".to_string(),
            },
            // 真正的入口 IP 被宽带阻断
            CoreLogLine {
                timestamp: "11:06:21".to_string(),
                level: "warning".to_string(),
                message: "[TCP] dial Weige AI 专线 (match ProcessName/language_server.exe) 198.18.0.1:62937(language_server.exe) --> jetski-webchannel.googleapis.com:443 error: failed to create session: dial tcp 212.87.192.6:29401: i/o timeout".to_string(),
            },
            // 真实直连超时（绝不可误归因到机场入口阻断）
            CoreLogLine {
                timestamp: "11:06:25".to_string(),
                level: "warning".to_string(),
                message: "[TCP] dial DIRECT (match ProcessName/Feishu.exe) 127.0.0.1:59653(Feishu.exe) --> status.rapidssl.com:80 error: dial tcp 23.11.38.161:80: i/o timeout".to_string(),
            },
            CoreLogLine {
                timestamp: "11:06:26".to_string(),
                level: "warning".to_string(),
                message: "[TCP] dial DIRECT (match ProcessName/wpscloudsvr.exe) 198.18.0.1:58822(wpscloudsvr.exe) --> ap.wps.com:443 error: dial tcp 190.92.199.178:443: i/o timeout".to_string(),
            },
        ];

        let report = analyze_troubleshoot_signals(&cfg, &status, &[], true, &logs, None);
        assert_eq!(report.overall_level, "error");
        let isp_issue = report.issues.iter().find(|i| i.id == "isp_entry_blocked").unwrap();
        assert!(isp_issue.cause.contains("212.87.192.6:29401"));
        assert!(!isp_issue.cause.contains("23.11.38.161"));
        assert!(!isp_issue.cause.contains("190.92.199.178"));
        assert!(report.issues.iter().any(|i| i.id == "direct_timeout"));
        assert!(!report.issues.iter().any(|i| i.id == "proxy_node_timeout"));
        assert_eq!(report.analyzed_log_lines, 4);

        let all_timeout_health = super::ProxyGroupHealth {
            current_node_name: Some("US | 美国 01".to_string()),
            current_delay_ms: Some(0),
            tested_count: 3,
            ok_count: 0,
            timeout_count: 3,
            sample_timeout_nodes: vec!["US | 美国 01".to_string(), "US | 美国 02".to_string()],
        };
        let empty_log_report =
            analyze_troubleshoot_signals(&cfg, &status, &[], true, &[], Some(&all_timeout_health));
        assert_eq!(empty_log_report.overall_level, "error");
        assert!(empty_log_report.issues.iter().any(|i| i.id == "all_nodes_timeout"));

        let benign_logs = vec![
            CoreLogLine {
                timestamp: "15:10:00".to_string(),
                level: "info".to_string(),
                message: "Weige Core 已启动，混合端口 7897，控制接口 127.0.0.1:9097".to_string(),
            },
            CoreLogLine {
                timestamp: "15:11:00".to_string(),
                level: "warning".to_string(),
                message: "🇺🇸 直连-V350-美国 failed to get the second response from http://www.gstatic.com/generate_204: context deadline exceeded".to_string(),
            },
            CoreLogLine {
                timestamp: "15:11:01".to_string(),
                level: "warning".to_string(),
                message: "🇺🇸 直连-V374-美国 failed to get the second response from http://www.gstatic.com/generate_204: context deadline exceeded".to_string(),
            },
            CoreLogLine {
                timestamp: "15:11:05".to_string(),
                level: "warning".to_string(),
                message: "[UDP] dial Weige 节点选择 (match Match/) 198.18.0.1:59062(BaiduNetdiskUnite.exe) --> stun.services.mozilla1.com:3478 error: can't resolve ip: couldn't find ip".to_string(),
            },
        ];
        let clean_report = analyze_troubleshoot_signals(&cfg, &status, &[], true, &benign_logs, None);
        assert_eq!(clean_report.overall_level, "ok");
        assert!(clean_report.issues.is_empty());
    }
}
