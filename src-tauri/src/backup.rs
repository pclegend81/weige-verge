use crate::models::{
    AppConfig, CustomRuleItem, ProfileItem, ProxyChainItem, WebDavBackupEntry, WebDavConfig,
};
use crate::profile;
use chrono::Local;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::Duration;

const WEBDAV_SUBDIR: &str = "weige-verge";
const MAX_BACKUP_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WeigeBackupBundle {
    pub version: u32,
    pub created_at: i64,
    pub app_name: String,
    pub config: AppConfig,
    pub profiles: Vec<ProfileItem>,
    pub chains: Vec<ProxyChainItem>,
    pub custom_rules: Vec<CustomRuleItem>,
    pub global_merge_yaml: String,
    pub profile_files: BTreeMap<String, String>,
}

impl Default for WeigeBackupBundle {
    fn default() -> Self {
        Self {
            version: 1,
            created_at: 0,
            app_name: "Weige Verge".to_string(),
            config: AppConfig::default(),
            profiles: Vec::new(),
            chains: Vec::new(),
            custom_rules: Vec::new(),
            global_merge_yaml: String::new(),
            profile_files: BTreeMap::new(),
        }
    }
}

pub fn validate_webdav_url(raw_url: &str) -> Result<url::Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("请先填写 WebDAV 服务器地址".to_string());
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("WebDAV URL 格式无效: {}", e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err("WebDAV URL 仅支持 http:// 或 https:// 协议".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("请勿在 WebDAV URL 中直接拼接账号密码，请填入下方独立输入框".to_string());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "WebDAV URL 缺少主机名".to_string())?;
    let lower_host = host.to_ascii_lowercase();
    if lower_host == "169.254.169.254"
        || lower_host == "metadata.google.internal"
        || lower_host == "100.100.100.200"
    {
        return Err("安全策略已拒绝访问云平台元数据地址".to_string());
    }
    if let Ok(std::net::IpAddr::V4(v4)) = host.parse::<std::net::IpAddr>() {
        if v4.is_link_local() || v4.is_unspecified() {
            return Err("WebDAV URL 不允许指向链路本地或未指定地址".to_string());
        }
    }
    Ok(parsed)
}

fn webdav_base_folder_url(base: &url::Url) -> String {
    let mut s = base.as_str().trim_end_matches('/').to_string();
    if !s.ends_with(&format!("/{}", WEBDAV_SUBDIR)) {
        s.push('/');
        s.push_str(WEBDAV_SUBDIR);
    }
    s
}

fn build_webdav_client(proxy_port: Option<u16>) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .redirect(reqwest::redirect::Policy::none());
    if let Some(port) = proxy_port {
        let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{}", port))
            .map_err(|e| format!("构建本地代理失败: {}", e))?;
        builder = builder.proxy(proxy);
    } else {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|e| format!("初始化 WebDAV HTTP 客户端失败: {}", e))
}

fn attach_basic_auth(
    req: reqwest::RequestBuilder,
    webdav: &WebDavConfig,
) -> reqwest::RequestBuilder {
    let user = webdav.username.trim();
    if !user.is_empty() || !webdav.password.is_empty() {
        req.basic_auth(user, Some(webdav.password.as_str()))
    } else {
        req
    }
}

fn map_webdav_status_error(status: reqwest::StatusCode, action: &str) -> String {
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        format!("{}失败 ({})：WebDAV 用户名或应用密码错误 / 无写入权限", action, status.as_u16())
    } else {
        format!("{}失败，服务器返回 HTTP {}", action, status.as_u16())
    }
}

pub fn export_backup_json(data_dir: &Path, cfg: &AppConfig) -> Result<String, String> {
    let mut clean_cfg = cfg.clone();
    // 导出备份包绝不携带本机控制 API 密钥与 WebDAV 密码明文，防止云端泄露
    clean_cfg.secret.clear();
    clean_cfg.webdav.password.clear();
    clean_cfg.router.enabled = false;

    let profiles = profile::load_profiles(data_dir);
    let chains = profile::load_chains(data_dir);
    let custom_rules = profile::load_custom_rules(data_dir);
    let global_merge_yaml = profile::load_global_merge_yaml(data_dir);

    let mut profile_files = BTreeMap::new();
    for item in &profiles {
        if let Ok(p) = profile::safe_profile_path(data_dir, &item.file) {
            if let Ok(content) = fs::read_to_string(&p) {
                profile_files.insert(item.file.clone(), content);
            }
        }
    }

    let bundle = WeigeBackupBundle {
        version: 1,
        created_at: profile::now_unix(),
        app_name: "Weige Verge".to_string(),
        config: clean_cfg,
        profiles,
        chains,
        custom_rules,
        global_merge_yaml,
        profile_files,
    };
    serde_json::to_string_pretty(&bundle).map_err(|e| format!("序列化备份包失败: {}", e))
}

pub fn apply_backup_json(
    data_dir: &Path,
    current_cfg: &AppConfig,
    json_str: &str,
) -> Result<AppConfig, String> {
    if json_str.len() > MAX_BACKUP_BYTES {
        return Err("备份文件超过 32 MiB 限制".to_string());
    }
    let bundle: WeigeBackupBundle = serde_json::from_str(json_str)
        .map_err(|e| format!("备份包格式无效: {}", e))?;
    if bundle.version == 0 || bundle.version > 5 {
        return Err(format!("不支持的备份版本号: {}", bundle.version));
    }
    if !bundle.global_merge_yaml.trim().is_empty() {
        profile::save_global_merge_yaml(data_dir, &bundle.global_merge_yaml)?;
    }

    fs::create_dir_all(profile::profiles_dir(data_dir))
        .map_err(|e| format!("创建订阅目录失败: {}", e))?;

    // 先校验所有订阅文件相对路径与内容，避免部分写入
    let mut validated_files = Vec::new();
    for item in &bundle.profiles {
        let dest = profile::safe_profile_path(data_dir, &item.file)?;
        if let Some(content) = bundle.profile_files.get(&item.file) {
            validated_files.push((dest, content.clone()));
        }
    }
    for (file_name, content) in &bundle.profile_files {
        let dest = profile::safe_profile_path(data_dir, file_name)?;
        if !validated_files.iter().any(|(d, _)| d == &dest) {
            validated_files.push((dest, content.clone()));
        }
    }

    for (dest, content) in validated_files {
        profile::atomic_write(&dest, &content)
            .map_err(|e| format!("恢复订阅文件 {} 失败: {}", dest.display(), e))?;
    }

    profile::save_profiles(data_dir, &bundle.profiles)?;
    profile::save_chains(data_dir, &bundle.chains)?;
    profile::save_custom_rules(data_dir, &bundle.custom_rules)?;
    if bundle.global_merge_yaml.trim().is_empty() {
        let _ = fs::remove_file(profile::global_merge_path(data_dir));
    }

    let mut next_cfg = bundle.config;
    // 保留当前机器的安全控制密钥与 WebDAV 凭据，且恢复时不自动打开软路由或强制提权开关
    next_cfg.secret = current_cfg.secret.clone();
    if next_cfg.webdav.password.trim().is_empty() {
        next_cfg.webdav.password = current_cfg.webdav.password.clone();
    }
    if next_cfg.webdav.url.trim().is_empty() && !current_cfg.webdav.url.trim().is_empty() {
        next_cfg.webdav.url = current_cfg.webdav.url.clone();
        next_cfg.webdav.username = current_cfg.webdav.username.clone();
    }
    next_cfg.router.enabled = false;
    next_cfg.system_proxy = current_cfg.system_proxy;
    next_cfg.tun_mode = current_cfg.tun_mode;

    profile::sanitize_loaded_config(&mut next_cfg);
    profile::save_app_config(data_dir, &next_cfg)?;
    Ok(next_cfg)
}

pub async fn webdav_test(webdav: &WebDavConfig, proxy_port: Option<u16>) -> Result<String, String> {
    let base = validate_webdav_url(&webdav.url)?;
    let client = build_webdav_client(proxy_port)?;
    let propfind = Method::from_bytes(b"PROPFIND")
        .map_err(|e| format!("构造 PROPFIND 方法失败: {}", e))?;
    let resp = attach_basic_auth(client.request(propfind, base.as_str()), webdav)
        .header("Depth", "0")
        .send()
        .await
        .map_err(|e| format!("连接 WebDAV 服务器失败: {}", e))?;
    let status = resp.status();
    if status.is_success() || status.as_u16() == 207 {
        return Ok(format!("WebDAV 连接成功 (HTTP {})", status.as_u16()));
    }
    if status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        let opt = attach_basic_auth(client.request(Method::OPTIONS, base.as_str()), webdav)
            .send()
            .await
            .map_err(|e| format!("连接 WebDAV 服务器失败: {}", e))?;
        if opt.status().is_success() {
            return Ok("WebDAV 服务器可达".to_string());
        }
    }
    Err(map_webdav_status_error(status, "测试 WebDAV"))
}

async fn ensure_webdav_folder(
    client: &reqwest::Client,
    webdav: &WebDavConfig,
    folder_url: &str,
) -> Result<(), String> {
    let mkcol = Method::from_bytes(b"MKCOL")
        .map_err(|e| format!("构造 MKCOL 方法失败: {}", e))?;
    let resp = attach_basic_auth(client.request(mkcol, folder_url), webdav)
        .send()
        .await
        .map_err(|e| format!("创建 WebDAV 备份目录失败: {}", e))?;
    let code = resp.status().as_u16();
    // 201 Created, 405 Method Not Allowed (目录已存在), 301/302 (尾斜杠) 均可视作目录已就绪
    if resp.status().is_success() || code == 405 || code == 301 || code == 302 {
        Ok(())
    } else {
        Err(map_webdav_status_error(resp.status(), "创建 WebDAV 备份目录"))
    }
}

pub async fn webdav_upload_backup(
    data_dir: &Path,
    cfg: &AppConfig,
    webdav: &WebDavConfig,
    proxy_port: Option<u16>,
) -> Result<String, String> {
    let base = validate_webdav_url(&webdav.url)?;
    let client = build_webdav_client(proxy_port)?;
    let folder = webdav_base_folder_url(&base);
    ensure_webdav_folder(&client, webdav, &format!("{}/", folder)).await?;

    let json = export_backup_json(data_dir, cfg)?;
    let file_name = format!(
        "weige-verge-backup-{}.json",
        Local::now().format("%Y%m%d-%H%M%S")
    );
    let target_url = format!("{}/{}", folder, file_name);
    let resp = attach_basic_auth(client.put(&target_url), webdav)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(json)
        .send()
        .await
        .map_err(|e| format!("上传 WebDAV 备份失败: {}", e))?;

    if resp.status().is_success() {
        Ok(file_name)
    } else {
        Err(map_webdav_status_error(resp.status(), "上传 WebDAV 备份"))
    }
}

fn extract_xml_tag_value(block: &str, tag_suffix: &str) -> Option<String> {
    let lower = block.to_ascii_lowercase();
    let suffix_lower = tag_suffix.to_ascii_lowercase();
    let mut search_pos = 0usize;
    while let Some(lt_offset) = lower[search_pos..].find('<') {
        let abs_lt = search_pos + lt_offset;
        let Some(gt_offset) = lower[abs_lt..].find('>') else {
            break;
        };
        let abs_gt = abs_lt + gt_offset;
        let tag_inner = lower[abs_lt + 1..abs_gt].trim();
        let tag_name = tag_inner.split_whitespace().next().unwrap_or("");
        let matches = !tag_name.starts_with('/')
            && !tag_inner.ends_with('/')
            && (tag_name == suffix_lower || tag_name.ends_with(&format!(":{}", suffix_lower)));
        if matches {
            let content_start = abs_gt + 1;
            let end_pattern_plain = format!("</{}>", suffix_lower);
            let end_pattern_colon = format!(":{}>", suffix_lower);
            if let Some(rel_end) = lower[content_start..].find(&end_pattern_plain) {
                return Some(block[content_start..content_start + rel_end].trim().to_string());
            }
            if let Some(colon_pos) = lower[content_start..].find(&end_pattern_colon) {
                let before_colon = &lower[content_start..content_start + colon_pos];
                if let Some(close_lt) = before_colon.rfind("</") {
                    return Some(block[content_start..content_start + close_lt].trim().to_string());
                }
            }
        }
        search_pos = abs_gt + 1;
    }
    None
}

pub fn parse_webdav_propfind_xml(xml: &str) -> Vec<WebDavBackupEntry> {
    let lower = xml.to_ascii_lowercase();
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while let Some(start_rel) = lower[pos..].find("<") {
        let abs_start = pos + start_rel;
        let Some(gt_rel) = lower[abs_start..].find('>') else {
            break;
        };
        let header = lower[abs_start + 1..abs_start + gt_rel].trim();
        let tag = header.split_whitespace().next().unwrap_or("");
        let is_open_response = !tag.starts_with('/')
            && !header.ends_with('/')
            && (tag == "response" || tag.ends_with(":response"));
        if is_open_response {
            let body_start = abs_start + gt_rel + 1;
            let (end_abs, next_pos) = if let Some(rel) = lower[body_start..].find("</response>") {
                (body_start + rel, body_start + rel + "</response>".len())
            } else if let Some(rel) = lower[body_start..].find(":response>") {
                let close_gt = body_start + rel + ":response>".len();
                let before = &lower[body_start..body_start + rel];
                let end = before.rfind("</").map(|i| body_start + i).unwrap_or(xml.len());
                (end, close_gt)
            } else {
                (xml.len(), xml.len())
            };
            let block = &xml[body_start..end_abs];
            if let Some(href) = extract_xml_tag_value(block, "href") {
                let clean_href = href.trim_end_matches('/');
                let raw_name = clean_href.rsplit('/').next().unwrap_or("").trim();
                if raw_name.ends_with(".json") && !raw_name.contains("..") {
                    let size = extract_xml_tag_value(block, "getcontentlength")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                    let modified = extract_xml_tag_value(block, "getlastmodified")
                        .unwrap_or_default();
                    if !entries.iter().any(|e: &WebDavBackupEntry| e.name == raw_name) {
                        entries.push(WebDavBackupEntry {
                            name: raw_name.to_string(),
                            size,
                            modified,
                        });
                    }
                }
            }
            pos = next_pos;
        } else {
            pos = abs_start + gt_rel + 1;
        }
    }
    entries.sort_by(|a, b| b.name.cmp(&a.name));
    entries
}

pub async fn webdav_list_backups(
    webdav: &WebDavConfig,
    proxy_port: Option<u16>,
) -> Result<Vec<WebDavBackupEntry>, String> {
    let base = validate_webdav_url(&webdav.url)?;
    let client = build_webdav_client(proxy_port)?;
    let folder = format!("{}/", webdav_base_folder_url(&base));
    let propfind = Method::from_bytes(b"PROPFIND")
        .map_err(|e| format!("构造 PROPFIND 方法失败: {}", e))?;
    let resp = attach_basic_auth(client.request(propfind, &folder), webdav)
        .header("Depth", "1")
        .send()
        .await
        .map_err(|e| format!("获取 WebDAV 备份列表失败: {}", e))?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !resp.status().is_success() && resp.status().as_u16() != 207 {
        return Err(map_webdav_status_error(resp.status(), "读取 WebDAV 列表"));
    }
    let body = resp
        .text()
        .await
        .map_err(|e| format!("读取 WebDAV 列表响应失败: {}", e))?;
    Ok(parse_webdav_propfind_xml(&body))
}

pub async fn webdav_download_backup(
    webdav: &WebDavConfig,
    file_name: &str,
    proxy_port: Option<u16>,
) -> Result<String, String> {
    let clean_name = file_name.trim();
    if clean_name.is_empty()
        || !clean_name.ends_with(".json")
        || clean_name.contains('/')
        || clean_name.contains('\\')
        || clean_name.contains("..")
    {
        return Err("非法的备份文件名".to_string());
    }
    let base = validate_webdav_url(&webdav.url)?;
    let client = build_webdav_client(proxy_port)?;
    let url = format!("{}/{}", webdav_base_folder_url(&base), clean_name);
    let resp = attach_basic_auth(client.get(&url), webdav)
        .send()
        .await
        .map_err(|e| format!("下载 WebDAV 备份失败: {}", e))?;
    if !resp.status().is_success() {
        return Err(map_webdav_status_error(resp.status(), "下载 WebDAV 备份"));
    }
    resp.text()
        .await
        .map_err(|e| format!("读取 WebDAV 备份内容失败: {}", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_webdav_propfind_xml() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/dav/weige-verge/</D:href>
    <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/weige-verge/weige-verge-backup-20261215-120000.json</D:href>
    <D:propstat><D:prop><D:getcontentlength>12345</D:getcontentlength><D:getlastmodified>Tue, 15 Dec 2026 04:00:00 GMT</D:getlastmodified></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/dav/weige-verge/weige-verge-backup-20261216-090000.json</D:href>
    <D:propstat><D:prop><D:getcontentlength>23456</D:getcontentlength><D:getlastmodified>Wed, 16 Dec 2026 01:00:00 GMT</D:getlastmodified></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;
        let list = parse_webdav_propfind_xml(xml);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].name, "weige-verge-backup-20261216-090000.json");
        assert_eq!(list[0].size, 23456);
        assert_eq!(list[1].name, "weige-verge-backup-20261215-120000.json");
    }

    #[test]
    fn test_backup_export_and_restore_roundtrip_and_traversal_guard() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige-backup-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let (mut cfg, _) = profile::ensure_initialized(&tmp_dir).unwrap();
        cfg.webdav.password = "TopSecretWebDavPass".to_string();
        cfg.lightweight_mode = true;
        profile::save_global_merge_yaml(&tmp_dir, "prepend-rules:\n  - \"DOMAIN,a.com,DIRECT\"\n").unwrap();

        let json = export_backup_json(&tmp_dir, &cfg).unwrap();
        let parsed: WeigeBackupBundle = serde_json::from_str(&json).unwrap();
        assert!(parsed.config.secret.is_empty());
        assert!(parsed.config.webdav.password.is_empty());
        assert!(parsed.config.lightweight_mode);
        assert!(parsed.global_merge_yaml.contains("DOMAIN,a.com,DIRECT"));

        // Path traversal guard
        let mut evil = parsed.clone();
        evil.profile_files.insert("../evil.yaml".to_string(), "bad".to_string());
        let evil_json = serde_json::to_string(&evil).unwrap();
        assert!(apply_backup_json(&tmp_dir, &cfg, &evil_json).is_err());

        let restored = apply_backup_json(&tmp_dir, &cfg, &json).unwrap();
        assert_eq!(restored.secret, cfg.secret);
        assert_eq!(restored.webdav.password, cfg.webdav.password);

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
