use crate::models::QxImportReport;
use crate::profile::{atomic_write, load_profiles, now_unix, safe_profile_path, save_profiles};
use serde_yaml::Value;
use std::collections::HashSet;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq)]
enum Section {
    RootOrFilterLocal,
    FilterRemote,
    OtherUnsupported(String),
}

#[derive(Debug, Clone)]
pub struct RemoteFilterEntry {
    pub url: String,
    pub force_policy: Option<String>,
}

pub struct QxParseResult {
    pub total_lines: usize,
    pub rules: Vec<String>,
    pub remote_entries: Vec<RemoteFilterEntry>,
    pub skipped_count: usize,
    pub warnings: Vec<String>,
}

fn map_rule_type(raw_type: &str) -> Option<&'static str> {
    match raw_type.trim().to_ascii_uppercase().as_str() {
        "HOST" | "DOMAIN" => Some("DOMAIN"),
        "HOST-SUFFIX" | "DOMAIN-SUFFIX" => Some("DOMAIN-SUFFIX"),
        "HOST-KEYWORD" | "DOMAIN-KEYWORD" => Some("DOMAIN-KEYWORD"),
        "HOST-WILDCARD" | "DOMAIN-WILDCARD" => Some("DOMAIN-WILDCARD"),
        "DOMAIN-REGEX" => Some("DOMAIN-REGEX"),
        "IP-CIDR" | "IP4-CIDR" => Some("IP-CIDR"),
        "IP6-CIDR" | "IP-CIDR6" => Some("IP-CIDR6"),
        "IP-ASN" => Some("IP-ASN"),
        "GEOIP" => Some("GEOIP"),
        "PROCESS-NAME" => Some("PROCESS-NAME"),
        "DST-PORT" => Some("DST-PORT"),
        "SRC-IP-CIDR" => Some("SRC-IP-CIDR"),
        "FINAL" | "MATCH" => Some("MATCH"),
        _ => None,
    }
}

fn normalize_policy(raw_policy: &str, policy_override: Option<&str>) -> String {
    let p = raw_policy.trim();
    let lower = p.to_ascii_lowercase();
    if lower == "direct" {
        return "DIRECT".to_string();
    }
    if lower == "reject" || lower.starts_with("reject-") {
        return "REJECT".to_string();
    }
    if let Some(override_name) = policy_override {
        let trimmed = override_name.trim();
        if !trimmed.is_empty() && trimmed != "__keep__" {
            return trimmed.to_string();
        }
    }
    p.to_string()
}

fn default_policy_for_two_col(
    force_policy: Option<&str>,
    policy_override: Option<&str>,
) -> String {
    if let Some(fp) = force_policy {
        return normalize_policy(fp, policy_override);
    }
    if let Some(ov) = policy_override {
        let trimmed = ov.trim();
        if !trimmed.is_empty() && trimmed != "__keep__" {
            return trimmed.to_string();
        }
    }
    "Weige 节点选择".to_string()
}

/// 解析 Quantumult X (QX) 规则文本（兼容 .list 两列无策略规则、YAML payload 列表、.conf [filter_local]/[filter_remote]）
pub fn parse_qx_rules_with_policy(
    raw: &str,
    policy_override: Option<&str>,
    force_policy: Option<&str>,
) -> QxParseResult {
    let mut section = Section::RootOrFilterLocal;
    let mut rules = Vec::new();
    let mut seen_rules = HashSet::new();
    let mut remote_entries = Vec::new();
    let mut warnings = Vec::new();
    let mut total_lines = 0usize;
    let mut skipped_count = 0usize;
    let mut noted_sections = HashSet::new();
    let mut has_rewrite_lines = false;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
            || line.eq_ignore_ascii_case("payload:")
        {
            continue;
        }

        // Detect [section] headers in QX .conf files
        if line.starts_with('[') && line.ends_with(']') {
            let sec_name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match sec_name.as_str() {
                "filter_local" => Section::RootOrFilterLocal,
                "filter_remote" => Section::FilterRemote,
                other => {
                    if noted_sections.insert(other.to_string())
                        && matches!(other, "rewrite_local" | "rewrite_remote" | "mitm" | "task_local")
                    {
                        warnings.push(format!(
                            "已忽略 QX [{}] 段落（HTTP 重写/MITM/定时任务不在分流路由层执行）",
                            other
                        ));
                    }
                    Section::OtherUnsupported(other.to_string())
                }
            };
            continue;
        }

        match &section {
            Section::OtherUnsupported(_) => continue,
            Section::FilterRemote => {
                total_lines += 1;
                let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
                if let Some(first) = parts.first() {
                    if first.starts_with("http://") || first.starts_with("https://") {
                        let enabled = !parts
                            .iter()
                            .any(|p| p.eq_ignore_ascii_case("enabled=false"));
                        if enabled {
                            let fp = parts.iter().find_map(|p| {
                                let lower = p.to_ascii_lowercase();
                                if lower.starts_with("force-policy=") {
                                    Some(p["force-policy=".len()..].trim().to_string())
                                } else {
                                    None
                                }
                            });
                            remote_entries.push(RemoteFilterEntry {
                                url: (*first).to_string(),
                                force_policy: fp,
                            });
                        } else {
                            skipped_count += 1;
                        }
                    } else {
                        skipped_count += 1;
                    }
                }
                continue;
            }
            Section::RootOrFilterLocal => {
                total_lines += 1;
            }
        }

        // Strip trailing inline comments
        let clean_line = line
            .split('#')
            .next()
            .unwrap_or(line)
            .split(';')
            .next()
            .unwrap_or(line)
            .trim();

        // Strip YAML "- " list prefix (e.g. from Ai.yaml payload list) and quotes
        let clean_line = clean_line
            .strip_prefix("- ")
            .unwrap_or(clean_line)
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .trim();

        if clean_line.is_empty() {
            continue;
        }

        // Detect QX rewrite regex lines pasted directly (e.g. ^https?:\/\/... url reject-200)
        if clean_line.starts_with('^') || clean_line.contains(" url reject") || clean_line.contains(" url script-") {
            skipped_count += 1;
            if !has_rewrite_lines {
                has_rewrite_lines = true;
                warnings.push(
                    "检测到 QX HTTP 重写/脚本规则（如 url reject-200 / script-response-body），此类 MITM 去广告脚本无法在分流路由层生效，已跳过".to_string(),
                );
            }
            continue;
        }

        let parts: Vec<&str> = clean_line.split(',').map(|s| s.trim()).collect();
        if parts.is_empty() {
            continue;
        }

        let raw_type = parts[0];
        let mapped_type = match map_rule_type(raw_type) {
            Some(t) => t,
            None => {
                skipped_count += 1;
                if raw_type.eq_ignore_ascii_case("USER-AGENT") && warnings.len() < 12 {
                    warnings.push(format!(
                        "跳过 USER-AGENT 规则（内核不支持按 UA 路由）：{}",
                        clean_line
                    ));
                } else if warnings.len() < 12 {
                    warnings.push(format!("跳过不支持的规则类型 {}: {}", raw_type, clean_line));
                }
                continue;
            }
        };

        let converted = if mapped_type == "MATCH" {
            let policy = parts.get(1).copied().unwrap_or("DIRECT");
            format!("MATCH,{}", normalize_policy(policy, policy_override))
        } else {
            if parts.len() < 2 || parts[1].is_empty() {
                skipped_count += 1;
                continue;
            }
            let payload = parts[1];
            // Support 2-column rules (e.g. from .list or Ai.yaml payload):
            // TYPE, PAYLOAD[, no-resolve] -> fill policy using force_policy or policy_override
            let (policy, opt_slice_start) = if parts.len() == 2
                || parts[2].eq_ignore_ascii_case("no-resolve")
            {
                (default_policy_for_two_col(force_policy, policy_override), 2)
            } else {
                // If an explicit force_policy is provided and says direct/reject, keep it accurate
                let p = if let Some(fp) = force_policy {
                    let fpl = fp.trim().to_ascii_lowercase();
                    if fpl == "direct" || fpl == "reject" || fpl.starts_with("reject-") {
                        normalize_policy(fp, policy_override)
                    } else {
                        normalize_policy(parts[2], policy_override)
                    }
                } else {
                    normalize_policy(parts[2], policy_override)
                };
                (p, 3)
            };

            let has_no_resolve = parts[opt_slice_start..]
                .iter()
                .any(|p| p.eq_ignore_ascii_case("no-resolve"));
            if has_no_resolve && matches!(mapped_type, "IP-CIDR" | "IP-CIDR6" | "GEOIP" | "IP-ASN")
            {
                format!("{},{},{},no-resolve", mapped_type, payload, policy)
            } else {
                format!("{},{},{}", mapped_type, payload, policy)
            }
        };

        if seen_rules.insert(converted.clone()) {
            rules.push(converted);
        }
    }

    QxParseResult {
        total_lines,
        rules,
        remote_entries,
        skipped_count,
        warnings,
    }
}

pub fn parse_qx_rules(raw: &str, policy_override: Option<&str>) -> QxParseResult {
    parse_qx_rules_with_policy(raw, policy_override, None)
}

pub async fn fetch_qx_remote_rules(url: &str) -> Result<String, String> {
    const MAX_QX_BYTES: usize = 8 * 1024 * 1024;
    let mut resp = crate::profile::ssrf_safe_get(
        url,
        "WeigeVerge/1.0.0",
        20,
        None,
        false,
        false,
    )
    .await
    .map_err(|(_, e)| format!("拉取远程 QX 规则失败 ({}): {}", url, e))?;

    if !resp.status().is_success() {
        return Err(format!("远程规则返回异常状态 ({}): {}", url, resp.status()));
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("读取远程规则内容失败 ({}): {}", url, e))?
    {
        if bytes.len().saturating_add(chunk.len()) > MAX_QX_BYTES {
            return Err(format!("远程 QX 规则体积超过 8 MB 限制 ({})", url));
        }
        bytes.extend_from_slice(&chunk);
    }

    String::from_utf8(bytes).map_err(|_| format!("远程规则不是有效 UTF-8 文本 ({})", url))
}

/// 将解析转换后的规则插入到指定配置文件的 `rules:` 顶部（置于 MATCH 之前并去重）
pub fn inject_rules_into_profile(
    data_dir: &Path,
    profile_id: Option<&str>,
    parsed: QxParseResult,
) -> Result<(String, QxImportReport), String> {
    let mut profiles = load_profiles(data_dir);
    let target_idx = if let Some(pid) = profile_id {
        profiles.iter().position(|p| p.id == pid)
    } else {
        Some(0)
    }
    .ok_or_else(|| "未找到目标配置文件".to_string())?;

    let target_id = profiles[target_idx].id.clone();
    let allow_insecure_nodes = profiles[target_idx].allow_insecure_nodes;
    let file_path = safe_profile_path(data_dir, &profiles[target_idx].file)?;
    let yaml_text =
        fs::read_to_string(&file_path).map_err(|e| format!("读取配置文件失败: {}", e))?;
    let mut doc: Value =
        serde_yaml::from_str(&yaml_text).map_err(|e| format!("目标配置不是有效 YAML: {}", e))?;

    let map = doc
        .as_mapping_mut()
        .ok_or_else(|| "配置根节点必须是 YAML 映射".to_string())?;

    let rules_key = Value::String("rules".to_string());
    let existing_seq = map
        .get(&rules_key)
        .and_then(|v| v.as_sequence())
        .cloned()
        .unwrap_or_default();

    let existing_strings: Vec<String> = existing_seq
        .iter()
        .filter_map(|v| v.as_str().map(|s| s.to_string()))
        .collect();
    let existing_set: HashSet<String> = existing_strings.iter().cloned().collect();

    let mut to_prepend = Vec::new();
    let mut duplicate_count = 0usize;
    let mut match_rules = Vec::new();

    for r in &parsed.rules {
        if r.starts_with("MATCH,") {
            if !existing_set.contains(r) {
                match_rules.push(r.clone());
            } else {
                duplicate_count += 1;
            }
        } else if existing_set.contains(r) {
            duplicate_count += 1;
        } else {
            to_prepend.push(r.clone());
        }
    }

    let added_count = to_prepend.len() + match_rules.len();
    let mut merged: Vec<Value> = Vec::with_capacity(added_count + existing_strings.len());

    for r in &to_prepend {
        merged.push(Value::String(r.clone()));
    }
    let mut existing_non_match = Vec::new();
    let mut existing_match = Vec::new();
    for r in existing_strings {
        if r.starts_with("MATCH,") {
            existing_match.push(r);
        } else {
            existing_non_match.push(r);
        }
    }
    for r in existing_non_match {
        merged.push(Value::String(r));
    }
    for r in existing_match {
        merged.push(Value::String(r));
    }
    if !merged
        .iter()
        .any(|v| v.as_str().map(|s| s.starts_with("MATCH,")).unwrap_or(false))
    {
        for r in &match_rules {
            merged.push(Value::String(r.clone()));
        }
    }

    map.insert(rules_key, Value::Sequence(merged));
    // M3: 注入 QX 规则前后同样按目标配置的安全旗标执行白名单清洗，防止原配置含危险顶层键或不可信字段落盘
    crate::profile::sanitize_untrusted_subscription_doc_with_options(&mut doc, allow_insecure_nodes);
    let out_yaml = serde_yaml::to_string(&doc).map_err(|e| format!("序列化配置失败: {}", e))?;
    atomic_write(&file_path, &out_yaml).map_err(|e| format!("写入配置失败: {}", e))?;

    profiles[target_idx].updated = now_unix();
    save_profiles(data_dir, &profiles)?;

    let report = QxImportReport {
        total_lines: parsed.total_lines,
        converted_count: parsed.rules.len(),
        added_count,
        duplicate_count,
        skipped_count: parsed.skipped_count,
        remote_urls: parsed.remote_entries.into_iter().map(|e| e.url).collect(),
        warnings: parsed.warnings,
        preview_rules: parsed.rules.into_iter().take(20).collect(),
    };

    Ok((target_id, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_qx_list_and_conf() {
        let sample = r#"
# Comment
; Semi comment
[filter_local]
HOST, api.anthropic.com, Proxy
HOST-SUFFIX, claude.ai, proxy
HOST-KEYWORD, openai, Weige 节点选择
HOST-WILDCARD, *.openai.com, Proxy
IP-CIDR, 192.168.0.0/16, direct, no-resolve
IP6-CIDR, ::1/128, DIRECT
IP-ASN, 13335, Proxy
GEOIP, CN, DIRECT
USER-AGENT, *Claude*, Proxy
FINAL, Proxy

[filter_remote]
https://example.com/rules.list, tag=Test, force-policy=direct, enabled=true
https://example.com/disabled.list, tag=Off, enabled=false

[rewrite_local]
^https://example\.com url reject
"#;

        let res = parse_qx_rules(sample, Some("Weige 节点选择"));
        assert_eq!(res.rules.len(), 9);
        assert_eq!(res.rules[0], "DOMAIN,api.anthropic.com,Weige 节点选择");
        assert_eq!(res.rules[1], "DOMAIN-SUFFIX,claude.ai,Weige 节点选择");
        assert_eq!(res.rules[2], "DOMAIN-KEYWORD,openai,Weige 节点选择");
        assert_eq!(res.rules[3], "DOMAIN-WILDCARD,*.openai.com,Weige 节点选择");
        assert_eq!(res.rules[4], "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve");
        assert_eq!(res.rules[5], "IP-CIDR6,::1/128,DIRECT");
        assert_eq!(res.rules[6], "IP-ASN,13335,Weige 节点选择");
        assert_eq!(res.rules[7], "GEOIP,CN,DIRECT");
        assert_eq!(res.rules[8], "MATCH,Weige 节点选择");
        assert_eq!(res.remote_entries.len(), 1);
        assert_eq!(res.remote_entries[0].url, "https://example.com/rules.list");
        assert_eq!(res.remote_entries[0].force_policy.as_deref(), Some("direct"));
        assert!(res.skipped_count >= 2);
        assert!(res.warnings.iter().any(|w| w.contains("rewrite_local")));
    }

    #[test]
    fn test_parse_two_column_list_and_yaml_payload() {
        let ai_yaml = r#"
payload:
  - DOMAIN,api.statsig.com
  - DOMAIN-SUFFIX,anthropic.com
  - DOMAIN-SUFFIX,claude.ai
"#;
        let r1 = parse_qx_rules(ai_yaml, Some("Weige 节点选择"));
        assert_eq!(r1.rules.len(), 3);
        assert_eq!(r1.rules[0], "DOMAIN,api.statsig.com,Weige 节点选择");
        assert_eq!(r1.rules[1], "DOMAIN-SUFFIX,anthropic.com,Weige 节点选择");

        let apple_list = "DOMAIN-SUFFIX, gateway.icloud.com\nDOMAIN, gdmf.apple.com\nIP-CIDR, 1.2.3.0/24, no-resolve";
        let r2 = parse_qx_rules_with_policy(apple_list, Some("Weige 节点选择"), Some("reject"));
        assert_eq!(r2.rules.len(), 3);
        assert_eq!(r2.rules[0], "DOMAIN-SUFFIX,gateway.icloud.com,REJECT");
        assert_eq!(r2.rules[2], "IP-CIDR,1.2.3.0/24,REJECT,no-resolve");

        let rewrite_only = "^https?:\\/\\/2026.08.29/c415/v2.0.648 url reject-200\n^https?:\\/\\/ad.example.com url script-response-body foo.js";
        let r3 = parse_qx_rules(rewrite_only, None);
        assert_eq!(r3.rules.len(), 0);
        assert_eq!(r3.skipped_count, 2);
        assert!(r3.warnings.iter().any(|w| w.contains("MITM")));
    }
}
