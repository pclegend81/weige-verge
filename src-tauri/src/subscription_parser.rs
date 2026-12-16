use base64::{engine::general_purpose, Engine as _};
use serde_json::Value as JsonValue;
use serde_yaml::{Mapping, Value as YamlValue};
use std::collections::{HashMap, HashSet};
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportInput {
    RemoteUrl {
        url: String,
        suggested_name: Option<String>,
        preferred_ua: Option<String>,
    },
    InlineContent {
        content: String,
        suggested_name: Option<String>,
    },
}

fn decode_base64_flexible(input: &str) -> Option<String> {
    let cleaned: String = input.trim().chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.is_empty() {
        return None;
    }
    let padded = match cleaned.len() % 4 {
        2 => format!("{}==", cleaned),
        3 => format!("{}=", cleaned),
        _ => cleaned.clone(),
    };
    let bytes = general_purpose::STANDARD
        .decode(&padded)
        .or_else(|_| general_purpose::URL_SAFE.decode(&padded))
        .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(&cleaned))
        .or_else(|_| general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
        .ok()?;
    String::from_utf8(bytes).ok()
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .map(|(k, v)| if v.is_empty() { k.into_owned() } else { format!("{}={}", k, v) })
        .collect::<Vec<_>>()
        .join("&")
}

fn decode_fragment(raw: &str) -> String {
    let replaced = raw.replace('+', "%2B");
    let decoded = percent_decode(&replaced);
    if decoded.is_empty() {
        raw.to_string()
    } else {
        decoded
    }
}

fn insert_str(m: &mut Mapping, k: &str, v: &str) {
    m.insert(YamlValue::String(k.to_string()), YamlValue::String(v.to_string()));
}

fn insert_u64(m: &mut Mapping, k: &str, v: u64) {
    m.insert(YamlValue::String(k.to_string()), YamlValue::Number(v.into()));
}

fn insert_bool(m: &mut Mapping, k: &str, v: bool) {
    m.insert(YamlValue::String(k.to_string()), YamlValue::Bool(v));
}

fn query_map(u: &Url) -> HashMap<String, String> {
    u.query_pairs()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn parse_query_str(qs: &str) -> HashMap<String, String> {
    url::form_urlencoded::parse(qs.as_bytes())
        .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
        .collect()
}

fn is_truthy(v: Option<&String>) -> bool {
    v.map(|s| {
        let l = s.trim().to_ascii_lowercase();
        l == "1" || l == "true" || l == "yes"
    })
    .unwrap_or(false)
}

fn extract_node_name_from_uri(uri: &str) -> Option<String> {
    if let Some(m) = parse_share_uri(uri) {
        return m
            .get(YamlValue::String("name".to_string()))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
    }
    None
}

fn is_falsy(v: Option<&String>) -> bool {
    v.map(|s| {
        let l = s.trim().to_ascii_lowercase();
        l == "0" || l == "false" || l == "no"
    })
    .unwrap_or(false)
}

fn is_ini_skip_cert(kv: &HashMap<String, String>) -> bool {
    is_truthy(
        kv.get("skip-cert-verify")
            .or_else(|| kv.get("allow-insecure"))
            .or_else(|| kv.get("allowinsecure")),
    ) || is_falsy(kv.get("tls-verification"))
}

fn split_csv_respecting_quotes(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in s.chars() {
        match quote {
            Some(q) => {
                if ch == q {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch == ',' {
                    let t = cur.trim();
                    if !t.is_empty() {
                        out.push(t.to_string());
                    }
                    cur.clear();
                } else {
                    cur.push(ch);
                }
            }
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        out.push(t.to_string());
    }
    out
}

fn parse_host_port_token(token: &str) -> Option<(String, u64)> {
    let trimmed = token.trim();
    if trimmed.starts_with('[') {
        let end_bracket = trimmed.find(']')?;
        let host = trimmed[1..end_bracket].trim().to_string();
        let rest = trimmed[end_bracket + 1..].trim();
        let port_str = rest.strip_prefix(':')?.trim();
        let port: u64 = port_str.parse().ok()?;
        return (!host.is_empty()).then_some((host, port));
    }
    let (host, port_str) = trimmed.rsplit_once(':')?;
    let host = host.trim().to_string();
    let port: u64 = port_str.trim().parse().ok()?;
    (!host.is_empty()).then_some((host, port))
}

fn looks_like_ini_or_qx_conf(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("\nproxies:") || lower.starts_with("proxies:") {
        return true;
    }
    lower.lines().any(|line| {
        let t = line.trim();
        matches!(
            t,
            "[proxy]"
                | "[remote proxy]"
                | "[proxy group]"
                | "[rule]"
                | "[general]"
                | "[host]"
                | "[server_local]"
                | "[server_remote]"
                | "[policy]"
                | "[filter_local]"
                | "[filter_remote]"
                | "[dns]"
        ) || t.starts_with("#!managed-config")
            || t.starts_with("anytls=")
            || t.starts_with("shadowsocks=")
            || t.starts_with("vmess=")
            || t.starts_with("vless=")
            || t.starts_with("trojan=")
    })
}

fn infer_ua_from_label(label: &str) -> Option<String> {
    let lower = label.trim().to_ascii_lowercase();
    if label.contains("小火箭") || lower.contains("shadowrocket") {
        Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string())
    } else if label.contains("圈x") || lower.contains("quantumult") || lower == "qx" {
        Some("Quantumult%20X/1.4.2 (iPhone15,2; iOS 17.4)".to_string())
    } else if lower.contains("loon") {
        Some("Loon/3.2.4 (iPhone; iOS 17.4)".to_string())
    } else if lower.contains("surge") {
        Some("Surge/5.0.0".to_string())
    } else if lower.contains("v2ray") {
        Some("v2rayNG/1.8.23".to_string())
    } else if lower.contains("surfboard") {
        Some("Surfboard/2.26.0".to_string())
    } else if lower.contains("clash") || lower.contains("mihomo") || lower.contains("sparkle") {
        Some("WeigeVerge/1.0.0 mihomo/1.19.34".to_string())
    } else {
        None
    }
}

fn contains_proxy_share_scheme(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    [
        "ssr://", "ss://", "vmess://", "vless://", "trojan://", "hysteria2://", "hy2://",
        "tuic://", "anytls://", "socks://", "socks5://",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// 从带有客户端名称前缀的粘贴内容中提取单条订阅/深链（如 `v2rayN：https://...`、`Clash Party：https://...`、`小火箭：https://...`）
fn extract_labeled_subscription_url(trimmed: &str) -> Result<Option<(String, Option<String>)>, String> {
    if contains_proxy_share_scheme(trimmed) {
        return Ok(None);
    }
    // 跳过标准多行配置文本（YAML / Surge / Loon / Surfboard / Quantumult X）
    if looks_like_ini_or_qx_conf(trimmed) {
        return Ok(None);
    }

    let mut http_matches: Vec<(usize, &str)> = Vec::new();
    for pat in ["https://", "http://"] {
        let mut search_from = 0usize;
        while let Some(rel) = trimmed[search_from..].find(pat) {
            let abs = search_from + rel;
            let token_end = trimmed[abs..]
                .find(|c: char| c.is_whitespace() || c == ',' || c == '，' || c == ';')
                .map(|off| abs + off)
                .unwrap_or(trimmed.len());
            let candidate = trimmed[abs..token_end].trim_end_matches(['"', '\'', '>', ')', ']']);
            if Url::parse(candidate).is_ok() {
                http_matches.push((abs, candidate));
            }
            search_from = abs + pat.len();
        }
    }
    http_matches.sort_by_key(|(pos, _)| *pos);
    // 去重（比如同一位置的 https 已匹配不会命中 http，按起止位置去重）
    http_matches.dedup_by_key(|(pos, _)| *pos);

    if http_matches.len() > 1 {
        return Err(format!(
            "检测到输入中包含 {} 条订阅链接，请每次仅粘贴其中 1 条链接进行导入（推荐优先粘贴带 ?profile=simple 的 Clash 链接或任意单条链接）",
            http_matches.len()
        ));
    }

    if let Some((start_idx, url_str)) = http_matches.first() {
        let before = trimmed[..*start_idx].trim();
        let after = trimmed[*start_idx + url_str.len()..].trim();
        if !before.is_empty() && before.chars().count() <= 48 && after.is_empty() {
            let clean_label = before.trim_end_matches([':', '：', '-', ' ']).trim();
            if !clean_label.is_empty() {
                return Ok(Some((
                    url_str.to_string(),
                    infer_ua_from_label(clean_label),
                )));
            }
        }
    }

    Ok(None)
}

/// 智能识别任意导入入口字符串：
/// - 标准 http(s) 订阅链接（支持剥离 `v2rayN：` / `Clash Party：` / `小火箭：` 等前缀标签）
/// - 小火箭 (`shadowrocket://add/sub://...`、`sub://...`、`shadowrocket://add/<node>`)
/// - Clash 全家桶一键导入深链 (`clash://` / `clashmeta://` / `flclash://` / `sparkle://` / `mihomo://` / `clash-verge://` / `clashparty://` / `clashmi://`)
/// - Surfboard (`surfboard:///install-config?url=...`)
/// - v2rayNG (`v2rayng://install-sub?url=...`)
/// - 直接粘贴或扫码得到的单条/多条节点链接 (`ssr://` / `ss://` / `vmess://` / `vless://` / `trojan://` / `hy2://` / `tuic://` / `anytls://` / `socks://`)、Base64 节点列表、Surfboard/Shadowrocket `.conf` 或 YAML
pub fn resolve_import_input(raw: &str) -> Result<ImportInput, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("请输入订阅链接、一键导入链接或节点配置".to_string());
    }
    if let Some((extracted_url, inferred_ua)) = extract_labeled_subscription_url(trimmed)? {
        return Ok(ImportInput::RemoteUrl {
            url: extracted_url,
            suggested_name: None,
            preferred_ua: inferred_ua,
        });
    }
    let lower = trimmed.to_ascii_lowercase();

    // 1. Shadowrocket `shadowrocket://add/...`
    if lower.starts_with("shadowrocket://") {
        let rest = &trimmed["shadowrocket://".len()..];
        let payload = rest
            .strip_prefix("add/")
            .or_else(|| rest.strip_prefix("add?"))
            .unwrap_or(rest)
            .trim();
        let payload_lower = payload.to_ascii_lowercase();
        if payload_lower.starts_with("sub://") {
            return unwrap_sub_scheme(payload);
        }
        if payload_lower.starts_with("http://") || payload_lower.starts_with("https://") {
            return Ok(ImportInput::RemoteUrl {
                url: payload.to_string(),
                suggested_name: None,
                preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
            });
        }
        // Check if query carries url=
        if let Ok(u) = Url::parse(trimmed) {
            let q = query_map(&u);
            if let Some(target_url) = q.get("url").filter(|s| !s.trim().is_empty()) {
                return Ok(ImportInput::RemoteUrl {
                    url: target_url.trim().to_string(),
                    suggested_name: q
                        .get("remark")
                        .or_else(|| q.get("remarks"))
                        .or_else(|| q.get("name"))
                        .cloned()
                        .filter(|s| !s.trim().is_empty()),
                    preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
                });
            }
        }
        // Direct node URI inside shadowrocket://add/<node_uri>
        if parse_share_uri(payload).is_some() {
            return Ok(ImportInput::InlineContent {
                content: payload.to_string(),
                suggested_name: extract_node_name_from_uri(payload),
            });
        }
        // Or base64-encoded node URI
        if let Some(decoded) = decode_base64_flexible(payload) {
            let dec_trim = decoded.trim();
            if dec_trim.starts_with("http://") || dec_trim.starts_with("https://") {
                return Ok(ImportInput::RemoteUrl {
                    url: dec_trim.to_string(),
                    suggested_name: None,
                    preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
                });
            }
            if parse_share_uri(dec_trim).is_some() {
                return Ok(ImportInput::InlineContent {
                    content: dec_trim.to_string(),
                    suggested_name: extract_node_name_from_uri(dec_trim),
                });
            }
        }
    }

    // 2. Shadowrocket `sub://<base64_url>[?remark=...][#remark]`
    if lower.starts_with("sub://") {
        return unwrap_sub_scheme(trimmed);
    }

    // 2.5 Weige Tailscale 跨网穿透分享链接 `weige-ts://<base64_yaml>`
    if lower.starts_with("weige-ts://") {
        let encoded = trimmed["weige-ts://".len()..]
            .split(['#', '?'])
            .next()
            .unwrap_or("")
            .trim();
        let decoded = decode_base64_flexible(encoded)
            .ok_or_else(|| "无法解码 weige-ts:// 跨网节点链接，请重新从 A 机复制".to_string())?;
        return Ok(ImportInput::InlineContent {
            content: decoded,
            suggested_name: Some("家里国内节点 (Tailscale)".to_string()),
        });
    }

    // 3. Clash / FlClash / Sparkle / Clash Party / Clash Mi / Clash Verge / Surfboard / v2rayNG deep links
    let deep_link_ua: Option<Option<&str>> = if lower.starts_with("surfboard://") {
        Some(Some("Surfboard/2.26.0"))
    } else if lower.starts_with("v2rayng://") {
        Some(Some("v2rayNG/1.8.23"))
    } else if lower.starts_with("clash://")
        || lower.starts_with("clashmeta://")
        || lower.starts_with("mihomo://")
        || lower.starts_with("flclash://")
        || lower.starts_with("sparkle://")
        || lower.starts_with("clash-verge://")
        || lower.starts_with("clashverge://")
        || lower.starts_with("clashparty://")
        || lower.starts_with("clashmi://")
    {
        Some(None)
    } else {
        None
    };

    if let Some(pref_ua) = deep_link_ua {
        if let Ok(u) = Url::parse(trimmed) {
            let q = query_map(&u);
            if let Some(target_url) = q
                .get("url")
                .or_else(|| q.get("sub"))
                .filter(|s| !s.trim().is_empty())
            {
                let inner = target_url.trim();
                let name = q
                    .get("name")
                    .or_else(|| q.get("remark"))
                    .or_else(|| q.get("remarks"))
                    .cloned()
                    .filter(|s| !s.trim().is_empty());
                if inner.to_ascii_lowercase().starts_with("http://")
                    || inner.to_ascii_lowercase().starts_with("https://")
                {
                    return Ok(ImportInput::RemoteUrl {
                        url: inner.to_string(),
                        suggested_name: name,
                        preferred_ua: pref_ua.map(|s| s.to_string()),
                    });
                }
            }
        }
        return Err("未能从该客户端一键导入链接中提取到有效的订阅 URL（缺少 url 参数）".to_string());
    }

    // 4. Direct HTTP/HTTPS subscription URL (single line without whitespace)
    if (lower.starts_with("http://") || lower.starts_with("https://"))
        && !trimmed.contains('\n')
        && !trimmed.contains('\r')
    {
        // Note: if it looks like an HTTP proxy share link with credentials & fragment (http://user:pass@host:port#name),
        // treat standard subscription URLs as RemoteUrl unless it clearly has user:pass AND a node fragment without path
        let looks_like_http_proxy_share = Url::parse(trimmed)
            .ok()
            .map(|u| !u.username().is_empty() && u.path() == "/" && u.fragment().is_some())
            .unwrap_or(false);
        if !looks_like_http_proxy_share {
            return Ok(ImportInput::RemoteUrl {
                url: trimmed.to_string(),
                suggested_name: None,
                preferred_ua: None,
            });
        }
    }

    // 5. Direct share link(s), Base64 nodes, INI (.conf), or YAML content pasted/scanned directly
    let first_line = trimmed.lines().find(|l| !l.trim().is_empty()).unwrap_or(trimmed).trim();
    let suggested = extract_node_name_from_uri(first_line);
    Ok(ImportInput::InlineContent {
        content: trimmed.to_string(),
        suggested_name: suggested,
    })
}

fn unwrap_sub_scheme(input: &str) -> Result<ImportInput, String> {
    let body = input
        .get(6..) // strip "sub://"
        .ok_or_else(|| "无效的小火箭 sub:// 链接".to_string())?
        .trim();
    let (before_hash, hash_remark) = match body.split_once('#') {
        Some((a, b)) => (a, Some(decode_fragment(b))),
        None => (body, None),
    };
    let (b64_part, query_remark) = match before_hash.split_once('?') {
        Some((a, qs)) => {
            let q = parse_query_str(qs);
            let rem = q
                .get("remark")
                .or_else(|| q.get("remarks"))
                .or_else(|| q.get("name"))
                .cloned()
                .filter(|s| !s.trim().is_empty());
            (a, rem)
        }
        None => (before_hash, None),
    };

    let decoded = decode_base64_flexible(b64_part)
        .ok_or_else(|| "小火箭 sub:// 链接 Base64 解码失败".to_string())?;
    let real_url = decoded.trim().to_string();
    let real_lower = real_url.to_ascii_lowercase();
    if !real_lower.starts_with("http://") && !real_lower.starts_with("https://") {
        return Err(format!("sub:// 解码结果不是有效的 HTTP(S) 订阅地址：{}", real_url));
    }

    let suggested_name = query_remark.or(hash_remark).filter(|s| !s.trim().is_empty());
    Ok(ImportInput::RemoteUrl {
        url: real_url,
        suggested_name,
        preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
    })
}

fn parse_ss_plugin_str(m: &mut Mapping, plugin_raw: &str) {
    let parts: Vec<&str> = plugin_raw.split(';').collect();
    let Some(plugin_bin) = parts.first().map(|s| s.trim().to_ascii_lowercase()) else {
        return;
    };
    let mut opts = Mapping::new();
    for kv in parts.iter().skip(1) {
        if let Some((k, v)) = kv.split_once('=') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match kl.as_str() {
                "obfs" | "mode" => insert_str(&mut opts, "mode", val),
                "obfs-host" | "host" => insert_str(&mut opts, "host", val),
                "path" => insert_str(&mut opts, "path", val),
                "tls" => insert_bool(&mut opts, "tls", val != "false" && val != "0"),
                _ => {}
            }
        } else if kv.trim().eq_ignore_ascii_case("tls") {
            insert_bool(&mut opts, "tls", true);
        }
    }
    if plugin_bin.contains("obfs") {
        insert_str(m, "plugin", "obfs");
        if !opts.is_empty() {
            m.insert(YamlValue::String("plugin-opts".to_string()), YamlValue::Mapping(opts));
        }
    } else if plugin_bin.contains("v2ray") {
        insert_str(m, "plugin", "v2ray-plugin");
        if !opts.is_empty() {
            m.insert(YamlValue::String("plugin-opts".to_string()), YamlValue::Mapping(opts));
        }
    }
}

fn parse_ss_uri(line: &str) -> Option<Mapping> {
    let body = line.strip_prefix("ss://")?.trim();
    let (main_part, name_part) = match body.split_once('#') {
        Some((a, b)) => (a, Some(decode_fragment(b))),
        None => (body, None),
    };
    let (main_no_query, query_str) = match main_part.split_once('?') {
        Some((a, q)) => (a.trim_end_matches('/'), Some(q)),
        None => (main_part.trim_end_matches('/'), None),
    };

    let (method, password, server, port) = if let Some((userinfo, hostport)) = main_no_query.split_once('@') {
        let decoded_auth = if userinfo.contains(':') {
            decode_fragment(userinfo)
        } else {
            decode_base64_flexible(userinfo)?
        };
        let (m, p) = decoded_auth.split_once(':')?;
        let parsed = Url::parse(&format!("http://{}", hostport)).ok()?;
        let host = parsed.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let port = parsed.port()?;
        (m.to_string(), p.to_string(), host, port as u64)
    } else {
        let decoded = decode_base64_flexible(main_no_query)?;
        let (auth, hostport) = decoded.rsplit_once('@')?;
        let (m, p) = auth.split_once(':')?;
        let parsed = Url::parse(&format!("http://{}", hostport)).ok()?;
        let host = parsed.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
        let port = parsed.port()?;
        (m.to_string(), p.to_string(), host, port as u64)
    };

    let mut m = Mapping::new();
    let name = name_part
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("SS-{}:{}", server, port));
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "ss");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "cipher", &method);
    insert_str(&mut m, "password", &password);
    insert_bool(&mut m, "udp", true);

    if let Some(qs) = query_str {
        let q = parse_query_str(qs);
        if let Some(plugin) = q.get("plugin").filter(|s| !s.is_empty()) {
            parse_ss_plugin_str(&mut m, plugin);
        } else if let Some(obfs) = q.get("obfs").filter(|s| !s.is_empty() && s.as_str() != "none") {
            // Shadowrocket style: ?obfs=http&obfsParam=example.com or ?obfs=websocket&path=/&obfsParam=host
            let ol = obfs.to_ascii_lowercase();
            let mut opts = Mapping::new();
            if ol == "http" || ol == "tls" {
                insert_str(&mut m, "plugin", "obfs");
                insert_str(&mut opts, "mode", &ol);
                if let Some(h) = q.get("obfsparam").filter(|s| !s.is_empty()) {
                    insert_str(&mut opts, "host", h);
                }
                m.insert(YamlValue::String("plugin-opts".to_string()), YamlValue::Mapping(opts));
            } else if ol == "websocket" || ol == "ws" {
                insert_str(&mut m, "plugin", "v2ray-plugin");
                insert_str(&mut opts, "mode", "websocket");
                if let Some(h) = q.get("obfsparam").filter(|s| !s.is_empty()) {
                    insert_str(&mut opts, "host", h);
                }
                if let Some(p) = q.get("path").filter(|s| !s.is_empty()) {
                    insert_str(&mut opts, "path", p);
                }
                if is_truthy(q.get("tls")) {
                    insert_bool(&mut opts, "tls", true);
                }
                m.insert(YamlValue::String("plugin-opts".to_string()), YamlValue::Mapping(opts));
            }
        }
    }

    Some(m)
}

/// 解析 ShadowsocksR (`ssr://`) 分享链接：
/// `ssr://base64(server:port:protocol:method:obfs:base64(password)/?obfsparam=...&protoparam=...&remarks=...&group=...)`
fn parse_ssr_uri(line: &str) -> Option<Mapping> {
    let encoded = line.strip_prefix("ssr://")?.trim();
    // Strip optional trailing #comment if any
    let encoded_core = encoded.split('#').next().unwrap_or(encoded);
    let decoded = decode_base64_flexible(encoded_core)?;

    let (main_part, query_part) = if let Some((a, b)) = decoded.split_once("/?") {
        (a, Some(b))
    } else if let Some((a, b)) = decoded.split_once('?') {
        (a.trim_end_matches('/'), Some(b))
    } else {
        (decoded.trim_end_matches('/'), None)
    };

    // Split last 5 colon-separated fields from right so IPv6 hosts like 2001:db8::1 are preserved
    let mut parts_rev = main_part.rsplitn(6, ':');
    let pass_b64 = parts_rev.next()?;
    let obfs = parts_rev.next()?.trim();
    let method = parts_rev.next()?.trim();
    let protocol = parts_rev.next()?.trim();
    let port_str = parts_rev.next()?.trim();
    let server_raw = parts_rev.next()?.trim();
    let server = server_raw.trim_matches(|c| c == '[' || c == ']');
    let port: u64 = port_str.parse().ok()?;
    let password = decode_base64_flexible(pass_b64).unwrap_or_else(|| pass_b64.to_string());

    let mut remarks = String::new();
    let mut obfs_param = String::new();
    let mut proto_param = String::new();
    if let Some(qs) = query_part {
        let q = parse_query_str(qs);
        if let Some(r) = q.get("remarks").filter(|s| !s.is_empty()) {
            remarks = decode_base64_flexible(r).unwrap_or_else(|| r.clone());
        }
        if let Some(op) = q.get("obfsparam").filter(|s| !s.is_empty()) {
            obfs_param = decode_base64_flexible(op).unwrap_or_else(|| op.clone());
        }
        if let Some(pp) = q.get("protoparam").filter(|s| !s.is_empty()) {
            proto_param = decode_base64_flexible(pp).unwrap_or_else(|| pp.clone());
        }
    }

    let name = if remarks.trim().is_empty() {
        format!("SSR-{}:{}", server, port)
    } else {
        remarks.trim().to_string()
    };

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "ssr");
    insert_str(&mut m, "server", server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "cipher", method);
    insert_str(&mut m, "password", &password);
    insert_str(&mut m, "protocol", protocol);
    if !proto_param.is_empty() {
        insert_str(&mut m, "protocol-param", &proto_param);
    }
    insert_str(&mut m, "obfs", obfs);
    if !obfs_param.is_empty() {
        insert_str(&mut m, "obfs-param", &obfs_param);
    }
    insert_bool(&mut m, "udp", true);
    Some(m)
}

/// 解析 Shadowrocket 紧凑格式 `vmess://base64(cipher:uuid@host:port)?remarks=...&obfs=websocket&path=/&obfsParam=...&tls=1`
fn parse_shadowrocket_vmess_uri(body: &str) -> Option<Mapping> {
    let (before_hash, hash_name) = match body.split_once('#') {
        Some((a, b)) => (a, Some(decode_fragment(b))),
        None => (body, None),
    };
    let (b64_part, query_str) = match before_hash.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (before_hash, None),
    };
    let decoded = if b64_part.contains('@') {
        b64_part.to_string()
    } else {
        decode_base64_flexible(b64_part)?
    };
    let (auth, hostport) = decoded.rsplit_once('@')?;
    let (cipher, uuid) = match auth.split_once(':') {
        Some((c, u)) => (c.trim(), u.trim()),
        None => ("auto", auth.trim()),
    };
    if uuid.is_empty() {
        return None;
    }
    let parsed_hp = Url::parse(&format!("http://{}", hostport)).ok()?;
    let server = parsed_hp
        .host_str()?
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    let port = parsed_hp.port()? as u64;

    let q = query_str.map(parse_query_str).unwrap_or_default();
    let name = q
        .get("remarks")
        .or_else(|| q.get("remark"))
        .cloned()
        .or(hash_name)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VMess-{}:{}", server, port));
    let alter_id = q
        .get("alterid")
        .or_else(|| q.get("aid"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "vmess");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "uuid", uuid);
    insert_u64(&mut m, "alterId", alter_id);
    insert_str(&mut m, "cipher", if cipher.is_empty() { "auto" } else { cipher });
    insert_bool(&mut m, "udp", true);

    if is_truthy(q.get("tls")) {
        insert_bool(&mut m, "tls", true);
        if let Some(sni) = q
            .get("peer")
            .or_else(|| q.get("sni"))
            .or_else(|| q.get("obfsparam"))
            .filter(|s| !s.is_empty())
        {
            insert_str(&mut m, "servername", sni);
        }
    }
    if is_truthy(q.get("allowinsecure").or_else(|| q.get("insecure"))) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }

    let obfs = q
        .get("obfs")
        .or_else(|| q.get("type"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if obfs == "websocket" || obfs == "ws" {
        insert_str(&mut m, "network", "ws");
        let mut ws_opts = Mapping::new();
        if let Some(p) = q.get("path").filter(|s| !s.is_empty()) {
            insert_str(&mut ws_opts, "path", p);
        }
        if let Some(h) = q
            .get("obfsparam")
            .or_else(|| q.get("host"))
            .filter(|s| !s.is_empty())
        {
            let mut headers = Mapping::new();
            insert_str(&mut headers, "Host", h);
            ws_opts.insert(YamlValue::String("headers".to_string()), YamlValue::Mapping(headers));
        }
        m.insert(YamlValue::String("ws-opts".to_string()), YamlValue::Mapping(ws_opts));
    } else if obfs == "grpc" {
        insert_str(&mut m, "network", "grpc");
        if let Some(sn) = q
            .get("path")
            .or_else(|| q.get("servicename"))
            .filter(|s| !s.is_empty())
        {
            let mut grpc_opts = Mapping::new();
            insert_str(&mut grpc_opts, "grpc-service-name", sn);
            m.insert(YamlValue::String("grpc-opts".to_string()), YamlValue::Mapping(grpc_opts));
        }
    } else if obfs == "h2" || obfs == "http" {
        insert_str(&mut m, "network", "h2");
    }

    Some(m)
}

fn parse_vmess_uri(line: &str) -> Option<Mapping> {
    let encoded = line.strip_prefix("vmess://")?.trim();
    if let Some(json_text) = decode_base64_flexible(encoded.split('?').next().unwrap_or(encoded)) {
        if let Ok(v) = serde_json::from_str::<JsonValue>(&json_text) {
            if v.is_object() {
                let server = v.get("add")?.as_str()?.to_string();
                let port = v
                    .get("port")
                    .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))?;
                let uuid = v.get("id")?.as_str()?.to_string();
                let alter_id = v
                    .get("aid")
                    .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())))
                    .unwrap_or(0);
                let cipher = v
                    .get("scy")
                    .and_then(|p| p.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("auto");
                let name = v
                    .get("ps")
                    .and_then(|p| p.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("VMess-{}:{}", server, port));
                let net = v.get("net").and_then(|p| p.as_str()).unwrap_or("tcp");
                let tls = v.get("tls").and_then(|p| p.as_str()).unwrap_or("");
                let sni = v.get("sni").and_then(|p| p.as_str()).unwrap_or("");
                let host = v.get("host").and_then(|p| p.as_str()).unwrap_or("");
                let path = v.get("path").and_then(|p| p.as_str()).unwrap_or("");

                let mut m = Mapping::new();
                insert_str(&mut m, "name", &name);
                insert_str(&mut m, "type", "vmess");
                insert_str(&mut m, "server", &server);
                insert_u64(&mut m, "port", port);
                insert_str(&mut m, "uuid", &uuid);
                insert_u64(&mut m, "alterId", alter_id);
                insert_str(&mut m, "cipher", cipher);
                insert_bool(&mut m, "udp", true);

                if tls.eq_ignore_ascii_case("tls") {
                    insert_bool(&mut m, "tls", true);
                    if !sni.is_empty() {
                        insert_str(&mut m, "servername", sni);
                    } else if !host.is_empty() {
                        insert_str(&mut m, "servername", host);
                    }
                }
                if let Some(fp) = v.get("fp").and_then(|p| p.as_str()).filter(|s| !s.is_empty()) {
                    insert_str(&mut m, "client-fingerprint", fp);
                }
                if net == "ws" {
                    insert_str(&mut m, "network", "ws");
                    let mut ws_opts = Mapping::new();
                    if !path.is_empty() {
                        insert_str(&mut ws_opts, "path", path);
                    }
                    if !host.is_empty() {
                        let mut headers = Mapping::new();
                        insert_str(&mut headers, "Host", host);
                        ws_opts.insert(
                            YamlValue::String("headers".to_string()),
                            YamlValue::Mapping(headers),
                        );
                    }
                    m.insert(YamlValue::String("ws-opts".to_string()), YamlValue::Mapping(ws_opts));
                } else if net == "grpc" {
                    insert_str(&mut m, "network", "grpc");
                    if !path.is_empty() {
                        let mut grpc_opts = Mapping::new();
                        insert_str(&mut grpc_opts, "grpc-service-name", path);
                        m.insert(
                            YamlValue::String("grpc-opts".to_string()),
                            YamlValue::Mapping(grpc_opts),
                        );
                    }
                } else if net == "h2" {
                    insert_str(&mut m, "network", "h2");
                }
                return Some(m);
            }
        }
    }
    parse_shadowrocket_vmess_uri(encoded)
}

fn attach_transport_from_query(m: &mut Mapping, q: &HashMap<String, String>) {
    let net = q
        .get("type")
        .or_else(|| q.get("obfs"))
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| "tcp".to_string());
    match net.as_str() {
        "ws" | "websocket" => {
            insert_str(m, "network", "ws");
            let mut ws_opts = Mapping::new();
            if let Some(p) = q.get("path").filter(|s| !s.is_empty()) {
                insert_str(&mut ws_opts, "path", p);
            }
            if let Some(h) = q
                .get("host")
                .or_else(|| q.get("obfsparam"))
                .filter(|s| !s.is_empty())
            {
                let mut headers = Mapping::new();
                insert_str(&mut headers, "Host", h);
                ws_opts.insert(YamlValue::String("headers".to_string()), YamlValue::Mapping(headers));
            }
            m.insert(YamlValue::String("ws-opts".to_string()), YamlValue::Mapping(ws_opts));
        }
        "grpc" => {
            insert_str(m, "network", "grpc");
            if let Some(sn) = q
                .get("servicename")
                .or_else(|| q.get("path"))
                .filter(|s| !s.is_empty())
            {
                let mut grpc_opts = Mapping::new();
                insert_str(&mut grpc_opts, "grpc-service-name", sn);
                m.insert(YamlValue::String("grpc-opts".to_string()), YamlValue::Mapping(grpc_opts));
            }
        }
        "httpupgrade" | "h2" => {
            insert_str(m, "network", "h2");
        }
        _ => {}
    }
}

fn attach_alpn(m: &mut Mapping, alpn_str: &str) {
    let arr: Vec<YamlValue> = alpn_str
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| YamlValue::String(s.to_string()))
        .collect();
    if !arr.is_empty() {
        m.insert(YamlValue::String("alpn".to_string()), YamlValue::Sequence(arr));
    }
}

fn parse_vless_uri(line: &str) -> Option<Mapping> {
    let u = Url::parse(line.trim()).ok()?;
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443) as u64;
    let uuid = decode_fragment(u.username());
    if uuid.is_empty() {
        return None;
    }
    let q = query_map(&u);
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("VLESS-{}:{}", server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "vless");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "uuid", &uuid);
    insert_bool(&mut m, "udp", true);

    if let Some(flow) = q.get("flow").filter(|s| !s.is_empty()) {
        insert_str(&mut m, "flow", flow);
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        insert_str(&mut m, "client-fingerprint", fp);
    }
    let sec = q.get("security").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
    let tls_flag = is_truthy(q.get("tls"));
    if sec == "tls" || sec == "reality" || tls_flag {
        insert_bool(&mut m, "tls", true);
        if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
            insert_str(&mut m, "servername", sni);
        }
    }
    if sec == "reality" {
        let mut reality = Mapping::new();
        if let Some(pbk) = q.get("pbk").filter(|s| !s.is_empty()) {
            insert_str(&mut reality, "public-key", pbk);
        }
        if let Some(sid) = q.get("sid").filter(|s| !s.is_empty()) {
            insert_str(&mut reality, "short-id", sid);
        }
        m.insert(YamlValue::String("reality-opts".to_string()), YamlValue::Mapping(reality));
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        attach_alpn(&mut m, alpn);
    }
    if is_truthy(q.get("allowinsecure").or_else(|| q.get("insecure"))) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }
    attach_transport_from_query(&mut m, &q);
    Some(m)
}

fn parse_trojan_uri(line: &str) -> Option<Mapping> {
    let u = Url::parse(line.trim()).ok()?;
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443) as u64;
    let password = decode_fragment(u.username());
    if password.is_empty() {
        return None;
    }
    let q = query_map(&u);
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Trojan-{}:{}", server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "trojan");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "password", &password);
    insert_bool(&mut m, "udp", true);
    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
        insert_str(&mut m, "sni", sni);
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        insert_str(&mut m, "client-fingerprint", fp);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        attach_alpn(&mut m, alpn);
    }
    if is_truthy(q.get("allowinsecure").or_else(|| q.get("insecure"))) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }
    attach_transport_from_query(&mut m, &q);
    Some(m)
}

fn parse_anytls_uri(line: &str) -> Option<Mapping> {
    let u = Url::parse(line.trim()).ok()?;
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443) as u64;
    let password = decode_fragment(u.username());
    if password.is_empty() {
        return None;
    }
    let q = query_map(&u);
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("AnyTLS-{}:{}", server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "anytls");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "password", &password);
    insert_bool(&mut m, "udp", true);

    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
        insert_str(&mut m, "sni", sni);
    }
    if let Some(fp) = q.get("fp").filter(|s| !s.is_empty()) {
        insert_str(&mut m, "client-fingerprint", fp);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        attach_alpn(&mut m, alpn);
    }
    if is_truthy(q.get("insecure").or_else(|| q.get("allowinsecure"))) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }
    Some(m)
}

fn parse_hysteria2_uri(line: &str) -> Option<Mapping> {
    let normalized = if let Some(stripped) = line.strip_prefix("hy2://") {
        format!("hysteria2://{}", stripped)
    } else {
        line.to_string()
    };
    let u = Url::parse(normalized.trim()).ok()?;
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443) as u64;
    let password = decode_fragment(u.username());
    let q = query_map(&u);
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("Hy2-{}:{}", server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "hysteria2");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "password", &password);
    if let Some(ports) = q.get("mport").or_else(|| q.get("ports")).filter(|s| !s.is_empty()) {
        insert_str(&mut m, "ports", ports);
    }
    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
        insert_str(&mut m, "sni", sni);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        attach_alpn(&mut m, alpn);
    }
    if let Some(obfs) = q.get("obfs").filter(|s| !s.is_empty() && s.as_str() != "none") {
        insert_str(&mut m, "obfs", obfs);
        if let Some(op) = q.get("obfs-password").or_else(|| q.get("obfspassword")) {
            insert_str(&mut m, "obfs-password", op);
        }
    }
    if is_truthy(q.get("insecure").or_else(|| q.get("allowinsecure"))) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }
    Some(m)
}

fn parse_tuic_uri(line: &str) -> Option<Mapping> {
    let u = Url::parse(line.trim()).ok()?;
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(443) as u64;
    let uuid = decode_fragment(u.username());
    let password = u.password().map(decode_fragment).unwrap_or_default();
    let q = query_map(&u);
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("TUIC-{}:{}", server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", "tuic");
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    insert_str(&mut m, "uuid", &uuid);
    if !password.is_empty() {
        insert_str(&mut m, "password", &password);
    }
    if let Some(sni) = q.get("sni").or_else(|| q.get("peer")).filter(|s| !s.is_empty()) {
        insert_str(&mut m, "sni", sni);
    }
    if let Some(alpn) = q.get("alpn").filter(|s| !s.is_empty()) {
        attach_alpn(&mut m, alpn);
    }
    if let Some(cc) = q
        .get("congestion_control")
        .or_else(|| q.get("congestion-control"))
        .filter(|s| !s.is_empty())
    {
        insert_str(&mut m, "congestion-controller", cc);
    }
    if is_truthy(
        q.get("allow_insecure")
            .or_else(|| q.get("allowinsecure"))
            .or_else(|| q.get("insecure")),
    ) {
        insert_bool(&mut m, "skip-cert-verify", true);
    }
    Some(m)
}

fn parse_basic_proxy_uri(line: &str) -> Option<Mapping> {
    let trimmed = line.trim();
    // Shadowrocket socks://base64(user:pass@host:port)#name support
    if let Some(body) = trimmed.strip_prefix("socks://") {
        let (main_part, frag) = match body.split_once('#') {
            Some((a, b)) => (a, Some(decode_fragment(b))),
            None => (body, None),
        };
        let core = main_part.split('?').next().unwrap_or(main_part);
        if !core.contains(':') && !core.contains('@') {
            if let Some(decoded) = decode_base64_flexible(core) {
                let rebuilt = if let Some(ref f) = frag {
                    format!("socks5://{}#{}", decoded.trim(), f)
                } else {
                    format!("socks5://{}", decoded.trim())
                };
                if let Some(res) = parse_basic_proxy_uri(&rebuilt) {
                    return Some(res);
                }
            }
        }
    }

    let u = Url::parse(trimmed).ok()?;
    let scheme = u.scheme().to_ascii_lowercase();
    let proxy_type = match scheme.as_str() {
        "socks" | "socks5" => "socks5",
        "http" | "https" => "http",
        _ => return None,
    };
    if proxy_type == "http" {
        let before_frag = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let has_non_root_path = !u.path().is_empty() && u.path() != "/";
        if has_non_root_path
            || u.query().is_some()
            || before_frag.contains(',')
            || before_frag.chars().any(|c| c.is_whitespace())
        {
            return None;
        }
    }
    let server = u.host_str()?.trim_matches(|c| c == '[' || c == ']').to_string();
    let port = u.port().unwrap_or(if proxy_type == "socks5" { 1080 } else { 8080 }) as u64;
    let name = u
        .fragment()
        .map(decode_fragment)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("{}-{}:{}", proxy_type.to_uppercase(), server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "type", proxy_type);
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);
    if !u.username().is_empty() {
        insert_str(&mut m, "username", &decode_fragment(u.username()));
    }
    if let Some(pw) = u.password() {
        insert_str(&mut m, "password", &decode_fragment(pw));
    }
    if scheme == "https" {
        insert_bool(&mut m, "tls", true);
    }
    Some(m)
}

fn parse_share_uri(line: &str) -> Option<Mapping> {
    let l = line.trim();
    if l.starts_with("ssr://") {
        parse_ssr_uri(l)
    } else if l.starts_with("ss://") {
        parse_ss_uri(l)
    } else if l.starts_with("vmess://") {
        parse_vmess_uri(l)
    } else if l.starts_with("vless://") {
        parse_vless_uri(l)
    } else if l.starts_with("trojan://") {
        parse_trojan_uri(l)
    } else if l.starts_with("anytls://") {
        parse_anytls_uri(l)
    } else if l.starts_with("hysteria2://") || l.starts_with("hy2://") {
        parse_hysteria2_uri(l)
    } else if l.starts_with("tuic://") {
        parse_tuic_uri(l)
    } else if l.starts_with("socks://")
        || l.starts_with("socks5://")
        || l.starts_with("http://")
        || l.starts_with("https://")
    {
        parse_basic_proxy_uri(l)
    } else {
        None
    }
}

/// 解析 Shadowrocket / Surfboard / Surge / Loon INI 风格 `.conf` 配置中的
/// `[Proxy]`、`[Remote Proxy]`、`[Proxy Group]`、`[Rule]`、`[Host]`
type IniProxyGroup = (String, String, Vec<String>, Option<String>, Option<u64>);

struct ParsedIniConfig {
    nodes: Vec<Mapping>,
    groups: Vec<IniProxyGroup>,
    rules: Vec<String>,
    hosts: Mapping,
}

fn is_safe_alias_hostname(host: &str) -> bool {
    let clean = host.trim().trim_matches(|c| c == '[' || c == ']');
    !clean.is_empty()
        && !clean.contains('*')
        && !clean.contains(' ')
        && !clean.starts_with("server:")
        && !clean.starts_with('%')
}

fn extract_ini_host_alias(line: &str, hosts: &mut Mapping) {
    let Some((lhs_raw, rhs_raw)) = line.split_once('=') else {
        return;
    };
    let lhs = lhs_raw.trim().to_ascii_lowercase();
    let rhs = rhs_raw.trim().trim_matches('"').trim_matches('\'').trim();
    if is_safe_alias_hostname(&lhs) && is_safe_alias_hostname(rhs) {
        insert_str(hosts, &lhs, rhs);
    }
}

fn extract_qx_dns_alias(line: &str, hosts: &mut Mapping) {
    let Some((k_raw, v_raw)) = line.split_once('=') else {
        return;
    };
    if !k_raw.trim().eq_ignore_ascii_case("alias") {
        return;
    }
    let val = v_raw.trim();
    if let Some(rest) = val.strip_prefix('/') {
        let mut parts = rest.split('/');
        if let (Some(src), Some(dst)) = (parts.next(), parts.next()) {
            let src_clean = src.trim().to_ascii_lowercase();
            let dst_clean = dst.trim();
            if is_safe_alias_hostname(&src_clean) && is_safe_alias_hostname(dst_clean) {
                insert_str(hosts, &src_clean, dst_clean);
            }
        }
    }
}

/// 从 Loon `[Remote Proxy]` 或 Quantumult X `[server_remote]` 提取远程代理订阅链接：`(名称, URL)`
pub fn extract_remote_proxy_sub_urls(raw: &str) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        if section == "remote proxy" {
            if let Some((name_raw, rhs_raw)) = trimmed.split_once('=') {
                let name = name_raw.trim();
                let parts = split_csv_respecting_quotes(rhs_raw);
                if let Some(first_url) = parts.first() {
                    let lower = first_url.to_ascii_lowercase();
                    if (lower.starts_with("https://") || lower.starts_with("http://"))
                        && Url::parse(first_url).is_ok()
                    {
                        out.push((name.to_string(), first_url.to_string()));
                    }
                }
            }
        } else if section == "server_remote" {
            let parts = split_csv_respecting_quotes(trimmed);
            if let Some(first_url) = parts.first() {
                let lower = first_url.to_ascii_lowercase();
                if (lower.starts_with("https://") || lower.starts_with("http://"))
                    && Url::parse(first_url).is_ok()
                {
                    let mut disabled = false;
                    let mut tag = String::new();
                    for p in parts.iter().skip(1) {
                        if let Some((k, v)) = p.split_once('=') {
                            let kl = k.trim().to_ascii_lowercase();
                            let vl = v.trim().trim_matches('"');
                            if kl == "enabled" && (vl.eq_ignore_ascii_case("false") || vl == "0") {
                                disabled = true;
                            } else if kl == "tag" {
                                tag = vl.to_string();
                            }
                        }
                    }
                    if !disabled {
                        out.push((tag, first_url.to_string()));
                    }
                }
            }
        }
    }
    out
}

fn parse_surge_loon_conf_parts(raw: &str) -> Option<ParsedIniConfig> {
    let has_ini_section = raw.lines().any(|l| {
        let t = l.trim().to_ascii_lowercase();
        matches!(
            t.as_str(),
            "[proxy]" | "[remote proxy]" | "[proxy group]" | "[rule]"
        ) || t.starts_with("#!managed-config")
    });
    if !has_ini_section {
        return None;
    }

    let mut section = String::new();
    let mut nodes: Vec<Mapping> = Vec::new();
    let mut raw_groups: Vec<IniProxyGroup> = Vec::new();
    let mut raw_rules: Vec<String> = Vec::new();
    let mut hosts = Mapping::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        match section.as_str() {
            "proxy" => {
                if let Some(node) = parse_ini_proxy_line(trimmed) {
                    nodes.push(node);
                }
            }
            "host" => {
                extract_ini_host_alias(trimmed, &mut hosts);
            }
            "proxy group" => {
                if let Some(g) = parse_ini_group_line(trimmed) {
                    raw_groups.push(g);
                }
            }
            "rule" => {
                if let Some(r) = convert_ini_rule_line(trimmed) {
                    raw_rules.push(r);
                }
            }
            _ => {}
        }
    }

    Some(ParsedIniConfig {
        nodes,
        groups: raw_groups,
        rules: raw_rules,
        hosts,
    })
}

fn parse_surge_surfboard_conf(raw: &str) -> Option<Result<String, String>> {
    let parsed = parse_surge_loon_conf_parts(raw)?;
    if parsed.nodes.is_empty() {
        return None;
    }
    Some(build_yaml_from_ini_full(
        parsed.nodes,
        parsed.groups,
        parsed.rules,
        Some(parsed.hosts),
    ))
}

/// 将从 Loon `[Remote Proxy]` 或 QX `[server_remote]` 拉取到的节点与 hosts 合并回原配置
pub fn merge_ini_or_qx_remote_conf(
    raw: &str,
    mut remote_nodes: Vec<Mapping>,
    remote_hosts: Option<Mapping>,
    allow_insecure_nodes: bool,
) -> Result<(String, usize), String> {
    let mut parsed = parse_surge_loon_conf_parts(raw)
        .or_else(|| parse_quantumult_x_conf_parts(raw))
        .ok_or_else(|| "未能识别为有效的 Loon / Quantumult X 配置".to_string())?;
    parsed.nodes.append(&mut remote_nodes);
    if parsed.nodes.is_empty() {
        return Err("配置与远程节点订阅中均未包含可用节点".to_string());
    }
    if let Some(rh) = remote_hosts {
        for (k, v) in rh {
            parsed.hosts.entry(k).or_insert(v);
        }
    }
    let yaml_str = build_yaml_from_ini_full(
        parsed.nodes,
        parsed.groups,
        parsed.rules,
        Some(parsed.hosts),
    )?;
    let mut doc: YamlValue = serde_yaml::from_str(&yaml_str)
        .map_err(|e| format!("解析合并后的配置失败: {}", e))?;
    let stripped = crate::profile::sanitize_untrusted_subscription_doc_with_options(
        &mut doc,
        allow_insecure_nodes,
    );
    let out = serde_yaml::to_string(&doc)
        .map_err(|e| format!("序列化 YAML 配置失败: {}", e))?;
    Ok((out, stripped))
}

fn attach_ini_transport(
    m: &mut Mapping,
    kv: &HashMap<String, String>,
    allow_sni_key: &str,
) {
    let transport = kv
        .get("transport")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let is_ws = is_truthy(kv.get("ws")) || transport == "ws" || transport == "wss";
    if is_ws {
        insert_str(m, "network", "ws");
        let mut ws_opts = Mapping::new();
        if let Some(p) = kv
            .get("ws-path")
            .or_else(|| kv.get("path"))
            .or_else(|| kv.get("obfs-uri"))
            .filter(|s| !s.is_empty())
        {
            insert_str(&mut ws_opts, "path", p);
        }
        let mut headers = Mapping::new();
        if let Some(wh) = kv.get("ws-headers").filter(|s| !s.is_empty()) {
            for item in wh.split('|') {
                if let Some((hk, hv)) = item.split_once(':') {
                    insert_str(&mut headers, hk.trim(), hv.trim());
                }
            }
        }
        if headers.is_empty() {
            if let Some(host) = kv
                .get("host")
                .or_else(|| kv.get("obfs-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut headers, "Host", host);
            }
        }
        if !headers.is_empty() {
            ws_opts.insert(
                YamlValue::String("headers".to_string()),
                YamlValue::Mapping(headers),
            );
        }
        m.insert(
            YamlValue::String("ws-opts".to_string()),
            YamlValue::Mapping(ws_opts),
        );
    } else if transport == "grpc" {
        insert_str(m, "network", "grpc");
        if let Some(svc) = kv
            .get("grpc-service-name")
            .or_else(|| kv.get("service-name"))
            .or_else(|| kv.get("path"))
            .filter(|s| !s.is_empty())
        {
            let mut grpc_opts = Mapping::new();
            insert_str(&mut grpc_opts, "grpc-service-name", svc);
            m.insert(
                YamlValue::String("grpc-opts".to_string()),
                YamlValue::Mapping(grpc_opts),
            );
        }
    } else if transport == "http" {
        insert_str(m, "network", "http");
        let mut http_opts = Mapping::new();
        if let Some(p) = kv
            .get("path")
            .or_else(|| kv.get("obfs-uri"))
            .filter(|s| !s.is_empty())
        {
            http_opts.insert(
                YamlValue::String("path".to_string()),
                YamlValue::Sequence(vec![YamlValue::String(p.clone())]),
            );
        }
        if let Some(host) = kv
            .get("host")
            .or_else(|| kv.get("obfs-host"))
            .filter(|s| !s.is_empty())
        {
            let mut headers = Mapping::new();
            headers.insert(
                YamlValue::String("Host".to_string()),
                YamlValue::Sequence(vec![YamlValue::String(host.clone())]),
            );
            http_opts.insert(
                YamlValue::String("headers".to_string()),
                YamlValue::Mapping(headers),
            );
        }
        m.insert(
            YamlValue::String("http-opts".to_string()),
            YamlValue::Mapping(http_opts),
        );
    }

    if transport == "wss" || is_truthy(kv.get("tls")) || is_truthy(kv.get("over-tls")) {
        insert_bool(m, "tls", true);
        if let Some(sni) = kv
            .get("sni")
            .or_else(|| kv.get("servername"))
            .or_else(|| kv.get("tls-name"))
            .or_else(|| kv.get("tls-host"))
            .filter(|s| !s.is_empty())
        {
            insert_str(m, allow_sni_key, sni);
        }
    }
}

fn parse_ini_proxy_line(line: &str) -> Option<Mapping> {
    let (name_raw, rhs) = line.split_once('=')?;
    let name = name_raw.trim();
    if name.is_empty() {
        return None;
    }
    let parts = split_csv_respecting_quotes(rhs);
    if parts.is_empty() {
        return None;
    }
    let ptype_raw = parts[0].to_ascii_lowercase();
    if matches!(
        ptype_raw.as_str(),
        "direct"
            | "reject"
            | "reject-tinygif"
            | "reject-drop"
            | "reject-no-drop"
            | "reject-img"
            | "reject-dict"
            | "reject-array"
            | "reject-200"
    ) {
        return None;
    }
    if parts.len() < 3 {
        return None;
    }
    let server = parts[1].trim_matches(|c| c == '[' || c == ']');
    let port: u64 = parts[2].parse().ok()?;

    let mut kv: HashMap<String, String> = HashMap::new();
    let mut positional: Vec<String> = Vec::new();
    for p in parts.iter().skip(3) {
        if let Some((k, v)) = p.split_once('=') {
            kv.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            );
        } else {
            positional.push(p.trim().trim_matches('"').trim_matches('\'').to_string());
        }
    }

    let mut m = Mapping::new();
    insert_str(&mut m, "name", name);
    insert_str(&mut m, "server", server);
    insert_u64(&mut m, "port", port);

    match ptype_raw.as_str() {
        "ss" | "custom" | "shadowsocks" => {
            insert_str(&mut m, "type", "ss");
            let has_kv_cipher = kv.contains_key("encrypt-method")
                || kv.contains_key("method")
                || kv.contains_key("cipher");
            let cipher = kv
                .get("encrypt-method")
                .or_else(|| kv.get("method"))
                .or_else(|| kv.get("cipher"))
                .cloned()
                .or_else(|| positional.first().cloned())
                .unwrap_or_else(|| "aes-256-gcm".to_string());
            let password = kv
                .get("password")
                .cloned()
                .or_else(|| {
                    if has_kv_cipher {
                        positional.first().cloned()
                    } else {
                        positional.get(1).cloned()
                    }
                })
                .unwrap_or_default();
            insert_str(&mut m, "cipher", &cipher);
            insert_str(&mut m, "password", &password);
            let udp_val = kv.get("udp-relay").or_else(|| kv.get("udp"));
            insert_bool(&mut m, "udp", !is_falsy(udp_val));
            if is_truthy(kv.get("tfo").or_else(|| kv.get("fast-open"))) {
                insert_bool(&mut m, "tfo", true);
            }
            if let Some(obfs) = kv
                .get("obfs")
                .or_else(|| kv.get("obfs-name"))
                .filter(|s| !s.is_empty() && s.as_str() != "none")
            {
                let obfs_lower = obfs.to_ascii_lowercase();
                if obfs_lower == "http" || obfs_lower == "tls" {
                    insert_str(&mut m, "plugin", "obfs");
                    let mut opts = Mapping::new();
                    insert_str(&mut opts, "mode", &obfs_lower);
                    if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                        insert_str(&mut opts, "host", h);
                    }
                    m.insert(
                        YamlValue::String("plugin-opts".to_string()),
                        YamlValue::Mapping(opts),
                    );
                } else if obfs_lower == "ws" || obfs_lower == "wss" || obfs_lower == "websocket" {
                    insert_str(&mut m, "plugin", "v2ray-plugin");
                    let mut opts = Mapping::new();
                    insert_str(&mut opts, "mode", "websocket");
                    if obfs_lower == "wss" || is_truthy(kv.get("tls")) {
                        insert_bool(&mut opts, "tls", true);
                    }
                    if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                        insert_str(&mut opts, "host", h);
                    }
                    if let Some(p) = kv.get("obfs-uri").or_else(|| kv.get("path")).filter(|s| !s.is_empty()) {
                        insert_str(&mut opts, "path", p);
                    }
                    m.insert(
                        YamlValue::String("plugin-opts".to_string()),
                        YamlValue::Mapping(opts),
                    );
                }
            }
        }
        "ssr" | "shadowsocksr" => {
            insert_str(&mut m, "type", "ssr");
            let has_kv_cipher = kv.contains_key("encrypt-method") || kv.contains_key("method");
            let cipher = kv
                .get("encrypt-method")
                .or_else(|| kv.get("method"))
                .cloned()
                .or_else(|| positional.first().cloned())
                .unwrap_or_else(|| "aes-256-cfb".to_string());
            let password = kv
                .get("password")
                .cloned()
                .or_else(|| {
                    if has_kv_cipher {
                        positional.first().cloned()
                    } else {
                        positional.get(1).cloned()
                    }
                })
                .unwrap_or_default();
            insert_str(&mut m, "cipher", &cipher);
            insert_str(&mut m, "password", &password);
            insert_str(
                &mut m,
                "protocol",
                kv.get("protocol").map(String::as_str).unwrap_or("origin"),
            );
            if let Some(pp) = kv.get("protocol-param").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "protocol-param", pp);
            }
            insert_str(
                &mut m,
                "obfs",
                kv.get("obfs").map(String::as_str).unwrap_or("plain"),
            );
            if let Some(op) = kv.get("obfs-param").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "obfs-param", op);
            }
            insert_bool(&mut m, "udp", true);
        }
        "vmess" | "vless" => {
            insert_str(&mut m, "type", &ptype_raw);
            let (loon_cipher, pos_uuid) = if ptype_raw == "vmess" && positional.len() >= 2 {
                (Some(positional[0].clone()), Some(positional[1].clone()))
            } else {
                (None, positional.first().cloned())
            };
            let uuid = kv
                .get("username")
                .or_else(|| kv.get("uuid"))
                .cloned()
                .or(pos_uuid)?;
            insert_str(&mut m, "uuid", &uuid);
            if ptype_raw == "vmess" {
                let aid = kv.get("alterid").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                insert_u64(&mut m, "alterId", aid);
                insert_str(
                    &mut m,
                    "cipher",
                    kv.get("encrypt-method")
                        .or_else(|| kv.get("cipher"))
                        .or_else(|| kv.get("method"))
                        .map(String::as_str)
                        .or(loon_cipher.as_deref())
                        .unwrap_or("auto"),
                );
            } else {
                if let Some(flow) = kv.get("flow").filter(|s| !s.is_empty()) {
                    insert_str(&mut m, "flow", flow);
                }
                if let Some(pbk) = kv
                    .get("public-key")
                    .or_else(|| kv.get("reality-public-key"))
                    .filter(|s| !s.is_empty())
                {
                    insert_bool(&mut m, "tls", true);
                    let mut ropts = Mapping::new();
                    insert_str(&mut ropts, "public-key", pbk);
                    if let Some(sid) = kv
                        .get("short-id")
                        .or_else(|| kv.get("reality-short-id"))
                        .filter(|s| !s.is_empty())
                    {
                        insert_str(&mut ropts, "short-id", sid);
                    }
                    m.insert(
                        YamlValue::String("reality-opts".to_string()),
                        YamlValue::Mapping(ropts),
                    );
                    if let Some(sni) = kv
                        .get("sni")
                        .or_else(|| kv.get("servername"))
                        .or_else(|| kv.get("tls-name"))
                        .filter(|s| !s.is_empty())
                    {
                        insert_str(&mut m, "servername", sni);
                    }
                }
            }
            if let Some(fp) = kv
                .get("client-fingerprint")
                .or_else(|| kv.get("fp"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "client-fingerprint", fp);
            }
            let udp_val = kv.get("udp-relay").or_else(|| kv.get("udp"));
            insert_bool(&mut m, "udp", !is_falsy(udp_val));
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
            attach_ini_transport(&mut m, &kv, "servername");
        }
        "trojan" => {
            insert_str(&mut m, "type", "trojan");
            let pw = kv
                .get("password")
                .cloned()
                .or_else(|| positional.first().cloned())?;
            insert_str(&mut m, "password", &pw);
            let udp_val = kv.get("udp-relay").or_else(|| kv.get("udp"));
            insert_bool(&mut m, "udp", !is_falsy(udp_val));
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-name"))
                .or_else(|| kv.get("tls-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
            attach_ini_transport(&mut m, &kv, "sni");
        }
        "anytls" => {
            insert_str(&mut m, "type", "anytls");
            let pw = kv
                .get("password")
                .cloned()
                .or_else(|| positional.first().cloned())?;
            insert_str(&mut m, "password", &pw);
            let udp_val = kv.get("udp-relay").or_else(|| kv.get("udp"));
            insert_bool(&mut m, "udp", !is_falsy(udp_val));
            if is_truthy(kv.get("tfo").or_else(|| kv.get("fast-open"))) {
                insert_bool(&mut m, "tfo", true);
            }
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-name"))
                .or_else(|| kv.get("tls-host"))
                .or_else(|| kv.get("servername"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(fp) = kv
                .get("client-fingerprint")
                .or_else(|| kv.get("fp"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "client-fingerprint", fp);
            }
            if let Some(alpn) = kv.get("alpn").filter(|s| !s.is_empty()) {
                attach_alpn(&mut m, alpn);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "hysteria2" | "hy2" => {
            insert_str(&mut m, "type", "hysteria2");
            let pw = kv
                .get("password")
                .or_else(|| kv.get("auth"))
                .cloned()
                .or_else(|| positional.first().cloned())
                .unwrap_or_default();
            insert_str(&mut m, "password", &pw);
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-name"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(ports) = kv
                .get("ports")
                .or_else(|| kv.get("port-hopping"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "ports", ports);
            }
            if let Some(obfs) = kv.get("obfs").filter(|s| !s.is_empty() && s.as_str() != "none") {
                insert_str(&mut m, "obfs", obfs);
                if let Some(op) = kv.get("obfs-password") {
                    insert_str(&mut m, "obfs-password", op);
                }
            } else if let Some(op) = kv.get("obfs-password").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "obfs", "salamander");
                insert_str(&mut m, "obfs-password", op);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "tuic" | "tuic-v5" => {
            insert_str(&mut m, "type", "tuic");
            if let Some(u) = kv
                .get("uuid")
                .or_else(|| kv.get("token"))
                .cloned()
                .or_else(|| positional.first().cloned())
            {
                insert_str(&mut m, "uuid", &u);
            }
            if let Some(p) = kv
                .get("password")
                .cloned()
                .or_else(|| positional.get(1).cloned())
            {
                insert_str(&mut m, "password", &p);
            }
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-name"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(alpn) = kv.get("alpn").filter(|s| !s.is_empty()) {
                attach_alpn(&mut m, alpn);
            }
            if let Some(cc) = kv
                .get("congestion-controller")
                .or_else(|| kv.get("congestion-control"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "congestion-controller", cc);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "socks5" | "socks5-tls" | "http" | "https" => {
            let clash_type = if ptype_raw.starts_with("socks5") {
                "socks5"
            } else {
                "http"
            };
            insert_str(&mut m, "type", clash_type);
            if let Some(u) = kv
                .get("username")
                .cloned()
                .or_else(|| positional.first().cloned())
            {
                if !u.is_empty() {
                    insert_str(&mut m, "username", &u);
                }
            }
            if let Some(p) = kv
                .get("password")
                .cloned()
                .or_else(|| positional.get(1).cloned())
            {
                if !p.is_empty() {
                    insert_str(&mut m, "password", &p);
                }
            }
            if ptype_raw == "https"
                || ptype_raw == "socks5-tls"
                || is_truthy(kv.get("tls"))
                || is_truthy(kv.get("over-tls"))
            {
                insert_bool(&mut m, "tls", true);
            }
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-name"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        _ => return None,
    }

    Some(m)
}

fn parse_qx_server_line(line: &str) -> Option<Mapping> {
    let (proto_raw, rhs) = line.split_once('=')?;
    let ptype = proto_raw.trim().to_ascii_lowercase();
    if !matches!(
        ptype.as_str(),
        "anytls"
            | "shadowsocks"
            | "ss"
            | "shadowsocksr"
            | "ssr"
            | "vmess"
            | "vless"
            | "trojan"
            | "http"
            | "https"
            | "socks5"
            | "tuic"
            | "hysteria2"
            | "hy2"
    ) {
        return None;
    }

    let parts = split_csv_respecting_quotes(rhs);
    let (server, port) = parse_host_port_token(parts.first()?)?;

    let mut kv: HashMap<String, String> = HashMap::new();
    for p in parts.iter().skip(1) {
        if let Some((k, v)) = p.split_once('=') {
            kv.insert(
                k.trim().to_ascii_lowercase(),
                v.trim().trim_matches('"').trim_matches('\'').to_string(),
            );
        }
    }

    let name = kv
        .get("tag")
        .filter(|s| !s.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| format!("{}-{}:{}", ptype.to_uppercase(), server, port));

    let mut m = Mapping::new();
    insert_str(&mut m, "name", &name);
    insert_str(&mut m, "server", &server);
    insert_u64(&mut m, "port", port);

    match ptype.as_str() {
        "anytls" => {
            insert_str(&mut m, "type", "anytls");
            let pw = kv.get("password")?.clone();
            insert_str(&mut m, "password", &pw);
            insert_bool(&mut m, "udp", !is_falsy(kv.get("udp-relay")));
            if is_truthy(kv.get("fast-open")) {
                insert_bool(&mut m, "tfo", true);
            }
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-host"))
                .or_else(|| kv.get("obfs-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(fp) = kv
                .get("client-fingerprint")
                .or_else(|| kv.get("fingerprint"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "client-fingerprint", fp);
            }
            if let Some(alpn) = kv
                .get("alpn")
                .or_else(|| kv.get("tls-alpn"))
                .filter(|s| !s.is_empty())
            {
                attach_alpn(&mut m, alpn);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "shadowsocks" | "ss" | "shadowsocksr" | "ssr" => {
            if ptype == "shadowsocksr" || ptype == "ssr" || kv.contains_key("ssr-protocol") {
                insert_str(&mut m, "type", "ssr");
                insert_str(
                    &mut m,
                    "cipher",
                    kv.get("method").map(String::as_str).unwrap_or("aes-256-cfb"),
                );
                insert_str(
                    &mut m,
                    "password",
                    kv.get("password").map(String::as_str).unwrap_or_default(),
                );
                insert_str(
                    &mut m,
                    "protocol",
                    kv.get("ssr-protocol").map(String::as_str).unwrap_or("origin"),
                );
                if let Some(pp) = kv.get("ssr-protocol-param").filter(|s| !s.is_empty()) {
                    insert_str(&mut m, "protocol-param", pp);
                }
                insert_str(
                    &mut m,
                    "obfs",
                    kv.get("obfs").map(String::as_str).unwrap_or("plain"),
                );
                if let Some(op) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                    insert_str(&mut m, "obfs-param", op);
                }
                insert_bool(&mut m, "udp", !is_falsy(kv.get("udp-relay")));
            } else {
                insert_str(&mut m, "type", "ss");
                insert_str(
                    &mut m,
                    "cipher",
                    kv.get("method").map(String::as_str).unwrap_or("aes-256-gcm"),
                );
                insert_str(
                    &mut m,
                    "password",
                    kv.get("password").map(String::as_str).unwrap_or_default(),
                );
                insert_bool(&mut m, "udp", !is_falsy(kv.get("udp-relay")));
                if is_truthy(kv.get("fast-open")) {
                    insert_bool(&mut m, "tfo", true);
                }
                if let Some(obfs) = kv.get("obfs").filter(|s| !s.is_empty() && s.as_str() != "none")
                {
                    let obfs_lower = obfs.to_ascii_lowercase();
                    if obfs_lower == "http" || obfs_lower == "tls" {
                        insert_str(&mut m, "plugin", "obfs");
                        let mut opts = Mapping::new();
                        insert_str(&mut opts, "mode", &obfs_lower);
                        if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                            insert_str(&mut opts, "host", h);
                        }
                        m.insert(
                            YamlValue::String("plugin-opts".to_string()),
                            YamlValue::Mapping(opts),
                        );
                    } else if obfs_lower == "ws" || obfs_lower == "wss" {
                        insert_str(&mut m, "plugin", "v2ray-plugin");
                        let mut opts = Mapping::new();
                        insert_str(&mut opts, "mode", "websocket");
                        if obfs_lower == "wss" {
                            insert_bool(&mut opts, "tls", true);
                        }
                        if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                            insert_str(&mut opts, "host", h);
                        }
                        if let Some(p) = kv.get("obfs-uri").filter(|s| !s.is_empty()) {
                            insert_str(&mut opts, "path", p);
                        }
                        if is_ini_skip_cert(&kv) {
                            insert_bool(&mut opts, "skip-cert-verify", true);
                        }
                        m.insert(
                            YamlValue::String("plugin-opts".to_string()),
                            YamlValue::Mapping(opts),
                        );
                    }
                }
            }
        }
        "vmess" | "vless" => {
            insert_str(&mut m, "type", &ptype);
            let uuid = kv
                .get("password")
                .or_else(|| kv.get("uuid"))
                .filter(|s| !s.is_empty())?
                .clone();
            insert_str(&mut m, "uuid", &uuid);
            if ptype == "vmess" {
                let aid = if is_falsy(kv.get("aead")) {
                    1
                } else {
                    kv.get("alterid")
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0)
                };
                insert_u64(&mut m, "alterId", aid);
                insert_str(
                    &mut m,
                    "cipher",
                    kv.get("method").map(String::as_str).unwrap_or("auto"),
                );
            } else if let Some(flow) = kv.get("flow").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "flow", flow);
            }
            insert_bool(&mut m, "udp", !is_falsy(kv.get("udp-relay")));
            if is_truthy(kv.get("fast-open")) {
                insert_bool(&mut m, "tfo", true);
            }

            let obfs = kv
                .get("obfs")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let over_tls = is_truthy(kv.get("over-tls"))
                || obfs == "over-tls"
                || obfs == "wss"
                || obfs == "reality"
                || kv.contains_key("reality-base64-pubkey");
            if over_tls {
                insert_bool(&mut m, "tls", true);
                if let Some(sni) = kv
                    .get("tls-host")
                    .or_else(|| kv.get("obfs-host"))
                    .or_else(|| kv.get("sni"))
                    .filter(|s| !s.is_empty())
                {
                    insert_str(&mut m, "servername", sni);
                }
            }
            if let Some(pbk) = kv
                .get("reality-base64-pubkey")
                .or_else(|| kv.get("public-key"))
                .filter(|s| !s.is_empty())
            {
                let mut ropts = Mapping::new();
                insert_str(&mut ropts, "public-key", pbk);
                if let Some(sid) = kv
                    .get("reality-hex-shortid")
                    .or_else(|| kv.get("short-id"))
                    .filter(|s| !s.is_empty())
                {
                    insert_str(&mut ropts, "short-id", sid);
                }
                m.insert(
                    YamlValue::String("reality-opts".to_string()),
                    YamlValue::Mapping(ropts),
                );
            }
            if obfs == "ws" || obfs == "wss" {
                insert_str(&mut m, "network", "ws");
                let mut ws_opts = Mapping::new();
                if let Some(p) = kv.get("obfs-uri").filter(|s| !s.is_empty()) {
                    insert_str(&mut ws_opts, "path", p);
                }
                if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                    let mut headers = Mapping::new();
                    insert_str(&mut headers, "Host", h);
                    ws_opts.insert(
                        YamlValue::String("headers".to_string()),
                        YamlValue::Mapping(headers),
                    );
                }
                m.insert(
                    YamlValue::String("ws-opts".to_string()),
                    YamlValue::Mapping(ws_opts),
                );
            } else if obfs == "http" {
                insert_str(&mut m, "network", "http");
                let mut http_opts = Mapping::new();
                if let Some(p) = kv.get("obfs-uri").filter(|s| !s.is_empty()) {
                    http_opts.insert(
                        YamlValue::String("path".to_string()),
                        YamlValue::Sequence(vec![YamlValue::String(p.clone())]),
                    );
                }
                if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                    let mut headers = Mapping::new();
                    headers.insert(
                        YamlValue::String("Host".to_string()),
                        YamlValue::Sequence(vec![YamlValue::String(h.clone())]),
                    );
                    http_opts.insert(
                        YamlValue::String("headers".to_string()),
                        YamlValue::Mapping(headers),
                    );
                }
                m.insert(
                    YamlValue::String("http-opts".to_string()),
                    YamlValue::Mapping(http_opts),
                );
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "trojan" => {
            insert_str(&mut m, "type", "trojan");
            let pw = kv.get("password")?.clone();
            insert_str(&mut m, "password", &pw);
            insert_bool(&mut m, "udp", !is_falsy(kv.get("udp-relay")));
            if is_truthy(kv.get("fast-open")) {
                insert_bool(&mut m, "tfo", true);
            }
            if let Some(sni) = kv
                .get("tls-host")
                .or_else(|| kv.get("sni"))
                .or_else(|| kv.get("obfs-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
            let obfs = kv
                .get("obfs")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if obfs == "ws" || obfs == "wss" || obfs == "websocket" {
                insert_str(&mut m, "network", "ws");
                let mut ws_opts = Mapping::new();
                if let Some(p) = kv.get("obfs-uri").filter(|s| !s.is_empty()) {
                    insert_str(&mut ws_opts, "path", p);
                }
                if let Some(h) = kv.get("obfs-host").filter(|s| !s.is_empty()) {
                    let mut headers = Mapping::new();
                    insert_str(&mut headers, "Host", h);
                    ws_opts.insert(
                        YamlValue::String("headers".to_string()),
                        YamlValue::Mapping(headers),
                    );
                }
                m.insert(
                    YamlValue::String("ws-opts".to_string()),
                    YamlValue::Mapping(ws_opts),
                );
            }
        }
        "http" | "https" | "socks5" => {
            let clash_type = if ptype == "socks5" { "socks5" } else { "http" };
            insert_str(&mut m, "type", clash_type);
            if let Some(u) = kv.get("username").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "username", u);
            }
            if let Some(p) = kv.get("password").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "password", p);
            }
            if ptype == "https" || is_truthy(kv.get("over-tls")) {
                insert_bool(&mut m, "tls", true);
            }
            if let Some(sni) = kv
                .get("tls-host")
                .or_else(|| kv.get("sni"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "hysteria2" | "hy2" => {
            insert_str(&mut m, "type", "hysteria2");
            insert_str(
                &mut m,
                "password",
                kv.get("password")
                    .or_else(|| kv.get("auth"))
                    .map(String::as_str)
                    .unwrap_or_default(),
            );
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(obfs) = kv.get("obfs").filter(|s| !s.is_empty() && s.as_str() != "none") {
                insert_str(&mut m, "obfs", obfs);
                if let Some(op) = kv.get("obfs-password") {
                    insert_str(&mut m, "obfs-password", op);
                }
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        "tuic" => {
            insert_str(&mut m, "type", "tuic");
            if let Some(u) = kv.get("uuid").or_else(|| kv.get("token")).filter(|s| !s.is_empty()) {
                insert_str(&mut m, "uuid", u);
            }
            if let Some(p) = kv.get("password").filter(|s| !s.is_empty()) {
                insert_str(&mut m, "password", p);
            }
            if let Some(sni) = kv
                .get("sni")
                .or_else(|| kv.get("tls-host"))
                .filter(|s| !s.is_empty())
            {
                insert_str(&mut m, "sni", sni);
            }
            if let Some(alpn) = kv
                .get("alpn")
                .or_else(|| kv.get("tls-alpn"))
                .filter(|s| !s.is_empty())
            {
                attach_alpn(&mut m, alpn);
            }
            if is_ini_skip_cert(&kv) {
                insert_bool(&mut m, "skip-cert-verify", true);
            }
        }
        _ => return None,
    }

    Some(m)
}

fn normalize_qx_policy_target(target: &str) -> String {
    let t = target.trim();
    match t.to_ascii_lowercase().as_str() {
        "direct" => "DIRECT".to_string(),
        "reject" | "reject-tinygif" | "reject-img" | "reject-200" | "reject-dict"
        | "reject-array" | "reject-drop" | "reject-no-drop" => "REJECT".to_string(),
        _ => t.to_string(),
    }
}

fn parse_qx_policy_line(line: &str) -> Option<IniProxyGroup> {
    let (ptype_raw, rhs) = line.split_once('=')?;
    let gtype = match ptype_raw.trim().to_ascii_lowercase().as_str() {
        "static" => "select",
        "available" => "fallback",
        "url-latency-benchmark" => "url-test",
        "round-robin" | "random" => "load-balance",
        _ => return None,
    }
    .to_string();

    let parts = split_csv_respecting_quotes(rhs);
    let name = parts.first()?.trim().to_string();
    if name.is_empty() || parts.len() < 2 {
        return None;
    }

    let mut members = Vec::new();
    let mut url = None;
    let mut interval = None;
    for item in parts.iter().skip(1) {
        if let Some((k, v)) = item.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "url" | "server_check_url" => url = Some(v.trim().to_string()),
                "check-interval" | "interval" => interval = v.trim().parse::<u64>().ok(),
                _ => {}
            }
        } else {
            let norm = normalize_qx_policy_target(item);
            if !norm.eq_ignore_ascii_case("proxy") {
                members.push(norm);
            }
        }
    }
    Some((name, gtype, members, url, interval))
}

fn convert_qx_filter_rule_line(line: &str) -> Option<String> {
    let parts = split_csv_respecting_quotes(line);
    if parts.len() < 2 {
        return None;
    }
    let rtype_raw = parts[0].trim().to_ascii_uppercase();
    if rtype_raw == "FINAL" || rtype_raw == "MATCH" {
        return Some(format!("MATCH,{}", normalize_qx_policy_target(&parts[1])));
    }
    if parts.len() < 3 {
        return None;
    }
    let mapped_type = match rtype_raw.as_str() {
        "HOST" | "DOMAIN" => "DOMAIN",
        "HOST-SUFFIX" | "DOMAIN-SUFFIX" => "DOMAIN-SUFFIX",
        "HOST-KEYWORD" | "DOMAIN-KEYWORD" => "DOMAIN-KEYWORD",
        "IP-CIDR" => "IP-CIDR",
        "IP6-CIDR" | "IP-CIDR6" => "IP-CIDR6",
        "GEOIP" => "GEOIP",
        "DST-PORT" => "DST-PORT",
        _ => return None,
    };
    let policy = normalize_qx_policy_target(&parts[2]);
    let has_no_resolve = parts
        .iter()
        .skip(3)
        .any(|p| p.eq_ignore_ascii_case("no-resolve"));
    if has_no_resolve {
        Some(format!("{},{},{},no-resolve", mapped_type, parts[1], policy))
    } else {
        Some(format!("{},{},{}", mapped_type, parts[1], policy))
    }
}

fn parse_quantumult_x_conf_parts(raw: &str) -> Option<ParsedIniConfig> {
    let has_qx_marker = raw.lines().any(|l| {
        let t = l.trim().to_ascii_lowercase();
        matches!(
            t.as_str(),
            "[server_local]" | "[policy]" | "[filter_local]" | "[server_remote]" | "[dns]"
        ) || t.starts_with("anytls=")
            || t.starts_with("shadowsocks=")
            || t.starts_with("vmess=")
            || t.starts_with("vless=")
            || t.starts_with("trojan=")
    });
    if !has_qx_marker {
        return None;
    }

    let mut section = String::new();
    let mut nodes: Vec<Mapping> = Vec::new();
    let mut raw_groups: Vec<IniProxyGroup> = Vec::new();
    let mut raw_rules: Vec<String> = Vec::new();
    let mut hosts = Mapping::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with(';')
            || trimmed.starts_with("//")
        {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            section = trimmed[1..trimmed.len() - 1].trim().to_ascii_lowercase();
            continue;
        }

        if section.is_empty() || section == "server_local" {
            if let Some(node) = parse_qx_server_line(trimmed) {
                nodes.push(node);
                continue;
            }
        }
        match section.as_str() {
            "dns" => extract_qx_dns_alias(trimmed, &mut hosts),
            "policy" => {
                if let Some(g) = parse_qx_policy_line(trimmed) {
                    raw_groups.push(g);
                }
            }
            "filter_local" => {
                if let Some(r) = convert_qx_filter_rule_line(trimmed) {
                    raw_rules.push(r);
                }
            }
            _ => {}
        }
    }

    Some(ParsedIniConfig {
        nodes,
        groups: raw_groups,
        rules: raw_rules,
        hosts,
    })
}

fn parse_quantumult_x_conf(raw: &str) -> Option<Result<String, String>> {
    let parsed = parse_quantumult_x_conf_parts(raw)?;
    if parsed.nodes.is_empty() {
        return None;
    }

    Some(build_yaml_from_ini_full(
        parsed.nodes,
        parsed.groups,
        parsed.rules,
        Some(parsed.hosts),
    ))
}

fn parse_ini_group_line(line: &str) -> Option<IniProxyGroup> {
    let (name_raw, rhs) = line.split_once('=')?;
    let name = name_raw.trim().to_string();
    let parts: Vec<&str> = rhs.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()).collect();
    if name.is_empty() || parts.len() < 2 {
        return None;
    }
    let gtype = match parts[0].to_ascii_lowercase().as_str() {
        "select" => "select",
        "url-test" => "url-test",
        "fallback" => "fallback",
        "load-balance" => "load-balance",
        _ => return None,
    }
    .to_string();

    let mut members = Vec::new();
    let mut url = None;
    let mut interval = None;
    for &item in parts.iter().skip(1) {
        if let Some((k, v)) = item.split_once('=') {
            match k.trim().to_ascii_lowercase().as_str() {
                "url" => url = Some(v.trim().to_string()),
                "interval" => interval = v.trim().parse::<u64>().ok(),
                _ => {}
            }
        } else {
            members.push(item.to_string());
        }
    }
    Some((name, gtype, members, url, interval))
}

fn convert_ini_rule_line(line: &str) -> Option<String> {
    let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
    if parts.len() < 2 {
        return None;
    }
    let rtype = parts[0].to_ascii_uppercase();
    match rtype.as_str() {
        "FINAL" | "MATCH" => Some(format!("MATCH,{}", parts[1])),
        "DOMAIN" | "DOMAIN-SUFFIX" | "DOMAIN-KEYWORD" | "IP-CIDR" | "IP-CIDR6" | "GEOIP"
        | "DST-PORT" | "PROCESS-NAME" => {
            if parts.len() < 3 {
                return None;
            }
            let has_no_resolve = parts
                .iter()
                .skip(3)
                .any(|p| p.eq_ignore_ascii_case("no-resolve"));
            if has_no_resolve {
                Some(format!("{},{},{},no-resolve", rtype, parts[1], parts[2]))
            } else {
                Some(format!("{},{},{}", rtype, parts[1], parts[2]))
            }
        }
        _ => None,
    }
}

fn build_yaml_from_ini_full(
    nodes: Vec<Mapping>,
    raw_groups: Vec<IniProxyGroup>,
    raw_rules: Vec<String>,
    hosts: Option<Mapping>,
) -> Result<String, String> {
    if raw_groups.is_empty() {
        return build_yaml_from_nodes_with_hosts(nodes, hosts);
    }

    let mut used_names = HashSet::new();
    let mut proxy_values = Vec::new();
    let mut node_names = Vec::new();
    for mut m in nodes {
        let base_name = m
            .get(YamlValue::String("name".to_string()))
            .and_then(|v| v.as_str())
            .unwrap_or("Weige Node")
            .to_string();
        let mut final_name = base_name.clone();
        let mut idx = 2usize;
        while !used_names.insert(final_name.clone()) {
            final_name = format!("{} ({})", base_name, idx);
            idx += 1;
        }
        insert_str(&mut m, "name", &final_name);
        node_names.push(final_name);
        proxy_values.push(YamlValue::Mapping(m));
    }

    let group_name_set: HashSet<String> = raw_groups.iter().map(|g| g.0.clone()).collect();
    let valid_targets: HashSet<String> = node_names
        .iter()
        .cloned()
        .chain(group_name_set.iter().cloned())
        .chain(["DIRECT".to_string(), "REJECT".to_string()])
        .collect();

    let mut proxy_groups = Vec::new();
    for (gname, gtype, members, url, interval) in raw_groups {
        let mut filtered: Vec<YamlValue> = members
            .into_iter()
            .filter(|m| valid_targets.contains(m))
            .map(YamlValue::String)
            .collect();
        if filtered.is_empty() {
            filtered = node_names.iter().cloned().map(YamlValue::String).collect();
        }
        let mut gm = Mapping::new();
        insert_str(&mut gm, "name", &gname);
        insert_str(&mut gm, "type", &gtype);
        if gtype != "select" {
            insert_str(
                &mut gm,
                "url",
                url.as_deref().unwrap_or("http://www.gstatic.com/generate_204"),
            );
            insert_u64(&mut gm, "interval", interval.unwrap_or(300));
        }
        gm.insert(YamlValue::String("proxies".to_string()), YamlValue::Sequence(filtered));
        proxy_groups.push(YamlValue::Mapping(gm));
    }

    let primary_group = proxy_groups
        .first()
        .and_then(|g| g.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("DIRECT")
        .to_string();

    let mut final_rules: Vec<YamlValue> = raw_rules
        .into_iter()
        .filter_map(|r| {
            let parts: Vec<&str> = r.split(',').collect();
            let policy = if r.starts_with("MATCH,") {
                parts.get(1).copied().unwrap_or("")
            } else {
                parts.get(2).copied().unwrap_or("")
            };
            if valid_targets.contains(policy) {
                Some(YamlValue::String(r))
            } else {
                None
            }
        })
        .collect();
    if final_rules.is_empty() {
        final_rules.push(YamlValue::String("DOMAIN-SUFFIX,cn,DIRECT".to_string()));
        final_rules.push(YamlValue::String("GEOIP,LAN,DIRECT,no-resolve".to_string()));
        final_rules.push(YamlValue::String("GEOIP,CN,DIRECT,no-resolve".to_string()));
    }
    if !final_rules
        .iter()
        .any(|r| r.as_str().map(|s| s.starts_with("MATCH,")).unwrap_or(false))
    {
        final_rules.push(YamlValue::String(format!("MATCH,{}", primary_group)));
    }

    let mut root = Mapping::new();
    insert_u64(&mut root, "mixed-port", 7897);
    insert_bool(&mut root, "allow-lan", false);
    insert_str(&mut root, "mode", "rule");
    insert_str(&mut root, "log-level", "info");
    insert_bool(&mut root, "ipv6", false);
    if let Some(h) = hosts.filter(|m| !m.is_empty()) {
        root.insert(YamlValue::String("hosts".to_string()), YamlValue::Mapping(h));
    }
    root.insert(YamlValue::String("proxies".to_string()), YamlValue::Sequence(proxy_values));
    root.insert(
        YamlValue::String("proxy-groups".to_string()),
        YamlValue::Sequence(proxy_groups),
    );
    root.insert(YamlValue::String("rules".to_string()), YamlValue::Sequence(final_rules));

    serde_yaml::to_string(&YamlValue::Mapping(root))
        .map_err(|e| format!("生成 YAML 配置失败: {}", e))
}

fn build_yaml_from_nodes(nodes: Vec<Mapping>) -> Result<String, String> {
    build_yaml_from_nodes_with_hosts(nodes, None)
}

fn build_yaml_from_nodes_with_hosts(
    nodes: Vec<Mapping>,
    hosts: Option<Mapping>,
) -> Result<String, String> {
    let mut used_names = HashSet::new();
    let mut proxy_values = Vec::new();
    let mut node_names = Vec::new();

    for mut m in nodes {
        let base_name = m
            .get(YamlValue::String("name".to_string()))
            .and_then(|v| v.as_str())
            .unwrap_or("Weige Node")
            .to_string();
        let mut final_name = base_name.clone();
        let mut idx = 2usize;
        while !used_names.insert(final_name.clone()) {
            final_name = format!("{} ({})", base_name, idx);
            idx += 1;
        }
        insert_str(&mut m, "name", &final_name);
        node_names.push(final_name);
        proxy_values.push(YamlValue::Mapping(m));
    }

    let mut root = Mapping::new();
    insert_u64(&mut root, "mixed-port", 7897);
    insert_bool(&mut root, "allow-lan", false);
    insert_str(&mut root, "mode", "rule");
    insert_str(&mut root, "log-level", "info");
    insert_bool(&mut root, "ipv6", false);
    if let Some(h) = hosts.filter(|m| !m.is_empty()) {
        root.insert(YamlValue::String("hosts".to_string()), YamlValue::Mapping(h));
    }

    let mut dns = Mapping::new();
    insert_bool(&mut dns, "enable", true);
    insert_str(&mut dns, "enhanced-mode", "fake-ip");
    insert_str(&mut dns, "fake-ip-range", "198.18.0.1/16");
    dns.insert(
        YamlValue::String("nameserver".to_string()),
        YamlValue::Sequence(vec![
            YamlValue::String("https://223.5.5.5/dns-query".to_string()),
            YamlValue::String("https://223.6.6.6/dns-query".to_string()),
            YamlValue::String("223.5.5.5".to_string()),
        ]),
    );
    dns.insert(
        YamlValue::String("proxy-server-nameserver".to_string()),
        YamlValue::Sequence(vec![
            YamlValue::String("https://223.5.5.5/dns-query".to_string()),
            YamlValue::String("https://223.6.6.6/dns-query".to_string()),
            YamlValue::String("tls://223.5.5.5:853".to_string()),
        ]),
    );
    root.insert(YamlValue::String("dns".to_string()), YamlValue::Mapping(dns));
    root.insert(
        YamlValue::String("proxies".to_string()),
        YamlValue::Sequence(proxy_values),
    );

    let mut auto_group = Mapping::new();
    insert_str(&mut auto_group, "name", "Weige 自动测速");
    insert_str(&mut auto_group, "type", "url-test");
    insert_str(&mut auto_group, "url", "http://www.gstatic.com/generate_204");
    insert_u64(&mut auto_group, "interval", 300);
    auto_group.insert(
        YamlValue::String("proxies".to_string()),
        YamlValue::Sequence(node_names.iter().cloned().map(YamlValue::String).collect()),
    );

    let mut select_list = vec![
        YamlValue::String("Weige 自动测速".to_string()),
        YamlValue::String("DIRECT".to_string()),
    ];
    for n in &node_names {
        select_list.push(YamlValue::String(n.clone()));
    }
    let mut main_group = Mapping::new();
    insert_str(&mut main_group, "name", "Weige 节点选择");
    insert_str(&mut main_group, "type", "select");
    main_group.insert(
        YamlValue::String("proxies".to_string()),
        YamlValue::Sequence(select_list),
    );

    root.insert(
        YamlValue::String("proxy-groups".to_string()),
        YamlValue::Sequence(vec![
            YamlValue::Mapping(main_group),
            YamlValue::Mapping(auto_group),
        ]),
    );

    root.insert(
        YamlValue::String("rules".to_string()),
        YamlValue::Sequence(vec![
            YamlValue::String("DOMAIN-SUFFIX,cn,DIRECT".to_string()),
            YamlValue::String("GEOIP,LAN,DIRECT,no-resolve".to_string()),
            YamlValue::String("GEOIP,CN,DIRECT,no-resolve".to_string()),
            YamlValue::String("MATCH,Weige 节点选择".to_string()),
        ]),
    );

    serde_yaml::to_string(&YamlValue::Mapping(root))
        .map_err(|e| format!("生成 YAML 配置失败: {}", e))
}

/// 将任意支持的订阅内容（Clash/Mihomo YAML / 小火箭 & Surfboard `.conf` / Base64 订阅 / 多行 SSR、SS、VMess、VLESS、Trojan、Hy2、TUIC 等分享链接）标准化为安全受控的 Weige YAML；
/// 默认剥离所有节点级 `skip-cert-verify: true`（仅当 `allow_insecure_nodes` 为 true 时保留），并执行顶层/DNS/Hosts/Provider 白名单净化。
pub fn normalize_profile_content_with_options(
    raw: &str,
    allow_insecure_nodes: bool,
) -> Result<(String, usize), String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("订阅或配置内容为空".to_string());
    }

    let sanitize_and_serialize = |mut doc: YamlValue| -> Result<(String, usize), String> {
        let stripped = crate::profile::sanitize_untrusted_subscription_doc_with_options(
            &mut doc,
            allow_insecure_nodes,
        );
        let out = serde_yaml::to_string(&doc)
            .map_err(|e| format!("序列化 YAML 配置失败: {}", e))?;
        Ok((out, stripped))
    };

    // 1. Try Clash / Mihomo YAML mapping directly
    if let Ok(YamlValue::Mapping(ref map)) = serde_yaml::from_str::<YamlValue>(trimmed) {
        let has_core_keys = map.contains_key(YamlValue::String("proxies".to_string()))
            || map.contains_key(YamlValue::String("proxy-groups".to_string()))
            || map.contains_key(YamlValue::String("rules".to_string()))
            || map.contains_key(YamlValue::String("proxy-providers".to_string()))
            || map.contains_key(YamlValue::String("rule-providers".to_string()))
            || map.contains_key(YamlValue::String("dns".to_string()))
            || map.contains_key(YamlValue::String("mixed-port".to_string()));
        if has_core_keys {
            return sanitize_and_serialize(YamlValue::Mapping(map.clone()));
        }
    }

    // 2. Try Shadowrocket / Surfboard / Surge / Loon INI `.conf` format
    if let Some(res) = parse_surge_surfboard_conf(trimmed) {
        let yaml_str = res?;
        let doc: YamlValue = serde_yaml::from_str(&yaml_str)
            .map_err(|e| format!("解析 .conf 转换配置失败: {}", e))?;
        return sanitize_and_serialize(doc);
    }

    // 2.5. Try Quantumult X `[server_local]` / `[policy]` / `[dns]` format
    if let Some(res) = parse_quantumult_x_conf(trimmed) {
        let yaml_str = res?;
        let doc: YamlValue = serde_yaml::from_str(&yaml_str)
            .map_err(|e| format!("解析 Quantumult X 配置失败: {}", e))?;
        return sanitize_and_serialize(doc);
    }

    if looks_like_ini_or_qx_conf(trimmed) {
        return Err("检测到 Surge / Loon / Quantumult X 配置文件，但其中未包含可解析的代理节点".to_string());
    }

    // 3. Try raw share lines or Base64-decoded share lines (including Shadowrocket STATUS= / REMARKS= headers)
    let decoded = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        decode_base64_flexible(trimmed).unwrap_or_else(|| trimmed.to_string())
    };

    // Base64 might itself decode to a Surfboard/Shadowrocket/Surge/Loon/QX .conf
    if let Some(res) = parse_surge_surfboard_conf(&decoded) {
        let yaml_str = res?;
        let doc: YamlValue = serde_yaml::from_str(&yaml_str)
            .map_err(|e| format!("解析 .conf 转换配置失败: {}", e))?;
        return sanitize_and_serialize(doc);
    }
    if let Some(res) = parse_quantumult_x_conf(&decoded) {
        let yaml_str = res?;
        let doc: YamlValue = serde_yaml::from_str(&yaml_str)
            .map_err(|e| format!("解析 Quantumult X 配置失败: {}", e))?;
        return sanitize_and_serialize(doc);
    }

    let mut nodes = Vec::new();
    for line in decoded.lines() {
        let mut l = line.trim();
        if l.is_empty()
            || l.starts_with('#')
            || l.starts_with("STATUS=")
            || l.starts_with("REMARKS=")
            || l.starts_with("MAX=")
        {
            continue;
        }
        const SR_ADD_PREFIX: &str = "shadowrocket://add/";
        if l.get(..SR_ADD_PREFIX.len())
            .is_some_and(|h| h.eq_ignore_ascii_case(SR_ADD_PREFIX))
        {
            l = l[SR_ADD_PREFIX.len()..].trim();
        }
        if let Some(m) = parse_share_uri(l) {
            nodes.push(m);
        }
    }

    if !nodes.is_empty() {
        let yaml_str = build_yaml_from_nodes(nodes)?;
        let doc: YamlValue = serde_yaml::from_str(&yaml_str)
            .map_err(|e| format!("解析节点 YAML 失败: {}", e))?;
        return sanitize_and_serialize(doc);
    }

    // If server returned a readable plain-text error/notice (not HTML), surface it directly to user
    let lower = trimmed.to_ascii_lowercase();
    if !lower.contains("<html") && !lower.contains("<!doctype") && trimmed.chars().count() <= 300 {
        return Err(format!("订阅服务端返回提示：{}", trimmed));
    }

    Err("未能识别为有效的配置或订阅（支持 Clash/Mihomo YAML、Quantumult X / Loon / Surge / 小火箭 / Surfboard .conf、Base64 及 ssr/ss/vmess/vless/trojan/anytls/hy2/tuic/socks5/http 分享链接）".to_string())
}

#[cfg(test)]
pub fn normalize_profile_content(raw: &str) -> Result<String, String> {
    normalize_profile_content_with_options(raw, false).map(|(yaml, _)| yaml)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_share_links_and_base64() {
        let ssr_pass = general_purpose::URL_SAFE_NO_PAD.encode("my_ssr_pass");
        let ssr_obfs = general_purpose::URL_SAFE_NO_PAD.encode("cdn.example.com");
        let ssr_proto = general_purpose::URL_SAFE_NO_PAD.encode("12345:abcdef");
        let ssr_rem = general_purpose::URL_SAFE_NO_PAD.encode("日本 SSR-01");
        let ssr_plain = format!(
            "ssr.example.com:8388:auth_aes128_md5:aes-128-ctr:tls1.2_ticket_auth:{}/?obfsparam={}&protoparam={}&remarks={}",
            ssr_pass, ssr_obfs, ssr_proto, ssr_rem
        );
        let ssr_link = format!("ssr://{}", general_purpose::URL_SAFE_NO_PAD.encode(ssr_plain));

        // Shadowrocket compact vmess://
        let sr_vmess_auth = general_purpose::STANDARD.encode("auto:11111111-2222-3333-4444-555555555555@vm.example.com:443");
        let sr_vmess = format!(
            "vmess://{}?remarks=US%20Rocket&obfs=websocket&path=/ws&obfsParam=ws.example.com&tls=1&peer=sni.example.com&allowInsecure=1",
            sr_vmess_auth
        );

        // Shadowrocket socks:// base64
        let sr_socks = format!(
            "socks://{}#JP%20Socks",
            general_purpose::STANDARD.encode("user1:pass1@socks.example.com:1080")
        );

        let links = format!(
            "STATUS=Remaining: 100GB\n\
             ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@1.2.3.4:8388?obfs=http&obfsParam=bing.com#HK%20Node\n\
             {}\n\
             {}\n\
             {}\n\
             vless://11111111-1111-1111-1111-111111111111@2.3.4.5:443?security=reality&sni=example.com&pbk=abc&fp=chrome#US%20Reality\n\
             trojan://secret@3.4.5.6:443?sni=trojan.example.com#JP%20Trojan\n\
             anytls://pass123@5.6.7.8:443?sni=any.example.com&fp=chrome&insecure=1#US%20AnyTLS\n\
             hy2://pass@4.5.6.7:443?sni=hy.example.com&mport=20000-30000#SG%20Hy2",
            ssr_link, sr_vmess, sr_socks
        );
        let b64 = general_purpose::STANDARD.encode(links.as_bytes());
        let yaml = normalize_profile_content(&b64).expect("base64 decode failed");
        let parsed: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        let proxies = parsed.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(proxies.len(), 8);

        let ssr_node = proxies.iter().find(|p| p.get("type").and_then(|v| v.as_str()) == Some("ssr")).unwrap();
        assert_eq!(ssr_node.get("name").and_then(|v| v.as_str()), Some("日本 SSR-01"));
        assert_eq!(ssr_node.get("password").and_then(|v| v.as_str()), Some("my_ssr_pass"));
        assert_eq!(ssr_node.get("obfs-param").and_then(|v| v.as_str()), Some("cdn.example.com"));
        assert_eq!(ssr_node.get("protocol-param").and_then(|v| v.as_str()), Some("12345:abcdef"));

        let vm_node = proxies.iter().find(|p| p.get("type").and_then(|v| v.as_str()) == Some("vmess")).unwrap();
        assert_eq!(vm_node.get("name").and_then(|v| v.as_str()), Some("US Rocket"));
        assert_eq!(vm_node.get("network").and_then(|v| v.as_str()), Some("ws"));
        assert_eq!(vm_node.get("servername").and_then(|v| v.as_str()), Some("sni.example.com"));
    }

    #[test]
    fn test_deep_links_and_surfboard_conf() {
        let sub_b64 = general_purpose::URL_SAFE_NO_PAD.encode("https://airport.example.com/api/sub?token=abc");
        let sr = resolve_import_input(&format!("shadowrocket://add/sub://{}?remark=%E5%B0%8F%E7%81%AB%E7%AE%AD", sub_b64)).unwrap();
        assert_eq!(
            sr,
            ImportInput::RemoteUrl {
                url: "https://airport.example.com/api/sub?token=abc".to_string(),
                suggested_name: Some("小火箭".to_string()),
                preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
            }
        );

        let fl = resolve_import_input("flclash://install-config?url=https%3A%2F%2Fexample.com%2Fsub&name=FlSub").unwrap();
        assert_eq!(
            fl,
            ImportInput::RemoteUrl {
                url: "https://example.com/sub".to_string(),
                suggested_name: Some("FlSub".to_string()),
                preferred_ua: None,
            }
        );

        let sb = resolve_import_input("surfboard:///install-config?url=https%3A%2F%2Fexample.com%2Fsb.conf").unwrap();
        assert_eq!(
            sb,
            ImportInput::RemoteUrl {
                url: "https://example.com/sb.conf".to_string(),
                suggested_name: None,
                preferred_ua: Some("Surfboard/2.26.0".to_string()),
            }
        );

        let v2 = resolve_import_input("v2rayng://install-sub?url=https%3A%2F%2Fexample.com%2Fv2&name=V2Sub").unwrap();
        assert_eq!(
            v2,
            ImportInput::RemoteUrl {
                url: "https://example.com/v2".to_string(),
                suggested_name: Some("V2Sub".to_string()),
                preferred_ua: Some("v2rayNG/1.8.23".to_string()),
            }
        );

        let conf = r#"
#!MANAGED-CONFIG https://example.com/sb.conf interval=86400
[General]
loglevel = notify

[Proxy]
Direct = direct
HK-SS = ss, 1.2.3.4, 8388, encrypt-method=aes-256-gcm, password=secret, udp-relay=true
US-Trojan = trojan, trojan.example.com, 443, password=pass, sni=trojan.example.com, skip-cert-verify=true

[Proxy Group]
Proxy = select, Auto, HK-SS, US-Trojan
Auto = url-test, HK-SS, US-Trojan, url=http://www.gstatic.com/generate_204, interval=300

[Rule]
DOMAIN-SUFFIX,cn,DIRECT
FINAL,Proxy
"#;
        let (yaml, stripped) =
            normalize_profile_content_with_options(conf, false).expect("surfboard conf parse failed");
        assert_eq!(stripped, 1);
        let doc: YamlValue = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(doc.get("proxies").unwrap().as_sequence().unwrap().len(), 2);
        assert!(doc.get("proxies").unwrap().as_sequence().unwrap()[1].get("skip-cert-verify").is_none());
        let (yaml_allowed, stripped_allowed) =
            normalize_profile_content_with_options(conf, true).expect("surfboard conf allowed failed");
        assert_eq!(stripped_allowed, 0);
        let doc_allowed: YamlValue = serde_yaml::from_str(&yaml_allowed).unwrap();
        assert_eq!(
            doc_allowed.get("proxies").unwrap().as_sequence().unwrap()[1]
                .get("skip-cert-verify")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert_eq!(doc.get("proxy-groups").unwrap().as_sequence().unwrap().len(), 2);
        let rules = doc.get("rules").unwrap().as_sequence().unwrap();
        assert_eq!(rules.last().unwrap().as_str(), Some("MATCH,Proxy"));
    }

    #[test]
    fn test_chinese_server_notices_never_panic_on_utf8_boundary() {
        let notices = [
            "您的订阅已过期，请续费",
            "套餐流量已用尽，请登录官网购买重置包",
            "密码错误或订阅链接已失效，请重新获取",
            "非法请求：客户端版本过低，请更新软件后重试！",
            "Token invalid: 订阅令牌不存在或已被封禁",
        ];
        for notice in notices {
            let err = normalize_profile_content(notice).expect_err("should return readable notice error");
            assert!(
                err.contains("订阅服务端返回提示：") && err.contains(notice),
                "unexpected error for {}: {}",
                notice,
                err
            );
        }
    }

    #[test]
    fn test_labeled_subscription_prefixes_and_multi_url_guard() {
        assert_eq!(
            resolve_import_input("v2rayN：https://example.com/link2/token").unwrap(),
            ImportInput::RemoteUrl {
                url: "https://example.com/link2/token".to_string(),
                suggested_name: None,
                preferred_ua: Some("v2rayNG/1.8.23".to_string()),
            }
        );
        assert_eq!(
            resolve_import_input("Clash Party：https://example.com/link2/token?profile=simple")
                .unwrap(),
            ImportInput::RemoteUrl {
                url: "https://example.com/link2/token?profile=simple".to_string(),
                suggested_name: None,
                preferred_ua: Some("WeigeVerge/1.0.0 mihomo/1.19.34".to_string()),
            }
        );
        assert_eq!(
            resolve_import_input("小火箭：https://example.com/link2/token").unwrap(),
            ImportInput::RemoteUrl {
                url: "https://example.com/link2/token".to_string(),
                suggested_name: None,
                preferred_ua: Some("Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0".to_string()),
            }
        );
        assert!(resolve_import_input(
            "v2rayN：https://example.com/a Clash Party：https://example.com/b"
        )
        .is_err());

        // M5: 验证仅含 proxy-providers + proxy-groups 的 Mihomo YAML 不会被误判为分享链接
        let provider_yaml = r#"
proxy-providers:
  local_nodes:
    type: file
    path: ./providers/nodes.yaml
proxy-groups:
  - name: Auto
    type: select
    use:
      - local_nodes
"#;
        let normalized = normalize_profile_content(provider_yaml).expect("provider yaml should normalize");
        assert!(normalized.contains("proxy-groups"));
    }

    #[test]
    fn test_qx_surge_and_loon_configs() {
        // 1. Quantumult X (including anytls, ss, vmess, vless reality, trojan, [dns] alias, [policy], and [filter_remote] https URLs)
        let qx_conf = r#"
[dns]
alias=/node.alias.example.com/198.51.100.10
server=223.5.5.5

[policy]
static=🔰 proxy, proxy, 🇭🇰 HK 01, US SS, img-url=https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Final.png

[filter_remote]
https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/China/China.list, tag=China, enabled=true

[server_local]
anytls=node.alias.example.com:29122, password=pw123, over-tls=true, tls-host=cos-api.gtimg.cn, tls-verification=false, fast-open=true, udp-relay=true, tag =🇭🇰 HK 01
shadowsocks=1.2.3.4:8388, method=aes-256-gcm, password=sspw, obfs=http, obfs-host=bing.com, udp-relay=true, tag=US SS
vmess=2.3.4.5:443, method=auto, password=11111111-1111-1111-1111-111111111111, obfs=wss, obfs-host=ws.example.com, obfs-uri=/ws, tls-verification=false, aead=true, tag=JP VMess
vless=3.4.5.6:443, method=none, password=22222222-2222-2222-2222-222222222222, obfs=reality, obfs-host=example.com, reality-base64-pubkey=pub123, reality-hex-shortid=abcd, tag=SG VLESS
trojan=4.5.6.7:443, password=trpw, over-tls=true, tls-host=tr.example.com, tls-verification=false, tag=TW Trojan
"#;
        let (qx_yaml, qx_stripped) =
            normalize_profile_content_with_options(qx_conf, true).expect("qx conf should parse");
        assert_eq!(qx_stripped, 0);
        let qx_doc: YamlValue = serde_yaml::from_str(&qx_yaml).unwrap();
        let qx_proxies = qx_doc.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(qx_proxies.len(), 5);
        assert!(qx_proxies
            .iter()
            .all(|p| p.get("server").and_then(|v| v.as_str()) != Some("raw.githubusercontent.com")));
        assert_eq!(qx_proxies[0].get("name").and_then(|v| v.as_str()), Some("🇭🇰 HK 01"));
        assert_eq!(qx_proxies[0].get("type").and_then(|v| v.as_str()), Some("anytls"));
        assert_eq!(qx_proxies[0].get("sni").and_then(|v| v.as_str()), Some("cos-api.gtimg.cn"));
        assert_eq!(qx_proxies[0].get("skip-cert-verify").and_then(|v| v.as_bool()), Some(true));
        assert_eq!(qx_proxies[2].get("network").and_then(|v| v.as_str()), Some("ws"));
        assert_eq!(
            qx_doc
                .get("hosts")
                .and_then(|h| h.get("node.alias.example.com"))
                .and_then(|v| v.as_str()),
            Some("198.51.100.10")
        );

        // 2. Surge with anytls + hysteria2 + [Host]
        let surge_conf = r#"
#!MANAGED-CONFIG https://example.com/surge.conf interval=43200
[Host]
surge.example.com = 203.0.113.5

[Proxy]
Direct = direct
HK Any = anytls, surge.example.com, 29122, password=pw123, tls=true, sni=cos-api.gtimg.cn, skip-cert-verify=true
US Hy2 = hysteria2, 5.6.7.8, 443, password=hypw, sni=hy.example.com, download-bandwidth=100, skip-cert-verify=true

[Proxy Group]
Proxy = select, HK Any, US Hy2

[Rule]
FINAL,Proxy
"#;
        let surge_yaml = normalize_profile_content(surge_conf).expect("surge conf should parse");
        let surge_doc: YamlValue = serde_yaml::from_str(&surge_yaml).unwrap();
        let surge_proxies = surge_doc.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(surge_proxies.len(), 2);
        assert_eq!(surge_proxies[0].get("type").and_then(|v| v.as_str()), Some("anytls"));
        assert_eq!(surge_proxies[1].get("type").and_then(|v| v.as_str()), Some("hysteria2"));
        assert_eq!(
            surge_doc
                .get("hosts")
                .and_then(|h| h.get("surge.example.com"))
                .and_then(|v| v.as_str()),
            Some("203.0.113.5")
        );

        // 3. Loon positional Shadowsocks, VMess, VLESS, Trojan, anytls + [Remote Proxy]
        let loon_conf = r#"
[Host]
loon.example.com = 203.0.113.9
*.taobao.com = server:223.5.5.5

[Proxy]
Loon SS = Shadowsocks, 1.1.1.1, 8388, aes-256-gcm, "pass1", obfs-name=http, obfs-host=bing.com, fast-open=true, udp=true
Loon VMess = VMess, 2.2.2.2, 443, auto, "11111111-1111-1111-1111-111111111111", transport=ws, path=/ws, host=ws.loon.com, over-tls=true, sni=ws.loon.com
Loon VLESS = VLESS, 3.3.3.3, 443, "22222222-2222-2222-2222-222222222222", flow=xtls-rprx-vision, public-key=pubk, short-id=12ab, sni=vless.loon.com
Loon Trojan = Trojan, 4.4.4.4, 443, "trpass", tls-name=tr.loon.com, skip-cert-verify=true
Loon AnyTLS = anytls, loon.example.com, 29122, "anypass", sni=cos-api.gtimg.cn

[Remote Proxy]
CreamData = https://gateway.example.com/Config/SSConfigSIP002?u=abc,udp=true,fast-open=true

[Proxy Group]
Proxy = select, Loon SS, Loon VMess, Loon VLESS, Loon Trojan, Loon AnyTLS

[Rule]
FINAL,Proxy
"#;
        assert_eq!(
            extract_remote_proxy_sub_urls(loon_conf),
            vec![(
                "CreamData".to_string(),
                "https://gateway.example.com/Config/SSConfigSIP002?u=abc".to_string()
            )]
        );
        let loon_yaml = normalize_profile_content(loon_conf).expect("loon conf should parse");
        let loon_doc: YamlValue = serde_yaml::from_str(&loon_yaml).unwrap();
        let loon_proxies = loon_doc.get("proxies").unwrap().as_sequence().unwrap();
        assert_eq!(loon_proxies.len(), 5);
        assert_eq!(loon_proxies[0].get("cipher").and_then(|v| v.as_str()), Some("aes-256-gcm"));
        assert_eq!(loon_proxies[0].get("password").and_then(|v| v.as_str()), Some("pass1"));
        assert_eq!(loon_proxies[1].get("network").and_then(|v| v.as_str()), Some("ws"));
        assert_eq!(loon_proxies[2].get("flow").and_then(|v| v.as_str()), Some("xtls-rprx-vision"));
        assert_eq!(loon_proxies[3].get("sni").and_then(|v| v.as_str()), Some("tr.loon.com"));
        assert_eq!(loon_proxies[4].get("type").and_then(|v| v.as_str()), Some("anytls"));
        assert_eq!(
            loon_doc
                .get("hosts")
                .and_then(|h| h.get("loon.example.com"))
                .and_then(|v| v.as_str()),
            Some("203.0.113.9")
        );
        // Rule URL without proxy format must not parse as HTTP proxy node
        assert!(parse_share_uri("https://raw.githubusercontent.com/Koolson/Qure/master/Final.png").is_none());
    }
}
