use crate::models::sanitize_brand_text;
use reqwest::Method;
use serde_json::Value;
use std::sync::OnceLock;
use std::time::Duration;

fn shared_client() -> Result<&'static reqwest::Client, String> {
    static CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.error("控制接口重定向次数超过 5 次限制");
                }
                let prev_scheme = attempt.previous().last().map(|u| u.scheme());
                let prev_host = attempt.previous().last().and_then(|u| u.host_str());
                if attempt.url().host_str() != prev_host
                    || attempt.url().scheme() != prev_scheme.unwrap_or("https")
                {
                    return attempt.error("已拦截控制接口跨域或降级重定向");
                }
                attempt.follow()
            });
            reqwest::Client::builder()
                .no_proxy()
                .redirect(redirect_policy)
                .pool_idle_timeout(Duration::from_secs(30))
                .build()
                .map_err(|e| format!("HTTP 客户端初始化失败: {}", e))
        })
        .as_ref()
        .map_err(|e| e.clone())
}

fn is_loopback_controller_host(host: &str) -> bool {
    let clean = host.trim_matches(|c| c == '[' || c == ']');
    clean.eq_ignore_ascii_case("localhost") || clean == "127.0.0.1" || clean == "::1"
}

fn resolve_controller_url(external_controller: &str, path: &str, has_secret: bool) -> Result<String, String> {
    let base = external_controller.trim().trim_end_matches('/');
    let full = if base.starts_with("http://") || base.starts_with("https://") {
        format!("{}{}", base, path)
    } else {
        // 无协议前缀时：本机回环用 http://，远程控制器默认用 https://
        let candidate_http = format!("http://{}", base);
        let is_local = url::Url::parse(&candidate_http)
            .ok()
            .and_then(|u| u.host_str().map(is_loopback_controller_host))
            .unwrap_or(false);
        let scheme = if is_local { "http" } else { "https" };
        format!("{}://{}{}", scheme, base, path)
    };

    let parsed = url::Url::parse(&full)
        .map_err(|_| format!("无效的控制接口地址: {}", external_controller))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!("不支持的控制接口协议: {}", parsed.scheme()));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "控制接口地址缺少主机名".to_string())?;
    let is_loopback = is_loopback_controller_host(host);
    if has_secret && parsed.scheme() != "https" && !is_loopback {
        return Err("安全策略禁止通过非 HTTPS 明文连接向非本机控制器发送 Bearer 密钥".to_string());
    }
    Ok(full)
}

pub async fn core_request(
    external_controller: &str,
    secret: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
    timeout_secs: u64,
) -> Result<Value, String> {
    let url = resolve_controller_url(external_controller, path, !secret.trim().is_empty())?;

    let client = shared_client()?;
    let mut req = client
        .request(method, &url)
        .timeout(Duration::from_secs(timeout_secs));
    if !secret.is_empty() {
        req = req.bearer_auth(secret);
    }
    if let Some(b) = body {
        req = req.json(&b);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("连接 Weige Core API 失败: {}", e))?;

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!(
            "Weige Core 返回错误 ({}): {}",
            status,
            sanitize_brand_text(&text)
        ));
    }

    if text.trim().is_empty() {
        return Ok(Value::Null);
    }

    // 注意：绝不能对 /proxies /rules /connections 的 JSON 字符串执行品牌名替换，
    // 否则含 "Clash" 字样的真实节点名或策略组名会被篡改，导致切换节点/测速报 404。
    let parsed: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| Value::String(sanitize_brand_text(&text)));
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_controller_url_tls_and_bearer_guard() {
        assert_eq!(
            resolve_controller_url("127.0.0.1:9097", "/proxies", true).unwrap(),
            "http://127.0.0.1:9097/proxies"
        );
        assert_eq!(
            resolve_controller_url("remote.example.com:9097", "/proxies", true).unwrap(),
            "https://remote.example.com:9097/proxies"
        );
        assert!(resolve_controller_url("http://remote.example.com:9097", "/proxies", true).is_err());
        assert!(resolve_controller_url("http://10.0.0.2:9097", "/configs", true).is_err());
        assert!(resolve_controller_url("https://remote.example.com:9097", "/proxies", true).is_ok());
    }
}
