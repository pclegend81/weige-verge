mod ai_route;
mod api_client;
mod backup;
mod core_manager;
mod diagnostics;
mod elevation;
mod models;
mod profile;
mod qx_rules;
mod router;
mod subscription_parser;
mod sysproxy;

use core_manager::AppState;
use models::{
    AiNodeCandidate, AppConfig, CoreLogLine, CustomRuleItem, DiagnosticsReport,
    EnvironmentSnapshot, NetworkAdapterInfo, ProfileItem, ProxyChainItem, QxImportReport,
    RegionSyncResult, RouterConfig, RouterStatus, RuntimeStatus, ShareNodeInfo,
    TroubleshootReport, TunPreflight, UwpAppInfo, WebDavBackupEntry, WebDavConfig,
};
use reqwest::Method;
use serde::Serialize;
use serde_json::Value;
use std::fs;
use std::sync::Arc;
use tauri::{Manager, State};

#[cfg(desktop)]
use tauri::{
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter,
};

#[cfg(desktop)]
struct TrayMenuHandles {
    mode_rule: CheckMenuItem<tauri::Wry>,
    mode_global: CheckMenuItem<tauri::Wry>,
    mode_direct: CheckMenuItem<tauri::Wry>,
    sys_proxy: CheckMenuItem<tauri::Wry>,
    tun_mode: CheckMenuItem<tauri::Wry>,
    node_submenu: Submenu<tauri::Wry>,
    node_candidates: std::sync::Mutex<Vec<String>>,
}

#[cfg(desktop)]
fn sync_tray_menu(app: &tauri::AppHandle, state: &AppState) {
    if let Some(handles) = app.try_state::<TrayMenuHandles>() {
        let cfg = lock_unpoisoned(&state.config).clone();
        let status = state.get_status();
        let _ = handles.mode_rule.set_checked(cfg.mode == "rule");
        let _ = handles.mode_global.set_checked(cfg.mode == "global");
        let _ = handles.mode_direct.set_checked(cfg.mode == "direct");
        let _ = handles.sys_proxy.set_checked(status.system_proxy);
        let _ = handles.tun_mode.set_checked(cfg.tun_mode);

        let candidates: Vec<String> = profile::list_ai_candidates_for_config(&state.data_dir, &cfg)
            .into_iter()
            .filter(|c| !ai_route::is_info_node(&c.name))
            .take(15)
            .map(|c| c.name)
            .collect();
        *lock_unpoisoned(&handles.node_candidates) = candidates.clone();

        while let Ok(Some(_)) = handles.node_submenu.remove_at(0) {}
        let current_ai = cfg.ai_node.as_deref().map(str::trim).unwrap_or("");
        let is_auto = current_ai.is_empty()
            || current_ai == ai_route::AI_AUTO_GROUP_NAME
            || current_ai == "Weige AI 自动优选";
        if let Ok(auto_item) = CheckMenuItem::with_id(
            app,
            "ai_node_auto",
            "Weige AI 自动优选",
            true,
            is_auto,
            None::<&str>,
        ) {
            let _ = handles.node_submenu.append(&auto_item);
        }
        if !candidates.is_empty() {
            if let Ok(sep) = PredefinedMenuItem::separator(app) {
                let _ = handles.node_submenu.append(&sep);
            }
            for (idx, name) in candidates.iter().enumerate() {
                if let Ok(item) = CheckMenuItem::with_id(
                    app,
                    format!("ai_node_item:{}", idx),
                    name,
                    true,
                    !is_auto && current_ai == name,
                    None::<&str>,
                ) {
                    let _ = handles.node_submenu.append(&item);
                }
            }
        }
    }
}

#[cfg(not(desktop))]
fn sync_tray_menu(_app: &tauri::AppHandle, _state: &AppState) {}

#[cfg(desktop)]
fn show_main_window(app: &tauri::AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.show();
        let _ = w.unminimize();
        let _ = w.set_focus();
        return;
    }
    if let Some(win_cfg) = app.config().app.windows.first() {
        if let Ok(w) = tauri::WebviewWindowBuilder::from_config(app, win_cfg).and_then(|b| b.build())
        {
            let _ = w.show();
            let _ = w.set_focus();
        }
    }
}

#[cfg(desktop)]
fn switch_mode_from_tray(app: tauri::AppHandle, state: Arc<AppState>, target_mode: &'static str) {
    tauri::async_runtime::spawn(async move {
        let changed = state.mutate_config(|cfg| {
            cfg.mode = target_mode.to_string();
            Ok(())
        });
        if let Err(e) = changed {
            let _ = app.emit("weige-tray-notice", format!("切换模式失败: {}", e));
            sync_tray_menu(&app, &state);
            return;
        }
        if state.get_status().core_running {
            let (ctl, secret) = {
                let c = lock_unpoisoned(&state.config);
                (c.external_controller.clone(), c.secret.clone())
            };
            let _ = api_client::core_request(
                &ctl,
                &secret,
                Method::PATCH,
                "/configs",
                Some(serde_json::json!({ "mode": target_mode })),
                5,
            )
            .await;
            if target_mode == "global" {
                sync_runtime_selectors_to_ai(&state).await;
            }
        }
        sync_tray_menu(&app, &state);
        let _ = app.emit("weige-state-changed", ());
    });
}

#[cfg(desktop)]
fn switch_ai_node_from_tray(app: tauri::AppHandle, state: Arc<AppState>, node: Option<String>) {
    tauri::async_runtime::spawn(async move {
        let clean_node = node
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != ai_route::AI_AUTO_GROUP_NAME && s != "Weige AI 自动优选");
        let saved = state.mutate_config(|cfg| {
            cfg.ai_node = clean_node.clone();
            Ok(())
        });
        let Ok(cfg) = saved else {
            sync_tray_menu(&app, &state);
            return;
        };
        let target = cfg
            .ai_node
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(ai_route::AI_AUTO_GROUP_NAME)
            .to_string();
        if state.get_status().core_running && !hot_switch_ai_node(&state, &target).await {
            if let Ok(st) = start_core_async(&state, false).await {
                if st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
            }
        }
        if cfg.auto_match_node_region && ai_route::detect_region(&target).is_some() {
            let _ = resolve_and_sync_node_region(&state, Some(ai_route::AI_GROUP_NAME), &target).await;
        }
        sync_tray_menu(&app, &state);
        let _ = app.emit("weige-state-changed", ());
    });
}

#[derive(Debug, Serialize)]
pub struct AppStatePayload {
    pub config: AppConfig,
    pub profiles: Vec<ProfileItem>,
    pub chains: Vec<ProxyChainItem>,
    pub custom_rules: Vec<CustomRuleItem>,
    pub status: RuntimeStatus,
}

async fn start_core_async(
    state: &Arc<AppState>,
    _force_probe: bool,
) -> Result<RuntimeStatus, String> {
    let st = Arc::clone(state);
    tokio::task::spawn_blocking(move || st.start_core())
        .await
        .map_err(|e| format!("启动内核任务异常: {}", e))?
}

async fn hot_switch_ai_node(state: &Arc<AppState>, target_member: &str) -> bool {
    let cfg = lock_unpoisoned(&state.config).clone();
    let path = format!("/proxies/{}", url_encode(ai_route::AI_GROUP_NAME));
    let ok = api_client::core_request(
        &cfg.external_controller,
        &cfg.secret,
        Method::PUT,
        &path,
        Some(serde_json::json!({ "name": target_member })),
        3,
    )
    .await
    .is_ok();
    if ok {
        sync_runtime_selectors_to_ai(state).await;
    }
    ok
}

#[tauri::command]
fn get_runtime_status(state: State<'_, Arc<AppState>>) -> RuntimeStatus {
    state.get_status()
}

fn mask_config_for_frontend(cfg: &AppConfig) -> AppConfig {
    let mut masked = cfg.clone();
    masked.secret = if cfg.secret.trim().is_empty() {
        String::new()
    } else {
        "__SAVED__".to_string()
    };
    masked.webdav.password = if cfg.webdav.password.trim().is_empty() {
        String::new()
    } else {
        "__SAVED__".to_string()
    };
    masked
}

#[tauri::command]
async fn get_app_state(state: State<'_, Arc<AppState>>) -> Result<AppStatePayload, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        #[allow(unused_mut)]
        let mut config = lock_unpoisoned(&st.config).clone();
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            config.auto_launch = sysproxy::is_auto_launch_enabled();
        }
        let profiles = profile::load_profiles(&st.data_dir);
        let chains = profile::load_chains(&st.data_dir);
        let custom_rules = profile::load_custom_rules(&st.data_dir);
        let status = st.get_status();
        AppStatePayload {
            config: mask_config_for_frontend(&config),
            profiles,
            chains,
            custom_rules,
            status,
        }
    })
    .await
    .map_err(|e| format!("读取应用状态失败: {}", e))
}

fn lock_unpoisoned<T>(m: &std::sync::Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn validate_and_sanitize_app_config(cfg: &mut AppConfig) -> Result<(), String> {
    if !matches!(cfg.language.as_str(), "zh" | "en") {
        return Err("不支持的界面语言设置".to_string());
    }
    if !matches!(cfg.theme.as_str(), "system" | "light" | "dark") {
        return Err("不支持的主题设置".to_string());
    }
    if !matches!(cfg.mode.as_str(), "rule" | "global" | "direct") {
        return Err("代理模式只能为 rule、global 或 direct".to_string());
    }
    if !matches!(
        cfg.log_level.as_str(),
        "info" | "warning" | "error" | "debug" | "silent"
    ) {
        return Err("日志等级无效".to_string());
    }
    if !matches!(cfg.tun_stack.as_str(), "system" | "gvisor" | "mixed") {
        return Err("TUN 协议栈只能为 system、gvisor 或 mixed".to_string());
    }

    if cfg.mixed_port == 0 || cfg.socks_port == 0 || cfg.http_port == 0 {
        return Err("代理端口号必须在 1–65535 之间".to_string());
    }
    if cfg.mixed_port == cfg.socks_port
        || cfg.mixed_port == cfg.http_port
        || cfg.socks_port == cfg.http_port
    {
        return Err("混合端口、SOCKS 端口与 HTTP 端口不能互相重复".to_string());
    }

    let ctl = cfg.external_controller.trim().to_string();
    let Some((host_raw, port_str)) = ctl.rsplit_once(':') else {
        return Err("控制接口地址格式错误（示例：127.0.0.1:9097）".to_string());
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| "控制接口端口无效（1–65535）".to_string())?;
    if port == 0 {
        return Err("控制接口端口不能为 0".to_string());
    }
    if port == cfg.mixed_port || port == cfg.socks_port || port == cfg.http_port {
        return Err("控制接口端口不能与代理端口相同".to_string());
    }

    let host = host_raw.trim_matches(|c| c == '[' || c == ']');
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1";
    if !is_loopback && cfg.secret.trim().len() < 16 {
        return Err("将控制接口绑定到非本机回环地址时，必须设置至少 16 位字符的高强度 API 密钥 (Secret)".to_string());
    }
    // 即使本机回环也默认保持随机密钥，防止网页跨域探测本地 9097 端口
    if cfg.secret.trim().is_empty() {
        cfg.secret = profile::try_generate_random_secret()?;
    }
    cfg.external_controller = ctl;

    if cfg.share_node.port == 0 {
        return Err("共享出口节点端口号必须在 1–65535 之间".to_string());
    }
    if cfg.share_node.port == cfg.mixed_port
        || cfg.share_node.port == cfg.socks_port
        || cfg.share_node.port == cfg.http_port
        || cfg.share_node.port == port
    {
        return Err("共享出口节点端口不能与本地代理或控制接口端口相同".to_string());
    }
    if cfg.share_node.node_name.trim().is_empty() {
        cfg.share_node.node_name = "CN 家里国内节点".to_string();
    } else {
        cfg.share_node.node_name = cfg.share_node.node_name.trim().to_string();
    }
    cfg.share_node.public_host = cfg.share_node.public_host.trim().to_string();
    cfg.share_node.password = cfg.share_node.password.trim().to_string();
    cfg.share_node.ts_auth_key = cfg.share_node.ts_auth_key.trim().to_string();
    cfg.share_node.ts_control_url = cfg.share_node.ts_control_url.trim().to_string();
    let clean_ts_host: String = cfg
        .share_node
        .ts_hostname
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(48)
        .collect();
    cfg.share_node.ts_hostname = if clean_ts_host.is_empty() {
        "weige-home".to_string()
    } else {
        clean_ts_host.to_ascii_lowercase()
    };
    if cfg.share_node.ts_enabled && !cfg.share_node.ts_control_url.is_empty() {
        let ok = url::Url::parse(&cfg.share_node.ts_control_url)
            .is_ok_and(|u| matches!(u.scheme(), "http" | "https") && u.host_str().is_some());
        if !ok {
            return Err("Tailscale Control URL 格式无效（必须为 http:// 或 https:// 开头）".to_string());
        }
    }
    if cfg.share_node.enabled {
        if cfg.share_node.password.is_empty() {
            let gen = profile::try_generate_random_secret()?;
            cfg.share_node.password = gen[..20.min(gen.len())].to_string();
        } else if cfg.share_node.password.chars().count() < 8 {
            return Err("共享出口节点密码长度至少 8 位（建议留空自动生成随机高强度密钥）".to_string());
        }
    }
    Ok(())
}

#[tauri::command]
async fn update_app_config(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    mut config: AppConfig,
) -> Result<RuntimeStatus, String> {
    let prev = {
        let _tx = lock_unpoisoned(&state.config_tx_lock);
        let mut guard = lock_unpoisoned(&state.config);
        let prev = guard.clone();
        // 前端收到的密钥已脱敏为 "__SAVED__"，若未修改或留空则沿用既有密钥，绝不无故轮换或误重启内核
        let submitted_secret = config.secret.trim().to_string();
        if submitted_secret.is_empty() || submitted_secret == "__SAVED__" {
            config.secret = prev.secret.clone();
        } else {
            config.secret = submitted_secret;
        }
        let submitted_wd_pw = config.webdav.password.trim().to_string();
        if submitted_wd_pw == "__SAVED__" {
            config.webdav.password = prev.webdav.password.clone();
        }
        config.webdav.url = config.webdav.url.trim().to_string();
        config.webdav.username = config.webdav.username.trim().to_string();
        validate_and_sanitize_app_config(&mut config)?;
        // 路由器、订阅选择与代理开关由专用命令管理，防止设置页旧草稿覆盖托盘或后台状态
        config.router = prev.router.clone();
        config.current_profile_id = prev.current_profile_id.clone();
        config.merged_profile_ids = prev.merged_profile_ids.clone();
        config.system_proxy = prev.system_proxy;
        config.tun_mode = prev.tun_mode;
        if prev.auto_launch != config.auto_launch {
            sysproxy::set_auto_launch(config.auto_launch)?;
            state.sync_android_auto_launch(config.auto_launch)?;
        }
        profile::save_app_config(&state.data_dir, &config)?;
        *guard = config.clone();
        prev
    };

    if prev.auto_match_node_region && !config.auto_match_node_region {
        let data_dir = state.data_dir.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let _ = diagnostics::restore_region_and_timezone(&data_dir);
        });
    }

    let only_ai_node_changed = prev.ai_route_enabled
        && config.ai_route_enabled
        && prev.ai_node != config.ai_node;

    if prev.mixed_port != config.mixed_port && config.system_proxy {
        #[cfg(any(target_os = "windows", target_os = "macos"))]
        {
            let _ = sysproxy::set_system_proxy(true, "127.0.0.1", config.mixed_port);
        }
    }

    let prev_share_enabled = prev.share_node.enabled;
    let prev_share_port = prev.share_node.port;
    let share_fw_changed = prev_share_enabled != config.share_node.enabled
        || (config.share_node.enabled && prev_share_port != config.share_node.port);
    if share_fw_changed && !cfg!(target_os = "android") {
        let en = config.share_node.enabled;
        let port = config.share_node.port;
        let _ = tokio::task::spawn_blocking(move || elevation::sync_share_node_firewall(en, port))
            .await;
    }

    let needs_restart = prev.mixed_port != config.mixed_port
        || prev.socks_port != config.socks_port
        || prev.http_port != config.http_port
        || prev.external_controller != config.external_controller
        || prev.secret != config.secret
        || prev.allow_lan != config.allow_lan
        || prev.ipv6 != config.ipv6
        || prev.log_level != config.log_level
        || prev.tun_stack != config.tun_stack
        || prev.tun_mode != config.tun_mode
        || prev.ai_route_enabled != config.ai_route_enabled
        || prev.overseas_proxy_dns != config.overseas_proxy_dns
        || prev.ad_block_enabled != config.ad_block_enabled
        || prev.share_node != config.share_node
        || prev.global_override != config.global_override
        || (!only_ai_node_changed && prev.ai_node != config.ai_node);

    if state.get_status().core_running {
        if needs_restart {
            let force_probe = prev.overseas_proxy_dns != config.overseas_proxy_dns;
            let st = start_core_async(&state, force_probe).await?;
            if st.core_running {
                sync_runtime_selectors_to_ai(&state).await;
            }
            sync_tray_menu(&app, &state);
            return Ok(st);
        }
        if only_ai_node_changed {
            let target = config
                .ai_node
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(ai_route::AI_AUTO_GROUP_NAME);
            if !hot_switch_ai_node(&state, target).await {
                let st = start_core_async(&state, false).await?;
                if st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
                sync_tray_menu(&app, &state);
                return Ok(st);
            }
        } else if prev.mode != config.mode {
            sync_runtime_selectors_to_ai(&state).await;
        }
    }
    let st = state.get_status();
    sync_tray_menu(&app, &state);
    Ok(st)
}

#[tauri::command]
async fn get_share_node_info(state: State<'_, Arc<AppState>>) -> Result<ShareNodeInfo, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        // 若尚未生成共享密钥，先惰性生成并保存，便于 UI 预览与配置
        let mut cfg = lock_unpoisoned(&st.config).clone();
        if cfg.share_node.password.trim().is_empty() {
            if let Ok(gen) = profile::try_generate_random_secret() {
                let pw = gen[..20.min(gen.len())].to_string();
                if let Ok(updated) = st.mutate_config(|c| {
                    if c.share_node.password.trim().is_empty() {
                        c.share_node.password = pw.clone();
                    }
                    Ok(())
                }) {
                    cfg = updated;
                }
            }
        }
        let local_ips = elevation::list_local_ipv4_candidates();
        let active = cfg.share_node.enabled && st.get_status().core_running;
        let fw_note = if cfg.share_node.enabled && cfg!(target_os = "windows") && !elevation::is_elevated() {
            Some("当前未以管理员身份运行：若同网段或公网连不上，请点首页「以管理员身份重启」或在 Windows 防火墙放行该 TCP/UDP 端口。".to_string())
        } else {
            None
        };
        profile::build_share_node_info(&st.data_dir, &cfg, &local_ips, active, fw_note)
    })
    .await
    .map_err(|e| format!("读取共享出口信息失败: {}", e))
}

#[tauri::command]
async fn regenerate_share_node_password(
    state: State<'_, Arc<AppState>>,
) -> Result<AppStatePayload, String> {
    let gen = profile::try_generate_random_secret()?;
    let new_pw = gen[..20.min(gen.len())].to_string();
    let cfg = state.mutate_config(|c| {
        c.share_node.password = new_pw.clone();
        Ok(())
    })?;
    if cfg.share_node.enabled && state.get_status().core_running {
        let st = start_core_async(&state, false).await?;
        if st.core_running {
            sync_runtime_selectors_to_ai(&state).await;
        }
    }
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&cfg),
        profiles: profile::load_profiles(&state.data_dir),
        chains: profile::load_chains(&state.data_dir),
        custom_rules: profile::load_custom_rules(&state.data_dir),
        status: state.get_status(),
    })
}

#[tauri::command]
async fn set_auto_launch(state: State<'_, Arc<AppState>>, enable: bool) -> Result<bool, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        sysproxy::set_auto_launch(enable)?;
        st.sync_android_auto_launch(enable)?;
        st.mutate_config(|c| {
            c.auto_launch = enable;
            Ok(())
        })?;
        Ok(enable)
    })
    .await
    .map_err(|e| format!("设置开机启动失败: {}", e))?
}

#[tauri::command]
fn is_battery_optimization_ignored(state: State<'_, Arc<AppState>>) -> bool {
    state.is_battery_optimization_ignored()
}

#[tauri::command]
fn request_ignore_battery_optimization(state: State<'_, Arc<AppState>>) -> Result<bool, String> {
    state.request_ignore_battery_optimization()
}

#[tauri::command]
async fn toggle_system_proxy(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> Result<RuntimeStatus, String> {
    let st = Arc::clone(state.inner());
    let status = tokio::task::spawn_blocking(move || {
        st.mutate_config(|cfg| {
            sysproxy::set_system_proxy(enable, "127.0.0.1", cfg.mixed_port)?;
            cfg.system_proxy = enable;
            Ok(())
        })?;
        Ok::<RuntimeStatus, String>(st.get_status())
    })
    .await
    .map_err(|e| format!("切换系统代理失败: {}", e))??;
    sync_tray_menu(&app, &state);
    Ok(status)
}

#[tauri::command]
async fn toggle_tun_mode(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    enable: bool,
) -> Result<RuntimeStatus, String> {
    if enable && cfg!(any(target_os = "windows", target_os = "macos")) && !elevation::is_elevated() {
        let msg = if cfg!(target_os = "macos") {
            "NEED_ADMIN:macOS 开启虚拟网卡 (TUN) 需要先授权内核权限，请点击「授权并开启 TUN」输入开机密码一次。"
        } else {
            "NEED_ADMIN:Windows 开启虚拟网卡 (TUN) 需要管理员权限，请点击「以管理员身份重启并开启」。"
        };
        sync_tray_menu(&app, &state);
        return Err(msg.to_string());
    }
    state.mutate_config(|cfg| {
        cfg.tun_mode = enable;
        if enable && cfg.tun_stack.trim().is_empty() {
            cfg.tun_stack = if cfg!(target_os = "android") {
                "gvisor".to_string()
            } else {
                "mixed".to_string()
            };
        }
        Ok(())
    })?;
    let status = start_core_async(&state, false).await?;
    #[cfg(target_os = "android")]
    if enable && !status.vpn_active {
        let _ = state.mutate_config(|cfg| {
            cfg.tun_mode = false;
            Ok(())
        });
        return Err(status
            .last_error
            .unwrap_or_else(|| "Android VPN 未能建立，请确认已授予 VPN 权限后重试".to_string()));
    }
    if status.core_running {
        sync_runtime_selectors_to_ai(&state).await;
    }
    sync_tray_menu(&app, &state);
    Ok(status)
}

#[tauri::command]
async fn get_tun_preflight(
    state: State<'_, Arc<AppState>>,
    force: Option<bool>,
) -> Result<TunPreflight, String> {
    let st = Arc::clone(state.inner());
    let force_refresh = force.unwrap_or(false);
    tokio::task::spawn_blocking(move || TunPreflight {
        platform: std::env::consts::OS.to_string(),
        is_admin: elevation::is_elevated(),
        tun_effective: st.get_status().tun_effective,
        conflicts: elevation::detect_conflicting_clients_with_cache(force_refresh),
    })
    .await
    .map_err(|e| format!("环境预检失败: {}", e))
}

#[tauri::command]
async fn restart_as_admin(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    auto_tun: Option<bool>,
) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let _ = app;
        let _ = state.stop_core();
        tokio::task::spawn_blocking(elevation::grant_macos_tun_permission)
            .await
            .map_err(|e| format!("macOS 权限授权任务失败: {}", e))??;
        if auto_tun == Some(true) {
            state.mutate_config(|cfg| {
                cfg.tun_mode = true;
                if cfg.tun_stack.trim().is_empty() {
                    cfg.tun_stack = "mixed".to_string();
                }
                Ok(())
            })?;
        }
        let st = start_core_async(&state, false).await?;
        if st.core_running {
            sync_runtime_selectors_to_ai(&state).await;
        }
        return Ok(());
    }

    #[cfg(not(target_os = "macos"))]
    {
        let mut args = Vec::new();
        if auto_tun == Some(true) {
            args.push("--auto-tun".to_string());
        }
        // 交接给新管理员实例前先停旧内核，并标记 handover_exiting，防止旧进程退出时冲掉新实例配置好的系统代理与环境
        state
            .handover_exiting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = state.stop_core();
        if let Err(e) = elevation::relaunch_as_admin(&args) {
            state
                .handover_exiting
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return Err(e);
        }
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(200));
            app.exit(0);
        });
        Ok(())
    }
}

#[tauri::command]
async fn list_ai_node_candidates(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AiNodeCandidate>, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        let cfg = lock_unpoisoned(&st.config).clone();
        profile::list_ai_candidates_for_config(&st.data_dir, &cfg)
    })
    .await
    .map_err(|e| format!("读取 AI 候选节点失败: {}", e))
}

async fn resolve_and_sync_node_region(
    state: &Arc<AppState>,
    group: Option<&str>,
    target_name: &str,
) -> Option<RegionSyncResult> {
    let cfg = lock_unpoisoned(&state.config).clone();
    if !cfg.auto_match_node_region {
        return None;
    }

    let clean_target = target_name.trim();
    if clean_target.is_empty()
        || clean_target.eq_ignore_ascii_case("DIRECT")
        || clean_target.eq_ignore_ascii_case("REJECT")
        || clean_target.eq_ignore_ascii_case("PASS")
    {
        return None;
    }

    if let Some(g) = group {
        if ai_route::is_domestic_or_direct_group(g, None) {
            return None;
        }
    }

    let chains = profile::load_chains(&state.data_dir);
    let mut effective = clean_target.to_string();

    // Unwrap nested proxy groups via Core API when needed
    if state.get_status().core_running {
        if let Ok(val) = api_client::core_request(
            &cfg.external_controller,
            &cfg.secret,
            Method::GET,
            "/proxies",
            None,
            3,
        )
        .await
        {
            if let Some(map) = val.get("proxies").and_then(|v| v.as_object()) {
                for _ in 0..6 {
                    if let Some(ch) = chains.iter().find(|c| c.name == effective) {
                        effective = ch.exit_proxy.clone();
                        continue;
                    }
                    if let Some(now) = map
                        .get(&effective)
                        .and_then(|info| info.get("now"))
                        .and_then(|v| v.as_str())
                    {
                        if !now.is_empty() && now != effective {
                            effective = now.to_string();
                            continue;
                        }
                    }
                    break;
                }
            }
        }
    }
    if let Some(ch) = chains.iter().find(|c| c.name == effective) {
        effective = ch.exit_proxy.clone();
    }

    if effective.eq_ignore_ascii_case("DIRECT")
        || effective.eq_ignore_ascii_case("REJECT")
        || effective.eq_ignore_ascii_case("PASS")
    {
        return None;
    }

    let (country_code, tz_opt) = if let Some(code) = ai_route::detect_region(&effective) {
        let tz = ai_route::region_timezone_hint(code, &effective);
        (Some(code.to_string()), Some(tz.to_string()))
    } else if state.get_status().core_running {
        diagnostics::probe_exit_country_and_tz(&cfg)
            .await
            .unwrap_or((None, None))
    } else {
        (None, None)
    };

    if country_code.is_none() && tz_opt.is_none() {
        return None;
    }

    diagnostics::apply_match_region(
        &state.data_dir,
        country_code.as_deref(),
        tz_opt.as_deref(),
    )
    .ok()
}

/// 在 Core 启动/重载后，将 GLOBAL 及非国内/直连 Selector 策略组同步到当前选定的 AI 节点
async fn sync_runtime_selectors_to_ai(state: &Arc<AppState>) {
    if !state.get_status().core_running {
        return;
    }
    let cfg = lock_unpoisoned(&state.config).clone();
    let pref = cfg
        .ai_node
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let primary_target = match pref {
        Some(p) => Some(p),
        None if cfg.ai_route_enabled => Some(ai_route::AI_AUTO_GROUP_NAME.to_string()),
        None if cfg.mode == "global" => None,
        None => return,
    };

    // 等待 REST API 就绪（最多 ~1.6s）
    let mut proxies_val: Option<Value> = None;
    for _ in 0..8 {
        if let Ok(v) = api_client::core_request(
            &cfg.external_controller,
            &cfg.secret,
            Method::GET,
            "/proxies",
            None,
            2,
        )
        .await
        {
            proxies_val = Some(v);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    let Some(map) = proxies_val
        .as_ref()
        .and_then(|v| v.get("proxies"))
        .and_then(|v| v.as_object())
    else {
        return;
    };

    let is_usable_global_candidate = |name: &str| -> bool {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || matches!(
                trimmed,
                "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "PASS-RULE" | "COMPATIBLE" | "GLOBAL"
            )
            || trimmed == ai_route::SUNLOGIN_GROUP_NAME
            || trimmed == "Weige-Tailscale-Tunnel"
            || ai_route::is_info_node(trimmed)
        {
            return false;
        }
        if let Some(pinfo) = map.get(trimmed) {
            let ptype = pinfo.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if ptype.eq_ignore_ascii_case("Tailscale") {
                return false;
            }
        }
        true
    };

    // 仅在目标策略组不包含 Weige AI 自动优选时，才退化解析其实际子成员 now，避免启动瞬间将 GLOBAL/主选择器锁死到未测速的首节点
    let fallback_auto_now = map
        .get(ai_route::AI_AUTO_GROUP_NAME)
        .and_then(|v| v.get("now"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    // 全局模式下若未启用/不存在 AI 自动优选组，依次从主选择器当前节点或 GLOBAL 可用代理中回退，避免 GLOBAL 默认留在 DIRECT
    let fallback_global_target = if cfg.mode == "global" {
        map.iter()
            .find_map(|(gname, ginfo)| {
                let gtype = ginfo.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if gtype != "Selector"
                    || gname == "GLOBAL"
                    || gname == ai_route::AI_GROUP_NAME
                    || gname == ai_route::SUNLOGIN_GROUP_NAME
                {
                    return None;
                }
                let first_str = ginfo
                    .get("all")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str());
                if ai_route::is_domestic_or_direct_group(gname, first_str) {
                    return None;
                }
                ginfo
                    .get("now")
                    .and_then(|v| v.as_str())
                    .filter(|s| is_usable_global_candidate(s))
                    .map(|s| s.to_string())
            })
            .or_else(|| {
                map.get("GLOBAL")
                    .and_then(|v| v.get("all"))
                    .and_then(|v| v.as_array())
                    .and_then(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str())
                            .find(|s| is_usable_global_candidate(s))
                            .map(|s| s.to_string())
                    })
            })
    } else {
        None
    };

    let mut any_changed = false;
    for (gname, info) in map {
        let gtype = info.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if gtype != "Selector" {
            continue;
        }
        if gname == ai_route::AI_GROUP_NAME || gname == ai_route::SUNLOGIN_GROUP_NAME {
            continue;
        }
        if gname != "GLOBAL" {
            if primary_target.is_none() {
                continue;
            }
            let first_str = info
                .get("all")
                .and_then(|v| v.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_str());
            if ai_route::is_domestic_or_direct_group(gname, first_str) {
                continue;
            }
        }
        let all_members: Vec<&str> = info
            .get("all")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let mut chosen = match primary_target.as_deref() {
            Some(target) if all_members.contains(&target) => Some(target),
            Some(target) if target == ai_route::AI_AUTO_GROUP_NAME => {
                if all_members.contains(&ai_route::AI_GROUP_NAME) {
                    Some(ai_route::AI_GROUP_NAME)
                } else {
                    fallback_auto_now
                        .as_deref()
                        .filter(|n| all_members.contains(n))
                }
            }
            _ => None,
        };
        if chosen.is_none() && gname == "GLOBAL" && cfg.mode == "global" {
            let current_now = info.get("now").and_then(|v| v.as_str()).unwrap_or("");
            if current_now.is_empty()
                || matches!(current_now, "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS" | "COMPATIBLE")
                || current_now == "Weige-Tailscale-Tunnel"
            {
                chosen = fallback_global_target
                    .as_deref()
                    .filter(|n| all_members.contains(n));
            }
        }
        if let Some(target_member) = chosen {
            let current_now = info.get("now").and_then(|v| v.as_str()).unwrap_or("");
            if current_now != target_member {
                let path = format!("/proxies/{}", url_encode(gname));
                if api_client::core_request(
                    &cfg.external_controller,
                    &cfg.secret,
                    Method::PUT,
                    &path,
                    Some(serde_json::json!({ "name": target_member })),
                    3,
                )
                .await
                .is_ok()
                {
                    any_changed = true;
                }
            }
        }
    }
    if any_changed {
        let _ = api_client::core_request(
            &cfg.external_controller,
            &cfg.secret,
            Method::DELETE,
            "/connections",
            None,
            2,
        )
        .await;
    }
}

#[tauri::command]
async fn set_ai_routing(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    enabled: bool,
    ai_node: Option<String>,
) -> Result<AppStatePayload, String> {
    let mut prev_enabled = false;
    let cfg = state.mutate_config(|c| {
        prev_enabled = c.ai_route_enabled;
        c.ai_route_enabled = enabled;
        c.ai_node = ai_node.filter(|s| !s.trim().is_empty());
        Ok(())
    })?;

    let target = cfg
        .ai_node
        .clone()
        .unwrap_or_else(|| ai_route::AI_AUTO_GROUP_NAME.to_string());

    let status = if state.get_status().core_running {
        // AI 专线原本已开启且只是切换节点时，走 REST API 毫秒级热切换，不杀内核重启；
        // 若本来未开启且仅预选节点也不触发内核重启
        if (!prev_enabled && !enabled)
            || (prev_enabled && enabled && hot_switch_ai_node(&state, &target).await)
        {
            state.get_status()
        } else {
            let st = start_core_async(&state, false).await?;
            if st.core_running {
                sync_runtime_selectors_to_ai(&state).await;
            }
            st
        }
    } else {
        state.get_status()
    };

    if cfg.auto_match_node_region && (enabled || cfg.ai_node.is_some()) {
        if ai_route::detect_region(&target).is_some() {
            // 可由节点名直接确定地区/时区，原生 Win32 + 注册表同步约 10-30ms，立即生效
            let _ = resolve_and_sync_node_region(&state, Some(ai_route::AI_GROUP_NAME), &target).await;
        } else {
            // 未知地区名需走出口网络探测，放后台执行避免阻塞界面下拉框
            let st_bg = Arc::clone(state.inner());
            let target_bg = target.clone();
            let auto_mode = cfg.ai_node.is_none() && status.core_running;
            tauri::async_runtime::spawn(async move {
                if auto_mode {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                let _ =
                    resolve_and_sync_node_region(&st_bg, Some(ai_route::AI_GROUP_NAME), &target_bg)
                        .await;
            });
        }
    }

    sync_tray_menu(&app, &state);
    let profiles = profile::load_profiles(&state.data_dir);
    let chains = profile::load_chains(&state.data_dir);
    let custom_rules = profile::load_custom_rules(&state.data_dir);
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&cfg),
        profiles,
        chains,
        custom_rules,
        status,
    })
}

#[tauri::command]
async fn start_core(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<RuntimeStatus, String> {
    let status = start_core_async(&state, false).await?;
    if status.core_running {
        sync_runtime_selectors_to_ai(&state).await;
    }
    sync_tray_menu(&app, &state);
    Ok(status)
}

#[tauri::command]
async fn stop_core(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<RuntimeStatus, String> {
    let st = Arc::clone(state.inner());
    let status = tokio::task::spawn_blocking(move || {
        let status = st.stop_core()?;
        let auto_restore = lock_unpoisoned(&st.config).auto_restore_env;
        if auto_restore {
            let _ = diagnostics::restore_temp_env(&st.data_dir);
        }
        Ok::<RuntimeStatus, String>(status)
    })
    .await
    .map_err(|e| format!("停止内核失败: {}", e))??;
    sync_tray_menu(&app, &state);
    Ok(status)
}

#[tauri::command]
async fn restart_core(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
) -> Result<RuntimeStatus, String> {
    // 显式点击重启内核时强制刷新多入口探测缓存
    let status = start_core_async(&state, true).await?;
    if status.core_running {
        sync_runtime_selectors_to_ai(&state).await;
    }
    sync_tray_menu(&app, &state);
    Ok(status)
}

#[tauri::command]
fn get_core_logs(state: State<'_, Arc<AppState>>) -> Vec<CoreLogLine> {
    state.get_logs()
}

#[tauri::command]
fn clear_core_logs(state: State<'_, Arc<AppState>>) {
    state.clear_logs();
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
async fn import_profile_url(
    state: State<'_, Arc<AppState>>,
    url: String,
    name: Option<String>,
    user_agent: Option<String>,
    timeout_secs: Option<u64>,
    use_proxy: Option<bool>,
    allow_invalid_cert: Option<bool>,
    allow_insecure_nodes: Option<bool>,
    allow_local_url: Option<bool>,
) -> Result<Vec<ProfileItem>, String> {
    let custom_name = name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty());
    let allow_insecure_nodes_flag = allow_insecure_nodes.unwrap_or(false);

    match subscription_parser::resolve_import_input(&url)? {
        subscription_parser::ImportInput::InlineContent {
            content,
            suggested_name,
        } => {
            let (normalized, stripped) = subscription_parser::normalize_profile_content_with_options(
                &content,
                allow_insecure_nodes_flag,
            )?;
            if stripped > 0 {
                eprintln!(
                    "[security] 内联导入配置已剥离 {} 个节点的 skip-cert-verify",
                    stripped
                );
            }
            let id = profile::next_unique_id("local");
            let file = format!("{}.yaml", id);
            let file_path = profile::safe_profile_path(&state.data_dir, &file)?;
            profile::atomic_write(&file_path, &normalized)
                .map_err(|e| format!("写入配置文件失败: {}", e))?;

            let display_name = custom_name
                .or(suggested_name)
                .unwrap_or_else(|| format!("Weige 导入节点 {}", id));

            let _io_guard = lock_unpoisoned(&state.profile_io_lock);
            let mut items = profile::load_profiles(&state.data_dir);
            items.push(ProfileItem {
                id,
                name: display_name,
                profile_type: "local".to_string(),
                url: None,
                file,
                updated: profile::now_unix(),
                update_interval: None,
                extra: None,
                allow_insecure_nodes: allow_insecure_nodes_flag,
                ..Default::default()
            });
            profile::save_profiles(&state.data_dir, &items)?;
            Ok(items)
        }
        subscription_parser::ImportInput::RemoteUrl {
            url: real_url,
            suggested_name,
            preferred_ua,
        } => {
            let use_proxy_flag = use_proxy.unwrap_or(false);
            let mixed_port = lock_unpoisoned(&state.config).mixed_port;
            let core_running = state.get_status().core_running;
            let clean_ua = user_agent
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let clamped_timeout = timeout_secs.map(|t| t.clamp(5, 120));
            let opts = profile::FetchOptions {
                user_agent: clean_ua.clone(),
                preferred_ua,
                timeout_secs: clamped_timeout.unwrap_or(20),
                proxy_port: if use_proxy_flag && core_running {
                    Some(mixed_port)
                } else {
                    None
                },
                allow_invalid_cert: allow_invalid_cert.unwrap_or(false),
                allow_insecure_nodes: allow_insecure_nodes_flag,
                allow_local_url: allow_local_url.unwrap_or(false),
            };

            let (content, extra, header_name) =
                profile::fetch_subscription_detailed(&real_url, opts).await?;
            let id = profile::next_unique_id("remote");
            let file = format!("{}.yaml", id);
            let file_path = profile::safe_profile_path(&state.data_dir, &file)?;
            profile::atomic_write(&file_path, &content)
                .map_err(|e| format!("写入配置文件失败: {}", e))?;

            let display_name = custom_name
                .or(suggested_name)
                .or(header_name)
                .unwrap_or_else(|| format!("Weige 订阅 {}", id));

            let _io_guard = lock_unpoisoned(&state.profile_io_lock);
            let mut items = profile::load_profiles(&state.data_dir);
            items.push(ProfileItem {
                id,
                name: display_name,
                profile_type: "remote".to_string(),
                url: Some(real_url),
                file,
                updated: profile::now_unix(),
                update_interval: None,
                extra,
                user_agent: clean_ua,
                timeout_secs: clamped_timeout,
                use_proxy: use_proxy_flag,
                allow_invalid_cert: allow_invalid_cert.unwrap_or(false),
                allow_insecure_nodes: allow_insecure_nodes_flag,
                allow_local_url: allow_local_url.unwrap_or(false),
            });
            profile::save_profiles(&state.data_dir, &items)?;
            Ok(items)
        }
    }
}

#[tauri::command]
fn import_profile_local(
    state: State<'_, Arc<AppState>>,
    name: String,
    content: String,
    allow_insecure_nodes: Option<bool>,
) -> Result<Vec<ProfileItem>, String> {
    let raw_content = match subscription_parser::resolve_import_input(&content)? {
        subscription_parser::ImportInput::InlineContent { content: inner, .. } => inner,
        subscription_parser::ImportInput::RemoteUrl { .. } => {
            return Err("检测到这是远程订阅链接，请直接在上方「订阅/一键导入链接」框中导入".to_string());
        }
    };
    let allow_insecure_nodes_flag = allow_insecure_nodes.unwrap_or(false);
    let (normalized, stripped) = subscription_parser::normalize_profile_content_with_options(
        &raw_content,
        allow_insecure_nodes_flag,
    )?;
    if stripped > 0 {
        eprintln!(
            "[security] 本地配置已剥离 {} 个节点的 skip-cert-verify",
            stripped
        );
    }
    let id = profile::next_unique_id("local");
    let file = format!("{}.yaml", id);
    let file_path = profile::safe_profile_path(&state.data_dir, &file)?;
    profile::atomic_write(&file_path, &normalized)
        .map_err(|e| format!("写入配置文件失败: {}", e))?;

    let _io_guard = lock_unpoisoned(&state.profile_io_lock);
    let mut items = profile::load_profiles(&state.data_dir);
    items.push(ProfileItem {
        id,
        name,
        profile_type: "local".to_string(),
        url: None,
        file,
        updated: profile::now_unix(),
        update_interval: None,
        extra: None,
        allow_insecure_nodes: allow_insecure_nodes_flag,
        ..Default::default()
    });
    profile::save_profiles(&state.data_dir, &items)?;
    Ok(items)
}

async fn update_profile_inner(state: &Arc<AppState>, id: &str) -> Result<Vec<ProfileItem>, String> {
    let (stored_url, target_file, ua, t_secs, use_proxy, insecure_tls, allow_insecure_nodes, allow_local) = {
        let _io_guard = lock_unpoisoned(&state.profile_io_lock);
        let items = profile::load_profiles(&state.data_dir);
        let item = items
            .iter()
            .find(|i| i.id == id)
            .ok_or_else(|| "未找到指定配置".to_string())?;
        let u = item
            .url
            .clone()
            .ok_or_else(|| "该配置不是远程订阅".to_string())?;
        let _ = profile::safe_profile_path(&state.data_dir, &item.file)?;
        (
            u,
            item.file.clone(),
            item.user_agent.clone(),
            item.timeout_secs.unwrap_or(20).clamp(5, 120),
            item.use_proxy,
            item.allow_invalid_cert,
            item.allow_insecure_nodes,
            item.allow_local_url,
        )
    };

    let (url, preferred_ua) = match subscription_parser::resolve_import_input(&stored_url) {
        Ok(subscription_parser::ImportInput::RemoteUrl {
            url: real_url,
            preferred_ua,
            ..
        }) => (real_url, preferred_ua),
        _ => (stored_url, None),
    };

    let mixed_port = lock_unpoisoned(&state.config).mixed_port;
    let core_running = state.get_status().core_running;
    let opts = profile::FetchOptions {
        user_agent: ua,
        preferred_ua,
        timeout_secs: t_secs,
        proxy_port: if use_proxy && core_running {
            Some(mixed_port)
        } else {
            None
        },
        allow_invalid_cert: insecure_tls,
        allow_insecure_nodes,
        allow_local_url: allow_local,
    };

    let (content, extra) = profile::fetch_subscription_with_options(&url, opts).await?;

    let items = {
        let _io_guard = lock_unpoisoned(&state.profile_io_lock);
        let mut latest = profile::load_profiles(&state.data_dir);
        let item = latest
            .iter_mut()
            .find(|i| i.id == id)
            .ok_or_else(|| "更新期间该订阅已被移除".to_string())?;
        let file_path = profile::safe_profile_path(&state.data_dir, &target_file)?;
        profile::atomic_write(&file_path, &content)
            .map_err(|e| format!("更新配置失败: {}", e))?;
        item.url = Some(url);
        item.updated = profile::now_unix();
        if extra.is_some() {
            item.extra = extra;
        }
        profile::save_profiles(&state.data_dir, &latest)?;
        latest
    };

    let cfg = lock_unpoisoned(&state.config).clone();
    let affects_active = cfg.current_profile_id.as_deref() == Some(id)
        || cfg.merged_profile_ids.iter().any(|m| m == id);
    let should_restart = state.get_status().core_running
        || state.desired_running.load(std::sync::atomic::Ordering::SeqCst)
        || (!cfg!(target_os = "android") && lock_unpoisoned(&state.last_error).is_some());
    if affects_active && should_restart {
        if let Ok(st) = start_core_async(state, true).await {
            if st.core_running {
                sync_runtime_selectors_to_ai(state).await;
            }
        }
    }

    Ok(items)
}

#[tauri::command]
async fn update_profile(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<Vec<ProfileItem>, String> {
    let items = update_profile_inner(state.inner(), &id).await?;
    sync_tray_menu(&app, &state);
    Ok(items)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
fn update_profile_meta(
    state: State<'_, Arc<AppState>>,
    id: String,
    name: String,
    url: Option<String>,
    user_agent: Option<String>,
    timeout_secs: Option<u64>,
    use_proxy: bool,
    allow_invalid_cert: bool,
    allow_insecure_nodes: Option<bool>,
    update_interval: Option<u64>,
) -> Result<Vec<ProfileItem>, String> {
    let _io_guard = lock_unpoisoned(&state.profile_io_lock);
    let mut items = profile::load_profiles(&state.data_dir);
    let item = items
        .iter_mut()
        .find(|i| i.id == id)
        .ok_or_else(|| "未找到指定配置".to_string())?;
    if !name.trim().is_empty() {
        item.name = name.trim().to_string();
    }
    if item.profile_type == "remote" {
        if let Some(u) = url.filter(|s| !s.trim().is_empty()) {
            let trimmed = u.trim().to_string();
            let resolved = match subscription_parser::resolve_import_input(&trimmed) {
                Ok(subscription_parser::ImportInput::RemoteUrl { url: real_url, .. }) => real_url,
                _ => trimmed,
            };
            item.url = Some(resolved);
        }
        if let Some(iv) = update_interval {
            item.update_interval = if iv == 0 {
                None
            } else {
                Some(iv.clamp(300, 30 * 86400))
            };
        }
    }
    item.user_agent = user_agent.filter(|s| !s.trim().is_empty());
    item.timeout_secs = timeout_secs.filter(|&t| t > 0).map(|t| t.clamp(5, 120));
    item.use_proxy = use_proxy;
    item.allow_invalid_cert = allow_invalid_cert;
    if let Some(flag) = allow_insecure_nodes {
        item.allow_insecure_nodes = flag;
    }
    profile::save_profiles(&state.data_dir, &items)?;
    Ok(items)
}

/// 切换配置后清理不存在于当前配置中的旧订阅节点名称，防止 AI 专线卡死在失效节点名
fn prune_stale_ai_node(data_dir: &std::path::Path, cfg: &mut AppConfig) {
    let Some(curr) = cfg.ai_node.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    if curr == ai_route::AI_AUTO_GROUP_NAME || curr == "Weige AI 自动优选" {
        return;
    }
    let candidates = profile::list_ai_candidates_for_config(data_dir, cfg);
    if !candidates.iter().any(|c| c.name == curr) {
        cfg.ai_node = None;
    }
}

#[tauri::command]
async fn select_profile(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<AppStatePayload, String> {
    let profiles = profile::load_profiles(&state.data_dir);
    if !profiles.iter().any(|p| p.id == id) {
        return Err("未找到指定配置".to_string());
    }
    let cfg = state.mutate_config(|cfg| {
        cfg.current_profile_id = Some(id);
        cfg.merged_profile_ids.clear();
        prune_stale_ai_node(&state.data_dir, cfg);
        Ok(())
    })?;

    let should_start = state.get_status().core_running
        || state.desired_running.load(std::sync::atomic::Ordering::SeqCst)
        || (!cfg!(target_os = "android") && lock_unpoisoned(&state.last_error).is_some());
    let status = if should_start {
        match start_core_async(&state, false).await {
            Ok(st) => {
                if st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
                st
            }
            Err(e) => {
                *lock_unpoisoned(&state.last_error) = Some(e);
                state.get_status()
            }
        }
    } else {
        state.get_status()
    };

    sync_tray_menu(&app, &state);
    let chains = profile::load_chains(&state.data_dir);
    let custom_rules = profile::load_custom_rules(&state.data_dir);
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&cfg),
        profiles,
        chains,
        custom_rules,
        status,
    })
}

#[tauri::command]
async fn set_merged_profiles(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    profile_ids: Vec<String>,
) -> Result<AppStatePayload, String> {
    let profiles = profile::load_profiles(&state.data_dir);
    let valid_ids: Vec<String> = profile_ids
        .into_iter()
        .filter(|id| profiles.iter().any(|p| &p.id == id))
        .collect();
    if valid_ids.is_empty() {
        return Err("至少需要选择 1 份配置".to_string());
    }
    let cfg = state.mutate_config(|cfg| {
        cfg.merged_profile_ids = if valid_ids.len() >= 2 {
            valid_ids.clone()
        } else {
            Vec::new()
        };
        cfg.current_profile_id = valid_ids.first().cloned();
        prune_stale_ai_node(&state.data_dir, cfg);
        Ok(())
    })?;

    let should_start = state.get_status().core_running
        || state.desired_running.load(std::sync::atomic::Ordering::SeqCst)
        || (!cfg!(target_os = "android") && lock_unpoisoned(&state.last_error).is_some());
    let status = if should_start {
        match start_core_async(&state, false).await {
            Ok(st) => {
                if st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
                st
            }
            Err(e) => {
                *lock_unpoisoned(&state.last_error) = Some(e);
                state.get_status()
            }
        }
    } else {
        state.get_status()
    };
    sync_tray_menu(&app, &state);
    let chains = profile::load_chains(&state.data_dir);
    let custom_rules = profile::load_custom_rules(&state.data_dir);
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&cfg),
        profiles,
        chains,
        custom_rules,
        status,
    })
}

#[tauri::command]
async fn delete_profile(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<AppStatePayload, String> {
    let profiles = {
        let _io_guard = lock_unpoisoned(&state.profile_io_lock);
        let mut profiles = profile::load_profiles(&state.data_dir);
        if profiles.len() <= 1 {
            return Err("至少保留一份配置".to_string());
        }
        if let Some(pos) = profiles.iter().position(|p| p.id == id) {
            let removed = profiles.remove(pos);
            if let Ok(safe_path) = profile::safe_profile_path(&state.data_dir, &removed.file) {
                let _ = fs::remove_file(safe_path);
            }
            profile::save_profiles(&state.data_dir, &profiles)?;
        }
        profiles
    };

    let mut deleted_active = false;
    let cfg = state.mutate_config(|cfg| {
        let had_merged = cfg.merged_profile_ids.iter().any(|m| m == &id);
        cfg.merged_profile_ids.retain(|m| m != &id);
        if cfg.current_profile_id.as_deref() == Some(&id) || had_merged {
            deleted_active = true;
            if cfg.current_profile_id.as_deref() == Some(&id) {
                cfg.current_profile_id = profiles.first().map(|p| p.id.clone());
            }
        }
        Ok(())
    })?;
    if deleted_active {
        let should_restart = state.get_status().core_running
            || state.desired_running.load(std::sync::atomic::Ordering::SeqCst)
            || (!cfg!(target_os = "android") && lock_unpoisoned(&state.last_error).is_some());
        if should_restart {
            match start_core_async(&state, false).await {
                Ok(st) => {
                    if st.core_running {
                        sync_runtime_selectors_to_ai(&state).await;
                    }
                }
                Err(e) => {
                    *lock_unpoisoned(&state.last_error) = Some(e);
                }
            }
        }
    }

    let chains = profile::load_chains(&state.data_dir);
    let custom_rules = profile::load_custom_rules(&state.data_dir);
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&cfg),
        profiles,
        chains,
        custom_rules,
        status: state.get_status(),
    })
}

#[tauri::command]
async fn read_profile_content(state: State<'_, Arc<AppState>>, id: String) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        let profiles = profile::load_profiles(&st.data_dir);
        let item = profiles
            .iter()
            .find(|p| p.id == id)
            .ok_or_else(|| "配置不存在".to_string())?;
        let path = profile::safe_profile_path(&st.data_dir, &item.file)?;
        fs::read_to_string(path).map_err(|e| format!("读取配置失败: {}", e))
    })
    .await
    .map_err(|e| format!("读取配置任务失败: {}", e))?
}

#[tauri::command]
async fn save_profile_content(
    state: State<'_, Arc<AppState>>,
    id: String,
    content: String,
) -> Result<RuntimeStatus, String> {
    let st = Arc::clone(state.inner());
    let id_clone = id.clone();
    let affects = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        let _io_guard = lock_unpoisoned(&st.profile_io_lock);
        let mut profiles = profile::load_profiles(&st.data_dir);
        let item = profiles
            .iter_mut()
            .find(|p| p.id == id_clone)
            .ok_or_else(|| "配置不存在".to_string())?;
        let (sanitized_yaml, stripped) = subscription_parser::normalize_profile_content_with_options(
            &content,
            item.allow_insecure_nodes,
        )?;
        if stripped > 0 {
            eprintln!(
                "[security] 保存配置「{}」时已剥离 {} 个节点的 skip-cert-verify",
                item.name, stripped
            );
        }
        let path = profile::safe_profile_path(&st.data_dir, &item.file)?;
        profile::atomic_write(&path, &sanitized_yaml)
            .map_err(|e| format!("保存配置失败: {}", e))?;
        item.updated = profile::now_unix();
        profile::save_profiles(&st.data_dir, &profiles)?;
        let cfg = lock_unpoisoned(&st.config).clone();
        Ok(cfg.current_profile_id.as_deref() == Some(&id_clone)
            || cfg.merged_profile_ids.iter().any(|m| m == &id_clone))
    })
    .await
    .map_err(|e| format!("保存配置任务异常: {}", e))??;

    if affects && state.get_status().core_running {
        let status = start_core_async(&state, false).await?;
        if status.core_running {
            sync_runtime_selectors_to_ai(&state).await;
        }
        return Ok(status);
    }
    Ok(state.get_status())
}

#[tauri::command]
async fn import_qx_rules(
    state: State<'_, Arc<AppState>>,
    profile_id: Option<String>,
    raw_text: String,
    remote_url: Option<String>,
    policy_override: Option<String>,
    include_remote: bool,
) -> Result<QxImportReport, String> {
    let mut combined_text = raw_text;
    if let Some(u) = remote_url.filter(|s| !s.trim().is_empty()) {
        let fetched = qx_rules::fetch_qx_remote_rules(u.trim()).await?;
        if !combined_text.trim().is_empty() {
            combined_text.push('\n');
        }
        combined_text.push_str(&fetched);
    }

    if combined_text.trim().is_empty() {
        return Err("请填写 QX 规则文本或远程规则 URL".to_string());
    }

    let policy_ref = policy_override.as_deref();
    let mut parsed = qx_rules::parse_qx_rules(&combined_text, policy_ref);

    if include_remote && !parsed.remote_entries.is_empty() {
        let entries_to_fetch: Vec<qx_rules::RemoteFilterEntry> =
            parsed.remote_entries.iter().take(15).cloned().collect();
        for entry in entries_to_fetch {
            match qx_rules::fetch_qx_remote_rules(&entry.url).await {
                Ok(remote_content) => {
                    let sub = qx_rules::parse_qx_rules_with_policy(
                        &remote_content,
                        policy_ref,
                        entry.force_policy.as_deref(),
                    );
                    parsed.total_lines += sub.total_lines;
                    parsed.skipped_count += sub.skipped_count;
                    for r in sub.rules {
                        if !parsed.rules.contains(&r) {
                            parsed.rules.push(r);
                        }
                    }
                    parsed.warnings.extend(sub.warnings.into_iter().take(3));
                }
                Err(e) => {
                    parsed
                        .warnings
                        .push(format!("拉取 filter_remote 失败 ({}): {}", entry.url, e));
                }
            }
        }
    }

    if parsed.rules.is_empty() {
        let hint = parsed
            .warnings
            .first()
            .cloned()
            .unwrap_or_else(|| "未解析出任何有效分流规则，请检查 QX 规则格式".to_string());
        return Err(hint);
    }

    let target_pid = profile_id.or_else(|| lock_unpoisoned(&state.config).current_profile_id.clone());
    let (resolved_id, report) = {
        let _io_guard = lock_unpoisoned(&state.profile_io_lock);
        qx_rules::inject_rules_into_profile(&state.data_dir, target_pid.as_deref(), parsed)?
    };

    let cfg = lock_unpoisoned(&state.config).clone();
    let affects = cfg.current_profile_id.as_deref() == Some(&resolved_id)
        || cfg.merged_profile_ids.iter().any(|m| m == &resolved_id);
    if affects && state.get_status().core_running {
        match start_core_async(&state, false).await {
            Ok(st) => {
                if st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
            }
            Err(e) => {
                *lock_unpoisoned(&state.last_error) = Some(e);
            }
        }
    }

    Ok(report)
}

#[tauri::command]
async fn list_active_profile_nodes(state: State<'_, Arc<AppState>>) -> Result<Vec<String>, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        let cfg = lock_unpoisoned(&st.config).clone();
        profile::list_available_nodes_for_config(&st.data_dir, &cfg)
    })
    .await
    .map_err(|e| format!("读取节点列表失败: {}", e))
}

#[tauri::command]
async fn list_available_policies(state: State<'_, Arc<AppState>>) -> Result<Vec<String>, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        let cfg = lock_unpoisoned(&st.config).clone();
        profile::list_available_policies_for_config(&st.data_dir, &cfg)
    })
    .await
    .map_err(|e| format!("读取策略列表失败: {}", e))
}

#[tauri::command]
fn list_custom_rules(state: State<'_, Arc<AppState>>) -> Vec<CustomRuleItem> {
    profile::load_custom_rules(&state.data_dir)
}

fn restart_and_sync_in_bg(state: &State<'_, Arc<AppState>>) {
    if state.get_status().core_running {
        let st_arc = Arc::clone(state.inner());
        tauri::async_runtime::spawn(async move {
            match start_core_async(&st_arc, false).await {
                Ok(st) => {
                    if st.core_running {
                        sync_runtime_selectors_to_ai(&st_arc).await;
                    }
                }
                Err(e) => {
                    *lock_unpoisoned(&st_arc.last_error) = Some(e);
                }
            }
        });
    }
}

#[tauri::command]
fn add_custom_rule(
    state: State<'_, Arc<AppState>>,
    rule_type: String,
    payload: String,
    policy: String,
    no_resolve: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let rules = profile::add_custom_rule(&state.data_dir, rule_type, payload, policy, no_resolve)?;
    restart_and_sync_in_bg(&state);
    Ok(rules)
}

#[tauri::command]
fn update_custom_rule(
    state: State<'_, Arc<AppState>>,
    id: String,
    rule_type: String,
    payload: String,
    policy: String,
    no_resolve: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let rules = profile::update_custom_rule(&state.data_dir, id, rule_type, payload, policy, no_resolve)?;
    restart_and_sync_in_bg(&state);
    Ok(rules)
}

#[tauri::command]
fn toggle_custom_rule(
    state: State<'_, Arc<AppState>>,
    id: String,
    enabled: bool,
) -> Result<Vec<CustomRuleItem>, String> {
    let rules = profile::toggle_custom_rule(&state.data_dir, id, enabled)?;
    restart_and_sync_in_bg(&state);
    Ok(rules)
}

#[tauri::command]
fn delete_custom_rule(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<Vec<CustomRuleItem>, String> {
    let rules = profile::delete_custom_rule(&state.data_dir, id)?;
    restart_and_sync_in_bg(&state);
    Ok(rules)
}

#[tauri::command]
fn move_custom_rule(
    state: State<'_, Arc<AppState>>,
    id: String,
    direction: String,
) -> Result<Vec<CustomRuleItem>, String> {
    let rules = profile::move_custom_rule(&state.data_dir, id, &direction)?;
    restart_and_sync_in_bg(&state);
    Ok(rules)
}

#[tauri::command]
fn list_chains(state: State<'_, Arc<AppState>>) -> Vec<ProxyChainItem> {
    profile::load_chains(&state.data_dir)
}

#[tauri::command]
fn create_chain(
    state: State<'_, Arc<AppState>>,
    name: String,
    entry_proxy: String,
    exit_proxy: String,
) -> Result<Vec<ProxyChainItem>, String> {
    let chains = profile::create_chain(&state.data_dir, name, entry_proxy, exit_proxy)?;
    restart_and_sync_in_bg(&state);
    Ok(chains)
}

#[tauri::command]
fn delete_chain(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<Vec<ProxyChainItem>, String> {
    let chains = profile::delete_chain(&state.data_dir, id)?;
    restart_and_sync_in_bg(&state);
    Ok(chains)
}

#[tauri::command]
async fn run_network_diagnostics(
    state: State<'_, Arc<AppState>>,
) -> Result<DiagnosticsReport, String> {
    let cfg = lock_unpoisoned(&state.config).clone();
    let status = state.get_status();
    diagnostics::run_network_diagnostics(&state.data_dir, &cfg, &status).await
}

#[tauri::command]
async fn get_environment_snapshot(
    state: State<'_, Arc<AppState>>,
) -> Result<EnvironmentSnapshot, String> {
    let st = Arc::clone(state.inner());
    tokio::task::spawn_blocking(move || {
        let status = st.get_status();
        diagnostics::get_environment_snapshot(&st.data_dir, &status)
    })
    .await
    .map_err(|e| format!("读取环境快照失败: {}", e))
}

#[tauri::command]
async fn get_troubleshoot_report(
    state: State<'_, Arc<AppState>>,
) -> Result<TroubleshootReport, String> {
    let st = Arc::clone(state.inner());
    let cfg = lock_unpoisoned(&st.config).clone();
    let status = st.get_status();

    let proxy_health = if status.core_running {
        match api_client::core_request(
            &cfg.external_controller,
            &cfg.secret,
            Method::GET,
            "/proxies",
            None,
            2,
        )
        .await
        {
            Ok(val) => diagnostics::summarize_proxies_health(&val, &cfg),
            Err(_) => None,
        }
    } else {
        None
    };

    tokio::task::spawn_blocking(move || {
        let conflicts = elevation::detect_conflicting_clients_with_cache(false);
        let profiles = profile::load_profiles(&st.data_dir);
        let has_active_profile = cfg
            .current_profile_id
            .as_ref()
            .is_some_and(|id| profiles.iter().any(|p| &p.id == id))
            || (!cfg.merged_profile_ids.is_empty()
                && cfg
                    .merged_profile_ids
                    .iter()
                    .any(|id| profiles.iter().any(|p| &p.id == id)));
        let logs = st.get_logs();
        diagnostics::analyze_troubleshoot_signals(
            &cfg,
            &status,
            &conflicts,
            has_active_profile,
            &logs,
            proxy_health.as_ref(),
        )
    })
    .await
    .map_err(|e| format!("生成断网诊断失败: {}", e))
}

#[tauri::command]
async fn apply_disable_ipv6(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || diagnostics::apply_disable_ipv6(&data_dir))
        .await
        .map_err(|e| format!("关闭 IPv6 任务失败: {}", e))?
}

#[tauri::command]
async fn apply_match_timezone(
    state: State<'_, Arc<AppState>>,
    target_tz: String,
) -> Result<String, String> {
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || diagnostics::apply_match_timezone(&data_dir, &target_tz))
        .await
        .map_err(|e| format!("同步时区任务失败: {}", e))?
}

#[tauri::command]
async fn apply_match_region(
    state: State<'_, Arc<AppState>>,
    country_code: Option<String>,
    target_tz: Option<String>,
) -> Result<RegionSyncResult, String> {
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || {
        diagnostics::apply_match_region(
            &data_dir,
            country_code.as_deref(),
            target_tz.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("同步地区任务失败: {}", e))?
}

#[tauri::command]
async fn restore_temp_env(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let data_dir = state.data_dir.clone();
    tokio::task::spawn_blocking(move || diagnostics::restore_temp_env(&data_dir))
        .await
        .map_err(|e| format!("恢复系统环境失败: {}", e))?
}

#[tauri::command]
fn open_check_browser(
    state: State<'_, Arc<AppState>>,
    target_url: Option<String>,
) -> Result<String, String> {
    let cfg = lock_unpoisoned(&state.config).clone();
    diagnostics::open_check_browser(
        &state.data_dir,
        cfg.mixed_port,
        &cfg.check_browser_lang,
        target_url.as_deref().unwrap_or("https://ip.net.coffee/claude/"),
    )
}

#[tauri::command]
fn open_data_dir(_state: State<'_, Arc<AppState>>) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&_state.data_dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&_state.data_dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&_state.data_dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>, String> {
    tokio::task::spawn_blocking(router::list_network_adapters)
        .await
        .map_err(|e| format!("枚举网卡任务失败: {}", e))?
}

#[tauri::command]
fn get_router_status(state: State<'_, Arc<AppState>>) -> RouterStatus {
    let cfg = lock_unpoisoned(&state.config).clone();
    state
        .router_manager
        .get_status(&state.data_dir, &cfg.router, cfg.mixed_port, cfg.allow_lan)
}

#[tauri::command]
fn save_router_config(
    state: State<'_, Arc<AppState>>,
    router_config: RouterConfig,
) -> Result<RouterStatus, String> {
    router::validate_router_draft(&router_config)?;
    let was_enabled = state.router_manager.is_active();
    let cfg = state.mutate_config(|cfg| {
        let mut next_router = router_config;
        next_router.enabled = was_enabled;
        cfg.router = next_router;
        Ok(())
    })?;
    Ok(state
        .router_manager
        .get_status(&state.data_dir, &cfg.router, cfg.mixed_port, cfg.allow_lan))
}

#[tauri::command]
async fn start_router(
    state: State<'_, Arc<AppState>>,
    router_config: RouterConfig,
    allow_wan_override: Option<bool>,
) -> Result<RouterStatus, String> {
    let mut next_router = router_config;
    next_router.enabled = true;
    // 先做纯参数校验，提前反馈给前端
    router::validate_router_config(&next_router)?;

    // 不篡改用户持久化的 allow_lan 与 tun_mode（运行时配置与状态已根据 router.enabled 动态推导，停止路由即自动恢复原值）
    let (mixed_port, http_port, socks_port, allow_lan, prev_router) = {
        let mut prev_router_out = RouterConfig::default();
        let cfg = state.mutate_config(|c| {
            prev_router_out = c.router.clone();
            c.router = next_router.clone();
            if next_router.forward_mode != "nat" && c.tun_stack.trim().is_empty() {
                c.tun_stack = "mixed".to_string();
            }
            Ok(())
        })?;
        (
            cfg.mixed_port,
            cfg.http_port,
            cfg.socks_port,
            cfg.allow_lan,
            prev_router_out,
        )
    };

    let st = Arc::clone(state.inner());
    let router_for_start = next_router.clone();
    let override_wan = allow_wan_override.unwrap_or(false);
    let start_res = tokio::task::spawn_blocking(move || {
        st.router_manager.start_router(
            &st.data_dir,
            &router_for_start,
            mixed_port,
            http_port,
            socks_port,
            allow_lan,
            override_wan,
        )
    })
    .await
    .map_err(|e| format!("启动路由器任务异常: {}", e))?;

    match start_res {
        Ok(_) => {
            // 重载 Weige Core 使动态推导的 allow-lan、dns.listen(:53)、TUN route-exclude-address 与 LAN 直连规则立即生效
            if let Ok(core_st) = start_core_async(&state, false).await {
                if core_st.core_running {
                    sync_runtime_selectors_to_ai(&state).await;
                }
            }
            let cfg_now = lock_unpoisoned(&state.config).clone();
            Ok(state.router_manager.get_status(
                &state.data_dir,
                &cfg_now.router,
                cfg_now.mixed_port,
                cfg_now.allow_lan,
            ))
        }
        Err(err) => {
            let mut rollback_router = prev_router;
            rollback_router.enabled = false;
            let _ = state.mutate_config(|c| {
                c.router = rollback_router;
                Ok(())
            });
            Err(err)
        }
    }
}

#[tauri::command]
async fn stop_router(state: State<'_, Arc<AppState>>) -> Result<RouterStatus, String> {
    let cfg_after = state.mutate_config(|c| {
        c.router.enabled = false;
        Ok(())
    })?;
    let (mixed_port, allow_lan) = (cfg_after.mixed_port, cfg_after.allow_lan);

    let st = Arc::clone(state.inner());
    let router_cfg = cfg_after.router.clone();
    let res = tokio::task::spawn_blocking(move || {
        st.router_manager
            .stop_router(&st.data_dir, &router_cfg, mixed_port, allow_lan)
    })
    .await
    .map_err(|e| format!("停止路由器任务异常: {}", e))?;

    if state.get_status().core_running {
        if let Ok(core_st) = start_core_async(&state, false).await {
            if core_st.core_running {
                sync_runtime_selectors_to_ai(&state).await;
            }
        }
    }

    res
}

#[tauri::command]
async fn restore_router_adapter(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let st = Arc::clone(state.inner());
    let msg = tokio::task::spawn_blocking(move || {
        if st.router_manager.is_active() {
            let cfg = lock_unpoisoned(&st.config).clone();
            let _ = st.router_manager.stop_router(
                &st.data_dir,
                &cfg.router,
                cfg.mixed_port,
                cfg.allow_lan,
            );
        }
        router::restore_windows_adapter(&st.data_dir)
    })
    .await
    .map_err(|e| format!("还原网卡任务异常: {}", e))??;

    let _ = state.mutate_config(|c| {
        if c.router.enabled {
            c.router.enabled = false;
        }
        Ok(())
    });
    Ok(msg)
}

#[tauri::command]
fn release_dhcp_lease(state: State<'_, Arc<AppState>>, mac: String) -> Result<bool, String> {
    state.router_manager.release_lease(&mac)
}

fn ctl_info(state: &State<'_, Arc<AppState>>) -> (String, String) {
    let cfg = lock_unpoisoned(&state.config);
    (cfg.external_controller.clone(), cfg.secret.clone())
}

#[tauri::command]
async fn api_get_proxies(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::GET, "/proxies", None, 5).await
}

#[tauri::command]
async fn api_select_proxy(
    state: State<'_, Arc<AppState>>,
    group: String,
    name: String,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!("/proxies/{}", url_encode(&group));
    api_client::core_request(
        &ctl,
        &secret,
        Method::PUT,
        &path,
        Some(serde_json::json!({ "name": name })),
        5,
    )
    .await?;
    let _ = api_client::core_request(&ctl, &secret, Method::DELETE, "/connections", None, 2).await;

    let region_sync = resolve_and_sync_node_region(&state, Some(&group), &name).await;
    Ok(serde_json::json!({
        "ok": true,
        "resolved_node": name,
        "region_sync": region_sync,
    }))
}

#[tauri::command]
async fn api_test_proxy_delay(
    state: State<'_, Arc<AppState>>,
    name: String,
    url: String,
    timeout: u64,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!(
        "/proxies/{}/delay?url={}&timeout={}",
        url_encode(&name),
        url_encode(&url),
        timeout
    );
    api_client::core_request(&ctl, &secret, Method::GET, &path, None, 10).await
}

async fn run_group_delay_once(
    ctl: &str,
    secret: &str,
    group: &str,
    url: &str,
    timeout: u64,
) -> Result<Value, String> {
    // 对包含大量 Hysteria2/TUIC QUIC 节点或成员数 > 16 的策略组进行小批量错峰测速，避免百节点同时握手触发 UDP 限流断网
    if let Ok(proxies_resp) =
        api_client::core_request(ctl, secret, Method::GET, "/proxies", None, 5).await
    {
        if let Some(proxies_map) = proxies_resp.get("proxies").and_then(|v| v.as_object()) {
            let group_members: Vec<String> = proxies_map
                .get(group)
                .and_then(|g| g.get("all"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();

            let mut leaf_nodes: Vec<String> = Vec::new();
            let mut quic_count = 0usize;
            for name in &group_members {
                let lower = name.to_lowercase();
                if lower.contains("剩余流量")
                    || lower.contains("套餐到期")
                    || lower.contains("距离下次")
                    || lower.contains("官网")
                    || lower.contains("刷新订阅")
                {
                    continue;
                }
                let ptype = proxies_map
                    .get(name)
                    .and_then(|p| p.get("type"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let is_group_or_builtin = matches!(
                    ptype,
                    "Selector"
                        | "URLTest"
                        | "Fallback"
                        | "LoadBalance"
                        | "Direct"
                        | "Reject"
                        | "RejectDrop"
                        | "Pass"
                        | "Compatible"
                        | ""
                );
                if is_group_or_builtin {
                    continue;
                }
                if ptype.eq_ignore_ascii_case("Hysteria2") || ptype.eq_ignore_ascii_case("TUIC") {
                    quic_count += 1;
                }
                leaf_nodes.push(name.clone());
            }

            if leaf_nodes.len() > 16 || quic_count > 6 {
                let per_node_timeout = if quic_count > 10 {
                    timeout.min(3500)
                } else {
                    timeout.min(5000)
                };
                let mut result_map = serde_json::Map::new();
                for chunk in leaf_nodes.chunks(4) {
                    let mut set = tokio::task::JoinSet::new();
                    for node_name in chunk {
                        let ctl_c = ctl.to_string();
                        let sec_c = secret.to_string();
                        let url_c = url.to_string();
                        let n_c = node_name.clone();
                        set.spawn(async move {
                            let path = format!(
                                "/proxies/{}/delay?url={}&timeout={}",
                                url_encode(&n_c),
                                url_encode(&url_c),
                                per_node_timeout
                            );
                            let res = api_client::core_request(
                                &ctl_c,
                                &sec_c,
                                Method::GET,
                                &path,
                                None,
                                (per_node_timeout / 1000) + 3,
                            )
                            .await;
                            (n_c, res)
                        });
                    }
                    while let Some(joined) = set.join_next().await {
                        if let Ok((n_c, Ok(val))) = joined {
                            if let Some(delay) = val.get("delay").cloned() {
                                result_map.insert(n_c, delay);
                            }
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                return Ok(Value::Object(result_map));
            }
        }
    }

    let path = format!(
        "/group/{}/delay?url={}&timeout={}",
        url_encode(group),
        url_encode(url),
        timeout
    );
    api_client::core_request(ctl, secret, Method::GET, &path, None, 15).await
}

#[tauri::command]
async fn api_test_group_delay(
    state: State<'_, Arc<AppState>>,
    group: String,
    url: String,
    timeout: u64,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    run_group_delay_once(&ctl, &secret, &group, &url, timeout).await
}

#[tauri::command]
async fn api_get_rules(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::GET, "/rules", None, 5).await
}

#[tauri::command]
async fn api_get_connections(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::GET, "/connections", None, 5).await
}

#[tauri::command]
async fn api_close_connection(
    state: State<'_, Arc<AppState>>,
    id: String,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!("/connections/{}", url_encode(&id));
    api_client::core_request(&ctl, &secret, Method::DELETE, &path, None, 5).await
}

#[tauri::command]
async fn api_close_all_connections(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::DELETE, "/connections", None, 5).await
}

#[tauri::command]
async fn api_patch_configs(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    patch: Value,
) -> Result<Value, String> {
    let obj = patch
        .as_object()
        .ok_or_else(|| "配置补丁必须是 JSON 对象".to_string())?;
    if obj.len() != 1 || !obj.contains_key("mode") {
        return Err("仅允许通过运行期 PATCH 切换 mode（已拦截未授权字段）".to_string());
    }
    let mode = obj
        .get("mode")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "mode 必须是字符串".to_string())?;
    if !matches!(mode, "rule" | "global" | "direct") {
        return Err("mode 只允许为 rule、global 或 direct".to_string());
    }
    let safe_patch = serde_json::json!({ "mode": mode });
    let (ctl, secret) = ctl_info(&state);
    let res = api_client::core_request(&ctl, &secret, Method::PATCH, "/configs", Some(safe_patch), 5).await?;
    let _ = state.mutate_config(|cfg| {
        cfg.mode = mode.to_string();
        Ok(())
    });
    sync_tray_menu(&app, &state);
    Ok(res)
}

#[tauri::command]
async fn api_get_proxy_providers(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::GET, "/providers/proxies", None, 5).await
}

#[tauri::command]
async fn api_update_proxy_provider(
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!("/providers/proxies/{}", url_encode(&name));
    api_client::core_request(&ctl, &secret, Method::PUT, &path, None, 30).await
}

#[tauri::command]
async fn api_healthcheck_proxy_provider(
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!("/providers/proxies/{}/healthcheck", url_encode(&name));
    api_client::core_request(&ctl, &secret, Method::GET, &path, None, 20).await
}

#[tauri::command]
async fn api_get_rule_providers(state: State<'_, Arc<AppState>>) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    api_client::core_request(&ctl, &secret, Method::GET, "/providers/rules", None, 5).await
}

#[tauri::command]
async fn api_update_rule_provider(
    state: State<'_, Arc<AppState>>,
    name: String,
) -> Result<Value, String> {
    let (ctl, secret) = ctl_info(&state);
    let path = format!("/providers/rules/{}", url_encode(&name));
    api_client::core_request(&ctl, &secret, Method::PUT, &path, None, 30).await
}

#[tauri::command]
fn read_global_merge_yaml(state: State<'_, Arc<AppState>>) -> String {
    profile::load_global_merge_yaml(&state.data_dir)
}

#[tauri::command]
async fn save_global_merge_yaml(
    state: State<'_, Arc<AppState>>,
    content: String,
) -> Result<RuntimeStatus, String> {
    profile::save_global_merge_yaml(&state.data_dir, &content)?;
    let merge_enabled = lock_unpoisoned(&state.config).global_override.merge_yaml_enabled;
    if merge_enabled && state.get_status().core_running {
        let st = start_core_async(&state, false).await?;
        if st.core_running {
            sync_runtime_selectors_to_ai(&state).await;
        }
        return Ok(st);
    }
    Ok(state.get_status())
}

fn resolve_webdav_cfg(state: &AppState, mut webdav: WebDavConfig) -> WebDavConfig {
    let saved_pw = lock_unpoisoned(&state.config).webdav.password.clone();
    webdav.url = webdav.url.trim().to_string();
    webdav.username = webdav.username.trim().to_string();
    if webdav.password.trim() == "__SAVED__" {
        webdav.password = saved_pw;
    }
    webdav
}

#[tauri::command]
fn export_backup_json(state: State<'_, Arc<AppState>>) -> Result<String, String> {
    let _io_guard = lock_unpoisoned(&state.profile_io_lock);
    let cfg = lock_unpoisoned(&state.config).clone();
    backup::export_backup_json(&state.data_dir, &cfg)
}

#[tauri::command]
async fn import_backup_json(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    json: String,
) -> Result<AppStatePayload, String> {
    let next_cfg = {
        let _tx = lock_unpoisoned(&state.config_tx_lock);
        let _io_guard = lock_unpoisoned(&state.profile_io_lock);
        let cur = lock_unpoisoned(&state.config).clone();
        let next = backup::apply_backup_json(&state.data_dir, &cur, &json)?;
        *lock_unpoisoned(&state.config) = next.clone();
        next
    };

    if state.get_status().core_running {
        if let Ok(st) = start_core_async(&state, true).await {
            if st.core_running {
                sync_runtime_selectors_to_ai(&state).await;
            }
        }
    }
    sync_tray_menu(&app, &state);
    Ok(AppStatePayload {
        config: mask_config_for_frontend(&next_cfg),
        profiles: profile::load_profiles(&state.data_dir),
        chains: profile::load_chains(&state.data_dir),
        custom_rules: profile::load_custom_rules(&state.data_dir),
        status: state.get_status(),
    })
}

#[tauri::command]
async fn webdav_test_connection(
    state: State<'_, Arc<AppState>>,
    webdav: WebDavConfig,
    use_proxy: Option<bool>,
) -> Result<String, String> {
    let cfg_resolved = resolve_webdav_cfg(&state, webdav);
    let proxy_port = if use_proxy.unwrap_or(false) && state.get_status().core_running {
        Some(lock_unpoisoned(&state.config).mixed_port)
    } else {
        None
    };
    backup::webdav_test(&cfg_resolved, proxy_port).await
}

#[tauri::command]
async fn webdav_backup_now(
    state: State<'_, Arc<AppState>>,
    webdav: WebDavConfig,
    use_proxy: Option<bool>,
) -> Result<String, String> {
    let cfg_resolved = resolve_webdav_cfg(&state, webdav);
    let cur_cfg = lock_unpoisoned(&state.config).clone();
    let proxy_port = if use_proxy.unwrap_or(false) && state.get_status().core_running {
        Some(cur_cfg.mixed_port)
    } else {
        None
    };
    backup::webdav_upload_backup(&state.data_dir, &cur_cfg, &cfg_resolved, proxy_port).await
}

#[tauri::command]
async fn webdav_list_backups(
    state: State<'_, Arc<AppState>>,
    webdav: WebDavConfig,
    use_proxy: Option<bool>,
) -> Result<Vec<WebDavBackupEntry>, String> {
    let cfg_resolved = resolve_webdav_cfg(&state, webdav);
    let proxy_port = if use_proxy.unwrap_or(false) && state.get_status().core_running {
        Some(lock_unpoisoned(&state.config).mixed_port)
    } else {
        None
    };
    backup::webdav_list_backups(&cfg_resolved, proxy_port).await
}

#[tauri::command]
async fn webdav_restore_backup(
    app: tauri::AppHandle,
    state: State<'_, Arc<AppState>>,
    webdav: WebDavConfig,
    file_name: String,
    use_proxy: Option<bool>,
) -> Result<AppStatePayload, String> {
    let cfg_resolved = resolve_webdav_cfg(&state, webdav);
    let proxy_port = if use_proxy.unwrap_or(false) && state.get_status().core_running {
        Some(lock_unpoisoned(&state.config).mixed_port)
    } else {
        None
    };
    let json = backup::webdav_download_backup(&cfg_resolved, &file_name, proxy_port).await?;
    import_backup_json(app, state, json).await
}

#[tauri::command]
async fn list_uwp_apps() -> Result<Vec<UwpAppInfo>, String> {
    tokio::task::spawn_blocking(elevation::list_uwp_apps)
        .await
        .map_err(|e| format!("枚举 UWP 应用异常: {}", e))?
}

#[tauri::command]
async fn set_uwp_loopback_exempt(sids: Vec<String>, enable: bool) -> Result<usize, String> {
    tokio::task::spawn_blocking(move || elevation::set_uwp_loopback_exempt(&sids, enable))
        .await
        .map_err(|e| format!("设置 UWP 豁免异常: {}", e))?
}

fn url_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

#[cfg(target_os = "android")]
fn android_vpn_plugin<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("weige-vpn")
        .setup(|app, api| {
            let handle = api.register_android_plugin("io.github.weige.verge", "WeigeVpnPlugin")?;
            let any_handle: &dyn std::any::Any = &handle;
            if let Some(wry_handle) =
                any_handle.downcast_ref::<tauri::plugin::PluginHandle<tauri::Wry>>()
            {
                app.manage(wry_handle.clone());
            }
            Ok(())
        })
        .build()
}

#[cfg(desktop)]
fn cleanup_on_exit(state: &AppState) {
    use std::sync::atomic::Ordering;
    if state.handover_exiting.load(Ordering::SeqCst) {
        return;
    }
    if state.exit_cleaned.swap(true, Ordering::SeqCst) {
        return;
    }
    diagnostics::reap_check_browsers();
    let cfg_snap = lock_unpoisoned(&state.config).clone();
    if state.router_manager.is_active() || cfg_snap.router.enabled {
        let _ = state.mutate_config(|cfg| {
            cfg.router.enabled = false;
            Ok(())
        });
        let _ = state.router_manager.stop_router(
            &state.data_dir,
            &cfg_snap.router,
            cfg_snap.mixed_port,
            cfg_snap.allow_lan,
        );
    }
    let _ = state.stop_core();
    let _ = sysproxy::set_system_proxy(false, "127.0.0.1", cfg_snap.mixed_port);
    if cfg_snap.auto_restore_env {
        let _ = diagnostics::restore_temp_env(&state.data_dir);
    }
}

#[cfg(target_os = "windows")]
pub fn try_auto_elevate_on_startup() -> bool {
    elevation::try_auto_elevate_on_startup()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[allow(unused_mut)]
    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_os::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_http::init());

    #[cfg(target_os = "android")]
    {
        builder = builder.plugin(android_vpn_plugin());
    }

    let builder = builder
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .map_err(|e| format!("无法定位应用数据目录: {}", e))?;
            let (mut cfg, _) = profile::ensure_initialized(&data_dir)
                .map_err(|e| format!("初始化配置失败: {}", e))?;
            // 冷启动时确保路由器处于未激活状态，避免意外接管网卡（用户填写的参数保留，若有异常退出残留备份可在界面一键还原）
            if cfg.router.enabled {
                cfg.router.enabled = false;
                let _ = profile::save_app_config(&data_dir, &cfg);
            }

            let auto_tun = std::env::args().any(|a| a == "--auto-tun");
            if elevation::is_elevated() && auto_tun {
                cfg.tun_mode = true;
                if cfg.tun_stack.trim().is_empty() {
                    cfg.tun_stack = "mixed".to_string();
                }
                let _ = profile::save_app_config(&data_dir, &cfg);
            }

            let app_state = Arc::new(AppState::new(data_dir, cfg.clone()));
            #[cfg(target_os = "android")]
            if let Some(handle) = app.try_state::<tauri::plugin::PluginHandle<tauri::Wry>>() {
                *lock_unpoisoned(&app_state.android_plugin) = Some(handle.inner().clone());
            }
            app.manage(Arc::clone(&app_state));

            // 桌面端异步启动 Weige Core，避免冷启动入口探测阻塞主窗口渲染；
            // Android 端按 Clash for Android 习惯，不打断后台已运行的 VPN 服务，未运行时由用户点击主卡片启动
            #[cfg(not(target_os = "android"))]
            {
                let st_boot = Arc::clone(&app_state);
                tauri::async_runtime::spawn(async move {
                    if let Ok(st) = start_core_async(&st_boot, false).await {
                        if st.core_running {
                            sync_runtime_selectors_to_ai(&st_boot).await;
                        }
                    }
                });
            }
            #[cfg(target_os = "android")]
            {
                let st_boot = Arc::clone(&app_state);
                tauri::async_runtime::spawn(async move {
                    if st_boot.get_status().core_running {
                        sync_runtime_selectors_to_ai(&st_boot).await;
                    }
                });
            }
            AppState::start_watchdog(Arc::clone(&app_state));

            // 后台周期检查已配置 update_interval 的远程订阅并在到期时自动静默更新
            {
                let st_auto = Arc::clone(&app_state);
                let app_auto = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        let now = profile::now_unix();
                        let due_ids: Vec<String> = {
                            let _io_guard = lock_unpoisoned(&st_auto.profile_io_lock);
                            profile::load_profiles(&st_auto.data_dir)
                                .into_iter()
                                .filter(|p| p.profile_type == "remote" && p.url.is_some())
                                .filter(|p| {
                                    p.update_interval
                                        .is_some_and(|iv| iv > 0 && now - p.updated >= iv as i64)
                                })
                                .map(|p| p.id)
                                .collect()
                        };
                        let mut updated_any = false;
                        for pid in due_ids {
                            if update_profile_inner(&st_auto, &pid).await.is_ok() {
                                updated_any = true;
                            }
                        }
                        if updated_any {
                            sync_tray_menu(&app_auto, &st_auto);
                            #[cfg(desktop)]
                            let _ = app_auto.emit("weige-state-changed", ());
                        }
                    }
                });
            }

            // Windows 已处于管理员权限时，自动注册/刷新免 UAC 最高权限计划任务，并将已开启的开机自启升级为最高权限自启（含新版路径同步）
            #[cfg(target_os = "windows")]
            if elevation::is_elevated() {
                let want_auto_launch = cfg.auto_launch || sysproxy::is_auto_launch_enabled();
                std::thread::spawn(move || {
                    if let Err(e) = elevation::ensure_elevated_task_registered() {
                        eprintln!("[elevation][WARNING] 注册免弹窗提权计划任务失败: {}", e);
                    }
                    if want_auto_launch && !elevation::is_elevated_auto_launch_task_up_to_date() {
                        let _ = sysproxy::set_auto_launch(true);
                    }
                });
            }

            // Re-apply system proxy if user had it enabled before restart/auto-launch,
            // and keep a lightweight guard so external apps / Windows resets cannot silently turn it off.
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            {
                if cfg.system_proxy {
                    let _ = sysproxy::set_system_proxy(true, "127.0.0.1", cfg.mixed_port);
                }
                let st_guard = Arc::clone(&app_state);
                let app_guard = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let mut logged_err = false;
                    let interval_secs = if cfg!(target_os = "windows") { 5 } else { 20 };
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
                        if st_guard.exit_cleaned.load(std::sync::atomic::Ordering::SeqCst)
                            || st_guard.handover_exiting.load(std::sync::atomic::Ordering::SeqCst)
                        {
                            break;
                        }
                        let st_inner = Arc::clone(&st_guard);
                        match tokio::task::spawn_blocking(move || st_inner.ensure_system_proxy_guard()).await {
                            Ok(Ok(true)) => {
                                logged_err = false;
                                sync_tray_menu(&app_guard, &st_guard);
                                let _ = app_guard.emit("weige-state-changed", ());
                            }
                            Ok(Ok(false)) => {
                                logged_err = false;
                            }
                            Ok(Err(e)) => {
                                if !logged_err {
                                    st_guard.push_log("warning", &format!("系统代理守卫恢复失败: {}", e));
                                    logged_err = true;
                                }
                            }
                            Err(_) => {}
                        }
                    }
                });
            }

            #[cfg(desktop)]
            {
                let silent = std::env::args().any(|a| a == "--silent" || a == "--minimized");
                if silent {
                    if let Some(w) = app.get_webview_window("main") {
                        let _ = w.hide();
                    }
                }

                let st_init = app_state.get_status();
                let show_i = MenuItem::with_id(app, "show", "显示主界面", true, None::<&str>)?;
                let sep1 = PredefinedMenuItem::separator(app)?;
                let mode_rule = CheckMenuItem::with_id(
                    app,
                    "mode_rule",
                    "规则模式（推荐）",
                    true,
                    cfg.mode == "rule",
                    None::<&str>,
                )?;
                let mode_global = CheckMenuItem::with_id(
                    app,
                    "mode_global",
                    "全局模式",
                    true,
                    cfg.mode == "global",
                    None::<&str>,
                )?;
                let mode_direct = CheckMenuItem::with_id(
                    app,
                    "mode_direct",
                    "直连模式",
                    true,
                    cfg.mode == "direct",
                    None::<&str>,
                )?;
                let node_submenu =
                    Submenu::with_items(app, "切换出口 / AI 节点", true, &[])?;
                let sep2 = PredefinedMenuItem::separator(app)?;
                let sys_proxy = CheckMenuItem::with_id(
                    app,
                    "toggle_sysproxy",
                    "系统代理",
                    true,
                    st_init.system_proxy,
                    None::<&str>,
                )?;
                let tun_mode = CheckMenuItem::with_id(
                    app,
                    "toggle_tun",
                    "TUN 虚拟网卡",
                    true,
                    cfg.tun_mode,
                    None::<&str>,
                )?;
                let sep3 = PredefinedMenuItem::separator(app)?;
                let quit_i =
                    MenuItem::with_id(app, "quit", "退出并恢复环境", true, None::<&str>)?;

                app.manage(TrayMenuHandles {
                    mode_rule: mode_rule.clone(),
                    mode_global: mode_global.clone(),
                    mode_direct: mode_direct.clone(),
                    sys_proxy: sys_proxy.clone(),
                    tun_mode: tun_mode.clone(),
                    node_submenu: node_submenu.clone(),
                    node_candidates: std::sync::Mutex::new(Vec::new()),
                });
                sync_tray_menu(app.handle(), &app_state);

                let menu = Menu::with_items(
                    app,
                    &[
                        &show_i,
                        &sep1,
                        &mode_rule,
                        &mode_global,
                        &mode_direct,
                        &node_submenu,
                        &sep2,
                        &sys_proxy,
                        &tun_mode,
                        &sep3,
                        &quit_i,
                    ],
                )?;
                let mut tray_builder = TrayIconBuilder::new()
                    .tooltip(concat!("Weige Verge v", "2026121801", " (后台保活运行中)"))
                    .menu(&menu);
                if let Some(icon) = app.default_window_icon() {
                    tray_builder = tray_builder.icon(icon.clone());
                }
                let _tray = tray_builder
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            show_main_window(tray.app_handle());
                        }
                    })
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            show_main_window(app);
                        }
                        "mode_rule" => {
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            switch_mode_from_tray(app.clone(), state, "rule");
                        }
                        "mode_global" => {
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            switch_mode_from_tray(app.clone(), state, "global");
                        }
                        "mode_direct" => {
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            switch_mode_from_tray(app.clone(), state, "direct");
                        }
                        "toggle_sysproxy" => {
                            let app_h = app.clone();
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            tauri::async_runtime::spawn(async move {
                                let st_res = tokio::task::spawn_blocking(move || {
                                    let next = !state.get_status().system_proxy;
                                    state.mutate_config(|cfg| {
                                        sysproxy::set_system_proxy(next, "127.0.0.1", cfg.mixed_port)?;
                                        cfg.system_proxy = next;
                                        Ok(())
                                    })?;
                                    Ok::<(Arc<AppState>, bool), String>((state, next))
                                })
                                .await;
                                match st_res {
                                    Ok(Ok((st, _))) => {
                                        sync_tray_menu(&app_h, &st);
                                        let _ = app_h.emit("weige-state-changed", ());
                                    }
                                    Ok(Err(e)) => {
                                        let state = app_h.state::<Arc<AppState>>();
                                        sync_tray_menu(&app_h, &state);
                                        let _ = app_h.emit("weige-tray-notice", format!("切换系统代理失败: {}", e));
                                    }
                                    Err(e) => {
                                        let _ = app_h.emit("weige-tray-notice", format!("切换系统代理异常: {}", e));
                                    }
                                }
                            });
                        }
                        "toggle_tun" => {
                            let app_h = app.clone();
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            let next = !lock_unpoisoned(&state.config).tun_mode;
                            if next
                                && cfg!(any(target_os = "windows", target_os = "macos"))
                                && !elevation::is_elevated()
                            {
                                sync_tray_menu(&app_h, &state);
                                show_main_window(&app_h);
                                let msg = if cfg!(target_os = "macos") {
                                    "开启 TUN 需要先授权内核权限，请点击首页「授权并开启 TUN」。"
                                } else {
                                    "开启 TUN 需要管理员权限，请点击首页「以管理员重启并开启 TUN」。"
                                };
                                let _ = app_h.emit("weige-tray-notice", msg);
                                return;
                            }
                            tauri::async_runtime::spawn(async move {
                                let res = state.mutate_config(|cfg| {
                                    cfg.tun_mode = next;
                                    if next && cfg.tun_stack.trim().is_empty() {
                                        cfg.tun_stack = "mixed".to_string();
                                    }
                                    Ok(())
                                });
                                if let Err(e) = res {
                                    sync_tray_menu(&app_h, &state);
                                    let _ = app_h.emit("weige-tray-notice", format!("切换 TUN 失败: {}", e));
                                    return;
                                }
                                match start_core_async(&state, false).await {
                                    Ok(st) => {
                                        if st.core_running {
                                            sync_runtime_selectors_to_ai(&state).await;
                                        }
                                        sync_tray_menu(&app_h, &state);
                                        let _ = app_h.emit("weige-state-changed", ());
                                    }
                                    Err(e) => {
                                        sync_tray_menu(&app_h, &state);
                                        let _ = app_h.emit("weige-tray-notice", format!("重启内核失败: {}", e));
                                    }
                                }
                            });
                        }
                        "ai_node_auto" => {
                            let state = Arc::clone(&app.state::<Arc<AppState>>());
                            switch_ai_node_from_tray(app.clone(), state, None);
                        }
                        "quit" => {
                            let state = app.state::<Arc<AppState>>();
                            cleanup_on_exit(&state);
                            app.exit(0);
                        }
                        other => {
                            if let Some(idx_str) = other.strip_prefix("ai_node_item:") {
                                if let Ok(idx) = idx_str.parse::<usize>() {
                                    let node_opt = app
                                        .try_state::<TrayMenuHandles>()
                                        .and_then(|h| lock_unpoisoned(&h.node_candidates).get(idx).cloned());
                                    if let Some(node) = node_opt {
                                        let state = Arc::clone(&app.state::<Arc<AppState>>());
                                        switch_ai_node_from_tray(app.clone(), state, Some(node));
                                    }
                                }
                            }
                        }
                    })
                    .build(app)?;
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(desktop)]
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let lightweight = window
                    .try_state::<Arc<AppState>>()
                    .is_some_and(|st| lock_unpoisoned(&st.config).lightweight_mode);
                if lightweight {
                    // 轻量模式下允许销毁主窗口释放 WebView 内存，ExitRequested(code=None) 会保活托盘与内核
                } else {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
            #[cfg(not(desktop))]
            let _ = (window, event);
        })
        .invoke_handler(tauri::generate_handler![
            get_app_state,
            get_runtime_status,
            update_app_config,
            get_share_node_info,
            regenerate_share_node_password,
            set_auto_launch,
            is_battery_optimization_ignored,
            request_ignore_battery_optimization,
            toggle_system_proxy,
            toggle_tun_mode,
            get_tun_preflight,
            restart_as_admin,
            list_ai_node_candidates,
            set_ai_routing,
            start_core,
            stop_core,
            restart_core,
            get_core_logs,
            clear_core_logs,
            import_profile_url,
            import_profile_local,
            update_profile,
            update_profile_meta,
            select_profile,
            set_merged_profiles,
            delete_profile,
            read_profile_content,
            save_profile_content,
            read_global_merge_yaml,
            save_global_merge_yaml,
            import_qx_rules,
            list_active_profile_nodes,
            list_available_policies,
            list_custom_rules,
            add_custom_rule,
            update_custom_rule,
            toggle_custom_rule,
            delete_custom_rule,
            move_custom_rule,
            list_chains,
            create_chain,
            delete_chain,
            run_network_diagnostics,
            get_environment_snapshot,
            get_troubleshoot_report,
            apply_disable_ipv6,
            apply_match_timezone,
            apply_match_region,
            restore_temp_env,
            open_check_browser,
            open_data_dir,
            list_network_adapters,
            get_router_status,
            save_router_config,
            start_router,
            stop_router,
            restore_router_adapter,
            release_dhcp_lease,
            export_backup_json,
            import_backup_json,
            webdav_test_connection,
            webdav_backup_now,
            webdav_list_backups,
            webdav_restore_backup,
            list_uwp_apps,
            set_uwp_loopback_exempt,
            api_get_proxies,
            api_select_proxy,
            api_test_proxy_delay,
            api_test_group_delay,
            api_get_proxy_providers,
            api_update_proxy_provider,
            api_healthcheck_proxy_provider,
            api_get_rules,
            api_get_rule_providers,
            api_update_rule_provider,
            api_get_connections,
            api_close_connection,
            api_close_all_connections,
            api_patch_configs,
        ]);
    match builder.build(tauri::generate_context!()) {
        Ok(app) => app.run(|app_handle, event| {
            #[cfg(desktop)]
            match &event {
                tauri::RunEvent::ExitRequested { api, code: None, .. } => {
                    api.prevent_exit();
                }
                tauri::RunEvent::Exit => {
                    if let Some(state) = app_handle.try_state::<Arc<AppState>>() {
                        cleanup_on_exit(&state);
                    } else {
                        diagnostics::reap_check_browsers();
                    }
                }
                #[cfg(target_os = "macos")]
                tauri::RunEvent::Reopen {
                    has_visible_windows: false,
                    ..
                } => {
                    show_main_window(app_handle);
                }
                _ => {}
            }
            #[cfg(not(desktop))]
            let _ = (app_handle, event);
        }),
        Err(e) => {
            eprintln!("[fatal] 启动 Weige Verge Tauri 运行时失败: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_non_loopback_controller_requires_strong_secret() {
        let mut cfg = AppConfig {
            external_controller: "0.0.0.0:9097".to_string(),
            secret: "short123".to_string(),
            ..Default::default()
        };
        assert!(validate_and_sanitize_app_config(&mut cfg).is_err());

        cfg.secret = "a-valid-strong-secret-16chars".to_string();
        assert!(validate_and_sanitize_app_config(&mut cfg).is_ok());
    }

    #[test]
    fn test_mutate_config_serializes_concurrent_updates() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige-cfg-tx-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let state = Arc::new(AppState::new(tmp_dir.clone(), AppConfig::default()));

        let s1 = Arc::clone(&state);
        let s2 = Arc::clone(&state);
        let t1 = std::thread::spawn(move || {
            s1.mutate_config(|c| {
                std::thread::sleep(std::time::Duration::from_millis(20));
                c.ai_route_enabled = false;
                Ok(())
            })
            .unwrap();
        });
        let t2 = std::thread::spawn(move || {
            s2.mutate_config(|c| {
                c.ad_block_enabled = false;
                Ok(())
            })
            .unwrap();
        });
        t1.join().unwrap();
        t2.join().unwrap();

        let final_cfg = lock_unpoisoned(&state.config).clone();
        assert!(!final_cfg.ai_route_enabled);
        assert!(!final_cfg.ad_block_enabled);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[cfg(desktop)]
    #[test]
    fn test_cleanup_on_exit_skips_when_handover_exiting() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige-exit-clean-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let cfg = AppConfig {
            mode: "rule".to_string(),
            tun_mode: true,
            ..Default::default()
        };

        let state_handover = AppState::new(tmp_dir.clone(), cfg.clone());
        state_handover
            .handover_exiting
            .store(true, std::sync::atomic::Ordering::SeqCst);
        cleanup_on_exit(&state_handover);
        assert!(lock_unpoisoned(&state_handover.config).tun_mode);

        let state_exit = AppState::new(tmp_dir.clone(), cfg);
        cleanup_on_exit(&state_exit);
        assert!(lock_unpoisoned(&state_exit.config).tun_mode);
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_share_node_listener_and_ss_uri_roundtrip() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "weige-share-node-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let _ = profile::ensure_initialized(&tmp_dir).unwrap();

        let mut cfg = AppConfig::default();
        cfg.share_node.enabled = true;
        cfg.share_node.port = 17899;
        cfg.share_node.password = "StrongPass_2026_Secret".to_string();
        cfg.share_node.public_host = "home.example.com:27899".to_string();
        cfg.share_node.direct_only = true;
        cfg.share_node.node_name = "CN 家里国内节点".to_string();

        let info = profile::build_share_node_info(
            &tmp_dir,
            &cfg,
            &[("WLAN".to_string(), "192.168.1.50".to_string())],
            true,
            None,
        );
        assert_eq!(info.local_ips.len(), 2);
        assert_eq!(info.local_ips[0].host, "home.example.com");
        assert_eq!(info.local_ips[0].port, 27899);
        assert!(info.local_ips[0].uri.starts_with("ss://"));

        // B 机订阅解析器可以直接把生成的 ss:// 链接识别为带 udp:true 且优先入向日葵专线的节点
        let parsed = subscription_parser::normalize_profile_content(&info.local_ips[0].uri).unwrap();
        assert!(parsed.contains("type: ss"));
        assert!(parsed.contains("port: 27899"));
        assert!(parsed.contains("udp: true"));
        assert!(parsed.contains("CN 家里国内节点"));

        // A 机运行时配置需包含 shadowsocks listener 与置顶 IN-NAME,weige-share-ss,DIRECT
        if !cfg!(target_os = "android") {
            let rt_path = profile::build_runtime_config(&tmp_dir, &cfg).unwrap();
            let rt_text = std::fs::read_to_string(rt_path).unwrap();
            assert!(rt_text.contains("weige-share-ss"));
            assert!(rt_text.contains("IN-NAME,weige-share-ss,DIRECT"));
        }

        // 测试 Tailscale 穿透配置 weige-ts:// 生成与 B 机回环解析
        cfg.share_node.ts_enabled = true;
        cfg.share_node.ts_auth_key = "tskey-auth-dummy-unit-test".to_string();
        cfg.share_node.ts_hostname = "weige-home".to_string();
        let ts_info = profile::build_share_node_info(&tmp_dir, &cfg, &[], true, None);
        let ts_uri = ts_info.ts_client_uri.expect("should emit weige-ts:// URI");
        assert!(ts_uri.starts_with("weige-ts://"));
        let imported = subscription_parser::resolve_import_input(&ts_uri).unwrap();
        let yaml_inner = match imported {
            subscription_parser::ImportInput::InlineContent { content, .. } => content,
            _ => panic!("expected InlineContent for weige-ts://"),
        };
        let normalized = subscription_parser::normalize_profile_content(&yaml_inner).unwrap();
        assert!(normalized.contains("type: tailscale"));
        assert!(normalized.contains("dialer-proxy: Weige-Tailscale-Tunnel"));
        assert!(normalized.contains("udp: true"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
