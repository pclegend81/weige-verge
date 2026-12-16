#![cfg_attr(not(target_os = "windows"), allow(dead_code, unused_imports))]

//! Windows PC 端局域网软路由与内置 RFC 2131 DHCPv4 服务器。
//!
//! 功能概览：
//! - 枚举本机 Windows 物理/虚拟网卡并自动识别当前默认上网网卡（WAN），防止误改导致断网；
//! - 校验网关 IP、子网掩码、DHCP 分配起止范围、租期、DNS 及静态 MAC 绑定；
//! - 备份选定 LAN 网卡原始网络配置至 `router_backup.json`，停止或退出时完整还原；
//! - 自动配置 LAN 网卡静态 IPv4、启用 IPv4 转发（LAN <-> Weige TUN 或 WinNAT）并放行防火墙规则；
//! - 内置纯 Rust RFC 2131 DHCPv4 服务器（DISCOVER/OFFER/REQUEST/ACK/NAK/DECLINE/RELEASE/INFORM），
//!   绑定到选定 LAN 网关 IP 的 UDP 67 端口，严格隔离不干扰 WAN 侧网络。

use crate::models::{
    DhcpLeaseInfo, NetworkAdapterInfo, RouterConfig, RouterStaticLease, RouterStatus,
};
use crate::profile;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;
#[cfg(target_os = "windows")]
use std::process::Command;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x08000000;

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_MSG_DISCOVER: u8 = 1;
const DHCP_MSG_OFFER: u8 = 2;
const DHCP_MSG_REQUEST: u8 = 3;
const DHCP_MSG_DECLINE: u8 = 4;
const DHCP_MSG_ACK: u8 = 5;
const DHCP_MSG_NAK: u8 = 6;
const DHCP_MSG_RELEASE: u8 = 7;
const DHCP_MSG_INFORM: u8 = 8;

const ROUTER_BACKUP_FILE: &str = "router_backup.json";
#[cfg(target_os = "windows")]
const ROUTER_NAT_NAME: &str = "WeigeVergeRouterNat";
#[cfg(target_os = "windows")]
const ROUTER_FW_PREFIX: &str = "WeigeVerge-Router-";

fn lock_unpoisoned<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 经过严格校验后的路由器运行参数
#[derive(Debug, Clone)]
pub struct ValidatedRouterPlan {
    pub interface_name: String,
    pub forward_mode: String, // "tun" | "nat"
    pub gateway_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub prefix_len: u8,
    pub network_ip: Ipv4Addr,
    pub broadcast_ip: Ipv4Addr,
    pub network_cidr: String,
    pub dhcp_enabled: bool,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub pool_capacity: u32,
    pub lease_secs: u32,
    pub dns_servers: Vec<Ipv4Addr>,
    pub auto_allow_lan: bool,
    pub static_leases: HashMap<[u8; 6], (Ipv4Addr, String)>,
}

/// 网卡原始状态快照，用于关闭路由器或退出程序时完整还原
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterAdapterBackup {
    pub interface_name: String,
    pub interface_index: u32,
    pub was_dhcp: bool,
    pub original_ips: Vec<(String, u8)>,
    pub original_gateways: Vec<String>,
    pub original_dns: Vec<String>,
    pub original_forwarding: bool,
    pub wan_interface_index: Option<u32>,
    pub wan_original_forwarding: Option<bool>,
    #[serde(default)]
    pub original_network_category: Option<String>,
    pub created_nat_name: Option<String>,
    pub saved_at: i64,
}

#[derive(Debug, Clone)]
struct LeaseRecord {
    mac: [u8; 6],
    ip: Ipv4Addr,
    hostname: String,
    leased_at: i64,
    expires_at: i64,
    is_static: bool,
}

/// 纯 Rust RFC 2131 DHCPv4 状态机（与网络 Socket 解耦，便于单元测试）
#[derive(Debug, Clone)]
pub struct DhcpEngine {
    plan: ValidatedRouterPlan,
    leases_by_mac: HashMap<[u8; 6], LeaseRecord>,
    pending_offers: HashMap<[u8; 6], (Ipv4Addr, i64)>,
    declined_ips: HashMap<Ipv4Addr, i64>,
}

struct RouterRuntimeState {
    dhcp_state: String, // "stopped" | "waiting_link" | "running" | "error"
    dhcp_detail: String,
    plan: Option<ValidatedRouterPlan>,
    engine: Option<DhcpEngine>,
    last_error: Option<String>,
    mixed_port: u16,
    allow_lan: bool,
}

impl Default for RouterRuntimeState {
    fn default() -> Self {
        Self {
            dhcp_state: "stopped".to_string(),
            dhcp_detail: "路由器未启动".to_string(),
            plan: None,
            engine: None,
            last_error: None,
            mixed_port: 7897,
            allow_lan: false,
        }
    }
}

pub struct RouterManager {
    active: AtomicBool,
    stop_flag: Mutex<Option<Arc<AtomicBool>>>,
    thread_handle: Mutex<Option<JoinHandle<()>>>,
    op_lock: Mutex<()>,
    runtime: Arc<Mutex<RouterRuntimeState>>,
}

impl Default for RouterManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RouterManager {
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            stop_flag: Mutex::new(None),
            thread_handle: Mutex::new(None),
            op_lock: Mutex::new(()),
            runtime: Arc::new(Mutex::new(RouterRuntimeState::default())),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::SeqCst)
    }

    pub fn get_status(&self, data_dir: &Path, cfg: &RouterConfig, mixed_port: u16, allow_lan: bool) -> RouterStatus {
        let backup = load_backup(data_dir);
        let has_pending_backup = backup.is_some();
        let backup_summary = backup.as_ref().map(|b| {
            format!(
                "已备份网卡「{}」原配置（{}）",
                b.interface_name,
                if b.was_dhcp { "原为 DHCP 自动获取" } else { "原为静态 IP" }
            )
        });

        let guard = lock_unpoisoned(&self.runtime);
        let active = self.active.load(Ordering::SeqCst);
        let now = profile::now_unix();
        let leases = guard
            .engine
            .as_ref()
            .map(|e| e.list_active_leases(now))
            .unwrap_or_default();

        let effective_plan = guard
            .plan
            .clone()
            .or_else(|| validate_router_config(cfg).ok());

        let (
            iface,
            mode,
            gw,
            mask,
            prefix,
            cidr,
            bcast,
            pstart,
            pend,
            cap,
            dns_list,
            lan_proxy,
        ) = if let Some(p) = effective_plan {
            let proxy_ep = if active && (allow_lan || p.auto_allow_lan) {
                Some(format!("http://{}:{}", p.gateway_ip, mixed_port))
            } else {
                None
            };
            (
                p.interface_name,
                p.forward_mode,
                p.gateway_ip.to_string(),
                p.subnet_mask.to_string(),
                p.prefix_len,
                p.network_cidr,
                p.broadcast_ip.to_string(),
                p.pool_start.to_string(),
                p.pool_end.to_string(),
                p.pool_capacity,
                p.dns_servers.iter().map(|d| d.to_string()).collect(),
                proxy_ep,
            )
        } else {
            (
                cfg.interface_name.clone(),
                cfg.forward_mode.clone(),
                cfg.gateway_ip.clone(),
                cfg.subnet_mask.clone(),
                parse_subnet_mask(&cfg.subnet_mask).map(|(_, l)| l).unwrap_or(24),
                String::new(),
                String::new(),
                cfg.dhcp_start.clone(),
                cfg.dhcp_end.clone(),
                0,
                Vec::new(),
                None,
            )
        };

        RouterStatus {
            supported: cfg!(target_os = "windows"),
            active,
            dhcp_state: guard.dhcp_state.clone(),
            dhcp_detail: guard.dhcp_detail.clone(),
            interface_name: iface,
            forward_mode: mode,
            gateway_ip: gw,
            subnet_mask: mask,
            prefix_len: prefix,
            network_cidr: cidr,
            broadcast_ip: bcast,
            pool_start: pstart,
            pool_end: pend,
            pool_capacity: cap,
            dns_servers: dns_list,
            lan_proxy_endpoint: lan_proxy,
            leases,
            has_pending_backup,
            backup_summary,
            last_error: guard.last_error.clone(),
        }
    }

    pub fn release_lease(&self, mac: &str) -> Result<bool, String> {
        let parsed = parse_mac(mac).ok_or_else(|| format!("无效的 MAC 地址: {}", mac))?;
        let mut guard = lock_unpoisoned(&self.runtime);
        if let Some(ref mut engine) = guard.engine {
            return Ok(engine.release_mac(parsed));
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_router(
        &self,
        data_dir: &Path,
        cfg: &RouterConfig,
        mixed_port: u16,
        http_port: u16,
        socks_port: u16,
        allow_lan: bool,
        allow_wan_override: bool,
    ) -> Result<RouterStatus, String> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (data_dir, cfg, mixed_port, http_port, socks_port, allow_lan, allow_wan_override);
            Err("当前平台暂不支持 PC 软路由功能，请在 Windows 桌面端使用。".to_string())
        }

        #[cfg(target_os = "windows")]
        {
            let _op_guard = lock_unpoisoned(&self.op_lock);
            if !crate::elevation::is_elevated() {
                return Err(
                    "NEED_ADMIN:启用 Windows 软路由（配置网卡 IP、开启 IP 转发、监听 DHCP 67 端口及放行防火墙）需要管理员权限，请点击「以管理员身份重启」。"
                        .to_string(),
                );
            }

            let plan = validate_router_config(cfg)?;

            // 检查目标网卡是否存在，并防范误选 WAN 网卡或网段冲突
            let adapters = list_network_adapters()?;
            let target_adapter = adapters
                .iter()
                .find(|a| a.name.eq_ignore_ascii_case(&plan.interface_name))
                .ok_or_else(|| {
                    format!(
                        "未找到名为「{}」的网卡，请刷新网卡列表后重新选择。",
                        plan.interface_name
                    )
                })?;

            if target_adapter.is_wan_default && !allow_wan_override {
                return Err(format!(
                    "「{}」是当前电脑的上网出口网卡（WAN），将其设为路由器 LAN 口并修改 IP 可能导致本机断网！请选择另一张空闲网卡（如 USB 网卡或有线网卡），或在界面勾选“强制使用当前上网网卡”后再试。",
                    target_adapter.name
                ));
            }

            // 检测 LAN 子网是否与 WAN 上网网卡网段重叠
            if let Some(wan) = adapters.iter().find(|a| a.is_wan_default && a.interface_index != target_adapter.interface_index) {
                for (ip_str, pref) in wan.ipv4_addresses.iter().zip(wan.prefix_lengths.iter()) {
                    if let Ok(wan_ip) = ip_str.parse::<Ipv4Addr>() {
                        if !is_apipa(wan_ip) && subnets_overlap(wan_ip, *pref, plan.gateway_ip, plan.prefix_len) {
                            return Err(format!(
                                "路由器子网 {} 与当前上网网卡「{}」所在网段 ({}/{}) 冲突！请更换路由器网关 IP（例如 192.168.50.1 或 10.10.50.1）。",
                                plan.network_cidr, wan.name, wan_ip, pref
                            ));
                        }
                    }
                }
            }

            // 如果当前已有运行中的 DHCP 线程，先平滑停掉；若切换了网卡必须先成功还原旧网卡再继续，防止覆盖旧备份快照
            self.stop_dhcp_thread_only();
            if let Some(existing_bk) = load_backup(data_dir) {
                if !existing_bk.interface_name.eq_ignore_ascii_case(&plan.interface_name) {
                    restore_windows_adapter(data_dir).map_err(|e| {
                        format!(
                            "切换网卡前还原上一张网卡「{}」失败，已中止启动以保护原配置快照：{}",
                            existing_bk.interface_name, e
                        )
                    })?;
                }
            }

            // 应用 Windows 网卡静态 IP、IPv4 转发、防火墙与可选 WinNAT
            let wan_idx = adapters
                .iter()
                .find(|a| a.is_wan_default && a.interface_index != target_adapter.interface_index)
                .map(|a| a.interface_index);

            apply_windows_router_config(
                data_dir,
                target_adapter,
                wan_idx,
                &plan,
                mixed_port,
                http_port,
                socks_port,
            )?;

            // 初始化 DHCP 状态机与后台监听线程
            let engine = DhcpEngine::new(plan.clone());
            {
                let mut guard = lock_unpoisoned(&self.runtime);
                guard.plan = Some(plan.clone());
                guard.engine = Some(engine);
                guard.last_error = None;
                guard.mixed_port = mixed_port;
                guard.allow_lan = allow_lan || plan.auto_allow_lan;
                if plan.dhcp_enabled {
                    guard.dhcp_state = "waiting_link".to_string();
                    guard.dhcp_detail = format!("正在启动 DHCP 服务 ({}:67)...", plan.gateway_ip);
                } else {
                    guard.dhcp_state = "running".to_string();
                    guard.dhcp_detail = format!(
                        "静态网关路由已就绪（{}，DHCP 已关闭，客户端请手动配置同网段 IP）",
                        plan.gateway_ip
                    );
                }
            }
            self.active.store(true, Ordering::SeqCst);

            if plan.dhcp_enabled {
                self.spawn_dhcp_thread(plan);
            }

            Ok(self.get_status(data_dir, cfg, mixed_port, allow_lan))
        }
    }

    pub fn stop_router(
        &self,
        data_dir: &Path,
        cfg: &RouterConfig,
        mixed_port: u16,
        allow_lan: bool,
    ) -> Result<RouterStatus, String> {
        let _op_guard = lock_unpoisoned(&self.op_lock);
        self.stop_dhcp_thread_only();
        self.active.store(false, Ordering::SeqCst);

        #[cfg(target_os = "windows")]
        let restore_err = restore_windows_adapter(data_dir).err();
        #[cfg(not(target_os = "windows"))]
        let restore_err: Option<String> = None;

        {
            let mut guard = lock_unpoisoned(&self.runtime);
            guard.dhcp_state = "stopped".to_string();
            guard.dhcp_detail = if restore_err.is_none() {
                "路由器已停止，网卡原配置已还原".to_string()
            } else {
                "路由器已停止（部分系统还原步骤需检查）".to_string()
            };
            guard.plan = None;
            guard.engine = None;
            guard.last_error = restore_err.clone();
        }

        if let Some(err) = restore_err {
            return Err(err);
        }
        Ok(self.get_status(data_dir, cfg, mixed_port, allow_lan))
    }

    fn stop_dhcp_thread_only(&self) {
        let gw_ip = lock_unpoisoned(&self.runtime)
            .plan
            .as_ref()
            .map(|p| p.gateway_ip);
        if let Some(flag) = lock_unpoisoned(&self.stop_flag).take() {
            flag.store(true, Ordering::SeqCst);
        }
        // 发送一个 1 字节唤醒包解除 recv_from 阻塞（即使超时也仅 400ms）
        if let Some(ip) = gw_ip {
            if let Ok(wake) = UdpSocket::bind("0.0.0.0:0") {
                let _ = wake.send_to(&[0u8], SocketAddrV4::new(ip, DHCP_SERVER_PORT));
            }
        }
        if let Some(handle) = lock_unpoisoned(&self.thread_handle).take() {
            let _ = handle.join();
        }
    }

    #[cfg(target_os = "windows")]
    fn spawn_dhcp_thread(&self, plan: ValidatedRouterPlan) {
        let stop = Arc::new(AtomicBool::new(false));
        *lock_unpoisoned(&self.stop_flag) = Some(Arc::clone(&stop));
        let runtime = Arc::clone(&self.runtime);

        let handle = std::thread::spawn(move || {
            let bind_addr = SocketAddrV4::new(plan.gateway_ip, DHCP_SERVER_PORT);
            let mut buf = [0u8; 1500];

            while !stop.load(Ordering::SeqCst) {
                match UdpSocket::bind(bind_addr) {
                    Ok(sock) => {
                        let _ = sock.set_broadcast(true);
                        let _ = sock.set_read_timeout(Some(Duration::from_millis(400)));
                        // 链路刚刚变为就绪时补一次 Forwarding=Enabled，防止网线拔插重置
                        ensure_interface_forwarding_by_alias(&plan.interface_name);
                        if plan.forward_mode == "tun" {
                            ensure_tun_forwarding_windows();
                        }
                        {
                            let mut guard = lock_unpoisoned(&runtime);
                            guard.dhcp_state = "running".to_string();
                            guard.dhcp_detail = format!(
                                "DHCPv4 运行中 ({}:67 · 分配池 {} ~ {})",
                                plan.gateway_ip, plan.pool_start, plan.pool_end
                            );
                            guard.last_error = None;
                        }

                        while !stop.load(Ordering::SeqCst) {
                            match sock.recv_from(&mut buf) {
                                Ok((len, _src)) => {
                                    if len < 240 {
                                        continue;
                                    }
                                    let now = profile::now_unix();
                                    let response = {
                                        let mut guard = lock_unpoisoned(&runtime);
                                        guard
                                            .engine
                                            .as_mut()
                                            .and_then(|eng| eng.handle_packet(&buf[..len], now))
                                    };
                                    if let Some((reply_bytes, dest)) = response {
                                        let _ = sock.send_to(&reply_bytes, dest);
                                    }
                                }
                                Err(ref e)
                                    if e.kind() == std::io::ErrorKind::WouldBlock
                                        || e.kind() == std::io::ErrorKind::TimedOut =>
                                {
                                    continue;
                                }
                                Err(ref e) if e.raw_os_error() == Some(10054) => {
                                    // Windows Winsock UDP WSAECONNRESET (ICMP Port Unreachable)，忽略并继续
                                    continue;
                                }
                                Err(e) => {
                                    let mut guard = lock_unpoisoned(&runtime);
                                    guard.dhcp_state = "waiting_link".to_string();
                                    guard.dhcp_detail = format!(
                                        "网卡链路中断或正在重置（{}），等待网线重新接入...",
                                        e
                                    );
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let raw_code = e.raw_os_error().unwrap_or(0);
                        let (state, detail, err_opt) = if raw_code == 10049
                            || e.kind() == std::io::ErrorKind::AddrNotAvailable
                        {
                            (
                                "waiting_link".to_string(),
                                format!(
                                    "网卡「{}」静态 IP ({}) 已写入，等待网线接入或设备连接后自动开启 DHCP 监听...",
                                    plan.interface_name, plan.gateway_ip
                                ),
                                None,
                            )
                        } else if raw_code == 10048
                            || e.kind() == std::io::ErrorKind::AddrInUse
                            || e.kind() == std::io::ErrorKind::PermissionDenied
                        {
                            let msg = format!(
                                "无法绑定 {}:67（{}）。请检查是否开启了 Windows 移动热点/ICS 或其他 DHCP 服务，并确认以管理员身份运行。",
                                plan.gateway_ip, e
                            );
                            ("error".to_string(), msg.clone(), Some(msg))
                        } else {
                            let msg = format!("DHCP 监听异常 ({}:67): {}", plan.gateway_ip, e);
                            ("error".to_string(), msg.clone(), Some(msg))
                        };

                        {
                            let mut guard = lock_unpoisoned(&runtime);
                            guard.dhcp_state = state;
                            guard.dhcp_detail = detail;
                            guard.last_error = err_opt;
                        }

                        // 分片休眠 1.5s，期间可立即响应停止信号
                        for _ in 0..6 {
                            if stop.load(Ordering::SeqCst) {
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(250));
                        }
                    }
                }
            }
        });

        *lock_unpoisoned(&self.thread_handle) = Some(handle);
    }
}

// ============================================================================
// IPv4 子网掩码计算、MAC 归一化与配置校验
// ============================================================================

pub fn parse_subnet_mask(mask_str: &str) -> Result<(Ipv4Addr, u8), String> {
    let trimmed = mask_str.trim();
    if let Some(stripped) = trimmed.strip_prefix('/') {
        let prefix = stripped
            .parse::<u8>()
            .map_err(|_| format!("无效的子网前缀长度: {}", trimmed))?;
        if !(8..=30).contains(&prefix) {
            return Err("子网掩码前缀长度必须在 /8 到 /30 之间（如 255.255.255.0 即 /24）".to_string());
        }
        return Ok((prefix_to_mask(prefix), prefix));
    }
    let ip: Ipv4Addr = trimmed
        .parse()
        .map_err(|_| format!("子网掩码格式无效: {}", trimmed))?;
    let bits = u32::from(ip);
    let ones = bits.leading_ones() as u8;
    let reconstructed = if ones == 0 {
        0u32
    } else if ones >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - ones)
    };
    if bits != reconstructed || !(8..=30).contains(&ones) {
        return Err(format!(
            "子网掩码「{}」不合法（必须为连续掩码且在 255.0.0.0 ~ 255.255.255.252 之间）",
            trimmed
        ));
    }
    Ok((ip, ones))
}

pub fn prefix_to_mask(prefix: u8) -> Ipv4Addr {
    let p = prefix.clamp(1, 32);
    let bits = if p == 32 { u32::MAX } else { !0u32 << (32 - p) };
    Ipv4Addr::from(bits)
}

pub fn is_apipa(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 169 && oct[1] == 254
}

pub fn subnets_overlap(ip1: Ipv4Addr, prefix1: u8, ip2: Ipv4Addr, prefix2: u8) -> bool {
    let min_prefix = prefix1.min(prefix2).clamp(1, 32);
    let mask = if min_prefix == 32 {
        u32::MAX
    } else {
        !0u32 << (32 - min_prefix)
    };
    (u32::from(ip1) & mask) == (u32::from(ip2) & mask)
}

pub fn parse_mac(input: &str) -> Option<[u8; 6]> {
    let hex_only: String = input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .collect();
    if hex_only.len() != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = u8::from_str_radix(&hex_only[i * 2..i * 2 + 2], 16).ok()?;
    }
    if out == [0u8; 6] || out == [0xFFu8; 6] {
        return None;
    }
    Some(out)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn validate_router_config(cfg: &RouterConfig) -> Result<ValidatedRouterPlan, String> {
    let iface = cfg.interface_name.trim().to_string();
    if iface.is_empty() {
        return Err("请先选择一张作为路由器（LAN 口）的网卡".to_string());
    }
    let iface_lower = iface.to_ascii_lowercase();
    if iface_lower == "weige" || iface_lower.contains("loopback") || iface_lower.contains("meta tunnel") {
        return Err("不能将 Weige 虚拟网卡或回环接口作为路由器 LAN 口，请选择物理网卡或热点/虚拟交换机网卡".to_string());
    }

    let forward_mode = match cfg.forward_mode.trim().to_ascii_lowercase().as_str() {
        "nat" => "nat".to_string(),
        _ => "tun".to_string(),
    };

    let (subnet_mask, prefix_len) = parse_subnet_mask(&cfg.subnet_mask)?;
    let mask_u32 = u32::from(subnet_mask);

    let gateway_ip: Ipv4Addr = cfg
        .gateway_ip
        .trim()
        .parse()
        .map_err(|_| format!("路由器网关 IP 格式无效: {}", cfg.gateway_ip))?;
    if gateway_ip.is_unspecified()
        || gateway_ip.is_loopback()
        || gateway_ip.is_multicast()
        || gateway_ip.is_broadcast()
        || is_apipa(gateway_ip)
    {
        return Err(format!("网关 IP「{}」不可用于局域网路由器地址", gateway_ip));
    }
    if !gateway_ip.is_private() {
        return Err(format!(
            "网关 IP「{}」必须属于 RFC1918 局域网私网网段（192.168.0.0/16、10.0.0.0/8 或 172.16.0.0/12），防止劫持公网地址",
            gateway_ip
        ));
    }
    // 禁止与 Mihomo 默认 Fake-IP 段 198.18.0.0/16 冲突
    if subnets_overlap(gateway_ip, prefix_len, Ipv4Addr::new(198, 18, 0, 1), 16) {
        return Err("网关 IP 与内置 Fake-IP 网段 (198.18.0.0/16) 冲突，请改用 192.168.x.x / 10.x.x.x / 172.16.x.x".to_string());
    }

    let gw_u32 = u32::from(gateway_ip);
    let net_u32 = gw_u32 & mask_u32;
    let bcast_u32 = net_u32 | !mask_u32;
    let network_ip = Ipv4Addr::from(net_u32);
    let broadcast_ip = Ipv4Addr::from(bcast_u32);

    if gw_u32 == net_u32 || gw_u32 == bcast_u32 {
        return Err(format!(
            "网关 IP「{}」不能是子网网络地址 ({}) 或广播地址 ({})",
            gateway_ip, network_ip, broadcast_ip
        ));
    }

    let pool_start: Ipv4Addr = cfg
        .dhcp_start
        .trim()
        .parse()
        .map_err(|_| format!("DHCP 起始 IP 格式无效: {}", cfg.dhcp_start))?;
    let pool_end: Ipv4Addr = cfg
        .dhcp_end
        .trim()
        .parse()
        .map_err(|_| format!("DHCP 结束 IP 格式无效: {}", cfg.dhcp_end))?;

    let start_u32 = u32::from(pool_start);
    let end_u32 = u32::from(pool_end);

    if (start_u32 & mask_u32) != net_u32 || (end_u32 & mask_u32) != net_u32 {
        return Err(format!(
            "DHCP 分配范围 ({} ~ {}) 必须与网关 ({}/{}) 位于同一子网 {} 内",
            pool_start, pool_end, gateway_ip, prefix_len, network_ip
        ));
    }
    if start_u32 <= net_u32 || end_u32 >= bcast_u32 {
        return Err(format!(
            "DHCP 分配范围不能包含网络地址 ({}) 或广播地址 ({})",
            network_ip, broadcast_ip
        ));
    }
    if start_u32 > end_u32 {
        return Err(format!(
            "DHCP 起始 IP ({}) 不能大于结束 IP ({})",
            pool_start, pool_end
        ));
    }

    let raw_span = end_u32 - start_u32 + 1;
    let pool_capacity = if gw_u32 >= start_u32 && gw_u32 <= end_u32 {
        raw_span.saturating_sub(1)
    } else {
        raw_span
    };
    if cfg.dhcp_enabled && pool_capacity == 0 {
        return Err("DHCP 地址池至少需要包含 1 个除路由器网关外的可用 IP".to_string());
    }

    let lease_secs = if cfg.lease_secs == 0 {
        86400
    } else if !(300..=604800).contains(&cfg.lease_secs) {
        return Err("DHCP 租期必须在 300 秒（5 分钟）到 604800 秒（7 天）之间".to_string());
    } else {
        cfg.lease_secs
    };

    let mut dns_servers = Vec::new();
    let p_dns = cfg.dns_primary.trim();
    if p_dns.is_empty() {
        dns_servers.push(gateway_ip);
    } else {
        let parsed: Ipv4Addr = p_dns
            .parse()
            .map_err(|_| format!("主 DNS 服务器 IP 格式无效: {}", p_dns))?;
        dns_servers.push(parsed);
    }
    let s_dns = cfg.dns_secondary.trim();
    if !s_dns.is_empty() {
        let parsed: Ipv4Addr = s_dns
            .parse()
            .map_err(|_| format!("备用 DNS 服务器 IP 格式无效: {}", s_dns))?;
        if !dns_servers.contains(&parsed) {
            dns_servers.push(parsed);
        }
    }

    let mut static_leases = HashMap::new();
    let mut used_static_ips = HashSet::new();
    for RouterStaticLease { mac, ip, note } in &cfg.static_leases {
        let m_trim = mac.trim();
        let ip_trim = ip.trim();
        if m_trim.is_empty() && ip_trim.is_empty() {
            continue;
        }
        let mac_bytes = parse_mac(m_trim)
            .ok_or_else(|| format!("静态绑定 MAC 地址格式无效: {}", m_trim))?;
        let target_ip: Ipv4Addr = ip_trim
            .parse()
            .map_err(|_| format!("静态绑定 IP 格式无效: {}", ip_trim))?;
        let t_u32 = u32::from(target_ip);
        if (t_u32 & mask_u32) != net_u32 || t_u32 == net_u32 || t_u32 == bcast_u32 {
            return Err(format!(
                "静态绑定 IP ({}) 必须在当前子网 {}/{} 有效主机范围内",
                target_ip, network_ip, prefix_len
            ));
        }
        if target_ip == gateway_ip {
            return Err(format!("静态绑定 IP ({}) 不能与路由器网关 IP 相同", target_ip));
        }
        if static_leases.contains_key(&mac_bytes) {
            return Err(format!("静态绑定中存在重复的 MAC 地址: {}", format_mac(&mac_bytes)));
        }
        if !used_static_ips.insert(target_ip) {
            return Err(format!("静态绑定中存在重复的 IP 地址: {}", target_ip));
        }
        static_leases.insert(mac_bytes, (target_ip, note.trim().to_string()));
    }

    Ok(ValidatedRouterPlan {
        interface_name: iface,
        forward_mode,
        gateway_ip,
        subnet_mask,
        prefix_len,
        network_ip,
        broadcast_ip,
        network_cidr: format!("{}/{}", network_ip, prefix_len),
        dhcp_enabled: cfg.dhcp_enabled,
        pool_start,
        pool_end,
        pool_capacity,
        lease_secs,
        dns_servers,
        auto_allow_lan: cfg.auto_allow_lan,
        static_leases,
    })
}

/// 校验路由器草稿保存参数（允许尚未选择网卡时只检查网关、子网掩码、DHCP 地址池与静态绑定合法性）
pub fn validate_router_draft(cfg: &RouterConfig) -> Result<(), String> {
    if cfg.interface_name.trim().is_empty() {
        let mut draft = cfg.clone();
        draft.interface_name = "DraftAdapter".to_string();
        validate_router_config(&draft).map(|_| ())
    } else {
        validate_router_config(cfg).map(|_| ())
    }
}

/// 若路由器已启用且配置合法，返回其 LAN 网络 CIDR（供 Mihomo `route-exclude-address` 与直连规则使用）
pub fn router_lan_cidr_if_enabled(cfg: &RouterConfig) -> Option<String> {
    if !cfg.enabled {
        return None;
    }
    validate_router_config(cfg).ok().map(|p| p.network_cidr)
}

/// 启动内核前探测可用的 DNS 监听地址：
/// 优先精确绑定到 LAN 网关 IP `<gateway_ip>:53`（完全不在 WAN 侧暴露端口）；
/// 仅当网线尚未插入导致 `<gateway_ip>` 暂未就绪 (`AddrNotAvailable`) 时回退 `0.0.0.0:53`（并由防火墙限定仅 LAN 网卡入站）。
pub fn probe_router_dns_listen(cfg: &RouterConfig) -> Option<String> {
    if !cfg.enabled {
        return None;
    }
    if let Ok(gw) = cfg.gateway_ip.trim().parse::<Ipv4Addr>() {
        match UdpSocket::bind(SocketAddrV4::new(gw, 53)) {
            Ok(sock) => {
                drop(sock);
                return Some(format!("{}:53", gw));
            }
            Err(e) => {
                let is_not_avail =
                    e.raw_os_error() == Some(10049) || e.kind() == std::io::ErrorKind::AddrNotAvailable;
                if !is_not_avail {
                    return None;
                }
            }
        }
    }
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:53") {
        drop(sock);
        return Some("0.0.0.0:53".to_string());
    }
    None
}

// ============================================================================
// RFC 2131 DHCPv4 协议解析与分配实现
// ============================================================================

impl DhcpEngine {
    pub fn new(plan: ValidatedRouterPlan) -> Self {
        Self {
            plan,
            leases_by_mac: HashMap::new(),
            pending_offers: HashMap::new(),
            declined_ips: HashMap::new(),
        }
    }

    pub fn list_active_leases(&self, now: i64) -> Vec<DhcpLeaseInfo> {
        let mut out: Vec<DhcpLeaseInfo> = self
            .leases_by_mac
            .values()
            .filter(|r| r.expires_at > now)
            .map(|r| DhcpLeaseInfo {
                mac: format_mac(&r.mac),
                ip: r.ip.to_string(),
                hostname: r.hostname.clone(),
                leased_at: r.leased_at,
                expires_at: r.expires_at,
                is_static: r.is_static,
            })
            .collect();
        out.sort_by_key(|l| l.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX));
        out
    }

    pub fn release_mac(&mut self, mac: [u8; 6]) -> bool {
        self.pending_offers.remove(&mac);
        self.leases_by_mac.remove(&mac).is_some()
    }

    fn prune_expired(&mut self, now: i64) {
        self.leases_by_mac.retain(|_, r| r.expires_at > now);
        self.pending_offers.retain(|_, (_, exp)| *exp > now);
        self.declined_ips.retain(|_, exp| *exp > now);
    }

    fn is_ip_in_pool(&self, ip: Ipv4Addr) -> bool {
        if ip == self.plan.gateway_ip {
            return false;
        }
        let u = u32::from(ip);
        u >= u32::from(self.plan.pool_start) && u <= u32::from(self.plan.pool_end)
    }

    fn is_ip_available_for(&self, ip: Ipv4Addr, mac: [u8; 6], now: i64) -> bool {
        if ip == self.plan.gateway_ip || ip == self.plan.network_ip || ip == self.plan.broadcast_ip {
            return false;
        }
        if let Some(&exp) = self.declined_ips.get(&ip) {
            if exp > now {
                return false;
            }
        }
        // 被其他 MAC 静态保留的 IP 不可分配给别人
        for (other_mac, (res_ip, _)) in &self.plan.static_leases {
            if *res_ip == ip && *other_mac != mac {
                return false;
            }
        }
        // 被其他 MAC 活跃租用的 IP 不可冲突分配
        for (other_mac, rec) in &self.leases_by_mac {
            if rec.ip == ip && *other_mac != mac && rec.expires_at > now {
                return false;
            }
        }
        // 被其他 MAC 刚刚 OFFER（30s 内）的 IP 也尽量避开
        for (other_mac, (off_ip, exp)) in &self.pending_offers {
            if *off_ip == ip && *other_mac != mac && *exp > now {
                return false;
            }
        }
        true
    }

    fn select_ip_for_discover(&self, mac: [u8; 6], requested_ip: Option<Ipv4Addr>, now: i64) -> Option<Ipv4Addr> {
        // 1. 静态 MAC 绑定优先
        if let Some((static_ip, _)) = self.plan.static_leases.get(&mac) {
            return Some(*static_ip);
        }
        // 2. 已有同一 MAC 的租约（粘性复用）
        if let Some(existing) = self.leases_by_mac.get(&mac) {
            if self.is_ip_in_pool(existing.ip) && self.is_ip_available_for(existing.ip, mac, now) {
                return Some(existing.ip);
            }
        }
        // 3. 刚发过 OFFER 的 IP
        if let Some((off_ip, exp)) = self.pending_offers.get(&mac) {
            if *exp > now && self.is_ip_in_pool(*off_ip) && self.is_ip_available_for(*off_ip, mac, now) {
                return Some(*off_ip);
            }
        }
        // 4. 客户端期望的 IP（若在地址池内且空闲）
        if let Some(req) = requested_ip {
            if self.is_ip_in_pool(req) && self.is_ip_available_for(req, mac, now) {
                return Some(req);
            }
        }
        // 5. 顺序扫描地址池分配首个空闲 IP
        let start = u32::from(self.plan.pool_start);
        let end = u32::from(self.plan.pool_end);
        for candidate_u32 in start..=end {
            let ip = Ipv4Addr::from(candidate_u32);
            if self.is_ip_available_for(ip, mac, now) {
                return Some(ip);
            }
        }
        None
    }

    /// 处理一条原始 DHCPv4 UDP 报文；返回 `(回复报文, 目标 SocketAddrV4)`
    pub fn handle_packet(&mut self, pkt: &[u8], now: i64) -> Option<(Vec<u8>, SocketAddrV4)> {
        if pkt.len() < 240 {
            return None;
        }
        // 仅处理 BOOTREQUEST (op == 1)，Ethernet (htype == 1, hlen == 6)
        if pkt[0] != 1 || pkt[1] != 1 || pkt[2] != 6 {
            return None;
        }
        if pkt[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }

        self.prune_expired(now);

        let xid = &pkt[4..8];
        let flags = u16::from_be_bytes([pkt[10], pkt[11]]);
        let ciaddr = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let giaddr = Ipv4Addr::new(pkt[24], pkt[25], pkt[26], pkt[27]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&pkt[28..34]);

        // 解析 DHCP Options TLV
        let mut msg_type: Option<u8> = None;
        let mut requested_ip: Option<Ipv4Addr> = None;
        let mut server_id: Option<Ipv4Addr> = None;
        let mut hostname = String::new();

        let mut i = 240usize;
        while i < pkt.len() {
            let code = pkt[i];
            if code == 255 {
                break;
            }
            if code == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= pkt.len() {
                break;
            }
            let len = pkt[i + 1] as usize;
            if i + 2 + len > pkt.len() {
                break;
            }
            let val = &pkt[i + 2..i + 2 + len];
            match code {
                53 if len == 1 => msg_type = Some(val[0]),
                50 if len == 4 => {
                    requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]))
                }
                54 if len == 4 => {
                    server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]))
                }
                12 => {
                    hostname = String::from_utf8_lossy(val)
                        .trim_matches(|c: char| c.is_control() || c.is_whitespace())
                        .chars()
                        .take(64)
                        .collect();
                }
                _ => {}
            }
            i += 2 + len;
        }

        let mtype = msg_type?;
        let broadcast_dest = SocketAddrV4::new(Ipv4Addr::BROADCAST, DHCP_CLIENT_PORT);
        let reply_dest = |allow_unicast: bool| -> SocketAddrV4 {
            if !giaddr.is_unspecified() {
                SocketAddrV4::new(giaddr, DHCP_SERVER_PORT)
            } else if allow_unicast && !ciaddr.is_unspecified() && (flags & 0x8000) == 0 {
                SocketAddrV4::new(ciaddr, DHCP_CLIENT_PORT)
            } else {
                broadcast_dest
            }
        };

        match mtype {
            DHCP_MSG_DISCOVER => {
                let offered = self.select_ip_for_discover(mac, requested_ip, now)?;
                self.pending_offers.insert(mac, (offered, now + 45));
                let frame = self.build_reply(
                    DHCP_MSG_OFFER,
                    xid,
                    flags,
                    Ipv4Addr::UNSPECIFIED,
                    offered,
                    giaddr,
                    &mac,
                    true,
                );
                Some((frame, reply_dest(false)))
            }
            DHCP_MSG_REQUEST => {
                // 若客户端明确选了其他 DHCP 服务器，静默忽略
                if let Some(sid) = server_id {
                    if sid != self.plan.gateway_ip {
                        return None;
                    }
                }
                let target_ip = requested_ip
                    .or_else(|| (!ciaddr.is_unspecified()).then_some(ciaddr))
                    .or_else(|| self.pending_offers.get(&mac).map(|(ip, _)| *ip))
                    .or_else(|| self.leases_by_mac.get(&mac).map(|r| r.ip));

                let Some(ip) = target_ip else {
                    let nak = self.build_nak(xid, flags, giaddr, &mac);
                    return Some((nak, broadcast_dest));
                };

                let static_match = self.plan.static_leases.get(&mac);
                let allowed = match static_match {
                    Some((sip, _)) => *sip == ip,
                    None => self.is_ip_in_pool(ip) && self.is_ip_available_for(ip, mac, now),
                };

                if !allowed {
                    let nak = self.build_nak(xid, flags, giaddr, &mac);
                    return Some((nak, broadcast_dest));
                }

                let final_hostname = if !hostname.is_empty() {
                    hostname
                } else if let Some((_, note)) = static_match {
                    if !note.is_empty() {
                        note.clone()
                    } else {
                        self.leases_by_mac
                            .get(&mac)
                            .map(|r| r.hostname.clone())
                            .unwrap_or_default()
                    }
                } else {
                    self.leases_by_mac
                        .get(&mac)
                        .map(|r| r.hostname.clone())
                        .unwrap_or_default()
                };

                self.pending_offers.remove(&mac);
                self.leases_by_mac.insert(
                    mac,
                    LeaseRecord {
                        mac,
                        ip,
                        hostname: final_hostname,
                        leased_at: now,
                        expires_at: now + self.plan.lease_secs as i64,
                        is_static: static_match.is_some(),
                    },
                );

                let ack = self.build_reply(
                    DHCP_MSG_ACK,
                    xid,
                    flags,
                    ciaddr,
                    ip,
                    giaddr,
                    &mac,
                    true,
                );
                Some((ack, reply_dest(true)))
            }
            DHCP_MSG_DECLINE => {
                // 仅当客户端声明冲突的 IP 确实是我们分配或刚 OFFER 给该 MAC 的地址时才隔离，且限制最大表项防灌包
                if let Some(ip) = requested_ip {
                    let was_ours = self
                        .pending_offers
                        .get(&mac)
                        .is_some_and(|(off, _)| *off == ip)
                        || self
                            .leases_by_mac
                            .get(&mac)
                            .is_some_and(|rec| rec.ip == ip);
                    if was_ours && self.declined_ips.len() < 256 {
                        self.declined_ips.insert(ip, now + 600);
                    }
                }
                self.pending_offers.remove(&mac);
                if let Some(rec) = self.leases_by_mac.get(&mac) {
                    if Some(rec.ip) == requested_ip {
                        self.leases_by_mac.remove(&mac);
                    }
                }
                None
            }
            DHCP_MSG_RELEASE => {
                // RFC 2131 归属校验：仅当报文携带合法 ciaddr 且与服务器记录的 MAC 当前租约 IP 一致时才允许释放，防止伪造 MAC 踢掉他人的租约
                if !ciaddr.is_unspecified()
                    && self
                        .leases_by_mac
                        .get(&mac)
                        .is_some_and(|rec| rec.ip == ciaddr)
                {
                    self.pending_offers.remove(&mac);
                    self.leases_by_mac.remove(&mac);
                }
                None
            }
            DHCP_MSG_INFORM => {
                let ack = self.build_reply(
                    DHCP_MSG_ACK,
                    xid,
                    flags,
                    ciaddr,
                    Ipv4Addr::UNSPECIFIED,
                    giaddr,
                    &mac,
                    false,
                );
                Some((ack, reply_dest(true)))
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_reply(
        &self,
        msg_type: u8,
        xid: &[u8],
        flags: u16,
        ciaddr: Ipv4Addr,
        yiaddr: Ipv4Addr,
        giaddr: Ipv4Addr,
        mac: &[u8; 6],
        include_lease_time: bool,
    ) -> Vec<u8> {
        let mut out = vec![0u8; 240];
        out[0] = 2; // BOOTREPLY
        out[1] = 1; // Ethernet
        out[2] = 6; // MAC length
        out[3] = 0; // hops
        out[4..8].copy_from_slice(xid);
        out[10..12].copy_from_slice(&flags.to_be_bytes());
        out[12..16].copy_from_slice(&ciaddr.octets());
        out[16..20].copy_from_slice(&yiaddr.octets());
        out[20..24].copy_from_slice(&self.plan.gateway_ip.octets());
        out[24..28].copy_from_slice(&giaddr.octets());
        out[28..34].copy_from_slice(mac);
        let sname = b"WeigeVerge";
        out[44..44 + sname.len()].copy_from_slice(sname);
        out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        // Option 53: DHCP Message Type
        out.extend_from_slice(&[53, 1, msg_type]);
        // Option 54: Server Identifier
        out.push(54);
        out.push(4);
        out.extend_from_slice(&self.plan.gateway_ip.octets());

        if include_lease_time {
            let lease = self.plan.lease_secs;
            let t1 = lease / 2;
            let t2 = (lease as u64 * 7 / 8) as u32;
            out.push(51);
            out.push(4);
            out.extend_from_slice(&lease.to_be_bytes());
            out.push(58);
            out.push(4);
            out.extend_from_slice(&t1.to_be_bytes());
            out.push(59);
            out.push(4);
            out.extend_from_slice(&t2.to_be_bytes());
        }

        // Option 1: Subnet Mask
        out.push(1);
        out.push(4);
        out.extend_from_slice(&self.plan.subnet_mask.octets());
        // Option 3: Router (Default Gateway)
        out.push(3);
        out.push(4);
        out.extend_from_slice(&self.plan.gateway_ip.octets());
        // Option 6: DNS Servers
        if !self.plan.dns_servers.is_empty() {
            out.push(6);
            out.push((self.plan.dns_servers.len() * 4) as u8);
            for dns in &self.plan.dns_servers {
                out.extend_from_slice(&dns.octets());
            }
        }
        // Option 28: Broadcast Address
        out.push(28);
        out.push(4);
        out.extend_from_slice(&self.plan.broadcast_ip.octets());
        // Option 255: End
        out.push(255);

        // 填充至 300 字节（兼容游戏主机/嵌入式设备的严格 BOOTP 最小帧长校验）
        if out.len() < 300 {
            out.resize(300, 0);
        }
        out
    }

    fn build_nak(&self, xid: &[u8], flags: u16, giaddr: Ipv4Addr, mac: &[u8; 6]) -> Vec<u8> {
        let mut out = vec![0u8; 240];
        out[0] = 2;
        out[1] = 1;
        out[2] = 6;
        out[4..8].copy_from_slice(xid);
        out[10..12].copy_from_slice(&(flags | 0x8000).to_be_bytes());
        out[20..24].copy_from_slice(&self.plan.gateway_ip.octets());
        out[24..28].copy_from_slice(&giaddr.octets());
        out[28..34].copy_from_slice(mac);
        out[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        out.extend_from_slice(&[53, 1, DHCP_MSG_NAK]);
        out.push(54);
        out.push(4);
        out.extend_from_slice(&self.plan.gateway_ip.octets());
        out.push(255);
        if out.len() < 300 {
            out.resize(300, 0);
        }
        out
    }
}

// ============================================================================
// 备份快照读写
// ============================================================================

fn backup_path(data_dir: &Path) -> PathBuf {
    data_dir.join(ROUTER_BACKUP_FILE)
}

pub fn load_backup(data_dir: &Path) -> Option<RouterAdapterBackup> {
    let text = std::fs::read_to_string(backup_path(data_dir)).ok()?;
    serde_json::from_str(&text).ok()
}

#[cfg(target_os = "windows")]
fn save_backup(data_dir: &Path, bk: &RouterAdapterBackup) -> Result<(), String> {
    let json = serde_json::to_string_pretty(bk).map_err(|e| e.to_string())?;
    profile::atomic_write(&backup_path(data_dir), &json)
        .map_err(|e| format!("保存网卡备份快照失败: {}", e))
}

#[cfg(target_os = "windows")]
fn clear_backup(data_dir: &Path) {
    let _ = std::fs::remove_file(backup_path(data_dir));
}

// ============================================================================
// Windows 平台网卡枚举、静态 IP、IPv4 转发、防火墙与还原实现
// ============================================================================

/// PowerShell 单引号字面量安全转义：
/// 同时转义 ASCII `'` 与 PowerShell 视为单引号定界符的全部 Unicode 弯引号变体，并剔除控制字符/换行
#[cfg(target_os = "windows")]
fn ps_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch.is_control() {
            continue;
        }
        match ch {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{FF07}' => {
                out.push_str("''");
            }
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn run_powershell(script: &str) -> Result<String, String> {
    let full = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [System.Text.Encoding]::UTF8; {}",
        script
    );
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 PowerShell 失败: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let msg = if !stderr.is_empty() { stderr } else { stdout };
        return Err(msg);
    }
    Ok(stdout)
}

#[cfg(target_os = "windows")]
fn run_netsh(args: &[&str]) -> Result<String, String> {
    let output = Command::new("netsh")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("执行 netsh 失败: {}", e))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        let detail = if !stderr.is_empty() { stderr } else { stdout };
        return Err(detail);
    }
    Ok(stdout)
}

#[cfg(target_os = "windows")]
pub fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>, String> {
    let script = r#"
$wanRoute = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.InterfaceAlias -notmatch '^(Weige|Clash|Mihomo|Meta|Wintun)' } |
    Sort-Object { $_.RouteMetric + $_.InterfaceMetric } |
    Select-Object -First 1
$wanIdx = if ($wanRoute) { [int]$wanRoute.InterfaceIndex } else { -1 }

$ipMap = @{}
foreach ($ip in (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    $idx = [int]$ip.InterfaceIndex
    if (-not $ipMap.ContainsKey($idx)) { $ipMap[$idx] = @() }
    $ipMap[$idx] += @{ ip = $ip.IPAddress; prefix = [int]$ip.PrefixLength }
}

$ifMap = @{}
foreach ($iface in (Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
    $ifMap[[int]$iface.InterfaceIndex] = @{
        dhcp = ($iface.Dhcp -eq 'Enabled')
        fwd  = ($iface.Forwarding -eq 'Enabled')
    }
}

$list = @()
foreach ($a in (Get-NetAdapter -ErrorAction SilentlyContinue)) {
    $name = [string]$a.Name
    $desc = [string]$a.InterfaceDescription
    if ($name -eq 'Weige' -or $desc -match 'Meta Tunnel|Wintun|Clash|Loopback') { continue }
    $idx = [int]$a.InterfaceIndex
    $ips = @()
    $prefs = @()
    if ($ipMap.ContainsKey($idx)) {
        foreach ($entry in $ipMap[$idx]) {
            $ips += $entry.ip
            $prefs += $entry.prefix
        }
    }
    $meta = $ifMap[$idx]
    $isVirtual = ($desc -match 'VMware|Virtual|Hyper-V|Bluetooth|TAP-Windows|ZeroTier|Tailscale|Npcap|Kernel Debug') -or ($name -match 'VMnet|蓝牙|vEthernet')
    $list += [PSCustomObject]@{
        name = $name
        description = $desc
        interface_index = $idx
        status = [string]$a.Status
        mac = [string]$a.MacAddress
        link_speed = [string]$a.LinkSpeed
        ipv4_addresses = $ips
        prefix_lengths = $prefs
        dhcp_enabled = if ($meta) { [bool]$meta.dhcp } else { $true }
        forwarding_enabled = if ($meta) { [bool]$meta.fwd } else { $false }
        is_wan_default = ($idx -eq $wanIdx)
        is_virtual = [bool]$isVirtual
    }
}
if ($list.Count -eq 0) { '[]' } else { ConvertTo-Json -InputObject @($list) -Depth 4 -Compress }
"#;

    let raw = run_powershell(script).map_err(|e| format!("读取本机网卡列表失败: {}", e))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let mut adapters: Vec<NetworkAdapterInfo> = serde_json::from_str(trimmed)
        .map_err(|e| format!("解析网卡信息失败: {}", e))?;

    // 排序优先级：非 WAN 物理网卡（优先有线/USB 网卡） -> 非 WAN 虚拟网卡 -> WAN 默认出口网卡
    adapters.sort_by_key(|a| {
        let tier = if !a.is_wan_default && !a.is_virtual {
            0
        } else if !a.is_wan_default && a.is_virtual {
            1
        } else {
            2
        };
        let up_rank = if a.status.eq_ignore_ascii_case("Up") { 0 } else { 1 };
        (tier, up_rank, a.name.clone())
    });
    Ok(adapters)
}

#[cfg(not(target_os = "windows"))]
pub fn list_network_adapters() -> Result<Vec<NetworkAdapterInfo>, String> {
    Ok(Vec::new())
}

#[cfg(target_os = "windows")]
fn snapshot_adapter_state(
    adapter: &NetworkAdapterInfo,
    wan_idx: Option<u32>,
) -> RouterAdapterBackup {
    let idx = adapter.interface_index;
    let query = format!(
        r#"
$if = Get-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue
$ips = @(Get-NetIPAddress -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -notlike '169.254.*' }} | ForEach-Object {{ @($_.IPAddress, [int]$_.PrefixLength) }})
$gws = @(Get-NetRoute -InterfaceIndex {idx} -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object {{ $_.NextHop }})
$dns = @((Get-DnsClientServerAddress -InterfaceIndex {idx} -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
$netCat = (Get-NetConnectionProfile -InterfaceIndex {idx} -ErrorAction SilentlyContinue | Select-Object -First 1).NetworkCategory.ToString()
$wanFwd = $null
{wan_snip}
[PSCustomObject]@{{
    was_dhcp = if ($if) {{ $if.Dhcp -eq 'Enabled' }} else {{ $true }}
    original_forwarding = if ($if) {{ $if.Forwarding -eq 'Enabled' }} else {{ $false }}
    original_ips = $ips
    original_gateways = $gws
    original_dns = $dns
    wan_original_forwarding = $wanFwd
    original_network_category = $netCat
}} | ConvertTo-Json -Depth 4 -Compress
"#,
        idx = idx,
        wan_snip = match wan_idx {
            Some(w) => format!(
                "$wif = Get-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -ErrorAction SilentlyContinue; if ($wif) {{ $wanFwd = ($wif.Forwarding -eq 'Enabled') }}",
                w
            ),
            None => String::new(),
        }
    );

    #[derive(Deserialize)]
    struct RawSnap {
        was_dhcp: bool,
        original_forwarding: bool,
        #[serde(default)]
        original_ips: Vec<(String, u8)>,
        #[serde(default)]
        original_gateways: Vec<String>,
        #[serde(default)]
        original_dns: Vec<String>,
        wan_original_forwarding: Option<bool>,
        #[serde(default)]
        original_network_category: Option<String>,
    }

    if let Ok(out) = run_powershell(&query) {
        if let Ok(snap) = serde_json::from_str::<RawSnap>(&out) {
            return RouterAdapterBackup {
                interface_name: adapter.name.clone(),
                interface_index: adapter.interface_index,
                was_dhcp: snap.was_dhcp,
                original_ips: snap.original_ips,
                original_gateways: snap.original_gateways,
                original_dns: snap.original_dns,
                original_forwarding: snap.original_forwarding,
                wan_interface_index: wan_idx,
                wan_original_forwarding: snap.wan_original_forwarding,
                original_network_category: snap
                    .original_network_category
                    .map(|s| s.trim().to_string())
                    .filter(|s| matches!(s.as_str(), "Public" | "Private")),
                created_nat_name: None,
                saved_at: profile::now_unix(),
            };
        }
    }

    RouterAdapterBackup {
        interface_name: adapter.name.clone(),
        interface_index: adapter.interface_index,
        was_dhcp: adapter.dhcp_enabled,
        original_ips: adapter
            .ipv4_addresses
            .iter()
            .zip(adapter.prefix_lengths.iter())
            .filter(|(ip, _)| !ip.starts_with("169.254."))
            .map(|(ip, p)| (ip.clone(), *p))
            .collect(),
        original_gateways: Vec::new(),
        original_dns: Vec::new(),
        original_forwarding: adapter.forwarding_enabled,
        wan_interface_index: wan_idx,
        wan_original_forwarding: None,
        original_network_category: None,
        created_nat_name: None,
        saved_at: profile::now_unix(),
    }
}

#[cfg(target_os = "windows")]
fn apply_windows_router_config(
    data_dir: &Path,
    adapter: &NetworkAdapterInfo,
    wan_idx: Option<u32>,
    plan: &ValidatedRouterPlan,
    mixed_port: u16,
    http_port: u16,
    socks_port: u16,
) -> Result<(), String> {
    // 1. 首次接管该网卡时保存原始配置快照，避免重复覆盖原快照
    let mut backup = match load_backup(data_dir) {
        Some(existing) if existing.interface_name.eq_ignore_ascii_case(&adapter.name) => existing,
        _ => {
            let snap = snapshot_adapter_state(adapter, wan_idx);
            save_backup(data_dir, &snap)?;
            snap
        }
    };

    let alias_arg = format!("name={}", adapter.name);
    let ip_arg = format!("address={}", plan.gateway_ip);
    let mask_arg = format!("mask={}", plan.subnet_mask);

    // 2. 设置 LAN 网卡静态 IPv4（不设默认网关，防止抢占本机上网路由）
    if let Err(netsh_err) = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "address",
        &alias_arg,
        "source=static",
        &ip_arg,
        &mask_arg,
        "gateway=none",
    ]) {
        // 回退使用 PowerShell NetTCPIP 配置
        let ps_ip = format!(
            r#"
$idx = {idx}
Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Disabled -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceIndex $idx -IPAddress '{ip}' -PrefixLength {prefix} -AddressFamily IPv4 -ErrorAction Stop | Out-Null
"#,
            idx = adapter.interface_index,
            ip = plan.gateway_ip,
            prefix = plan.prefix_len
        );
        run_powershell(&ps_ip).map_err(|ps_err| {
            format!(
                "配置网卡「{}」静态 IP ({}/{}) 失败：{} / {}",
                adapter.name, plan.gateway_ip, plan.prefix_len, netsh_err, ps_err
            )
        })?;
    }

    // 3. 启用 LAN 网卡（及 Weige TUN）IPv4 转发（若失败立即自动回滚步骤 2 的网卡 IP）
    let fwd_script = format!(
        r#"
Set-NetIPInterface -InterfaceIndex {idx} -AddressFamily IPv4 -Forwarding Enabled -ErrorAction Stop
Get-NetIPInterface -InterfaceAlias 'Weige' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue
"#,
        idx = adapter.interface_index
    );
    if let Err(e) = run_powershell(&fwd_script) {
        let _ = restore_windows_adapter(data_dir);
        return Err(format!("启用网卡「{}」IPv4 路由转发失败（已自动回滚网卡原配置）: {}", adapter.name, e));
    }

    // 4. 若用户选择了系统 NAT 模式，则尝试开启 WAN 转发并创建 Windows NetNat（失败时自动回滚网卡原配置）
    if plan.forward_mode == "nat" {
        let nat_script = format!(
            r#"
{wan_fwd}
Remove-NetNat -Name '{nat}' -Confirm:$false -ErrorAction SilentlyContinue
New-NetNat -Name '{nat}' -InternalIPInterfaceAddressPrefix '{cidr}' -ErrorAction Stop | Out-Null
"#,
            wan_fwd = match wan_idx {
                Some(w) => format!(
                    "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -Forwarding Enabled -ErrorAction SilentlyContinue",
                    w
                ),
                None => String::new(),
            },
            nat = ROUTER_NAT_NAME,
            cidr = plan.network_cidr
        );
        if let Err(nat_err) = run_powershell(&nat_script) {
            let _ = restore_windows_adapter(data_dir);
            return Err(format!(
                "创建 Windows 系统 NAT 共享失败，已自动还原网卡原配置（{}）。常见原因：系统已运行 WSL2/Docker/Hyper-V 占用了唯一的 WinNAT 实例。建议将转发模式切换为「透明代理软路由 (TUN)」（不依赖 WinNAT，零冲突且全流量透明分流）。",
                nat_err
            ));
        }
        backup.created_nat_name = Some(ROUTER_NAT_NAME.to_string());
        let _ = save_backup(data_dir, &backup);
    } else {
        // TUN 模式清理之前可能创建的 NetNat，防止与 Wintun 冲突
        let _ = run_powershell(&format!(
            "Remove-NetNat -Name '{}' -Confirm:$false -ErrorAction SilentlyContinue",
            ROUTER_NAT_NAME
        ));
        if backup.created_nat_name.is_some() {
            backup.created_nat_name = None;
            let _ = save_backup(data_dir, &backup);
        }
    }

    // 5. 先将专用于 LAN 的该网口归类为 Private，再严格按网卡 + 子网放行入站规则，彻底禁止 -Profile Any
    let mut proxy_ports: Vec<u16> = vec![mixed_port, http_port, socks_port];
    proxy_ports.sort_unstable();
    proxy_ports.dedup();
    let ports_csv = proxy_ports
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let safe_alias = ps_escape(&adapter.name);

    let profile_cmd = if adapter.is_wan_default {
        String::new()
    } else {
        format!(
            "Set-NetConnectionProfile -InterfaceIndex {} -NetworkCategory Private -ErrorAction Stop | Out-Null",
            adapter.interface_index
        )
    };

    let fw_script = format!(
        r#"
{profile_cmd}
Get-NetFirewallRule -DisplayName '{prefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName '{prefix}DHCP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 67 -InterfaceAlias '{iface}' -Profile Private,Domain | Out-Null
New-NetFirewallRule -DisplayName '{prefix}DNS-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 53 -InterfaceAlias '{iface}' -RemoteAddress '{cidr}' -Profile Private,Domain | Out-Null
New-NetFirewallRule -DisplayName '{prefix}DNS-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 53 -InterfaceAlias '{iface}' -RemoteAddress '{cidr}' -Profile Private,Domain | Out-Null
New-NetFirewallRule -DisplayName '{prefix}Proxy-TCP' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {ports} -InterfaceAlias '{iface}' -RemoteAddress '{cidr}' -Profile Private,Domain | Out-Null
New-NetFirewallRule -DisplayName '{prefix}Proxy-UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort {ports} -InterfaceAlias '{iface}' -RemoteAddress '{cidr}' -Profile Private,Domain | Out-Null
New-NetFirewallRule -DisplayName '{prefix}ICMP' -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -InterfaceAlias '{iface}' -RemoteAddress '{cidr}' -Profile Private,Domain | Out-Null
"#,
        profile_cmd = profile_cmd,
        prefix = ROUTER_FW_PREFIX,
        iface = safe_alias,
        cidr = plan.network_cidr,
        ports = ports_csv
    );
    if let Err(e) = run_powershell(&fw_script) {
        let _ = restore_windows_adapter(data_dir);
        return Err(format!("配置 Windows 防火墙放行规则失败（已自动回滚网卡设置）: {}", e));
    }

    Ok(())
}

#[cfg(target_os = "windows")]
pub fn ensure_tun_forwarding_windows() {
    let _ = run_powershell(
        "Get-NetIPInterface -InterfaceAlias 'Weige' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue",
    );
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_tun_forwarding_windows() {}

#[cfg(target_os = "windows")]
fn ensure_interface_forwarding_by_alias(alias: &str) {
    let script = format!(
        "Get-NetIPInterface -InterfaceAlias '{}' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Set-NetIPInterface -Forwarding Enabled -ErrorAction SilentlyContinue",
        ps_escape(alias)
    );
    let _ = run_powershell(&script);
}

#[cfg(target_os = "windows")]
pub fn restore_windows_adapter(data_dir: &Path) -> Result<String, String> {
    // 总是先清理防火墙规则与 NetNat
    let cleanup_script = format!(
        r#"
Get-NetFirewallRule -DisplayName '{prefix}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Remove-NetNat -Name '{nat}' -Confirm:$false -ErrorAction SilentlyContinue
"#,
        prefix = ROUTER_FW_PREFIX,
        nat = ROUTER_NAT_NAME
    );
    let _ = run_powershell(&cleanup_script);

    let Some(bk) = load_backup(data_dir) else {
        return Ok("已清理路由器防火墙与 NAT 规则（无待还原的网卡快照）".to_string());
    };

    let fwd_val = if bk.original_forwarding {
        "Enabled"
    } else {
        "Disabled"
    };
    let mut errors = Vec::new();

    // 严格校验备份中的 DNS IP，杜绝 router_backup.json 被篡改注入 PowerShell
    let valid_dns_ips: Vec<Ipv4Addr> = bk
        .original_dns
        .iter()
        .filter_map(|d| d.trim().parse::<Ipv4Addr>().ok())
        .collect();
    let valid_orig_ips: Vec<(Ipv4Addr, u8)> = bk
        .original_ips
        .iter()
        .filter_map(|(ip, pref)| {
            ip.trim()
                .parse::<Ipv4Addr>()
                .ok()
                .map(|parsed| (parsed, (*pref).clamp(8, 30)))
        })
        .collect();
    let valid_orig_gw: Option<Ipv4Addr> = bk
        .original_gateways
        .iter()
        .find_map(|g| g.trim().parse::<Ipv4Addr>().ok());

    if bk.was_dhcp {
        let alias_arg = format!("name={}", bk.interface_name);
        if let Err(e) = run_netsh(&["interface", "ipv4", "set", "address", &alias_arg, "source=dhcp"]) {
            let ps_dhcp = format!(
                r#"
$idx = {idx}
Get-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -Dhcp Enabled -ErrorAction SilentlyContinue
"#,
                idx = bk.interface_index
            );
            if let Err(pe) = run_powershell(&ps_dhcp) {
                errors.push(format!("恢复 DHCP 失败: {} / {}", e, pe));
            }
        }
        let _ = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &alias_arg,
            "source=dhcp",
        ]);
    } else if let Some((orig_ip, orig_pref)) = valid_orig_ips.first() {
        let orig_mask = prefix_to_mask(*orig_pref);
        let alias_arg = format!("name={}", bk.interface_name);
        let ip_arg = format!("address={}", orig_ip);
        let mask_arg = format!("mask={}", orig_mask);
        let res = if let Some(gw) = valid_orig_gw {
            let gw_arg = format!("gateway={}", gw);
            run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &alias_arg,
                "source=static",
                &ip_arg,
                &mask_arg,
                &gw_arg,
            ])
        } else {
            run_netsh(&[
                "interface",
                "ipv4",
                "set",
                "address",
                &alias_arg,
                "source=static",
                &ip_arg,
                &mask_arg,
                "gateway=none",
            ])
        };
        if let Err(e) = res {
            errors.push(format!("恢复原静态 IP ({}) 失败: {}", orig_ip, e));
        }
        // 恢复可能存在的多余静态从属 IP
        for (sec_ip, sec_pref) in valid_orig_ips.iter().skip(1) {
            let sec_mask = prefix_to_mask(*sec_pref);
            let sec_ip_arg = format!("address={}", sec_ip);
            let sec_mask_arg = format!("mask={}", sec_mask);
            let _ = run_netsh(&[
                "interface",
                "ipv4",
                "add",
                "address",
                &alias_arg,
                &sec_ip_arg,
                &sec_mask_arg,
            ]);
        }
        if !valid_dns_ips.is_empty() {
            let dns_joined = valid_dns_ips
                .iter()
                .map(|d| format!("'{}'", d))
                .collect::<Vec<_>>()
                .join(",");
            let _ = run_powershell(&format!(
                "Set-DnsClientServerAddress -InterfaceIndex {} -ServerAddresses @({}) -ErrorAction SilentlyContinue",
                bk.interface_index, dns_joined
            ));
        }
    }

    let restore_fwd = format!(
        "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -Forwarding {} -ErrorAction SilentlyContinue",
        bk.interface_index, fwd_val
    );
    let _ = run_powershell(&restore_fwd);

    if let (Some(wan_idx), Some(wan_orig)) = (bk.wan_interface_index, bk.wan_original_forwarding) {
        let w_val = if wan_orig { "Enabled" } else { "Disabled" };
        let _ = run_powershell(&format!(
            "Set-NetIPInterface -InterfaceIndex {} -AddressFamily IPv4 -Forwarding {} -ErrorAction SilentlyContinue",
            wan_idx, w_val
        ));
    }

    if let Some(ref cat) = bk.original_network_category {
        if matches!(cat.as_str(), "Public" | "Private") {
            let _ = run_powershell(&format!(
                "Set-NetConnectionProfile -InterfaceIndex {} -NetworkCategory {} -ErrorAction SilentlyContinue",
                bk.interface_index, cat
            ));
        }
    }

    if errors.is_empty() {
        clear_backup(data_dir);
        Ok(format!("已将网卡「{}」完整还原为启动前配置", bk.interface_name))
    } else {
        Err(errors.join("；"))
    }
}

#[cfg(not(target_os = "windows"))]
pub fn restore_windows_adapter(_data_dir: &Path) -> Result<String, String> {
    Ok("当前平台无需还原 Windows 网卡".to_string())
}

// ============================================================================
// 单元测试：子网掩码校验、IP 池检查、RFC 2131 DHCPv4 全流程
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn make_client_dhcp_pkt(
        msg_type: u8,
        xid: [u8; 4],
        mac: [u8; 6],
        ciaddr: Ipv4Addr,
        requested_ip: Option<Ipv4Addr>,
        server_id: Option<Ipv4Addr>,
        hostname: Option<&str>,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = 1; // BOOTREQUEST
        pkt[1] = 1;
        pkt[2] = 6;
        pkt[4..8].copy_from_slice(&xid);
        pkt[12..16].copy_from_slice(&ciaddr.octets());
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        pkt.extend_from_slice(&[53, 1, msg_type]);
        if let Some(ip) = requested_ip {
            pkt.push(50);
            pkt.push(4);
            pkt.extend_from_slice(&ip.octets());
        }
        if let Some(sid) = server_id {
            pkt.push(54);
            pkt.push(4);
            pkt.extend_from_slice(&sid.octets());
        }
        if let Some(hn) = hostname {
            pkt.push(12);
            pkt.push(hn.len() as u8);
            pkt.extend_from_slice(hn.as_bytes());
        }
        pkt.push(255);
        pkt
    }

    fn extract_option(pkt: &[u8], target: u8) -> Option<Vec<u8>> {
        let mut i = 240;
        while i < pkt.len() {
            let code = pkt[i];
            if code == 255 {
                break;
            }
            if code == 0 {
                i += 1;
                continue;
            }
            let len = pkt[i + 1] as usize;
            if code == target {
                return Some(pkt[i + 2..i + 2 + len].to_vec());
            }
            i += 2 + len;
        }
        None
    }

    #[test]
    fn test_subnet_validation_and_overlap() {
        assert_eq!(parse_subnet_mask("255.255.255.0").unwrap(), (Ipv4Addr::new(255, 255, 255, 0), 24));
        assert_eq!(parse_subnet_mask("/22").unwrap(), (Ipv4Addr::new(255, 255, 252, 0), 22));
        assert!(parse_subnet_mask("255.0.255.0").is_err());
        assert!(parse_subnet_mask("255.255.255.254").is_err());

        assert!(subnets_overlap(
            Ipv4Addr::new(192, 167, 32, 9),
            22,
            Ipv4Addr::new(192, 167, 35, 1),
            24
        ));
        assert!(!subnets_overlap(
            Ipv4Addr::new(192, 167, 32, 9),
            22,
            Ipv4Addr::new(192, 168, 50, 1),
            24
        ));

        let mut cfg = RouterConfig {
            enabled: true,
            interface_name: "以太网 3".to_string(),
            gateway_ip: "192.168.50.1".to_string(),
            subnet_mask: "255.255.255.0".to_string(),
            dhcp_start: "192.168.50.100".to_string(),
            dhcp_end: "192.168.50.200".to_string(),
            ..Default::default()
        };
        let plan = validate_router_config(&cfg).expect("valid plan");
        assert_eq!(plan.prefix_len, 24);
        assert_eq!(plan.network_cidr, "192.168.50.0/24");
        assert_eq!(plan.broadcast_ip, Ipv4Addr::new(192, 168, 50, 255));
        assert_eq!(plan.pool_capacity, 101);
        assert_eq!(plan.dns_servers, vec![Ipv4Addr::new(192, 168, 50, 1)]);

        // 跨子网分配范围应被拒绝
        cfg.dhcp_end = "192.168.51.200".to_string();
        assert!(validate_router_config(&cfg).is_err());

        // Fake-IP 网段冲突应被拒绝
        cfg.gateway_ip = "198.18.1.1".to_string();
        cfg.dhcp_start = "198.18.1.10".to_string();
        cfg.dhcp_end = "198.18.1.50".to_string();
        assert!(validate_router_config(&cfg).is_err());

        // 非 RFC1918 公网网关应被拒绝
        cfg.gateway_ip = "8.8.8.1".to_string();
        cfg.dhcp_start = "8.8.8.10".to_string();
        cfg.dhcp_end = "8.8.8.50".to_string();
        assert!(validate_router_config(&cfg).is_err());

        // 草稿保存接口名留空时同样必须拒绝公网网关，选合法私网才放行
        cfg.interface_name = String::new();
        assert!(validate_router_draft(&cfg).is_err());
        cfg.gateway_ip = "192.168.50.1".to_string();
        cfg.dhcp_start = "192.168.50.100".to_string();
        cfg.dhcp_end = "192.168.50.200".to_string();
        assert!(validate_router_draft(&cfg).is_ok());
    }

    #[test]
    fn test_dhcp_dora_static_and_nak_flow() {
        let cfg = RouterConfig {
            enabled: true,
            interface_name: "以太网 3".to_string(),
            gateway_ip: "192.168.50.1".to_string(),
            subnet_mask: "255.255.255.0".to_string(),
            dhcp_start: "192.168.50.100".to_string(),
            dhcp_end: "192.168.50.105".to_string(),
            lease_secs: 3600,
            static_leases: vec![RouterStaticLease {
                mac: "AA-BB-CC-DD-EE-FF".to_string(),
                ip: "192.168.50.10".to_string(),
                note: "PS5-Pro".to_string(),
            }],
            ..Default::default()
        };
        let plan = validate_router_config(&cfg).unwrap();
        let mut engine = DhcpEngine::new(plan);

        let mac1 = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let xid1 = [0x12, 0x34, 0x56, 0x78];

        // 1. DISCOVER -> OFFER 192.168.50.100
        let disc = make_client_dhcp_pkt(DHCP_MSG_DISCOVER, xid1, mac1, Ipv4Addr::UNSPECIFIED, None, None, Some("iPhone16"));
        let (offer, dest) = engine.handle_packet(&disc, 1000).expect("offer expected");
        assert_eq!(dest, SocketAddrV4::new(Ipv4Addr::BROADCAST, 68));
        assert!(offer.len() >= 300);
        assert_eq!(extract_option(&offer, 53), Some(vec![DHCP_MSG_OFFER]));
        assert_eq!(Ipv4Addr::new(offer[16], offer[17], offer[18], offer[19]), Ipv4Addr::new(192, 168, 50, 100));
        assert_eq!(extract_option(&offer, 1), Some(vec![255, 255, 255, 0]));
        assert_eq!(extract_option(&offer, 3), Some(vec![192, 168, 50, 1]));
        assert_eq!(extract_option(&offer, 6), Some(vec![192, 168, 50, 1]));

        // 2. REQUEST -> ACK 192.168.50.100 + 记录租约与主机名
        let req = make_client_dhcp_pkt(
            DHCP_MSG_REQUEST,
            xid1,
            mac1,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 168, 50, 100)),
            Some(Ipv4Addr::new(192, 168, 50, 1)),
            Some("iPhone16"),
        );
        let (ack, _) = engine.handle_packet(&req, 1001).expect("ack expected");
        assert_eq!(extract_option(&ack, 53), Some(vec![DHCP_MSG_ACK]));
        let leases = engine.list_active_leases(1002);
        assert_eq!(leases.len(), 1);
        assert_eq!(leases[0].ip, "192.168.50.100");
        assert_eq!(leases[0].hostname, "iPhone16");

        // 3. 静态绑定 MAC -> 分配固定 IP 192.168.50.10
        let mac_ps5 = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let disc_ps5 = make_client_dhcp_pkt(DHCP_MSG_DISCOVER, [1, 2, 3, 4], mac_ps5, Ipv4Addr::UNSPECIFIED, None, None, None);
        let (offer_ps5, _) = engine.handle_packet(&disc_ps5, 1005).expect("static offer");
        assert_eq!(Ipv4Addr::new(offer_ps5[16], offer_ps5[17], offer_ps5[18], offer_ps5[19]), Ipv4Addr::new(192, 168, 50, 10));

        // 4. 客户端从旧网段迁入并 REQUEST 192.168.1.88 -> 返回 DHCPNAK
        let mac2 = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01];
        let bad_req = make_client_dhcp_pkt(
            DHCP_MSG_REQUEST,
            [9, 9, 9, 9],
            mac2,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 168, 1, 88)),
            None,
            None,
        );
        let (nak, _) = engine.handle_packet(&bad_req, 1010).expect("nak expected");
        assert_eq!(extract_option(&nak, 53), Some(vec![DHCP_MSG_NAK]));

        // 5. 未曾分配过的陌生客户端伪造 DECLINE 不应污染地址池
        let spoof_mac = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        let spoof_dec = make_client_dhcp_pkt(
            DHCP_MSG_DECLINE,
            [3, 3, 3, 3],
            spoof_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(192, 168, 50, 101)),
            Some(Ipv4Addr::new(192, 168, 50, 1)),
            None,
        );
        let _ = engine.handle_packet(&spoof_dec, 1015);
        assert!(!engine.declined_ips.contains_key(&Ipv4Addr::new(192, 168, 50, 101)));

        // 6. 伪造 RELEASE（错误 ciaddr 或未分配 IP）不得踢掉已有租约
        let spoof_rel = make_client_dhcp_pkt(DHCP_MSG_RELEASE, [6, 6, 6, 6], mac1, Ipv4Addr::new(192, 168, 50, 222), None, Some(Ipv4Addr::new(192, 168, 50, 1)), None);
        assert!(engine.handle_packet(&spoof_rel, 1018).is_none());
        assert_eq!(engine.list_active_leases(1019).len(), 1);

        // 7. 匹配 ciaddr 的合法 RELEASE 立即释放租约
        let rel = make_client_dhcp_pkt(DHCP_MSG_RELEASE, [7, 7, 7, 7], mac1, Ipv4Addr::new(192, 168, 50, 100), None, Some(Ipv4Addr::new(192, 168, 50, 1)), None);
        assert!(engine.handle_packet(&rel, 1020).is_none());
        assert!(engine.list_active_leases(1021).is_empty());
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_ps_escape_unicode_quotes_and_controls() {
        let escaped = ps_escape("Ethernet'1\u{2018}\u{2019}\r\n$(calc)");
        assert_eq!(escaped, "Ethernet''1''''$(calc)");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_list_windows_network_adapters_readonly() {
        let adapters = list_network_adapters().expect("should enumerate Windows network adapters");
        assert!(!adapters.is_empty(), "expected at least one non-TUN network adapter");
        assert!(
            !adapters.iter().any(|a| a.name.eq_ignore_ascii_case("Weige")),
            "Weige Meta Tunnel must be excluded from LAN candidates"
        );
    }
}
