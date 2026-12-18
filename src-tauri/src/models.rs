use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub language: String,
    pub theme: String,
    pub mixed_port: u16,
    pub socks_port: u16,
    pub http_port: u16,
    pub external_controller: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub secret: String,
    pub allow_lan: bool,
    pub ipv6: bool,
    pub mode: String,
    pub log_level: String,
    pub system_proxy: bool,
    pub tun_mode: bool,
    pub tun_stack: String,
    pub auto_launch: bool,
    pub current_profile_id: Option<String>,
    pub merged_profile_ids: Vec<String>,
    pub auto_restore_env: bool,
    pub check_browser_lang: String,
    pub custom_check_urls: Vec<String>,
    /// AI 服务（Claude / Antigravity / Gemini / ChatGPT）智能分流到「Weige AI 专线」
    pub ai_route_enabled: bool,
    /// 用户为 AI 专线指定的首选节点（为空时按地区优先级自动选择）
    pub ai_node: Option<String>,
    /// 界面是否使用简单模式
    pub ui_simple_mode: bool,
    /// 节点域名是否启用防污染加密 DNS（优先可达 DoH/DoT，并在 1.1.1.1:853 直连可达时并发竞速）
    pub overseas_proxy_dns: bool,
    /// DNS / 域名级基础去广告与追踪 SDK 拦截（Android 默认开启，支持内置防误杀白名单）
    #[serde(default = "default_ad_block_enabled")]
    pub ad_block_enabled: bool,
    /// DNS 加固迁移标记（用于将老版本配置一次性默认升级为开启加密 GeoDNS 防护）
    #[serde(default)]
    pub dns_hardened_v1: bool,
    /// 选择对应节点后是否自动调整 Windows 国家/地区与时区
    pub auto_match_node_region: bool,
    /// Windows PC 端局域网软路由 / DHCP 服务器配置
    pub router: RouterConfig,
    /// 将本机共享为加密 Shadowsocks 国内出口节点（供异地或同网段设备连接，支持向日葵等国内业务直连）
    #[serde(default)]
    pub share_node: ShareNodeConfig,
    /// 轻量模式：关闭主窗口时释放 WebView 渲染内存仅保留托盘与内核，再次打开时自动重建窗口
    #[serde(default)]
    pub lightweight_mode: bool,
    /// WebDAV 云备份同步配置
    #[serde(default)]
    pub webdav: WebDavConfig,
    /// 全局覆写配置（DNS / Fake-IP / 自定义 Hosts / 全局 Merge YAML）
    #[serde(default)]
    pub global_override: GlobalOverrideConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct WebDavConfig {
    pub url: String,
    pub username: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GlobalOverrideConfig {
    pub dns_override_enabled: bool,
    /// "fake-ip" | "redir-host"
    pub enhanced_mode: String,
    pub fake_ip_range: String,
    pub custom_hosts: Vec<String>,
    pub merge_yaml_enabled: bool,
}

impl Default for GlobalOverrideConfig {
    fn default() -> Self {
        Self {
            dns_override_enabled: false,
            enhanced_mode: "fake-ip".to_string(),
            fake_ip_range: "198.18.0.1/16".to_string(),
            custom_hosts: Vec::new(),
            merge_yaml_enabled: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebDavBackupEntry {
    pub name: String,
    pub size: u64,
    pub modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UwpAppInfo {
    pub sid: String,
    pub name: String,
    pub display_name: String,
    pub exempted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ShareNodeConfig {
    pub enabled: bool,
    pub port: u16,
    pub password: String,
    pub public_host: String,
    pub direct_only: bool,
    pub node_name: String,
    /// 内置 Tailscale (tsnet) 纯用户态穿透，无需安装独立客户端、不冲突 Android 单 VPN
    pub ts_enabled: bool,
    pub ts_auth_key: String,
    pub ts_hostname: String,
    pub ts_control_url: String,
}

impl Default for ShareNodeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 17899,
            password: String::new(),
            public_host: String::new(),
            direct_only: true,
            node_name: "CN 家里国内节点".to_string(),
            ts_enabled: false,
            ts_auth_key: String::new(),
            ts_hostname: "weige-home".to_string(),
            ts_control_url: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareNodeLink {
    pub label: String,
    pub host: String,
    pub port: u16,
    pub uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareNodeInfo {
    pub supported: bool,
    pub is_admin: bool,
    pub active: bool,
    pub local_ips: Vec<ShareNodeLink>,
    pub effective_password: String,
    pub firewall_note: Option<String>,
    pub ts_running: bool,
    pub ts_ready: bool,
    pub ts_ipv4: Option<String>,
    pub ts_hostname: Option<String>,
    pub ts_auth_url: Option<String>,
    pub ts_error: Option<String>,
    pub ts_client_uri: Option<String>,
    pub ts_client_yaml: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(default)]
pub struct RouterStaticLease {
    pub mac: String,
    pub ip: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RouterConfig {
    pub enabled: bool,
    /// 作为路由器 LAN 口的 Windows 网卡名称（InterfaceAlias）
    pub interface_name: String,
    /// 转发模式："tun"（透明代理软路由，推荐） | "nat"（Windows WinNAT 共享）
    pub forward_mode: String,
    /// 路由器 LAN 网关 IP（配置到该网卡的静态 IPv4）
    pub gateway_ip: String,
    /// 子网掩码（例如 255.255.255.0）
    pub subnet_mask: String,
    /// 是否启用内置 DHCPv4 服务器自动分配 IP
    pub dhcp_enabled: bool,
    /// DHCP 分配范围起始 IP
    pub dhcp_start: String,
    /// DHCP 分配范围结束 IP
    pub dhcp_end: String,
    /// DHCP 租期（秒），默认 86400（24 小时）
    pub lease_secs: u32,
    /// 下发给设备的主 DNS（留空则默认网关 IP，即 Weige Core DNS）
    pub dns_primary: String,
    /// 下发给设备的备用 DNS（可选）
    pub dns_secondary: String,
    /// 开启路由器时同步开启局域网代理端口（allow-lan）
    pub auto_allow_lan: bool,
    /// MAC -> 固定 IP 静态绑定
    pub static_leases: Vec<RouterStaticLease>,
}

impl Default for RouterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface_name: String::new(),
            forward_mode: "tun".to_string(),
            gateway_ip: "192.168.50.1".to_string(),
            subnet_mask: "255.255.255.0".to_string(),
            dhcp_enabled: true,
            dhcp_start: "192.168.50.100".to_string(),
            dhcp_end: "192.168.50.200".to_string(),
            lease_secs: 86400,
            dns_primary: String::new(),
            dns_secondary: String::new(),
            auto_allow_lan: true,
            static_leases: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkAdapterInfo {
    pub name: String,
    pub description: String,
    pub interface_index: u32,
    pub status: String,
    pub mac: String,
    pub link_speed: String,
    pub ipv4_addresses: Vec<String>,
    pub prefix_lengths: Vec<u8>,
    pub dhcp_enabled: bool,
    pub forwarding_enabled: bool,
    /// 是否为当前 PC 上网默认出口网卡（WAN）
    pub is_wan_default: bool,
    /// 是否为虚拟/隧道网卡（如 VMware / Hyper-V / 蓝牙）
    pub is_virtual: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DhcpLeaseInfo {
    pub mac: String,
    pub ip: String,
    pub hostname: String,
    pub leased_at: i64,
    pub expires_at: i64,
    pub is_static: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterStatus {
    pub supported: bool,
    pub active: bool,
    /// "stopped" | "waiting_link" | "running" | "error"
    pub dhcp_state: String,
    pub dhcp_detail: String,
    pub interface_name: String,
    pub forward_mode: String,
    pub gateway_ip: String,
    pub subnet_mask: String,
    pub prefix_len: u8,
    pub network_cidr: String,
    pub broadcast_ip: String,
    pub pool_start: String,
    pub pool_end: String,
    pub pool_capacity: u32,
    pub dns_servers: Vec<String>,
    pub lan_proxy_endpoint: Option<String>,
    pub leases: Vec<DhcpLeaseInfo>,
    pub has_pending_backup: bool,
    pub backup_summary: Option<String>,
    pub last_error: Option<String>,
}

fn default_ad_block_enabled() -> bool {
    cfg!(target_os = "android")
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            language: "zh".to_string(),
            theme: "system".to_string(),
            mixed_port: 7897,
            socks_port: 7898,
            http_port: 7899,
            external_controller: "127.0.0.1:9097".to_string(),
            secret: String::new(),
            allow_lan: false,
            ipv6: false,
            mode: "rule".to_string(),
            log_level: "info".to_string(),
            system_proxy: false,
            tun_mode: false,
            // Windows 默认使用 mixed 栈，Android 使用 gvisor（均内置 with_gvisor）
            tun_stack: if cfg!(target_os = "android") {
                "gvisor".to_string()
            } else {
                "mixed".to_string()
            },
            auto_launch: false,
            current_profile_id: None,
            merged_profile_ids: Vec::new(),
            auto_restore_env: true,
            check_browser_lang: "en-US".to_string(),
            custom_check_urls: Vec::new(),
            ai_route_enabled: true,
            ai_node: None,
            ui_simple_mode: true,
            overseas_proxy_dns: true,
            ad_block_enabled: default_ad_block_enabled(),
            dns_hardened_v1: true,
            auto_match_node_region: true,
            router: RouterConfig::default(),
            share_node: ShareNodeConfig::default(),
            lightweight_mode: false,
            webdav: WebDavConfig::default(),
            global_override: GlobalOverrideConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProfileExtra {
    pub upload: u64,
    pub download: u64,
    pub total: u64,
    pub expire: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProfileItem {
    pub id: String,
    pub name: String,
    pub profile_type: String, // "remote" | "local"
    pub url: Option<String>,
    pub file: String,
    pub updated: i64,
    pub update_interval: Option<u64>,
    pub extra: Option<ProfileExtra>,
    pub user_agent: Option<String>,
    pub timeout_secs: Option<u64>,
    pub use_proxy: bool,
    pub allow_invalid_cert: bool,
    #[serde(default)]
    pub allow_insecure_nodes: bool,
    #[serde(default)]
    pub allow_local_url: bool,
}

impl Default for ProfileItem {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            profile_type: "local".to_string(),
            url: None,
            file: String::new(),
            updated: 0,
            update_interval: None,
            extra: None,
            user_agent: None,
            timeout_secs: None,
            use_proxy: false,
            allow_invalid_cert: false,
            allow_insecure_nodes: false,
            allow_local_url: false,
        }
    }
}

pub const APP_VERSION: &str = "2026121801";

fn default_app_version() -> String {
    APP_VERSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub core_running: bool,
    #[serde(default = "default_app_version")]
    pub app_version: String,
    pub core_version: String,
    pub system_proxy: bool,
    pub tun_mode: bool,
    pub vpn_active: bool,
    pub platform: String,
    pub external_controller: String,
    pub config_dir: String,
    pub last_error: Option<String>,
    /// 当前进程是否拥有管理员权限（Windows 虚拟网卡必需；其他平台恒为 true）
    pub is_admin: bool,
    /// 虚拟网卡是否真正生效（开启了 TUN 且具备权限 / Android VPN 已建立）
    pub tun_effective: bool,
    /// Android 系统是否开启了私人 DNS（DoT 853 可能绕过代理 DNS）
    #[serde(default)]
    pub private_dns_active: bool,
    #[serde(default)]
    pub private_dns_server: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunPreflight {
    pub platform: String,
    pub is_admin: bool,
    pub tun_effective: bool,
    /// 正在运行、可能抢占虚拟网卡/端口的其他代理客户端进程
    pub conflicts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiNodeCandidate {
    pub name: String,
    pub region: Option<String>,
    /// 出口地区是否被 Claude / Gemini 等 AI 服务支持（香港、内地、澳门、俄罗斯不支持）
    pub eligible: bool,
    pub is_chain: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreLogLine {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyChainItem {
    pub id: String,
    pub name: String,
    pub entry_proxy: String,
    pub exit_proxy: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomRuleItem {
    pub id: String,
    pub rule_type: String,
    pub payload: String,
    pub policy: String,
    pub no_resolve: bool,
    pub enabled: bool,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QxImportReport {
    pub total_lines: usize,
    pub converted_count: usize,
    pub added_count: usize,
    pub duplicate_count: usize,
    pub skipped_count: usize,
    pub remote_urls: Vec<String>,
    pub warnings: Vec<String>,
    pub preview_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointCheckResult {
    pub name: String,
    pub url: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: u64,
    #[serde(default)]
    pub content_bytes: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentTestResult {
    pub url: String,
    pub success: bool,
    pub bytes_downloaded: u64,
    pub duration_ms: u64,
    pub speed_kbps: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrictCheckItem {
    pub id: String,
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub platform: String,
    pub core_running: bool,
    pub tun_active: bool,
    pub system_proxy: bool,
    pub ipv6_enabled_adapters: Option<usize>,
    pub current_region: Option<String>,
    pub current_timezone: Option<String>,
    pub has_pending_restore: bool,
    pub journal_summary: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RegionSyncResult {
    pub adjusted: bool,
    pub country_code: Option<String>,
    pub region_label: Option<String>,
    pub geo_id: Option<u32>,
    pub timezone: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub used_proxy: bool,
    pub exit_ip: Option<String>,
    pub exit_country_code: Option<String>,
    pub exit_country: Option<String>,
    pub exit_city: Option<String>,
    pub exit_timezone: Option<String>,
    pub exit_consistent: bool,
    pub exit_sources: Vec<String>,
    pub checks: Vec<EndpointCheckResult>,
    #[serde(default)]
    pub content_test: Option<ContentTestResult>,
    pub strict_checks: Vec<StrictCheckItem>,
    pub env: EnvironmentSnapshot,
    pub checked_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TroubleshootIssue {
    pub id: String,
    /// "error" | "warn" | "info"
    pub severity: String,
    pub title: String,
    pub cause: String,
    pub suggestion: String,
    pub evidence: Vec<String>,
    pub action_id: Option<String>,
    pub action_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TroubleshootReport {
    /// "ok" | "warn" | "error"
    pub overall_level: String,
    pub summary: String,
    pub issues: Vec<TroubleshootIssue>,
    pub analyzed_log_lines: usize,
    pub generated_at: i64,
}

pub fn sanitize_brand_text(input: &str) -> String {
    input
        .replace("Clash Verge", "Weige Verge")
        .replace("clash-verge", "weige-verge")
        .replace("Clash.Meta", "Weige Core")
        .replace("Clash", "Weige")
        .replace("clash", "weige")
        .replace("CLASH", "WEIGE")
}
