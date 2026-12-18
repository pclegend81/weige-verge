export interface RouterStaticLease {
  mac: string;
  ip: string;
  note: string;
}

export interface RouterConfig {
  enabled: boolean;
  interface_name: string;
  forward_mode: "tun" | "nat" | string;
  gateway_ip: string;
  subnet_mask: string;
  dhcp_enabled: boolean;
  dhcp_start: string;
  dhcp_end: string;
  lease_secs: number;
  dns_primary: string;
  dns_secondary: string;
  auto_allow_lan: boolean;
  static_leases: RouterStaticLease[];
}

export interface NetworkAdapterInfo {
  name: string;
  description: string;
  interface_index: number;
  status: string;
  mac: string;
  link_speed: string;
  ipv4_addresses: string[];
  prefix_lengths: number[];
  dhcp_enabled: boolean;
  forwarding_enabled: boolean;
  is_wan_default: boolean;
  is_virtual: boolean;
}

export interface DhcpLeaseInfo {
  mac: string;
  ip: string;
  hostname: string;
  leased_at: number;
  expires_at: number;
  is_static: boolean;
}

export interface RouterStatus {
  supported: boolean;
  active: boolean;
  dhcp_state: "stopped" | "waiting_link" | "running" | "error" | string;
  dhcp_detail: string;
  interface_name: string;
  forward_mode: string;
  gateway_ip: string;
  subnet_mask: string;
  prefix_len: number;
  network_cidr: string;
  broadcast_ip: string;
  pool_start: string;
  pool_end: string;
  pool_capacity: number;
  dns_servers: string[];
  lan_proxy_endpoint: string | null;
  leases: DhcpLeaseInfo[];
  has_pending_backup: boolean;
  backup_summary: string | null;
  last_error: string | null;
}

export interface AppConfig {
  language: "zh" | "en";
  theme: "system" | "light" | "dark";
  mixed_port: number;
  socks_port: number;
  http_port: number;
  external_controller: string;
  secret: string;
  allow_lan: boolean;
  ipv6: boolean;
  mode: "rule" | "global" | "direct";
  log_level: "info" | "warning" | "error" | "debug" | "silent";
  system_proxy: boolean;
  tun_mode: boolean;
  tun_stack: string;
  auto_launch: boolean;
  current_profile_id: string | null;
  merged_profile_ids: string[];
  auto_restore_env: boolean;
  check_browser_lang: string;
  custom_check_urls: string[];
  ai_route_enabled: boolean;
  ai_node: string | null;
  ui_simple_mode: boolean;
  overseas_proxy_dns: boolean;
  ad_block_enabled?: boolean;
  auto_match_node_region: boolean;
  router?: RouterConfig;
  share_node?: ShareNodeConfig;
  lightweight_mode?: boolean;
  webdav?: WebDavConfig;
  global_override?: GlobalOverrideConfig;
}

export interface WebDavConfig {
  url: string;
  username: string;
  password: string;
}

export interface GlobalOverrideConfig {
  dns_override_enabled: boolean;
  enhanced_mode: "fake-ip" | "redir-host";
  fake_ip_range: string;
  custom_hosts: string[];
  merge_yaml_enabled: boolean;
}

export interface WebDavBackupEntry {
  name: string;
  size: number;
  modified: string;
}

export interface UwpAppInfo {
  sid: string;
  name: string;
  display_name: string;
  exempted: boolean;
}

export interface ProxyProviderInfo {
  name: string;
  type: string;
  vehicleType: string;
  proxies?: ProxyInfo[];
  updatedAt?: string;
  subscriptionInfo?: {
    Upload?: number;
    Download?: number;
    Total?: number;
    Expire?: number;
  };
}

export interface RuleProviderInfo {
  name: string;
  type: string;
  vehicleType: string;
  behavior: string;
  ruleCount: number;
  updatedAt?: string;
}

export interface ShareNodeConfig {
  enabled: boolean;
  port: number;
  password: string;
  public_host: string;
  direct_only: boolean;
  node_name: string;
  ts_enabled?: boolean;
  ts_auth_key?: string;
  ts_hostname?: string;
  ts_control_url?: string;
}

export interface ShareNodeLink {
  label: string;
  host: string;
  port: number;
  uri: string;
}

export interface ShareNodeInfo {
  supported: boolean;
  is_admin: boolean;
  active: boolean;
  local_ips: ShareNodeLink[];
  effective_password: string;
  firewall_note: string | null;
  ts_running: boolean;
  ts_ready: boolean;
  ts_ipv4: string | null;
  ts_hostname: string | null;
  ts_auth_url: string | null;
  ts_error: string | null;
  ts_client_uri: string | null;
  ts_client_yaml: string | null;
}

export interface ProfileExtra {
  upload: number;
  download: number;
  total: number;
  expire: number;
}

export interface ProfileItem {
  id: string;
  name: string;
  profile_type: "remote" | "local";
  url: string | null;
  file: string;
  updated: number;
  update_interval: number | null;
  extra: ProfileExtra | null;
  user_agent?: string | null;
  timeout_secs?: number | null;
  use_proxy?: boolean;
  allow_invalid_cert?: boolean;
  allow_insecure_nodes?: boolean;
  allow_local_url?: boolean;
}

export interface ProxyChainItem {
  id: string;
  name: string;
  entry_proxy: string;
  exit_proxy: string;
  created_at: number;
}

export interface CustomRuleItem {
  id: string;
  rule_type: string;
  payload: string;
  policy: string;
  no_resolve: boolean;
  enabled: boolean;
  created_at: number;
}

export interface QxImportReport {
  total_lines: number;
  converted_count: number;
  added_count: number;
  duplicate_count: number;
  skipped_count: number;
  remote_urls: string[];
  warnings: string[];
  preview_rules: string[];
}

export interface EndpointCheckResult {
  name: string;
  url: string;
  reachable: boolean;
  status_code: number | null;
  latency_ms: number;
  content_bytes?: number | null;
  detail: string;
}

export interface ContentTestResult {
  url: string;
  success: boolean;
  bytes_downloaded: number;
  duration_ms: number;
  speed_kbps: number;
  detail: string;
}

export interface StrictCheckItem {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface EnvironmentSnapshot {
  platform: string;
  core_running: boolean;
  tun_active: boolean;
  system_proxy: boolean;
  ipv6_enabled_adapters: number | null;
  current_region: string | null;
  current_timezone: string | null;
  has_pending_restore: boolean;
  journal_summary: string | null;
}

export interface RegionSyncResult {
  adjusted: boolean;
  country_code: string | null;
  region_label: string | null;
  geo_id: number | null;
  timezone: string | null;
  message: string;
}

export interface SelectProxyResponse {
  ok: boolean;
  resolved_node?: string | null;
  region_sync?: RegionSyncResult | null;
}

export interface DiagnosticsReport {
  used_proxy: boolean;
  exit_ip: string | null;
  exit_country_code: string | null;
  exit_country: string | null;
  exit_city: string | null;
  exit_timezone: string | null;
  exit_consistent: boolean;
  exit_sources: string[];
  checks: EndpointCheckResult[];
  content_test?: ContentTestResult | null;
  strict_checks: StrictCheckItem[];
  env: EnvironmentSnapshot;
  checked_at: number;
}

export interface RuntimeStatus {
  core_running: boolean;
  app_version?: string;
  core_version: string;
  system_proxy: boolean;
  tun_mode: boolean;
  vpn_active: boolean;
  platform: string;
  external_controller: string;
  config_dir: string;
  last_error: string | null;
  is_admin: boolean;
  tun_effective: boolean;
  private_dns_active?: boolean;
  private_dns_server?: string | null;
}

export interface TunPreflight {
  platform: string;
  is_admin: boolean;
  tun_effective: boolean;
  conflicts: string[];
}

export interface AiNodeCandidate {
  name: string;
  region: string | null;
  eligible: boolean;
  is_chain: boolean;
}

export interface CoreLogLine {
  timestamp: string;
  level: string;
  message: string;
}

export interface TroubleshootIssue {
  id: string;
  severity: "error" | "warn" | "info" | string;
  title: string;
  cause: string;
  suggestion: string;
  evidence: string[];
  action_id?: string | null;
  action_label?: string | null;
}

export interface TroubleshootReport {
  overall_level: "ok" | "warn" | "error" | string;
  summary: string;
  issues: TroubleshootIssue[];
  analyzed_log_lines: number;
  generated_at: number;
}

export interface AppStatePayload {
  config: AppConfig;
  profiles: ProfileItem[];
  chains: ProxyChainItem[];
  custom_rules: CustomRuleItem[];
  status: RuntimeStatus;
}

export interface ProxyInfo {
  name: string;
  type: string;
  now?: string;
  all?: string[];
  history?: Array<{ time: string; delay: number }>;
  udp?: boolean;
}

export interface RuleInfo {
  type: string;
  payload: string;
  proxy: string;
}

export interface ConnectionMetadata {
  network: string;
  type: string;
  sourceIP: string;
  destinationIP: string;
  sourcePort: string;
  destinationPort: string;
  host: string;
  dnsMode?: string;
  processPath?: string;
}

export interface ConnectionInfo {
  id: string;
  metadata: ConnectionMetadata;
  upload: number;
  download: number;
  start: string;
  chains: string[];
  rule: string;
  rulePayload: string;
}

export interface ConnectionsResponse {
  downloadTotal: number;
  uploadTotal: number;
  connections: ConnectionInfo[];
  memory?: number;
}

export type NavTab =
  | "home"
  | "proxies"
  | "profiles"
  | "router"
  | "share"
  | "diagnostics"
  | "connections"
  | "rules"
  | "logs"
  | "settings";
