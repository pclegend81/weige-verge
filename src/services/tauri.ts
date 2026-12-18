import { invoke } from "@tauri-apps/api/core";
import { APP_VERSION } from "../version";
import type {
  AiNodeCandidate,
  AppConfig,
  AppStatePayload,
  ConnectionsResponse,
  CoreLogLine,
  CustomRuleItem,
  DiagnosticsReport,
  EnvironmentSnapshot,
  NetworkAdapterInfo,
  ProfileItem,
  ProxyChainItem,
  ProxyInfo,
  ProxyProviderInfo,
  QxImportReport,
  RegionSyncResult,
  RouterConfig,
  RouterStatus,
  RuleInfo,
  RuleProviderInfo,
  RuntimeStatus,
  SelectProxyResponse,
  ShareNodeInfo,
  TroubleshootReport,
  TunPreflight,
  UwpAppInfo,
  WebDavBackupEntry,
  WebDavConfig,
} from "../types/weige";

const hasTauriRuntime = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

const isDevMock = (): boolean => import.meta.env.DEV && !hasTauriRuntime();

const isPreviewAndroidMode = (): boolean => {
  if (typeof window === "undefined") return false;
  try {
    return new URLSearchParams(window.location.search).get("preview") === "android";
  } catch {
    return false;
  }
};

let previewConfig: AppConfig = {
  language: "zh",
  theme: "light",
  mixed_port: 7897,
  socks_port: 7898,
  http_port: 7899,
  external_controller: "127.0.0.1:9097",
  secret: "",
  allow_lan: false,
  ipv6: false,
  mode: "rule",
  log_level: "info",
  system_proxy: true,
  tun_mode: false,
  tun_stack: "system",
  auto_launch: false,
  current_profile_id: "remote_demo",
  merged_profile_ids: [],
  auto_restore_env: true,
  check_browser_lang: "en-US",
  custom_check_urls: ["https://api.anthropic.com/v1/messages"],
  ai_route_enabled: true,
  ai_node: null,
  ui_simple_mode: true,
  overseas_proxy_dns: false,
  ad_block_enabled: false,
  auto_match_node_region: true,
  router: {
    enabled: false,
    interface_name: "",
    forward_mode: "tun",
    gateway_ip: "192.168.50.1",
    subnet_mask: "255.255.255.0",
    dhcp_enabled: true,
    dhcp_start: "192.168.50.100",
    dhcp_end: "192.168.50.200",
    lease_secs: 86400,
    dns_primary: "",
    dns_secondary: "",
    auto_allow_lan: true,
    static_leases: [],
  },
  lightweight_mode: false,
  webdav: {
    url: "",
    username: "",
    password: "",
  },
  global_override: {
    dns_override_enabled: false,
    enhanced_mode: "fake-ip",
    fake_ip_range: "198.18.0.1/16",
    custom_hosts: [],
    merge_yaml_enabled: false,
  },
};

const previewProfiles: ProfileItem[] = [
  {
    id: "remote_demo",
    name: "Weige 全球高速订阅",
    profile_type: "remote",
    url: "https://example.com/sub/weige-demo.yaml",
    file: "remote_demo.yaml",
    updated: Math.floor(Date.now() / 1000) - 1800,
    update_interval: 86400,
    extra: {
      upload: 12 * 1024 ** 3,
      download: 48 * 1024 ** 3,
      total: 200 * 1024 ** 3,
      expire: Math.floor(Date.now() / 1000) + 45 * 86400,
    },
  },
  {
    id: "local_demo",
    name: "Weige 备用机场",
    profile_type: "remote",
    url: "https://example.com/sub/backup.yaml",
    file: "backup.yaml",
    updated: Math.floor(Date.now() / 1000) - 86400,
    update_interval: null,
    extra: null,
  },
];

let previewChains: ProxyChainItem[] = [
  {
    id: "chain_demo",
    name: "美国住宅双跳链",
    entry_proxy: "香港 IEPL-01",
    exit_proxy: "美国 住宅出口-02",
    created_at: Math.floor(Date.now() / 1000),
  },
];

let previewCustomRules: CustomRuleItem[] = [
  {
    id: "cr_demo_1",
    rule_type: "DOMAIN-SUFFIX",
    payload: "claude.ai",
    policy: "美国住宅双跳链",
    no_resolve: false,
    enabled: true,
    created_at: Math.floor(Date.now() / 1000),
  },
];

export const isPreviewMockMode = (): boolean => isDevMock();

let previewCoreRunning = false;

const buildPreviewStatus = (): RuntimeStatus => {
  const android = isPreviewAndroidMode();
  return {
    core_running: previewCoreRunning,
    app_version: APP_VERSION,
    core_version: android ? `Weige Core v${APP_VERSION} (Android)` : `Weige Core v${APP_VERSION} (Mihomo 1.19.35)`,
    system_proxy: android ? false : previewConfig.system_proxy,
    tun_mode: previewConfig.tun_mode,
    vpn_active: android ? previewCoreRunning && previewConfig.tun_mode : false,
    platform: android ? "android" : "windows",
    external_controller: previewConfig.external_controller,
    config_dir: android
      ? "/data/user/0/io.github.weige.verge/files"
      : "C:\\Users\\Demo\\AppData\\Roaming\\io.github.weige.verge",
    last_error: null,
    is_admin: true,
    tun_effective: previewCoreRunning && previewConfig.tun_mode,
  };
};

export async function getAppState(): Promise<AppStatePayload> {
  if (isDevMock()) {
    if (isPreviewAndroidMode() && previewConfig.tun_stack === "system") {
      previewConfig.tun_stack = "gvisor";
      previewConfig.tun_mode = true;
    }
    return {
      config: { ...previewConfig },
      profiles: [...previewProfiles],
      chains: [...previewChains],
      custom_rules: [...previewCustomRules],
      status: buildPreviewStatus(),
    };
  }
  return invoke<AppStatePayload>("get_app_state");
}

export async function getRuntimeStatus(): Promise<RuntimeStatus> {
  if (isDevMock()) {
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("get_runtime_status");
}

export async function updateAppConfig(config: AppConfig): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewConfig = { ...config };
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("update_app_config", { config });
}

export async function getShareNodeInfo(): Promise<ShareNodeInfo> {
  if (isDevMock()) {
    return {
      supported: !isPreviewAndroidMode(),
      is_admin: true,
      active: !!previewConfig.share_node?.enabled,
      local_ips: [
        {
          label: "局域网 (WLAN)",
          host: "192.168.1.50",
          port: previewConfig.share_node?.port ?? 17899,
          uri: "ss://demo#CN",
        },
      ],
      effective_password: previewConfig.share_node?.password || "demo-secret-123456",
      firewall_note: null,
      ts_running: !!previewConfig.share_node?.ts_enabled,
      ts_ready: !!previewConfig.share_node?.ts_enabled,
      ts_ipv4: previewConfig.share_node?.ts_enabled ? "100.88.12.34" : null,
      ts_hostname: previewConfig.share_node?.ts_hostname || "weige-home",
      ts_auth_url: null,
      ts_error: null,
      ts_client_uri: previewConfig.share_node?.ts_enabled ? "weige-ts://demo" : null,
      ts_client_yaml: null,
    };
  }
  return invoke<ShareNodeInfo>("get_share_node_info");
}

export async function regenerateShareNodePassword(): Promise<AppStatePayload> {
  if (isDevMock()) {
    return getAppState();
  }
  return invoke<AppStatePayload>("regenerate_share_node_password");
}

export async function setAutoLaunch(enable: boolean): Promise<boolean> {
  if (isDevMock()) {
    previewConfig.auto_launch = enable;
    return enable;
  }
  return invoke<boolean>("set_auto_launch", { enable });
}

export async function isBatteryOptimizationIgnored(): Promise<boolean> {
  if (isDevMock()) return true;
  return invoke<boolean>("is_battery_optimization_ignored");
}

export async function requestIgnoreBatteryOptimization(): Promise<boolean> {
  if (isDevMock()) return true;
  return invoke<boolean>("request_ignore_battery_optimization");
}

export async function toggleSystemProxy(enable: boolean): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewConfig.system_proxy = enable;
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("toggle_system_proxy", { enable });
}

export async function toggleTunMode(enable: boolean): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewConfig.tun_mode = enable;
    previewCoreRunning = true;
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("toggle_tun_mode", { enable });
}

export async function getTunPreflight(force = false): Promise<TunPreflight> {
  if (isDevMock()) {
    return {
      platform: isPreviewAndroidMode() ? "android" : "windows",
      is_admin: true,
      tun_effective: previewCoreRunning && previewConfig.tun_mode,
      conflicts: [],
    };
  }
  return invoke<TunPreflight>("get_tun_preflight", { force });
}

export async function restartAsAdmin(params?: {
  autoTun?: boolean;
}): Promise<void> {
  if (isDevMock()) return;
  return invoke<void>("restart_as_admin", {
    autoTun: params?.autoTun ?? null,
  });
}

export async function listAiNodeCandidates(): Promise<AiNodeCandidate[]> {
  if (isDevMock()) {
    return [
      { name: "美国 住宅出口-02", region: "US", eligible: true, is_chain: false },
      { name: "日本 东京-01", region: "JP", eligible: true, is_chain: false },
      { name: "新加坡-01", region: "SG", eligible: true, is_chain: false },
      { name: "香港 IEPL-01", region: "HK", eligible: false, is_chain: false },
    ];
  }
  return invoke<AiNodeCandidate[]>("list_ai_node_candidates");
}

export async function setAiRouting(
  enabled: boolean,
  aiNode?: string | null
): Promise<AppStatePayload> {
  if (isDevMock()) {
    previewConfig.ai_route_enabled = enabled;
    previewConfig.ai_node = aiNode ?? null;
    return getAppState();
  }
  return invoke<AppStatePayload>("set_ai_routing", {
    enabled,
    aiNode: aiNode ?? null,
  });
}

export async function startCore(): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewCoreRunning = true;
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("start_core");
}

export async function stopCore(): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewCoreRunning = false;
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("stop_core");
}

export async function restartCore(): Promise<RuntimeStatus> {
  if (isDevMock()) {
    previewCoreRunning = true;
    return buildPreviewStatus();
  }
  return invoke<RuntimeStatus>("restart_core");
}

export async function getCoreLogs(): Promise<CoreLogLine[]> {
  if (isDevMock()) {
    return [
      {
        timestamp: "13:20:01",
        level: "info",
        message: "Weige Core 已启动，混合端口 7897，控制接口 127.0.0.1:9097",
      },
      {
        timestamp: "13:20:03",
        level: "info",
        message: "RESTful API listening at: 127.0.0.1:9097",
      },
    ];
  }
  return invoke<CoreLogLine[]>("get_core_logs");
}

export async function clearCoreLogs(): Promise<void> {
  if (isDevMock()) return;
  return invoke<void>("clear_core_logs");
}

export async function importProfileUrl(
  url: string,
  name?: string,
  opts?: {
    userAgent?: string | null;
    timeoutSecs?: number | null;
    useProxy?: boolean;
    allowInvalidCert?: boolean;
    allowInsecureNodes?: boolean;
    allowLocalUrl?: boolean;
  }
): Promise<ProfileItem[]> {
  if (isDevMock()) return [...previewProfiles];
  return invoke<ProfileItem[]>("import_profile_url", {
    url,
    name: name || null,
    userAgent: opts?.userAgent ?? null,
    timeoutSecs: opts?.timeoutSecs ?? null,
    useProxy: opts?.useProxy ?? null,
    allowInvalidCert: opts?.allowInvalidCert ?? null,
    allowInsecureNodes: opts?.allowInsecureNodes ?? null,
    allowLocalUrl: opts?.allowLocalUrl ?? null,
  });
}

export async function updateProfileMeta(params: {
  id: string;
  name: string;
  url?: string | null;
  userAgent?: string | null;
  timeoutSecs?: number | null;
  useProxy: boolean;
  allowInvalidCert: boolean;
  allowInsecureNodes?: boolean;
  updateInterval?: number | null;
}): Promise<ProfileItem[]> {
  if (isDevMock()) return [...previewProfiles];
  return invoke<ProfileItem[]>("update_profile_meta", {
    id: params.id,
    name: params.name,
    url: params.url ?? null,
    userAgent: params.userAgent ?? null,
    timeoutSecs: params.timeoutSecs ?? null,
    useProxy: params.useProxy,
    allowInvalidCert: params.allowInvalidCert,
    allowInsecureNodes: params.allowInsecureNodes ?? null,
    updateInterval: params.updateInterval ?? null,
  });
}

export async function importProfileLocal(
  name: string,
  content: string,
  allowInsecureNodes = false
): Promise<ProfileItem[]> {
  if (isDevMock()) return [...previewProfiles];
  return invoke<ProfileItem[]>("import_profile_local", {
    name,
    content,
    allowInsecureNodes,
  });
}

export async function updateProfile(id: string): Promise<ProfileItem[]> {
  if (isDevMock()) return [...previewProfiles];
  return invoke<ProfileItem[]>("update_profile", { id });
}

export async function selectProfile(id: string): Promise<AppStatePayload> {
  if (isDevMock()) {
    previewConfig.current_profile_id = id;
    previewConfig.merged_profile_ids = [];
    return getAppState();
  }
  return invoke<AppStatePayload>("select_profile", { id });
}

export async function setMergedProfiles(
  profileIds: string[]
): Promise<AppStatePayload> {
  if (isDevMock()) {
    previewConfig.merged_profile_ids = profileIds.length >= 2 ? [...profileIds] : [];
    previewConfig.current_profile_id = profileIds[0] || previewConfig.current_profile_id;
    return getAppState();
  }
  return invoke<AppStatePayload>("set_merged_profiles", { profileIds });
}

export async function deleteProfile(id: string): Promise<AppStatePayload> {
  if (isDevMock()) return getAppState();
  return invoke<AppStatePayload>("delete_profile", { id });
}

export async function readProfileContent(id: string): Promise<string> {
  if (isDevMock()) return "# Weige Verge 预览配置\nmixed-port: 7897\nmode: rule\n";
  return invoke<string>("read_profile_content", { id });
}

export async function saveProfileContent(
  id: string,
  content: string
): Promise<RuntimeStatus> {
  if (isDevMock()) return buildPreviewStatus();
  return invoke<RuntimeStatus>("save_profile_content", { id, content });
}

export async function importQxRules(params: {
  profileId?: string | null;
  rawText: string;
  remoteUrl?: string | null;
  policyOverride?: string | null;
  includeRemote: boolean;
}): Promise<QxImportReport> {
  if (isDevMock()) {
    return {
      total_lines: 12,
      converted_count: 10,
      added_count: 10,
      duplicate_count: 0,
      skipped_count: 2,
      remote_urls: [],
      warnings: [],
      preview_rules: ["DOMAIN-SUFFIX,claude.ai,Weige 节点选择"],
    };
  }
  return invoke<QxImportReport>("import_qx_rules", {
    profileId: params.profileId ?? null,
    rawText: params.rawText,
    remoteUrl: params.remoteUrl ?? null,
    policyOverride: params.policyOverride ?? null,
    includeRemote: params.includeRemote,
  });
}

export async function listActiveProfileNodes(): Promise<string[]> {
  if (isDevMock()) {
    return ["香港 IEPL-01", "日本 东京-01", "新加坡-01", "美国 住宅出口-02"];
  }
  return invoke<string[]>("list_active_profile_nodes");
}

export async function listAvailablePolicies(): Promise<string[]> {
  if (isDevMock()) {
    return [
      "Weige 节点选择",
      "DIRECT",
      "REJECT",
      "Weige 自动测速",
      "美国住宅双跳链",
      "香港 IEPL-01",
      "日本 东京-01",
      "美国 住宅出口-02",
    ];
  }
  return invoke<string[]>("list_available_policies");
}

export async function listCustomRules(): Promise<CustomRuleItem[]> {
  if (isDevMock()) return [...previewCustomRules];
  return invoke<CustomRuleItem[]>("list_custom_rules");
}

export async function addCustomRule(params: {
  ruleType: string;
  payload: string;
  policy: string;
  noResolve: boolean;
}): Promise<CustomRuleItem[]> {
  if (isDevMock()) {
    previewCustomRules = [
      {
        id: `cr_${Date.now()}`,
        rule_type: params.ruleType,
        payload: params.payload,
        policy: params.policy,
        no_resolve: params.noResolve,
        enabled: true,
        created_at: Math.floor(Date.now() / 1000),
      },
      ...previewCustomRules,
    ];
    return [...previewCustomRules];
  }
  return invoke<CustomRuleItem[]>("add_custom_rule", {
    ruleType: params.ruleType,
    payload: params.payload,
    policy: params.policy,
    noResolve: params.noResolve,
  });
}

export async function updateCustomRule(params: {
  id: string;
  ruleType: string;
  payload: string;
  policy: string;
  noResolve: boolean;
}): Promise<CustomRuleItem[]> {
  if (isDevMock()) {
    previewCustomRules = previewCustomRules.map((r) =>
      r.id === params.id
        ? {
            ...r,
            rule_type: params.ruleType,
            payload: params.payload,
            policy: params.policy,
            no_resolve: params.noResolve,
          }
        : r
    );
    return [...previewCustomRules];
  }
  return invoke<CustomRuleItem[]>("update_custom_rule", {
    id: params.id,
    ruleType: params.ruleType,
    payload: params.payload,
    policy: params.policy,
    noResolve: params.noResolve,
  });
}

export async function toggleCustomRule(
  id: string,
  enabled: boolean
): Promise<CustomRuleItem[]> {
  if (isDevMock()) {
    previewCustomRules = previewCustomRules.map((r) =>
      r.id === id ? { ...r, enabled } : r
    );
    return [...previewCustomRules];
  }
  return invoke<CustomRuleItem[]>("toggle_custom_rule", { id, enabled });
}

export async function deleteCustomRule(id: string): Promise<CustomRuleItem[]> {
  if (isDevMock()) {
    previewCustomRules = previewCustomRules.filter((r) => r.id !== id);
    return [...previewCustomRules];
  }
  return invoke<CustomRuleItem[]>("delete_custom_rule", { id });
}

export async function moveCustomRule(
  id: string,
  direction: "up" | "down"
): Promise<CustomRuleItem[]> {
  if (isDevMock()) return [...previewCustomRules];
  return invoke<CustomRuleItem[]>("move_custom_rule", { id, direction });
}

export async function listChains(): Promise<ProxyChainItem[]> {
  if (isDevMock()) return [...previewChains];
  return invoke<ProxyChainItem[]>("list_chains");
}

export async function createChain(
  name: string,
  entryProxy: string,
  exitProxy: string
): Promise<ProxyChainItem[]> {
  if (isDevMock()) {
    previewChains.push({
      id: `chain_${Date.now()}`,
      name,
      entry_proxy: entryProxy,
      exit_proxy: exitProxy,
      created_at: Math.floor(Date.now() / 1000),
    });
    return [...previewChains];
  }
  return invoke<ProxyChainItem[]>("create_chain", {
    name,
    entryProxy,
    exitProxy,
  });
}

export async function deleteChain(id: string): Promise<ProxyChainItem[]> {
  if (isDevMock()) {
    previewChains = previewChains.filter((c) => c.id !== id);
    return [...previewChains];
  }
  return invoke<ProxyChainItem[]>("delete_chain", { id });
}

export async function runNetworkDiagnostics(): Promise<DiagnosticsReport> {
  if (isDevMock()) {
    return {
      used_proxy: true,
      exit_ip: "104.28.xxx.xx",
      exit_country_code: "US",
      exit_country: "United States",
      exit_city: "Los Angeles",
      exit_timezone: "America/Los_Angeles",
      exit_consistent: true,
      exit_sources: [
        "ipify: 104.28.xxx.xx",
        "ipwho.is: 104.28.xxx.xx",
        "Cloudflare: 104.28.xxx.xx",
      ],
      checks: [
        {
          name: "Anthropic API",
          url: "https://api.anthropic.com/v1/messages",
          reachable: true,
          status_code: 401,
          latency_ms: 142,
          content_bytes: 112,
          detail: "HTTPS/TLS 握手正常，状态码 401",
        },
        {
          name: "Claude 登录页",
          url: "https://claude.ai/login",
          reachable: true,
          status_code: 200,
          latency_ms: 168,
          content_bytes: 16384,
          detail: "访问与内容校验正常 · HTTP 200",
        },
        {
          name: "Gemini 网页",
          url: "https://gemini.google.com/",
          reachable: true,
          status_code: 200,
          latency_ms: 185,
          content_bytes: 16384,
          detail: "访问与内容校验正常 · HTTP 200",
        },
      ],
      content_test: {
        url: "https://speed.cloudflare.com/__down?bytes=524288",
        success: true,
        bytes_downloaded: 524288,
        duration_ms: 280,
        speed_kbps: 1828,
        detail: "实测下载 512 KB（耗时 280 ms，速率 1828 KB/s）",
      },
      strict_checks: [
        {
          id: "exit_consistent",
          label: "多出口 IPv4 一致性",
          passed: true,
          detail: "出口一致 (104.28.xxx.xx)",
        },
      ],
      env: await getEnvironmentSnapshot(),
      checked_at: Math.floor(Date.now() / 1000),
    };
  }
  return invoke<DiagnosticsReport>("run_network_diagnostics");
}

export async function getEnvironmentSnapshot(): Promise<EnvironmentSnapshot> {
  if (isDevMock()) {
    return {
      platform: "windows",
      core_running: true,
      tun_active: false,
      system_proxy: true,
      ipv6_enabled_adapters: 1,
      current_region: "CN (45)",
      current_timezone: "China Standard Time",
      has_pending_restore: false,
      journal_summary: null,
    };
  }
  return invoke<EnvironmentSnapshot>("get_environment_snapshot");
}

export async function getTroubleshootReport(): Promise<TroubleshootReport> {
  if (isDevMock()) {
    return {
      overall_level: "ok",
      summary: "运行状态正常：核心已接管流量，近 12 条日志未发现节点阻断或批量超时",
      issues: [],
      analyzed_log_lines: 12,
      generated_at: Math.floor(Date.now() / 1000),
    };
  }
  return invoke<TroubleshootReport>("get_troubleshoot_report");
}

export async function applyDisableIpv6(): Promise<string> {
  if (isDevMock()) return "预览模式：已模拟临时关闭 IPv6";
  return invoke<string>("apply_disable_ipv6");
}

export async function applyMatchTimezone(targetTz: string): Promise<string> {
  if (isDevMock()) return `预览模式：已模拟匹配时区 ${targetTz}`;
  return invoke<string>("apply_match_timezone", { targetTz });
}

export async function applyMatchRegion(
  countryCode?: string | null,
  targetTz?: string | null
): Promise<RegionSyncResult> {
  if (isDevMock()) {
    return {
      adjusted: true,
      country_code: countryCode ?? "US",
      region_label: countryCode ?? "美国",
      geo_id: 244,
      timezone: targetTz ?? "Pacific Standard Time",
      message: `预览模式：已模拟调整地区为 ${countryCode || "US"} / ${targetTz || "Pacific Standard Time"}`,
    };
  }
  return invoke<RegionSyncResult>("apply_match_region", {
    countryCode: countryCode ?? null,
    targetTz: targetTz ?? null,
  });
}

export async function restoreTempEnv(): Promise<string> {
  if (isDevMock()) return "预览模式：已模拟恢复临时环境";
  return invoke<string>("restore_temp_env");
}

export async function openCheckBrowser(targetUrl?: string): Promise<string> {
  if (isDevMock()) {
    return `预览模式：将打开核对浏览器访问 ${targetUrl || "https://ip.net.coffee/claude/"}`;
  }
  return invoke<string>("open_check_browser", {
    targetUrl: targetUrl || null,
  });
}

export async function openDataDir(): Promise<void> {
  if (isDevMock()) return;
  return invoke<void>("open_data_dir");
}

export async function listNetworkAdapters(): Promise<NetworkAdapterInfo[]> {
  if (isDevMock()) {
    return [
      {
        name: "以太网 3",
        description: "Realtek USB GbE Family Controller #2",
        interface_index: 15,
        status: "Up",
        mac: "00-E0-4C-37-31-04",
        link_speed: "1 Gbps",
        ipv4_addresses: ["169.254.45.136"],
        prefix_lengths: [16],
        dhcp_enabled: true,
        forwarding_enabled: false,
        is_wan_default: false,
        is_virtual: false,
      },
      {
        name: "以太网",
        description: "Realtek PCIe GbE Family Controller",
        interface_index: 14,
        status: "Disconnected",
        mac: "60-CF-84-70-FD-31",
        link_speed: "0 bps",
        ipv4_addresses: [],
        prefix_lengths: [],
        dhcp_enabled: true,
        forwarding_enabled: false,
        is_wan_default: false,
        is_virtual: false,
      },
      {
        name: "WLAN 2",
        description: "Intel(R) Wi-Fi 6E AX210 160MHz",
        interface_index: 23,
        status: "Up",
        mac: "28-0C-50-F8-73-BB",
        link_speed: "1.2 Gbps",
        ipv4_addresses: ["192.167.32.9"],
        prefix_lengths: [22],
        dhcp_enabled: true,
        forwarding_enabled: false,
        is_wan_default: true,
        is_virtual: false,
      },
    ];
  }
  return invoke<NetworkAdapterInfo[]>("list_network_adapters");
}

export async function getRouterStatus(): Promise<RouterStatus> {
  if (isDevMock()) {
    const r = previewConfig.router!;
    return {
      supported: !isPreviewAndroidMode(),
      active: r.enabled,
      dhcp_state: r.enabled ? "running" : "stopped",
      dhcp_detail: r.enabled
        ? `DHCPv4 运行中 (${r.gateway_ip}:67 · 分配池 ${r.dhcp_start} ~ ${r.dhcp_end})`
        : "路由器未启动",
      interface_name: r.interface_name || "以太网 3",
      forward_mode: r.forward_mode,
      gateway_ip: r.gateway_ip,
      subnet_mask: r.subnet_mask,
      prefix_len: 24,
      network_cidr: "192.168.50.0/24",
      broadcast_ip: "192.168.50.255",
      pool_start: r.dhcp_start,
      pool_end: r.dhcp_end,
      pool_capacity: 101,
      dns_servers: [r.dns_primary || r.gateway_ip],
      lan_proxy_endpoint: r.enabled ? `http://${r.gateway_ip}:${previewConfig.mixed_port}` : null,
      leases: r.enabled
        ? [
            {
              mac: "AA:BB:CC:DD:EE:01",
              ip: "192.168.50.100",
              hostname: "iPhone-16-Pro",
              leased_at: Math.floor(Date.now() / 1000) - 600,
              expires_at: Math.floor(Date.now() / 1000) + 85800,
              is_static: false,
            },
          ]
        : [],
      has_pending_backup: false,
      backup_summary: null,
      last_error: null,
    };
  }
  return invoke<RouterStatus>("get_router_status");
}

export async function saveRouterConfig(routerConfig: RouterConfig): Promise<RouterStatus> {
  if (isDevMock()) {
    previewConfig.router = { ...routerConfig };
    return getRouterStatus();
  }
  return invoke<RouterStatus>("save_router_config", { routerConfig });
}

export async function startRouter(
  routerConfig: RouterConfig,
  allowWanOverride = false
): Promise<RouterStatus> {
  if (isDevMock()) {
    previewConfig.router = { ...routerConfig, enabled: true };
    return getRouterStatus();
  }
  return invoke<RouterStatus>("start_router", {
    routerConfig,
    allowWanOverride,
  });
}

export async function stopRouter(): Promise<RouterStatus> {
  if (isDevMock()) {
    if (previewConfig.router) previewConfig.router.enabled = false;
    return getRouterStatus();
  }
  return invoke<RouterStatus>("stop_router");
}

export async function restoreRouterAdapter(): Promise<string> {
  if (isDevMock()) return "预览模式：已还原原网卡配置";
  return invoke<string>("restore_router_adapter");
}

export async function releaseDhcpLease(mac: string): Promise<boolean> {
  if (isDevMock()) return true;
  return invoke<boolean>("release_dhcp_lease", { mac });
}

export async function apiGetProxies(): Promise<Record<string, ProxyInfo>> {
  if (isDevMock()) {
    return {
      "Weige AI 专线": {
        name: "Weige AI 专线",
        type: "Selector",
        now: "Weige AI 自动优选",
        all: [
          "Weige AI 自动优选",
          "美国住宅双跳链",
          "美国 住宅出口-02",
          "日本 东京-01",
          "新加坡-01",
          "香港 IEPL-01",
        ],
      },
      "Weige AI 自动优选": {
        name: "Weige AI 自动优选",
        type: "URLTest",
        now: "日本 东京-01",
        all: ["日本 东京-01", "新加坡-01", "美国 住宅出口-02"],
      },
      "Weige 节点选择": {
        name: "Weige 节点选择",
        type: "Selector",
        now: "美国 住宅出口-02",
        all: [
          "香港 IEPL-01",
          "日本 东京-01",
          "新加坡-01",
          "美国 住宅出口-02",
          "美国住宅双跳链",
          "DIRECT",
        ],
      },
      "香港 IEPL-01": { name: "香港 IEPL-01", type: "VLESS", history: [{ time: "", delay: 42 }] },
      "日本 东京-01": { name: "日本 东京-01", type: "Trojan", history: [{ time: "", delay: 86 }] },
      "新加坡-01": { name: "新加坡-01", type: "Hysteria2", history: [{ time: "", delay: 112 }] },
      "美国 住宅出口-02": { name: "美国 住宅出口-02", type: "Shadowsocks", history: [{ time: "", delay: 175 }] },
      "美国住宅双跳链": { name: "美国住宅双跳链", type: "Shadowsocks", history: [{ time: "", delay: 198 }] },
    };
  }
  const res = await invoke<{ proxies: Record<string, ProxyInfo> }>(
    "api_get_proxies"
  );
  return res.proxies || {};
}

export async function apiSelectProxy(
  group: string,
  name: string
): Promise<SelectProxyResponse> {
  if (isDevMock()) return { ok: true, resolved_node: name, region_sync: null };
  return invoke<SelectProxyResponse>("api_select_proxy", { group, name });
}

export async function apiTestProxyDelay(
  name: string,
  url = "http://www.gstatic.com/generate_204",
  timeout = 5000
): Promise<number> {
  if (isDevMock()) return 68;
  const res = await invoke<{ delay?: number }>("api_test_proxy_delay", {
    name,
    url,
    timeout,
  });
  return res.delay ?? 0;
}

export async function apiTestGroupDelay(
  group: string,
  url = "http://www.gstatic.com/generate_204",
  timeout = 5000
): Promise<Record<string, number>> {
  if (isDevMock()) return {};
  return invoke<Record<string, number>>("api_test_group_delay", {
    group,
    url,
    timeout,
  });
}

export async function apiGetRules(): Promise<RuleInfo[]> {
  if (isDevMock()) {
    return [
      { type: "DomainSuffix", payload: "claude.ai", proxy: "美国住宅双跳链" },
      { type: "DomainSuffix", payload: "anthropic.com", proxy: "Weige 节点选择" },
      { type: "DomainSuffix", payload: "cn", proxy: "DIRECT" },
      { type: "GeoIP", payload: "CN", proxy: "DIRECT" },
      { type: "Match", payload: "", proxy: "Weige 节点选择" },
    ];
  }
  const res = await invoke<{ rules: RuleInfo[] }>("api_get_rules");
  return res.rules || [];
}

export async function apiGetConnections(): Promise<ConnectionsResponse> {
  if (isDevMock()) {
    return {
      uploadTotal: 148 * 1024 ** 2,
      downloadTotal: 1.62 * 1024 ** 3,
      connections: [],
    };
  }
  return invoke<ConnectionsResponse>("api_get_connections");
}

export async function apiCloseConnection(id: string): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_close_connection", { id });
}

export async function apiCloseAllConnections(): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_close_all_connections");
}

export async function apiPatchConfigs(
  patch: Record<string, unknown>
): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_patch_configs", { patch });
}

export async function apiGetProxyProviders(): Promise<Record<string, ProxyProviderInfo>> {
  if (isDevMock()) return {};
  const res = await invoke<{ providers?: Record<string, ProxyProviderInfo> }>("api_get_proxy_providers");
  return res.providers || {};
}

export async function apiUpdateProxyProvider(name: string): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_update_proxy_provider", { name });
}

export async function apiHealthcheckProxyProvider(name: string): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_healthcheck_proxy_provider", { name });
}

export async function apiGetRuleProviders(): Promise<Record<string, RuleProviderInfo>> {
  if (isDevMock()) return {};
  const res = await invoke<{ providers?: Record<string, RuleProviderInfo> }>("api_get_rule_providers");
  return res.providers || {};
}

export async function apiUpdateRuleProvider(name: string): Promise<void> {
  if (isDevMock()) return;
  await invoke("api_update_rule_provider", { name });
}

export async function readGlobalMergeYaml(): Promise<string> {
  if (isDevMock()) return "# 全局 Merge 覆写示例\n# prepend-rules:\n#   - DOMAIN-SUFFIX,example.com,DIRECT\n";
  return invoke<string>("read_global_merge_yaml");
}

export async function saveGlobalMergeYaml(content: string): Promise<RuntimeStatus> {
  if (isDevMock()) return buildPreviewStatus();
  return invoke<RuntimeStatus>("save_global_merge_yaml", { content });
}

export async function exportBackupJson(): Promise<string> {
  if (isDevMock()) return JSON.stringify({ version: 1, config: previewConfig }, null, 2);
  return invoke<string>("export_backup_json");
}

export async function importBackupJson(json: string): Promise<AppStatePayload> {
  if (isDevMock()) return getAppState();
  return invoke<AppStatePayload>("import_backup_json", { json });
}

export async function webdavTestConnection(
  webdav: WebDavConfig,
  useProxy = false
): Promise<string> {
  if (isDevMock()) return "预览模式：WebDAV 测试通过";
  return invoke<string>("webdav_test_connection", { webdav, useProxy });
}

export async function webdavBackupNow(
  webdav: WebDavConfig,
  useProxy = false
): Promise<string> {
  if (isDevMock()) return "weige-verge-backup-preview.json";
  return invoke<string>("webdav_backup_now", { webdav, useProxy });
}

export async function webdavListBackups(
  webdav: WebDavConfig,
  useProxy = false
): Promise<WebDavBackupEntry[]> {
  if (isDevMock()) return [];
  return invoke<WebDavBackupEntry[]>("webdav_list_backups", { webdav, useProxy });
}

export async function webdavRestoreBackup(
  webdav: WebDavConfig,
  fileName: string,
  useProxy = false
): Promise<AppStatePayload> {
  if (isDevMock()) return getAppState();
  return invoke<AppStatePayload>("webdav_restore_backup", {
    webdav,
    fileName,
    useProxy,
  });
}

export async function listUwpApps(): Promise<UwpAppInfo[]> {
  if (isDevMock()) {
    return [
      {
        sid: "S-1-15-2-demo-1",
        name: "Microsoft.WindowsStore_8wekyb3d8bbwe",
        display_name: "Microsoft Store",
        exempted: true,
      },
    ];
  }
  return invoke<UwpAppInfo[]>("list_uwp_apps");
}

export async function setUwpLoopbackExempt(sids: string[], enable: boolean): Promise<number> {
  if (isDevMock()) return sids.length;
  return invoke<number>("set_uwp_loopback_exempt", { sids, enable });
}
