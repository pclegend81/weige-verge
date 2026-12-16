import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Copy,
  EthernetPort,
  Laptop,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  ShieldAlert,
  Square,
  Trash2,
  Wand2,
} from "lucide-react";
import {
  getRouterStatus,
  listNetworkAdapters,
  releaseDhcpLease,
  restartAsAdmin,
  restoreRouterAdapter,
  saveRouterConfig,
  startRouter,
  stopRouter,
} from "../services/tauri";
import type {
  AppConfig,
  NetworkAdapterInfo,
  RouterConfig,
  RouterStatus,
  RuntimeStatus,
} from "../types/weige";

interface RouterPageProps {
  config: AppConfig;
  status: RuntimeStatus;
  isActive: boolean;
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}

const DEFAULT_ROUTER_CONFIG: RouterConfig = {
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
};

const MASK_PRESETS: Array<{ label: string; mask: string; prefix: number }> = [
  { label: "255.255.255.0 (/24 · 254 台设备，推荐)", mask: "255.255.255.0", prefix: 24 },
  { label: "255.255.255.128 (/25 · 126 台设备)", mask: "255.255.255.128", prefix: 25 },
  { label: "255.255.255.192 (/26 · 62 台设备)", mask: "255.255.255.192", prefix: 26 },
  { label: "255.255.255.224 (/27 · 30 台设备)", mask: "255.255.255.224", prefix: 27 },
  { label: "255.255.254.0 (/23 · 510 台设备)", mask: "255.255.254.0", prefix: 23 },
  { label: "255.255.252.0 (/22 · 1022 台设备)", mask: "255.255.252.0", prefix: 22 },
  { label: "255.255.0.0 (/16 · 65534 台设备)", mask: "255.255.0.0", prefix: 16 },
];

function parseIpv4ToU32(ip: string): number | null {
  const parts = ip.trim().split(".");
  if (parts.length !== 4) return null;
  let val = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = ((val << 8) | n) >>> 0;
  }
  return val >>> 0;
}

function u32ToIpv4(num: number): string {
  return [
    (num >>> 24) & 255,
    (num >>> 16) & 255,
    (num >>> 8) & 255,
    num & 255,
  ].join(".");
}

function parseSubnetMaskClient(maskStr: string): { maskU32: number; prefix: number } | null {
  const trimmed = maskStr.trim();
  if (trimmed.startsWith("/")) {
    const p = Number(trimmed.slice(1));
    if (!Number.isInteger(p) || p < 8 || p > 30) return null;
    const maskU32 = (0xffffffff << (32 - p)) >>> 0;
    return { maskU32, prefix: p };
  }
  const u = parseIpv4ToU32(trimmed);
  if (u === null) return null;
  // Verify contiguous leading 1s
  let prefix = 0;
  for (let bit = 31; bit >= 0; bit--) {
    if (((u >>> bit) & 1) === 1) prefix++;
    else break;
  }
  if (prefix < 8 || prefix > 30) return null;
  const expected = (0xffffffff << (32 - prefix)) >>> 0;
  if (u !== expected) return null;
  return { maskU32: u, prefix };
}

function subnetsOverlapClient(
  ip1: number,
  prefix1: number,
  ip2: number,
  prefix2: number
): boolean {
  const minP = Math.max(1, Math.min(32, Math.min(prefix1, prefix2)));
  const mask = minP === 32 ? 0xffffffff : (0xffffffff << (32 - minP)) >>> 0;
  return ((ip1 & mask) >>> 0) === ((ip2 & mask) >>> 0);
}

function suggestPoolRange(gatewayIp: string, subnetMask: string): { start: string; end: string } | null {
  const gw = parseIpv4ToU32(gatewayIp);
  const parsedMask = parseSubnetMaskClient(subnetMask);
  if (gw === null || !parsedMask) return null;
  const { maskU32 } = parsedMask;
  const net = (gw & maskU32) >>> 0;
  const bcast = (net | (~maskU32 >>> 0)) >>> 0;
  const firstHost = (net + 1) >>> 0;
  const lastHost = (bcast - 1) >>> 0;
  const hostCount = lastHost >= firstHost ? lastHost - firstHost + 1 : 0;
  if (hostCount < 2) return null;

  let startU: number;
  let endU: number;
  if (hostCount >= 220) {
    startU = (net + 100) >>> 0;
    endU = (net + 200) >>> 0;
  } else if (hostCount >= 20) {
    startU = (net + Math.max(2, Math.floor(hostCount * 0.25))) >>> 0;
    endU = (net + Math.min(hostCount - 1, Math.floor(hostCount * 0.85))) >>> 0;
  } else {
    startU = firstHost === gw ? (firstHost + 1) >>> 0 : firstHost;
    endU = lastHost === gw ? (lastHost - 1) >>> 0 : lastHost;
  }
  if (startU === gw && startU < lastHost) startU = (startU + 1) >>> 0;
  if (endU === gw && endU > firstHost) endU = (endU - 1) >>> 0;
  if (startU > endU) {
    startU = firstHost === gw ? (firstHost + 1) >>> 0 : firstHost;
    endU = lastHost === gw ? (lastHost - 1) >>> 0 : lastHost;
  }
  return { start: u32ToIpv4(startU), end: u32ToIpv4(endU) };
}

function formatRemainingTime(expiresAt: number): string {
  const diff = Math.max(0, expiresAt - Math.floor(Date.now() / 1000));
  if (diff >= 3600) {
    const h = Math.floor(diff / 3600);
    const m = Math.floor((diff % 3600) / 60);
    return `${h} 小时 ${m} 分`;
  }
  if (diff >= 60) {
    return `${Math.floor(diff / 60)} 分钟`;
  }
  return `${diff} 秒`;
}

export const RouterPage: React.FC<RouterPageProps> = ({
  config,
  status,
  isActive,
  onRefreshState,
  notify,
}) => {
  const [draft, setDraft] = useState<RouterConfig>(() => ({
    ...DEFAULT_ROUTER_CONFIG,
    ...(config.router || {}),
  }));
  const [adapters, setAdapters] = useState<NetworkAdapterInfo[]>([]);
  const [loadingAdapters, setLoadingAdapters] = useState(false);
  const [routerStatus, setRouterStatus] = useState<RouterStatus | null>(null);
  const [busy, setBusy] = useState<"start" | "stop" | "save" | "restore" | null>(null);
  const [allowWanOverride, setAllowWanOverride] = useState(false);
  const [showAllAdapters, setShowAllAdapters] = useState(false);
  const dirtyRef = React.useRef<boolean>(false);
  const lastRouterSigRef = React.useRef<string>(JSON.stringify(config.router || {}));

  const updateDraft = (updater: RouterConfig | ((prev: RouterConfig) => RouterConfig)) => {
    dirtyRef.current = true;
    setDraft(updater);
  };

  // Static lease form
  const [newMac, setNewMac] = useState("");
  const [newStaticIp, setNewStaticIp] = useState("");
  const [newStaticNote, setNewStaticNote] = useState("");

  useEffect(() => {
    const sig = JSON.stringify(config.router || {});
    if (sig !== lastRouterSigRef.current) {
      lastRouterSigRef.current = sig;
      if (!dirtyRef.current && config.router) {
        setDraft((prev) => ({
          ...DEFAULT_ROUTER_CONFIG,
          ...config.router,
          // Keep user's in-progress selected interface if persisted config was empty
          interface_name: config.router?.interface_name || prev.interface_name,
        }));
      }
    }
  }, [config.router]);

  const loadRouterInfo = useCallback(async (refreshAdapters = true) => {
    if (refreshAdapters) setLoadingAdapters(true);
    try {
      const [st, list] = await Promise.all([
        getRouterStatus().catch(() => null),
        refreshAdapters ? listNetworkAdapters().catch(() => null) : Promise.resolve(null),
      ]);
      if (st) setRouterStatus(st);
      if (list) {
        setAdapters(list);
        // 若尚未选定网卡，默认自动高亮推荐第一张非 WAN 物理网卡
        setDraft((prev) => {
          if (prev.interface_name) return prev;
          const recommended = list.find((a) => !a.is_wan_default && !a.is_virtual);
          return recommended ? { ...prev, interface_name: recommended.name } : prev;
        });
      }
    } finally {
      if (refreshAdapters) setLoadingAdapters(false);
    }
  }, []);

  useEffect(() => {
    if (!isActive) return;
    loadRouterInfo(true);
  }, [isActive, loadRouterInfo]);

  // 路由器运行中且处于当前页时，每 3 秒自动刷新 DHCP 状态与已接入设备列表
  useEffect(() => {
    if (!isActive || !routerStatus?.active) return;
    const timer = window.setInterval(() => {
      getRouterStatus().then(setRouterStatus).catch(() => {});
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isActive, routerStatus?.active]);

  const selectedAdapter = useMemo(
    () => adapters.find((a) => a.name.toLowerCase() === draft.interface_name.toLowerCase()) || null,
    [adapters, draft.interface_name]
  );

  const wanAdapter = useMemo(
    () => adapters.find((a) => a.is_wan_default) || null,
    [adapters]
  );

  const visibleAdapters = useMemo(() => {
    if (showAllAdapters) return adapters;
    const filtered = adapters.filter(
      (a) => !a.is_virtual || a.name.toLowerCase() === draft.interface_name.toLowerCase()
    );
    return filtered.length > 0 ? filtered : adapters;
  }, [adapters, showAllAdapters, draft.interface_name]);

  // 前端实时子网 & 参数校验预览
  const subnetPreview = useMemo(() => {
    const errors: string[] = [];
    const warnings: string[] = [];

    const gwU = parseIpv4ToU32(draft.gateway_ip);
    const maskInfo = parseSubnetMaskClient(draft.subnet_mask);
    if (gwU === null) errors.push("路由器网关 IP 格式不正确");
    if (!maskInfo) errors.push("子网掩码不合法（需为连续掩码，如 255.255.255.0 或 /24）");

    if (gwU === null || !maskInfo) {
      return {
        valid: false,
        errors,
        warnings,
        networkCidr: "-",
        broadcastIp: "-",
        usableHosts: 0,
        poolCount: 0,
        prefix: maskInfo?.prefix ?? 24,
      };
    }

    const { maskU32, prefix } = maskInfo;
    const netU = (gwU & maskU32) >>> 0;
    const bcastU = (netU | (~maskU32 >>> 0)) >>> 0;
    const usableHosts = Math.max(0, bcastU - netU - 1);
    const networkIp = u32ToIpv4(netU);
    const broadcastIp = u32ToIpv4(bcastU);
    const networkCidr = `${networkIp}/${prefix}`;

    if (gwU === netU || gwU === bcastU) {
      errors.push(`网关 IP 不能是网络地址 (${networkIp}) 或广播地址 (${broadcastIp})`);
    }
    const g0 = (gwU >>> 24) & 255;
    const g1 = (gwU >>> 16) & 255;
    const isPrivateRfc1918 =
      g0 === 10 || (g0 === 172 && g1 >= 16 && g1 <= 31) || (g0 === 192 && g1 === 168);
    if (!isPrivateRfc1918) {
      errors.push("网关 IP 必须为局域网私网地址（192.168.x.x、10.x.x.x 或 172.16–31.x.x）");
    }
    const fakeIpNet = parseIpv4ToU32("198.18.0.1")!;
    if (subnetsOverlapClient(gwU, prefix, fakeIpNet, 16)) {
      errors.push("网段与内置 Fake-IP (198.18.0.0/16) 冲突，请改用 192.168.x.x 或 10.x.x.x");
    }

    // 检查是否与当前 WAN 上网网卡重叠
    if (wanAdapter && wanAdapter.name !== draft.interface_name) {
      for (let i = 0; i < wanAdapter.ipv4_addresses.length; i++) {
        const wIp = wanAdapter.ipv4_addresses[i];
        const wPref = wanAdapter.prefix_lengths[i] || 24;
        if (wIp.startsWith("169.254.")) continue;
        const wU = parseIpv4ToU32(wIp);
        if (wU !== null && subnetsOverlapClient(wU, wPref, gwU, prefix)) {
          errors.push(
            `与当前上网网卡「${wanAdapter.name}」所在网段 (${wIp}/${wPref}) 重叠，请换一个网段（例如 192.168.50.1）`
          );
          break;
        }
      }
    }

    const startU = parseIpv4ToU32(draft.dhcp_start);
    const endU = parseIpv4ToU32(draft.dhcp_end);
    let poolCount = 0;
    if (draft.dhcp_enabled) {
      if (startU === null) errors.push("DHCP 起始 IP 格式不正确");
      if (endU === null) errors.push("DHCP 结束 IP 格式不正确");
      if (startU !== null && endU !== null) {
        if (((startU & maskU32) >>> 0) !== netU || ((endU & maskU32) >>> 0) !== netU) {
          errors.push(`DHCP 起止 IP 必须位于同一子网 ${networkCidr} 内`);
        } else if (startU <= netU || endU >= bcastU) {
          errors.push(`DHCP 起止 IP 不能包含网络地址 (${networkIp}) 或广播地址 (${broadcastIp})`);
        } else if (startU > endU) {
          errors.push("DHCP 起始 IP 不能大于结束 IP");
        } else {
          const span = endU - startU + 1;
          poolCount = gwU >= startU && gwU <= endU ? Math.max(0, span - 1) : span;
          if (poolCount === 0) {
            errors.push("DHCP 地址池至少需包含 1 个除网关外的可用 IP");
          }
        }
      }
    }

    if (draft.dns_primary.trim() && parseIpv4ToU32(draft.dns_primary) === null) {
      errors.push("主 DNS 服务器 IP 格式不正确");
    }
    if (draft.dns_secondary.trim() && parseIpv4ToU32(draft.dns_secondary) === null) {
      errors.push("备用 DNS 服务器 IP 格式不正确");
    }

    if (!draft.interface_name.trim()) {
      errors.push("请先选择一张作为路由器（LAN 口）的网卡");
    } else if (selectedAdapter?.is_wan_default && !allowWanOverride) {
      warnings.push("当前选中的是正在上网的 WAN 网卡，开启前需勾选下方强制确认（强烈建议改选空闲有线/USB 网卡）");
    } else if (selectedAdapter && selectedAdapter.status.toLowerCase() !== "up") {
      warnings.push("所选网卡目前未插网线（Disconnected）：仍可预先启动，插入网线或接入设备后将自动开始分配 IP");
    }

    return {
      valid: errors.length === 0,
      errors,
      warnings,
      networkCidr,
      broadcastIp,
      usableHosts,
      poolCount,
      prefix,
    };
  }, [draft, wanAdapter, selectedAdapter, allowWanOverride]);

  const handleAutoFillPool = () => {
    const suggested = suggestPoolRange(draft.gateway_ip, draft.subnet_mask);
    if (!suggested) {
      notify("请先输入合法的网关 IP 与子网掩码");
      return;
    }
    updateDraft((prev) => ({
      ...prev,
      dhcp_start: suggested.start,
      dhcp_end: suggested.end,
    }));
    notify(`已自动计算推荐地址池：${suggested.start} ~ ${suggested.end}`);
  };

  const handleSaveDraft = async () => {
    const draftErrors = subnetPreview.errors.filter(
      (msg) => !(!draft.interface_name.trim() && msg.startsWith("请先选择一张"))
    );
    if (draftErrors.length > 0) {
      notify(draftErrors[0]);
      return;
    }
    setBusy("save");
    try {
      dirtyRef.current = false;
      const st = await saveRouterConfig(draft);
      setRouterStatus(st);
      await onRefreshState();
      notify("路由器参数草稿已保存");
    } catch (e) {
      dirtyRef.current = true;
      notify(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleStartRouter = async () => {
    if (!subnetPreview.valid) {
      notify(subnetPreview.errors[0] || "请先修正配置错误");
      return;
    }
    setBusy("start");
    try {
      dirtyRef.current = false;
      const st = await startRouter(draft, allowWanOverride);
      setRouterStatus(st);
      await onRefreshState();
      await loadRouterInfo(true);
      notify(
        st.dhcp_state === "waiting_link"
          ? "路由器已启动：网卡 IP 已写入，插上网线后将自动为设备分配 IP"
          : `软路由已启动（${st.interface_name} · ${st.gateway_ip}/${st.prefix_len}）`
      );
    } catch (e) {
      notify(String(e).replace(/^NEED_ADMIN:/, ""));
    } finally {
      setBusy(null);
    }
  };

  const handleStopRouter = async () => {
    setBusy("stop");
    try {
      const st = await stopRouter();
      setRouterStatus(st);
      await onRefreshState();
      await loadRouterInfo(true);
      notify("软路由已停止，网卡原配置已完整还原");
    } catch (e) {
      notify(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleRestoreBackup = async () => {
    setBusy("restore");
    try {
      const msg = await restoreRouterAdapter();
      await onRefreshState();
      await loadRouterInfo(true);
      notify(msg);
    } catch (e) {
      notify(String(e));
    } finally {
      setBusy(null);
    }
  };

  const handleAddStaticLease = () => {
    const mac = newMac.trim().toUpperCase().replace(/-/g, ":");
    const ip = newStaticIp.trim();
    if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(mac)) {
      notify("请输入正确的 MAC 地址（例如 AA:BB:CC:DD:EE:FF 或 AA-BB-CC-DD-EE-FF）");
      return;
    }
    if (parseIpv4ToU32(ip) === null) {
      notify("请输入正确的固定 IPv4 地址");
      return;
    }
    if (draft.static_leases.some((s) => s.mac.toUpperCase() === mac)) {
      notify("该 MAC 地址已存在静态绑定");
      return;
    }
    updateDraft((prev) => ({
      ...prev,
      static_leases: [
        ...prev.static_leases,
        { mac, ip, note: newStaticNote.trim() },
      ],
    }));
    setNewMac("");
    setNewStaticIp("");
    setNewStaticNote("");
    notify("已添加到静态绑定列表（点击「保存」或「应用并重启路由器」后生效）");
  };

  const handlePinDynamicLease = (mac: string, ip: string, hostname: string) => {
    if (draft.static_leases.some((s) => s.mac.toUpperCase() === mac.toUpperCase())) {
      notify("该设备已在静态绑定列表中");
      return;
    }
    updateDraft((prev) => ({
      ...prev,
      static_leases: [...prev.static_leases, { mac, ip, note: hostname || "" }],
    }));
    notify(`已将 ${hostname || mac} 固定为 ${ip}（点击「重新应用」后生效）`);
  };

  const handleReleaseLease = async (mac: string) => {
    try {
      await releaseDhcpLease(mac);
      const st = await getRouterStatus();
      setRouterStatus(st);
      notify(`已释放 ${mac} 的租约`);
    } catch (e) {
      notify(String(e));
    }
  };

  const leaseHours = Math.max(1, Math.round((draft.lease_secs || 86400) / 3600));
  const isCustomMask = !MASK_PRESETS.some((p) => p.mask === draft.subnet_mask.trim());
  const isRunning = !!routerStatus?.active;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">局域网软路由与 DHCP</h1>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
            将指定网卡作为路由器 LAN 口，为接入的手机、主机、电视或另一台电脑自动分配 IP 并透明转发代理流量
          </div>
        </div>
        <div className="row-gap">
          <button
            className="btn btn-sm"
            disabled={loadingAdapters}
            onClick={() => loadRouterInfo(true)}
          >
            <RefreshCw size={13} />
            {loadingAdapters ? "扫描网卡中..." : "刷新网卡与状态"}
          </button>
          {isRunning ? (
            <button
              className="btn btn-danger"
              disabled={busy !== null}
              onClick={handleStopRouter}
            >
              <Square size={14} />
              {busy === "stop" ? "正在停止并还原..." : "停止路由器并还原网卡"}
            </button>
          ) : (
            <button
              className="btn btn-primary"
              disabled={busy !== null || !status.is_admin || !subnetPreview.valid}
              onClick={handleStartRouter}
            >
              <Play size={14} />
              {busy === "start" ? "正在配置网卡..." : "启动路由器"}
            </button>
          )}
        </div>
      </div>

      {/* 权限提醒 */}
      {!status.is_admin && (
        <div
          className="card"
          style={{
            marginBottom: 14,
            borderColor: "var(--danger)",
            background: "rgba(220, 38, 38, 0.08)",
          }}
        >
          <div className="row-between" style={{ flexWrap: "wrap", gap: 10 }}>
            <div className="row-gap" style={{ alignItems: "flex-start" }}>
              <ShieldAlert size={18} style={{ color: "var(--danger)", flexShrink: 0, marginTop: 2 }} />
              <div style={{ fontSize: 13 }}>
                <strong>需要管理员权限才能启用软路由</strong>
                <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                  配置网卡静态 IP、开启 Windows IPv4 路由转发、监听 UDP 67 DHCP 端口及放行防火墙均需管理员权限。
                </div>
              </div>
            </div>
            <button
              className="btn btn-primary btn-sm"
              onClick={() => restartAsAdmin({}).catch((e) => notify(String(e)))}
            >
              以管理员身份重启
            </button>
          </div>
        </div>
      )}

      {/* 异常退出残留备份提示 */}
      {!isRunning && routerStatus?.has_pending_backup && (
        <div
          className="card"
          style={{
            marginBottom: 14,
            borderColor: "var(--warning)",
            background: "rgba(217, 119, 6, 0.08)",
          }}
        >
          <div className="row-between" style={{ flexWrap: "wrap", gap: 10 }}>
            <div style={{ fontSize: 12.5 }}>
              <strong>检测到未还原的网卡备份快照：</strong>
              {routerStatus.backup_summary}
            </div>
            <button
              className="btn btn-sm"
              disabled={busy !== null}
              onClick={handleRestoreBackup}
            >
              <RotateCcw size={13} />
              {busy === "restore" ? "还原中..." : "立即还原原网卡配置"}
            </button>
          </div>
        </div>
      )}

      {/* 实时运行状态概览卡片 */}
      <div
        className="card"
        style={{
          marginBottom: 16,
          borderColor:
            routerStatus?.dhcp_state === "running"
              ? "var(--success)"
              : routerStatus?.dhcp_state === "waiting_link"
              ? "var(--warning)"
              : routerStatus?.dhcp_state === "error"
              ? "var(--danger)"
              : undefined,
        }}
      >
        <div className="row-between" style={{ marginBottom: 8, flexWrap: "wrap", gap: 8 }}>
          <div className="row-gap">
            <CheckCircle2
              size={16}
              style={{
                color:
                  routerStatus?.dhcp_state === "running"
                    ? "var(--success)"
                    : routerStatus?.dhcp_state === "waiting_link"
                    ? "var(--warning)"
                    : "var(--text-secondary)",
              }}
            />
            <strong style={{ fontSize: 14 }}>
              路由器运行状态：
              {routerStatus?.dhcp_state === "running"
                ? "运行中"
                : routerStatus?.dhcp_state === "waiting_link"
                ? "等待网线/设备接入"
                : routerStatus?.dhcp_state === "error"
                ? "监听异常"
                : "已停止"}
            </strong>
          </div>
          <div className="row-gap">
            <span className="badge">
              {draft.forward_mode === "nat" ? "Windows 系统 NAT 模式" : "透明代理软路由 (TUN)"}
            </span>
            {isRunning && (
              <span className="badge badge-ok">
                已分配 {routerStatus?.leases.length ?? 0} 台设备
              </span>
            )}
          </div>
        </div>
        <div style={{ fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
          {routerStatus?.dhcp_detail || "尚未启动路由器；选择下方 LAN 网卡并设置网关/子网掩码/IP 池后点击「启动路由器」。"}
        </div>
        {routerStatus?.last_error && (
          <div style={{ marginTop: 6, fontSize: 12, color: "var(--danger)" }}>
            {routerStatus.last_error}
          </div>
        )}
        {isRunning && routerStatus && (
          <div
            className="row-gap"
            style={{ marginTop: 10, paddingTop: 10, borderTop: "1px solid var(--border-color)", flexWrap: "wrap", fontSize: 12 }}
          >
            <span className="badge">LAN 网卡：{routerStatus.interface_name}</span>
            <span className="badge">网关：{routerStatus.gateway_ip}</span>
            <span className="badge">子网：{routerStatus.network_cidr}</span>
            <span className="badge">
              地址池：{routerStatus.pool_start} ~ {routerStatus.pool_end}（{routerStatus.pool_capacity} 个）
            </span>
            <span className="badge">下发 DNS：{routerStatus.dns_servers.join(" / ")}</span>
            {routerStatus.lan_proxy_endpoint && (
              <button
                type="button"
                className="btn btn-sm"
                style={{ padding: "2px 8px", fontSize: 11.5 }}
                onClick={() => {
                  navigator.clipboard?.writeText(routerStatus.lan_proxy_endpoint || "");
                  notify(`已复制局域网代理地址：${routerStatus.lan_proxy_endpoint}`);
                }}
              >
                <Copy size={11} />
                局域网代理：{routerStatus.lan_proxy_endpoint}
              </button>
            )}
          </div>
        )}
      </div>

      {/* 主配置区：左选网卡与模式，右配网关/子网掩码/DHCP 池 */}
      <div className="grid-2" style={{ alignItems: "start", marginBottom: 16 }}>
        {/* 左卡片：选择路由器 LAN 网卡 & 转发模式 */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 10 }}>
            <span className="row-gap">
              <EthernetPort size={16} />
              <span>1. 选择作为路由器 (LAN 口) 的网卡</span>
            </span>
            <label style={{ fontSize: 11.5, display: "flex", alignItems: "center", gap: 5, cursor: "pointer", fontWeight: 400 }}>
              <input
                type="checkbox"
                checked={showAllAdapters}
                onChange={(e) => setShowAllAdapters(e.target.checked)}
              />
              <span>显示虚拟/蓝牙网卡</span>
            </label>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 8, marginBottom: 12 }}>
            {visibleAdapters.length === 0 ? (
              <div style={{ fontSize: 12.5, color: "var(--text-secondary)", padding: "12px 0" }}>
                暂未检测到可用网卡，请点击右上角「刷新网卡与状态」。
              </div>
            ) : (
              visibleAdapters.map((a) => {
                const selected = a.name.toLowerCase() === draft.interface_name.toLowerCase();
                const isUp = a.status.toLowerCase() === "up";
                const ipLabel =
                  a.ipv4_addresses.length > 0
                    ? a.ipv4_addresses
                        .map((ip, idx) => `${ip}/${a.prefix_lengths[idx] ?? 24}`)
                        .join(", ")
                    : "无 IPv4";
                return (
                  <button
                    key={`${a.interface_index}_${a.name}`}
                    type="button"
                    onClick={() => {
                      updateDraft((prev) => ({ ...prev, interface_name: a.name }));
                      if (!a.is_wan_default) setAllowWanOverride(false);
                    }}
                    style={{
                      textAlign: "left",
                      padding: "10px 12px",
                      borderRadius: 10,
                      border: selected
                        ? "1.5px solid var(--accent)"
                        : "1px solid var(--border-color)",
                      background: selected ? "var(--accent-soft)" : "var(--bg-input)",
                      cursor: "pointer",
                      color: "var(--text-primary)",
                    }}
                  >
                    <div className="row-between" style={{ gap: 6, marginBottom: 4 }}>
                      <strong style={{ fontSize: 13.5 }}>{a.name}</strong>
                      <div className="row-gap" style={{ gap: 4 }}>
                        {a.is_wan_default ? (
                          <span className="badge badge-err">当前上网网卡 (WAN)</span>
                        ) : !a.is_virtual ? (
                          <span className="badge badge-ok">推荐 LAN 口</span>
                        ) : (
                          <span className="badge">虚拟网卡</span>
                        )}
                        <span className={`badge ${isUp ? "badge-ok" : ""}`}>
                          {isUp ? "已连接" : "未插网线"}
                        </span>
                      </div>
                    </div>
                    <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginBottom: 3 }}>
                      {a.description}
                    </div>
                    <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                      当前 IP：{ipLabel} · MAC：{a.mac || "-"}
                    </div>
                  </button>
                );
              })
            )}
          </div>

          {selectedAdapter?.is_wan_default && (
            <div
              style={{
                padding: "8px 10px",
                borderRadius: 8,
                background: "rgba(220, 38, 38, 0.08)",
                border: "1px solid var(--danger)",
                fontSize: 12,
                marginBottom: 12,
              }}
            >
              <div style={{ color: "var(--danger)", fontWeight: 600, marginBottom: 4 }}>
                警告：你选中的「{selectedAdapter.name}」是本机当前上网出口网卡！
              </div>
              <div style={{ color: "var(--text-secondary)", marginBottom: 6 }}>
                修改上网网卡为静态 IP 并开启 DHCP 可能导致本机断网或干扰上级路由器。建议连接 USB 网卡或使用空余有线网口。
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={allowWanOverride}
                  onChange={(e) => setAllowWanOverride(e.target.checked)}
                />
                <span>我已了解风险，强制使用该网卡</span>
              </label>
            </div>
          )}

          {/* 转发模式与联动选项 */}
          <div style={{ borderTop: "1px solid var(--border-color)", paddingTop: 12, display: "flex", flexDirection: "column", gap: 10 }}>
            <div>
              <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 6 }}>流量转发模式</div>
              <select
                className="select"
                value={draft.forward_mode}
                onChange={(e) => updateDraft({ ...draft, forward_mode: e.target.value })}
              >
                <option value="tun">透明代理软路由 · TUN（推荐，接入设备免配代理全局走分流）</option>
                <option value="nat">Windows 系统 NAT 共享（直连转发 + 可选手动代理端口）</option>
              </select>
              <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 4, lineHeight: 1.5 }}>
                {draft.forward_mode === "nat"
                  ? "使用 Windows 原生 WinNAT 共享上网（若系统已启用 WSL2/Docker 可能冲突），不强制开启 TUN。"
                  : "启动时自动启用 Weige TUN 虚拟网卡、LAN IPv4 转发与内置 53 端口 DNS，接入该网卡的设备插线即享受全部代理规则与 AI 专线。"}
              </div>
            </div>

            <div className="switch-row" style={{ paddingTop: 6 }}>
              <div>
                <div className="switch-label" style={{ fontSize: 13 }}>同步开启允许局域网连接 (allow-lan)</div>
                <div className="switch-desc">
                  同时允许局域网设备手动填写 {draft.gateway_ip || "网关"}:{config.mixed_port} 代理端口
                </div>
              </div>
              <button
                className={`toggle ${draft.auto_allow_lan ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, auto_allow_lan: !draft.auto_allow_lan })}
              />
            </div>
          </div>
        </div>

        {/* 右卡片：网关 IP、子网掩码、DHCP 范围与 DNS */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 10 }}>
            <span>2. IP 网段、子网掩码与 DHCP 分配范围</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={handleAutoFillPool}
              title="根据网关 IP 与子网掩码自动填充推荐 DHCP 分配范围"
            >
              <Wand2 size={13} />
              自动填充 IP 范围
            </button>
          </div>

          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            <div className="grid-2" style={{ gap: 10 }}>
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>路由器网关 IP（本机 LAN 口 IP）</div>
                <input
                  className="input"
                  placeholder="192.168.50.1"
                  value={draft.gateway_ip}
                  onChange={(e) => updateDraft({ ...draft, gateway_ip: e.target.value })}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>子网掩码快捷选择</div>
                <select
                  className="select"
                  value={isCustomMask ? "__custom__" : draft.subnet_mask.trim()}
                  onChange={(e) => {
                    if (e.target.value !== "__custom__") {
                      const nextMask = e.target.value;
                      const sug = suggestPoolRange(draft.gateway_ip, nextMask);
                      updateDraft((prev) => ({
                        ...prev,
                        subnet_mask: nextMask,
                        ...(sug ? { dhcp_start: sug.start, dhcp_end: sug.end } : {}),
                      }));
                    }
                  }}
                >
                  {MASK_PRESETS.map((p) => (
                    <option key={p.mask} value={p.mask}>
                      {p.label}
                    </option>
                  ))}
                  <option value="__custom__">自定义子网掩码...</option>
                </select>
              </div>
            </div>

            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>
                子网掩码（支持点分十进制如 255.255.255.0 或 CIDR 前缀如 /24）
              </div>
              <input
                className="input"
                placeholder="255.255.255.0"
                value={draft.subnet_mask}
                onChange={(e) => updateDraft({ ...draft, subnet_mask: e.target.value })}
              />
            </div>

            {/* 实时子网信息条 */}
            <div
              style={{
                padding: "8px 10px",
                borderRadius: 8,
                background: "var(--bg-input)",
                fontSize: 11.5,
                color: "var(--text-secondary)",
                display: "flex",
                flexWrap: "wrap",
                gap: "6px 14px",
              }}
            >
              <span>子网段：<strong>{subnetPreview.networkCidr}</strong></span>
              <span>广播地址：<strong>{subnetPreview.broadcastIp}</strong></span>
              <span>网段容量：<strong>{subnetPreview.usableHosts}</strong> 台</span>
              {draft.dhcp_enabled && (
                <span>分配池可用：<strong>{subnetPreview.poolCount}</strong> 个 IP</span>
              )}
            </div>

            <div className="switch-row">
              <div>
                <div className="switch-label" style={{ fontSize: 13 }}>启用内置 DHCP 服务器自动分配 IP</div>
                <div className="switch-desc">
                  关闭时仅配置网卡静态 IP 与转发（适用于旁路由或客户端手动设置静态 IP）
                </div>
              </div>
              <button
                className={`toggle ${draft.dhcp_enabled ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, dhcp_enabled: !draft.dhcp_enabled })}
              />
            </div>

            {draft.dhcp_enabled && (
              <>
                <div className="grid-2" style={{ gap: 10 }}>
                  <div>
                    <div style={{ fontSize: 12, marginBottom: 4 }}>DHCP 分配起始 IP</div>
                    <input
                      className="input"
                      placeholder="192.168.50.100"
                      value={draft.dhcp_start}
                      onChange={(e) => updateDraft({ ...draft, dhcp_start: e.target.value })}
                    />
                  </div>
                  <div>
                    <div style={{ fontSize: 12, marginBottom: 4 }}>DHCP 分配结束 IP</div>
                    <input
                      className="input"
                      placeholder="192.168.50.200"
                      value={draft.dhcp_end}
                      onChange={(e) => updateDraft({ ...draft, dhcp_end: e.target.value })}
                    />
                  </div>
                </div>

                <div className="grid-2" style={{ gap: 10 }}>
                  <div>
                    <div style={{ fontSize: 12, marginBottom: 4 }}>地址租期（小时，1–168）</div>
                    <input
                      type="number"
                      min={1}
                      max={168}
                      className="input"
                      value={leaseHours}
                      onChange={(e) => {
                        const h = Math.max(1, Math.min(168, Number(e.target.value) || 24));
                        updateDraft({ ...draft, lease_secs: h * 3600 });
                      }}
                    />
                  </div>
                  <div>
                    <div style={{ fontSize: 12, marginBottom: 4 }}>下发主 DNS（留空默认网关 IP）</div>
                    <input
                      className="input"
                      placeholder={`默认 ${draft.gateway_ip || "192.168.50.1"}（推荐，走 Weige DNS）`}
                      value={draft.dns_primary}
                      onChange={(e) => updateDraft({ ...draft, dns_primary: e.target.value })}
                    />
                  </div>
                </div>

                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>下发备用 DNS（可选，透明代理模式建议留空）</div>
                  <input
                    className="input"
                    placeholder="可选，例如 223.5.5.5"
                    value={draft.dns_secondary}
                    onChange={(e) => updateDraft({ ...draft, dns_secondary: e.target.value })}
                  />
                </div>
              </>
            )}

            {/* 校验错误与提醒 */}
            {subnetPreview.errors.length > 0 && (
              <div
                style={{
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "rgba(220, 38, 38, 0.08)",
                  border: "1px solid var(--danger)",
                  fontSize: 12,
                  color: "var(--danger)",
                  lineHeight: 1.5,
                }}
              >
                {subnetPreview.errors.map((err, idx) => (
                  <div key={idx} className="row-gap" style={{ gap: 6 }}>
                    <AlertTriangle size={13} style={{ flexShrink: 0 }} />
                    <span>{err}</span>
                  </div>
                ))}
              </div>
            )}

            {subnetPreview.warnings.length > 0 && subnetPreview.errors.length === 0 && (
              <div
                style={{
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "rgba(217, 119, 6, 0.08)",
                  border: "1px solid var(--warning)",
                  fontSize: 12,
                  color: "var(--text-primary)",
                  lineHeight: 1.5,
                }}
              >
                {subnetPreview.warnings.map((w, idx) => (
                  <div key={idx}>{w}</div>
                ))}
              </div>
            )}

            <div className="row-gap" style={{ justifyContent: "flex-end", marginTop: 4 }}>
              <button
                type="button"
                className="btn"
                disabled={busy !== null}
                onClick={handleSaveDraft}
              >
                <Save size={14} />
                保存配置
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy !== null || !status.is_admin || !subnetPreview.valid}
                onClick={handleStartRouter}
              >
                <Play size={14} />
                {busy === "start"
                  ? "应用中..."
                  : isRunning
                  ? "应用修改并重启路由器"
                  : "启动路由器"}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* 下半区：实时已分配设备表 + 静态 IP 绑定 */}
      <div className="grid-2" style={{ alignItems: "start" }}>
        {/* 已接入设备（DHCP 租约表） */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 10 }}>
            <span className="row-gap">
              <Laptop size={16} />
              <span>已分配设备（DHCP 租约）</span>
            </span>
            <span className="badge">{routerStatus?.leases.length ?? 0} 台在线</span>
          </div>

          {!isRunning ? (
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", padding: "8px 0" }}>
              启动路由器后，通过 DHCP 自动获取 IP 的设备将实时显示在此处。
            </div>
          ) : (routerStatus?.leases.length ?? 0) === 0 ? (
            <div style={{ fontSize: 12.5, color: "var(--text-secondary)", padding: "8px 0" }}>
              暂无已分配设备；请将其他设备通过网线或交换机接入网卡「{routerStatus?.interface_name}」并设为自动获取 IP (DHCP)。
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {routerStatus!.leases.map((lease) => (
                <div
                  key={`${lease.mac}_${lease.ip}`}
                  style={{
                    padding: "8px 10px",
                    borderRadius: 8,
                    background: "var(--bg-input)",
                    fontSize: 12,
                  }}
                >
                  <div className="row-between" style={{ marginBottom: 4 }}>
                    <strong>{lease.hostname || "未知设备"}</strong>
                    <div className="row-gap" style={{ gap: 6 }}>
                      <code style={{ fontWeight: 600 }}>{lease.ip}</code>
                      <span className={`badge ${lease.is_static ? "badge-accent" : "badge-ok"}`}>
                        {lease.is_static ? "静态绑定" : "动态分配"}
                      </span>
                    </div>
                  </div>
                  <div className="row-between" style={{ color: "var(--text-secondary)", fontSize: 11.5 }}>
                    <span>
                      MAC: {lease.mac} · 剩余租期: {formatRemainingTime(lease.expires_at)}
                    </span>
                    <div className="row-gap" style={{ gap: 4 }}>
                      {!lease.is_static && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ padding: "2px 6px", fontSize: 11 }}
                          onClick={() => handlePinDynamicLease(lease.mac, lease.ip, lease.hostname)}
                        >
                          设为固定 IP
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        style={{ padding: "2px 6px", fontSize: 11 }}
                        onClick={() => handleReleaseLease(lease.mac)}
                      >
                        释放
                      </button>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* 静态 IP 绑定（MAC -> 固定 IP） */}
        <div className="card">
          <div className="card-title" style={{ marginBottom: 10 }}>
            <span>静态 IP 绑定（MAC → 固定 IP，可选）</span>
            <span className="badge">{draft.static_leases.length} 条</span>
          </div>

          <div className="row-gap" style={{ marginBottom: 10, alignItems: "stretch" }}>
            <input
              className="input"
              style={{ flex: "1.4 1 130px", minWidth: 0, fontSize: 12 }}
              placeholder="MAC (如 AA:BB:CC:DD:EE:FF)"
              value={newMac}
              onChange={(e) => setNewMac(e.target.value)}
            />
            <input
              className="input"
              style={{ flex: "1 1 110px", minWidth: 0, fontSize: 12 }}
              placeholder="固定 IP (如 192.168.50.10)"
              value={newStaticIp}
              onChange={(e) => setNewStaticIp(e.target.value)}
            />
            <input
              className="input"
              style={{ flex: "0.9 1 90px", minWidth: 0, fontSize: 12 }}
              placeholder="设备备注"
              value={newStaticNote}
              onChange={(e) => setNewStaticNote(e.target.value)}
            />
            <button type="button" className="btn btn-sm btn-primary" onClick={handleAddStaticLease}>
              <Plus size={13} />
              添加
            </button>
          </div>

          {draft.static_leases.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              暂无静态绑定；适合给游戏主机（PS5 / Switch）、NAS 或固定电脑分配永不变动的局域网 IP。
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {draft.static_leases.map((item, idx) => (
                <div
                  key={`${item.mac}_${idx}`}
                  className="row-between"
                  style={{
                    padding: "6px 10px",
                    borderRadius: 8,
                    background: "var(--bg-input)",
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>{item.ip}</strong>
                    <span style={{ color: "var(--text-secondary)", marginLeft: 8 }}>{item.mac}</span>
                    {item.note && (
                      <span className="badge" style={{ marginLeft: 8 }}>{item.note}</span>
                    )}
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-danger"
                    style={{ padding: "2px 6px" }}
                    onClick={() =>
                      updateDraft((prev) => ({
                        ...prev,
                        static_leases: prev.static_leases.filter((_, i) => i !== idx),
                      }))
                    }
                  >
                    <Trash2 size={12} />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
