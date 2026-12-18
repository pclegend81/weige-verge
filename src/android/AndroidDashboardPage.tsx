import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Bot,
  Check,
  ChevronRight,
  FileCode2,
  Gauge,
  Moon,
  Network,
  Play,
  Power,
  RefreshCw,
  ScrollText,
  Shield,
  ShieldCheck,
  Sparkles,
  Stethoscope,
  Sun,
} from "lucide-react";
import {
  apiGetProxies,
  apiTestGroupDelay,
  isPreviewMockMode,
  runNetworkDiagnostics,
} from "../services/tauri";
import { APP_VERSION } from "../version";
import { formatBytes } from "../utils/format";
import type {
  AiNodeCandidate,
  AppConfig,
  ConnectionsResponse,
  DiagnosticsReport,
  NavTab,
  ProfileItem,
  ProxyInfo,
  RuntimeStatus,
} from "../types/weige";
import type { translations } from "../i18n/translations";

interface AndroidDashboardPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  status: RuntimeStatus;
  activeProfile: ProfileItem | null;
  connections: ConnectionsResponse | null;
  aiCandidates: AiNodeCandidate[];
  customRulesCount: number;
  isActive: boolean;
  onNavigate: (tab: NavTab) => void;
  onToggleTun: (enable: boolean) => void;
  onStartCore: () => void;
  onStopCore: () => void;
  onRestartCore: () => void;
  onChangeMode: (mode: "rule" | "global" | "direct") => void;
  onToggleThemeQuick: () => void;
  onToggleOverseasProxyDns: (enable: boolean) => void;
  onToggleAdBlock: (enable: boolean) => void;
  onSetAiRouting: (enabled: boolean, aiNode: string | null) => void;
  onUpdateActiveProfile: () => void;
  onRefreshState: () => Promise<void>;
  registerBackHandler: (fn: (() => boolean) | null) => void;
  busyAction: string | null;
  notify: (msg: string) => void;
}

const GROUP_TYPES = new Set([
  "Selector",
  "URLTest",
  "Fallback",
  "LoadBalance",
  "Relay",
]);

function resolveDelay(
  proxies: Record<string, ProxyInfo>,
  name: string,
  depth = 0
): number | null {
  if (!name || depth > 3) return null;
  const info = proxies[name];
  if (!info) return null;
  if (info.history && info.history.length > 0) {
    return info.history[info.history.length - 1].delay;
  }
  if (info.now) {
    return resolveDelay(proxies, info.now, depth + 1);
  }
  return null;
}

function delayTone(delay: number | null): string {
  if (delay === null) return "";
  if (delay <= 0) return "err";
  if (delay < 180) return "ok";
  if (delay < 480) return "warn";
  return "err";
}

export const AndroidDashboardPage: React.FC<AndroidDashboardPageProps> = ({
  t,
  config,
  status,
  activeProfile,
  connections,
  aiCandidates,
  customRulesCount,
  isActive,
  onNavigate,
  onToggleTun,
  onStopCore,
  onRestartCore,
  onChangeMode,
  onToggleThemeQuick,
  onToggleOverseasProxyDns,
  onToggleAdBlock,
  onSetAiRouting,
  onUpdateActiveProfile,
  onRefreshState,
  registerBackHandler,
  busyAction,
  notify,
}) => {
  const [proxies, setProxies] = useState<Record<string, ProxyInfo>>({});
  const [testingSpeed, setTestingSpeed] = useState(false);
  const [diagReport, setDiagReport] = useState<DiagnosticsReport | null>(null);
  const [nodeSheetOpen, setNodeSheetOpen] = useState(false);
  const [modeSheetOpen, setModeSheetOpen] = useState(false);
  const [nodeSearch, setNodeSearch] = useState("");

  useEffect(() => {
    if (!isActive) return;
    if (nodeSheetOpen || modeSheetOpen) {
      registerBackHandler(() => {
        setNodeSheetOpen(false);
        setModeSheetOpen(false);
        return true;
      });
    } else {
      registerBackHandler(null);
    }
    return () => registerBackHandler(null);
  }, [isActive, nodeSheetOpen, modeSheetOpen, registerBackHandler]);

  const loadProxies = useCallback(async () => {
    if (!status.core_running) {
      setProxies({});
      return;
    }
    try {
      const data = await apiGetProxies();
      setProxies(data);
    } catch {
      // core warming up
    }
  }, [status.core_running]);

  useEffect(() => {
    if (isActive) {
      loadProxies();
    }
  }, [
    isActive,
    loadProxies,
    config.mode,
    config.current_profile_id,
    config.merged_profile_ids,
    config.ai_node,
  ]);

  const selectableGroups = useMemo(() => {
    const all = Object.values(proxies).filter(
      (p) => GROUP_TYPES.has(p.type) && Array.isArray(p.all) && p.all.length > 0
    );
    if (config.mode === "global") {
      return all.sort((a, b) => (a.name === "GLOBAL" ? -1 : b.name === "GLOBAL" ? 1 : 0));
    }
    return all
      .filter((g) => g.name !== "GLOBAL")
      .sort((a, b) => {
        if (a.type === "Selector" && b.type !== "Selector") return -1;
        if (a.type !== "Selector" && b.type === "Selector") return 1;
        return 0;
      });
  }, [proxies, config.mode]);

  const activeGroupName = useMemo(() => {
    const nonAi = selectableGroups.find(
      (g) => g.name !== "Weige AI 专线" && g.name !== "Weige AI 自动优选"
    );
    return (nonAi || selectableGroups[0])?.name || "";
  }, [selectableGroups]);

  const activeGroupInfo = activeGroupName ? proxies[activeGroupName] : undefined;

  const resolvedCurrentNode = useMemo(() => {
    if (!status.core_running) return "";
    const target =
      config.mode === "global"
        ? proxies["GLOBAL"]?.now
        : activeGroupInfo?.now || proxies["Weige AI 专线"]?.now;
    if (!target) return "";
    const inner = proxies[target];
    if (inner && GROUP_TYPES.has(inner.type) && inner.now) {
      return inner.now;
    }
    return target;
  }, [status.core_running, config.mode, proxies, activeGroupInfo]);

  const resolvedCurrentDelay = useMemo(() => {
    if (!status.core_running) return null;
    if (config.ai_node) return resolveDelay(proxies, config.ai_node);
    const key =
      config.mode === "global"
        ? proxies["GLOBAL"]?.now || "Weige AI 自动优选"
        : activeGroupInfo?.now || "Weige AI 自动优选";
    return key ? resolveDelay(proxies, key) : null;
  }, [status.core_running, config.ai_node, config.mode, proxies, activeGroupInfo]);

  const aiAutoNow = proxies["Weige AI 自动优选"]?.now;
  const currentAiLabel = config.ai_node
    ? config.ai_node
    : aiAutoNow
    ? `自动优选（${aiAutoNow}）`
    : "自动优选海外节点";

  const filteredCandidates = useMemo(() => {
    const q = nodeSearch.trim().toLowerCase();
    if (!q) return aiCandidates;
    return aiCandidates.filter(
      (c) =>
        c.name.toLowerCase().includes(q) ||
        (c.region?.toLowerCase().includes(q) ?? false)
    );
  }, [aiCandidates, nodeSearch]);

  const activeDiag = diagReport;

  const handleHeroClick = () => {
    if (busyAction === "tun" || busyAction === "core") return;
    if (status.vpn_active) {
      onStopCore();
      return;
    }
    if (status.private_dns_active) {
      const serverLabel = status.private_dns_server || "自动 DoT (853)";
      const ok = window.confirm(
        `检测到 Android 系统「私人 DNS (${serverLabel})」处于开启状态，可能会绕过代理接管导致 YouTube / 外网加载超时。\n\n建议先在「系统设置 → 网络与互联网 → 私人 DNS」设为关闭后再启动。是否仍继续启动 VPN？`
      );
      if (!ok) return;
    }
    onToggleTun(true);
  };

  const handleSpeedTest = async () => {
    if (!status.core_running) {
      notify("请先点击顶部卡片启动 Weige VPN");
      return;
    }
    const primaryTarget = proxies["Weige AI 专线"] ? "Weige AI 专线" : activeGroupName;
    setTestingSpeed(true);
    try {
      if (primaryTarget) {
        await apiTestGroupDelay(primaryTarget, "http://www.gstatic.com/generate_204", 4000);
        await loadProxies();
      }
      const diag = await runNetworkDiagnostics();
      setDiagReport(diag);
      const okCount = diag.checks.filter((c) => c.reachable).length;
      const ct = diag.content_test;
      const speedText = ct
        ? ct.success
          ? ` · 实测 ${ct.speed_kbps} KB/s`
          : " · 下载失败"
        : "";
      notify(`检测完成：${okCount}/${diag.checks.length} 站点可达${speedText}`);
    } catch (e) {
      notify(String(e));
    } finally {
      setTestingSpeed(false);
    }
  };

  // Active profile quota calculations
  const extra = activeProfile?.extra;
  const usedBytes = extra ? extra.upload + extra.download : 0;
  const totalBytes = extra?.total ?? 0;
  const quotaPct = totalBytes > 0 ? Math.min(100, Math.round((usedBytes / totalBytes) * 100)) : 0;
  const remainBytes = totalBytes > usedBytes ? totalBytes - usedBytes : 0;
  const isDark =
    config.theme === "dark" ||
    (config.theme === "system" &&
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-color-scheme: dark)").matches);

  const heroClass = status.vpn_active
    ? "running"
    : status.core_running
    ? "local"
    : "stopped";

  const isMerged = (config.merged_profile_ids?.length ?? 0) >= 2;
  const allCandidatesTimeout =
    status.core_running &&
    !config.overseas_proxy_dns &&
    aiCandidates.length > 0 &&
    aiCandidates.some((c) => resolveDelay(proxies, c.name) === 0) &&
    aiCandidates.every((c) => {
      const d = resolveDelay(proxies, c.name);
      return d === null || d <= 0;
    });

  return (
    <>
      {/* Classic Android Clash Top AppBar */}
      <header className="ac-appbar">
        <div className="ac-appbar-left">
          <img
            src="/app-icon.png"
            alt="Weige"
            style={{ width: 32, height: 32, borderRadius: 10, flexShrink: 0 }}
          />
          <span className="ac-appbar-title">{t.appName}</span>
          <span
            className="ac-mode-pill"
            style={{ marginLeft: 6, fontSize: 11, padding: "2px 8px" }}
          >
            v{status.app_version || APP_VERSION}
          </span>
          {isPreviewMockMode() && (
            <span className="ac-mode-pill" style={{ marginLeft: 6, color: "var(--warning)" }}>
              预览模式
            </span>
          )}
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="ac-mode-pill"
            onClick={() => setModeSheetOpen(true)}
          >
            {t.mode[config.mode]}模式
          </button>
          <button
            type="button"
            className="ac-icon-btn"
            aria-label="切换浅色/深色主题"
            onClick={onToggleThemeQuick}
          >
            {isDark ? <Sun size={19} /> : <Moon size={19} />}
          </button>
          <button
            type="button"
            className="ac-icon-btn"
            aria-label="刷新状态"
            onClick={() => {
              onRefreshState();
              loadProxies();
              notify("状态已刷新");
            }}
          >
            <RefreshCw size={18} />
          </button>
        </div>
      </header>

      <div className="ac-body with-bottom-nav">
        {/* 1. Iconic Clash for Android Big Hero Start/Stop Card */}
        <div
          role="button"
          tabIndex={0}
          className={`ac-hero-card ${heroClass}`}
          onClick={handleHeroClick}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") handleHeroClick();
          }}
        >
          <div className="ac-hero-icon-circle">
            {busyAction === "tun" || busyAction === "core" ? (
              <RefreshCw size={24} className="ac-spin" />
            ) : status.vpn_active ? (
              <ShieldCheck size={26} />
            ) : status.core_running ? (
              <Power size={24} />
            ) : (
              <Play size={24} style={{ marginLeft: 2 }} />
            )}
          </div>

          <div className="ac-hero-content">
            <div className="ac-hero-title-row">
              <span className="ac-hero-title">
                {busyAction === "tun" || busyAction === "core"
                  ? "正在切换..."
                  : status.vpn_active
                  ? "运行中"
                  : status.core_running
                  ? "本地代理运行中"
                  : "已停止"}
              </span>
              {status.vpn_active && <span className="ac-hero-pill">VPN 接管</span>}
            </div>
            <div className="ac-hero-sub">
              {status.vpn_active
                ? connections
                  ? `↑ ${formatBytes(connections.uploadTotal)} · ↓ ${formatBytes(
                      connections.downloadTotal
                    )} · ${connections.connections?.length ?? 0} 连接`
                  : "点击停止 Weige VPN 接管"
                : status.core_running
                ? `端口 ${config.mixed_port} 已就绪 · 点击切换为全局 VPN`
                : status.last_error
                ? status.last_error
                : "点击启动 Weige VPN"}
            </div>
          </div>

          {status.core_running && (
            <button
              type="button"
              className="ac-hero-restart-btn"
              title="重启内核"
              aria-label="重启内核"
              onClick={(e) => {
                e.stopPropagation();
                onRestartCore();
              }}
            >
              <RefreshCw size={17} />
            </button>
          )}
        </div>

        {/* 2. Classic Clash Main Cards: Proxies & Profiles */}
        <div
          className="ac-card ac-card-clickable"
          onClick={() => onNavigate("proxies")}
        >
          <div className="ac-menu-row">
            <div className="ac-menu-icon">
              <Network size={21} />
            </div>
            <div className="ac-menu-text">
              <div className="ac-menu-title">
                <span>代理</span>
                <span className="badge badge-accent">{t.mode[config.mode]}</span>
                {resolvedCurrentDelay !== null && resolvedCurrentDelay > 0 && (
                  <span className={`ac-delay-tag ${delayTone(resolvedCurrentDelay)}`}>
                    {resolvedCurrentDelay} ms
                  </span>
                )}
              </div>
              <div className="ac-menu-sub">
                {status.core_running
                  ? resolvedCurrentNode || currentAiLabel
                  : "点击查看节点组、多订阅聚合与双跳链式代理"}
              </div>
            </div>
            <ChevronRight size={18} style={{ color: "var(--m3-text-sub)", flexShrink: 0 }} />
          </div>
        </div>

        <div
          className="ac-card ac-card-clickable"
          onClick={() => onNavigate("profiles")}
        >
          <div className="ac-menu-row">
            <div className="ac-menu-icon green">
              <FileCode2 size={21} />
            </div>
            <div className="ac-menu-text">
              <div className="ac-menu-title">
                <span>配置</span>
                {isMerged && (
                  <span className="badge badge-accent">
                    已聚合 {config.merged_profile_ids.length} 份
                  </span>
                )}
              </div>
              <div className="ac-menu-sub">
                {activeProfile
                  ? extra && totalBytes > 0
                    ? `${activeProfile.name} · 剩 ${formatBytes(remainBytes)} / ${formatBytes(totalBytes)}`
                    : activeProfile.name
                  : "点击导入订阅或新建配置"}
              </div>
            </div>
            {activeProfile?.profile_type === "remote" && (
              <button
                type="button"
                className="ac-icon-btn"
                style={{ width: 34, height: 34 }}
                disabled={busyAction === "update-profile"}
                aria-label="更新当前订阅"
                onClick={(e) => {
                  e.stopPropagation();
                  onUpdateActiveProfile();
                }}
              >
                <RefreshCw
                  size={16}
                  className={busyAction === "update-profile" ? "ac-spin" : ""}
                />
              </button>
            )}
            <ChevronRight size={18} style={{ color: "var(--m3-text-sub)", flexShrink: 0 }} />
          </div>
          {extra && totalBytes > 0 && (
            <div className="ac-progress-track">
              <div
                className="ac-progress-fill"
                style={{
                  width: `${quotaPct}%`,
                  background:
                    quotaPct >= 95
                      ? "var(--danger)"
                      : quotaPct >= 80
                      ? "var(--warning)"
                      : "var(--m3-primary)",
                }}
              />
            </div>
          )}
        </div>

        {/* 3. Node Selector & Diagnostics Card */}
        <div className="ac-section-label">节点选择与出口测速</div>
        <div className="ac-card">
          <div className="row-between" style={{ marginBottom: 10 }}>
            <span className="row-gap" style={{ fontWeight: 700, fontSize: 15 }}>
              <Sparkles size={17} color="var(--m3-primary)" />
              AI 专线与出口节点
            </span>
          </div>

          {/* Tappable Node Selector Row -> opens Mobile Bottom Sheet */}
          <button
            type="button"
            onClick={() => setNodeSheetOpen(true)}
            style={{
              width: "100%",
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 8,
              padding: "10px 12px",
              borderRadius: 12,
              border: "1px solid var(--m3-outline)",
              background: "var(--m3-surface-2)",
              color: "var(--m3-text)",
              fontSize: 13,
              fontWeight: 600,
              cursor: "pointer",
              marginBottom: 10,
              textAlign: "left",
            }}
          >
            <span
              style={{
                flex: 1,
                minWidth: 0,
                whiteSpace: "nowrap",
                overflow: "hidden",
                textOverflow: "ellipsis",
              }}
            >
              出口节点：{currentAiLabel}
            </span>
            <span className="row-gap" style={{ flexShrink: 0, gap: 6 }}>
              {resolvedCurrentDelay !== null && resolvedCurrentDelay > 0 && (
                <span className={`ac-delay-tag ${delayTone(resolvedCurrentDelay)}`}>
                  {resolvedCurrentDelay} ms
                </span>
              )}
              <ChevronRight size={15} color="var(--m3-text-sub)" />
            </span>
          </button>

          <button
            type="button"
            className="btn btn-primary"
            style={{ width: "100%", borderRadius: 12, padding: "10px 10px" }}
            disabled={!status.core_running || testingSpeed}
            onClick={handleSpeedTest}
          >
            <Gauge size={14} />
            {testingSpeed ? "测速中..." : "测速与检测"}
          </button>

          {allCandidatesTimeout && (
            <div
              className="row-between"
              style={{
                marginTop: 10,
                padding: "8px 10px",
                borderRadius: 10,
                background: "var(--warning-soft)",
                fontSize: 12,
                gap: 8,
              }}
            >
              <span style={{ color: "var(--warning)" }}>
                节点全部超时，建议开启防污染加密 DNS
              </span>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={busyAction === "dns"}
                onClick={() => onToggleOverseasProxyDns(true)}
              >
                开启
              </button>
            </div>
          )}

          {status.private_dns_active && (
            <div
              style={{
                marginTop: 10,
                padding: "8px 10px",
                borderRadius: 10,
                background: "var(--warning-soft)",
                fontSize: 12,
                color: "var(--warning)",
                lineHeight: 1.5,
              }}
            >
              检测到系统已开启「私人 DNS」
              {status.private_dns_server ? `（${status.private_dns_server}）` : ""}
              ，可能使用 DoT 853 绕过代理 DNS 导致外网打不开。如遇断网请到手机设置中将私人 DNS 改为「关闭」。
            </div>
          )}

          {activeDiag && (
            <div
              style={{
                marginTop: 10,
                paddingTop: 10,
                borderTop: "1px solid var(--m3-outline)",
                display: "flex",
                flexWrap: "wrap",
                gap: 6,
              }}
            >
              <span className="badge badge-accent">
                出口：{activeDiag.exit_ip || "未测得"}
                {activeDiag.exit_country_code ? ` (${activeDiag.exit_country_code})` : ""}
              </span>
              {activeDiag.content_test && (
                <span
                  className={`badge ${
                    activeDiag.content_test.success ? "badge-ok" : "badge-err"
                  }`}
                >
                  {activeDiag.content_test.success
                    ? `${activeDiag.content_test.speed_kbps} KB/s`
                    : "下载失败"}
                </span>
              )}
              {activeDiag.checks.map((ck) => (
                <span
                  key={ck.name}
                  className={`badge ${ck.reachable ? "badge-ok" : "badge-err"}`}
                >
                  {ck.name}: {ck.reachable ? `${ck.latency_ms}ms` : "失败"}
                </span>
              ))}
            </div>
          )}
        </div>

        {/* 4. Quick Takeover Switches */}
        <div className="ac-section-label">流量接管控制</div>
        <div className="ac-card">
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <Bot size={15} />
                AI 服务专线分流
              </div>
              <div className="switch-desc">
                Antigravity / Claude / Gemini / ChatGPT 自动走海外可用节点
                {config.ai_route_enabled && config.mode === "global" && (
                  <div style={{ color: "var(--warning)", marginTop: 4 }}>
                    全局模式下分流会被跳过{" "}
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      style={{ padding: "2px 8px", fontSize: 11, marginLeft: 4 }}
                      onClick={() => onChangeMode("rule")}
                    >
                      切回规则
                    </button>
                  </div>
                )}
              </div>
            </div>
            <button
              type="button"
              className={`toggle ${config.ai_route_enabled ? "on" : ""}`}
              disabled={busyAction === "ai"}
              onClick={() => onSetAiRouting(!config.ai_route_enabled, config.ai_node)}
              aria-label="AI 服务专线分流"
            />
          </div>

          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">Android VPN 全局接管</div>
              <div className="switch-desc">
                关闭后可仅以本地代理端口 ({config.mixed_port}) 运行
              </div>
            </div>
            <button
              type="button"
              className={`toggle ${status.vpn_active ? "on" : ""}`}
              disabled={busyAction === "tun"}
              onClick={() => onToggleTun(!status.vpn_active)}
              aria-label="Android VPN 全局接管"
            />
          </div>

          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">节点防污染加密 DNS (DoH / DoT)</div>
              <div className="switch-desc">
                阿里 223.5.5.5 / 223.6.6.6 加密解析节点域名，防止 UDP 污染
              </div>
            </div>
            <button
              type="button"
              className={`toggle ${config.overseas_proxy_dns ? "on" : ""}`}
              disabled={busyAction === "dns"}
              onClick={() => onToggleOverseasProxyDns(!config.overseas_proxy_dns)}
              aria-label="节点防污染加密 DNS"
            />
          </div>

          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">基础去广告 (DNS / 广告 SDK 拦截)</div>
              <div className="switch-desc">
                拦截穿山甲/优量汇/百度/厂商广告域名，含 Unbreak 防误杀白名单
              </div>
            </div>
            <button
              type="button"
              className={`toggle ${(config.ad_block_enabled ?? true) ? "on" : ""}`}
              disabled={busyAction === "adblock"}
              onClick={() => onToggleAdBlock(!(config.ad_block_enabled ?? true))}
              aria-label="基础去广告"
            />
          </div>
        </div>

        {/* 5. Clash Secondary Tools Grid (Rules / Connections / Logs / Diagnostics) */}
        <div className="ac-section-label">工具与监控</div>
        <div className="ac-tool-grid">
          <button
            type="button"
            className="ac-tool-tile"
            onClick={() => onNavigate("rules")}
          >
            <div className="ac-tool-tile-icon">
              <Shield size={18} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="ac-tool-tile-title">分流规则</div>
              <div className="ac-tool-tile-sub">
                {customRulesCount > 0 ? `${customRulesCount} 条自定义` : "规则 / QX 导入"}
              </div>
            </div>
          </button>

          <button
            type="button"
            className="ac-tool-tile"
            onClick={() => onNavigate("connections")}
          >
            <div className="ac-tool-tile-icon">
              <Activity size={18} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="ac-tool-tile-title">实时连接</div>
              <div className="ac-tool-tile-sub">
                {status.core_running
                  ? `${connections?.connections?.length ?? 0} 个活跃`
                  : "内核未启动"}
              </div>
            </div>
          </button>

          <button
            type="button"
            className="ac-tool-tile"
            onClick={() => onNavigate("logs")}
          >
            <div className="ac-tool-tile-icon">
              <ScrollText size={18} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="ac-tool-tile-title">内核日志</div>
              <div className="ac-tool-tile-sub">实时事件流</div>
            </div>
          </button>

          <button
            type="button"
            className="ac-tool-tile"
            onClick={() => onNavigate("diagnostics")}
          >
            <div className="ac-tool-tile-icon">
              <Stethoscope size={18} />
            </div>
            <div style={{ minWidth: 0 }}>
              <div className="ac-tool-tile-title">网络预检</div>
              <div className="ac-tool-tile-sub">出口与网站测速</div>
            </div>
          </button>
        </div>
      </div>

      {/* Bottom Sheet: Proxy Mode Picker */}
      {modeSheetOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setModeSheetOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">切换代理模式</div>
            {(
              [
                { id: "rule", label: "规则模式 (Rule)", desc: "按分流规则与 AI 专线自动路由（推荐）" },
                { id: "global", label: "全局模式 (Global)", desc: "所有流量强制走 GLOBAL 节点" },
                { id: "direct", label: "直连模式 (Direct)", desc: "所有流量直接连接，不经过代理节点" },
              ] as const
            ).map((m) => (
              <button
                key={m.id}
                type="button"
                className="ac-sheet-action-btn"
                style={{
                  background: config.mode === m.id ? "var(--m3-primary-container)" : undefined,
                  justifyContent: "space-between",
                }}
                onClick={() => {
                  onChangeMode(m.id);
                  setModeSheetOpen(false);
                }}
              >
                <div>
                  <div style={{ fontWeight: 600 }}>{m.label}</div>
                  <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>{m.desc}</div>
                </div>
                {config.mode === m.id && <Check size={18} color="var(--m3-primary)" />}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Bottom Sheet: AI / Primary Node Picker */}
      {nodeSheetOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setNodeSheetOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">
              <span>选择 AI 与主出口节点</span>
              <span style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>
                共 {aiCandidates.length} 个
              </span>
            </div>
            <input
              className="input"
              placeholder="搜索节点名称或地区 (US / JP / SG)..."
              value={nodeSearch}
              onChange={(e) => setNodeSearch(e.target.value)}
            />
            <div style={{ display: "flex", flexDirection: "column", gap: 4, maxHeight: "54dvh", overflowY: "auto" }}>
              <button
                type="button"
                className="ac-sheet-action-btn"
                style={{
                  background: !config.ai_node ? "var(--m3-primary-container)" : undefined,
                  justifyContent: "space-between",
                  padding: "11px 12px",
                }}
                onClick={() => {
                  onSetAiRouting(config.ai_route_enabled, null);
                  setNodeSheetOpen(false);
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>
                    自动优选海外节点（美/日/新/台）
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--m3-text-sub)" }}>
                    {aiAutoNow ? `当前自动选定：${aiAutoNow}` : "自动避开不支持 AI 的地区"}
                  </div>
                </div>
                {!config.ai_node && <Check size={17} color="var(--m3-primary)" />}
              </button>

              {filteredCandidates.map((c) => {
                const selected = config.ai_node === c.name;
                const delay = resolveDelay(proxies, c.name);
                return (
                  <button
                    key={c.name}
                    type="button"
                    className="ac-sheet-action-btn"
                    style={{
                      background: selected ? "var(--m3-primary-container)" : undefined,
                      justifyContent: "space-between",
                      padding: "10px 12px",
                    }}
                    onClick={() => {
                      onSetAiRouting(config.ai_route_enabled, c.name);
                      setNodeSheetOpen(false);
                    }}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div
                        style={{
                          fontWeight: selected ? 700 : 500,
                          fontSize: 13.5,
                          whiteSpace: "nowrap",
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                        }}
                      >
                        {c.name}
                      </div>
                      <div className="row-gap" style={{ gap: 4, marginTop: 3 }}>
                        {c.region && <span className="badge">{c.region}</span>}
                        {c.is_chain && <span className="badge badge-accent">链式</span>}
                        {!c.eligible && <span className="badge badge-warn">不支持 AI</span>}
                      </div>
                    </div>
                    <div className="row-gap" style={{ flexShrink: 0, gap: 6 }}>
                      {delay !== null && (
                        <span className={`ac-delay-tag ${delayTone(delay)}`}>
                          {delay <= 0 ? "超时" : `${delay}ms`}
                        </span>
                      )}
                      {selected && <Check size={16} color="var(--m3-primary)" />}
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </>
  );
};
