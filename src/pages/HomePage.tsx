import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bot,
  ExternalLink,
  Gauge,
  Layers,
  Monitor,
  Power,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Smartphone,
  Sparkles,
} from "lucide-react";
import {
  apiGetProxies,
  apiTestGroupDelay,
  getEnvironmentSnapshot,
  getTroubleshootReport,
  runNetworkDiagnostics,
} from "../services/tauri";
import { APP_VERSION } from "../version";
import { NodeSelectWithSpeed, type NodeSpeedOption } from "../components/NodeSelectWithSpeed";
import { TroubleshootCard } from "../components/TroubleshootCard";
import { formatBytes } from "../utils/format";
import type {
  AiNodeCandidate,
  AppConfig,
  ConnectionsResponse,
  DiagnosticsReport,
  EnvironmentSnapshot,
  ProfileItem,
  ProxyInfo,
  RuntimeStatus,
  TroubleshootReport,
  TunPreflight,
} from "../types/weige";
import type { translations } from "../i18n/translations";

interface HomePageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  status: RuntimeStatus;
  activeProfile: ProfileItem | null;
  connections: ConnectionsResponse | null;
  preflight: TunPreflight | null;
  aiCandidates: AiNodeCandidate[];
  isActive?: boolean;
  onToggleSystemProxy: (enable: boolean) => void;
  onToggleTun: (enable: boolean) => void;
  onChangeMode: (mode: "rule" | "global" | "direct") => void;
  onToggleUiSimpleMode: (simple: boolean) => void;
  onToggleOverseasProxyDns: (enable: boolean) => void;
  onToggleAdBlock: (enable: boolean) => void;
  onToggleAutoMatchRegion: (enable: boolean) => void;
  onSetAiRouting: (enabled: boolean, aiNode: string | null) => void;
  onRefreshPreflight: () => void;
  onRestartAsAdmin: (opts: { autoTun?: boolean }) => void;
  onOpenCheckBrowser: () => void;
  onStartCore: () => void;
  onStopCore: () => void;
  onRestartCore: () => void;
  onUpdateActiveProfile: () => void;
  onTroubleshootAction?: (actionId: string) => void;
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

export const HomePage: React.FC<HomePageProps> = ({
  t,
  config,
  status,
  activeProfile,
  connections,
  preflight,
  aiCandidates,
  isActive = true,
  onToggleSystemProxy,
  onToggleTun,
  onChangeMode,
  onToggleUiSimpleMode,
  onToggleOverseasProxyDns,
  onToggleAdBlock,
  onToggleAutoMatchRegion,
  onSetAiRouting,
  onRefreshPreflight,
  onRestartAsAdmin,
  onOpenCheckBrowser,
  onStartCore,
  onStopCore,
  onRestartCore,
  onUpdateActiveProfile,
  onTroubleshootAction,
  busyAction,
  notify,
}) => {
  const isAndroid = status.platform === "android";
  const isWindows = status.platform === "windows";
  const isMacos = status.platform === "macos";
  const conflicts = preflight?.conflicts ?? [];
  const needElevationWarning = (isWindows || isMacos) && !status.is_admin;
  const tunBroken = !isAndroid && config.tun_mode && status.core_running && !status.tun_effective;

  const [proxies, setProxies] = useState<Record<string, ProxyInfo>>({});
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<DiagnosticsReport | null>(null);
  const [envSnap, setEnvSnap] = useState<EnvironmentSnapshot | null>(null);
  const [troubleshootReport, setTroubleshootReport] = useState<TroubleshootReport | null>(null);
  const [troubleshootLoading, setTroubleshootLoading] = useState(false);
  const speedTestSeqRef = React.useRef(0);

  const loadTroubleshoot = useCallback(async () => {
    setTroubleshootLoading(true);
    try {
      const rep = await getTroubleshootReport();
      setTroubleshootReport(rep);
    } catch {
      // ignore
    } finally {
      setTroubleshootLoading(false);
    }
  }, []);

  const loadEnvSnap = useCallback(async () => {
    if (isAndroid) return;
    try {
      const snap = await getEnvironmentSnapshot();
      setEnvSnap(snap);
    } catch {
      // ignore
    }
  }, [isAndroid]);

  const loadProxiesSeqRef = React.useRef(0);
  const loadProxies = useCallback(async () => {
    const seq = ++loadProxiesSeqRef.current;
    if (!status.core_running) {
      setProxies({});
      return;
    }
    try {
      const data = await apiGetProxies();
      if (seq === loadProxiesSeqRef.current) {
        setProxies(data);
      }
    } catch {
      // core warming up
    }
  }, [status.core_running]);

  useEffect(() => {
    if (isActive) {
      loadProxies();
    }
  }, [isActive, loadProxies, config.mode, config.current_profile_id, config.merged_profile_ids, config.ai_node]);

  useEffect(() => {
    loadEnvSnap();
  }, [loadEnvSnap]);

  useEffect(() => {
    if (!isActive) return;
    loadTroubleshoot();
    const timer = setInterval(loadTroubleshoot, 6000);
    return () => clearInterval(timer);
  }, [
    isActive,
    loadTroubleshoot,
    status.core_running,
    status.last_error,
    status.system_proxy,
    status.tun_effective,
    config.mode,
    config.current_profile_id,
    config.overseas_proxy_dns,
  ]);

  const handleTroubleshootAction = (actionId: string) => {
    if (onTroubleshootAction) {
      onTroubleshootAction(actionId);
      return;
    }
    if (actionId === "switch_rule_mode") onChangeMode("rule");
    else if (actionId === "enable_overseas_dns") onToggleOverseasProxyDns(true);
    else if (actionId === "enable_system_proxy") onToggleSystemProxy(true);
    else if (actionId === "restart_admin_tun") onRestartAsAdmin({ autoTun: true });
    else if (actionId === "start_core") onStartCore();
  };

  const selectableGroups = useMemo(() => {
    const allGroups = Object.values(proxies).filter(
      (p) => GROUP_TYPES.has(p.type) && Array.isArray(p.all) && p.all.length > 0
    );
    if (config.mode === "global") {
      return allGroups.sort((a, b) =>
        a.name === "GLOBAL" ? -1 : b.name === "GLOBAL" ? 1 : 0
      );
    }
    return allGroups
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

  const aiOptions: NodeSpeedOption[] = useMemo(() => {
    const autoName = "Weige AI 自动优选";
    const autoGroup = proxies[autoName];
    const list: NodeSpeedOption[] = [
      {
        value: "",
        label: autoGroup?.now
          ? `自动优选海外节点（当前：${autoGroup.now}）`
          : "自动优选海外节点（美/日/新/台）",
        badge: "推荐",
        delay: resolveDelay(proxies, autoName),
      },
    ];
    for (const c of aiCandidates) {
      const tags: string[] = [];
      if (c.is_chain) tags.push("链式");
      if (c.region) tags.push(c.region);
      if (!c.eligible) tags.push("不支持 AI");
      list.push({
        value: c.name,
        label: c.name,
        badge: tags.length > 0 ? tags.join(" · ") : undefined,
        delay: resolveDelay(proxies, c.name),
      });
    }
    return list;
  }, [aiCandidates, proxies]);

  const resolvedCurrentNode = useMemo(() => {
    if (!status.core_running) return "";
    const target =
      config.mode === "global"
        ? proxies["GLOBAL"]?.now
        : activeGroupInfo?.now || proxies["Weige AI 专线"]?.now;
    if (!target) return "";
    const inner = proxies[target];
    if (inner && GROUP_TYPES.has(inner.type) && inner.now) {
      return `${target} → ${inner.now}`;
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

  const handleTestAllSpeed = async () => {
    if (!status.core_running) {
      notify("请先启动 Weige Core");
      return;
    }
    const seq = ++speedTestSeqRef.current;
    const primaryTarget = proxies["Weige AI 专线"] ? "Weige AI 专线" : activeGroupName;
    setTestingGroup(primaryTarget || "__diag__");
    try {
      if (primaryTarget) {
        await apiTestGroupDelay(
          primaryTarget,
          "https://www.gstatic.com/generate_204",
          4000
        );
        if (seq !== speedTestSeqRef.current) return;
        await loadProxies();
      }
      // 每次点击测速都同时执行真实内容下载吞吐测试与目标网站连通性检测
      const diag = await runNetworkDiagnostics();
      if (seq !== speedTestSeqRef.current) return;
      setDiagReport(diag);
      setEnvSnap(diag.env);
      const okCount = diag.checks.filter((c) => c.reachable).length;
      const ct = diag.content_test;
      const contentSummary = ct
        ? ct.success
          ? `内容实测 ${ct.speed_kbps} KB/s (${Math.round(ct.bytes_downloaded / 1024)} KB)`
          : "内容下载失败"
        : "";
      notify(
        `测速完成：网站检测 ${okCount}/${diag.checks.length} 可达${contentSummary ? " · " + contentSummary : ""}`
      );
      loadTroubleshoot();
    } catch (e) {
      if (seq === speedTestSeqRef.current) notify(String(e));
    } finally {
      if (seq === speedTestSeqRef.current) setTestingGroup(null);
    }
  };

  const activeDiag = diagReport;

  const homeTroubleshootReport = useMemo(() => {
    if (!troubleshootReport) return null;
    // 顶部横幅已展示缺管理员权限与冲突软件，首页诊断区去重展示
    const issues = troubleshootReport.issues.filter((issue) => {
      if (needElevationWarning && issue.id === "tun_need_admin") return false;
      if (conflicts.length > 0 && issue.id === "proxy_conflict") return false;
      return true;
    });

    const hasTimeoutIssue = issues.some(
      (i) =>
        i.id === "all_nodes_timeout" ||
        i.id === "current_node_timeout" ||
        i.id === "isp_entry_blocked"
    );

    // 同步前端测速与网站检测实时结果，防止节点全超时 / 网站全部失败时首页仍显示绿色“正常”
    const testedLeafOptions = aiOptions.filter(
      (o) => o.value !== "" && o.delay !== null && o.delay !== undefined
    );
    const okLeafOptions = testedLeafOptions.filter((o) => (o.delay ?? 0) > 0);
    if (
      status.core_running &&
      !hasTimeoutIssue &&
      testedLeafOptions.length > 0 &&
      okLeafOptions.length === 0
    ) {
      issues.unshift({
        id: "frontend_all_nodes_timeout",
        severity: "error",
        title: `当前订阅已测节点全部超时（${testedLeafOptions.length} 个不可用）`,
        cause:
          "当前组内已测试的节点延迟均为「超时」，可能是当地宽带运营商阻断了该机场入口 IP、节点整体失效或需要切换线路。",
        suggestion:
          "请到「订阅」页切换其他可用机场，或切手机热点对比测试；若尚未开启「节点防污染加密 DNS」，也可先开启重试。",
        evidence: testedLeafOptions.slice(0, 4).map((o) => `${o.label}：超时`),
        action_id: !config.overseas_proxy_dns ? "enable_overseas_dns" : "goto_profiles",
        action_label: !config.overseas_proxy_dns ? "开启防污染 DNS" : "去「订阅」切换机场",
      });
    } else if (
      status.core_running &&
      !hasTimeoutIssue &&
      resolvedCurrentDelay !== null &&
      resolvedCurrentDelay <= 0
    ) {
      issues.unshift({
        id: "frontend_current_node_timeout",
        severity: "error",
        title: `当前选中出口节点（${resolvedCurrentNode || "默认节点"}）测速超时`,
        cause: "当前正在使用的出口节点无响应，所有经由它的海外网页与 AI 请求都会超时。",
        suggestion: "建议到「代理」页切换绿色低延迟节点，或在「订阅」页更换其他机场。",
        evidence: resolvedCurrentNode ? [`${resolvedCurrentNode}：超时`] : [],
        action_id: "goto_proxies",
        action_label: "去「代理」切换节点",
      });
    }

    if (activeDiag) {
      const totalChecks = activeDiag.checks.length;
      const failedChecks = activeDiag.checks.filter((c) => !c.reachable);
      const okChecks = totalChecks - failedChecks.length;
      const contentFailed = activeDiag.content_test && !activeDiag.content_test.success;
      if (failedChecks.length > 0 || contentFailed) {
        const failedNames = failedChecks.slice(0, 4).map((c) => c.name).join("、");
        const allFailed = totalChecks > 0 && okChecks === 0;
        const sampleEv = failedChecks.slice(0, 3).map((c) => `${c.name}: ${c.detail}`);
        if (contentFailed && activeDiag.content_test) {
          sampleEv.push(`内容下载测试: ${activeDiag.content_test.detail}`);
        }
        issues.push({
          id: "diag_endpoints_failed",
          severity: allFailed || contentFailed ? "error" : "warn",
          title: allFailed
            ? `网站连通性检测全部失败（0/${totalChecks} 可达）`
            : `部分网站/内容检测未通过（失败 ${failedChecks.length}/${totalChecks} 项）`,
          cause: `${
            failedNames ? `不可达项目：${failedNames}` : "内容下载测速失败"
          }${
            resolvedCurrentDelay !== null && resolvedCurrentDelay <= 0
              ? "；同时当前节点测速显示超时，外网请求无法建立连接。"
              : "。请检查当前所选节点地区是否受支持或链接是否丢包。"
          }`,
          suggestion:
            allFailed
              ? "全部海外/AI 端点均无法连接，请优先在「订阅」切换其他机场，或去「代理」换一个绿色节点后再测。"
              : "若主要 AI 端点失败而内容下载正常，可能是所选节点地区不被支持（如 HK），请更换美/日/新/台节点。",
          evidence: sampleEv,
          action_id: allFailed ? "goto_profiles" : "goto_proxies",
          action_label: allFailed ? "去「订阅」切换机场" : "去「代理」换节点",
        });
      }
    }

    const hasError = issues.some((i) => i.severity === "error");
    const hasWarn = issues.some((i) => i.severity === "warn");
    return {
      ...troubleshootReport,
      overall_level: hasError ? "error" : hasWarn ? "warn" : "ok",
      summary:
        issues.length === 0
          ? troubleshootReport.summary
          : `发现 ${issues.length} 项异常原因（首要：${issues[0].title}）`,
      issues,
    };
  }, [
    troubleshootReport,
    needElevationWarning,
    conflicts.length,
    aiOptions,
    resolvedCurrentDelay,
    resolvedCurrentNode,
    status.core_running,
    config.overseas_proxy_dns,
    activeDiag,
  ]);

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">
            {config.ui_simple_mode ? "极简工作台" : t.home.title}
          </h1>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
            {config.ui_simple_mode
              ? "已聚焦核心开关与 AI 纯净模式；可随时切换为专业模式查看全部调试工具"
              : "完整网络控制、流量监控与高级调试"}
          </div>
        </div>
        <div className="row-gap" style={{ flexWrap: "wrap" }}>
          <button
            className="btn btn-sm"
            disabled={busyAction === "preflight"}
            onClick={() => {
              onRefreshPreflight();
              loadProxies();
              loadEnvSnap();
              loadTroubleshoot();
            }}
          >
            <RefreshCw size={13} />
            {busyAction === "preflight" ? "检测中..." : "刷新状态"}
          </button>
          <button
            className="btn btn-sm"
            onClick={() => onToggleUiSimpleMode(!config.ui_simple_mode)}
          >
            <SlidersHorizontal size={13} />
            {config.ui_simple_mode ? "切换专业模式" : "切换极简模式"}
          </button>
          <div className="segmented">
            {(["rule", "global", "direct"] as const).map((m) => (
              <button
                key={m}
                className={config.mode === m ? "active" : ""}
                onClick={() => onChangeMode(m)}
              >
                {t.mode[m]}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Elevation / Conflict Warning Banner */}
      {(needElevationWarning || tunBroken || conflicts.length > 0) && (
        <div
          className="card"
          style={{
            marginBottom: 14,
            borderColor: needElevationWarning || tunBroken ? "var(--danger)" : "var(--warning)",
            background:
              needElevationWarning || tunBroken
                ? "rgba(220, 38, 38, 0.08)"
                : "rgba(217, 119, 6, 0.08)",
          }}
        >
          <div className="row-between" style={{ gap: 12, flexWrap: "wrap" }}>
            <div style={{ flex: "1 1 280px", fontSize: 13, lineHeight: 1.55 }}>
              {needElevationWarning && (
                <div style={{ display: "flex", alignItems: "flex-start", gap: 8 }}>
                  <ShieldAlert size={16} style={{ color: "var(--danger)", flexShrink: 0, marginTop: 2 }} />
                  <div>
                    <strong>
                      {isMacos
                        ? "当前未授予虚拟网卡 (TUN) 内核权限：macOS utun 暂未生效。"
                        : "当前未以管理员权限运行：Windows 虚拟网卡 (TUN) 未实际生效。"}
                    </strong>
                    <div style={{ color: "var(--text-secondary)", fontSize: 12 }}>
                      {isMacos
                        ? "浏览器可先走「系统代理」，但 Antigravity / Claude Code / 终端 CLI 等工具需先点右侧授权输入一次密码开启 TUN 才能全流量接管。"
                        : "浏览器（如 Netflix / Gmail）可走系统 HTTP 代理，但 Antigravity / Claude Code 模型调用不走系统代理，必须由管理员权限启动的虚拟网卡接管才能正常联网。"}
                    </div>
                  </div>
                </div>
              )}
              {conflicts.length > 0 && (
                <div
                  style={{
                    display: "flex",
                    alignItems: "flex-start",
                    gap: 8,
                    marginTop: needElevationWarning ? 8 : 0,
                  }}
                >
                  <AlertTriangle size={16} style={{ color: "var(--warning)", flexShrink: 0, marginTop: 2 }} />
                  <div style={{ fontSize: 12 }}>
                    检测到其他代理正在运行（<code>{conflicts.join("、")}</code>），会抢占虚拟网卡与系统路由；使用 Weige Verge 接管前请先从托盘彻底退出其他代理软件。
                  </div>
                </div>
              )}
            </div>
            <div className="row-gap" style={{ flexWrap: "wrap" }}>
              {conflicts.length > 0 && (
                <button
                  className="btn btn-sm"
                  disabled={busyAction === "preflight"}
                  onClick={() => {
                    onRefreshPreflight();
                    loadProxies();
                    loadEnvSnap();
                  }}
                >
                  <RefreshCw size={13} />
                  {busyAction === "preflight" ? "检测中..." : "刷新检测"}
                </button>
              )}
              {needElevationWarning && (
                <button
                  className="btn btn-primary"
                  disabled={busyAction === "admin"}
                  onClick={() => onRestartAsAdmin({ autoTun: true })}
                >
                  <ShieldCheck size={14} />
                  {isMacos ? "授权并开启 TUN（输入密码）" : "以管理员重启并开启 TUN"}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      <TroubleshootCard
        report={homeTroubleshootReport}
        loading={troubleshootLoading}
        onRefresh={loadTroubleshoot}
        onAction={handleTroubleshootAction}
      />

      <div className="grid-2">
        {/* Unified Node Selector Card */}
        <div
          className="card"
          style={{
            gridColumn: "1 / -1",
            borderColor: "var(--accent)",
          }}
        >
          <div className="card-title">
            <span className="row-gap">
              <Sparkles size={16} />
              节点选择与 AI 专线
            </span>
            <div className="row-gap" style={{ flexWrap: "wrap" }}>
              {!isAndroid && envSnap && (envSnap.current_region || envSnap.current_timezone) && (
                <span className="badge badge-accent" title="当前系统地区与时区">
                  系统地区：{envSnap.current_region || "-"} · {envSnap.current_timezone || "-"}
                </span>
              )}
              {!isAndroid && (
                <span className={`badge ${status.is_admin ? "badge-ok" : "badge-warn"}`}>
                  {isMacos
                    ? status.is_admin
                      ? "TUN 已授权"
                      : "TUN 未授权"
                    : status.is_admin
                    ? "管理员权限"
                    : "普通权限"}
                </span>
              )}
            </div>
          </div>

          <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.6, marginBottom: 12 }}>
            已合并「当前节点」与「AI 节点」：只需在下方选择一个节点，<strong>AI 专线与当前主出口（及全局节点）自动同步切换</strong>；下方「流量接管」中的 TUN 虚拟网卡与系统代理默认直接生效。
          </div>

          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}>
            AI 节点 / 当前出口节点（右侧数字为实时延迟 ms）
          </div>
          <div className="row-gap" style={{ flexWrap: "wrap", alignItems: "center" }}>
            <div style={{ flex: "1 1 280px", minWidth: 0 }}>
              <NodeSelectWithSpeed
                options={aiOptions}
                value={config.ai_node || ""}
                disabled={busyAction === "ai"}
                onChange={(val) => onSetAiRouting(config.ai_route_enabled, val || null)}
              />
            </div>

            <button
              className="btn btn-primary"
              disabled={!status.core_running || testingGroup !== null}
              onClick={handleTestAllSpeed}
            >
              <Gauge size={14} />
              {testingGroup ? "测速与检测中..." : "测速与网站检测"}
            </button>

            {!isAndroid && (
              <button className="btn" onClick={onOpenCheckBrowser}>
                <ExternalLink size={14} />
                核对浏览器验证
              </button>
            )}
          </div>

          {status.core_running && resolvedCurrentNode && (
            <div
              className="row-gap"
              style={{ marginTop: 10, fontSize: 12, color: "var(--text-secondary)", flexWrap: "wrap" }}
            >
              <span>当前同步出口：</span>
              <span className="badge badge-accent">{resolvedCurrentNode}</span>
              {resolvedCurrentDelay !== null && (
                <span
                  className={`badge ${
                    resolvedCurrentDelay <= 0
                      ? "badge-err"
                      : resolvedCurrentDelay < 200
                      ? "badge-ok"
                      : resolvedCurrentDelay < 600
                      ? "badge-warn"
                      : "badge-err"
                  }`}
                >
                  {resolvedCurrentDelay <= 0 ? "超时" : `${resolvedCurrentDelay} ms`}
                </span>
              )}
              {activeGroupName && <span>（主策略组：{activeGroupName}）</span>}
            </div>
          )}

          {status.core_running &&
            !config.overseas_proxy_dns &&
            aiOptions.some((o) => o.delay !== null && o.delay !== undefined && o.delay <= 0) &&
            aiOptions.every((o) => o.delay === null || o.delay === undefined || o.delay <= 0) && (
              <div
                className="row-between"
                style={{
                  marginTop: 10,
                  padding: "8px 12px",
                  borderRadius: 8,
                  background: "rgba(234, 179, 8, 0.1)",
                  border: "1px solid rgba(234, 179, 8, 0.35)",
                  fontSize: 12,
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <span style={{ color: "var(--warning)" }}>
                  当前组节点全部超时：若国内明文 DNS 解析阻塞或污染节点域名，请开启「节点防污染加密 DNS（DoH / DoT）」后重试。
                </span>
                <button
                  className="btn btn-sm btn-primary"
                  disabled={busyAction === "dns"}
                  onClick={() => onToggleOverseasProxyDns(true)}
                >
                  开启并重载
                </button>
              </div>
            )}

          {activeDiag && (
            <div
              style={{
                marginTop: 14,
                paddingTop: 12,
                borderTop: "1px solid var(--border-color)",
                display: "flex",
                flexDirection: "column",
                gap: 8,
              }}
            >
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                  <span className="badge badge-accent">
                    出口：{activeDiag.exit_ip || "未测得"}{" "}
                    {activeDiag.exit_country_code
                      ? `(${activeDiag.exit_country_code})`
                      : ""}
                  </span>
                  {activeDiag.content_test && (
                    <span
                      className={`badge ${
                        activeDiag.content_test.success ? "badge-ok" : "badge-err"
                      }`}
                      title={activeDiag.content_test.url}
                    >
                      内容：{activeDiag.content_test.detail}
                    </span>
                  )}
                  {activeDiag.checks.map((ck) => (
                    <span
                      key={ck.name}
                      className={`badge ${ck.reachable ? "badge-ok" : "badge-err"}`}
                      title={ck.detail}
                    >
                      {ck.name}: {ck.reachable ? `${ck.latency_ms}ms` : "失败"}
                    </span>
                  ))}
              </div>
            </div>
          )}
        </div>

        {/* Network Takeover & AI Routing Card */}
        <div className="card">
          <div className="card-title">
            <span className="row-gap">
              <ShieldCheck size={16} />
              {t.home.networkTakeover}
            </span>
            <span className={`badge ${status.core_running ? "badge-ok" : "badge-err"}`}>
              {status.core_running ? t.home.running : t.home.stopped}
            </span>
          </div>

          <div className="switch-row">
            <div>
              <div className="switch-label" style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <Bot size={14} />
                AI 服务专线分流
              </div>
              <div className="switch-desc">
                自动将 Antigravity / Claude / Gemini / ChatGPT 域名及进程分流至海外可用节点
                {config.ai_route_enabled && config.mode === "global" && (
                  <div
                    style={{
                      color: "var(--warning)",
                      marginTop: 4,
                      display: "flex",
                      alignItems: "center",
                      gap: 8,
                      flexWrap: "wrap",
                    }}
                  >
                    <span>
                      提示：当前处于「全局」模式，AI 专线分流规则会被跳过（若主节点为香港等不支持地区将导致报错）；建议切回「规则」模式。
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      style={{ padding: "2px 8px", fontSize: 11 }}
                      onClick={() => onChangeMode("rule")}
                    >
                      一键切回规则模式
                    </button>
                  </div>
                )}
              </div>
            </div>
            <button
              className={`toggle ${config.ai_route_enabled ? "on" : ""}`}
              disabled={busyAction === "ai"}
              onClick={() => onSetAiRouting(!config.ai_route_enabled, config.ai_node)}
              aria-label="AI 服务专线分流"
            />
          </div>

          {!isAndroid && (
            <div className="switch-row">
              <div>
                <div className="switch-label">{t.home.systemProxy}</div>
                <div className="switch-desc">{t.home.systemProxyDesc}</div>
              </div>
              <button
                className={`toggle ${status.system_proxy ? "on" : ""}`}
                disabled={busyAction === "sysproxy"}
                onClick={() => onToggleSystemProxy(!status.system_proxy)}
                aria-label={t.home.systemProxy}
              />
            </div>
          )}

          <div className="switch-row">
            <div>
              <div className="switch-label">
                {isAndroid ? t.home.androidVpn : t.home.tunMode}{" "}
                {!isAndroid && config.tun_mode && (
                  <span
                    className={`badge ${
                      status.tun_effective
                        ? "badge-ok"
                        : !status.core_running
                        ? "badge-warn"
                        : "badge-err"
                    }`}
                    style={{ marginLeft: 6 }}
                  >
                    {status.tun_effective
                      ? "已生效"
                      : !status.core_running
                      ? "待内核启动"
                      : "未生效(缺权限)"}
                  </span>
                )}
              </div>
              <div className="switch-desc">
                {isAndroid ? t.home.androidVpnDesc : "全局底层网卡接管（CLI / IDE / gRPC 必需，Windows 需管理员权限）"}
              </div>
            </div>
            <button
              className={`toggle ${(isAndroid ? status.vpn_active : status.tun_mode) ? "on" : ""}`}
              disabled={busyAction === "tun"}
              onClick={() =>
                onToggleTun(!(isAndroid ? status.vpn_active : status.tun_mode))
              }
              aria-label={t.home.tunMode}
            />
          </div>

          <div className="switch-row">
            <div>
              <div className="switch-label">节点防污染加密 DNS（DoH / DoT）</div>
              <div className="switch-desc">
                使用直连可达的国内加密 DoH/DoT（阿里 223.5.5.5 / 223.6.6.6）解析节点域名，防止 UDP 污染并保持 GeoDNS 就近稳定解析
              </div>
            </div>
            <button
              className={`toggle ${config.overseas_proxy_dns ? "on" : ""}`}
              disabled={busyAction === "dns"}
              onClick={() => onToggleOverseasProxyDns(!config.overseas_proxy_dns)}
              aria-label="节点防污染 DNS"
            />
          </div>

          <div className="switch-row">
            <div>
              <div className="switch-label">基础去广告（DNS / 广告 SDK 拦截）</div>
              <div className="switch-desc">
                拦截网页与桌面/移动端常见广告联盟及追踪域名（Google Ads / 百度 / 穿山甲 / 优量汇 / 阿里妈妈等），含 Unbreak 防误杀白名单
              </div>
            </div>
            <button
              className={`toggle ${config.ad_block_enabled ? "on" : ""}`}
              disabled={busyAction === "adblock"}
              onClick={() => onToggleAdBlock(!config.ad_block_enabled)}
              aria-label="基础去广告"
            />
          </div>

          {isWindows && (
            <div className="switch-row">
              <div>
                <div className="switch-label">选择节点后自动调整系统地区与时区</div>
                <div className="switch-desc">
                  切换主节点或 AI 节点时同步调整 Windows 国家/地区与系统时区，停止/退出时自动还原
                </div>
              </div>
              <button
                className={`toggle ${config.auto_match_node_region ? "on" : ""}`}
                onClick={() => onToggleAutoMatchRegion(!config.auto_match_node_region)}
                aria-label="选择节点后自动调整系统地区"
              />
            </div>
          )}

          <div className="row-gap" style={{ marginTop: 14 }}>
            {status.core_running ? (
              <>
                <button
                  className="btn"
                  disabled={busyAction === "core"}
                  onClick={onRestartCore}
                >
                  <RefreshCw size={14} />
                  {t.home.restartCore}
                </button>
                <button
                  className="btn btn-danger"
                  disabled={busyAction === "core"}
                  onClick={onStopCore}
                >
                  <Power size={14} />
                  {t.home.stopCore}
                </button>
              </>
            ) : (
              <button
                className="btn btn-primary"
                disabled={busyAction === "core"}
                onClick={onStartCore}
              >
                <Power size={14} />
                {t.home.startCore}
              </button>
            )}
          </div>
          {status.last_error && (
            <div
              style={{
                marginTop: 10,
                fontSize: 12,
                color: "var(--danger)",
                wordBreak: "break-word",
              }}
            >
              {status.last_error}
            </div>
          )}
        </div>

        {/* Active Profile Card */}
        <div className="card">
          <div className="card-title">
            <span className="row-gap">
              <Layers size={16} />
              {t.home.currentProfile}
            </span>
            {activeProfile?.profile_type === "remote" && (
              <button
                className="btn btn-sm"
                disabled={busyAction === "update-profile"}
                onClick={onUpdateActiveProfile}
              >
                <RefreshCw size={13} />
                {t.home.updateProfile}
              </button>
            )}
          </div>

          {activeProfile ? (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div className="row-between">
                <strong style={{ fontSize: 16 }}>{activeProfile.name}</strong>
                <span className="badge badge-accent">
                  {activeProfile.profile_type === "remote"
                    ? t.profiles.remote
                    : t.profiles.local}
                </span>
              </div>
              {activeProfile.extra && activeProfile.extra.total > 0 && (
                <div>
                  <div
                    className="row-between"
                    style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 6 }}
                  >
                    <span>
                      {formatBytes(
                        activeProfile.extra.upload + activeProfile.extra.download
                      )}{" "}
                      / {formatBytes(activeProfile.extra.total)}
                    </span>
                    <span>
                      {Math.min(
                        100,
                        Math.round(
                          ((activeProfile.extra.upload + activeProfile.extra.download) /
                            activeProfile.extra.total) *
                            100
                        )
                      )}
                      %
                    </span>
                  </div>
                  <div
                    style={{
                      height: 6,
                      borderRadius: 999,
                      background: "var(--bg-input)",
                      overflow: "hidden",
                    }}
                  >
                    <div
                      style={{
                        height: "100%",
                        width: `${Math.min(
                          100,
                          ((activeProfile.extra.upload + activeProfile.extra.download) /
                            activeProfile.extra.total) *
                            100
                        )}%`,
                        background: "var(--accent)",
                      }}
                    />
                  </div>
                </div>
              )}
              <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                {t.profiles.updatedAt}:{" "}
                {new Date(activeProfile.updated * 1000).toLocaleString()}
              </div>
            </div>
          ) : (
            <div style={{ color: "var(--text-secondary)", fontSize: 13 }}>
              {t.home.noProfile}
            </div>
          )}
        </div>

        {/* Pro-only Cards */}
        {!config.ui_simple_mode && (
          <>
            <div className="card">
              <div className="card-title">
                <span className="row-gap">
                  <Activity size={16} />
                  {t.home.trafficStats}
                </span>
              </div>
              <div className="grid-2" style={{ gap: 10 }}>
                <div style={{ padding: 12, borderRadius: 10, background: "var(--bg-input)" }}>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {t.home.uploadTotal}
                  </div>
                  <div style={{ fontSize: 18, fontWeight: 700, marginTop: 4 }}>
                    {formatBytes(connections?.uploadTotal ?? 0)}
                  </div>
                </div>
                <div style={{ padding: 12, borderRadius: 10, background: "var(--bg-input)" }}>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {t.home.downloadTotal}
                  </div>
                  <div style={{ fontSize: 18, fontWeight: 700, marginTop: 4 }}>
                    {formatBytes(connections?.downloadTotal ?? 0)}
                  </div>
                </div>
                <div style={{ padding: 12, borderRadius: 10, background: "var(--bg-input)" }}>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {t.home.activeConns}
                  </div>
                  <div style={{ fontSize: 18, fontWeight: 700, marginTop: 4 }}>
                    {connections?.connections?.length ?? 0}
                  </div>
                </div>
                <div style={{ padding: 12, borderRadius: 10, background: "var(--bg-input)" }}>
                  <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                    {t.home.mixedPort}
                  </div>
                  <div style={{ fontSize: 18, fontWeight: 700, marginTop: 4 }}>
                    {config.mixed_port}
                  </div>
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-title">
                <span className="row-gap">
                  {isAndroid ? <Smartphone size={16} /> : <Monitor size={16} />}
                  {t.coreName}
                </span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.home.platform}</span>
                  <span className="badge badge-accent">{status.platform.toUpperCase()}</span>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.settings.appVersion}</span>
                  <span className="badge badge-accent">v{status.app_version || APP_VERSION}</span>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.settings.coreVersion}</span>
                  <span>{status.core_version}</span>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.home.controller}</span>
                  <code>{status.external_controller}</code>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.home.proxyMode}</span>
                  <span className="badge">{t.mode[config.mode]}</span>
                </div>
              </div>
            </div>
          </>
        )}
      </div>
    </div>
  );
};
