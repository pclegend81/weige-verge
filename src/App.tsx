import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  FileCode2,
  Home,
  Network,
  Router,
  ScrollText,
  Settings,
  Share2,
  Shield,
  Stethoscope,
} from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import { APP_VERSION } from "./version";
import { translations } from "./i18n/translations";
import {
  apiGetConnections,
  apiPatchConfigs,
  clearCoreLogs,
  getAppState,
  getCoreLogs,
  getRuntimeStatus,
  getTunPreflight,
  isPreviewMockMode,
  listAiNodeCandidates,
  openCheckBrowser,
  restartAsAdmin,
  restartCore,
  setAiRouting,
  startCore,
  stopCore,
  toggleSystemProxy,
  toggleTunMode,
  updateAppConfig,
  updateProfile,
} from "./services/tauri";
import type {
  AiNodeCandidate,
  AppConfig,
  AppStatePayload,
  ConnectionsResponse,
  CoreLogLine,
  NavTab,
  TunPreflight,
} from "./types/weige";
import { HomePage } from "./pages/HomePage";
import { ProxiesPage } from "./pages/ProxiesPage";
import { ProfilesPage } from "./pages/ProfilesPage";
import { RouterPage } from "./pages/RouterPage";
import { ShareNodePage } from "./pages/ShareNodePage";
import { DiagnosticsPage } from "./pages/DiagnosticsPage";
import { ConnectionsPage } from "./pages/ConnectionsPage";
import { RulesPage } from "./pages/RulesPage";
import { LogsPage } from "./pages/LogsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { AndroidClashApp } from "./android/AndroidClashApp";

export const App: React.FC = () => {
  const [state, setState] = useState<AppStatePayload | null>(null);
  const [tab, setTab] = useState<NavTab>("home");
  const [visitedTabs, setVisitedTabs] = useState<Record<string, boolean>>({ home: true });
  const [connections, setConnections] = useState<ConnectionsResponse | null>(null);

  const selectTab = useCallback((next: NavTab) => {
    setTab(next);
    setVisitedTabs((prev) => (prev[next] ? prev : { ...prev, [next]: true }));
  }, []);
  const [logs, setLogs] = useState<CoreLogLine[]>([]);
  const [logsPaused, setLogsPaused] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [preflight, setPreflight] = useState<TunPreflight | null>(null);
  const [aiCandidates, setAiCandidates] = useState<AiNodeCandidate[]>([]);
  const toastTimerRef = useRef<number | null>(null);
  const aiInFlightRef = useRef(false);
  const lastNotifiedErrorRef = useRef<string | null>(null);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    if (toastTimerRef.current !== null) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      toastTimerRef.current = null;
      setToast(null);
    }, 3200);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current !== null) {
        window.clearTimeout(toastTimerRef.current);
      }
    };
  }, []);

  const refreshState = useCallback(async () => {
    try {
      const [data, pf, aiList] = await Promise.all([
        getAppState(),
        getTunPreflight().catch(() => null),
        listAiNodeCandidates().catch(() => []),
      ]);
      setState(data);
      if (pf) setPreflight(pf);
      setAiCandidates(aiList);
    } catch (e) {
      notify(String(e));
    }
  }, [notify]);

  const handleRefreshPreflight = useCallback(async (withToast = false): Promise<TunPreflight | null> => {
    setBusyAction("preflight");
    try {
      const [data, pf, aiList] = await Promise.all([
        getAppState(),
        getTunPreflight(true),
        listAiNodeCandidates().catch(() => []),
      ]);
      setState(data);
      setPreflight(pf);
      setAiCandidates(aiList);
      if (withToast) {
        if (pf.conflicts.length === 0) {
          notify("检测完成：未检测到其他 Clash / 代理客户端运行，无需退出");
        } else {
          notify(`仍检测到其他代理运行中：${pf.conflicts.join("、")}`);
        }
      }
      return pf;
    } catch (e) {
      notify(String(e));
      return null;
    } finally {
      setBusyAction(null);
    }
  }, [notify]);

  useEffect(() => {
    refreshState();
  }, [refreshState]);

  useEffect(() => {
    if (isPreviewMockMode()) return;
    let active = true;
    const unsubs: Array<() => void> = [];
    listen("weige-state-changed", () => {
      if (active) refreshState();
    })
      .then((unlisten) => {
        if (active) unsubs.push(unlisten);
        else unlisten();
      })
      .catch(() => {});
    listen<string>("weige-tray-notice", (e) => {
      if (active && e.payload) notify(String(e.payload));
    })
      .then((unlisten) => {
        if (active) unsubs.push(unlisten);
        else unlisten();
      })
      .catch(() => {});
    return () => {
      active = false;
      unsubs.forEach((fn) => fn());
    };
  }, [refreshState, notify]);

  // Apply light / dark theme attribute
  useEffect(() => {
    const mode = state?.config.theme ?? "system";
    const apply = () => {
      const resolved =
        mode === "system"
          ? window.matchMedia("(prefers-color-scheme: dark)").matches
            ? "dark"
            : "light"
          : mode;
      document.documentElement.setAttribute("data-theme", resolved);
    };
    apply();
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    mq.addEventListener("change", apply);
    return () => mq.removeEventListener("change", apply);
  }, [state?.config.theme]);

  // 仅在首页或存在冲突进程时按低频后台轮询环境预检，切页不再触发同步进程扫描
  const hasConflicts = (preflight?.conflicts?.length ?? 0) > 0;
  useEffect(() => {
    if (tab !== "home" && !hasConflicts) return;
    const intervalMs = hasConflicts ? 8000 : 25000;
    const timer = setInterval(() => {
      getTunPreflight(false).then(setPreflight).catch(() => {});
    }, intervalMs);
    return () => clearInterval(timer);
  }, [tab, hasConflicts]);

  // 后台异步重启失败时，向用户弹出一次性错误提示（避免静默断网）
  const runtimeErr = state?.status.last_error ?? null;
  useEffect(() => {
    if (runtimeErr && runtimeErr !== lastNotifiedErrorRef.current) {
      lastNotifiedErrorRef.current = runtimeErr;
      notify(runtimeErr);
    } else if (!runtimeErr) {
      lastNotifiedErrorRef.current = null;
    }
  }, [runtimeErr, notify]);

  // 持续轻量同步内核运行态（即使重启瞬间或冷启动尚未就绪也保持轮询，彻底避免界面卡死在“已停止”）
  const coreRunning = !!state?.status.core_running;
  useEffect(() => {
    const intervalMs = coreRunning ? 5000 : 2500;
    const statusTimer = setInterval(() => {
      getRuntimeStatus()
        .then((nextStatus) =>
          setState((prev) => {
            if (!prev) return prev;
            const cur = prev.status;
            if (
              cur.core_running === nextStatus.core_running &&
              cur.vpn_active === nextStatus.vpn_active &&
              cur.tun_effective === nextStatus.tun_effective &&
              cur.system_proxy === nextStatus.system_proxy &&
              cur.tun_mode === nextStatus.tun_mode &&
              cur.last_error === nextStatus.last_error
            ) {
              return prev;
            }
            return { ...prev, status: nextStatus };
          })
        )
        .catch(() => {});
    }, intervalMs);
    return () => clearInterval(statusTimer);
  }, [coreRunning]);

  // Scope connections & logs polling strictly to visible pages that need them
  const isAndroidPlatform = state?.status.platform === "android";
  const needConnections =
    !!state?.status.core_running &&
    (tab === "connections" ||
      (tab === "home" && (isAndroidPlatform || !state?.config.ui_simple_mode)));
  useEffect(() => {
    if (!needConnections) return;
    const poll = () => {
      apiGetConnections().then(setConnections).catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 2000);
    return () => clearInterval(timer);
  }, [needConnections]);

  const needLogs = !!state?.status.core_running && tab === "logs" && !logsPaused;
  useEffect(() => {
    if (!needLogs) return;
    const poll = () => {
      getCoreLogs().then(setLogs).catch(() => {});
    };
    poll();
    const timer = setInterval(poll, 2000);
    return () => clearInterval(timer);
  }, [needLogs]);

  const lang = state?.config.language === "en" ? "en" : "zh";
  const t = translations[lang];

  const activeProfile = useMemo(() => {
    if (!state) return null;
    return (
      state.profiles.find((p) => p.id === state.config.current_profile_id) ||
      state.profiles[0] ||
      null
    );
  }, [state]);

  if (!state) {
    return (
      <div
        style={{
          height: "100%",
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          color: "var(--text-secondary)",
        }}
      >
        Weige Verge 正在加载...
      </div>
    );
  }

  const allNavItems: Array<{ id: NavTab; label: string; icon: React.ReactNode; simple?: boolean }> = [
    { id: "home", label: t.nav.home, icon: <Home size={18} />, simple: true },
    { id: "proxies", label: t.nav.proxies, icon: <Network size={18} />, simple: true },
    { id: "profiles", label: t.nav.profiles, icon: <FileCode2 size={18} />, simple: true },
    ...(state.status.platform === "windows"
      ? [{ id: "router" as NavTab, label: t.nav.router, icon: <Router size={18} />, simple: true }]
      : []),
    ...(state.status.platform !== "android"
      ? [{ id: "share" as NavTab, label: t.nav.share, icon: <Share2 size={18} />, simple: true }]
      : []),
    { id: "diagnostics", label: t.nav.diagnostics, icon: <Stethoscope size={18} /> },
    { id: "connections", label: t.nav.connections, icon: <Activity size={18} /> },
    { id: "rules", label: t.nav.rules, icon: <Shield size={18} /> },
    { id: "logs", label: t.nav.logs, icon: <ScrollText size={18} /> },
    { id: "settings", label: t.nav.settings, icon: <Settings size={18} />, simple: true },
  ];
  const navItems = state.config.ui_simple_mode
    ? allNavItems.filter((item) => item.simple)
    : allNavItems;

  const handleToggleSystemProxy = async (enable: boolean) => {
    setBusyAction("sysproxy");
    try {
      const status = await toggleSystemProxy(enable);
      setState((prev) =>
        prev
          ? {
              ...prev,
              config: { ...prev.config, system_proxy: enable },
              status,
            }
          : prev
      );
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleTun = async (enable: boolean) => {
    setBusyAction("tun");
    try {
      const status = await toggleTunMode(enable);
      setState((prev) =>
        prev
          ? {
              ...prev,
              config: { ...prev.config, tun_mode: status.tun_mode },
              status,
            }
          : prev
      );
      getTunPreflight(false).then(setPreflight).catch(() => {});
    } catch (e) {
      const msg = String(e);
      notify(msg.replace(/^NEED_ADMIN:/, ""));
      refreshState().catch(() => {});
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleUiSimpleMode = async (simple: boolean) => {
    const nextCfg: AppConfig = { ...state.config, ui_simple_mode: simple };
    if (simple && !["home", "proxies", "profiles", "router", "settings"].includes(tab)) {
      selectTab("home");
    }
    setState((prev) => (prev ? { ...prev, config: nextCfg } : prev));
    try {
      await updateAppConfig(nextCfg);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleToggleOverseasProxyDns = async (enable: boolean) => {
    setBusyAction("dns");
    const nextCfg: AppConfig = { ...state.config, overseas_proxy_dns: enable };
    try {
      const status = await updateAppConfig(nextCfg);
      setState((prev) => (prev ? { ...prev, config: nextCfg, status } : prev));
      notify(
        enable
          ? "已开启节点防污染加密 DNS（DoH / DoT）并重载内核"
          : "已恢复默认节点 DNS 解析并重载内核"
      );
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleAdBlock = async (enable: boolean) => {
    setBusyAction("adblock");
    const nextCfg: AppConfig = { ...state.config, ad_block_enabled: enable };
    try {
      const status = await updateAppConfig(nextCfg);
      setState((prev) => (prev ? { ...prev, config: nextCfg, status } : prev));
      notify(
        enable
          ? "已开启 DNS/域名基础去广告并重载内核"
          : "已关闭基础去广告并重载内核"
      );
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleToggleAutoMatchRegion = async (enable: boolean) => {
    const nextCfg: AppConfig = { ...state.config, auto_match_node_region: enable };
    setState((prev) => (prev ? { ...prev, config: nextCfg } : prev));
    try {
      await updateAppConfig(nextCfg);
      notify(
        enable
          ? "已开启：选择节点后自动调整系统地区与时区"
          : "已关闭：选择节点时不再自动修改系统地区"
      );
    } catch (e) {
      notify(String(e));
    }
  };

  const handleSetAiRouting = async (enabled: boolean, aiNode: string | null) => {
    if (aiInFlightRef.current) return;
    aiInFlightRef.current = true;
    setBusyAction("ai");
    try {
      const next = await setAiRouting(enabled, aiNode);
      setState(next);
      notify(
        aiNode
          ? `已同步切换节点与 AI 专线：${aiNode}`
          : enabled
          ? "已切换为自动优选海外节点"
          : "已关闭 AI 专线分流"
      );
    } catch (e) {
      notify(String(e));
    } finally {
      aiInFlightRef.current = false;
      setBusyAction(null);
    }
  };

  const handleRestartAsAdmin = async (opts: { autoTun?: boolean }) => {
    setBusyAction("admin");
    const isMac = state?.status.platform === "macos";
    if (isMac) {
      notify("请在弹出的 macOS 密码框输入开机密码以授权虚拟网卡权限...");
    }
    try {
      await restartAsAdmin(opts);
      if (isMac) {
        await refreshState();
        getTunPreflight(true).then(setPreflight).catch(() => {});
        notify("macOS 虚拟网卡权限授权完成");
      } else {
        notify("正在以管理员身份重启，请在弹出的 UAC 窗口确认...");
      }
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleChangeMode = async (mode: "rule" | "global" | "direct") => {
    const nextCfg: AppConfig = { ...state.config, mode };
    setState((prev) => (prev ? { ...prev, config: nextCfg } : prev));
    try {
      await apiPatchConfigs({ mode });
      await updateAppConfig(nextCfg);
    } catch {
      await updateAppConfig(nextCfg);
    }
  };

  const handleSaveConfig = async (nextCfg: AppConfig) => {
    const status = await updateAppConfig(nextCfg);
    setState((prev) => (prev ? { ...prev, config: nextCfg, status } : prev));
  };

  const handleSyncAutoLaunchLocal = (enabled: boolean) => {
    setState((prev) =>
      prev ? { ...prev, config: { ...prev.config, auto_launch: enabled } } : prev
    );
  };

  const handleStartCoreAction = async () => {
    setBusyAction("core");
    try {
      const status = await startCore();
      setState((prev) => (prev ? { ...prev, status } : prev));
      getTunPreflight(false).then(setPreflight).catch(() => {});
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleStopCoreAction = async () => {
    setBusyAction("core");
    try {
      const status = await stopCore();
      setState((prev) => (prev ? { ...prev, status } : prev));
      getTunPreflight(false).then(setPreflight).catch(() => {});
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleRestartCoreAction = async () => {
    setBusyAction("core");
    try {
      const status = await restartCore();
      setState((prev) => (prev ? { ...prev, status } : prev));
      getTunPreflight(false).then(setPreflight).catch(() => {});
      notify("Weige Core 已重启");
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleUpdateActiveProfileAction = async () => {
    if (!activeProfile) return;
    setBusyAction("update-profile");
    try {
      await updateProfile(activeProfile.id);
      await refreshState();
      notify("订阅已更新");
    } catch (e) {
      notify(String(e));
    } finally {
      setBusyAction(null);
    }
  };

  const handleTroubleshootAction = (actionId: string) => {
    if (actionId === "switch_rule_mode") {
      handleChangeMode("rule");
    } else if (actionId === "enable_overseas_dns") {
      handleToggleOverseasProxyDns(true);
    } else if (actionId === "enable_system_proxy") {
      handleToggleSystemProxy(true);
    } else if (actionId === "restart_admin_tun") {
      handleRestartAsAdmin({ autoTun: true });
    } else if (actionId === "start_core") {
      handleStartCoreAction();
    } else if (actionId === "goto_profiles") {
      selectTab("profiles");
    } else if (actionId === "goto_proxies") {
      selectTab("proxies");
    } else if (actionId === "goto_rules") {
      selectTab("rules");
    } else if (actionId === "goto_logs") {
      selectTab("logs");
    } else if (actionId === "goto_diagnostics") {
      selectTab("diagnostics");
    }
  };

  // Android 端使用独立的 Clash for Android (CMFA / Material 3) 移动端界面，保留全部 PC 功能
  if (state.status.platform === "android") {
    return (
      <AndroidClashApp
        t={t}
        state={state}
        tab={tab}
        visitedTabs={visitedTabs}
        activeProfile={activeProfile}
        connections={connections}
        logs={logs}
        logsPaused={logsPaused}
        aiCandidates={aiCandidates}
        busyAction={busyAction}
        toast={toast}
        onSelectTab={selectTab}
        onToggleTun={handleToggleTun}
        onStartCore={handleStartCoreAction}
        onStopCore={handleStopCoreAction}
        onRestartCore={handleRestartCoreAction}
        onChangeMode={handleChangeMode}
        onToggleOverseasProxyDns={handleToggleOverseasProxyDns}
        onToggleAdBlock={handleToggleAdBlock}
        onSetAiRouting={handleSetAiRouting}
        onUpdateActiveProfile={handleUpdateActiveProfileAction}
        onSaveConfig={handleSaveConfig}
        onAutoLaunchChanged={handleSyncAutoLaunchLocal}
        onRefreshState={refreshState}
        onRefreshConnections={() => apiGetConnections().then(setConnections).catch(() => {})}
        onToggleLogsPause={() => setLogsPaused((p) => !p)}
        onClearLogs={async () => {
          await clearCoreLogs();
          setLogs([]);
        }}
        notify={notify}
      />
    );
  }

  return (
    <div className="app-shell">
      {/* Desktop Sidebar */}
      <aside className="sidebar">
        <div className="brand-header">
          <img className="brand-logo" src="/app-icon.png" alt="Weige Verge" />
          <div>
            <div className="brand-title">{t.appName}</div>
            <div className="brand-sub">
              {t.coreName} · v{state.status.app_version || APP_VERSION}
            </div>
          </div>
        </div>

        <nav className="nav-list">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={`nav-item ${tab === item.id ? "active" : ""}`}
              onClick={() => selectTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          {isPreviewMockMode() && (
            <div
              className="core-pill"
              style={{
                marginBottom: 8,
                justifyContent: "center",
                color: "var(--warning)",
                borderColor: "rgba(245, 158, 11, 0.35)",
              }}
            >
              <span>预览模式（模拟状态）</span>
            </div>
          )}
          <div className="core-pill">
            <span className={`dot ${state.status.core_running ? "ok" : "err"}`} />
            <span>
              {t.coreName}:{" "}
              {state.status.core_running ? t.home.running : t.home.stopped}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <div className="main-area">
        <header className="mobile-topbar">
          <div className="row-gap">
            <img
              className="brand-logo"
              src="/app-icon.png"
              alt="Weige Verge"
              style={{ width: 28, height: 28, borderRadius: 8 }}
            />
            <strong>{t.appName}</strong>
            <span className="badge badge-accent" style={{ fontSize: 11 }}>
              v{state.status.app_version || APP_VERSION}
            </span>
          </div>
          <span
            className={`badge ${state.status.core_running ? "badge-ok" : "badge-err"}`}
          >
            {state.status.core_running ? t.home.running : t.home.stopped}
          </span>
        </header>

        <main className="page-scroll">
          {visitedTabs.home && (
            <div style={{ display: tab === "home" ? undefined : "none" }}>
              <HomePage
                t={t}
                config={state.config}
                status={state.status}
                activeProfile={activeProfile}
                connections={connections}
                preflight={preflight}
                aiCandidates={aiCandidates}
                isActive={tab === "home"}
                onToggleSystemProxy={handleToggleSystemProxy}
                onToggleTun={handleToggleTun}
                onChangeMode={handleChangeMode}
                onToggleUiSimpleMode={handleToggleUiSimpleMode}
                onToggleOverseasProxyDns={handleToggleOverseasProxyDns}
                onToggleAdBlock={handleToggleAdBlock}
                onToggleAutoMatchRegion={handleToggleAutoMatchRegion}
                onSetAiRouting={handleSetAiRouting}
                onRefreshPreflight={() => handleRefreshPreflight(true)}
                onRestartAsAdmin={handleRestartAsAdmin}
                onOpenCheckBrowser={() => {
                  openCheckBrowser()
                    .then((msg) => notify(msg))
                    .catch((e) => notify(String(e)));
                }}
                onStartCore={async () => {
                  setBusyAction("core");
                  try {
                    const status = await startCore();
                    setState((prev) => (prev ? { ...prev, status } : prev));
                    getTunPreflight(false).then(setPreflight).catch(() => {});
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setBusyAction(null);
                  }
                }}
                onStopCore={async () => {
                  setBusyAction("core");
                  try {
                    const status = await stopCore();
                    setState((prev) => (prev ? { ...prev, status } : prev));
                    getTunPreflight(false).then(setPreflight).catch(() => {});
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setBusyAction(null);
                  }
                }}
                onRestartCore={async () => {
                  setBusyAction("core");
                  try {
                    const status = await restartCore();
                    setState((prev) => (prev ? { ...prev, status } : prev));
                    getTunPreflight(false).then(setPreflight).catch(() => {});
                    notify("Weige Core 已重启");
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setBusyAction(null);
                  }
                }}
                onUpdateActiveProfile={async () => {
                  if (!activeProfile) return;
                  setBusyAction("update-profile");
                  try {
                    await updateProfile(activeProfile.id);
                    await refreshState();
                    notify("订阅已更新");
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setBusyAction(null);
                  }
                }}
                onTroubleshootAction={handleTroubleshootAction}
                busyAction={busyAction}
                notify={notify}
              />
            </div>
          )}

          {visitedTabs.proxies && (
            <div style={{ display: tab === "proxies" ? undefined : "none" }}>
              <ProxiesPage
                t={t}
                config={state.config}
                profiles={state.profiles}
                chains={state.chains}
                coreRunning={state.status.core_running}
                isActive={tab === "proxies"}
                onChangeMode={handleChangeMode}
                onRefreshState={refreshState}
                notify={notify}
              />
            </div>
          )}

          {visitedTabs.profiles && (
            <div style={{ display: tab === "profiles" ? undefined : "none" }}>
              <ProfilesPage
                t={t}
                profiles={state.profiles}
                currentProfileId={state.config.current_profile_id}
                mergedProfileIds={state.config.merged_profile_ids || []}
                onRefreshState={refreshState}
                notify={notify}
              />
            </div>
          )}

          {visitedTabs.router && state.status.platform === "windows" && (
            <div style={{ display: tab === "router" ? undefined : "none" }}>
              <RouterPage
                config={state.config}
                status={state.status}
                isActive={tab === "router"}
                onRefreshState={refreshState}
                notify={notify}
              />
            </div>
          )}

          {visitedTabs.share && state.status.platform !== "android" && (
            <div style={{ display: tab === "share" ? undefined : "none" }}>
              <ShareNodePage
                config={state.config}
                status={state.status}
                isActive={tab === "share"}
                onSaveConfig={handleSaveConfig}
                notify={notify}
              />
            </div>
          )}

          {visitedTabs.diagnostics && (
            <div style={{ display: tab === "diagnostics" ? undefined : "none" }}>
              <DiagnosticsPage
                t={t}
                platform={state.status.platform}
                notify={notify}
              />
            </div>
          )}

          {tab === "connections" && (
            <ConnectionsPage
              t={t}
              data={connections}
              onRefresh={() => apiGetConnections().then(setConnections).catch(() => {})}
              onRefreshState={refreshState}
              notify={notify}
            />
          )}

          {visitedTabs.rules && (
            <div style={{ display: tab === "rules" ? undefined : "none" }}>
              <RulesPage
                t={t}
                coreRunning={state.status.core_running}
                currentProfileId={state.config.current_profile_id}
                customRules={state.custom_rules || []}
                onRefreshState={refreshState}
                notify={notify}
              />
            </div>
          )}

          {tab === "logs" && (
            <LogsPage
              t={t}
              logs={logs}
              paused={logsPaused}
              onTogglePause={() => setLogsPaused((p) => !p)}
              onClear={async () => {
                await clearCoreLogs();
                setLogs([]);
              }}
              onTroubleshootAction={handleTroubleshootAction}
            />
          )}

          {visitedTabs.settings && (
            <div style={{ display: tab === "settings" ? undefined : "none" }}>
              <SettingsPage
                t={t}
                config={state.config}
                status={state.status}
                onSaveConfig={handleSaveConfig}
                onRefreshState={refreshState}
                onAutoLaunchChanged={handleSyncAutoLaunchLocal}
                onOpenRouter={() => selectTab("router")}
                notify={notify}
              />
            </div>
          )}
        </main>

        {/* Mobile Bottom Navigation */}
        <nav className="mobile-bottom-nav">
          {navItems.map((item) => (
            <button
              key={item.id}
              className={`mobile-nav-btn ${tab === item.id ? "active" : ""}`}
              onClick={() => selectTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
            </button>
          ))}
        </nav>
      </div>

      {toast && <div className="toast">{toast}</div>}
    </div>
  );
};
