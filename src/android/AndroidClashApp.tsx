import React, { useCallback, useEffect, useRef } from "react";
import { FileCode2, Home, Network, Settings } from "lucide-react";
import { AndroidDashboardPage } from "./AndroidDashboardPage";
import { AndroidProxiesPage } from "./AndroidProxiesPage";
import { AndroidProfilesPage } from "./AndroidProfilesPage";
import { AndroidSettingsPage } from "./AndroidSettingsPage";
import {
  AndroidConnectionsSubPage,
  AndroidDiagnosticsSubPage,
  AndroidLogsSubPage,
  AndroidRulesSubPage,
} from "./AndroidSubPages";
import type {
  AiNodeCandidate,
  AppConfig,
  AppStatePayload,
  ConnectionsResponse,
  CoreLogLine,
  NavTab,
  ProfileItem,
} from "../types/weige";
import type { translations } from "../i18n/translations";

declare global {
  interface Window {
    __weigeHandleBack?: () => boolean;
  }
}

interface AndroidClashAppProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  state: AppStatePayload;
  tab: NavTab;
  visitedTabs: Record<string, boolean>;
  activeProfile: ProfileItem | null;
  connections: ConnectionsResponse | null;
  logs: CoreLogLine[];
  logsPaused: boolean;
  aiCandidates: AiNodeCandidate[];
  busyAction: string | null;
  toast: string | null;
  onSelectTab: (next: NavTab) => void;
  onToggleTun: (enable: boolean) => void;
  onStartCore: () => void;
  onStopCore: () => void;
  onRestartCore: () => void;
  onChangeMode: (mode: "rule" | "global" | "direct") => void;
  onToggleOverseasProxyDns: (enable: boolean) => void;
  onToggleAdBlock: (enable: boolean) => void;
  onSetAiRouting: (enabled: boolean, aiNode: string | null) => void;
  onUpdateActiveProfile: () => void;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onAutoLaunchChanged: (enabled: boolean) => void;
  onRefreshState: () => Promise<void>;
  onRefreshConnections: () => void;
  onToggleLogsPause: () => void;
  onClearLogs: () => void;
  notify: (msg: string) => void;
}

const PRIMARY_TABS: NavTab[] = ["home", "proxies", "profiles", "settings"];

export const AndroidClashApp: React.FC<AndroidClashAppProps> = ({
  t,
  state,
  tab,
  visitedTabs,
  activeProfile,
  connections,
  logs,
  logsPaused,
  aiCandidates,
  busyAction,
  toast,
  onSelectTab,
  onToggleTun,
  onStartCore,
  onStopCore,
  onRestartCore,
  onChangeMode,
  onToggleOverseasProxyDns,
  onToggleAdBlock,
  onSetAiRouting,
  onUpdateActiveProfile,
  onSaveConfig,
  onAutoLaunchChanged,
  onRefreshState,
  onRefreshConnections,
  onToggleLogsPause,
  onClearLogs,
  notify,
}) => {
  const isSubPage = !PRIMARY_TABS.includes(tab);
  const lastPrimaryTabRef = useRef<NavTab>("home");
  const pageBackHandlerRef = useRef<(() => boolean) | null>(null);

  useEffect(() => {
    if (PRIMARY_TABS.includes(tab)) {
      lastPrimaryTabRef.current = tab;
    }
  }, [tab]);

  const registerBackHandler = useCallback((fn: (() => boolean) | null) => {
    pageBackHandlerRef.current = fn;
  }, []);

  const handleBackFromSubPage = useCallback(() => {
    onSelectTab(lastPrimaryTabRef.current || "home");
  }, [onSelectTab]);

  // Android 系统返回键 / 侧滑返回手势联动
  useEffect(() => {
    window.__weigeHandleBack = () => {
      if (pageBackHandlerRef.current && pageBackHandlerRef.current()) {
        return true;
      }
      if (!PRIMARY_TABS.includes(tab)) {
        onSelectTab(lastPrimaryTabRef.current || "home");
        return true;
      }
      if (tab !== "home") {
        onSelectTab("home");
        return true;
      }
      return false;
    };
    return () => {
      delete window.__weigeHandleBack;
    };
  }, [tab, onSelectTab]);

  const handleToggleThemeQuick = () => {
    const isDarkNow =
      state.config.theme === "dark" ||
      (state.config.theme === "system" &&
        window.matchMedia("(prefers-color-scheme: dark)").matches);
    const nextTheme: AppConfig["theme"] = isDarkNow ? "light" : "dark";
    onSaveConfig({ ...state.config, theme: nextTheme }).catch((e) =>
      notify(String(e))
    );
  };

  const bottomTabs: Array<{ id: NavTab; label: string; icon: React.ReactNode }> = [
    { id: "home", label: "主页", icon: <Home size={20} /> },
    { id: "proxies", label: "代理", icon: <Network size={20} /> },
    { id: "profiles", label: "配置", icon: <FileCode2 size={20} /> },
    { id: "settings", label: "设置", icon: <Settings size={20} /> },
  ];

  return (
    <div className="clash-android-shell">
      {/* Primary 4 Clash Tabs (kept mounted after first visit for instant tab switching) */}
      {visitedTabs.home && (
        <div
          style={{
            display: tab === "home" ? "flex" : "none",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <AndroidDashboardPage
            t={t}
            config={state.config}
            status={state.status}
            activeProfile={activeProfile}
            connections={connections}
            aiCandidates={aiCandidates}
            customRulesCount={state.custom_rules?.length ?? 0}
            isActive={tab === "home"}
            onNavigate={onSelectTab}
            onToggleTun={onToggleTun}
            onStartCore={onStartCore}
            onStopCore={onStopCore}
            onRestartCore={onRestartCore}
            onChangeMode={onChangeMode}
            onToggleThemeQuick={handleToggleThemeQuick}
            onToggleOverseasProxyDns={onToggleOverseasProxyDns}
            onToggleAdBlock={onToggleAdBlock}
            onSetAiRouting={onSetAiRouting}
            onUpdateActiveProfile={onUpdateActiveProfile}
            onRefreshState={onRefreshState}
            registerBackHandler={registerBackHandler}
            busyAction={busyAction}
            notify={notify}
          />
        </div>
      )}

      {visitedTabs.proxies && (
        <div
          style={{
            display: tab === "proxies" ? "flex" : "none",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <AndroidProxiesPage
            t={t}
            config={state.config}
            profiles={state.profiles}
            chains={state.chains}
            coreRunning={state.status.core_running}
            isActive={tab === "proxies"}
            onChangeMode={onChangeMode}
            onStartVpn={() => onToggleTun(true)}
            onRefreshState={onRefreshState}
            registerBackHandler={registerBackHandler}
            notify={notify}
          />
        </div>
      )}

      {visitedTabs.profiles && (
        <div
          style={{
            display: tab === "profiles" ? "flex" : "none",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <AndroidProfilesPage
            t={t}
            profiles={state.profiles}
            currentProfileId={state.config.current_profile_id}
            mergedProfileIds={state.config.merged_profile_ids || []}
            isActive={tab === "profiles"}
            onRefreshState={onRefreshState}
            registerBackHandler={registerBackHandler}
            notify={notify}
          />
        </div>
      )}

      {visitedTabs.settings && (
        <div
          style={{
            display: tab === "settings" ? "flex" : "none",
            flexDirection: "column",
            flex: 1,
            minHeight: 0,
          }}
        >
          <AndroidSettingsPage
            t={t}
            config={state.config}
            status={state.status}
            onSaveConfig={onSaveConfig}
            onAutoLaunchChanged={onAutoLaunchChanged}
            onNavigate={onSelectTab}
            notify={notify}
          />
        </div>
      )}

      {/* Secondary Full-Screen Clash Pages (Back arrow returns to previous tab) */}
      {tab === "rules" && (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
          <AndroidRulesSubPage
            t={t}
            coreRunning={state.status.core_running}
            currentProfileId={state.config.current_profile_id}
            customRules={state.custom_rules || []}
            onBack={handleBackFromSubPage}
            onRefreshState={onRefreshState}
            notify={notify}
          />
        </div>
      )}

      {tab === "connections" && (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
          <AndroidConnectionsSubPage
            t={t}
            data={connections}
            onBack={handleBackFromSubPage}
            onRefresh={onRefreshConnections}
            onRefreshState={onRefreshState}
            notify={notify}
          />
        </div>
      )}

      {tab === "logs" && (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
          <AndroidLogsSubPage
            t={t}
            logs={logs}
            paused={logsPaused}
            onBack={handleBackFromSubPage}
            onTogglePause={onToggleLogsPause}
            onClear={onClearLogs}
          />
        </div>
      )}

      {tab === "diagnostics" && (
        <div style={{ display: "flex", flexDirection: "column", flex: 1, minHeight: 0 }}>
          <AndroidDiagnosticsSubPage
            t={t}
            onBack={handleBackFromSubPage}
            notify={notify}
          />
        </div>
      )}

      {/* Material 3 Bottom Navigation Bar (hidden on full-screen sub-pages) */}
      {!isSubPage && (
        <nav className="ac-bottom-nav" aria-label="主导航">
          {bottomTabs.map((item) => {
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`ac-nav-tab ${active ? "active" : ""}`}
                onClick={() => onSelectTab(item.id)}
              >
                <span className="ac-nav-pill">{item.icon}</span>
                <span className="ac-nav-label">{item.label}</span>
              </button>
            );
          })}
        </nav>
      )}

      {toast && <div className="ac-toast">{toast}</div>}
    </div>
  );
};
