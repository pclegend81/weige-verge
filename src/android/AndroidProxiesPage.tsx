import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  ArrowUpDown,
  Check,
  GitBranch,
  Layers,
  Play,
  Plus,
  Search,
  Trash2,
  X,
  Zap,
} from "lucide-react";
import {
  apiGetProxies,
  apiSelectProxy,
  apiTestGroupDelay,
  apiTestProxyDelay,
  createChain,
  deleteChain,
  listActiveProfileNodes,
  runNetworkDiagnostics,
  setMergedProfiles,
} from "../services/tauri";
import { detectNodeRegion } from "../utils/nodeRegion";
import type {
  AppConfig,
  DiagnosticsReport,
  ProfileItem,
  ProxyChainItem,
  ProxyInfo,
} from "../types/weige";
import type { translations } from "../i18n/translations";

interface AndroidProxiesPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  profiles: ProfileItem[];
  chains: ProxyChainItem[];
  coreRunning: boolean;
  isActive: boolean;
  onChangeMode: (mode: "rule" | "global" | "direct") => void;
  onStartVpn: () => void;
  onRefreshState: () => Promise<void>;
  registerBackHandler: (fn: (() => boolean) | null) => void;
  notify: (msg: string) => void;
}

const GROUP_TYPES = new Set([
  "Selector",
  "URLTest",
  "Fallback",
  "LoadBalance",
  "Relay",
]);

export const AndroidProxiesPage: React.FC<AndroidProxiesPageProps> = ({
  t,
  config,
  profiles,
  chains,
  coreRunning,
  isActive,
  onChangeMode,
  onStartVpn,
  onRefreshState,
  registerBackHandler,
  notify,
}) => {
  const [proxies, setProxies] = useState<Record<string, ProxyInfo>>({});
  const [selectedGroupName, setSelectedGroupName] = useState<string>("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [regionFilter, setRegionFilter] = useState<string>("ALL");
  const [sortOrder, setSortOrder] = useState<"default" | "asc" | "desc">("default");
  const [testingGroup, setTestingGroup] = useState(false);
  const [testingNode, setTestingNode] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<DiagnosticsReport | null>(null);

  // Bottom Sheets
  const [modeSheet, setModeSheet] = useState(false);
  const [mergeSheet, setMergeSheet] = useState(false);
  const [chainsSheet, setChainsSheet] = useState(false);
  const [merging, setMerging] = useState(false);

  // Create chain form state
  const [creatingChain, setCreatingChain] = useState(false);
  const [availableNodes, setAvailableNodes] = useState<string[]>([]);
  const [chainName, setChainName] = useState("");
  const [entryProxy, setEntryProxy] = useState("");
  const [exitProxy, setExitProxy] = useState("");

  useEffect(() => {
    if (!isActive) return;
    if (modeSheet || mergeSheet || chainsSheet || searchOpen) {
      registerBackHandler(() => {
        if (creatingChain) {
          setCreatingChain(false);
          return true;
        }
        setModeSheet(false);
        setMergeSheet(false);
        setChainsSheet(false);
        setSearchOpen(false);
        return true;
      });
    } else {
      registerBackHandler(null);
    }
    return () => registerBackHandler(null);
  }, [isActive, modeSheet, mergeSheet, chainsSheet, creatingChain, searchOpen, registerBackHandler]);

  const effectiveSelectedIds = useMemo(() => {
    if (config.merged_profile_ids && config.merged_profile_ids.length >= 2) {
      return config.merged_profile_ids;
    }
    if (config.current_profile_id) {
      return [config.current_profile_id];
    }
    return [];
  }, [config.merged_profile_ids, config.current_profile_id]);

  const loadSeqRef = React.useRef(0);
  const testSeqRef = React.useRef(0);
  const loadProxies = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    if (!coreRunning) {
      setProxies({});
      return;
    }
    try {
      const data = await apiGetProxies();
      if (seq !== loadSeqRef.current) return;
      setProxies(data);
    } catch {
      // warming up
    }
  }, [coreRunning]);

  useEffect(() => {
    if (isActive) {
      loadProxies();
    }
  }, [isActive, loadProxies, config.mode, config.current_profile_id, config.merged_profile_ids]);

  const groups = useMemo(() => {
    const list = Object.values(proxies).filter(
      (p) => GROUP_TYPES.has(p.type) && Array.isArray(p.all)
    );
    if (config.mode === "global") {
      return list.sort((a, b) => (a.name === "GLOBAL" ? -1 : b.name === "GLOBAL" ? 1 : 0));
    }
    return list.filter((g) => g.name !== "GLOBAL");
  }, [proxies, config.mode]);

  useEffect(() => {
    if (groups.length === 0) {
      setSelectedGroupName("");
      return;
    }
    if (!selectedGroupName || !groups.some((g) => g.name === selectedGroupName)) {
      setSelectedGroupName(groups[0].name);
    }
  }, [groups, selectedGroupName]);

  const currentGroup = useMemo(
    () => groups.find((g) => g.name === selectedGroupName) || groups[0] || null,
    [groups, selectedGroupName]
  );

  const detectedRegions = useMemo(() => {
    if (!currentGroup) return [];
    const map = new Map<string, string>();
    for (const n of currentGroup.all || []) {
      const r = detectNodeRegion(n);
      if (r && !map.has(r.code)) {
        map.set(r.code, r.name);
      }
    }
    return Array.from(map.entries());
  }, [currentGroup]);

  const getDelay = useCallback(
    (name: string): number | null => {
      const hist = proxies[name]?.history;
      if (!hist || hist.length === 0) return null;
      return hist[hist.length - 1].delay;
    },
    [proxies]
  );

  const visibleNodes = useMemo(() => {
    if (!currentGroup) return [];
    let nodes = (currentGroup.all || []).filter((n) => {
      const region = detectNodeRegion(n);
      const q = search.trim().toLowerCase();
      const matchSearch =
        !q ||
        n.toLowerCase().includes(q) ||
        (region?.name.toLowerCase().includes(q) ?? false);
      const matchRegion = regionFilter === "ALL" || region?.code === regionFilter;
      return matchSearch && matchRegion;
    });

    if (sortOrder !== "default") {
      nodes = [...nodes].sort((a, b) => {
        const da = getDelay(a);
        const db = getDelay(b);
        const va = da !== null && da > 0 ? da : Number.MAX_SAFE_INTEGER;
        const vb = db !== null && db > 0 ? db : Number.MAX_SAFE_INTEGER;
        if (va === vb) return 0;
        if (va === Number.MAX_SAFE_INTEGER) return 1;
        if (vb === Number.MAX_SAFE_INTEGER) return -1;
        return sortOrder === "asc" ? va - vb : vb - va;
      });
    }
    return nodes;
  }, [currentGroup, search, regionFilter, sortOrder, getDelay]);

  const chainNames = useMemo(() => new Set(chains.map((c) => c.name)), [chains]);

  const handleSelectNode = async (groupName: string, nodeName: string) => {
    try {
      await apiSelectProxy(groupName, nodeName);
      await loadProxies();
      notify(`已切换：${nodeName}`);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleTestCurrentGroup = async () => {
    if (!currentGroup) return;
    const seq = ++testSeqRef.current;
    setTestingGroup(true);
    try {
      await apiTestGroupDelay(currentGroup.name);
      if (seq !== testSeqRef.current) return;
      await loadProxies();
      const diag = await runNetworkDiagnostics();
      if (seq !== testSeqRef.current) return;
      setDiagReport(diag);
      const okCount = diag.checks.filter((c) => c.reachable).length;
      const ct = diag.content_test;
      notify(
        `测速完成：${okCount}/${diag.checks.length} 站点可达${
          ct?.success ? ` · ${ct.speed_kbps} KB/s` : ""
        }`
      );
    } catch (e) {
      if (seq === testSeqRef.current) notify(String(e));
    } finally {
      if (seq === testSeqRef.current) setTestingGroup(false);
    }
  };

  const handleTestSingleNode = async (e: React.MouseEvent, nodeName: string) => {
    e.stopPropagation();
    setTestingNode(nodeName);
    try {
      const delay = await apiTestProxyDelay(nodeName);
      await loadProxies();
      notify(delay > 0 ? `${nodeName}：${delay} ms` : `${nodeName}：超时`);
    } catch (err) {
      notify(String(err));
    } finally {
      setTestingNode(null);
    }
  };

  const handleToggleMergeProfile = async (pid: string) => {
    const exists = effectiveSelectedIds.includes(pid);
    if (exists && effectiveSelectedIds.length <= 1) {
      notify("至少保留 1 份配置");
      return;
    }
    const nextIds = exists
      ? effectiveSelectedIds.filter((id) => id !== pid)
      : [...effectiveSelectedIds, pid];
    setMerging(true);
    try {
      await setMergedProfiles(nextIds);
      await onRefreshState();
      setTimeout(loadProxies, 350);
      notify(nextIds.length >= 2 ? `已聚合 ${nextIds.length} 份订阅` : "已切回单配置模式");
    } catch (e) {
      notify(String(e));
    } finally {
      setMerging(false);
    }
  };

  const handleOpenChainsSheet = async () => {
    setChainsSheet(true);
    setCreatingChain(false);
    try {
      const nodes = await listActiveProfileNodes();
      setAvailableNodes(nodes);
      setEntryProxy(nodes[0] || "");
      setExitProxy(nodes[1] || nodes[0] || "");
    } catch {
      // ignore
    }
  };

  const handleCreateChain = async () => {
    try {
      await createChain(chainName, entryProxy, exitProxy);
      setChainName("");
      setCreatingChain(false);
      await onRefreshState();
      setTimeout(loadProxies, 350);
      notify("链式代理已创建并注入配置");
    } catch (e) {
      notify(String(e));
    }
  };

  const handleDeleteChain = async (id: string) => {
    try {
      await deleteChain(id);
      await onRefreshState();
      setTimeout(loadProxies, 350);
      notify("链式代理已删除");
    } catch (e) {
      notify(String(e));
    }
  };

  const cycleSort = () => {
    const next = sortOrder === "default" ? "asc" : sortOrder === "asc" ? "desc" : "default";
    setSortOrder(next);
    notify(
      next === "default"
        ? "排序：默认顺序"
        : next === "asc"
        ? "排序：延迟低 → 高"
        : "排序：延迟高 → 低"
    );
  };

  const delayClass = (delay: number | null) => {
    if (delay === null) return "ac-delay-tag";
    if (delay <= 0) return "ac-delay-tag err";
    if (delay < 180) return "ac-delay-tag ok";
    if (delay < 450) return "ac-delay-tag warn";
    return "ac-delay-tag err";
  };

  return (
    <>
      {/* Clash Proxies Top AppBar */}
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <span className="ac-appbar-title">代理</span>
          <button
            type="button"
            className="ac-mode-pill"
            onClick={() => setModeSheet(true)}
          >
            {t.mode[config.mode]}
          </button>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="ac-icon-btn"
            aria-label="搜索节点"
            onClick={() => {
              setSearchOpen((v) => !v);
              if (searchOpen) setSearch("");
            }}
          >
            {searchOpen ? <X size={19} /> : <Search size={19} />}
          </button>
          <button
            type="button"
            className="ac-icon-btn"
            aria-label="按延迟排序"
            style={{
              color: sortOrder !== "default" ? "var(--m3-primary)" : undefined,
            }}
            onClick={cycleSort}
          >
            <ArrowUpDown size={18} />
          </button>
        </div>
      </header>

      {/* Expandable Search Bar */}
      {searchOpen && (
        <div
          style={{
            padding: "8px 14px",
            background: "var(--m3-surface)",
            borderBottom: "1px solid var(--m3-outline)",
            flexShrink: 0,
          }}
        >
          <input
            className="input"
            autoFocus
            placeholder={t.proxies.searchPlaceholder}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      )}

      {/* Horizontal Scrollable Proxy Group Tabs (Signature Clash for Android) */}
      {groups.length > 0 && (
        <div className="ac-group-tabs">
          {groups.map((g) => (
            <button
              key={g.name}
              type="button"
              className={`ac-group-tab ${currentGroup?.name === g.name ? "active" : ""}`}
              onClick={() => {
                setSelectedGroupName(g.name);
                setRegionFilter("ALL");
              }}
            >
              {g.name}
            </button>
          ))}
        </div>
      )}

      <div className="ac-body with-fab">
        {/* Quick Feature Chips: Multi-Sub Merge, Proxy Chains, Region Filter */}
        <div className="ac-chip-strip">
          {profiles.length > 0 && (
            <button
              type="button"
              className={`ac-chip ${effectiveSelectedIds.length >= 2 ? "active" : ""}`}
              onClick={() => setMergeSheet(true)}
            >
              <Layers size={13} />
              多订阅聚合 ({effectiveSelectedIds.length}/{profiles.length})
            </button>
          )}
          <button
            type="button"
            className={`ac-chip ${chains.length > 0 ? "active" : ""}`}
            onClick={handleOpenChainsSheet}
          >
            <GitBranch size={13} />
            链式代理 ({chains.length})
          </button>
          {detectedRegions.length > 1 && (
            <>
              <button
                type="button"
                className={`ac-chip ${regionFilter === "ALL" ? "active" : ""}`}
                onClick={() => setRegionFilter("ALL")}
              >
                全部地区
              </button>
              {detectedRegions.map(([code, name]) => (
                <button
                  key={code}
                  type="button"
                  className={`ac-chip ${regionFilter === code ? "active" : ""}`}
                  onClick={() => setRegionFilter(code)}
                >
                  {name}
                </button>
              ))}
            </>
          )}
        </div>

        {/* Optional Diagnostics Strip after Batch Speed Test */}
        {diagReport && (
          <div className="ac-card" style={{ padding: "10px 12px" }}>
            <div className="row-between" style={{ marginBottom: 6 }}>
              <span style={{ fontSize: 12, fontWeight: 700 }}>
                实测出口：{diagReport.exit_ip || "未测得"}{" "}
                {diagReport.exit_country_code ? `(${diagReport.exit_country_code})` : ""}
              </span>
              <button
                type="button"
                className="ac-icon-btn"
                style={{ width: 24, height: 24 }}
                onClick={() => setDiagReport(null)}
              >
                <X size={14} />
              </button>
            </div>
            <div style={{ display: "flex", flexWrap: "wrap", gap: 5 }}>
              {diagReport.content_test && (
                <span
                  className={`badge ${diagReport.content_test.success ? "badge-ok" : "badge-err"}`}
                >
                  {diagReport.content_test.success
                    ? `速率 ${diagReport.content_test.speed_kbps} KB/s`
                    : "下载失败"}
                </span>
              )}
              {diagReport.checks.map((ck) => (
                <span
                  key={ck.name}
                  className={`badge ${ck.reachable ? "badge-ok" : "badge-err"}`}
                >
                  {ck.name}: {ck.reachable ? `${ck.latency_ms}ms` : "失败"}
                </span>
              ))}
            </div>
          </div>
        )}

        {/* Group Content or Stopped Empty State */}
        {!coreRunning || !currentGroup ? (
          <div
            className="ac-card"
            style={{
              textAlign: "center",
              padding: "36px 20px",
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              gap: 12,
            }}
          >
            <div style={{ fontSize: 15, fontWeight: 700 }}>
              {coreRunning ? "暂无可用代理组" : "Weige VPN 尚未启动"}
            </div>
            <div style={{ fontSize: 12.5, color: "var(--m3-text-sub)" }}>
              {coreRunning
                ? "请先在「配置」页面导入并启用一份有效订阅"
                : "启动后即可查看所有代理组、一键延迟测速并自由切换节点"}
            </div>
            {!coreRunning && (
              <button
                type="button"
                className="btn btn-primary"
                style={{ borderRadius: 999, padding: "10px 22px" }}
                onClick={onStartVpn}
              >
                <Play size={15} />
                立即启动 Weige VPN
              </button>
            )}
          </div>
        ) : (
          <>
            {/* Group Info Subheader */}
            <div
              className="row-between"
              style={{ padding: "0 2px", fontSize: 12, color: "var(--m3-text-sub)" }}
            >
              <span>
                {currentGroup.type} · 当前：
                <strong style={{ color: "var(--m3-text)" }}>{currentGroup.now || "-"}</strong>
              </span>
              <span>{visibleNodes.length} 个节点</span>
            </div>

            {/* 2-Column Material Clash Node Tiles */}
            <div className="ac-node-grid">
              {visibleNodes.map((nodeName) => {
                const info = proxies[nodeName];
                const delay = getDelay(nodeName);
                const isSelected = currentGroup.now === nodeName;
                const region = detectNodeRegion(nodeName);
                const isChain = chainNames.has(nodeName);
                return (
                  <div
                    key={nodeName}
                    className={`ac-node-tile ${isSelected ? "selected" : ""}`}
                    onClick={() => handleSelectNode(currentGroup.name, nodeName)}
                  >
                    <div className="ac-node-tile-name">{nodeName}</div>
                    <div className="ac-node-tile-footer">
                      <span className="ac-node-proto">
                        {isChain
                          ? "链式"
                          : info?.type || "Proxy"}
                        {region ? ` · ${region.code}` : ""}
                      </span>
                      <button
                        type="button"
                        className={delayClass(delay)}
                        onClick={(e) => handleTestSingleNode(e, nodeName)}
                      >
                        {testingNode === nodeName
                          ? "..."
                          : delay === null
                          ? "测速"
                          : delay <= 0
                          ? "超时"
                          : `${delay}ms`}
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>

      {/* Clash for Android Signature Floating Lightning Speed-Test FAB */}
      {coreRunning && currentGroup && (
        <button
          type="button"
          className="ac-fab"
          aria-label="测试当前组全部节点延迟"
          disabled={testingGroup}
          onClick={handleTestCurrentGroup}
        >
          <Zap size={24} className={testingGroup ? "ac-spin" : ""} />
        </button>
      )}

      {/* Mode Switch Bottom Sheet */}
      {modeSheet && (
        <div className="ac-sheet-backdrop" onClick={() => setModeSheet(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">切换代理模式</div>
            {(["rule", "global", "direct"] as const).map((m) => (
              <button
                key={m}
                type="button"
                className="ac-sheet-action-btn"
                style={{
                  background: config.mode === m ? "var(--m3-primary-container)" : undefined,
                  justifyContent: "space-between",
                }}
                onClick={() => {
                  onChangeMode(m);
                  setModeSheet(false);
                }}
              >
                <span>{t.mode[m]}模式</span>
                {config.mode === m && <Check size={18} color="var(--m3-primary)" />}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Multi-Subscription Merge Bottom Sheet */}
      {mergeSheet && (
        <div className="ac-sheet-backdrop" onClick={() => setMergeSheet(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">
              <span>多订阅聚合</span>
              <span className="badge badge-accent">
                已选 {effectiveSelectedIds.length} / {profiles.length}
              </span>
            </div>
            <div style={{ fontSize: 12, color: "var(--m3-text-sub)", lineHeight: 1.5 }}>
              {t.proxies.mergeHint}
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {profiles.map((p) => {
                const checked = effectiveSelectedIds.includes(p.id);
                return (
                  <button
                    key={p.id}
                    type="button"
                    disabled={merging}
                    className="ac-sheet-action-btn"
                    style={{
                      background: checked ? "var(--m3-primary-container)" : "var(--m3-surface-2)",
                      justifyContent: "space-between",
                      padding: "12px 14px",
                    }}
                    onClick={() => handleToggleMergeProfile(p.id)}
                  >
                    <span style={{ fontWeight: 600 }}>{p.name}</span>
                    {checked && <Check size={18} color="var(--m3-primary)" />}
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Two-Hop Proxy Chains Bottom Sheet */}
      {chainsSheet && (
        <div className="ac-sheet-backdrop" onClick={() => setChainsSheet(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">
              <span>双跳链式代理</span>
              {!creatingChain && (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => setCreatingChain(true)}
                >
                  <Plus size={13} />
                  新建链路
                </button>
              )}
            </div>

            {!creatingChain ? (
              <>
                <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>
                  {t.proxies.chainDesc}
                </div>
                {chains.length === 0 ? (
                  <div
                    style={{
                      padding: "18px 12px",
                      textAlign: "center",
                      fontSize: 13,
                      color: "var(--m3-text-sub)",
                    }}
                  >
                    {t.proxies.noChains}
                  </div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                    {chains.map((ch) => (
                      <div
                        key={ch.id}
                        className="row-between"
                        style={{
                          padding: "10px 12px",
                          borderRadius: 12,
                          background: "var(--m3-surface-2)",
                        }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: 13.5 }}>{ch.name}</div>
                          <div
                            style={{
                              fontSize: 11.5,
                              color: "var(--m3-text-sub)",
                              marginTop: 2,
                              wordBreak: "break-word",
                            }}
                          >
                            本机 → {ch.entry_proxy} → {ch.exit_proxy}
                          </div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => handleDeleteChain(ch.id)}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </>
            ) : (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>{t.proxies.chainName}</div>
                  <input
                    className="input"
                    placeholder="例如：日本落地住宅链"
                    value={chainName}
                    onChange={(e) => setChainName(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>{t.proxies.entryProxy}</div>
                  <select
                    className="select"
                    value={entryProxy}
                    onChange={(e) => setEntryProxy(e.target.value)}
                  >
                    {availableNodes.map((n) => (
                      <option key={`e-${n}`} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>{t.proxies.exitProxy}</div>
                  <select
                    className="select"
                    value={exitProxy}
                    onChange={(e) => setExitProxy(e.target.value)}
                  >
                    {availableNodes.map((n) => (
                      <option key={`x-${n}`} value={n}>
                        {n}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="row-gap" style={{ justifyContent: "flex-end", marginTop: 4 }}>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => setCreatingChain(false)}
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={
                      !chainName.trim() || !entryProxy || !exitProxy || entryProxy === exitProxy
                    }
                    onClick={handleCreateChain}
                  >
                    创建并注入
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </>
  );
};
