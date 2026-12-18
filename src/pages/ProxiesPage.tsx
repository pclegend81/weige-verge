import React, { useEffect, useMemo, useState } from "react";
import {
  Check,
  ChevronDown,
  ChevronRight,
  Gauge,
  GitBranch,
  Layers,
  Plus,
  RefreshCw,
  Search,
  Trash2,
} from "lucide-react";
import {
  apiGetProxies,
  apiGetProxyProviders,
  apiHealthcheckProxyProvider,
  apiSelectProxy,
  apiTestGroupDelay,
  apiTestProxyDelay,
  apiUpdateProxyProvider,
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
  ProxyProviderInfo,
} from "../types/weige";
import type { translations } from "../i18n/translations";

interface ProxiesPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  profiles: ProfileItem[];
  chains: ProxyChainItem[];
  coreRunning: boolean;
  isActive?: boolean;
  onChangeMode: (mode: "rule" | "global" | "direct") => void;
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}

const GROUP_TYPES = new Set([
  "Selector",
  "URLTest",
  "Fallback",
  "LoadBalance",
  "Relay",
]);

export const ProxiesPage: React.FC<ProxiesPageProps> = ({
  t,
  config,
  profiles,
  chains,
  coreRunning,
  isActive = true,
  onChangeMode,
  onRefreshState,
  notify,
}) => {
  const [proxies, setProxies] = useState<Record<string, ProxyInfo>>({});
  const [proxyProviders, setProxyProviders] = useState<ProxyProviderInfo[]>([]);
  const [updatingProvider, setUpdatingProvider] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [regionFilter, setRegionFilter] = useState<string>("ALL");
  const [sortOrder, setSortOrder] = useState<"default" | "asc" | "desc">("default");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [testingGroup, setTestingGroup] = useState<string | null>(null);
  const [testingNode, setTestingNode] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<DiagnosticsReport | null>(null);
  const [merging, setMerging] = useState(false);
  const testSeqRef = React.useRef(0);

  // Chain modal state
  const [chainModal, setChainModal] = useState(false);
  const [availableNodes, setAvailableNodes] = useState<string[]>([]);
  const [chainName, setChainName] = useState("");
  const [entryProxy, setEntryProxy] = useState("");
  const [exitProxy, setExitProxy] = useState("");

  // Selected profile IDs for merge view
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
  const loadProxies = async () => {
    const seq = ++loadSeqRef.current;
    if (!coreRunning) {
      setProxies({});
      return;
    }
    try {
      const [data, provMap] = await Promise.all([
        apiGetProxies(),
        apiGetProxyProviders().catch(() => ({})),
      ]);
      if (seq !== loadSeqRef.current) return;
      setProxies(data);
      const provList = Object.values(provMap).filter(
        (p) => p.vehicleType && p.vehicleType !== "Compatible"
      );
      setProxyProviders(provList);
      setExpanded((prev) => {
        const next = { ...prev };
        Object.keys(data).forEach((k, idx) => {
          if (GROUP_TYPES.has(data[k].type) && next[k] === undefined) {
            next[k] = idx < 2;
          }
        });
        return next;
      });
    } catch {
      // core may still be warming up
    }
  };

  useEffect(() => {
    if (isActive) {
      loadProxies();
    }
  }, [isActive, coreRunning, config.mode, config.current_profile_id, config.merged_profile_ids]);

  const handleToggleMergeProfile = async (pid: string) => {
    const exists = effectiveSelectedIds.includes(pid);
    if (exists && effectiveSelectedIds.length <= 1) {
      notify("至少保留 1 份配置处于选中状态");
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
      notify(
        nextIds.length >= 2
          ? `已聚合 ${nextIds.length} 份订阅并热重载节点`
          : "已切换回单配置模式"
      );
    } catch (e) {
      notify(String(e));
    } finally {
      setMerging(false);
    }
  };

  const groups = useMemo(() => {
    const list = Object.values(proxies).filter(
      (p) => GROUP_TYPES.has(p.type) && Array.isArray(p.all)
    );
    if (config.mode === "global") {
      return list.sort((a, b) => (a.name === "GLOBAL" ? -1 : b.name === "GLOBAL" ? 1 : 0));
    }
    return list.filter((g) => g.name !== "GLOBAL");
  }, [proxies, config.mode]);

  const detectedRegions = useMemo(() => {
    const map = new Map<string, string>();
    for (const g of groups) {
      for (const n of g.all || []) {
        const r = detectNodeRegion(n);
        if (r && !map.has(r.code)) {
          map.set(r.code, `${r.name} (${r.code})`);
        }
      }
    }
    return Array.from(map.entries());
  }, [groups]);

  const getDelay = (name: string): number | null => {
    const hist = proxies[name]?.history;
    if (!hist || hist.length === 0) return null;
    return hist[hist.length - 1].delay;
  };

  const handleOpenChainModal = async () => {
    try {
      const nodes = await listActiveProfileNodes();
      setAvailableNodes(nodes);
      setEntryProxy(nodes[0] || "");
      setExitProxy(nodes[1] || nodes[0] || "");
      setChainName("");
      setChainModal(true);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleCreateChain = async () => {
    try {
      await createChain(chainName, entryProxy, exitProxy);
      setChainModal(false);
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

  const handleSelect = async (groupName: string, nodeName: string) => {
    try {
      const res = await apiSelectProxy(groupName, nodeName);
      await loadProxies();
      if (res?.region_sync?.message) {
        notify(`已切换到 ${nodeName}（${res.region_sync.message}）`);
      }
    } catch (e) {
      notify(String(e));
    }
  };

  const handleTestGroup = async (groupName: string) => {
    const seq = ++testSeqRef.current;
    setTestingGroup(groupName);
    try {
      await apiTestGroupDelay(groupName);
      if (seq !== testSeqRef.current) return;
      await loadProxies();
      const diag = await runNetworkDiagnostics();
      if (seq !== testSeqRef.current) return;
      setDiagReport(diag);
      const okCount = diag.checks.filter((c) => c.reachable).length;
      const ct = diag.content_test;
      notify(
        `测速完成：网站检测 ${okCount}/${diag.checks.length} 可达${
          ct ? (ct.success ? ` · 内容实测 ${ct.speed_kbps} KB/s` : " · 内容下载失败") : ""
        }`
      );
    } catch (e) {
      if (seq === testSeqRef.current) notify(String(e));
    } finally {
      if (seq === testSeqRef.current) setTestingGroup(null);
    }
  };

  const handleTestNode = async (e: React.MouseEvent, nodeName: string) => {
    e.stopPropagation();
    const seq = ++testSeqRef.current;
    setTestingNode(nodeName);
    try {
      await apiTestProxyDelay(nodeName);
      if (seq !== testSeqRef.current) return;
      await loadProxies();
      const diag = await runNetworkDiagnostics();
      if (seq !== testSeqRef.current) return;
      setDiagReport(diag);
    } catch (err) {
      if (seq === testSeqRef.current) notify(String(err));
    } finally {
      if (seq === testSeqRef.current) setTestingNode(null);
    }
  };

  const delayClass = (delay: number | null) => {
    if (delay === null) return "badge";
    if (delay === 0) return "badge badge-err";
    if (delay < 180) return "badge badge-ok";
    if (delay < 450) return "badge badge-warn";
    return "badge badge-err";
  };

  const chainNames = useMemo(() => new Set(chains.map((c) => c.name)), [chains]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="page-header" style={{ marginBottom: 2 }}>
        <h1 className="page-title">{t.proxies.title}</h1>
        <div className="row-gap" style={{ width: "100%", flex: "1 1 auto" }}>
          <div style={{ position: "relative", flex: "1 1 160px", minWidth: 0 }}>
            <Search
              size={14}
              style={{
                position: "absolute",
                left: 10,
                top: "50%",
                transform: "translateY(-50%)",
                color: "var(--text-secondary)",
              }}
            />
            <input
              className="input"
              style={{ paddingLeft: 30 }}
              placeholder={t.proxies.searchPlaceholder}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="select"
            style={{ width: 130 }}
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value)}
          >
            <option value="ALL">{t.proxies.allRegions}</option>
            {detectedRegions.map(([code, label]) => (
              <option key={code} value={code}>
                {label}
              </option>
            ))}
          </select>
          <select
            className="select"
            style={{ width: 145 }}
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value as "default" | "asc" | "desc")}
          >
            <option value="default">{t.proxies.sortDefault}</option>
            <option value="asc">{t.proxies.sortDelayAsc}</option>
            <option value="desc">{t.proxies.sortDelayDesc}</option>
          </select>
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

      {/* Multi-Subscription Merge Bar */}
      {profiles.length > 0 && (
        <div className="card">
          <div className="card-title">
            <span className="row-gap">
              <Layers size={16} />
              {t.proxies.mergeTitle}
            </span>
            <span className="badge badge-accent">
              {t.proxies.mergeActiveCount} {effectiveSelectedIds.length} / {profiles.length}
            </span>
          </div>
          <div className="row-gap" style={{ marginBottom: 8 }}>
            {profiles.map((p) => {
              const checked = effectiveSelectedIds.includes(p.id);
              return (
                <button
                  key={p.id}
                  disabled={merging}
                  className={`btn btn-sm ${checked ? "btn-primary" : ""}`}
                  onClick={() => handleToggleMergeProfile(p.id)}
                >
                  {checked && <Check size={13} />}
                  {p.name}
                </button>
              );
            })}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            {t.proxies.mergeHint}
          </div>
        </div>
      )}

      {/* Two-Hop Proxy Chains Card */}
      <div className="card">
        <div className="card-title">
          <span className="row-gap">
            <GitBranch size={16} />
            {t.proxies.chainsTitle}
          </span>
          <button className="btn btn-sm btn-primary" onClick={handleOpenChainModal}>
            <Plus size={13} />
            {t.proxies.createChain}
          </button>
        </div>
        <div
          style={{
            fontSize: 12,
            color: "var(--text-secondary)",
            marginBottom: chains.length > 0 ? 10 : 0,
          }}
        >
          {chains.length === 0 ? t.proxies.noChains : t.proxies.chainDesc}
        </div>
        {chains.length > 0 && (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {chains.map((ch) => (
              <div
                key={ch.id}
                className="row-between"
                style={{
                  padding: "8px 12px",
                  borderRadius: 8,
                  background: "var(--bg-input)",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div className="row-gap">
                  <strong style={{ fontSize: 13 }}>{ch.name}</strong>
                  <span className="badge badge-accent">
                    本机 → {ch.entry_proxy} → {ch.exit_proxy}
                  </span>
                </div>
                <button
                  className="btn btn-sm btn-danger"
                  onClick={() => handleDeleteChain(ch.id)}
                >
                  <Trash2 size={12} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Proxy Providers Card */}
      {proxyProviders.length > 0 && (
        <div className="card">
          <div className="card-title">
            <span className="row-gap">
              <Layers size={16} />
              外部代理集 (Proxy Providers)
            </span>
            <span className="badge">{proxyProviders.length} 个</span>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {proxyProviders.map((pp) => (
              <div
                key={pp.name}
                className="row-between"
                style={{
                  padding: "8px 12px",
                  borderRadius: 8,
                  background: "var(--bg-input)",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div style={{ minWidth: 0 }}>
                  <div className="row-gap">
                    <strong style={{ fontSize: 13 }}>{pp.name}</strong>
                    <span className="badge">{pp.vehicleType}</span>
                    <span className="badge badge-accent">{pp.proxies?.length ?? 0} 节点</span>
                  </div>
                  {pp.updatedAt && (
                    <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 2 }}>
                      更新于 {new Date(pp.updatedAt).toLocaleString()}
                    </div>
                  )}
                </div>
                <div className="row-gap" style={{ gap: 6 }}>
                  <button
                    className="btn btn-sm"
                    disabled={updatingProvider === pp.name}
                    onClick={async () => {
                      setUpdatingProvider(pp.name);
                      try {
                        await apiHealthcheckProxyProvider(pp.name);
                        await loadProxies();
                        notify(`已完成代理集 ${pp.name} 测速`);
                      } catch (e) {
                        notify(String(e));
                      } finally {
                        setUpdatingProvider(null);
                      }
                    }}
                  >
                    <Gauge size={13} />
                    测速
                  </button>
                  <button
                    className="btn btn-sm btn-primary"
                    disabled={updatingProvider === pp.name}
                    onClick={async () => {
                      setUpdatingProvider(pp.name);
                      try {
                        await apiUpdateProxyProvider(pp.name);
                        await loadProxies();
                        notify(`已更新代理集 ${pp.name}`);
                      } catch (e) {
                        notify(String(e));
                      } finally {
                        setUpdatingProvider(null);
                      }
                    }}
                  >
                    <RefreshCw size={13} />
                    更新
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {diagReport && (
        <div className="card">
          <div className="card-title">
            <span>内容吞吐与目标网站实测结果</span>
            <span className="badge badge-accent">
              出口：{diagReport.exit_ip || "未测得"}{" "}
              {diagReport.exit_country_code ? `(${diagReport.exit_country_code})` : ""}
            </span>
          </div>
          <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
            {diagReport.content_test && (
              <span
                className={`badge ${diagReport.content_test.success ? "badge-ok" : "badge-err"}`}
                title={diagReport.content_test.url}
              >
                内容：{diagReport.content_test.detail}
              </span>
            )}
            {diagReport.checks.map((ck) => (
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

      {groups.length === 0 ? (
        <div className="card" style={{ color: "var(--text-secondary)", fontSize: 14 }}>
          {t.proxies.noGroups}
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          {groups.map((group) => {
            const isOpen = !!expanded[group.name];
            let nodes = (group.all || []).filter((n) => {
              const region = detectNodeRegion(n);
              const matchSearch = !search.trim()
                ? true
                : n.toLowerCase().includes(search.toLowerCase()) ||
                  group.name.toLowerCase().includes(search.toLowerCase()) ||
                  (region?.name.includes(search) ?? false);
              const matchRegion =
                regionFilter === "ALL" ? true : region?.code === regionFilter;
              return matchSearch && matchRegion;
            });

            if (sortOrder !== "default") {
              nodes = [...nodes].sort((a, b) => {
                const da = getDelay(a);
                const db = getDelay(b);
                const va = da !== null && da > 0 ? da : Number.MAX_SAFE_INTEGER;
                const vb = db !== null && db > 0 ? db : Number.MAX_SAFE_INTEGER;
                if (va === Number.MAX_SAFE_INTEGER && vb === Number.MAX_SAFE_INTEGER) {
                  return 0;
                }
                if (va === Number.MAX_SAFE_INTEGER) return 1;
                if (vb === Number.MAX_SAFE_INTEGER) return -1;
                return sortOrder === "asc" ? va - vb : vb - va;
              });
            }

            return (
              <div key={group.name} className="card">
                <div
                  className="row-between"
                  style={{ cursor: "pointer", flexWrap: "wrap", gap: 8 }}
                  onClick={() =>
                    setExpanded((prev) => ({
                      ...prev,
                      [group.name]: !prev[group.name],
                    }))
                  }
                >
                  <div className="row-gap">
                    {isOpen ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
                    <strong style={{ fontSize: 16 }}>{group.name}</strong>
                    <span className="badge">{group.type}</span>
                    {group.now && (
                      <span className="badge badge-accent">
                        {t.proxies.current}: {group.now}
                      </span>
                    )}
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {nodes.length} {t.proxies.nodesCount}
                    </span>
                  </div>
                  <button
                    className="btn btn-sm"
                    disabled={testingGroup === group.name}
                    onClick={(e) => {
                      e.stopPropagation();
                      handleTestGroup(group.name);
                    }}
                  >
                    <Gauge size={14} />
                    {testingGroup === group.name ? t.proxies.testing : t.proxies.testAll}
                  </button>
                </div>

                {isOpen && (
                  <div className="grid-nodes" style={{ marginTop: 14 }}>
                    {nodes.map((nodeName) => {
                      const info = proxies[nodeName];
                      const delay = getDelay(nodeName);
                      const isSelected = group.now === nodeName;
                      const region = detectNodeRegion(nodeName);
                      const isChain = chainNames.has(nodeName);
                      return (
                        <div
                          key={nodeName}
                          className={`node-card ${isSelected ? "selected" : ""}`}
                          onClick={() => handleSelect(group.name, nodeName)}
                        >
                          <div className="node-name" title={nodeName}>
                            {nodeName}
                          </div>
                          <div className="row-between" style={{ gap: 6, flexWrap: "wrap" }}>
                            <div className="row-gap" style={{ gap: 4, minWidth: 0 }}>
                              <span className="badge">{info?.type || "Proxy"}</span>
                              {isChain && <span className="badge badge-accent">链式</span>}
                              {region && <span className="badge">{region.code}</span>}
                            </div>
                            <button
                              className={delayClass(delay)}
                              style={{
                                border: "none",
                                cursor: "pointer",
                                whiteSpace: "nowrap",
                                flexShrink: 0,
                              }}
                              onClick={(e) => handleTestNode(e, nodeName)}
                            >
                              {testingNode === nodeName
                                ? "..."
                                : delay === null
                                ? "Ping"
                                : delay === 0
                                ? t.proxies.timeout
                                : `${delay} ms`}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {/* Create Chain Modal */}
      {chainModal && (
        <div className="modal-backdrop" onClick={() => setChainModal(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="row-between">
              <strong>{t.proxies.createChain}</strong>
              <button className="btn btn-sm" onClick={() => setChainModal(false)}>
                {t.profiles.cancel}
              </button>
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {t.proxies.chainDesc}
            </div>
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
                  <option key={`entry-${n}`} value={n}>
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
                  <option key={`exit-${n}`} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setChainModal(false)}>
                {t.profiles.cancel}
              </button>
              <button
                className="btn btn-primary"
                disabled={!chainName.trim() || !entryProxy || !exitProxy || entryProxy === exitProxy}
                onClick={handleCreateChain}
              >
                {t.proxies.createChain}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
