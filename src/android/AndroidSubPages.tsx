import React, { useEffect, useMemo, useState } from "react";
import {
  ArrowDown,
  ArrowLeft,
  ArrowUp,
  CheckCircle2,
  Edit3,
  FileUp,
  Globe,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Search,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  addCustomRule,
  apiCloseAllConnections,
  apiCloseConnection,
  apiGetRules,
  deleteCustomRule,
  listAvailablePolicies,
  moveCustomRule,
  runNetworkDiagnostics,
  toggleCustomRule,
  updateCustomRule,
} from "../services/tauri";
import { QuickRuleModal } from "../components/QuickRuleModal";
import { QxImportModal } from "../components/QxImportModal";
import {
  extractProcessName,
  filterConnections,
  type NetworkFilter,
} from "../utils/connectionRules";
import { formatBytes } from "../utils/format";
import type {
  ConnectionInfo,
  ConnectionsResponse,
  CoreLogLine,
  CustomRuleItem,
  DiagnosticsReport,
  RuleInfo,
} from "../types/weige";
import type { translations } from "../i18n/translations";

const RULE_TYPES = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "DOMAIN-WILDCARD",
  "DOMAIN-REGEX",
  "IP-CIDR",
  "IP-CIDR6",
  "GEOIP",
  "IP-ASN",
  "PROCESS-NAME",
  "RULE-SET",
  "DST-PORT",
  "MATCH",
];

/* ============================================================
   1. Android Clash Rules Sub-Page (Custom Rules + QX + Core Rules)
   ============================================================ */
export const AndroidRulesSubPage: React.FC<{
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  coreRunning: boolean;
  currentProfileId: string | null;
  customRules: CustomRuleItem[];
  onBack: () => void;
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}> = ({
  t,
  coreRunning,
  currentProfileId,
  customRules,
  onBack,
  onRefreshState,
  notify,
}) => {
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [search, setSearch] = useState("");
  const [qxOpen, setQxOpen] = useState(false);
  const [addOpen, setAddOpen] = useState(false);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [overrideSourceHint, setOverrideSourceHint] = useState<string | null>(null);
  const [policies, setPolicies] = useState<string[]>([
    "Weige 节点选择",
    "DIRECT",
    "REJECT",
  ]);
  const [ruleType, setRuleType] = useState("DOMAIN-SUFFIX");
  const [payload, setPayload] = useState("");
  const [policy, setPolicy] = useState("Weige 节点选择");
  const [noResolve, setNoResolve] = useState(true);

  const loadRules = () => {
    if (!coreRunning) {
      setRules([]);
      return;
    }
    apiGetRules()
      .then(setRules)
      .catch(() => setRules([]));
  };

  useEffect(() => {
    loadRules();
  }, [coreRunning, customRules]);

  const refreshPolicyList = async (preferredPolicy?: string) => {
    try {
      const list = await listAvailablePolicies();
      if (list.length > 0) {
        setPolicies(list);
        if (preferredPolicy) {
          setPolicy(preferredPolicy);
        } else if (!list.includes(policy)) {
          setPolicy(list[0]);
        }
        return;
      }
    } catch {
      // keep defaults
    }
    if (preferredPolicy) setPolicy(preferredPolicy);
  };

  const handleOpenAdd = async () => {
    setEditingRuleId(null);
    setOverrideSourceHint(null);
    setRuleType("DOMAIN-SUFFIX");
    setPayload("");
    setNoResolve(true);
    await refreshPolicyList();
    setAddOpen(true);
  };

  const handleOpenEditCustom = async (cr: CustomRuleItem) => {
    setEditingRuleId(cr.id);
    setOverrideSourceHint(null);
    setRuleType(cr.rule_type);
    setPayload(cr.payload);
    setNoResolve(cr.no_resolve);
    await refreshPolicyList(cr.policy);
    setAddOpen(true);
  };

  const handleOpenEditActive = async (r: RuleInfo) => {
    const rTypeUpper = r.type.trim().toUpperCase();
    const rPayloadTrim = r.payload.trim();
    const existingCustom = customRules.find(
      (cr) =>
        cr.rule_type.toUpperCase() === rTypeUpper &&
        (rTypeUpper === "MATCH" || cr.payload.trim() === rPayloadTrim)
    );
    if (existingCustom) {
      await handleOpenEditCustom(existingCustom);
      return;
    }
    setEditingRuleId(null);
    setOverrideSourceHint(
      `正在覆写订阅/内置规则，保存后将作为优先规则生效（原策略：${r.proxy}）`
    );
    setRuleType(rTypeUpper || "DOMAIN-SUFFIX");
    setPayload(rTypeUpper === "MATCH" ? "" : rPayloadTrim);
    setNoResolve(true);
    await refreshPolicyList(r.proxy);
    setAddOpen(true);
  };

  const handleCreateRule = async () => {
    try {
      if (editingRuleId) {
        await updateCustomRule({ id: editingRuleId, ruleType, payload, policy, noResolve });
        notify("自定义规则已更新并热重载");
      } else {
        await addCustomRule({ ruleType, payload, policy, noResolve });
        notify(overrideSourceHint ? "已添加优先覆写规则并热重载" : "自定义规则已添加并热重载");
      }
      setAddOpen(false);
      await onRefreshState();
      setTimeout(loadRules, 350);
    } catch (e) {
      notify(String(e));
    }
  };

  const ruleTypeOptions = useMemo(
    () => (RULE_TYPES.includes(ruleType) ? RULE_TYPES : [ruleType, ...RULE_TYPES]),
    [ruleType]
  );

  const policyOptions = useMemo(
    () => (policies.includes(policy) || !policy ? policies : [policy, ...policies]),
    [policies, policy]
  );

  const filtered = useMemo(() => {
    if (!search.trim()) return rules.slice(0, 250);
    const q = search.toLowerCase();
    return rules
      .filter(
        (r) =>
          r.type.toLowerCase().includes(q) ||
          r.payload.toLowerCase().includes(q) ||
          r.proxy.toLowerCase().includes(q)
      )
      .slice(0, 250);
  }, [rules, search]);

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <button type="button" className="ac-icon-btn" onClick={onBack} aria-label="返回">
            <ArrowLeft size={20} />
          </button>
          <span className="ac-appbar-title">分流规则 ({rules.length})</span>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="ac-mode-pill"
            onClick={() => setQxOpen(true)}
          >
            <FileUp size={13} />
            导入 QX
          </button>
        </div>
      </header>

      <div className="ac-body subpage-with-fab">
        <div style={{ position: "relative" }}>
          <Search
            size={15}
            style={{
              position: "absolute",
              left: 12,
              top: "50%",
              transform: "translateY(-50%)",
              color: "var(--m3-text-sub)",
            }}
          />
          <input
            className="input"
            style={{ paddingLeft: 34, borderRadius: 12 }}
            placeholder={t.rules.searchPlaceholder}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {/* Custom Priority Rules */}
        <div className="ac-section-label">自定义优先规则 ({customRules.length})</div>
        <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {customRules.length === 0 ? (
            <div style={{ fontSize: 12.5, color: "var(--m3-text-sub)" }}>
              点击右下角 + 添加自定义优先规则，或右上角导入 QX 规则
            </div>
          ) : (
            customRules.map((cr, idx) => (
              <div
                key={cr.id}
                style={{
                  padding: "10px 10px",
                  borderRadius: 12,
                  background: "var(--m3-surface-2)",
                  opacity: cr.enabled ? 1 : 0.55,
                  display: "flex",
                  flexDirection: "column",
                  gap: 8,
                }}
              >
                <div className="row-between">
                  <div className="row-gap" style={{ gap: 6, minWidth: 0, flex: 1 }}>
                    <span className="badge">{cr.rule_type}</span>
                    <strong style={{ fontSize: 13, wordBreak: "break-all" }}>
                      {cr.payload || "*"}
                    </strong>
                  </div>
                  <button
                    type="button"
                    className={`toggle ${cr.enabled ? "on" : ""}`}
                    style={{ transform: "scale(0.84)" }}
                    onClick={async () => {
                      await toggleCustomRule(cr.id, !cr.enabled);
                      await onRefreshState();
                    }}
                  />
                </div>
                <div className="row-between">
                  <span className="badge badge-accent">{cr.policy}</span>
                  <div className="row-gap" style={{ gap: 4 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label="编辑规则"
                      onClick={() => handleOpenEditCustom(cr)}
                    >
                      <Edit3 size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={idx === 0}
                      onClick={async () => {
                        await moveCustomRule(cr.id, "up");
                        await onRefreshState();
                      }}
                    >
                      <ArrowUp size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={idx === customRules.length - 1}
                      onClick={async () => {
                        await moveCustomRule(cr.id, "down");
                        await onRefreshState();
                      }}
                    >
                      <ArrowDown size={12} />
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={async () => {
                        await deleteCustomRule(cr.id);
                        await onRefreshState();
                      }}
                    >
                      <Trash2 size={12} />
                    </button>
                  </div>
                </div>
              </div>
            ))
          )}
        </div>

        {/* Active Core Rules */}
        <div className="ac-section-label">当前内核生效规则（前 {filtered.length} 条）</div>
        {filtered.length === 0 ? (
          <div className="ac-card" style={{ fontSize: 13, color: "var(--m3-text-sub)" }}>
            {t.rules.empty}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {filtered.map((r, idx) => (
              <div
                key={`${r.type}-${r.payload}-${idx}`}
                className="ac-card"
                style={{ padding: "10px 12px" }}
              >
                <div className="row-between" style={{ gap: 8 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="row-gap" style={{ gap: 6 }}>
                      <span className="badge">{r.type}</span>
                      <span style={{ fontSize: 12.5, wordBreak: "break-all" }}>
                        {r.payload || "*"}
                      </span>
                    </div>
                  </div>
                  <div className="row-gap" style={{ gap: 6, flexShrink: 0 }}>
                    <span className="badge badge-accent">{r.proxy}</span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      aria-label="编辑或覆写规则"
                      onClick={() => handleOpenEditActive(r)}
                    >
                      <Edit3 size={12} />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <button
        type="button"
        className="ac-fab subpage"
        aria-label="添加自定义规则"
        onClick={handleOpenAdd}
      >
        <Plus size={25} />
      </button>

      {addOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setAddOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">{editingRuleId ? t.rules.editRule : t.rules.addRule}</div>
            {overrideSourceHint && (
              <div
                style={{
                  fontSize: 12,
                  color: "var(--m3-primary, var(--accent))",
                  background: "var(--m3-surface-2)",
                  padding: "8px 10px",
                  borderRadius: 10,
                }}
              >
                {overrideSourceHint}
              </div>
            )}
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.ruleType}</div>
              <select
                className="select"
                value={ruleType}
                onChange={(e) => setRuleType(e.target.value)}
              >
                {ruleTypeOptions.map((rt) => (
                  <option key={rt} value={rt}>
                    {rt}
                  </option>
                ))}
              </select>
            </div>
            {ruleType !== "MATCH" && (
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.rulePayload}</div>
                <input
                  className="input"
                  placeholder="例如：claude.ai 或 192.168.0.0/16"
                  value={payload}
                  onChange={(e) => setPayload(e.target.value)}
                />
              </div>
            )}
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.rulePolicy}</div>
              <select
                className="select"
                value={policy}
                onChange={(e) => setPolicy(e.target.value)}
              >
                {policyOptions.map((p) => (
                  <option key={p} value={p}>
                    {p}
                  </option>
                ))}
              </select>
            </div>
            {(ruleType.startsWith("IP-") || ruleType === "GEOIP") && (
              <div className="ac-switch-item">
                <span style={{ fontSize: 13 }}>{t.rules.noResolve}</span>
                <button
                  type="button"
                  className={`toggle ${noResolve ? "on" : ""}`}
                  onClick={() => setNoResolve((v) => !v)}
                />
              </div>
            )}
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" onClick={() => setAddOpen(false)}>
                取消
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={ruleType !== "MATCH" && !payload.trim()}
                onClick={handleCreateRule}
              >
                {editingRuleId || overrideSourceHint ? t.rules.saveRule : "添加并应用"}
              </button>
            </div>
          </div>
        </div>
      )}

      {qxOpen && (
        <QxImportModal
          t={t}
          profileId={currentProfileId}
          onClose={() => setQxOpen(false)}
          onSuccess={async () => {
            await onRefreshState();
            setTimeout(loadRules, 400);
          }}
          notify={notify}
        />
      )}
    </>
  );
};

/* ============================================================
   2. Android Clash Connections Sub-Page
   ============================================================ */
export const AndroidConnectionsSubPage: React.FC<{
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  data: ConnectionsResponse | null;
  onBack: () => void;
  onRefresh: () => void;
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}> = ({ t, data, onBack, onRefresh, onRefreshState, notify }) => {
  const [search, setSearch] = useState("");
  const [networkFilter, setNetworkFilter] = useState<NetworkFilter>("all");
  const [ruleTarget, setRuleTarget] = useState<ConnectionInfo | null>(null);

  const rawItems = data?.connections || [];
  const counts = useMemo(() => {
    let tcp = 0;
    let udp = 0;
    for (const c of rawItems) {
      const n = (c.metadata.network || "").toLowerCase();
      if (n === "tcp") tcp++;
      else if (n === "udp") udp++;
    }
    return { all: rawItems.length, tcp, udp };
  }, [rawItems]);

  const list = useMemo(
    () => filterConnections(rawItems, search, networkFilter),
    [rawItems, search, networkFilter]
  );

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <button type="button" className="ac-icon-btn" onClick={onBack} aria-label="返回">
            <ArrowLeft size={20} />
          </button>
          <span className="ac-appbar-title">实时连接 ({list.length})</span>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="btn btn-sm btn-danger"
            onClick={async () => {
              try {
                await apiCloseAllConnections();
                onRefresh();
                notify("已断开全部连接");
              } catch (e) {
                notify(String(e));
              }
            }}
          >
            <XCircle size={13} />
            断开全部
          </button>
        </div>
      </header>

      <div className="ac-body">
        <div
          className="ac-card"
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(3, 1fr)",
            textAlign: "center",
            padding: "12px 10px",
          }}
        >
          <div>
            <div style={{ fontSize: 11, color: "var(--m3-text-sub)" }}>总上传</div>
            <strong style={{ fontSize: 14 }}>
              {formatBytes(data?.uploadTotal ?? 0)}
            </strong>
          </div>
          <div>
            <div style={{ fontSize: 11, color: "var(--m3-text-sub)" }}>总下载</div>
            <strong style={{ fontSize: 14 }}>
              {formatBytes(data?.downloadTotal ?? 0)}
            </strong>
          </div>
          <div>
            <div style={{ fontSize: 11, color: "var(--m3-text-sub)" }}>活跃连接</div>
            <strong style={{ fontSize: 14 }}>{list.length}</strong>
          </div>
        </div>

        <div className="row-gap" style={{ gap: 6, flexWrap: "wrap" }}>
          {(
            [
              ["all", `${t.connections.filterAll} ${counts.all}`],
              ["tcp", `TCP ${counts.tcp}`],
              ["udp", `UDP ${counts.udp}`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`btn btn-sm ${networkFilter === key ? "btn-primary" : ""}`}
              onClick={() => setNetworkFilter(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <input
          className="input"
          style={{ borderRadius: 12 }}
          placeholder={t.connections.searchPlaceholder}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />

        {list.length === 0 ? (
          <div className="ac-card" style={{ fontSize: 13, color: "var(--m3-text-sub)" }}>
            {t.connections.empty}
          </div>
        ) : (
          list.map((c) => {
            const target = c.metadata.host || c.metadata.destinationIP;
            const procName = extractProcessName(c.metadata.processPath);
            return (
              <div key={c.id} className="ac-card" style={{ padding: "11px 13px" }}>
                <div className="row-between" style={{ alignItems: "flex-start", gap: 8 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div
                      style={{
                        fontWeight: 600,
                        fontSize: 13.5,
                        wordBreak: "break-all",
                      }}
                    >
                      {target}:{c.metadata.destinationPort}
                    </div>
                    <div
                      className="row-gap"
                      style={{
                        marginTop: 6,
                        gap: 5,
                        fontSize: 11.5,
                        color: "var(--m3-text-sub)",
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="badge">{c.metadata.network.toUpperCase()}</span>
                      {procName && <span className="badge">{procName}</span>}
                      <span className="badge badge-accent">
                        {c.chains.slice().reverse().join(" → ")}
                      </span>
                      <span>
                        ↑{formatBytes(c.upload)} ↓{formatBytes(c.download)}
                      </span>
                    </div>
                    <div style={{ fontSize: 11, color: "var(--m3-text-sub)", marginTop: 3 }}>
                      {c.rule}
                      {c.rulePayload ? ` (${c.rulePayload})` : ""}
                    </div>
                  </div>
                  <div className="row-gap" style={{ gap: 2, flexShrink: 0 }}>
                    <button
                      type="button"
                      className="ac-icon-btn"
                      style={{ width: 32, height: 32, color: "var(--accent)" }}
                      title={t.connections.addRule}
                      onClick={() => setRuleTarget(c)}
                    >
                      <Plus size={16} />
                    </button>
                    <button
                      type="button"
                      className="ac-icon-btn"
                      style={{ width: 32, height: 32, color: "var(--danger)" }}
                      onClick={async () => {
                        await apiCloseConnection(c.id);
                        onRefresh();
                      }}
                    >
                      <XCircle size={16} />
                    </button>
                  </div>
                </div>
              </div>
            );
          })
        )}

        {ruleTarget && (
          <QuickRuleModal
            t={t}
            connection={ruleTarget}
            onClose={() => setRuleTarget(null)}
            onAdded={onRefreshState}
            notify={notify}
          />
        )}
      </div>
    </>
  );
};

/* ============================================================
   3. Android Clash Logs Sub-Page
   ============================================================ */
export const AndroidLogsSubPage: React.FC<{
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  logs: CoreLogLine[];
  paused: boolean;
  onBack: () => void;
  onTogglePause: () => void;
  onClear: () => void;
}> = ({ t, logs, paused, onBack, onTogglePause, onClear }) => {
  const [search, setSearch] = useState("");
  const [level, setLevel] = useState("all");

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs
      .filter((l) => {
        const lvOk = level === "all" || l.level.toLowerCase() === level;
        const qOk =
          !q ||
          l.message.toLowerCase().includes(q) ||
          l.timestamp.toLowerCase().includes(q);
        return lvOk && qOk;
      })
      .slice(-250)
      .reverse();
  }, [logs, search, level]);

  const levelColor = (lv: string) => {
    switch (lv.toLowerCase()) {
      case "error":
        return "#f87171";
      case "warning":
        return "#fbbf24";
      case "debug":
        return "#94a3b8";
      default:
        return "#38bdf8";
    }
  };

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <button type="button" className="ac-icon-btn" onClick={onBack} aria-label="返回">
            <ArrowLeft size={20} />
          </button>
          <span className="ac-appbar-title">内核日志</span>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="ac-icon-btn"
            aria-label={paused ? "继续" : "暂停"}
            onClick={onTogglePause}
          >
            {paused ? <Play size={18} /> : <Pause size={18} />}
          </button>
          <button
            type="button"
            className="ac-icon-btn"
            aria-label="清空日志"
            onClick={onClear}
          >
            <Trash2 size={18} />
          </button>
        </div>
      </header>

      <div className="ac-body" style={{ flex: 1 }}>
        <div className="ac-chip-strip">
          {(["all", "info", "warning", "error", "debug"] as const).map((lv) => (
            <button
              key={lv}
              type="button"
              className={`ac-chip ${level === lv ? "active" : ""}`}
              onClick={() => setLevel(lv)}
            >
              {lv === "all" ? "全部" : lv.toUpperCase()}
            </button>
          ))}
        </div>

        <input
          className="input"
          style={{ borderRadius: 12 }}
          placeholder={t.logs.searchPlaceholder}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />

        <div className="ac-log-list">
          {filtered.length === 0 ? (
            <div style={{ color: "#94a3b8", padding: 12 }}>{t.logs.empty}</div>
          ) : (
            filtered.map((l, idx) => (
              <div key={`${l.timestamp}-${idx}`} className="ac-log-row">
                <span style={{ color: "#64748b", marginRight: 6 }}>{l.timestamp}</span>
                <span
                  style={{
                    color: levelColor(l.level),
                    fontWeight: 700,
                    marginRight: 6,
                    textTransform: "uppercase",
                  }}
                >
                  [{l.level}]
                </span>
                <span>{l.message}</span>
              </div>
            ))
          )}
        </div>
      </div>
    </>
  );
};

/* ============================================================
   4. Android Clash Network Diagnostics Sub-Page
   ============================================================ */
export const AndroidDiagnosticsSubPage: React.FC<{
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  onBack: () => void;
  notify: (msg: string) => void;
}> = ({ t, onBack, notify }) => {
  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [running, setRunning] = useState(false);

  const handleRun = async () => {
    setRunning(true);
    try {
      const res = await runNetworkDiagnostics();
      setReport(res);
    } catch (e) {
      notify(String(e));
    } finally {
      setRunning(false);
    }
  };

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <button type="button" className="ac-icon-btn" onClick={onBack} aria-label="返回">
            <ArrowLeft size={20} />
          </button>
          <span className="ac-appbar-title">网络预检</span>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            style={{ borderRadius: 999, padding: "6px 13px" }}
            disabled={running}
            onClick={handleRun}
          >
            <RefreshCw size={13} className={running ? "ac-spin" : ""} />
            {running ? "检测中..." : "立即预检"}
          </button>
        </div>
      </header>

      <div className="ac-body">
        <div className="ac-card" style={{ fontSize: 12.5, color: "var(--m3-text-sub)", lineHeight: 1.55 }}>
          {t.diagnostics.envControlAndroid}
        </div>

        {!report ? (
          <div className="ac-card" style={{ textAlign: "center", padding: "32px 18px" }}>
            <div style={{ fontSize: 14, fontWeight: 600, marginBottom: 8 }}>
              检测当前出口 IP、下载吞吐与目标网站连通性
            </div>
            <button
              type="button"
              className="btn btn-primary"
              style={{ borderRadius: 999, padding: "9px 22px" }}
              disabled={running}
              onClick={handleRun}
            >
              <RefreshCw size={14} className={running ? "ac-spin" : ""} />
              {running ? "正在检测..." : "开始全面预检"}
            </button>
          </div>
        ) : (
          <>
            <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13 }}>
              <div className="row-between">
                <span className="row-gap" style={{ fontWeight: 700 }}>
                  <Globe size={16} color="var(--m3-primary)" />
                  出口 IP 与归属地
                </span>
                <span className={`badge ${report.used_proxy ? "badge-accent" : "badge-warn"}`}>
                  {report.used_proxy ? "经由代理" : "直连"}
                </span>
              </div>
              <div className="row-between">
                <span style={{ color: "var(--m3-text-sub)" }}>出口 IPv4</span>
                <code>{report.exit_ip || "-"}</code>
              </div>
              <div className="row-between">
                <span style={{ color: "var(--m3-text-sub)" }}>参考位置</span>
                <span>
                  {[report.exit_country, report.exit_city, report.exit_country_code]
                    .filter(Boolean)
                    .join(" / ") || "-"}
                </span>
              </div>
              <div className="row-between">
                <span style={{ color: "var(--m3-text-sub)" }}>参考时区</span>
                <code>{report.exit_timezone || "-"}</code>
              </div>
              <div className="row-between">
                <span style={{ color: "var(--m3-text-sub)" }}>多源一致性</span>
                <span className={`badge ${report.exit_consistent ? "badge-ok" : "badge-warn"}`}>
                  {report.exit_consistent ? "一致" : "存在差异"}
                </span>
              </div>
              {report.content_test && (
                <div className="row-between">
                  <span style={{ color: "var(--m3-text-sub)" }}>真实内容下载</span>
                  <span
                    className={`badge ${
                      report.content_test.success ? "badge-ok" : "badge-err"
                    }`}
                  >
                    {report.content_test.detail}
                  </span>
                </div>
              )}
            </div>

            {report.strict_checks.length > 0 && (
              <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <strong style={{ fontSize: 14 }}>环境兼容预检</strong>
                {report.strict_checks.map((item) => (
                  <div key={item.id} className="row-between" style={{ fontSize: 12.5 }}>
                    <span className="row-gap">
                      {item.passed ? (
                        <CheckCircle2 size={15} color="var(--success)" />
                      ) : (
                        <XCircle size={15} color="var(--warning)" />
                      )}
                      <span>{item.label}</span>
                    </span>
                    <span style={{ color: "var(--m3-text-sub)" }}>{item.detail}</span>
                  </div>
                ))}
              </div>
            )}

            <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              <strong style={{ fontSize: 14 }}>目标网站连通性检测</strong>
              {report.checks.map((chk, idx) => (
                <div
                  key={`${chk.url}-${idx}`}
                  style={{
                    padding: "9px 10px",
                    borderRadius: 11,
                    background: "var(--m3-surface-2)",
                  }}
                >
                  <div className="row-between">
                    <span className="row-gap" style={{ fontWeight: 600, fontSize: 13 }}>
                      {chk.reachable ? (
                        <CheckCircle2 size={14} color="var(--success)" />
                      ) : (
                        <XCircle size={14} color="var(--danger)" />
                      )}
                      {chk.name}
                    </span>
                    <span className={`badge ${chk.reachable ? "badge-ok" : "badge-err"}`}>
                      {chk.reachable ? `${chk.latency_ms} ms` : "失败"}
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--m3-text-sub)", marginTop: 3 }}>
                    {chk.detail}
                  </div>
                </div>
              ))}
            </div>
          </>
        )}
      </div>
    </>
  );
};
