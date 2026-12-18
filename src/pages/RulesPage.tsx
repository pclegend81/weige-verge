import React, { useEffect, useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Edit3, FileUp, Layers, Plus, RefreshCw, Search, Shield, Trash2 } from "lucide-react";
import {
  addCustomRule,
  apiGetRuleProviders,
  apiGetRules,
  apiUpdateRuleProvider,
  deleteCustomRule,
  listAvailablePolicies,
  moveCustomRule,
  toggleCustomRule,
  updateCustomRule,
} from "../services/tauri";
import { QxImportModal } from "../components/QxImportModal";
import type { CustomRuleItem, RuleInfo, RuleProviderInfo } from "../types/weige";
import type { translations } from "../i18n/translations";

interface RulesPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  coreRunning: boolean;
  currentProfileId: string | null;
  customRules: CustomRuleItem[];
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}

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

export const RulesPage: React.FC<RulesPageProps> = ({
  t,
  coreRunning,
  currentProfileId,
  customRules,
  onRefreshState,
  notify,
}) => {
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [ruleProviders, setRuleProviders] = useState<RuleProviderInfo[]>([]);
  const [updatingProvider, setUpdatingProvider] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [qxOpen, setQxOpen] = useState(false);

  // Add / Edit custom rule modal
  const [modalOpen, setModalOpen] = useState(false);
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
      setRuleProviders([]);
      return;
    }
    apiGetRules()
      .then(setRules)
      .catch(() => setRules([]));
    apiGetRuleProviders()
      .then((m) => setRuleProviders(Object.values(m)))
      .catch(() => setRuleProviders([]));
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
      // use defaults
    }
    if (preferredPolicy) {
      setPolicy(preferredPolicy);
    }
  };

  const handleOpenAdd = async () => {
    setEditingRuleId(null);
    setOverrideSourceHint(null);
    setRuleType("DOMAIN-SUFFIX");
    setPayload("");
    setNoResolve(true);
    await refreshPolicyList();
    setModalOpen(true);
  };

  const handleOpenEditCustom = async (cr: CustomRuleItem) => {
    setEditingRuleId(cr.id);
    setOverrideSourceHint(null);
    setRuleType(cr.rule_type);
    setPayload(cr.payload);
    setNoResolve(cr.no_resolve);
    await refreshPolicyList(cr.policy);
    setModalOpen(true);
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
      `当前修改的是订阅/内置规则，保存后将作为「自定义优先规则」置顶生效（原策略：${r.proxy}）`
    );
    setRuleType(rTypeUpper || "DOMAIN-SUFFIX");
    setPayload(rTypeUpper === "MATCH" ? "" : rPayloadTrim);
    setNoResolve(true);
    await refreshPolicyList(r.proxy);
    setModalOpen(true);
  };

  const handleSaveRule = async () => {
    try {
      if (editingRuleId) {
        await updateCustomRule({
          id: editingRuleId,
          ruleType,
          payload,
          policy,
          noResolve,
        });
        notify("自定义规则已更新并热重载");
      } else {
        await addCustomRule({
          ruleType,
          payload,
          policy,
          noResolve,
        });
        notify(overrideSourceHint ? "已添加优先覆写规则并热重载" : "自定义规则已添加并热重载");
      }
      setModalOpen(false);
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
    if (!search.trim()) return rules.slice(0, 300);
    const q = search.toLowerCase();
    return rules
      .filter(
        (r) =>
          r.type.toLowerCase().includes(q) ||
          r.payload.toLowerCase().includes(q) ||
          r.proxy.toLowerCase().includes(q)
      )
      .slice(0, 300);
  }, [rules, search]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="page-header" style={{ marginBottom: 2 }}>
        <h1 className="page-title">
          {t.rules.title} ({t.rules.total} {rules.length} {t.rules.items})
        </h1>
        <div className="row-gap">
          <div style={{ position: "relative", flex: "1 1 180px", minWidth: 0 }}>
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
              placeholder={t.rules.searchPlaceholder}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <button className="btn" onClick={() => setQxOpen(true)}>
            <FileUp size={14} />
            {t.profiles.importQx}
          </button>
          <button className="btn btn-primary" onClick={handleOpenAdd}>
            <Plus size={14} />
            {t.rules.addRule}
          </button>
        </div>
      </div>

      {/* Custom Priority Rules Card */}
      <div className="card">
        <div className="card-title">
          <span className="row-gap">
            <Shield size={16} />
            {t.rules.customTitle}
          </span>
          <span className="badge badge-accent">{customRules.length} 条</span>
        </div>
        {customRules.length === 0 ? (
          <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
            {t.rules.noCustomRules}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
            {customRules.map((cr, idx) => (
              <div
                key={cr.id}
                className="row-between"
                style={{
                  padding: "8px 12px",
                  borderRadius: 8,
                  background: "var(--bg-input)",
                  opacity: cr.enabled ? 1 : 0.55,
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div className="row-gap" style={{ minWidth: 0 }}>
                  <button
                    className={`toggle ${cr.enabled ? "on" : ""}`}
                    style={{ transform: "scale(0.82)" }}
                    onClick={async () => {
                      try {
                        await toggleCustomRule(cr.id, !cr.enabled);
                        await onRefreshState();
                      } catch (e) {
                        notify(String(e));
                      }
                    }}
                  />
                  <span className="badge">{cr.rule_type}</span>
                  <strong style={{ fontSize: 13, wordBreak: "break-all" }}>
                    {cr.payload || "*"}
                  </strong>
                  <span className="badge badge-accent">{cr.policy}</span>
                </div>
                <div className="row-gap" style={{ gap: 4 }}>
                  <button
                    className="btn btn-sm"
                    title="编辑规则"
                    onClick={() => handleOpenEditCustom(cr)}
                  >
                    <Edit3 size={12} />
                  </button>
                  <button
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
            ))}
          </div>
        )}
      </div>

      {/* External Rule Providers Card */}
      {ruleProviders.length > 0 && (
        <div className="card">
          <div className="card-title">
            <span className="row-gap">
              <Layers size={16} />
              外部规则集 (Rule Providers)
            </span>
            <button
              className="btn btn-sm"
              disabled={updatingProvider === "__all__"}
              onClick={async () => {
                setUpdatingProvider("__all__");
                try {
                  for (const rp of ruleProviders) {
                    await apiUpdateRuleProvider(rp.name);
                  }
                  loadRules();
                  notify(`已更新全部 ${ruleProviders.length} 个规则集`);
                } catch (e) {
                  notify(String(e));
                } finally {
                  setUpdatingProvider(null);
                }
              }}
            >
              <RefreshCw size={13} />
              全部更新 ({ruleProviders.length})
            </button>
          </div>
          <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            {ruleProviders.map((rp) => (
              <div
                key={rp.name}
                className="row-between"
                style={{
                  padding: "7px 10px",
                  borderRadius: 8,
                  background: "var(--bg-input)",
                  flexWrap: "wrap",
                  gap: 8,
                }}
              >
                <div className="row-gap" style={{ fontSize: 12 }}>
                  <strong>{rp.name}</strong>
                  <span className="badge">{rp.behavior}</span>
                  <span className="badge">{rp.vehicleType}</span>
                  <span className="badge badge-accent">{rp.ruleCount} 条</span>
                  {rp.updatedAt && (
                    <span style={{ color: "var(--text-secondary)", fontSize: 11 }}>
                      {new Date(rp.updatedAt).toLocaleString()}
                    </span>
                  )}
                </div>
                <button
                  className="btn btn-sm"
                  disabled={updatingProvider === rp.name || updatingProvider === "__all__"}
                  onClick={async () => {
                    setUpdatingProvider(rp.name);
                    try {
                      await apiUpdateRuleProvider(rp.name);
                      loadRules();
                      notify(`规则集 ${rp.name} 已更新`);
                    } catch (e) {
                      notify(String(e));
                    } finally {
                      setUpdatingProvider(null);
                    }
                  }}
                >
                  <RefreshCw size={12} />
                  更新
                </button>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Active Core Rules List */}
      {filtered.length === 0 ? (
        <div className="card" style={{ color: "var(--text-secondary)", fontSize: 13 }}>
          {t.rules.empty}
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
          {filtered.map((r, idx) => (
            <div
              key={`${r.type}-${r.payload}-${idx}`}
              className="card"
              style={{ padding: "10px 14px" }}
            >
              <div className="row-between">
                <div className="row-gap" style={{ minWidth: 0 }}>
                  <span className="badge">{r.type}</span>
                  <span style={{ fontSize: 13, wordBreak: "break-all" }}>
                    {r.payload || "*"}
                  </span>
                </div>
                <div className="row-gap" style={{ gap: 6, flexShrink: 0 }}>
                  <span className="badge badge-accent">{r.proxy}</span>
                  <button
                    className="btn btn-sm"
                    title="编辑或覆写为优先规则"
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

      {/* Add / Edit Custom Rule Modal */}
      {modalOpen && (
        <div className="modal-backdrop" onClick={() => setModalOpen(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="row-between">
              <strong>{editingRuleId ? t.rules.editRule : t.rules.addRule}</strong>
              <button className="btn btn-sm" onClick={() => setModalOpen(false)}>
                {t.profiles.cancel}
              </button>
            </div>
            {overrideSourceHint && (
              <div
                style={{
                  fontSize: 12,
                  color: "var(--accent)",
                  background: "var(--bg-input)",
                  padding: "8px 10px",
                  borderRadius: 8,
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
                  placeholder="例如：claude.ai 或 192.168.0.0/16 或 CN"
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
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
                <input
                  type="checkbox"
                  checked={noResolve}
                  onChange={(e) => setNoResolve(e.target.checked)}
                />
                <span>{t.rules.noResolve}</span>
              </label>
            )}
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setModalOpen(false)}>
                {t.profiles.cancel}
              </button>
              <button
                className="btn btn-primary"
                disabled={ruleType !== "MATCH" && !payload.trim()}
                onClick={handleSaveRule}
              >
                {editingRuleId || overrideSourceHint ? t.rules.saveRule : t.rules.addRule}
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
    </div>
  );
};
