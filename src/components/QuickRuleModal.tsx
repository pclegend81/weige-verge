import React, { useEffect, useMemo, useState } from "react";
import { addCustomRule, listAvailablePolicies } from "../services/tauri";
import { buildConnectionRuleCandidates } from "../utils/connectionRules";
import type { ConnectionInfo } from "../types/weige";
import type { translations } from "../i18n/translations";

interface QuickRuleModalProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  connection: ConnectionInfo;
  onClose: () => void;
  onAdded: () => Promise<void> | void;
  notify: (msg: string) => void;
}

const RULE_TYPE_OPTIONS = [
  "DOMAIN-SUFFIX",
  "DOMAIN",
  "DOMAIN-KEYWORD",
  "IP-CIDR",
  "IP-CIDR6",
  "PROCESS-NAME",
];

export const QuickRuleModal: React.FC<QuickRuleModalProps> = ({
  t,
  connection,
  onClose,
  onAdded,
  notify,
}) => {
  const candidates = useMemo(() => buildConnectionRuleCandidates(connection), [connection]);
  const first = candidates[0];

  const [ruleType, setRuleType] = useState<string>(first?.ruleType || "DOMAIN-SUFFIX");
  const [payload, setPayload] = useState<string>(first?.payload || "");
  const [noResolve, setNoResolve] = useState<boolean>(first?.noResolve ?? false);
  const [policy, setPolicy] = useState<string>("DIRECT");
  const [policies, setPolicies] = useState<string[]>(["DIRECT", "REJECT"]);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let active = true;
    listAvailablePolicies()
      .then((list) => {
        if (!active || list.length === 0) return;
        const merged = Array.from(new Set(["DIRECT", "REJECT", ...list]));
        setPolicies(merged);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, []);

  const targetSummary =
    connection.metadata.host ||
    `${connection.metadata.destinationIP}:${connection.metadata.destinationPort}`;

  const handleSave = async () => {
    if (!payload.trim() || saving) return;
    setSaving(true);
    try {
      await addCustomRule({
        ruleType,
        payload: payload.trim(),
        policy,
        noResolve: ruleType.startsWith("IP-") ? noResolve : false,
      });
      await onAdded();
      notify(`已添加优先规则：${ruleType},${payload.trim()},${policy}`);
      onClose();
    } catch (e) {
      notify(String(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
        <div className="row-between">
          <strong>{t.connections.addRule}</strong>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            {t.profiles.cancel}
          </button>
        </div>

        <div
          style={{
            fontSize: 12,
            color: "var(--text-secondary)",
            background: "var(--bg-input)",
            padding: "8px 10px",
            borderRadius: 8,
            wordBreak: "break-all",
          }}
        >
          来源连接：<strong>{targetSummary}</strong> · 当前策略：
          <code>{connection.chains.slice().reverse().join(" → ") || connection.rule}</code>
        </div>

        {candidates.length > 0 && (
          <div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 6 }}>
              快捷提取特征（点击切换）
            </div>
            <div className="row-gap" style={{ flexWrap: "wrap" }}>
              {candidates.map((cand) => {
                const selected = ruleType === cand.ruleType && payload === cand.payload;
                return (
                  <button
                    key={`${cand.ruleType}:${cand.payload}`}
                    type="button"
                    className={`btn btn-sm ${selected ? "btn-primary" : ""}`}
                    onClick={() => {
                      setRuleType(cand.ruleType);
                      setPayload(cand.payload);
                      setNoResolve(cand.noResolve);
                    }}
                  >
                    {cand.label}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        <div>
          <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.ruleType}</div>
          <select
            className="select"
            value={ruleType}
            onChange={(e) => {
              const next = e.target.value;
              setRuleType(next);
              setNoResolve(next.startsWith("IP-"));
            }}
          >
            {RULE_TYPE_OPTIONS.map((rt) => (
              <option key={rt} value={rt}>
                {rt}
              </option>
            ))}
          </select>
        </div>

        <div>
          <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.rulePayload}</div>
          <input
            className="input"
            value={payload}
            onChange={(e) => setPayload(e.target.value)}
            placeholder="例如：example.com 或 1.2.3.4/32"
          />
        </div>

        <div>
          <div style={{ fontSize: 12, marginBottom: 4 }}>{t.rules.rulePolicy}</div>
          <select className="select" value={policy} onChange={(e) => setPolicy(e.target.value)}>
            {policies.map((p) => (
              <option key={p} value={p}>
                {p}
              </option>
            ))}
          </select>
        </div>

        {ruleType.startsWith("IP-") && (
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
          <button type="button" className="btn" onClick={onClose}>
            {t.profiles.cancel}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={!payload.trim() || saving}
            onClick={handleSave}
          >
            {t.rules.saveRule}
          </button>
        </div>
      </div>
    </div>
  );
};
