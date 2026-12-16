import React, { useState } from "react";
import { FileUp } from "lucide-react";
import { importQxRules } from "../services/tauri";
import type { QxImportReport } from "../types/weige";
import type { translations } from "../i18n/translations";

interface QxImportModalProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  profileId?: string | null;
  onClose: () => void;
  onSuccess: () => Promise<void>;
  notify: (msg: string) => void;
}

export const QxImportModal: React.FC<QxImportModalProps> = ({
  t,
  profileId,
  onClose,
  onSuccess,
  notify,
}) => {
  const [rawText, setRawText] = useState("");
  const [remoteUrl, setRemoteUrl] = useState("");
  const [policyOverride, setPolicyOverride] = useState("Weige 节点选择");
  const [includeRemote, setIncludeRemote] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [report, setReport] = useState<QxImportReport | null>(null);

  const handleSubmit = async () => {
    setSubmitting(true);
    try {
      const res = await importQxRules({
        profileId: profileId ?? null,
        rawText,
        remoteUrl: remoteUrl.trim() || null,
        policyOverride,
        includeRemote,
      });
      setReport(res);
      await onSuccess();
      notify(`已转换 ${res.converted_count} 条 QX 规则，新增 ${res.added_count} 条`);
    } catch (e) {
      notify(String(e));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ overflowY: "auto" }}>
        <div className="row-between">
          <strong style={{ fontSize: 16 }}>{t.qx.title}</strong>
          <button className="btn btn-sm" onClick={onClose}>
            {t.profiles.cancel}
          </button>
        </div>

        <p style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.5 }}>
          {t.qx.desc}
        </p>

        <input
          className="input"
          placeholder={t.qx.remoteUrlPlaceholder}
          value={remoteUrl}
          onChange={(e) => setRemoteUrl(e.target.value)}
        />

        <textarea
          className="textarea"
          style={{ minHeight: 190, fontFamily: "Consolas, monospace", fontSize: 12, resize: "vertical" }}
          placeholder={t.qx.rawPlaceholder}
          value={rawText}
          onChange={(e) => setRawText(e.target.value)}
        />

        <div className="grid-2" style={{ gap: 10 }}>
          <div>
            <div style={{ fontSize: 12, marginBottom: 4 }}>{t.qx.policyMapLabel}</div>
            <select
              className="select"
              value={policyOverride}
              onChange={(e) => setPolicyOverride(e.target.value)}
            >
              <option value="Weige 节点选择">Weige 节点选择</option>
              <option value="DIRECT">DIRECT</option>
              <option value="REJECT">REJECT</option>
              <option value="__keep__">{t.qx.keepOriginal}</option>
            </select>
          </div>
          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 12,
              cursor: "pointer",
              paddingTop: 18,
            }}
          >
            <input
              type="checkbox"
              checked={includeRemote}
              onChange={(e) => setIncludeRemote(e.target.checked)}
            />
            <span>{t.qx.includeRemote}</span>
          </label>
        </div>

        {report && (
          <div
            style={{
              padding: 12,
              borderRadius: 10,
              background: "var(--bg-input)",
              border: "1px solid var(--border-color)",
              fontSize: 12,
              display: "flex",
              flexDirection: "column",
              gap: 6,
            }}
          >
            <strong>{t.qx.resultTitle}</strong>
            <div className="row-gap">
              <span className="badge badge-ok">转换 {report.converted_count} 条</span>
              <span className="badge badge-accent">新增 {report.added_count} 条</span>
              <span className="badge">重复 {report.duplicate_count} 条</span>
              {report.skipped_count > 0 && (
                <span className="badge badge-warn">跳过 {report.skipped_count} 条</span>
              )}
            </div>
            {report.warnings.length > 0 && (
              <div style={{ color: "var(--warning)" }}>
                {report.warnings.slice(0, 4).map((w, i) => (
                  <div key={i}>• {w}</div>
                ))}
              </div>
            )}
            {report.preview_rules.length > 0 && (
              <pre
                style={{
                  margin: 0,
                  maxHeight: 110,
                  overflow: "auto",
                  fontSize: 11,
                  color: "var(--text-secondary)",
                }}
              >
                {report.preview_rules.join("\n")}
              </pre>
            )}
          </div>
        )}

        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button className="btn" onClick={onClose}>
            {t.profiles.cancel}
          </button>
          <button
            className="btn btn-primary"
            disabled={submitting || (!rawText.trim() && !remoteUrl.trim())}
            onClick={handleSubmit}
          >
            <FileUp size={14} />
            {t.qx.submit}
          </button>
        </div>
      </div>
    </div>
  );
};
