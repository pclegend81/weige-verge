import React, { useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronUp, RefreshCw, Stethoscope, XCircle } from "lucide-react";
import type { TroubleshootIssue, TroubleshootReport } from "../types/weige";

interface TroubleshootCardProps {
  report: TroubleshootReport | null;
  loading?: boolean;
  onRefresh: () => void;
  onAction?: (actionId: string) => void;
  compactWhenOk?: boolean;
  title?: string;
}

export const TroubleshootCard: React.FC<TroubleshootCardProps> = ({
  report,
  loading = false,
  onRefresh,
  onAction,
  compactWhenOk = true,
  title = "断网与异常原因自动诊断",
}) => {
  const [showEvidenceMap, setShowEvidenceMap] = useState<Record<string, boolean>>({});

  if (!report) return null;

  const isOk = report.issues.length === 0;
  const hasError = report.issues.some((i) => i.severity === "error");

  const borderColor = isOk
    ? "rgba(22, 163, 74, 0.35)"
    : hasError
    ? "var(--danger)"
    : "var(--warning)";

  const background = isOk
    ? "rgba(22, 163, 74, 0.05)"
    : hasError
    ? "rgba(220, 38, 38, 0.06)"
    : "rgba(217, 119, 6, 0.06)";

  if (isOk && compactWhenOk) {
    return (
      <div
        className="card"
        style={{
          marginBottom: 14,
          padding: "10px 14px",
          borderColor,
          background,
        }}
      >
        <div className="row-between" style={{ gap: 10, flexWrap: "wrap" }}>
          <div className="row-gap" style={{ fontSize: 13 }}>
            <CheckCircle2 size={16} color="var(--success)" style={{ flexShrink: 0 }} />
            <strong>{title}：</strong>
            <span style={{ color: "var(--text-secondary)", fontSize: 12 }}>{report.summary}</span>
          </div>
          <button className="btn btn-sm" disabled={loading} onClick={onRefresh}>
            <RefreshCw size={12} />
            {loading ? "分析中..." : "重新诊断"}
          </button>
        </div>
      </div>
    );
  }

  const toggleEvidence = (id: string) => {
    setShowEvidenceMap((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const renderIssue = (issue: TroubleshootIssue) => {
    const isErr = issue.severity === "error";
    const expanded = !!showEvidenceMap[issue.id];
    return (
      <div
        key={issue.id}
        style={{
          padding: "10px 12px",
          borderRadius: 8,
          background: "var(--bg-card)",
          border: `1px solid ${isErr ? "rgba(220, 38, 38, 0.3)" : "rgba(217, 119, 6, 0.3)"}`,
          display: "flex",
          flexDirection: "column",
          gap: 6,
        }}
      >
        <div className="row-between" style={{ gap: 8, flexWrap: "wrap" }}>
          <div className="row-gap" style={{ fontSize: 13, alignItems: "center" }}>
            {isErr ? (
              <XCircle size={15} color="var(--danger)" style={{ flexShrink: 0 }} />
            ) : (
              <AlertTriangle size={15} color="var(--warning)" style={{ flexShrink: 0 }} />
            )}
            <strong>{issue.title}</strong>
            <span className={`badge ${isErr ? "badge-err" : "badge-warn"}`}>
              {isErr ? "阻断异常" : "需要注意"}
            </span>
          </div>
          {issue.action_id && issue.action_label && onAction && (
            <button
              type="button"
              className={`btn btn-sm ${isErr ? "btn-primary" : ""}`}
              onClick={() => onAction(issue.action_id!)}
            >
              {issue.action_label}
            </button>
          )}
        </div>

        <div style={{ fontSize: 12, lineHeight: 1.55, color: "var(--text-primary)" }}>
          <span style={{ color: "var(--text-secondary)" }}>原因：</span>
          {issue.cause}
        </div>
        <div style={{ fontSize: 12, lineHeight: 1.55, color: "var(--text-secondary)" }}>
          <span>建议：</span>
          {issue.suggestion}
        </div>

        {issue.evidence.length > 0 && (
          <div>
            <button
              type="button"
              className="btn btn-sm"
              style={{ padding: "2px 8px", fontSize: 11 }}
              onClick={() => toggleEvidence(issue.id)}
            >
              {expanded ? <ChevronUp size={12} /> : <ChevronDown size={12} />}
              {expanded ? "收起原始线索" : `查看日志线索 (${issue.evidence.length})`}
            </button>
            {expanded && (
              <div
                style={{
                  marginTop: 6,
                  padding: "6px 8px",
                  borderRadius: 6,
                  background: "var(--bg-input)",
                  fontFamily: "monospace",
                  fontSize: 11,
                  lineHeight: 1.45,
                  wordBreak: "break-all",
                  color: "var(--text-secondary)",
                }}
              >
                {issue.evidence.map((line, i) => (
                  <div key={i}>{line}</div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  };

  return (
    <div
      className="card"
      style={{
        marginBottom: 14,
        borderColor,
        background,
      }}
    >
      <div className="card-title" style={{ marginBottom: isOk ? 0 : 10 }}>
        <span className="row-gap">
          <Stethoscope size={16} color={isOk ? "var(--success)" : hasError ? "var(--danger)" : "var(--warning)"} />
          {title}
          <span className={`badge ${isOk ? "badge-ok" : hasError ? "badge-err" : "badge-warn"}`}>
            {isOk ? "正常" : `${report.issues.length} 项原因`}
          </span>
        </span>
        <button className="btn btn-sm" disabled={loading} onClick={onRefresh}>
          <RefreshCw size={12} />
          {loading ? "分析中..." : "重新诊断"}
        </button>
      </div>

      {isOk ? (
        <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 6 }}>
          {report.summary}
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {report.issues.map(renderIssue)}
        </div>
      )}
    </div>
  );
};
