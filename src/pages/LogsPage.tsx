import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Pause, Play, Search, Trash2 } from "lucide-react";
import { TroubleshootCard } from "../components/TroubleshootCard";
import { getTroubleshootReport } from "../services/tauri";
import type { CoreLogLine, TroubleshootReport } from "../types/weige";
import type { translations } from "../i18n/translations";

interface LogsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  logs: CoreLogLine[];
  paused: boolean;
  onTogglePause: () => void;
  onClear: () => void;
  onTroubleshootAction?: (actionId: string) => void;
}

export const LogsPage: React.FC<LogsPageProps> = ({
  t,
  logs,
  paused,
  onTogglePause,
  onClear,
  onTroubleshootAction,
}) => {
  const [level, setLevel] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [troubleshoot, setTroubleshoot] = useState<TroubleshootReport | null>(null);
  const [loadingDiag, setLoadingDiag] = useState(false);

  const refreshDiag = useCallback(async () => {
    setLoadingDiag(true);
    try {
      const rep = await getTroubleshootReport();
      setTroubleshoot(rep);
    } catch {
      // ignore
    } finally {
      setLoadingDiag(false);
    }
  }, []);

  useEffect(() => {
    refreshDiag();
  }, [refreshDiag, logs.length]);

  const filtered = useMemo(() => {
    return logs.filter((line) => {
      if (level !== "all" && line.level.toLowerCase() !== level) return false;
      if (
        search.trim() &&
        !line.message.toLowerCase().includes(search.toLowerCase())
      ) {
        return false;
      }
      return true;
    });
  }, [logs, level, search]);

  const levelColor = (lvl: string) => {
    const l = lvl.toLowerCase();
    if (l.includes("err")) return "var(--danger)";
    if (l.includes("warn")) return "var(--warning)";
    if (l.includes("debug")) return "var(--text-secondary)";
    return "var(--accent)";
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">{t.logs.title}</h1>
        <div className="row-gap">
          <div style={{ position: "relative", flex: "1 1 170px", minWidth: 0 }}>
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
              placeholder={t.logs.searchPlaceholder}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <select
            className="select"
            style={{ width: 110 }}
            value={level}
            onChange={(e) => setLevel(e.target.value)}
          >
            <option value="all">{t.logs.all}</option>
            <option value="info">Info</option>
            <option value="warning">Warning</option>
            <option value="error">Error</option>
            <option value="debug">Debug</option>
          </select>
          <button className="btn" onClick={onTogglePause}>
            {paused ? <Play size={14} /> : <Pause size={14} />}
            {paused ? t.logs.resume : t.logs.pause}
          </button>
          <button className="btn btn-danger" onClick={onClear}>
            <Trash2 size={14} />
            {t.logs.clear}
          </button>
        </div>
      </div>

      <TroubleshootCard
        report={troubleshoot}
        loading={loadingDiag}
        onRefresh={refreshDiag}
        onAction={onTroubleshootAction}
        title="当前日志中文解读"
      />

      <div className="log-box">
        {filtered.length === 0 ? (
          <div style={{ color: "var(--text-secondary)" }}>{t.logs.empty}</div>
        ) : (
          filtered.map((line, i) => (
            <div key={i} className="log-line">
              <span style={{ color: "var(--text-secondary)", marginRight: 8 }}>
                {line.timestamp}
              </span>
              <span
                style={{
                  color: levelColor(line.level),
                  fontWeight: 600,
                  marginRight: 8,
                }}
              >
                [{line.level.toUpperCase()}]
              </span>
              <span>{line.message}</span>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
