import React, { useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  Globe,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  WifiOff,
  XCircle,
} from "lucide-react";
import {
  applyDisableIpv6,
  applyMatchRegion,
  getEnvironmentSnapshot,
  openCheckBrowser,
  restoreTempEnv,
  runNetworkDiagnostics,
} from "../services/tauri";
import type { DiagnosticsReport, EnvironmentSnapshot } from "../types/weige";
import type { translations } from "../i18n/translations";

interface DiagnosticsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  platform: string;
  notify: (msg: string) => void;
}

export const DiagnosticsPage: React.FC<DiagnosticsPageProps> = ({
  t,
  platform,
  notify,
}) => {
  const [report, setReport] = useState<DiagnosticsReport | null>(null);
  const [env, setEnv] = useState<EnvironmentSnapshot | null>(null);
  const [running, setRunning] = useState(false);
  const [envBusy, setEnvBusy] = useState<string | null>(null);
  const [browserUrl, setBrowserUrl] = useState("https://ip.net.coffee/claude/");

  const refreshEnv = async () => {
    try {
      const snap = await getEnvironmentSnapshot();
      setEnv(snap);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    refreshEnv();
  }, []);

  const handleRunDiagnostics = async () => {
    setRunning(true);
    try {
      const res = await runNetworkDiagnostics();
      setReport(res);
      setEnv(res.env);
    } catch (e) {
      notify(String(e));
    } finally {
      setRunning(false);
    }
  };

  const handleDisableIpv6 = async () => {
    setEnvBusy("ipv6");
    try {
      const msg = await applyDisableIpv6();
      notify(msg);
      await refreshEnv();
    } catch (e) {
      notify(String(e));
    } finally {
      setEnvBusy(null);
    }
  };

  const handleMatchTimezone = async () => {
    if (!report?.exit_timezone && !report?.exit_country_code) {
      notify("请先点击右上角「开始诊断」，识别当前节点真实出口国家与时区后再匹配");
      return;
    }
    setEnvBusy("tz");
    try {
      const res = await applyMatchRegion(
        report.exit_country_code || undefined,
        report.exit_timezone || undefined
      );
      notify(res.message);
      await refreshEnv();
    } catch (e) {
      notify(String(e));
    } finally {
      setEnvBusy(null);
    }
  };

  const handleRestoreEnv = async () => {
    setEnvBusy("restore");
    try {
      const msg = await restoreTempEnv();
      notify(msg);
      await refreshEnv();
    } catch (e) {
      notify(String(e));
    } finally {
      setEnvBusy(null);
    }
  };

  const handleOpenBrowser = async () => {
    setEnvBusy("browser");
    try {
      const msg = await openCheckBrowser(browserUrl);
      notify(msg);
    } catch (e) {
      notify(String(e));
    } finally {
      setEnvBusy(null);
    }
  };

  const isWindows = platform === "windows";
  const isMacos = platform === "macos";
  const isAndroid = platform === "android";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div className="page-header" style={{ marginBottom: 4 }}>
        <h1 className="page-title">{t.diagnostics.title}</h1>
        <button
          className="btn btn-primary"
          disabled={running}
          onClick={handleRunDiagnostics}
        >
          <RefreshCw size={14} />
          {running ? t.diagnostics.running : t.diagnostics.runDiagnostics}
        </button>
      </div>

      {/* Pending restore banner */}
      {env?.has_pending_restore && (
        <div
          className="card"
          style={{
            borderColor: "var(--warning)",
            background: "var(--warning-soft)",
          }}
        >
          <div className="row-between" style={{ flexWrap: "wrap", gap: 10 }}>
            <div className="row-gap">
              <AlertTriangle size={16} color="var(--warning)" />
              <div style={{ fontSize: 13 }}>
                <strong>{t.diagnostics.pendingRestoreAlert}</strong>
                {env.journal_summary && (
                  <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
                    {env.journal_summary}
                  </div>
                )}
              </div>
            </div>
            <button
              className="btn btn-sm"
              disabled={envBusy === "restore"}
              onClick={handleRestoreEnv}
            >
              <RotateCcw size={13} />
              {t.diagnostics.restoreEnv}
            </button>
          </div>
        </div>
      )}

      {/* Windows Temporary Environment Adjustment */}
      <div className="card">
        <div className="card-title">
          <span className="row-gap">
            <ShieldAlert size={16} />
            {t.diagnostics.envControlTitle}
          </span>
          {env && (
            <span className={`badge ${env.has_pending_restore ? "badge-warn" : "badge-ok"}`}>
              {env.has_pending_restore ? "存在临时更改" : "默认状态"}
            </span>
          )}
        </div>

        {isAndroid ? (
          <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {t.diagnostics.envControlAndroid}
          </div>
        ) : (
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {isMacos && (
              <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.55 }}>
                macOS 当前地区：<strong>{env?.current_region || "未知"}</strong> · 系统时区：
                <strong>{env?.current_timezone || "未知"}</strong>
                （macOS 端暂不支持一键改系统地区或物理网卡 IPv6，可直接使用下方独立核对浏览器验证出口。）
              </div>
            )}

            {isWindows && (
              <>
                <div className="row-gap" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                  <span>
                    IPv6 活动物理网卡：
                    <strong>
                      {env?.ipv6_enabled_adapters === null || env?.ipv6_enabled_adapters === undefined
                        ? "未知"
                        : env.ipv6_enabled_adapters === 0
                        ? "已全部关闭"
                        : `${env.ipv6_enabled_adapters} 张启用`}
                    </strong>
                  </span>
                  <span>|</span>
                  <span>
                    系统地区：<strong>{env?.current_region || "未知"}</strong>
                  </span>
                  <span>|</span>
                  <span>
                    系统时区：<strong>{env?.current_timezone || "未知"}</strong>
                  </span>
                </div>

                <div className="row-gap">
                  <button
                    className="btn btn-sm"
                    disabled={envBusy !== null}
                    onClick={handleDisableIpv6}
                  >
                    <WifiOff size={13} />
                    {t.diagnostics.disableIpv6}
                  </button>
                  <button
                    className="btn btn-sm"
                    style={{ whiteSpace: "normal", textAlign: "left" }}
                    disabled={envBusy !== null || (!report?.exit_timezone && !report?.exit_country_code)}
                    onClick={handleMatchTimezone}
                    title={
                      report?.exit_timezone || report?.exit_country_code
                        ? "按探测到的节点出口地区与时区同步系统"
                        : "请先点击「开始诊断」探测当前节点出口位置"
                    }
                  >
                    <Clock size={13} />
                    {t.diagnostics.matchTimezone}
                    {report?.exit_timezone
                      ? ` (${report.exit_timezone})`
                      : report?.exit_country_code
                      ? ` (${report.exit_country_code})`
                      : " (需先诊断)"}
                  </button>
                  <button
                    className="btn btn-sm"
                    disabled={envBusy !== null || !env?.has_pending_restore}
                    onClick={handleRestoreEnv}
                  >
                    <RotateCcw size={13} />
                    {t.diagnostics.restoreEnv}
                  </button>
                </div>
              </>
            )}

            <div className="row-gap" style={{ marginTop: 4 }}>
              <input
                className="input"
                style={{ flex: 1, minWidth: 200 }}
                value={browserUrl}
                onChange={(e) => setBrowserUrl(e.target.value)}
                placeholder="https://ip.net.coffee/claude/"
              />
              <button
                className="btn btn-sm"
                disabled={envBusy !== null}
                onClick={handleOpenBrowser}
              >
                <ExternalLink size={13} />
                {t.diagnostics.openBrowser}
              </button>
            </div>
          </div>
        )}
      </div>

      {report && (
        <>
          <div className="grid-2">
            {/* Exit IP Card */}
            <div className="card">
              <div className="card-title">
                <span className="row-gap">
                  <Globe size={16} />
                  {t.diagnostics.exitCard}
                </span>
                <span className={`badge ${report.used_proxy ? "badge-accent" : "badge-warn"}`}>
                  {report.used_proxy ? t.diagnostics.usedProxy : t.diagnostics.directMode}
                </span>
              </div>

              <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13 }}>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.diagnostics.exitIp}</span>
                  <code>{report.exit_ip || "-"}</code>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.diagnostics.exitLocation}</span>
                  <span>
                    {[report.exit_country, report.exit_city, report.exit_country_code]
                      .filter(Boolean)
                      .join(" / ") || "-"}
                  </span>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.diagnostics.exitTimezone}</span>
                  <code>{report.exit_timezone || "-"}</code>
                </div>
                <div className="row-between">
                  <span style={{ color: "var(--text-secondary)" }}>{t.diagnostics.exitConsistency}</span>
                  <span className={`badge ${report.exit_consistent ? "badge-ok" : "badge-warn"}`}>
                    {report.exit_consistent ? t.diagnostics.consistent : t.diagnostics.inconsistent}
                  </span>
                </div>
                {report.exit_sources.length > 0 && (
                  <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 4 }}>
                    {report.exit_sources.join(" · ")}
                  </div>
                )}
              </div>
            </div>

            {/* Strict Reference Checks */}
            <div className="card">
              <div className="card-title">
                <span className="row-gap">
                  <Activity size={16} />
                  {t.diagnostics.strictTitle}
                </span>
              </div>
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                {report.strict_checks.map((item) => (
                  <div key={item.id} className="row-between" style={{ fontSize: 13 }}>
                    <span className="row-gap">
                      {item.passed ? (
                        <CheckCircle2 size={15} color="var(--success)" />
                      ) : (
                        <XCircle size={15} color="var(--warning)" />
                      )}
                      <span>{item.label}</span>
                    </span>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {item.detail}
                    </span>
                  </div>
                ))}
                <div style={{ fontSize: 11, color: "var(--text-secondary)", marginTop: 4 }}>
                  {t.diagnostics.strictNote}
                </div>
              </div>
            </div>
          </div>

          {/* Target Service Endpoints */}
          <div className="card">
            <div className="card-title">
              <span>{t.diagnostics.endpointsTitle}</span>
              {report.content_test && (
                <span
                  className={`badge ${report.content_test.success ? "badge-ok" : "badge-err"}`}
                  title={report.content_test.url}
                >
                  内容下载：{report.content_test.detail}
                </span>
              )}
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
              {report.checks.map((chk, idx) => (
                <div
                  key={`${chk.url}-${idx}`}
                  className="row-between"
                  style={{
                    padding: "8px 10px",
                    borderRadius: 8,
                    background: "var(--bg-input)",
                    flexWrap: "wrap",
                    gap: 8,
                  }}
                >
                  <div style={{ minWidth: 180 }}>
                    <div className="row-gap">
                      {chk.reachable ? (
                        <CheckCircle2 size={14} color="var(--success)" />
                      ) : (
                        <XCircle size={14} color="var(--danger)" />
                      )}
                      <strong style={{ fontSize: 13 }}>{chk.name}</strong>
                      <code style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                        {chk.url}
                      </code>
                    </div>
                  </div>
                  <div className="row-gap">
                    <span className={`badge ${chk.reachable ? "badge-ok" : "badge-err"}`}>
                      {chk.latency_ms} ms
                    </span>
                    <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {chk.detail}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
};
