import React, { useEffect, useRef, useState } from "react";
import {
  Activity,
  BatteryCharging,
  ChevronRight,
  Copy,
  Save,
  ScrollText,
  Shield,
  Stethoscope,
} from "lucide-react";
import {
  isBatteryOptimizationIgnored,
  requestIgnoreBatteryOptimization,
  setAutoLaunch,
} from "../services/tauri";
import { APP_VERSION } from "../version";
import type { AppConfig, NavTab, RuntimeStatus } from "../types/weige";
import type { translations } from "../i18n/translations";

interface AndroidSettingsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  status: RuntimeStatus;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onAutoLaunchChanged: (enabled: boolean) => void;
  onNavigate: (tab: NavTab) => void;
  notify: (msg: string) => void;
}

export const AndroidSettingsPage: React.FC<AndroidSettingsPageProps> = ({
  t,
  config,
  status,
  onSaveConfig,
  onAutoLaunchChanged,
  onNavigate,
  notify,
}) => {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [customUrlsText, setCustomUrlsText] = useState(
    (config.custom_check_urls || []).join("\n")
  );
  const [saving, setSaving] = useState(false);
  const [batteryOk, setBatteryOk] = useState(false);
  const lastConfigSigRef = useRef<string>(JSON.stringify(config));
  const dirtyRef = useRef<boolean>(false);

  const updateDraft = (updater: AppConfig | ((prev: AppConfig) => AppConfig)) => {
    dirtyRef.current = true;
    setDraft(updater);
  };

  useEffect(() => {
    const sig = JSON.stringify(config);
    if (sig !== lastConfigSigRef.current) {
      lastConfigSigRef.current = sig;
      if (!dirtyRef.current) {
        setDraft(config);
        setCustomUrlsText((config.custom_check_urls || []).join("\n"));
      }
    }
  }, [config]);

  useEffect(() => {
    isBatteryOptimizationIgnored()
      .then(setBatteryOk)
      .catch(() => setBatteryOk(false));
  }, []);

  const handleSave = async () => {
    setSaving(true);
    try {
      const urls = customUrlsText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter((s) => s.startsWith("http://") || s.startsWith("https://"));
      dirtyRef.current = false;
      await onSaveConfig({ ...draft, custom_check_urls: urls });
      notify(t.settings.savedToast);
    } catch (e) {
      dirtyRef.current = true;
      notify(String(e));
    } finally {
      setSaving(false);
    }
  };

  const handleToggleAutoLaunch = async () => {
    const nextVal = !draft.auto_launch;
    try {
      await setAutoLaunch(nextVal);
      setDraft((prev) => ({ ...prev, auto_launch: nextVal }));
      onAutoLaunchChanged(nextVal);
      notify(nextVal ? "已开启开机自动启动 VPN" : "已关闭开机自动启动");
    } catch (e) {
      notify(String(e));
    }
  };

  const handleRequestBattery = async () => {
    try {
      const ok = await requestIgnoreBatteryOptimization();
      setBatteryOk(ok);
      notify(ok ? "已加入电池优化白名单" : "请在弹出的系统窗口中允许后台无限制运行");
      setTimeout(() => {
        isBatteryOptimizationIgnored().then(setBatteryOk).catch(() => {});
      }, 1500);
    } catch (e) {
      notify(String(e));
    }
  };

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <span className="ac-appbar-title">设置</span>
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="btn btn-sm btn-primary"
            style={{ borderRadius: 999, padding: "6px 14px" }}
            disabled={saving}
            onClick={handleSave}
          >
            <Save size={14} />
            {saving ? "保存中..." : "保存"}
          </button>
        </div>
      </header>

      <div className="ac-body with-bottom-nav">
        {/* 1. Android Keep-Alive & Auto-Launch */}
        <div className="ac-section-label">开机自启与后台保活</div>
        <div className="ac-card">
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">{t.settings.autoLaunch}</div>
              <div className="switch-desc">{t.settings.autoLaunchDescAndroid}</div>
            </div>
            <button
              type="button"
              className={`toggle ${draft.auto_launch ? "on" : ""}`}
              onClick={handleToggleAutoLaunch}
            />
          </div>
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">
                {batteryOk ? "已加入电池优化白名单" : "建议加入电池优化白名单"}
              </div>
              <div className="switch-desc">
                已启用前台 VPN 服务 + WakeLock 防杀，授予白名单可进一步防止息屏断连
              </div>
            </div>
            <button
              type="button"
              className={`btn btn-sm ${batteryOk ? "" : "btn-primary"}`}
              onClick={handleRequestBattery}
            >
              <BatteryCharging size={14} />
              {batteryOk ? "已授权" : "去授权"}
            </button>
          </div>
        </div>

        {/* 2. Appearance & Language */}
        <div className="ac-section-label">外观与语言</div>
        <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          <div>
            <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>主题模式</div>
            <div className="segmented" style={{ width: "100%" }}>
              {(
                [
                  { id: "system", label: "跟随系统" },
                  { id: "light", label: "浅色" },
                  { id: "dark", label: "深色" },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  style={{ flex: 1 }}
                  className={draft.theme === item.id ? "active" : ""}
                  onClick={async () => {
                    const wasDirty = dirtyRef.current;
                    const next: AppConfig = { ...draft, theme: item.id };
                    setDraft(next);
                    try {
                      await onSaveConfig(next);
                      if (!wasDirty) dirtyRef.current = false;
                    } catch {
                      dirtyRef.current = true;
                    }
                  }}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>
          <div>
            <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 6 }}>界面语言</div>
            <div className="segmented" style={{ width: "100%" }}>
              {(
                [
                  { id: "zh", label: "简体中文" },
                  { id: "en", label: "English" },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  style={{ flex: 1 }}
                  className={draft.language === item.id ? "active" : ""}
                  onClick={async () => {
                    const wasDirty = dirtyRef.current;
                    const next: AppConfig = { ...draft, language: item.id };
                    setDraft(next);
                    try {
                      await onSaveConfig(next);
                      if (!wasDirty) dirtyRef.current = false;
                    } catch {
                      dirtyRef.current = true;
                    }
                  }}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* 3. Network & Routing Switches */}
        <div className="ac-section-label">网络与内核开关</div>
        <div className="ac-card">
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">AI 服务智能分流</div>
              <div className="switch-desc">Antigravity / Claude / Gemini / ChatGPT 自动走 AI 专线</div>
            </div>
            <button
              type="button"
              className={`toggle ${draft.ai_route_enabled ? "on" : ""}`}
              onClick={() => updateDraft({ ...draft, ai_route_enabled: !draft.ai_route_enabled })}
            />
          </div>
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">节点防污染加密 DNS (DoH / DoT)</div>
              <div className="switch-desc">阿里 223.5.5.5 / 223.6.6.6 加密解析节点域名</div>
            </div>
            <button
              type="button"
              className={`toggle ${draft.overseas_proxy_dns ? "on" : ""}`}
              onClick={() =>
                updateDraft({ ...draft, overseas_proxy_dns: !draft.overseas_proxy_dns })
              }
            />
          </div>
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">基础去广告 (DNS / 广告 SDK 拦截)</div>
              <div className="switch-desc">拦截常见移动广告联盟与追踪域名，自带 Unbreak 防误杀</div>
            </div>
            <button
              type="button"
              className={`toggle ${(draft.ad_block_enabled ?? true) ? "on" : ""}`}
              onClick={() =>
                updateDraft({ ...draft, ad_block_enabled: !(draft.ad_block_enabled ?? true) })
              }
            />
          </div>
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">{t.settings.allowLan}</div>
              <div className="switch-desc">允许同局域网设备通过本机代理端口共享代理</div>
            </div>
            <button
              type="button"
              className={`toggle ${draft.allow_lan ? "on" : ""}`}
              onClick={() => updateDraft({ ...draft, allow_lan: !draft.allow_lan })}
            />
          </div>
          <div className="ac-switch-item">
            <div style={{ minWidth: 0 }}>
              <div className="switch-label">{t.settings.ipv6}</div>
              <div className="switch-desc">开启内核 IPv6 解析与转发支持</div>
            </div>
            <button
              type="button"
              className={`toggle ${draft.ipv6 ? "on" : ""}`}
              onClick={() => updateDraft({ ...draft, ipv6: !draft.ipv6 })}
            />
          </div>
        </div>

        {/* 4. Core Ports & Parameters */}
        <div className="ac-section-label">端口与高级参数</div>
        <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>混合端口</div>
              <input
                type="number"
                className="input"
                value={draft.mixed_port}
                onChange={(e) =>
                  updateDraft({ ...draft, mixed_port: Number(e.target.value) || 7897 })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>SOCKS 端口</div>
              <input
                type="number"
                className="input"
                value={draft.socks_port}
                onChange={(e) =>
                  updateDraft({ ...draft, socks_port: Number(e.target.value) || 7898 })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>HTTP 端口</div>
              <input
                type="number"
                className="input"
                value={draft.http_port}
                onChange={(e) =>
                  updateDraft({ ...draft, http_port: Number(e.target.value) || 7899 })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>日志等级</div>
              <select
                className="select"
                value={draft.log_level}
                onChange={(e) =>
                  updateDraft({
                    ...draft,
                    log_level: e.target.value as AppConfig["log_level"],
                  })
                }
              >
                <option value="info">info</option>
                <option value="warning">warning</option>
                <option value="error">error</option>
                <option value="debug">debug</option>
                <option value="silent">silent</option>
              </select>
            </div>
          </div>
          <div>
            <div style={{ fontSize: 12, marginBottom: 4 }}>TUN 协议栈（Android 推荐 gvisor）</div>
            <select
              className="select"
              value={draft.tun_stack}
              onChange={(e) => updateDraft({ ...draft, tun_stack: e.target.value })}
            >
              <option value="gvisor">gvisor (推荐)</option>
              <option value="mixed">mixed</option>
              <option value="system">system</option>
            </select>
          </div>
          <div>
            <div style={{ fontSize: 12, marginBottom: 4 }}>控制接口地址</div>
            <input
              className="input"
              value={draft.external_controller}
              onChange={(e) =>
                updateDraft({ ...draft, external_controller: e.target.value })
              }
            />
          </div>
          <div>
            <div style={{ fontSize: 12, marginBottom: 4 }}>API 密钥 (Secret)</div>
            <input
              type="password"
              className="input"
              placeholder={
                config.secret === "__SAVED__"
                  ? "已保存（留空保持不变，输入新值替换）"
                  : "留空自动生成"
              }
              value={draft.secret === "__SAVED__" ? "" : draft.secret}
              onChange={(e) =>
                updateDraft({
                  ...draft,
                  secret:
                    e.target.value === "" && config.secret === "__SAVED__"
                      ? "__SAVED__"
                      : e.target.value,
                })
              }
            />
          </div>
          <div>
            <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.customCheckUrls}</div>
            <textarea
              className="textarea"
              style={{ minHeight: 72, fontSize: 12 }}
              placeholder="https://example.com"
              value={customUrlsText}
              onChange={(e) => {
                dirtyRef.current = true;
                setCustomUrlsText(e.target.value);
              }}
            />
          </div>
          <button
            type="button"
            className="btn btn-primary"
            style={{ width: "100%", borderRadius: 12, padding: "10px 14px", marginTop: 4 }}
            disabled={saving}
            onClick={handleSave}
          >
            <Save size={15} />
            {saving ? "保存并重载中..." : "保存并应用以上内核参数"}
          </button>
        </div>

        {/* 5. Quick Access to Secondary Clash Tools */}
        <div className="ac-section-label">调试与分流工具</div>
        <div className="ac-card" style={{ padding: "4px 12px" }}>
          {(
            [
              { id: "rules", icon: <Shield size={18} />, title: "分流规则", sub: "查看生效规则、管理自定义优先规则与 QX 导入" },
              { id: "connections", icon: <Activity size={18} />, title: "实时连接", sub: "查看并管理当前活跃会话与流量" },
              { id: "logs", icon: <ScrollText size={18} />, title: "内核日志", sub: "实时排查节点连接与 DNS 解析日志" },
              { id: "diagnostics", icon: <Stethoscope size={18} />, title: "网络预检", sub: "出口 IP 一致性、吞吐速度与目标站点可达检测" },
            ] as const
          ).map((row, idx) => (
            <button
              key={row.id}
              type="button"
              onClick={() => onNavigate(row.id)}
              style={{
                width: "100%",
                display: "flex",
                alignItems: "center",
                gap: 12,
                padding: "12px 4px",
                border: "none",
                borderTop: idx > 0 ? "1px solid var(--m3-outline)" : "none",
                background: "transparent",
                color: "var(--m3-text)",
                cursor: "pointer",
                textAlign: "left",
              }}
            >
              <span style={{ color: "var(--m3-primary)", flexShrink: 0 }}>{row.icon}</span>
              <div style={{ flex: 1, minWidth: 0 }}>
                <div style={{ fontSize: 14, fontWeight: 600 }}>{row.title}</div>
                <div style={{ fontSize: 11.5, color: "var(--m3-text-sub)" }}>{row.sub}</div>
              </div>
              <ChevronRight size={17} color="var(--m3-text-sub)" />
            </button>
          ))}
        </div>

        {/* 6. About & Storage */}
        <div className="ac-section-label">关于 Weige Verge</div>
        <div className="ac-card" style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
          <div className="row-between">
            <span style={{ color: "var(--m3-text-sub)" }}>{t.settings.appVersion}</span>
            <strong>v{status.app_version || APP_VERSION}</strong>
          </div>
          <div className="row-between">
            <span style={{ color: "var(--m3-text-sub)" }}>内核版本</span>
            <strong>{status.core_version}</strong>
          </div>
          <div>
            <div className="row-between" style={{ marginBottom: 4 }}>
              <span style={{ color: "var(--m3-text-sub)" }}>配置数据目录</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  navigator.clipboard?.writeText(status.config_dir);
                  notify("已复制目录路径");
                }}
              >
                <Copy size={12} />
                复制
              </button>
            </div>
            <code style={{ fontSize: 11.5, color: "var(--m3-text-sub)" }}>
              {status.config_dir}
            </code>
          </div>
          <div style={{ fontSize: 12, color: "var(--m3-text-sub)", lineHeight: 1.55 }}>
            {t.settings.aboutDesc}
          </div>
        </div>
      </div>
    </>
  );
};
