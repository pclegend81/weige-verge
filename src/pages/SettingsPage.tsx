import React, { useEffect, useRef, useState } from "react";
import {
  BatteryCharging,
  FolderOpen,
  Router,
  Save,
  ShieldCheck,
} from "lucide-react";
import {
  isBatteryOptimizationIgnored,
  openDataDir,
  requestIgnoreBatteryOptimization,
  restartAsAdmin,
  setAutoLaunch,
} from "../services/tauri";
import type { AppConfig, RuntimeStatus } from "../types/weige";
import type { translations } from "../i18n/translations";

interface SettingsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  status: RuntimeStatus;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onAutoLaunchChanged?: (enabled: boolean) => void;
  onOpenRouter?: () => void;
  notify: (msg: string) => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  t,
  config,
  status,
  onSaveConfig,
  onAutoLaunchChanged,
  onOpenRouter,
  notify,
}) => {
  const [draft, setDraft] = useState<AppConfig>(config);
  const [customUrlsText, setCustomUrlsText] = useState(
    (config.custom_check_urls || []).join("\n")
  );
  const [saving, setSaving] = useState(false);
  const [batteryOk, setBatteryOk] = useState<boolean>(true);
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
    if (status.platform === "android") {
      isBatteryOptimizationIgnored()
        .then(setBatteryOk)
        .catch(() => setBatteryOk(false));
    }
  }, [status.platform]);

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
      const next = { ...draft, auto_launch: nextVal };
      setDraft(next);
      onAutoLaunchChanged?.(nextVal);
      notify(nextVal ? "已开启开机自启动" : "已关闭开机自启动");
    } catch (e) {
      notify(String(e));
    }
  };

  const handleRequestBattery = async () => {
    try {
      const ok = await requestIgnoreBatteryOptimization();
      setBatteryOk(ok);
      notify(ok ? "已加入电池优化白名单" : "请在弹出的系统窗口中允许无限制后台运行");
      setTimeout(() => {
        isBatteryOptimizationIgnored().then(setBatteryOk).catch(() => {});
      }, 1500);
    } catch (e) {
      notify(String(e));
    }
  };

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">{t.settings.title}</h1>
        <button
          className="btn btn-primary"
          disabled={saving}
          onClick={handleSave}
        >
          <Save size={14} />
          {t.settings.saveSettings}
        </button>
      </div>

      <div className="grid-2">
        {/* Startup & Background Keep-Alive */}
        <div className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-title">
            <span className="row-gap">
              <ShieldCheck size={16} />
              {t.settings.keepAliveTitle}
            </span>
          </div>
          <div className="switch-row">
            <div>
              <div className="switch-label">{t.settings.autoLaunch}</div>
              <div className="switch-desc">
                {status.platform === "android"
                  ? t.settings.autoLaunchDescAndroid
                  : t.settings.autoLaunchDescWin}
              </div>
            </div>
            <button
              className={`toggle ${draft.auto_launch ? "on" : ""}`}
              onClick={handleToggleAutoLaunch}
            />
          </div>

          {status.platform === "android" ? (
            <div className="switch-row">
              <div>
                <div className="switch-label">
                  {batteryOk ? t.settings.batteryWhitelistOk : t.settings.batteryWhitelistNeed}
                </div>
                <div className="switch-desc">
                  Android 前台服务 + WakeLock + 开机广播已在内核服务中启用
                </div>
              </div>
              <button className="btn btn-sm btn-primary" onClick={handleRequestBattery}>
                <BatteryCharging size={14} />
                {t.settings.requestBatteryWhitelist}
              </button>
            </div>
          ) : (
            <div
              style={{
                fontSize: 12,
                color: "var(--text-secondary)",
                paddingTop: 8,
                borderTop: "1px solid var(--border-color)",
              }}
            >
              {t.settings.winKeepAliveDesc}
            </div>
          )}
        </div>

        {/* Appearance & Language */}
        <div className="card">
          <div className="card-title">{t.settings.appearance}</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div>
              <div style={{ fontSize: 13, marginBottom: 6 }}>{t.settings.theme}</div>
              <select
                className="select"
                value={draft.theme}
                onChange={async (e) => {
                  const next = {
                    ...draft,
                    theme: e.target.value as AppConfig["theme"],
                  };
                  setDraft(next);
                  try {
                    await onSaveConfig(next);
                    dirtyRef.current = false;
                  } catch {
                    dirtyRef.current = true;
                  }
                }}
              >
                <option value="system">{t.settings.themeSystem}</option>
                <option value="light">{t.settings.themeLight}</option>
                <option value="dark">{t.settings.themeDark}</option>
              </select>
            </div>
            <div>
              <div style={{ fontSize: 13, marginBottom: 6 }}>{t.settings.language}</div>
              <select
                className="select"
                value={draft.language}
                onChange={async (e) => {
                  const next = {
                    ...draft,
                    language: e.target.value as AppConfig["language"],
                  };
                  setDraft(next);
                  try {
                    await onSaveConfig(next);
                    dirtyRef.current = false;
                  } catch {
                    dirtyRef.current = true;
                  }
                }}
              >
                <option value="zh">简体中文</option>
                <option value="en">English</option>
              </select>
            </div>

            {status.platform !== "android" && (
              <>
                <div className="switch-row">
                  <div>
                    <div className="switch-label">
                      {status.platform === "macos"
                        ? `当前虚拟网卡权限：${status.is_admin ? "已授权（支持 utun）" : "未授权"}`
                        : `当前进程权限：${status.is_admin ? "管理员（支持虚拟网卡）" : "普通权限"}`}
                    </div>
                    <div className="switch-desc">
                      {status.platform === "macos"
                        ? "macOS 虚拟网卡 (TUN) 需要授予内置内核 root SetUID 权限（一次密码授权即可）"
                        : "Windows 虚拟网卡 (TUN) 需要管理员权限运行"}
                    </div>
                  </div>
                  {!status.is_admin && (
                    <button
                      className="btn btn-sm btn-primary"
                      onClick={() =>
                        restartAsAdmin({ autoTun: draft.tun_mode })
                          .then(() => {
                            if (status.platform === "macos") {
                              notify("macOS 虚拟网卡权限已授权");
                            }
                          })
                          .catch((e) => notify(String(e)))
                      }
                    >
                      {status.platform === "macos" ? "授权开启 TUN" : "以管理员重启"}
                    </button>
                  )}
                </div>
                <div>
                  <div style={{ fontSize: 13, marginBottom: 6 }}>
                    {t.settings.checkBrowserLang}
                  </div>
                  <select
                    className="select"
                    value={draft.check_browser_lang || "en-US"}
                    onChange={(e) =>
                      updateDraft({ ...draft, check_browser_lang: e.target.value })
                    }
                  >
                    <option value="en-US">English (en-US)</option>
                    <option value="zh-CN">简体中文 (zh-CN)</option>
                    <option value="ja-JP">日本語 (ja-JP)</option>
                  </select>
                </div>
                {status.platform === "windows" && (
                  <div className="switch-row">
                    <span className="switch-label" style={{ fontSize: 13 }}>
                      {t.settings.autoRestoreEnv}
                    </span>
                    <button
                      className={`toggle ${draft.auto_restore_env ? "on" : ""}`}
                      onClick={() =>
                        updateDraft({
                          ...draft,
                          auto_restore_env: !draft.auto_restore_env,
                        })
                      }
                    />
                  </div>
                )}
              </>
            )}

            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>
                {t.settings.customCheckUrls}
              </div>
              <textarea
                className="textarea"
                style={{ minHeight: 72, fontSize: 12, resize: "vertical" }}
                placeholder="https://example.com"
                value={customUrlsText}
                onChange={(e) => {
                  dirtyRef.current = true;
                  setCustomUrlsText(e.target.value);
                }}
              />
            </div>
          </div>
        </div>

        {/* Core Ports & Parameters */}
        <div className="card">
          <div className="card-title">{t.settings.coreSettings}</div>
          <div className="grid-2" style={{ gap: 10 }}>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.mixedPort}</div>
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
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.socksPort}</div>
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
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.httpPort}</div>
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
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.logLevel}</div>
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
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>
                {t.settings.externalController}
              </div>
              <input
                className="input"
                value={draft.external_controller}
                onChange={(e) =>
                  updateDraft({ ...draft, external_controller: e.target.value })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.secret}</div>
              <input
                type="password"
                className="input"
                placeholder={
                  config.secret === "__SAVED__"
                    ? "已安全保存在系统凭据库（留空保持不变，输入新值可替换）"
                    : "留空自动使用安全随机密钥"
                }
                value={draft.secret === "__SAVED__" ? "" : draft.secret}
                onChange={(e) =>
                  updateDraft({
                    ...draft,
                    secret: e.target.value === "" && config.secret === "__SAVED__"
                      ? "__SAVED__"
                      : e.target.value,
                  })
                }
              />
            </div>
          </div>

          <div style={{ marginTop: 10 }}>
            <div className="switch-row">
              <span className="switch-label">极简模式（只保留常用 4 项功能）</span>
              <button
                className={`toggle ${draft.ui_simple_mode ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, ui_simple_mode: !draft.ui_simple_mode })}
              />
            </div>
            <div className="switch-row">
              <span className="switch-label">AI 服务智能分流（Antigravity / Claude）</span>
              <button
                className={`toggle ${draft.ai_route_enabled ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, ai_route_enabled: !draft.ai_route_enabled })}
              />
            </div>
            <div className="switch-row">
              <div>
                <div className="switch-label">节点防污染加密 DNS（DoH / DoT）</div>
                <div className="switch-desc">
                  节点域名强制走国内直连加密 DoH/DoT（阿里 223.5.5.5 / 223.6.6.6），防止明文 UDP 污染同时避免海外 DNS 误解析导致 GeoDNS 机场断线
                </div>
              </div>
              <button
                className={`toggle ${draft.overseas_proxy_dns ? "on" : ""}`}
                onClick={() =>
                  updateDraft({ ...draft, overseas_proxy_dns: !draft.overseas_proxy_dns })
                }
              />
            </div>
            {status.platform === "windows" && (
              <div className="switch-row">
                <div>
                  <div className="switch-label">选择节点后自动调整系统地区与时区</div>
                  <div className="switch-desc">
                    切换主节点或 AI 专线节点时，自动将 Windows 国家/地区 (GeoID) 与时区同步为对应出口国家
                  </div>
                </div>
                <button
                  className={`toggle ${draft.auto_match_node_region ? "on" : ""}`}
                  onClick={() =>
                    updateDraft({
                      ...draft,
                      auto_match_node_region: !draft.auto_match_node_region,
                    })
                  }
                />
              </div>
            )}
            <div className="switch-row">
              <span className="switch-label">{t.settings.allowLan}</span>
              <button
                className={`toggle ${draft.allow_lan ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, allow_lan: !draft.allow_lan })}
              />
            </div>
            {status.platform === "windows" && onOpenRouter && (
              <div className="switch-row">
                <div>
                  <div className="switch-label">局域网软路由与 DHCP 分配</div>
                  <div className="switch-desc">
                    {config.router?.enabled
                      ? `运行中：${config.router.interface_name} (${config.router.gateway_ip} / ${config.router.subnet_mask})`
                      : "选择指定网卡作为路由器 LAN 口，自定义子网掩码与 DHCP 分配 IP 范围"}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={onOpenRouter}
                >
                  <Router size={13} />
                  配置路由器
                </button>
              </div>
            )}
            <div className="switch-row">
              <span className="switch-label">{t.settings.ipv6}</span>
              <button
                className={`toggle ${draft.ipv6 ? "on" : ""}`}
                onClick={() => updateDraft({ ...draft, ipv6: !draft.ipv6 })}
              />
            </div>
          </div>

          <div style={{ marginTop: 8 }}>
            <div style={{ fontSize: 12, marginBottom: 4 }}>{t.settings.tunStack}</div>
            <select
              className="select"
              value={draft.tun_stack}
              onChange={(e) => updateDraft({ ...draft, tun_stack: e.target.value })}
            >
              <option value="system">system</option>
              <option value="gvisor">gvisor</option>
              <option value="mixed">mixed</option>
            </select>
          </div>
        </div>

        {/* Storage & About */}
        <div className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-title">{t.settings.systemInfo}</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
            <div className="row-between">
              <span style={{ color: "var(--text-secondary)" }}>{t.settings.coreVersion}</span>
              <strong>{status.core_version}</strong>
            </div>
            <div className="row-between" style={{ flexWrap: "wrap", gap: 8 }}>
              <span style={{ color: "var(--text-secondary)" }}>{t.settings.dataDir}</span>
              <div className="row-gap">
                <code style={{ fontSize: 12 }}>{status.config_dir}</code>
                {status.platform !== "android" && (
                  <button
                    className="btn btn-sm"
                    onClick={() => openDataDir().catch((e) => notify(String(e)))}
                  >
                    <FolderOpen size={13} />
                    {t.settings.openDir}
                  </button>
                )}
              </div>
            </div>
            <p style={{ color: "var(--text-secondary)", lineHeight: 1.6 }}>
              {t.settings.aboutDesc}
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
