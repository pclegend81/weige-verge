import React, { useEffect, useRef, useState } from "react";
import {
  BatteryCharging,
  Cloud,
  Download,
  FileCode2,
  FolderOpen,
  RefreshCw,
  Router,
  Save,
  ShieldCheck,
  Upload,
} from "lucide-react";
import {
  exportBackupJson,
  importBackupJson,
  isBatteryOptimizationIgnored,
  openDataDir,
  requestIgnoreBatteryOptimization,
  restartAsAdmin,
  setAutoLaunch,
  webdavBackupNow,
  webdavListBackups,
  webdavRestoreBackup,
  webdavTestConnection,
} from "../services/tauri";
import { APP_VERSION } from "../version";
import { UwpLoopbackModal } from "../components/UwpLoopbackModal";
import { GlobalOverrideModal } from "../components/GlobalOverrideModal";
import { formatBytes } from "../utils/format";
import type { AppConfig, RuntimeStatus, WebDavBackupEntry } from "../types/weige";
import type { translations } from "../i18n/translations";

interface SettingsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  config: AppConfig;
  status: RuntimeStatus;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onRefreshState: () => Promise<void>;
  onAutoLaunchChanged?: (enabled: boolean) => void;
  onOpenRouter?: () => void;
  notify: (msg: string) => void;
}

export const SettingsPage: React.FC<SettingsPageProps> = ({
  t,
  config,
  status,
  onSaveConfig,
  onRefreshState,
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
  const [uwpModalOpen, setUwpModalOpen] = useState(false);
  const [overrideModalOpen, setOverrideModalOpen] = useState(false);
  const [webdavProxy, setWebdavProxy] = useState(false);
  const [webdavBusy, setWebdavBusy] = useState<string | null>(null);
  const [webdavList, setWebdavList] = useState<WebDavBackupEntry[]>([]);
  const backupFileInputRef = useRef<HTMLInputElement | null>(null);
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
            <>
              <div className="switch-row">
                <div>
                  <div className="switch-label">轻量模式（关闭窗口释放内存）</div>
                  <div className="switch-desc">
                    关闭主窗口时销毁页面渲染进程（仅留内核与系统托盘低内存运行），点击托盘图标时自动重建窗口
                  </div>
                </div>
                <button
                  className={`toggle ${draft.lightweight_mode ? "on" : ""}`}
                  onClick={() =>
                    updateDraft({ ...draft, lightweight_mode: !draft.lightweight_mode })
                  }
                />
              </div>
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
            </>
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

          <div
            className="row-gap"
            style={{
              marginTop: 12,
              paddingTop: 12,
              borderTop: "1px solid var(--border-color)",
              flexWrap: "wrap",
            }}
          >
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setOverrideModalOpen(true)}
            >
              <FileCode2 size={13} />
              全局覆写 (DNS / Fake-IP / Merge)
              {(draft.global_override?.dns_override_enabled ||
                draft.global_override?.merge_yaml_enabled) && (
                <span className="badge badge-ok" style={{ marginLeft: 4 }}>
                  已开启
                </span>
              )}
            </button>
            {status.platform === "windows" && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setUwpModalOpen(true)}
              >
                <ShieldCheck size={13} />
                UWP 回环代理豁免工具
              </button>
            )}
          </div>
        </div>

        {/* WebDAV Cloud Backup & Local Export/Restore */}
        <div className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-title">
            <span className="row-gap">
              <Cloud size={16} />
              WebDAV 云备份与本地配置迁移
            </span>
            <div className="row-gap" style={{ gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-sm"
                disabled={webdavBusy !== null}
                onClick={async () => {
                  try {
                    const json = await exportBackupJson();
                    const blob = new Blob([json], { type: "application/json" });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement("a");
                    a.href = url;
                    const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
                    a.download = `weige-verge-backup-${stamp}.json`;
                    a.click();
                    URL.revokeObjectURL(url);
                    notify("已导出完整配置备份包");
                  } catch (e) {
                    notify(String(e));
                  }
                }}
              >
                <Download size={13} />
                导出本地备份
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={webdavBusy !== null}
                onClick={() => backupFileInputRef.current?.click()}
              >
                <Upload size={13} />
                导入本地备份
              </button>
              <input
                ref={backupFileInputRef}
                type="file"
                accept=".json"
                style={{ display: "none" }}
                onChange={async (e) => {
                  const file = e.target.files?.[0];
                  e.target.value = "";
                  if (!file) return;
                  try {
                    const text = await file.text();
                    await importBackupJson(text);
                    dirtyRef.current = false;
                    await onRefreshState();
                    notify("本地配置备份已恢复并应用");
                  } catch (err) {
                    notify(String(err));
                  }
                }}
              />
            </div>
          </div>

          <div className="grid-2" style={{ gap: 10 }}>
            <div style={{ gridColumn: "1 / -1" }}>
              <div style={{ fontSize: 12, marginBottom: 4 }}>
                WebDAV 服务器地址（如坚果云 <code>https://dav.jianguoyun.com/dav/</code> 或家庭 NAS）
              </div>
              <input
                className="input"
                value={draft.webdav?.url || ""}
                placeholder="https://dav.jianguoyun.com/dav/"
                onChange={(e) =>
                  updateDraft({
                    ...draft,
                    webdav: {
                      url: e.target.value,
                      username: draft.webdav?.username || "",
                      password: draft.webdav?.password || "",
                    },
                  })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>用户名 / 邮箱</div>
              <input
                className="input"
                value={draft.webdav?.username || ""}
                onChange={(e) =>
                  updateDraft({
                    ...draft,
                    webdav: {
                      url: draft.webdav?.url || "",
                      username: e.target.value,
                      password: draft.webdav?.password || "",
                    },
                  })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>应用密码 / Token</div>
              <input
                type="password"
                className="input"
                value={draft.webdav?.password || ""}
                placeholder="留空则保持不变"
                onChange={(e) =>
                  updateDraft({
                    ...draft,
                    webdav: {
                      url: draft.webdav?.url || "",
                      username: draft.webdav?.username || "",
                      password: e.target.value,
                    },
                  })
                }
              />
            </div>
          </div>

          <div className="row-between" style={{ marginTop: 10, flexWrap: "wrap", gap: 8 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12 }}>
              <input
                type="checkbox"
                checked={webdavProxy}
                onChange={(e) => setWebdavProxy(e.target.checked)}
              />
              <span>通过当前本地代理访问 WebDAV（国内坚果云/局域网 NAS 请不要勾选）</span>
            </label>
            <div className="row-gap" style={{ gap: 6, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn btn-sm"
                disabled={webdavBusy !== null}
                onClick={async () => {
                  setWebdavBusy("test");
                  try {
                    const msg = await webdavTestConnection(
                      draft.webdav || { url: "", username: "", password: "" },
                      webdavProxy
                    );
                    notify(msg);
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setWebdavBusy(null);
                  }
                }}
              >
                测试连接
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={webdavBusy !== null}
                onClick={async () => {
                  setWebdavBusy("list");
                  try {
                    const list = await webdavListBackups(
                      draft.webdav || { url: "", username: "", password: "" },
                      webdavProxy
                    );
                    setWebdavList(list);
                    notify(`已获取到 ${list.length} 个云端备份`);
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setWebdavBusy(null);
                  }
                }}
              >
                <RefreshCw size={13} />
                获取云端列表
              </button>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                disabled={webdavBusy !== null}
                onClick={async () => {
                  setWebdavBusy("upload");
                  try {
                    await onSaveConfig({ ...draft });
                    dirtyRef.current = false;
                    const name = await webdavBackupNow(
                      draft.webdav || { url: "", username: "", password: "" },
                      webdavProxy
                    );
                    notify(`已上传云端备份：${name}`);
                    const list = await webdavListBackups(
                      draft.webdav || { url: "", username: "", password: "" },
                      webdavProxy
                    ).catch(() => []);
                    setWebdavList(list);
                  } catch (e) {
                    notify(String(e));
                  } finally {
                    setWebdavBusy(null);
                  }
                }}
              >
                <Cloud size={13} />
                {webdavBusy === "upload" ? "上传中..." : "保存并立即云备份"}
              </button>
            </div>
          </div>

          {webdavList.length > 0 && (
            <div
              style={{
                marginTop: 10,
                display: "flex",
                flexDirection: "column",
                gap: 6,
                maxHeight: 190,
                overflowY: "auto",
              }}
            >
              {webdavList.map((b) => (
                <div
                  key={b.name}
                  className="row-between"
                  style={{
                    padding: "6px 10px",
                    borderRadius: 8,
                    background: "var(--bg-input)",
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>{b.name}</strong>
                    <span style={{ color: "var(--text-secondary)", marginLeft: 8 }}>
                      {b.size > 0 ? formatBytes(b.size) : ""} {b.modified}
                    </span>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={webdavBusy !== null}
                    onClick={async () => {
                      setWebdavBusy(b.name);
                      try {
                        await webdavRestoreBackup(
                          draft.webdav || { url: "", username: "", password: "" },
                          b.name,
                          webdavProxy
                        );
                        dirtyRef.current = false;
                        await onRefreshState();
                        notify(`已从云端备份 ${b.name} 恢复全部配置`);
                      } catch (e) {
                        notify(String(e));
                      } finally {
                        setWebdavBusy(null);
                      }
                    }}
                  >
                    恢复此备份
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Storage & About */}
        <div className="card" style={{ gridColumn: "1 / -1" }}>
          <div className="card-title">{t.settings.systemInfo}</div>
          <div style={{ display: "flex", flexDirection: "column", gap: 10, fontSize: 13 }}>
            <div className="row-between">
              <span style={{ color: "var(--text-secondary)" }}>{t.settings.appVersion}</span>
              <span className="badge badge-accent">v{status.app_version || APP_VERSION}</span>
            </div>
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

      {uwpModalOpen && (
        <UwpLoopbackModal
          isAdmin={status.is_admin}
          onClose={() => setUwpModalOpen(false)}
          notify={notify}
        />
      )}
      {overrideModalOpen && (
        <GlobalOverrideModal
          config={draft}
          onSaveConfig={async (next) => {
            await onSaveConfig(next);
            dirtyRef.current = false;
            setDraft(next);
          }}
          onClose={() => setOverrideModalOpen(false)}
          notify={notify}
        />
      )}
    </div>
  );
};
