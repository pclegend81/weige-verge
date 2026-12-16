import React, { useEffect, useState } from "react";
import {
  Check,
  Copy,
  Download,
  Edit3,
  FileUp,
  MoreVertical,
  Plus,
  RefreshCw,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import {
  deleteProfile,
  importProfileLocal,
  importProfileUrl,
  readProfileContent,
  saveProfileContent,
  selectProfile,
  updateProfile,
  updateProfileMeta,
} from "../services/tauri";
import { QxImportModal } from "../components/QxImportModal";
import { formatBytes } from "../utils/format";
import type { ProfileItem } from "../types/weige";
import type { translations } from "../i18n/translations";

interface AndroidProfilesPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  profiles: ProfileItem[];
  currentProfileId: string | null;
  mergedProfileIds: string[];
  isActive: boolean;
  onRefreshState: () => Promise<void>;
  registerBackHandler: (fn: (() => boolean) | null) => void;
  notify: (msg: string) => void;
}

const SAMPLE_YAML = `# Weige Verge 配置文件
mixed-port: 7897
allow-lan: false
mode: rule
log-level: info

proxies: []

proxy-groups:
  - name: "Weige 节点选择"
    type: select
    proxies:
      - "DIRECT"

rules:
  - GEOIP,LAN,DIRECT,no-resolve
  - GEOIP,CN,DIRECT,no-resolve
  - MATCH,Weige 节点选择
`;

export const AndroidProfilesPage: React.FC<AndroidProfilesPageProps> = ({
  t,
  profiles,
  currentProfileId,
  mergedProfileIds,
  isActive,
  onRefreshState,
  registerBackHandler,
  notify,
}) => {
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [addMenuOpen, setAddMenuOpen] = useState(false);
  const [urlSheetOpen, setUrlSheetOpen] = useState(false);
  const [localSheetOpen, setLocalSheetOpen] = useState(false);
  const [actionItem, setActionItem] = useState<ProfileItem | null>(null);

  // Import URL state
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  const [showImportOpts, setShowImportOpts] = useState(false);
  const [importUa, setImportUa] = useState("");
  const [importUseProxy, setImportUseProxy] = useState(false);
  const [importAllowInsecure, setImportAllowInsecure] = useState(false);
  const [importAllowInsecureNodes, setImportAllowInsecureNodes] = useState(false);
  const [localAllowInsecureNodes, setLocalAllowInsecureNodes] = useState(false);
  const [importing, setImporting] = useState(false);

  // Local profile state
  const [newName, setNewName] = useState("");
  const [newYaml, setNewYaml] = useState(SAMPLE_YAML);

  // Edit YAML state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingText, setEditingText] = useState("");
  const [savingEdit, setSavingEdit] = useState(false);

  // Edit Meta state
  const [metaItem, setMetaItem] = useState<ProfileItem | null>(null);
  const [metaName, setMetaName] = useState("");
  const [metaUrl, setMetaUrl] = useState("");
  const [metaUa, setMetaUa] = useState("");
  const [metaTimeout, setMetaTimeout] = useState("20");
  const [metaUseProxy, setMetaUseProxy] = useState(false);
  const [metaInsecure, setMetaInsecure] = useState(false);
  const [metaInsecureNodes, setMetaInsecureNodes] = useState(false);

  // QX import modal
  const [qxModalProfileId, setQxModalProfileId] = useState<string | null | undefined>(undefined);

  const anySheetOpen =
    addMenuOpen ||
    urlSheetOpen ||
    localSheetOpen ||
    actionItem !== null ||
    editingId !== null ||
    metaItem !== null ||
    qxModalProfileId !== undefined;

  useEffect(() => {
    if (!isActive) return;
    if (anySheetOpen) {
      registerBackHandler(() => {
        setAddMenuOpen(false);
        setUrlSheetOpen(false);
        setLocalSheetOpen(false);
        setActionItem(null);
        setEditingId(null);
        setMetaItem(null);
        setQxModalProfileId(undefined);
        return true;
      });
    } else {
      registerBackHandler(null);
    }
    return () => registerBackHandler(null);
  }, [isActive, anySheetOpen, registerBackHandler]);

  const handleImportUrl = async () => {
    if (!url.trim()) return;
    setImporting(true);
    try {
      await importProfileUrl(url.trim(), name.trim() || undefined, {
        userAgent: importUa.trim() || null,
        useProxy: importUseProxy,
        allowInvalidCert: importAllowInsecure,
        allowInsecureNodes: importAllowInsecureNodes,
      });
      setUrl("");
      setName("");
      setUrlSheetOpen(false);
      await onRefreshState();
      notify("订阅导入成功");
    } catch (e) {
      notify(String(e));
    } finally {
      setImporting(false);
    }
  };

  const handleCreateLocal = async () => {
    if (!newName.trim()) return;
    try {
      await importProfileLocal(newName.trim(), newYaml, localAllowInsecureNodes);
      setLocalSheetOpen(false);
      setNewName("");
      setNewYaml(SAMPLE_YAML);
      setLocalAllowInsecureNodes(false);
      await onRefreshState();
      notify("本地配置已创建");
    } catch (e) {
      notify(String(e));
    }
  };

  const handleActivate = async (p: ProfileItem) => {
    try {
      await selectProfile(p.id);
      await onRefreshState();
      notify(`已启用：${p.name}`);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleUpdateRemote = async (p: ProfileItem) => {
    setUpdatingId(p.id);
    try {
      await updateProfile(p.id);
      await onRefreshState();
      notify(`${p.name} 已更新`);
    } catch (e) {
      notify(String(e));
    } finally {
      setUpdatingId(null);
    }
  };

  const handleOpenEdit = async (id: string) => {
    setActionItem(null);
    try {
      const content = await readProfileContent(id);
      setEditingId(id);
      setEditingText(content);
    } catch (e) {
      notify(String(e));
    }
  };

  const handleSaveEdit = async () => {
    if (!editingId || savingEdit) return;
    setSavingEdit(true);
    try {
      await saveProfileContent(editingId, editingText);
      setEditingId(null);
      await onRefreshState();
      notify("配置已保存并热重载");
    } catch (e) {
      notify(String(e));
    } finally {
      setSavingEdit(false);
    }
  };

  const handleOpenMeta = (item: ProfileItem) => {
    setActionItem(null);
    setMetaItem(item);
    setMetaName(item.name);
    setMetaUrl(item.url || "");
    setMetaUa(item.user_agent || "");
    setMetaTimeout(String(item.timeout_secs || 20));
    setMetaUseProxy(!!item.use_proxy);
    setMetaInsecure(!!item.allow_invalid_cert);
    setMetaInsecureNodes(!!item.allow_insecure_nodes);
  };

  const handleSaveMeta = async () => {
    if (!metaItem) return;
    try {
      await updateProfileMeta({
        id: metaItem.id,
        name: metaName,
        url: metaUrl,
        userAgent: metaUa,
        timeoutSecs: Number(metaTimeout) || 20,
        useProxy: metaUseProxy,
        allowInvalidCert: metaInsecure,
        allowInsecureNodes: metaInsecureNodes,
      });
      setMetaItem(null);
      await onRefreshState();
      notify("配置属性已保存");
    } catch (e) {
      notify(String(e));
    }
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const isMergedMode = mergedProfileIds.length >= 2;

  return (
    <>
      <header className="ac-appbar elevated">
        <div className="ac-appbar-left">
          <span className="ac-appbar-title">配置</span>
          {isMergedMode && (
            <span className="badge badge-accent">
              聚合 {mergedProfileIds.length} 份
            </span>
          )}
        </div>
        <div className="ac-appbar-actions">
          <button
            type="button"
            className="ac-mode-pill"
            onClick={() => setQxModalProfileId(currentProfileId)}
          >
            <FileUp size={13} />
            QX 规则
          </button>
        </div>
      </header>

      <div className="ac-body with-fab">
        {profiles.map((p) => {
          const isInMerge = isMergedMode && mergedProfileIds.includes(p.id);
          const isSelected = (!isMergedMode && p.id === currentProfileId) || isInMerge;
          const extra = p.extra;
          const used = extra ? extra.upload + extra.download : 0;
          const total = extra?.total ?? 0;
          const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
          const remaining = total > used ? total - used : 0;
          const isExpired = extra && extra.expire > 0 && extra.expire < nowSec;
          const isExpiringSoon =
            extra && extra.expire > nowSec && extra.expire - nowSec <= 3 * 86400;
          const barColor =
            pct >= 100 || isExpired
              ? "var(--danger)"
              : pct >= 80 || isExpiringSoon
              ? "var(--warning)"
              : "var(--m3-primary)";

          return (
            <div
              key={p.id}
              className={`ac-profile-card ${isSelected ? "active" : ""}`}
              onClick={() => {
                if (!isSelected) handleActivate(p);
              }}
            >
              <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                <div className={`ac-radio-dot ${isSelected ? "checked" : ""}`} />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="row-gap" style={{ gap: 6, marginBottom: 4 }}>
                    <strong
                      style={{
                        fontSize: 15.5,
                        wordBreak: "break-word",
                      }}
                    >
                      {p.name}
                    </strong>
                    <span className="badge">
                      {p.profile_type === "remote" ? "URL" : "本地"}
                    </span>
                    {isInMerge && <span className="badge badge-accent">聚合中</span>}
                  </div>

                  {extra && total > 0 ? (
                    <div style={{ marginTop: 4 }}>
                      <div
                        className="row-between"
                        style={{ fontSize: 12, color: "var(--m3-text-sub)" }}
                      >
                        <span>
                          剩余 {formatBytes(remaining)} / {formatBytes(total)}
                        </span>
                        <span style={{ color: barColor, fontWeight: 700 }}>{pct}%</span>
                      </div>
                      <div className="ac-progress-track">
                        <div
                          className="ac-progress-fill"
                          style={{ width: `${pct}%`, background: barColor }}
                        />
                      </div>
                      {extra.expire > 0 && (
                        <div
                          style={{
                            fontSize: 11,
                            marginTop: 4,
                            color: isExpired
                              ? "var(--danger)"
                              : isExpiringSoon
                              ? "var(--warning)"
                              : "var(--m3-text-sub)",
                          }}
                        >
                          {isExpired
                            ? "订阅已过期"
                            : `到期：${new Date(extra.expire * 1000).toLocaleDateString()}`}
                        </div>
                      )}
                    </div>
                  ) : (
                    <div style={{ fontSize: 11.5, color: "var(--m3-text-sub)", marginTop: 2 }}>
                      {p.profile_type === "remote" ? t.profiles.unknownQuota : p.file}
                    </div>
                  )}

                  <div style={{ fontSize: 11, color: "var(--m3-text-sub)", marginTop: 6 }}>
                    更新于 {new Date(p.updated * 1000).toLocaleString()}
                  </div>
                </div>

                <div className="row-gap" style={{ gap: 0, flexShrink: 0 }}>
                  {p.profile_type === "remote" && (
                    <button
                      type="button"
                      className="ac-icon-btn"
                      style={{ width: 36, height: 36 }}
                      disabled={updatingId === p.id}
                      aria-label="更新订阅"
                      onClick={(e) => {
                        e.stopPropagation();
                        handleUpdateRemote(p);
                      }}
                    >
                      <RefreshCw
                        size={16}
                        className={updatingId === p.id ? "ac-spin" : ""}
                      />
                    </button>
                  )}
                  <button
                    type="button"
                    className="ac-icon-btn"
                    style={{ width: 36, height: 36 }}
                    aria-label="更多操作"
                    onClick={(e) => {
                      e.stopPropagation();
                      setActionItem(p);
                    }}
                  >
                    <MoreVertical size={17} />
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Clash for Android Floating + Add Profile FAB */}
      <button
        type="button"
        className="ac-fab"
        aria-label="新增配置"
        onClick={() => setAddMenuOpen(true)}
      >
        <Plus size={26} />
      </button>

      {/* Add Method Action Sheet */}
      {addMenuOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setAddMenuOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">新配置</div>
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => {
                setAddMenuOpen(false);
                setUrlSheetOpen(true);
              }}
            >
              <Download size={19} color="var(--m3-primary)" />
              <div>
                <div style={{ fontWeight: 600 }}>从 URL 导入订阅</div>
                <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>
                  支持 YAML / Base64 / 分享链接，可自定义 UA 与代理拉取
                </div>
              </div>
            </button>
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => {
                setAddMenuOpen(false);
                setLocalSheetOpen(true);
              }}
            >
              <Edit3 size={19} color="var(--m3-primary)" />
              <div>
                <div style={{ fontWeight: 600 }}>新建 / 粘贴本地配置</div>
                <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>
                  直接粘贴 YAML、Base64 或节点分享链接
                </div>
              </div>
            </button>
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => {
                setAddMenuOpen(false);
                setQxModalProfileId(currentProfileId);
              }}
            >
              <FileUp size={19} color="var(--m3-primary)" />
              <div>
                <div style={{ fontWeight: 600 }}>导入 QX (Quantumult X) 规则</div>
                <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>
                  自动转换并写入当前配置顶部
                </div>
              </div>
            </button>
          </div>
        </div>
      )}

      {/* Profile Item More Actions Sheet */}
      {actionItem && (
        <div className="ac-sheet-backdrop" onClick={() => setActionItem(null)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">{actionItem.name}</div>
            {actionItem.id !== currentProfileId && (
              <button
                type="button"
                className="ac-sheet-action-btn"
                onClick={() => {
                  const target = actionItem;
                  setActionItem(null);
                  handleActivate(target);
                }}
              >
                <Check size={18} color="var(--m3-primary)" />
                启用此配置
              </button>
            )}
            {actionItem.profile_type === "remote" && (
              <button
                type="button"
                className="ac-sheet-action-btn"
                onClick={() => {
                  const target = actionItem;
                  setActionItem(null);
                  handleUpdateRemote(target);
                }}
              >
                <RefreshCw size={18} />
                更新订阅
              </button>
            )}
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => handleOpenMeta(actionItem)}
            >
              <SlidersHorizontal size={18} />
              编辑属性（名称 / URL / UA / 超时）
            </button>
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => handleOpenEdit(actionItem.id)}
            >
              <Edit3 size={18} />
              编辑 YAML 原文
            </button>
            <button
              type="button"
              className="ac-sheet-action-btn"
              onClick={() => {
                const pid = actionItem.id;
                setActionItem(null);
                setQxModalProfileId(pid);
              }}
            >
              <FileUp size={18} />
              导入 QX 规则到此配置
            </button>
            {actionItem.url && (
              <button
                type="button"
                className="ac-sheet-action-btn"
                onClick={() => {
                  navigator.clipboard?.writeText(actionItem.url || "");
                  setActionItem(null);
                  notify("已复制订阅链接");
                }}
              >
                <Copy size={18} />
                复制订阅链接
              </button>
            )}
            {profiles.length > 1 && (
              <button
                type="button"
                className="ac-sheet-action-btn danger"
                onClick={async () => {
                  const pid = actionItem.id;
                  setActionItem(null);
                  try {
                    await deleteProfile(pid);
                    await onRefreshState();
                    notify("配置已删除");
                  } catch (e) {
                    notify(String(e));
                  }
                }}
              >
                <Trash2 size={18} />
                删除配置
              </button>
            )}
          </div>
        </div>
      )}

      {/* Import from URL Sheet */}
      {urlSheetOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setUrlSheetOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">从 URL 导入订阅</div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>订阅链接 (URL)</div>
              <textarea
                className="textarea"
                style={{ minHeight: 74, fontSize: 13 }}
                placeholder={t.profiles.urlPlaceholder}
                value={url}
                onChange={(e) => setUrl(e.target.value)}
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>名称（可选）</div>
              <input
                className="input"
                placeholder={t.profiles.namePlaceholder}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <button
              type="button"
              className="btn btn-sm"
              style={{ alignSelf: "flex-start" }}
              onClick={() => setShowImportOpts((v) => !v)}
            >
              <SlidersHorizontal size={13} />
              {showImportOpts ? "收起高级选项" : "展开高级选项 (UA / 代理 / 证书)"}
            </button>
            {showImportOpts && (
              <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                <input
                  className="input"
                  placeholder="自定义 User-Agent（留空默认 mihomo/1.19.34）"
                  value={importUa}
                  onChange={(e) => setImportUa(e.target.value)}
                />
                <div className="ac-switch-item">
                  <span style={{ fontSize: 13 }}>使用当前本地代理拉取</span>
                  <button
                    type="button"
                    className={`toggle ${importUseProxy ? "on" : ""}`}
                    onClick={() => setImportUseProxy((v) => !v)}
                  />
                </div>
                <div className="ac-switch-item">
                  <span style={{ fontSize: 13 }}>允许无效证书（拉取站点）</span>
                  <button
                    type="button"
                    className={`toggle ${importAllowInsecure ? "on" : ""}`}
                    onClick={() => setImportAllowInsecure((v) => !v)}
                  />
                </div>
                <div className="ac-switch-item">
                  <span style={{ fontSize: 13 }}>允许节点 skip-cert-verify</span>
                  <button
                    type="button"
                    className={`toggle ${importAllowInsecureNodes ? "on" : ""}`}
                    onClick={() => setImportAllowInsecureNodes((v) => !v)}
                  />
                </div>
              </div>
            )}
            <div className="row-gap" style={{ justifyContent: "flex-end", marginTop: 4 }}>
              <button type="button" className="btn" onClick={() => setUrlSheetOpen(false)}>
                取消
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={importing || !url.trim()}
                onClick={handleImportUrl}
              >
                <Download size={14} />
                {importing ? "导入中..." : "开始导入"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New / Paste Local Profile Sheet */}
      {localSheetOpen && (
        <div className="ac-sheet-backdrop" onClick={() => setLocalSheetOpen(false)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">{t.profiles.newLocal}</div>
            <div style={{ fontSize: 12, color: "var(--m3-text-sub)" }}>{t.profiles.pasteHint}</div>
            <input
              className="input"
              placeholder={t.profiles.newProfileName}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
            <textarea
              className="textarea"
              style={{ minHeight: 220, fontFamily: "monospace", fontSize: 12 }}
              value={newYaml}
              onChange={(e) => setNewYaml(e.target.value)}
            />
            <div className="ac-switch-item">
              <span style={{ fontSize: 13 }}>允许节点 skip-cert-verify</span>
              <button
                type="button"
                className={`toggle ${localAllowInsecureNodes ? "on" : ""}`}
                onClick={() => setLocalAllowInsecureNodes((v) => !v)}
              />
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" onClick={() => setLocalSheetOpen(false)}>
                取消
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!newName.trim()}
                onClick={handleCreateLocal}
              >
                保存配置
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit Metadata Sheet */}
      {metaItem && (
        <div className="ac-sheet-backdrop" onClick={() => setMetaItem(null)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">编辑配置属性</div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>名称</div>
              <input
                className="input"
                value={metaName}
                onChange={(e) => setMetaName(e.target.value)}
              />
            </div>
            {metaItem.profile_type === "remote" && (
              <>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>订阅链接</div>
                  <textarea
                    className="textarea"
                    style={{ minHeight: 64, fontSize: 12 }}
                    value={metaUrl}
                    onChange={(e) => setMetaUrl(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>User-Agent</div>
                  <input
                    className="input"
                    placeholder="留空默认 mihomo/1.19.34"
                    value={metaUa}
                    onChange={(e) => setMetaUa(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>请求超时（秒）</div>
                  <input
                    type="number"
                    className="input"
                    value={metaTimeout}
                    onChange={(e) => setMetaTimeout(e.target.value)}
                  />
                </div>
                <div className="ac-switch-item">
                  <span style={{ fontSize: 13 }}>使用本地代理更新</span>
                  <button
                    type="button"
                    className={`toggle ${metaUseProxy ? "on" : ""}`}
                    onClick={() => setMetaUseProxy((v) => !v)}
                  />
                </div>
                <div className="ac-switch-item">
                  <span style={{ fontSize: 13 }}>允许无效证书（拉取站点）</span>
                  <button
                    type="button"
                    className={`toggle ${metaInsecure ? "on" : ""}`}
                    onClick={() => setMetaInsecure((v) => !v)}
                  />
                </div>
              </>
            )}
            <div className="ac-switch-item">
              <span style={{ fontSize: 13 }}>允许节点 skip-cert-verify</span>
              <button
                type="button"
                className={`toggle ${metaInsecureNodes ? "on" : ""}`}
                onClick={() => setMetaInsecureNodes((v) => !v)}
              />
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" onClick={() => setMetaItem(null)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" onClick={handleSaveMeta}>
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit YAML Sheet */}
      {editingId && (
        <div className="ac-sheet-backdrop" onClick={() => setEditingId(null)}>
          <div className="ac-sheet-panel" onClick={(e) => e.stopPropagation()}>
            <div className="ac-sheet-handle" />
            <div className="ac-sheet-title">{t.profiles.editTitle}</div>
            <textarea
              className="textarea"
              style={{ minHeight: 300, fontFamily: "monospace", fontSize: 12 }}
              value={editingText}
              onChange={(e) => setEditingText(e.target.value)}
            />
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button type="button" className="btn" onClick={() => setEditingId(null)}>
                取消
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={savingEdit}
                onClick={handleSaveEdit}
              >
                {savingEdit ? "保存中..." : t.profiles.saveAndApply}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* QX Rules Import Modal */}
      {qxModalProfileId !== undefined && (
        <QxImportModal
          t={t}
          profileId={qxModalProfileId}
          onClose={() => setQxModalProfileId(undefined)}
          onSuccess={onRefreshState}
          notify={notify}
        />
      )}
    </>
  );
};
