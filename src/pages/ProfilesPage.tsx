import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  Check,
  Copy,
  Download,
  Edit3,
  Eye,
  EyeOff,
  FileUp,
  ImagePlus,
  Plus,
  QrCode,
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
import { decodeQrFromBlob, looksLikeRemoteSubOrDeepLink } from "../utils/qrDecode";
import type { ProfileItem } from "../types/weige";
import type { translations } from "../i18n/translations";

interface ProfilesPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  profiles: ProfileItem[];
  currentProfileId: string | null;
  mergedProfileIds: string[];
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}

const UA_PRESETS: Array<{ label: string; value: string }> = [
  {
    label: "自动识别（优先 Clash/Mihomo，自动兼容 QX / Loon / Surge / 小火箭 / v2rayNG / Surfboard）",
    value: "",
  },
  {
    label: "Clash / Mihomo（Verge / Party / Sparkle / FlClash / Clash Mi）",
    value: "WeigeVerge/2026121801 mihomo/1.19.35",
  },
  {
    label: "ClashMetaForAndroid (CMFA)",
    value: "ClashMetaForAndroid/2.11.5",
  },
  {
    label: "Quantumult X (QX / 圈X)",
    value: "Quantumult%20X/1.4.2 (iPhone15,2; iOS 17.4)",
  },
  {
    label: "Loon",
    value: "Loon/3.2.4 (iPhone; iOS 17.4)",
  },
  {
    label: "Surge",
    value: "Surge/5.0.0",
  },
  {
    label: "Shadowrocket（小火箭）",
    value: "Shadowrocket/2192 CFNetwork/1494.0.7 Darwin/23.4.0",
  },
  {
    label: "v2rayNG / SSR",
    value: "v2rayNG/1.8.23",
  },
  {
    label: "Surfboard (.conf)",
    value: "Surfboard/2.26.0",
  },
];

function stripFileExt(filename: string): string {
  return filename.replace(/\.(yaml|yml|conf|txt|ini|png|jpe?g|webp|bmp|gif)$/i, "").trim();
}

function isImageFile(file: File): boolean {
  if (file.type && file.type.startsWith("image/")) return true;
  return /\.(png|jpe?g|webp|bmp|gif|avif)$/i.test(file.name);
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

export const ProfilesPage: React.FC<ProfilesPageProps> = ({
  t,
  profiles,
  currentProfileId,
  mergedProfileIds,
  onRefreshState,
  notify,
}) => {
  const [url, setUrl] = useState("");
  const [name, setName] = useState("");
  const [showImportOpts, setShowImportOpts] = useState(false);
  const [importUa, setImportUa] = useState("");
  const [importUseProxy, setImportUseProxy] = useState(false);
  const [importAllowInvalidCert, setImportAllowInvalidCert] = useState(false);
  const [importAllowInsecureNodes, setImportAllowInsecureNodes] = useState(false);
  const [importAllowLocalUrl, setImportAllowLocalUrl] = useState(false);
  const [localAllowInsecureNodes, setLocalAllowInsecureNodes] = useState(false);
  const [certErrorMsg, setCertErrorMsg] = useState<string | null>(null);
  const [localConfirmMsg, setLocalConfirmMsg] = useState<string | null>(null);
  const certRetryTargetRef = useRef<{ raw: string; name?: string } | null>(null);
  const [importing, setImporting] = useState(false);
  const [scanningQr, setScanningQr] = useState(false);
  const [dragActive, setDragActive] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const modalFileInputRef = useRef<HTMLInputElement | null>(null);

  const [editingId, setEditingId] = useState<string | null>(null);
  const [editingText, setEditingText] = useState("");
  const [savingEdit, setSavingEdit] = useState(false);
  const [expandedUrls, setExpandedUrls] = useState<Record<string, boolean>>({});
  const [newModal, setNewModal] = useState(false);
  const [newName, setNewName] = useState("");
  const [newYaml, setNewYaml] = useState(SAMPLE_YAML);
  const [creatingLocal, setCreatingLocal] = useState(false);
  const [qxModalProfileId, setQxModalProfileId] = useState<string | null | undefined>(undefined);

  // Meta editor modal
  const [metaItem, setMetaItem] = useState<ProfileItem | null>(null);
  const [metaName, setMetaName] = useState("");
  const [metaUrl, setMetaUrl] = useState("");
  const [metaUa, setMetaUa] = useState("");
  const [metaTimeout, setMetaTimeout] = useState("20");
  const [metaUseProxy, setMetaUseProxy] = useState(false);
  const [metaInsecureCert, setMetaInsecureCert] = useState(false);
  const [metaInsecureNodes, setMetaInsecureNodes] = useState(false);
  const [metaUpdateInterval, setMetaUpdateInterval] = useState("0");

  const runImportRaw = useCallback(
    async (
      rawInput: string,
      customName?: string,
      overrideOpts?: {
        allowInvalidCert?: boolean;
        allowInsecureNodes?: boolean;
        allowLocalUrl?: boolean;
        useProxy?: boolean;
      }
    ) => {
      const cleaned = rawInput.trim();
      if (!cleaned) return;
      await importProfileUrl(cleaned, (customName ?? name).trim() || undefined, {
        userAgent: importUa.trim() || null,
        useProxy: overrideOpts?.useProxy ?? importUseProxy,
        allowInvalidCert: overrideOpts?.allowInvalidCert ?? importAllowInvalidCert,
        allowInsecureNodes: overrideOpts?.allowInsecureNodes ?? importAllowInsecureNodes,
        allowLocalUrl: overrideOpts?.allowLocalUrl ?? importAllowLocalUrl,
      });
    },
    [name, importUa, importUseProxy, importAllowInvalidCert, importAllowInsecureNodes, importAllowLocalUrl]
  );

  const handleImportUrl = async (forceInsecure = false, forceLocal = false) => {
    const retryTarget = forceInsecure || forceLocal ? certRetryTargetRef.current : null;
    const rawTarget = (retryTarget?.raw ?? url).trim();
    if (!rawTarget || importing) return;
    setImporting(true);
    setCertErrorMsg(null);
    setLocalConfirmMsg(null);
    if (!forceInsecure && !forceLocal) {
      certRetryTargetRef.current = null;
    }
    try {
      await runImportRaw(
        rawTarget,
        retryTarget?.name,
        forceInsecure || forceLocal
          ? {
              allowInvalidCert: forceInsecure ? true : undefined,
              allowLocalUrl: forceLocal ? true : undefined,
            }
          : undefined
      );
      if (!retryTarget || retryTarget.raw === url.trim()) {
        setUrl("");
        setName("");
      }
      setCertErrorMsg(null);
      setLocalConfirmMsg(null);
      certRetryTargetRef.current = null;
      await onRefreshState();
      notify("导入成功");
    } catch (e) {
      const msg = String(e);
      if (msg.includes("CERT_ERROR:")) {
        const clean = msg.replace(/^.*CERT_ERROR:/, "").trim();
        certRetryTargetRef.current = {
          raw: rawTarget,
          name: retryTarget?.name ?? (name.trim() || undefined),
        };
        setShowImportOpts(true);
        setCertErrorMsg(clean);
        notify(clean);
      } else if (msg.includes("ALLOW_LOCAL_CONFIRM:")) {
        const clean = msg.replace(/^.*ALLOW_LOCAL_CONFIRM:/, "").trim();
        certRetryTargetRef.current = {
          raw: rawTarget,
          name: retryTarget?.name ?? (name.trim() || undefined),
        };
        setShowImportOpts(true);
        setLocalConfirmMsg(clean);
        notify(clean);
      } else {
        notify(msg);
      }
    } finally {
      setImporting(false);
    }
  };

  const handleFilesImport = useCallback(
    async (fileList: FileList | File[]) => {
      const files = Array.from(fileList).filter(Boolean);
      if (files.length === 0 || importing || scanningQr) return;

      setScanningQr(true);
      setImporting(true);
      try {
        const imageFiles = files.filter(isImageFile);
        const textFiles = files.filter((f) => !isImageFile(f));

        const decodedRemoteUrls: Array<{ raw: string; fallbackName?: string }> = [];
        const decodedInlineLines: string[] = [];
        const seenPayload = new Set<string>();
        let failedImages = 0;

        for (const img of imageFiles) {
          try {
            const qrText = await decodeQrFromBlob(img);
            if (!qrText) {
              failedImages += 1;
              continue;
            }
            const trimmed = qrText.trim();
            if (!trimmed || seenPayload.has(trimmed)) continue;
            seenPayload.add(trimmed);
            if (looksLikeRemoteSubOrDeepLink(trimmed)) {
              decodedRemoteUrls.push({
                raw: trimmed,
                fallbackName: stripFileExt(img.name) || undefined,
              });
            } else {
              decodedInlineLines.push(trimmed);
            }
          } catch {
            failedImages += 1;
          }
        }

        let importedCount = 0;
        const errors: string[] = [];

        // 1. Import decoded QR subscription URLs / deep links
        for (const item of decodedRemoteUrls) {
          const preferredName =
            decodedRemoteUrls.length === 1 ? name.trim() || undefined : undefined;
          try {
            await runImportRaw(item.raw, preferredName);
            importedCount += 1;
          } catch (e) {
            // Put single failed decoded URL into the input bar so user can adjust proxy/UA and retry
            if (decodedRemoteUrls.length === 1) {
              setUrl(item.raw);
              certRetryTargetRef.current = { raw: item.raw, name: preferredName };
            }
            errors.push(String(e));
          }
        }

        // 2. Import decoded QR direct node links (SSR / SS / VMess / VLESS / Trojan / Hy2 / Shadowrocket etc.)
        if (decodedInlineLines.length > 0) {
          const combined = decodedInlineLines.join("\n");
          const fallbackName =
            name.trim() ||
            (imageFiles.length === 1 ? stripFileExt(imageFiles[0].name) : "") ||
            (decodedInlineLines.length > 1
              ? `扫码导入 (${decodedInlineLines.length} 个节点)`
              : undefined);
          try {
            await runImportRaw(combined, fallbackName);
            importedCount += 1;
          } catch (e) {
            setUrl(combined);
            certRetryTargetRef.current = { raw: combined, name: fallbackName };
            errors.push(String(e));
          }
        }

        // 3. Import local config files (.yaml / .yml / .conf / .txt)
        for (const tf of textFiles) {
          try {
            const content = (await tf.text()).trim();
            if (!content) {
              errors.push(`${tf.name}: 文件内容为空`);
              continue;
            }
            const fileBase = stripFileExt(tf.name) || "导入配置";
            const chosenName = textFiles.length === 1 && name.trim() ? name.trim() : fileBase;
            if (looksLikeRemoteSubOrDeepLink(content)) {
              try {
                await runImportRaw(content, chosenName);
              } catch (e) {
                certRetryTargetRef.current = { raw: content, name: chosenName };
                setUrl(content);
                throw e;
              }
            } else {
              await importProfileLocal(chosenName, content, importAllowInsecureNodes);
            }
            importedCount += 1;
          } catch (e) {
            errors.push(`${tf.name}: ${String(e)}`);
          }
        }

        if (importedCount > 0) {
          setName("");
          if (errors.length === 0) {
            setUrl("");
          }
          await onRefreshState();
        }

        if (importedCount > 0 && errors.length === 0 && failedImages === 0) {
          notify(
            imageFiles.length > 0
              ? `二维码识别并导入成功（共 ${importedCount} 份配置）`
              : `配置文件导入成功（共 ${importedCount} 份）`
          );
        } else if (importedCount > 0) {
          const warnParts: string[] = [];
          if (failedImages > 0) warnParts.push(`${failedImages} 张图片未检测到二维码`);
          if (errors.length > 0) warnParts.push(errors[0]);
          notify(`已成功导入 ${importedCount} 份；部分失败：${warnParts.join("；")}`);
        } else if (errors.length > 0) {
          const firstErr = errors[0];
          if (firstErr.includes("CERT_ERROR:")) {
            const clean = firstErr.replace(/^.*CERT_ERROR:/, "").trim();
            setShowImportOpts(true);
            setCertErrorMsg(clean);
            notify(clean);
          } else if (firstErr.includes("ALLOW_LOCAL_CONFIRM:")) {
            const clean = firstErr.replace(/^.*ALLOW_LOCAL_CONFIRM:/, "").trim();
            setShowImportOpts(true);
            setLocalConfirmMsg(clean);
            notify(clean);
          } else {
            notify(firstErr);
          }
        } else if (failedImages > 0) {
          notify("未在图片中识别到有效二维码，请尽量保留清晰完整的二维码区域后重试");
        }
      } finally {
        setScanningQr(false);
        setImporting(false);
      }
    },
    [importing, scanningQr, name, onRefreshState, notify, runImportRaw]
  );

  // Support Ctrl+V pasting a copied QR code image / screenshot anywhere on Profiles page
  useEffect(() => {
    const onPaste = (ev: ClipboardEvent) => {
      if (editingId || metaItem || qxModalProfileId !== undefined) return;
      const items = ev.clipboardData?.items;
      if (!items || items.length === 0) return;

      const pastedImages: File[] = [];
      for (let i = 0; i < items.length; i++) {
        const it = items[i];
        if (it.kind === "file" && it.type.startsWith("image/")) {
          const file = it.getAsFile();
          if (file) pastedImages.push(file);
        }
      }
      if (pastedImages.length === 0) return;

      ev.preventDefault();
      if (newModal) {
        // Inside "New / Paste" modal: decode QR directly into the textarea
        (async () => {
          const decoded: string[] = [];
          for (const img of pastedImages) {
            const text = await decodeQrFromBlob(img).catch(() => null);
            if (text) decoded.push(text);
          }
          if (decoded.length > 0) {
            setNewYaml(decoded.join("\n"));
            notify(`已识别粘贴的二维码（${decoded.length} 条），核对后点击「保存并应用」`);
          } else {
            notify("未在粘贴的截图中识别到二维码");
          }
        })();
        return;
      }

      handleFilesImport(pastedImages);
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, [editingId, metaItem, qxModalProfileId, newModal, handleFilesImport, notify]);

  const handleModalFilePick = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    const arr = Array.from(files);
    const decodedChunks: string[] = [];
    for (const f of arr) {
      if (isImageFile(f)) {
        const qr = await decodeQrFromBlob(f).catch(() => null);
        if (qr) decodedChunks.push(qr);
      } else {
        const txt = await f.text().catch(() => "");
        if (txt.trim()) decodedChunks.push(txt.trim());
      }
    }
    if (decodedChunks.length === 0) {
      notify("未能从所选图片或文件中读取有效内容");
      return;
    }
    if (!newName.trim() && arr.length === 1) {
      const base = stripFileExt(arr[0].name);
      if (base) setNewName(base);
    }
    setNewYaml(decodedChunks.join("\n"));
    notify("已加载到编辑框，点击「保存并应用」即可导入");
  };

  const handleCreateLocal = async () => {
    if (!newName.trim() || creatingLocal) return;
    setCreatingLocal(true);
    try {
      const cleaned = newYaml.trim();
      if (looksLikeRemoteSubOrDeepLink(cleaned)) {
        await runImportRaw(cleaned, newName.trim(), {
          allowInsecureNodes: localAllowInsecureNodes,
        });
        notify("已识别为远程订阅链接并导入成功");
      } else {
        await importProfileLocal(newName.trim(), newYaml, localAllowInsecureNodes);
        notify("本地配置已创建");
      }
      setNewModal(false);
      setNewName("");
      setNewYaml(SAMPLE_YAML);
      setLocalAllowInsecureNodes(false);
      await onRefreshState();
    } catch (e) {
      notify(String(e));
    } finally {
      setCreatingLocal(false);
    }
  };

  const handleOpenEdit = async (id: string) => {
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
    setMetaItem(item);
    setMetaName(item.name);
    setMetaUrl(item.url || "");
    setMetaUa(item.user_agent || "");
    setMetaTimeout(String(item.timeout_secs || 20));
    setMetaUseProxy(!!item.use_proxy);
    setMetaInsecureCert(!!item.allow_invalid_cert);
    setMetaInsecureNodes(!!item.allow_insecure_nodes);
    setMetaUpdateInterval(String(item.update_interval || 0));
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
        allowInvalidCert: metaInsecureCert,
        allowInsecureNodes: metaInsecureNodes,
        updateInterval: Number(metaUpdateInterval) || 0,
      });
      setMetaItem(null);
      await onRefreshState();
      notify("配置属性已保存");
    } catch (e) {
      notify(String(e));
    }
  };

  const nowSec = Math.floor(Date.now() / 1000);

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">{t.profiles.title}</h1>
        <div className="row-gap">
          <button
            className="btn"
            onClick={() => setQxModalProfileId(currentProfileId)}
          >
            <FileUp size={15} />
            {t.profiles.importQx}
          </button>
          <button className="btn btn-primary" onClick={() => setNewModal(true)}>
            <Plus size={15} />
            {t.profiles.newLocal}
          </button>
        </div>
      </div>

      {/* Import Bar */}
      <div
        className="card"
        style={{
          marginBottom: 16,
          border: dragActive ? "2px dashed var(--accent)" : undefined,
          background: dragActive ? "var(--accent-soft)" : undefined,
          transition: "border-color 0.15s ease, background 0.15s ease",
        }}
        onDragOver={(e) => {
          e.preventDefault();
          if (!dragActive) setDragActive(true);
        }}
        onDragLeave={(e) => {
          if (e.currentTarget.contains(e.relatedTarget as Node | null)) return;
          setDragActive(false);
        }}
        onDrop={(e) => {
          e.preventDefault();
          setDragActive(false);
          if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            handleFilesImport(e.dataTransfer.files);
          }
        }}
      >
        <input
          ref={fileInputRef}
          type="file"
          accept="image/*,.yaml,.yml,.conf,.txt"
          multiple
          style={{ display: "none" }}
          onChange={(e) => {
            if (e.target.files && e.target.files.length > 0) {
              handleFilesImport(e.target.files);
            }
            e.target.value = "";
          }}
        />
        <div className="row-gap" style={{ alignItems: "stretch" }}>
          <input
            className="input"
            style={{ flex: "2 1 220px", minWidth: 0 }}
            placeholder={t.profiles.urlPlaceholder}
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (certErrorMsg) {
                setCertErrorMsg(null);
                certRetryTargetRef.current = null;
              }
            }}
            onKeyDown={(e) => {
              if (e.key === "Enter" && url.trim() && !importing) {
                handleImportUrl();
              }
            }}
          />
          <input
            className="input"
            style={{ flex: "1 1 120px", minWidth: 0 }}
            placeholder={t.profiles.namePlaceholder}
            value={name}
            onChange={(e) => setName(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && url.trim() && !importing) {
                handleImportUrl();
              }
            }}
          />
          <button
            type="button"
            className="btn"
            disabled={importing || scanningQr}
            onClick={() => fileInputRef.current?.click()}
            title="选择二维码图片（支持多选）或本地 .yaml / .conf / .txt 配置文件"
          >
            <QrCode size={14} />
            {scanningQr ? "识别中..." : "图片/二维码"}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setShowImportOpts((v) => !v)}
            title="客户端格式 / 导入高级选项"
          >
            <SlidersHorizontal size={14} />
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={importing || !url.trim()}
            onClick={() => handleImportUrl(false)}
          >
            <Download size={14} />
            {importing && !scanningQr ? "导入中..." : t.profiles.importUrl}
          </button>
        </div>

        <div
          style={{
            marginTop: 8,
            fontSize: 11.5,
            color: dragActive ? "var(--accent)" : "var(--text-secondary)",
            lineHeight: 1.5,
          }}
        >
          {dragActive
            ? "松开鼠标即可离线识别二维码图片或导入 .yaml / .conf 配置文件"
            : "已支持 Clash Verge / Party / Sparkle / FlClash / Clash Mi / CMFA / Quantumult X (QX) / Loon / Surge / 小火箭 / SSR / v2rayNG / Surfboard；可直接 Ctrl+V 粘贴二维码截图或拖拽图片/配置文件到此处导入"}
        </div>

        {showImportOpts && (
          <div
            style={{
              marginTop: 10,
              paddingTop: 10,
              borderTop: "1px solid var(--border-color)",
              fontSize: 12,
              display: "flex",
              flexDirection: "column",
              gap: 8,
            }}
          >
            <div className="row-gap" style={{ alignItems: "center" }}>
              <select
                className="select"
                style={{ flex: "1 1 240px", minWidth: 0, fontSize: 12 }}
                value={
                  UA_PRESETS.some((p) => p.value === importUa)
                    ? importUa
                    : "__custom__"
                }
                onChange={(e) => {
                  if (e.target.value !== "__custom__") {
                    setImportUa(e.target.value);
                  }
                }}
                title="客户端 User-Agent 预设"
              >
                {UA_PRESETS.map((p) => (
                  <option key={p.label} value={p.value}>
                    {p.label}
                  </option>
                ))}
                {!UA_PRESETS.some((p) => p.value === importUa) && (
                  <option value="__custom__">自定义 User-Agent</option>
                )}
              </select>
              <input
                className="input"
                style={{ flex: "1 1 200px", minWidth: 0 }}
                placeholder="自定义 User-Agent（留空自动依次兼容 Clash/QX/Loon/Surge/小火箭/v2rayNG/Surfboard）"
                value={importUa}
                onChange={(e) => setImportUa(e.target.value)}
              />
            </div>
            <div className="row-gap">
              <label style={{ display: "flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={importUseProxy}
                  onChange={(e) => setImportUseProxy(e.target.checked)}
                />
                <span>使用本地代理拉取</span>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={importAllowInvalidCert}
                  onChange={(e) => setImportAllowInvalidCert(e.target.checked)}
                />
                <span>忽略订阅站点 HTTPS 证书错误</span>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={importAllowInsecureNodes}
                  onChange={(e) => setImportAllowInsecureNodes(e.target.checked)}
                />
                <span>允许节点 skip-cert-verify</span>
              </label>
              <label style={{ display: "flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={importAllowLocalUrl}
                  onChange={(e) => setImportAllowLocalUrl(e.target.checked)}
                />
                <span>允许本机/局域网地址</span>
              </label>
            </div>
            {localConfirmMsg && (
              <div
                style={{
                  marginTop: 4,
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "rgba(245, 158, 11, 0.14)",
                  border: "1px solid rgba(245, 158, 11, 0.45)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <span style={{ color: "var(--text-primary)", fontSize: 12, flex: "1 1 260px" }}>
                  ⚠️ {localConfirmMsg}
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={importing}
                  onClick={() => handleImportUrl(false, true)}
                >
                  确认信任该内网地址并重试
                </button>
              </div>
            )}
            {certErrorMsg && (
              <div
                style={{
                  marginTop: 4,
                  padding: "8px 10px",
                  borderRadius: 8,
                  background: "rgba(245, 158, 11, 0.14)",
                  border: "1px solid rgba(245, 158, 11, 0.45)",
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  flexWrap: "wrap",
                }}
              >
                <span style={{ color: "var(--text-primary)", fontSize: 12, flex: "1 1 260px" }}>
                  ⚠️ {certErrorMsg}
                </span>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  disabled={importing}
                  onClick={() => handleImportUrl(true)}
                >
                  信任并忽略证书立即重试
                </button>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Profile Cards */}
      <div className="grid-2">
        {profiles.map((p) => {
          const isMergedMode = mergedProfileIds.length >= 2;
          const isInMerge = isMergedMode && mergedProfileIds.includes(p.id);
          const isActive = !isMergedMode && p.id === currentProfileId;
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
              : "var(--accent)";

          return (
            <div
              key={p.id}
              className="card"
              style={{
                borderColor: isActive || isInMerge ? "var(--accent)" : undefined,
                background: isActive || isInMerge ? "var(--accent-soft)" : undefined,
              }}
            >
              <div className="row-between" style={{ marginBottom: 8 }}>
                <strong style={{ fontSize: 16, minWidth: 0, wordBreak: "break-word" }}>
                  {p.name}
                </strong>
                <div className="row-gap">
                  <span className="badge">
                    {p.profile_type === "remote" ? t.profiles.remote : t.profiles.local}
                  </span>
                  {isActive && (
                    <span className="badge badge-ok">{t.profiles.active}</span>
                  )}
                  {isInMerge && (
                    <span className="badge badge-accent">聚合中</span>
                  )}
                </div>
              </div>

              {extra && total > 0 ? (
                <div style={{ marginBottom: 10 }}>
                  <div
                    className="row-between"
                    style={{ fontSize: 12, color: "var(--text-secondary)", marginBottom: 4 }}
                  >
                    <span>
                      {t.profiles.remaining}: {formatBytes(remaining)} / {formatBytes(total)}
                    </span>
                    <span style={{ color: barColor, fontWeight: 600 }}>{pct}%</span>
                  </div>
                  <div
                    style={{
                      height: 6,
                      borderRadius: 999,
                      background: "var(--bg-input)",
                      overflow: "hidden",
                      marginBottom: 4,
                    }}
                  >
                    <div
                      style={{
                        height: "100%",
                        width: `${pct}%`,
                        background: barColor,
                      }}
                    />
                  </div>
                  {extra.expire > 0 && (
                    <div
                      style={{
                        fontSize: 11,
                        color: isExpired
                          ? "var(--danger)"
                          : isExpiringSoon
                          ? "var(--warning)"
                          : "var(--text-secondary)",
                      }}
                    >
                      {isExpired
                        ? t.profiles.expired
                        : `${t.profiles.expiresAt}: ${new Date(extra.expire * 1000).toLocaleDateString()}`}
                    </div>
                  )}
                </div>
              ) : (
                p.profile_type === "remote" && (
                  <div style={{ fontSize: 11, color: "var(--text-secondary)", marginBottom: 6 }}>
                    {t.profiles.unknownQuota}
                  </div>
                )
              )}

              <div
                style={{
                  fontSize: 12,
                  color: "var(--text-secondary)",
                  marginBottom: 12,
                }}
              >
                {p.url ? (
                  <div style={{ marginBottom: 4 }}>
                    <div
                      className="row-between"
                      style={{ gap: 6, flexWrap: "nowrap", alignItems: "center" }}
                    >
                      <span
                        style={{
                          minWidth: 0,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: expandedUrls[p.id] ? "normal" : "nowrap",
                          wordBreak: expandedUrls[p.id] ? "break-all" : undefined,
                        }}
                        title={p.url}
                      >
                        {expandedUrls[p.id]
                          ? p.url
                          : (() => {
                              try {
                                const u = new URL(p.url);
                                return `${u.origin}${p.url.length > u.origin.length + 12 ? "/…（长订阅链接已隐藏）" : u.pathname}`;
                              } catch {
                                return p.url.length > 42
                                  ? `${p.url.slice(0, 40)}…（已隐藏）`
                                  : p.url;
                              }
                            })()}
                      </span>
                      <div className="row-gap" style={{ flexShrink: 0, gap: 4 }}>
                        {p.url.length > 48 && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ padding: "2px 6px", fontSize: 11 }}
                            onClick={() =>
                              setExpandedUrls((prev) => ({
                                ...prev,
                                [p.id]: !prev[p.id],
                              }))
                            }
                            title={expandedUrls[p.id] ? "隐藏链接" : "展开完整链接"}
                          >
                            {expandedUrls[p.id] ? <EyeOff size={12} /> : <Eye size={12} />}
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-sm"
                          style={{ padding: "2px 6px", fontSize: 11 }}
                          onClick={() => {
                            navigator.clipboard?.writeText(p.url || "");
                            notify("已复制订阅链接");
                          }}
                          title="复制订阅链接"
                        >
                          <Copy size={12} />
                        </button>
                      </div>
                    </div>
                  </div>
                ) : (
                  <div style={{ marginBottom: 4 }}>{p.file}</div>
                )}
                <div>
                  {t.profiles.updatedAt}: {new Date(p.updated * 1000).toLocaleString()}
                  {p.profile_type === "remote" && p.update_interval && p.update_interval > 0 && (
                    <span className="badge badge-accent" style={{ marginLeft: 8 }}>
                      自动更新 {Math.round(p.update_interval / 3600)}h
                    </span>
                  )}
                </div>
              </div>
              <div className="row-gap">
                {!isActive && (
                  <button
                    className="btn btn-sm btn-primary"
                    onClick={async () => {
                      try {
                        await selectProfile(p.id);
                        await onRefreshState();
                      } catch (e) {
                        notify(String(e));
                      }
                    }}
                  >
                    <Check size={13} />
                    {t.profiles.activate}
                  </button>
                )}
                {p.profile_type === "remote" && (
                  <button
                    className="btn btn-sm"
                    onClick={async () => {
                      try {
                        await updateProfile(p.id);
                        await onRefreshState();
                        notify("订阅已更新");
                      } catch (e) {
                        notify(String(e));
                      }
                    }}
                  >
                    <RefreshCw size={13} />
                    {t.profiles.update}
                  </button>
                )}
                <button
                  className="btn btn-sm"
                  onClick={() => handleOpenMeta(p)}
                >
                  <SlidersHorizontal size={13} />
                  属性
                </button>
                <button
                  className="btn btn-sm"
                  onClick={() => handleOpenEdit(p.id)}
                >
                  <Edit3 size={13} />
                  {t.profiles.edit}
                </button>
                <button
                  className="btn btn-sm"
                  onClick={() => setQxModalProfileId(p.id)}
                >
                  <FileUp size={13} />
                  QX
                </button>
                {profiles.length > 1 && (
                  <button
                    className="btn btn-sm btn-danger"
                    onClick={async () => {
                      try {
                        await deleteProfile(p.id);
                        await onRefreshState();
                      } catch (e) {
                        notify(String(e));
                      }
                    }}
                  >
                    <Trash2 size={13} />
                    {t.profiles.delete}
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {/* Edit Profile Metadata Modal */}
      {metaItem && (
        <div className="modal-backdrop" onClick={() => setMetaItem(null)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 500 }}>
            <div className="row-between">
              <strong>编辑订阅属性</strong>
              <button className="btn btn-sm" onClick={() => setMetaItem(null)}>
                {t.profiles.cancel}
              </button>
            </div>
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
                    style={{ minHeight: 68, fontSize: 12 }}
                    value={metaUrl}
                    onChange={(e) => setMetaUrl(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>
                    用户代理 (User-Agent，留空自动兼容 Clash / QX / Loon / Surge / 小火箭 / v2rayNG / Surfboard)
                  </div>
                  <select
                    className="select"
                    style={{ marginBottom: 6, fontSize: 12 }}
                    value={
                      UA_PRESETS.some((p) => p.value === metaUa)
                        ? metaUa
                        : "__custom__"
                    }
                    onChange={(e) => {
                      if (e.target.value !== "__custom__") {
                        setMetaUa(e.target.value);
                      }
                    }}
                  >
                    {UA_PRESETS.map((p) => (
                      <option key={p.label} value={p.value}>
                        {p.label}
                      </option>
                    ))}
                    {!UA_PRESETS.some((p) => p.value === metaUa) && (
                      <option value="__custom__">自定义 User-Agent</option>
                    )}
                  </select>
                  <input
                    className="input"
                    placeholder="例如 mihomo/1.19.34、Shadowrocket/2192 或自定义标识"
                    value={metaUa}
                    onChange={(e) => setMetaUa(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>HTTP 请求超时 (秒)</div>
                  <input
                    type="number"
                    className="input"
                    value={metaTimeout}
                    onChange={(e) => setMetaTimeout(e.target.value)}
                  />
                </div>
                <div>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>定时自动更新间隔</div>
                  <select
                    className="select"
                    value={metaUpdateInterval}
                    onChange={(e) => setMetaUpdateInterval(e.target.value)}
                  >
                    <option value="0">关闭（仅手动更新）</option>
                    <option value="21600">每 6 小时自动更新</option>
                    <option value="43200">每 12 小时自动更新</option>
                    <option value="86400">每 24 小时自动更新（推荐）</option>
                    <option value="259200">每 72 小时自动更新</option>
                  </select>
                </div>
                <div className="switch-row">
                  <span className="switch-label" style={{ fontSize: 13 }}>
                    使用当前本地代理更新
                  </span>
                  <button
                    className={`toggle ${metaUseProxy ? "on" : ""}`}
                    onClick={() => setMetaUseProxy((v) => !v)}
                  />
                </div>
                <div className="switch-row">
                  <span className="switch-label" style={{ fontSize: 13 }}>
                    拉取订阅时忽略服务器 TLS 证书错误
                  </span>
                  <button
                    className={`toggle ${metaInsecureCert ? "on" : ""}`}
                    onClick={() => setMetaInsecureCert((v) => !v)}
                  />
                </div>
              </>
            )}
            <div className="switch-row">
              <div>
                <div className="switch-label" style={{ fontSize: 13 }}>
                  保留节点 skip-cert-verify（自签/伪装 SNI 节点需开启）
                </div>
                <div className="switch-desc">
                  开启保存后，请对该订阅点击一次「更新」重新拉取以恢复此前被过滤的标记
                </div>
              </div>
              <button
                className={`toggle ${metaInsecureNodes ? "on" : ""}`}
                onClick={() => setMetaInsecureNodes((v) => !v)}
              />
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setMetaItem(null)}>
                {t.profiles.cancel}
              </button>
              <button className="btn btn-primary" onClick={handleSaveMeta}>
                保存
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Edit YAML Modal */}
      {editingId && (
        <div className="modal-backdrop" onClick={() => setEditingId(null)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="row-between">
              <strong>{t.profiles.editTitle}</strong>
              <button className="btn btn-sm" onClick={() => setEditingId(null)}>
                {t.profiles.cancel}
              </button>
            </div>
            <textarea
              className="textarea"
              style={{
                minHeight: 360,
                fontFamily: "Consolas, monospace",
                fontSize: 12,
                resize: "vertical",
              }}
              value={editingText}
              onChange={(e) => setEditingText(e.target.value)}
            />
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setEditingId(null)}>
                {t.profiles.cancel}
              </button>
              <button className="btn btn-primary" disabled={savingEdit} onClick={handleSaveEdit}>
                {savingEdit ? "保存中..." : t.profiles.saveAndApply}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* New Local Profile Modal */}
      {newModal && (
        <div className="modal-backdrop" onClick={() => setNewModal(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="row-between">
              <strong>{t.profiles.newLocal}</strong>
              <div className="row-gap">
                <input
                  ref={modalFileInputRef}
                  type="file"
                  accept="image/*,.yaml,.yml,.conf,.txt"
                  multiple
                  style={{ display: "none" }}
                  onChange={(e) => {
                    handleModalFilePick(e.target.files);
                    e.target.value = "";
                  }}
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => modalFileInputRef.current?.click()}
                >
                  <ImagePlus size={13} />
                  读取二维码/文件
                </button>
                <button className="btn btn-sm" onClick={() => setNewModal(false)}>
                  {t.profiles.cancel}
                </button>
              </div>
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              {t.profiles.pasteHint}（也可直接 Ctrl+V 粘贴二维码截图）
            </div>
            <input
              className="input"
              placeholder={t.profiles.newProfileName}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
            />
            <textarea
              className="textarea"
              style={{
                minHeight: 280,
                fontFamily: "Consolas, monospace",
                fontSize: 12,
                resize: "vertical",
              }}
              value={newYaml}
              onChange={(e) => setNewYaml(e.target.value)}
            />
            <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, cursor: "pointer" }}>
              <input
                type="checkbox"
                checked={localAllowInsecureNodes}
                onChange={(e) => setLocalAllowInsecureNodes(e.target.checked)}
              />
              <span>保留节点 skip-cert-verify（仅信任自签节点时勾选）</span>
            </label>
            <div className="row-gap" style={{ justifyContent: "flex-end" }}>
              <button className="btn" onClick={() => setNewModal(false)}>
                {t.profiles.cancel}
              </button>
              <button
                className="btn btn-primary"
                disabled={!newName.trim() || creatingLocal}
                onClick={handleCreateLocal}
              >
                {creatingLocal ? "创建中..." : t.profiles.saveAndApply}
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
    </div>
  );
};
