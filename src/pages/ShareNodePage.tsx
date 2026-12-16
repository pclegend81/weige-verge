import React, { useEffect, useRef, useState } from "react";
import { Copy, Globe, RefreshCw, Save, Share2 } from "lucide-react";
import { getShareNodeInfo, regenerateShareNodePassword } from "../services/tauri";
import type { AppConfig, RuntimeStatus, ShareNodeConfig, ShareNodeInfo } from "../types/weige";

const DEFAULT_SHARE_NODE: ShareNodeConfig = {
  enabled: false,
  port: 17899,
  password: "",
  public_host: "",
  direct_only: true,
  node_name: "CN 家里国内节点",
  ts_enabled: false,
  ts_auth_key: "",
  ts_hostname: "weige-home",
  ts_control_url: "",
};

interface ShareNodePageProps {
  config: AppConfig;
  status: RuntimeStatus;
  isActive: boolean;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  notify: (msg: string) => void;
}

export const ShareNodePage: React.FC<ShareNodePageProps> = ({
  config,
  status,
  isActive,
  onSaveConfig,
  notify,
}) => {
  const [draftShare, setDraftShare] = useState<ShareNodeConfig>({
    ...DEFAULT_SHARE_NODE,
    ...(config.share_node || {}),
  });
  const [shareInfo, setShareInfo] = useState<ShareNodeInfo | null>(null);
  const [saving, setSaving] = useState(false);
  const dirtyRef = useRef(false);
  const lastSigRef = useRef(JSON.stringify(config.share_node || null));

  useEffect(() => {
    const sig = JSON.stringify(config.share_node || null);
    if (sig !== lastSigRef.current) {
      lastSigRef.current = sig;
      if (!dirtyRef.current) {
        setDraftShare({
          ...DEFAULT_SHARE_NODE,
          ...(config.share_node || {}),
        });
      }
    }
  }, [config.share_node]);

  useEffect(() => {
    if (!isActive || status.platform === "android") return;
    getShareNodeInfo()
      .then(setShareInfo)
      .catch(() => {});
  }, [isActive, status.platform, config.share_node, status.core_running]);

  // Tailscale 连接中时每 2.5 秒自动刷新一次状态直到拿到 100.x IP 或授权链接
  const tsPollingNeeded =
    isActive &&
    status.platform !== "android" &&
    !!config.share_node?.enabled &&
    !!config.share_node?.ts_enabled &&
    status.core_running &&
    !shareInfo?.ts_ready &&
    !shareInfo?.ts_error;
  useEffect(() => {
    if (!tsPollingNeeded) return;
    const timer = window.setInterval(() => {
      getShareNodeInfo()
        .then(setShareInfo)
        .catch(() => {});
    }, 2500);
    return () => window.clearInterval(timer);
  }, [tsPollingNeeded]);

  const updateShareDraft = (next: ShareNodeConfig) => {
    dirtyRef.current = true;
    setDraftShare(next);
  };

  const shareCfg: ShareNodeConfig = {
    ...DEFAULT_SHARE_NODE,
    ...draftShare,
    password:
      draftShare.password ||
      shareInfo?.effective_password ||
      DEFAULT_SHARE_NODE.password,
  };

  const applyShareNodeImmediate = async (nextShare: ShareNodeConfig, toastMsg?: string) => {
    setSaving(true);
    try {
      const nextCfg: AppConfig = { ...config, share_node: nextShare };
      setDraftShare(nextShare);
      dirtyRef.current = false;
      await onSaveConfig(nextCfg);
      const info = await getShareNodeInfo().catch(() => null);
      if (info) setShareInfo(info);
      if (toastMsg) notify(toastMsg);
    } catch (e) {
      dirtyRef.current = true;
      notify(String(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div>
      <div className="page-header" style={{ flexWrap: "wrap", gap: 10 }}>
        <div>
          <h1 className="page-title" style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <Share2 size={20} />
            共享国内出口
          </h1>
          <div style={{ fontSize: 12, color: "var(--text-secondary)", marginTop: 2 }}>
            将本机共享为加密国内出口节点（A 机 → B 机 / 跨网中转 &amp; 向日葵专线）
          </div>
        </div>
        <div className="row-gap">
          <span
            className={`badge ${
              shareInfo?.active ? "badge-green" : shareCfg.enabled ? "badge-blue" : ""
            }`}
          >
            {shareInfo?.active
              ? "监听中"
              : shareCfg.enabled
              ? "已开启（等待内核运行）"
              : "未开启"}
          </span>
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving}
            onClick={() => applyShareNodeImmediate(shareCfg, "共享出口设置已保存并生效")}
          >
            <Save size={14} />
            应用共享参数并刷新链接
          </button>
        </div>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        {/* Shadowsocks Inbound Share Config */}
        <div className="card">
          <div className="card-title row-gap">
            <Share2 size={16} />
            加密 Shadowsocks 共享入口（AES-256-GCM + UDP）
          </div>

          <div className="switch-row">
            <div>
              <div className="switch-label">开启加密 Shadowsocks 共享入口（AES-256-GCM + UDP）</div>
              <div className="switch-desc">
                在本机开放带密码加密的入站端口并自动配置 Windows 防火墙；B 机导入生成的{" "}
                <code>ss://</code> 链接后，「Weige 向日葵专线」会自动优先选用它，支持跨网穿透与手机端。
              </div>
            </div>
            <button
              className={`toggle ${shareCfg.enabled ? "on" : ""}`}
              disabled={saving}
              onClick={() =>
                applyShareNodeImmediate(
                  { ...shareCfg, enabled: !shareCfg.enabled },
                  !shareCfg.enabled
                    ? "已开启加密国内出口共享并重载内核"
                    : "已关闭加密国内出口共享"
                )
              }
            />
          </div>

          <div className="switch-row">
            <div>
              <div className="switch-label">共享流量仅走本机直连宽带（防套娃海外节点）</div>
              <div className="switch-desc">
                开启后，从 B 机连入的流量直接从本机国内网络出去（不影响本机自己正常挂海外 AI 节点）；关闭则复用本机分流规则
              </div>
            </div>
            <button
              className={`toggle ${shareCfg.direct_only ? "on" : ""}`}
              disabled={saving}
              onClick={() =>
                applyShareNodeImmediate(
                  { ...shareCfg, direct_only: !shareCfg.direct_only },
                  !shareCfg.direct_only
                    ? "已开启共享流量仅走家宽直连并重载内核"
                    : "已切换为复用本机分流规则并重载内核"
                )
              }
            />
          </div>

          <div className="grid-2" style={{ marginTop: 10 }}>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>监听端口（TCP + UDP）</div>
              <input
                type="number"
                className="input"
                value={shareCfg.port}
                onChange={(e) =>
                  updateShareDraft({
                    ...shareCfg,
                    port: Math.max(1, Math.min(65535, Number(e.target.value) || 17899)),
                  })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>节点显示名称（带 CN 可优先用于向日葵）</div>
              <input
                className="input"
                value={shareCfg.node_name}
                onChange={(e) =>
                  updateShareDraft({ ...shareCfg, node_name: e.target.value })
                }
              />
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>连接密钥（AES-256-GCM 密码）</div>
              <div className="row-gap">
                <input
                  className="input"
                  value={shareCfg.password}
                  onChange={(e) =>
                    updateShareDraft({ ...shareCfg, password: e.target.value })
                  }
                />
                <button
                  type="button"
                  className="btn btn-sm"
                  title="重新生成高熵随机密码"
                  onClick={async () => {
                    try {
                      const res = await regenerateShareNodePassword();
                      setDraftShare({
                        ...DEFAULT_SHARE_NODE,
                        ...(res.config.share_node || {}),
                      });
                      dirtyRef.current = false;
                      const info = await getShareNodeInfo().catch(() => null);
                      if (info) setShareInfo(info);
                      notify("已重新生成共享节点密钥");
                    } catch (e) {
                      notify(String(e));
                    }
                  }}
                >
                  <RefreshCw size={13} />
                </button>
              </div>
            </div>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>
                公网 / 穿透 / DDNS 地址（可选，如 <code>home.example.com:27899</code>）
              </div>
              <input
                className="input"
                placeholder="留空则按下面检测到的内网 / Tailscale IP 生成链接"
                value={shareCfg.public_host}
                onChange={(e) =>
                  updateShareDraft({ ...shareCfg, public_host: e.target.value })
                }
              />
            </div>
          </div>

          <div className="row-between" style={{ marginTop: 10, flexWrap: "wrap", gap: 8 }}>
            <span style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              同局域网直接复制下方内网链接；跨互联网无公网 IP 时，可打开下方内置 Tailscale 穿透（无需独立客户端，手机端也能单 VPN 直连）。
            </span>
            <button
              type="button"
              className="btn btn-sm btn-primary"
              disabled={saving}
              onClick={() => applyShareNodeImmediate(shareCfg, "共享出口设置已保存并生效")}
            >
              <Save size={13} />
              应用共享参数并刷新链接
            </button>
          </div>

          {shareInfo?.firewall_note && (
            <div
              style={{
                marginTop: 10,
                padding: "8px 10px",
                borderRadius: 8,
                fontSize: 12,
                background: "rgba(245, 158, 11, 0.12)",
                color: "var(--warning)",
              }}
            >
              {shareInfo.firewall_note}
            </div>
          )}
        </div>

        {/* Embedded Tailscale (tsnet) Zero-Client Mesh Tunnel */}
        <div className="card">
          <div className="card-title row-between" style={{ flexWrap: "wrap", gap: 8 }}>
            <span className="row-gap">
              <Globe size={16} />
              内置 Tailscale (tsnet) 无客户端跨网穿透
            </span>
            {shareCfg.enabled && shareCfg.ts_enabled && (
              <span
                className={`badge ${
                  shareInfo?.ts_ready
                    ? "badge-green"
                    : shareInfo?.ts_error
                    ? "badge-red"
                    : "badge-blue"
                }`}
              >
                {shareInfo?.ts_ready
                  ? `在线 ${shareInfo.ts_ipv4}`
                  : shareInfo?.ts_error
                  ? "上线异常"
                  : shareInfo?.ts_auth_url
                  ? "待扫码授权"
                  : "正在连接..."}
              </span>
            )}
          </div>

          <div className="switch-row" style={{ paddingTop: 0 }}>
            <div>
              <div className="switch-label">启用内置 Tailscale 穿透</div>
              <div className="switch-desc">
                纯 Go 用户态加密组网，无需安装外部 Tailscale/ZeroTier，Android 手机也不会与 Weige VPN 冲突。填一个 Tailscale 后台生成的 Reusable AuthKey（或留空后点网页授权）即可。
              </div>
            </div>
            <button
              className={`toggle ${shareCfg.ts_enabled ? "on" : ""}`}
              disabled={saving}
              onClick={() =>
                applyShareNodeImmediate(
                  {
                    ...shareCfg,
                    enabled: shareCfg.ts_enabled ? shareCfg.enabled : true,
                    ts_enabled: !shareCfg.ts_enabled,
                  },
                  !shareCfg.ts_enabled
                    ? "已启用内置 Tailscale 跨网穿透并启动核心"
                    : "已关闭内置 Tailscale 穿透"
                )
              }
            />
          </div>

          {shareCfg.ts_enabled && (
            <div className="grid-2" style={{ marginTop: 8 }}>
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>
                  Tailscale AuthKey（推荐填 Reusable Key，首次上线后持久化免 Key）
                </div>
                <input
                  type="password"
                  className="input"
                  placeholder="tskey-auth-...（留空则会弹出网页授权链接）"
                  value={shareCfg.ts_auth_key || ""}
                  onChange={(e) =>
                    updateShareDraft({ ...shareCfg, ts_auth_key: e.target.value })
                  }
                />
              </div>
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>本机 Tailscale 节点名</div>
                <input
                  className="input"
                  placeholder="weige-home"
                  value={shareCfg.ts_hostname || "weige-home"}
                  onChange={(e) =>
                    updateShareDraft({ ...shareCfg, ts_hostname: e.target.value })
                  }
                />
              </div>
              <div style={{ gridColumn: "1 / -1" }}>
                <div style={{ fontSize: 12, marginBottom: 4 }}>
                  自建 Control URL（仅 Headscale 私有服务器需要，官方 Tailscale 留空）
                </div>
                <input
                  className="input"
                  placeholder="留空使用官方 https://controlplane.tailscale.com"
                  value={shareCfg.ts_control_url || ""}
                  onChange={(e) =>
                    updateShareDraft({ ...shareCfg, ts_control_url: e.target.value })
                  }
                />
              </div>
            </div>
          )}

          {shareInfo?.ts_auth_url && (
            <div
              className="row-between"
              style={{
                marginTop: 8,
                padding: "8px 10px",
                borderRadius: 8,
                background: "rgba(59, 130, 246, 0.1)",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <span style={{ fontSize: 12 }}>
                未填写 AuthKey，请在浏览器打开此 Tailscale 登录链接授权本机上线：
              </span>
              <button
                type="button"
                className="btn btn-sm btn-primary"
                onClick={() => {
                  navigator.clipboard
                    .writeText(shareInfo.ts_auth_url || "")
                    .then(() => notify("已复制 Tailscale 登录链接，请在浏览器粘贴打开并登录"));
                }}
              >
                <Copy size={12} />
                复制授权登录链接
              </button>
            </div>
          )}

          {shareInfo?.ts_error && (
            <div
              style={{
                marginTop: 8,
                padding: "8px 10px",
                borderRadius: 8,
                fontSize: 12,
                background: "rgba(239, 68, 68, 0.1)",
                color: "var(--danger)",
              }}
            >
              Tailscale 连接异常：{shareInfo.ts_error}
            </div>
          )}

          {shareInfo?.ts_client_uri && (
            <div
              className="row-between"
              style={{
                marginTop: 8,
                padding: "8px 10px",
                borderRadius: 8,
                border: "1px solid var(--accent)",
                background: "rgba(59, 130, 246, 0.06)",
                gap: 8,
                flexWrap: "wrap",
              }}
            >
              <div style={{ minWidth: 0, flex: 1 }}>
                <div style={{ fontSize: 12, fontWeight: 600 }}>
                  跨网零客户端穿透一键链接（<code>weige-ts://...</code>）
                </div>
                <div style={{ fontSize: 11, color: "var(--text-secondary)" }}>
                  复制到外地电脑或安卓手机 Weige Verge「配置 → 链接导入」并开启多配置合并，向日葵专线即自动直通本机！
                </div>
              </div>
              <div className="row-gap">
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={() => {
                    navigator.clipboard
                      .writeText(shareInfo.ts_client_uri || "")
                      .then(() => notify("已复制 weige-ts:// 跨网穿透链接"));
                  }}
                >
                  <Copy size={12} />
                  复制 weige-ts 链接
                </button>
                {shareInfo.ts_client_yaml && (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      navigator.clipboard
                        .writeText(shareInfo.ts_client_yaml || "")
                        .then(() => notify("已复制 B 机纯 YAML 配置"));
                    }}
                  >
                    复制 YAML
                  </button>
                )}
              </div>
            </div>
          )}
        </div>

        {/* One-Click Copy Links */}
        {shareInfo && shareInfo.local_ips.length > 0 && (
          <div className="card">
            <div className="card-title">
              一键复制导入链接（复制到另一台电脑或手机「订阅 → URL/分享链接导入」并开启多配置合并）
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
              {shareInfo.local_ips.map((link) => (
                <div
                  key={`${link.label}-${link.host}-${link.port}`}
                  className="row-between"
                  style={{
                    padding: "6px 10px",
                    borderRadius: 8,
                    border: "1px solid var(--border)",
                    background: "var(--bg-soft)",
                    gap: 8,
                  }}
                >
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div style={{ fontSize: 12, fontWeight: 600 }}>
                      {link.label} · <code>{link.host}:{link.port}</code>
                    </div>
                    <div
                      style={{
                        fontSize: 11,
                        color: "var(--text-secondary)",
                        overflow: "hidden",
                        textOverflow: "ellipsis",
                        whiteSpace: "nowrap",
                      }}
                    >
                      {link.uri}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      navigator.clipboard
                        .writeText(link.uri)
                        .then(() => notify(`已复制「${link.label}」节点链接`))
                        .catch(() => notify("复制失败，请手动选中文本复制"));
                    }}
                  >
                    <Copy size={12} />
                    复制链接
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
