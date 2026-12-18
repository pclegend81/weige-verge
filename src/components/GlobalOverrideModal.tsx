import React, { useEffect, useState } from "react";
import { FileCode2, Save } from "lucide-react";
import { readGlobalMergeYaml, saveGlobalMergeYaml } from "../services/tauri";
import type { AppConfig, GlobalOverrideConfig } from "../types/weige";

interface GlobalOverrideModalProps {
  config: AppConfig;
  onSaveConfig: (next: AppConfig) => Promise<void>;
  onClose: () => void;
  notify: (msg: string) => void;
}

const SAMPLE_MERGE = `# 全局 Merge 覆写（对所有订阅和聚合生效，更新订阅也不会丢失）
# 支持：prepend-rules / append-rules / prepend-proxies / append-proxies / hosts / dns / sniffer / tun
# 示例：
# prepend-rules:
#   - DOMAIN-SUFFIX,example.com,DIRECT
# hosts:
#   "my.internal.host": "192.168.1.10"
`;

export const GlobalOverrideModal: React.FC<GlobalOverrideModalProps> = ({
  config,
  onSaveConfig,
  onClose,
  notify,
}) => {
  const initOv: GlobalOverrideConfig = config.global_override || {
    dns_override_enabled: false,
    enhanced_mode: "fake-ip",
    fake_ip_range: "198.18.0.1/16",
    custom_hosts: [],
    merge_yaml_enabled: false,
  };

  const [dnsOverrideEnabled, setDnsOverrideEnabled] = useState(initOv.dns_override_enabled);
  const [enhancedMode, setEnhancedMode] = useState<"fake-ip" | "redir-host">(
    initOv.enhanced_mode === "redir-host" ? "redir-host" : "fake-ip"
  );
  const [fakeIpRange, setFakeIpRange] = useState(initOv.fake_ip_range || "198.18.0.1/16");
  const [customHostsText, setCustomHostsText] = useState(
    (initOv.custom_hosts || []).join("\n")
  );
  const [mergeEnabled, setMergeEnabled] = useState(initOv.merge_yaml_enabled);
  const [mergeYaml, setMergeYaml] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    readGlobalMergeYaml()
      .then((txt) => setMergeYaml(txt || ""))
      .catch(() => setMergeYaml(""));
  }, []);

  const handleSave = async () => {
    setSaving(true);
    try {
      const hosts = customHostsText
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l.length > 0 && !l.startsWith("#"));

      await saveGlobalMergeYaml(mergeYaml);
      await onSaveConfig({
        ...config,
        global_override: {
          dns_override_enabled: dnsOverrideEnabled,
          enhanced_mode: enhancedMode,
          fake_ip_range: fakeIpRange.trim() || "198.18.0.1/16",
          custom_hosts: hosts,
          merge_yaml_enabled: mergeEnabled,
        },
      });
      notify("全局覆写与 DNS / Merge 已保存并应用");
      onClose();
    } catch (e) {
      notify(String(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div
        className="modal-panel"
        onClick={(e) => e.stopPropagation()}
        style={{ maxWidth: 680, maxHeight: "90vh", overflowY: "auto" }}
      >
        <div className="row-between">
          <strong className="row-gap">
            <FileCode2 size={16} />
            全局覆写（DNS / Hosts / Global Merge YAML）
          </strong>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
        </div>

        <div className="switch-row">
          <div>
            <div className="switch-label">强制覆盖内核 DNS 映射模式</div>
            <div className="switch-desc">
              手动指定 Fake-IP 或 Redir-Host 模式，不被各机场订阅里的设置来回顶掉
            </div>
          </div>
          <button
            type="button"
            className={`toggle ${dnsOverrideEnabled ? "on" : ""}`}
            onClick={() => setDnsOverrideEnabled((v) => !v)}
          />
        </div>

        {dnsOverrideEnabled && (
          <div className="grid-2" style={{ gap: 10 }}>
            <div>
              <div style={{ fontSize: 12, marginBottom: 4 }}>DNS 增强模式 (enhanced-mode)</div>
              <select
                className="select"
                value={enhancedMode}
                onChange={(e) =>
                  setEnhancedMode(e.target.value === "redir-host" ? "redir-host" : "fake-ip")
                }
              >
                <option value="fake-ip">fake-ip（推荐，速度快、防泄漏）</option>
                <option value="redir-host">redir-host（直接解析真实 IP）</option>
              </select>
            </div>
            {enhancedMode === "fake-ip" && (
              <div>
                <div style={{ fontSize: 12, marginBottom: 4 }}>Fake-IP 网段</div>
                <input
                  className="input"
                  value={fakeIpRange}
                  onChange={(e) => setFakeIpRange(e.target.value)}
                  placeholder="198.18.0.1/16"
                />
              </div>
            )}
          </div>
        )}

        <div>
          <div style={{ fontSize: 12, marginBottom: 4 }}>
            全局自定义 Hosts（每行一条，格式 <code>域名=IP</code>，如 <code>api.example.com=1.2.3.4</code>）
          </div>
          <textarea
            className="textarea"
            style={{ minHeight: 74, fontSize: 12, fontFamily: "monospace" }}
            placeholder="gateway.example.com=1.2.3.4"
            value={customHostsText}
            onChange={(e) => setCustomHostsText(e.target.value)}
          />
        </div>

        <div className="switch-row">
          <div>
            <div className="switch-label">启用全局 Merge YAML 覆写 (global-merge.yaml)</div>
            <div className="switch-desc">
              支持 prepend-rules / append-rules / hosts / dns / sniffer / tun 合并，订阅更新后自动保留
            </div>
          </div>
          <button
            type="button"
            className={`toggle ${mergeEnabled ? "on" : ""}`}
            onClick={() => setMergeEnabled((v) => !v)}
          />
        </div>

        <div>
          <div className="row-between" style={{ marginBottom: 4 }}>
            <span style={{ fontSize: 12 }}>global-merge.yaml 内容</span>
            {!mergeYaml.trim() && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setMergeYaml(SAMPLE_MERGE)}
              >
                插入示例模板
              </button>
            )}
          </div>
          <textarea
            className="textarea"
            style={{ minHeight: 160, fontSize: 12, fontFamily: "monospace" }}
            placeholder={SAMPLE_MERGE}
            value={mergeYaml}
            onChange={(e) => setMergeYaml(e.target.value)}
          />
        </div>

        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={saving} onClick={handleSave}>
            <Save size={14} />
            {saving ? "保存中..." : "保存并应用"}
          </button>
        </div>
      </div>
    </div>
  );
};
