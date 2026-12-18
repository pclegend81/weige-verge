import React, { useEffect, useMemo, useState } from "react";
import { RefreshCw, Search, ShieldCheck } from "lucide-react";
import { listUwpApps, setUwpLoopbackExempt } from "../services/tauri";
import type { UwpAppInfo } from "../types/weige";

interface UwpLoopbackModalProps {
  isAdmin: boolean;
  onClose: () => void;
  notify: (msg: string) => void;
}

export const UwpLoopbackModal: React.FC<UwpLoopbackModalProps> = ({
  isAdmin,
  onClose,
  notify,
}) => {
  const [apps, setApps] = useState<UwpAppInfo[]>([]);
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);

  const loadApps = async () => {
    setLoading(true);
    try {
      const list = await listUwpApps();
      setApps(list);
      const map: Record<string, boolean> = {};
      for (const item of list) {
        map[item.sid] = item.exempted;
      }
      setSelected(map);
    } catch (e) {
      notify(String(e));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadApps();
  }, []);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return apps;
    return apps.filter(
      (a) =>
        a.display_name.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.sid.toLowerCase().includes(q)
    );
  }, [apps, search]);

  const handleSave = async () => {
    if (!isAdmin) {
      notify("修改 UWP 回环豁免需要管理员权限，请先点击首页「以管理员身份重启」");
      return;
    }
    setSaving(true);
    try {
      const toEnable = apps.filter((a) => selected[a.sid] && !a.exempted).map((a) => a.sid);
      const toDisable = apps.filter((a) => !selected[a.sid] && a.exempted).map((a) => a.sid);
      let changed = 0;
      if (toEnable.length > 0) {
        changed += await setUwpLoopbackExempt(toEnable, true);
      }
      if (toDisable.length > 0) {
        changed += await setUwpLoopbackExempt(toDisable, false);
      }
      notify(changed > 0 ? `已更新 ${changed} 个 UWP 应用的代理回环豁免` : "当前 UWP 豁免状态无变更");
      await loadApps();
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
        style={{ maxWidth: 640, maxHeight: "86vh", display: "flex", flexDirection: "column" }}
      >
        <div className="row-between">
          <strong className="row-gap">
            <ShieldCheck size={16} />
            Windows UWP 应用代理回环豁免
          </strong>
          <button type="button" className="btn btn-sm" onClick={onClose}>
            关闭
          </button>
        </div>

        <div style={{ fontSize: 12, color: "var(--text-secondary)", lineHeight: 1.55 }}>
          Windows 商店应用（Microsoft Store、Xbox、邮件、终端等）默认禁止访问本机 127.0.0.1 代理端口；勾选并应用后即可通过系统代理正常联网。
          {!isAdmin && (
            <div style={{ color: "var(--danger)", marginTop: 4 }}>
              当前为普通权限：可查看列表，如需保存修改请先在首页「以管理员身份重启」。
            </div>
          )}
        </div>

        <div className="row-gap" style={{ flexWrap: "wrap" }}>
          <div style={{ position: "relative", flex: "1 1 200px", minWidth: 0 }}>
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
              placeholder="搜索 UWP 应用名或包名..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const next = { ...selected };
              filtered.forEach((a) => {
                next[a.sid] = true;
              });
              setSelected(next);
            }}
          >
            全选当前
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const next = { ...selected };
              filtered.forEach((a) => {
                next[a.sid] = false;
              });
              setSelected(next);
            }}
          >
            取消当前
          </button>
          <button type="button" className="btn btn-sm" onClick={loadApps} disabled={loading}>
            <RefreshCw size={13} />
          </button>
        </div>

        <div
          style={{
            flex: 1,
            minHeight: 180,
            maxHeight: 360,
            overflowY: "auto",
            border: "1px solid var(--border-color)",
            borderRadius: 8,
            padding: 8,
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          {loading ? (
            <div style={{ fontSize: 12, color: "var(--text-secondary)", padding: 12 }}>
              正在扫描本机 UWP 应用容器...
            </div>
          ) : filtered.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--text-secondary)", padding: 12 }}>
              未匹配到 UWP 应用
            </div>
          ) : (
            filtered.map((app) => (
              <label
                key={app.sid}
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 10,
                  padding: "6px 8px",
                  borderRadius: 6,
                  background: "var(--bg-input)",
                  cursor: "pointer",
                  fontSize: 12,
                }}
              >
                <input
                  type="checkbox"
                  checked={!!selected[app.sid]}
                  onChange={(e) =>
                    setSelected((prev) => ({ ...prev, [app.sid]: e.target.checked }))
                  }
                />
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div style={{ fontWeight: 600 }}>{app.display_name}</div>
                  <div
                    style={{
                      fontSize: 11,
                      color: "var(--text-secondary)",
                      wordBreak: "break-all",
                    }}
                  >
                    {app.name}
                  </div>
                </div>
                {app.exempted && <span className="badge badge-ok">已豁免</span>}
              </label>
            ))
          )}
        </div>

        <div className="row-gap" style={{ justifyContent: "flex-end" }}>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={saving || loading}
            onClick={handleSave}
          >
            {saving ? "应用中..." : "保存并应用豁免"}
          </button>
        </div>
      </div>
    </div>
  );
};
