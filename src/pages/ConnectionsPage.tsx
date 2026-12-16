import React, { useMemo, useState } from "react";
import { XCircle, Search } from "lucide-react";
import { apiCloseAllConnections, apiCloseConnection } from "../services/tauri";
import { formatBytes } from "../utils/format";
import type { ConnectionsResponse } from "../types/weige";
import type { translations } from "../i18n/translations";

interface ConnectionsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  data: ConnectionsResponse | null;
  onRefresh: () => void;
  notify: (msg: string) => void;
}

export const ConnectionsPage: React.FC<ConnectionsPageProps> = ({
  t,
  data,
  onRefresh,
  notify,
}) => {
  const [search, setSearch] = useState("");

  const list = useMemo(() => {
    const items = data?.connections || [];
    if (!search.trim()) return items;
    const q = search.toLowerCase();
    return items.filter(
      (c) =>
        c.metadata.host?.toLowerCase().includes(q) ||
        c.metadata.destinationIP?.toLowerCase().includes(q) ||
        c.rule?.toLowerCase().includes(q) ||
        c.chains.join(" ").toLowerCase().includes(q)
    );
  }, [data, search]);

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title">
          {t.connections.title} ({list.length})
        </h1>
        <div className="row-gap">
          <div style={{ position: "relative", flex: "1 1 180px", minWidth: 0 }}>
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
              placeholder={t.connections.searchPlaceholder}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <button
            className="btn btn-danger"
            onClick={async () => {
              try {
                await apiCloseAllConnections();
                onRefresh();
              } catch (e) {
                notify(String(e));
              }
            }}
          >
            <XCircle size={14} />
            {t.connections.closeAll}
          </button>
        </div>
      </div>

      {list.length === 0 ? (
        <div className="card" style={{ color: "var(--text-secondary)", fontSize: 13 }}>
          {t.connections.empty}
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {list.map((c) => {
            const target = c.metadata.host || c.metadata.destinationIP;
            return (
              <div key={c.id} className="card" style={{ padding: "12px 14px" }}>
                <div className="row-between">
                  <div style={{ minWidth: 0 }}>
                    <div
                      style={{
                        fontWeight: 600,
                        fontSize: 14,
                        wordBreak: "break-all",
                      }}
                    >
                      {target}:{c.metadata.destinationPort}
                    </div>
                    <div
                      className="row-gap"
                      style={{
                        marginTop: 6,
                        fontSize: 12,
                        color: "var(--text-secondary)",
                      }}
                    >
                      <span className="badge">{c.metadata.network.toUpperCase()}</span>
                      <span className="badge badge-accent">
                        {c.chains.slice().reverse().join(" → ")}
                      </span>
                      <span>
                        {c.rule}
                        {c.rulePayload ? `(${c.rulePayload})` : ""}
                      </span>
                      <span>
                        ↑{formatBytes(c.upload)} ↓{formatBytes(c.download)}
                      </span>
                    </div>
                  </div>
                  <button
                    className="btn btn-sm btn-danger"
                    onClick={async () => {
                      try {
                        await apiCloseConnection(c.id);
                        onRefresh();
                      } catch (e) {
                        notify(String(e));
                      }
                    }}
                  >
                    <XCircle size={13} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
