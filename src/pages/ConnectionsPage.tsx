import React, { useMemo, useState } from "react";
import { Plus, Search, XCircle } from "lucide-react";
import { QuickRuleModal } from "../components/QuickRuleModal";
import { apiCloseAllConnections, apiCloseConnection } from "../services/tauri";
import {
  extractProcessName,
  filterConnections,
  type NetworkFilter,
} from "../utils/connectionRules";
import { formatBytes } from "../utils/format";
import type { ConnectionInfo, ConnectionsResponse } from "../types/weige";
import type { translations } from "../i18n/translations";

interface ConnectionsPageProps {
  t: (typeof translations)["zh"] | (typeof translations)["en"];
  data: ConnectionsResponse | null;
  onRefresh: () => void;
  onRefreshState: () => Promise<void>;
  notify: (msg: string) => void;
}

export const ConnectionsPage: React.FC<ConnectionsPageProps> = ({
  t,
  data,
  onRefresh,
  onRefreshState,
  notify,
}) => {
  const [search, setSearch] = useState("");
  const [networkFilter, setNetworkFilter] = useState<NetworkFilter>("all");
  const [ruleTarget, setRuleTarget] = useState<ConnectionInfo | null>(null);

  const rawItems = data?.connections || [];
  const counts = useMemo(() => {
    let tcp = 0;
    let udp = 0;
    for (const c of rawItems) {
      const n = (c.metadata.network || "").toLowerCase();
      if (n === "tcp") tcp++;
      else if (n === "udp") udp++;
    }
    return { all: rawItems.length, tcp, udp };
  }, [rawItems]);

  const list = useMemo(
    () => filterConnections(rawItems, search, networkFilter),
    [rawItems, search, networkFilter]
  );

  return (
    <div>
      <div className="page-header" style={{ flexWrap: "wrap", gap: 10 }}>
        <h1 className="page-title">
          {t.connections.title} ({list.length})
        </h1>
        <div className="row-gap" style={{ flexWrap: "wrap" }}>
          <div className="row-gap" style={{ gap: 4 }}>
            {(
              [
                ["all", `${t.connections.filterAll} ${counts.all}`],
                ["tcp", `TCP ${counts.tcp}`],
                ["udp", `UDP ${counts.udp}`],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`btn btn-sm ${networkFilter === key ? "btn-primary" : ""}`}
                onClick={() => setNetworkFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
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
            const procName = extractProcessName(c.metadata.processPath);
            return (
              <div key={c.id} className="card" style={{ padding: "12px 14px" }}>
                <div className="row-between" style={{ gap: 10 }}>
                  <div style={{ minWidth: 0, flex: 1 }}>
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
                        flexWrap: "wrap",
                      }}
                    >
                      <span className="badge">{c.metadata.network.toUpperCase()}</span>
                      {procName && <span className="badge">{procName}</span>}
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
                  <div className="row-gap" style={{ flexShrink: 0 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      title={t.connections.addRule}
                      onClick={() => setRuleTarget(c)}
                    >
                      <Plus size={13} />
                      {t.connections.addRule}
                    </button>
                    <button
                      type="button"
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
              </div>
            );
          })}
        </div>
      )}

      {ruleTarget && (
        <QuickRuleModal
          t={t}
          connection={ruleTarget}
          onClose={() => setRuleTarget(null)}
          onAdded={onRefreshState}
          notify={notify}
        />
      )}
    </div>
  );
};
