import type { ConnectionInfo } from "../types/weige";

export type NetworkFilter = "all" | "tcp" | "udp";

export interface RuleCandidate {
  label: string;
  ruleType: "DOMAIN-SUFFIX" | "DOMAIN" | "IP-CIDR" | "IP-CIDR6" | "PROCESS-NAME";
  payload: string;
  noResolve: boolean;
}

export function extractProcessName(processPath?: string): string {
  const raw = (processPath || "").trim();
  if (!raw) return "";
  const parts = raw.split(/[\\/]/).filter(Boolean);
  return parts[parts.length - 1] || raw;
}

function isIpLiteral(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) return true;
  return trimmed.includes(":");
}

const SECOND_LEVEL_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "com.cn",
  "net.cn",
  "org.cn",
  "gov.cn",
  "edu.cn",
  "com.hk",
  "com.tw",
  "co.jp",
  "ne.jp",
  "or.jp",
  "com.au",
  "com.sg",
  "com.br",
]);

export function suggestRootDomain(host: string): string {
  const clean = host.trim().toLowerCase().replace(/\.$/, "");
  if (!clean || isIpLiteral(clean)) return clean;
  const parts = clean.split(".").filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join(".");
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

export function buildConnectionRuleCandidates(c: ConnectionInfo): RuleCandidate[] {
  const out: RuleCandidate[] = [];
  const host = (c.metadata.host || "").trim();
  const destIp = (c.metadata.destinationIP || "").trim();
  const proc = extractProcessName(c.metadata.processPath);

  if (host && !isIpLiteral(host)) {
    const root = suggestRootDomain(host);
    out.push({
      label: "后缀域名 (DOMAIN-SUFFIX)",
      ruleType: "DOMAIN-SUFFIX",
      payload: root,
      noResolve: false,
    });
    if (root !== host.toLowerCase()) {
      out.push({
        label: "精确域名 (DOMAIN)",
        ruleType: "DOMAIN",
        payload: host,
        noResolve: false,
      });
    }
  }

  if (destIp) {
    const isV6 = destIp.includes(":");
    out.push({
      label: isV6 ? "目标 IPv6 (IP-CIDR6)" : "目标 IP (IP-CIDR)",
      ruleType: isV6 ? "IP-CIDR6" : "IP-CIDR",
      payload: isV6 ? `${destIp}/128` : `${destIp}/32`,
      noResolve: true,
    });
  }

  if (proc) {
    out.push({
      label: "进程名 (PROCESS-NAME)",
      ruleType: "PROCESS-NAME",
      payload: proc,
      noResolve: false,
    });
  }

  return out;
}

export function filterConnections(
  items: ConnectionInfo[],
  search: string,
  networkFilter: NetworkFilter
): ConnectionInfo[] {
  const q = search.trim().toLowerCase();
  return items.filter((c) => {
    const net = (c.metadata.network || "").toLowerCase();
    if (networkFilter !== "all" && net !== networkFilter) {
      return false;
    }
    if (!q) return true;
    const proc = extractProcessName(c.metadata.processPath).toLowerCase();
    return (
      c.metadata.host?.toLowerCase().includes(q) ||
      c.metadata.destinationIP?.toLowerCase().includes(q) ||
      c.rule?.toLowerCase().includes(q) ||
      c.rulePayload?.toLowerCase().includes(q) ||
      c.chains.join(" ").toLowerCase().includes(q) ||
      proc.includes(q)
    );
  });
}
