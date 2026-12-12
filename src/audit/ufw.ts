// Reader for `ufw status verbose`: what the admin meant the firewall to do. The audit compares this intent with
// what iptables really does with a packet, which is where Docker's bypass shows up.
//
//   Status: active
//   Default: deny (incoming), allow (outgoing), disabled (routed)
//
//   To                         Action      From
//   --                         ------      ----
//   22/tcp                     ALLOW IN    Anywhere
//   5432                       DENY IN     Anywhere
//   8080/tcp                   ALLOW IN    203.0.113.0/24
//   80,443/tcp (v6)            ALLOW IN    Anywhere (v6)              # web
//
// Plain `ufw status` (no Default line, "ALLOW" without IN) and `ufw status numbered` are read too.

import { toBits } from "./address";
import { AuditParseError } from "./ss";

export type UfwAction = "allow" | "deny" | "reject" | "limit";
export type UfwDefault = UfwAction | "disabled";

export type PortRange = { from: number; to: number };

export type UfwEndpoint = {
  /** null for Anywhere */
  address: string | null;
  /** null for every port */
  ports: PortRange[] | null;
  /** null for both */
  protocol: "tcp" | "udp" | null;
  /** an application profile ("OpenSSH"), whose ports come from the profile */
  app: string | null;
  /** "on eth0" */
  iface: string | null;
};

export type UfwRule = {
  action: UfwAction;
  direction: "in" | "out" | "fwd";
  to: UfwEndpoint;
  from: UfwEndpoint;
  v6: boolean;
  comment: string | null;
  line: number;
  raw: string;
};

export type UfwStatus = {
  active: boolean;
  /** null when the output has no Default line (plain `ufw status`) */
  defaults: { incoming: UfwDefault; outgoing: UfwDefault; routed: UfwDefault } | null;
  rules: UfwRule[];
};

// ports of the application profiles that ship with common packages; others stay unknown
const APP_PORTS: Record<string, { ports: PortRange[]; protocol: "tcp" | "udp" | null }> = {
  openssh: { ports: [{ from: 22, to: 22 }], protocol: "tcp" },
  "nginx http": { ports: [{ from: 80, to: 80 }], protocol: "tcp" },
  "nginx https": { ports: [{ from: 443, to: 443 }], protocol: "tcp" },
  "nginx full": { ports: [{ from: 80, to: 80 }, { from: 443, to: 443 }], protocol: "tcp" },
  apache: { ports: [{ from: 80, to: 80 }], protocol: "tcp" },
  "apache secure": { ports: [{ from: 443, to: 443 }], protocol: "tcp" },
  "apache full": { ports: [{ from: 80, to: 80 }, { from: 443, to: 443 }], protocol: "tcp" },
};

const ACTIONS = new Set(["allow", "deny", "reject", "limit"]);
// a real address check: "5432" and "3000:3010" are ports, not addresses
const isAddress = (t: string) => toBits(t.split("/")[0]!) !== null;

/** "22", "80,443/tcp", "3000:3010/udp" → ranges and protocol; null when it is not a port spec. */
function parsePortSpec(spec: string): { ports: PortRange[]; protocol: "tcp" | "udp" | null } | null {
  const m = spec.match(/^([\d,:]+)(?:\/(tcp|udp))?$/i);
  if (!m) return null;
  const ports = m[1]!.split(",").filter(Boolean).map((p) => {
    const [from, to] = p.split(":").map(Number);
    return { from: from!, to: to ?? from! };
  });
  if (ports.some((p) => !Number.isInteger(p.from) || !Number.isInteger(p.to))) return null;
  return { ports, protocol: (m[2]?.toLowerCase() as "tcp" | "udp" | undefined) ?? null };
}

/** One side of a rule: "Anywhere", "22/tcp", "10.0.0.5 5432/tcp", "443/tcp on eth0", "OpenSSH", each maybe "(v6)". */
export function parseEndpoint(text: string): UfwEndpoint & { v6: boolean } {
  let rest = text.trim();
  const v6 = / \(v6\)$/.test(rest);
  if (v6) rest = rest.slice(0, -5).trim();
  let iface: string | null = null;
  const on = rest.match(/^(.*?)\s+on\s+(\S+)$/);
  if (on) {
    rest = on[1]!.trim();
    iface = on[2]!;
  }
  const out: UfwEndpoint = { address: null, ports: null, protocol: null, app: null, iface };
  if (rest === "Anywhere" || rest === "") return { ...out, v6 };
  const [first, ...more] = rest.split(/\s+/);
  if (isAddress(first!)) {
    out.address = first!;
    rest = more.join(" ");
    if (!rest) return { ...out, v6 };
  }
  const spec = parsePortSpec(rest);
  if (spec) return { ...out, ...spec, v6 };
  const app = APP_PORTS[rest.toLowerCase()];
  return { ...out, app: rest, ports: app?.ports ?? null, protocol: app?.protocol ?? null, v6 };
}

function parseDefaults(text: string): UfwStatus["defaults"] {
  const pick = (dir: string): UfwDefault => {
    const m = text.match(new RegExp(`(\\w+) \\(${dir}\\)`));
    const v = m?.[1]?.toLowerCase();
    return v && (ACTIONS.has(v) || v === "disabled") ? (v as UfwDefault) : "disabled";
  };
  return { incoming: pick("incoming"), outgoing: pick("outgoing"), routed: pick("routed") };
}

export function parseUfwStatus(output: string): UfwStatus {
  const lines = output.split(/\r?\n/);
  const statusLine = lines.find((l) => /^Status:/.test(l.trim()));
  if (!statusLine) throw new AuditParseError('ufw output has no "Status:" line, is this `ufw status verbose`?');
  const active = /^Status:\s*active\b/.test(statusLine.trim());
  const defaultLine = lines.find((l) => /^Default:/.test(l.trim()));
  const status: UfwStatus = { active, defaults: defaultLine ? parseDefaults(defaultLine) : null, rules: [] };

  let inTable = false;
  lines.forEach((text, i) => {
    const raw = text.trim();
    if (/^To\s+Action\s+From/.test(raw)) return void (inTable = true);
    if (!inTable || !raw || /^-+\s/.test(raw)) return;
    // `ufw status numbered` puts "[ 1] " in front
    let body = raw.replace(/^\[\s*\d+\]\s*/, "");
    let comment: string | null = null;
    const hash = body.match(/\s+#\s?(.*)$/);
    if (hash) {
      comment = hash[1]!;
      body = body.slice(0, hash.index).trim();
    }
    // columns are padded with spaces, but a long "To" leaves only one before the action
    const m = body.match(/^(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s(IN|OUT|FWD))?\s+(.+)$/);
    if (!m) throw new AuditParseError(`ufw output, line ${i + 1}: cannot read the rule "${raw}"`);
    const to = parseEndpoint(m[1]!);
    const from = parseEndpoint(m[4]!);
    const { v6: _a, ...toEnd } = to;
    const { v6: _b, ...fromEnd } = from;
    status.rules.push({
      action: m[2]!.toLowerCase() as UfwAction,
      direction: (m[3]?.toLowerCase() as "in" | "out" | "fwd" | undefined) ?? "in",
      to: toEnd,
      from: fromEnd,
      v6: to.v6 || from.v6,
      comment,
      line: i + 1,
      raw,
    });
  });
  return status;
}

export type UfwDecision = {
  /** what UFW answers a new connection from the internet to this port */
  action: UfwDefault;
  /** the rule that decided, null when the default policy did */
  rule: UfwRule | null;
  /** sources an earlier rule lets in although the internet at large gets `action` */
  allowedFrom: string[];
};

const covers = (ports: PortRange[] | null, port: number) => ports === null || ports.some((r) => port >= r.from && port <= r.to);

/**
 * What UFW means to do with a connection from anywhere to `port`. Rules are read top to bottom and the first
 * that matches decides, as UFW does. A rule for one source does not decide for the internet; an allow for one
 * is remembered, so a port can be reported as open to that source only.
 * Null when UFW is not active: then it means nothing.
 */
export function ufwDecision(status: UfwStatus, port: number, protocol: string, family: 4 | 6): UfwDecision | null {
  if (!status.active) return null;
  const allowedFrom: string[] = [];
  for (const rule of status.rules) {
    if (rule.direction !== "in" || rule.v6 !== (family === 6)) continue;
    if (rule.to.app && rule.to.ports === null) continue; // unknown profile: cannot tell which ports
    if (rule.to.protocol && rule.to.protocol !== protocol) continue;
    if (!covers(rule.to.ports, port)) continue;
    if (rule.from.address !== null && !/^(0\.0\.0\.0|::)\/0$/.test(rule.from.address)) {
      if (rule.action === "allow" || rule.action === "limit") allowedFrom.push(rule.from.address);
      continue;
    }
    return { action: rule.action, rule, allowedFrom };
  }
  // plain `ufw status` does not print the policy; deny is what UFW ships with
  return { action: status.defaults?.incoming ?? "deny", rule: null, allowedFrom };
}
