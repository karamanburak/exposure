// Reader for `ss -tulnp` output: which ports this machine listens on, on which address, and which process holds
// them. Pure text in, data out, so tests run on recorded output and `exposure audit --from <dir>` can read output
// collected on another machine.
//
//   Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
//   tcp   LISTEN 0      4096         0.0.0.0:5432      0.0.0.0:*    users:(("docker-proxy",pid=1820,fd=4))
//
// The Netid column only appears when ss lists more than one socket type (`-tu`); with `-tln` alone it is left out.
// The Process column is empty when ss runs without root, which the report has to say instead of guessing.

import { bareAddress, familyOf, scopeOf, type Family, type Scope } from "./address";

export type SocketProcess = { name: string; pid: number };

export type Listener = {
  protocol: "tcp" | "udp";
  /** as ss prints it, without brackets and interface: "0.0.0.0", "::", "*", "127.0.0.1" */
  address: string;
  /** interface the socket is bound to ("lo" in "127.0.0.53%lo"), null when not bound to one */
  iface: string | null;
  port: number;
  family: Family;
  scope: Scope;
  /** empty when ss could not see the owner (not run as root) */
  processes: SocketProcess[];
  /** 1-based line in the ss output */
  line: number;
  raw: string;
};

export class AuditParseError extends Error {}

const PROTOCOLS = new Set(["tcp", "udp"]);
const OTHER_NETIDS = new Set(["raw", "u_str", "u_dgr", "u_seq", "nl", "p_raw", "p_dgr", "sctp", "mptcp", "tipc", "xdp", "v_str", "v_dgr"]);
// a listening TCP socket is LISTEN, a bound UDP socket is UNCONN; established connections are not doors
const LISTENING: Record<string, "tcp" | "udp"> = { LISTEN: "tcp", UNCONN: "udp" };

/** "0.0.0.0:22", "[::]:22", ":::22" (older ss), "*:80", "127.0.0.53%lo:53" → address, interface and port. */
export function parseLocal(raw: string): { address: string; iface: string | null; port: number } | null {
  const colon = raw.lastIndexOf(":");
  if (colon < 0) return null;
  const port = Number(raw.slice(colon + 1));
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  let host = raw.slice(0, colon);
  // older ss writes the IPv6 wildcard as ":::22", which leaves "::" here; that is already right
  if (host === "") host = "*";
  return { ...bareAddress(host), port };
}

/** `users:(("nginx",pid=900,fd=6),("nginx",pid=901,fd=6))` → each process once. */
export function parseProcesses(field: string): SocketProcess[] {
  const seen = new Map<number, SocketProcess>();
  for (const m of field.matchAll(/\("((?:[^"\\]|\\.)*)",pid=(\d+)/g)) {
    const pid = Number(m[2]);
    if (!seen.has(pid)) seen.set(pid, { name: m[1]!, pid });
  }
  return [...seen.values()];
}

export function parseSs(output: string): Listener[] {
  const listeners: Listener[] = [];
  const lines = output.split(/\r?\n/);
  lines.forEach((text, i) => {
    const raw = text.trim();
    if (!raw || /^(Netid|State)\s/.test(raw)) return;
    const cols = raw.split(/\s+/);
    let protocol: "tcp" | "udp" | undefined;
    if (PROTOCOLS.has(cols[0]!)) protocol = cols.shift() as "tcp" | "udp";
    else if (OTHER_NETIDS.has(cols[0]!)) return;
    const [state, , , local, , ...rest] = cols;
    if (!state || !local) throw new AuditParseError(`ss output, line ${i + 1}: expected "State Recv-Q Send-Q Local Peer", got "${raw}"`);
    const kind = LISTENING[state];
    if (!kind) return;
    const parsed = parseLocal(local);
    if (!parsed) throw new AuditParseError(`ss output, line ${i + 1}: cannot read the local address "${local}"`);
    listeners.push({
      protocol: protocol ?? kind,
      ...parsed,
      family: familyOf(parsed.address),
      scope: scopeOf(parsed.address),
      processes: parseProcesses(rest.join(" ")),
      line: i + 1,
      raw,
    });
  });
  return listeners;
}
