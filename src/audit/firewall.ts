// The firewall's verdict on one door: can a new connection from the internet get through?
//
// Two answers are kept side by side, because the gap between them is the finding:
//   ufw    what the admin told UFW (intent)
//   reach  what iptables really does with the packet (reality)
// A port UFW denies that iptables forwards to a container anyway is Docker bypassing UFW.

import type { Door } from "./doors";
import { evaluate, type Evaluation, type Packet, type Ruleset } from "./iptables";
import { ufwDecision, type UfwDecision, type UfwStatus } from "./ufw";

export type Reach =
  /** open to the internet */
  | "public"
  /** closed to the internet, open to some sources */
  | "restricted"
  | "blocked"
  /** bound to loopback: only this machine */
  | "local"
  /** the firewall output was missing, or a rule could not be judged */
  | "unknown";

export type Verdict = {
  reach: Reach;
  /** "docker": DNAT'ed and forwarded to a container; "host": delivered to this machine (INPUT) */
  path: "docker" | "host" | null;
  /** the rule that decided, as written, or "policy DROP (INPUT)" */
  decidedBy: string | null;
  allowedFrom: string[];
  /** what UFW means to do with this port; null when UFW is not active or its output was not given */
  ufw: UfwDecision | null;
  note: string | null;
};

export type Firewall = {
  ufw?: UfwStatus;
  /** `iptables-save` */
  iptables?: Ruleset;
  /** `ip6tables-save` */
  ip6tables?: Ruleset;
};

// when two families disagree, the more open one wins; an unknown outranks a closed one, it might be open
const RANK: Record<Reach, number> = { public: 4, unknown: 3, restricted: 2, blocked: 1, local: 0 };

function fromEvaluation(e: Evaluation, path: "docker" | "host"): Pick<Verdict, "reach" | "decidedBy" | "allowedFrom" | "note" | "path"> {
  const o = e.outcome;
  if (o.action === "unknown") return { reach: "unknown", path, decidedBy: o.rule.raw, allowedFrom: e.allowedFrom, note: o.reason };
  const decidedBy = o.rule ? o.rule.raw : `policy ${o.action.toUpperCase()} (${o.chain})`;
  if (o.action === "accept") return { reach: "public", path, decidedBy, allowedFrom: e.allowedFrom, note: null };
  if (o.action === "dnat") return { reach: "unknown", path, decidedBy, allowedFrom: e.allowedFrom, note: "a second DNAT in the filter table" };
  return { reach: e.allowedFrom.length ? "restricted" : "blocked", path, decidedBy, allowedFrom: e.allowedFrom, note: null };
}

function judgeFamily(door: Door, family: 4 | 6, fw: Firewall): Verdict {
  const ufw = fw.ufw ? ufwDecision(fw.ufw, door.port, door.protocol, family) : null;
  const rules = family === 4 ? fw.iptables : fw.ip6tables;
  if (!rules) {
    const missing = family === 4 ? "iptables-save" : "ip6tables-save";
    return { reach: "unknown", path: null, decidedBy: null, allowedFrom: [], ufw, note: `no ${missing} output, the real firewall was not read` };
  }
  const pkt: Packet = { family, protocol: door.protocol, dport: door.port, origDport: door.port, dst: null, forwarded: false };

  const nat = rules.tables.nat ? evaluate(rules, "nat", "PREROUTING", pkt) : null;
  if (nat?.outcome.action === "unknown") return { ...fromEvaluation(nat, "docker"), ufw };
  if (nat?.outcome.action === "dnat") {
    const to = nat.outcome.to;
    const forwarded: Packet = { ...pkt, dst: to.address, dport: to.port ?? pkt.dport, forwarded: true };
    return { ...fromEvaluation(evaluate(rules, "filter", "FORWARD", forwarded), "docker"), ufw };
  }

  const verdict: Verdict = { ...fromEvaluation(evaluate(rules, "filter", "INPUT", pkt), "host"), ufw };
  // a published port without a DNAT rule: Docker runs with "iptables": false, or with its nftables backend
  if (door.container && !rules.tables.nat?.DOCKER) {
    verdict.note = "Docker's own rules are not in this iptables output (\"iptables\": false, or the nftables backend); judged as traffic to the host";
  }
  return verdict;
}

/** The verdict for one door; a socket on both families (ss "*") gets the more open of the two. */
export function judge(door: Door, fw: Firewall): Verdict {
  if (door.scope === "loopback") return { reach: "local", path: null, decidedBy: null, allowedFrom: [], ufw: null, note: null };
  const families: (4 | 6)[] = door.family === "any" ? [4, 6] : [door.family];
  return families.map((f) => judgeFamily(door, f, fw)).reduce((a, b) => (RANK[b.reach] > RANK[a.reach] ? b : a));
}
