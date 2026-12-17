// Reader for `iptables-save` (and `ip6tables-save`) output, and a small evaluator that follows one packet through
// the chains. This is what the firewall really does, as opposed to what `ufw status` says it was told to do.
//
// The packet the audit cares about is always the same: a new connection from somewhere on the internet, coming in
// on the public interface, to one port of this machine. For a port Docker publishes, its journey is
//
//   nat PREROUTING → DOCKER: DNAT to 172.18.0.2:5432 → filter FORWARD → DOCKER-USER → … → DOCKER: ACCEPT
//
// and UFW's rules, which live in INPUT (and after Docker's jumps in FORWARD), are never consulted. For a port with
// no DNAT rule (sshd, a host program) the journey is filter INPUT, where UFW decides.
//
// The evaluator only says "matches" when it is sure. A condition it cannot judge from the outside (an ipset, a
// source port, an unknown module) makes the rule's result "unknown", and an unknown on a rule that could decide
// stops the walk: the report then says so instead of guessing.

import { inCidr } from "./address";
import { AuditParseError } from "./ss";

export type IptOption = { flag: string; args: string[]; negated: boolean };

export type IptRule = {
  table: string;
  chain: string;
  /** match conditions, in order */
  matches: IptOption[];
  /** -j / -g target, null for a rule that only counts or sets state */
  target: string | null;
  /** -g: a RETURN in the target chain returns past this chain too */
  goto: boolean;
  /** the target's own options, e.g. --to-destination */
  targetOptions: IptOption[];
  line: number;
  raw: string;
};

export type IptChain = { name: string; /** ACCEPT / DROP for built-in chains, null for user chains */ policy: string | null; rules: IptRule[] };

export type Ruleset = { tables: Record<string, Record<string, IptChain>> };

function tokenize(text: string): string[] {
  const out: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"|(\S+)/g;
  for (const m of text.matchAll(re)) out.push(m[1] !== undefined ? m[1].replace(/\\(.)/g, "$1") : m[2]!);
  return out;
}

/** Splits rule arguments into options; `! -s x` and the older `-s ! x` both negate. */
function parseOptions(tokens: string[]): IptOption[] {
  const opts: IptOption[] = [];
  let negateNext = false;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i]!;
    if (t === "!") {
      negateNext = true;
      continue;
    }
    if (!t.startsWith("-")) {
      const last = opts[opts.length - 1];
      if (last) last.args.push(t);
      continue;
    }
    opts.push({ flag: t, args: [], negated: negateNext });
    negateNext = false;
    // `-s ! 10.0.0.0/8`
    if (tokens[i + 1] === "!") {
      opts[opts.length - 1]!.negated = true;
      i++;
    }
  }
  return opts;
}

const chainOf = (ruleset: Ruleset, table: string, name: string, policy: string | null = null): IptChain => {
  const t = (ruleset.tables[table] ??= {});
  return (t[name] ??= { name, policy, rules: [] });
};

/** Reads `iptables-save` output; also `iptables -S` (no table headers: everything goes to `table`). */
export function parseIptables(output: string, table = "filter"): Ruleset {
  const ruleset: Ruleset = { tables: {} };
  let current = table;
  output.split(/\r?\n/).forEach((text, i) => {
    const raw = text.trim();
    if (!raw || raw.startsWith("#") || raw === "COMMIT") return;
    if (raw.startsWith("*")) return void (current = raw.slice(1));
    if (raw.startsWith(":")) {
      const [name, policy] = raw.slice(1).split(/\s+/);
      chainOf(ruleset, current, name!).policy = policy && policy !== "-" ? policy : null;
      return;
    }
    const tokens = tokenize(raw);
    const [cmd, chain] = tokens;
    if (cmd === "-P" && chain) return void (chainOf(ruleset, current, chain).policy = tokens[2] ?? null);
    if (cmd === "-N" && chain) return void chainOf(ruleset, current, chain);
    if (cmd !== "-A" || !chain) throw new AuditParseError(`iptables output, line ${i + 1}: expected "-A <chain> …", got "${raw}"`);
    const opts = parseOptions(tokens.slice(2));
    const at = opts.findIndex((o) => o.flag === "-j" || o.flag === "--jump" || o.flag === "-g" || o.flag === "--goto");
    const jump = at >= 0 ? opts[at]! : null;
    chainOf(ruleset, current, chain).rules.push({
      table: current,
      chain,
      matches: at >= 0 ? opts.slice(0, at) : opts,
      target: jump?.args[0] ?? null,
      goto: jump?.flag === "-g" || jump?.flag === "--goto",
      targetOptions: at >= 0 ? opts.slice(at + 1) : [],
      line: i + 1,
      raw,
    });
  });
  return ruleset;
}

/** A new connection from the internet to one port of this machine, as one table sees it. */
export type Packet = {
  family: 4 | 6;
  protocol: string;
  /** destination port here: the host port before DNAT, the container port after it */
  dport: number;
  /** the host port the client connected to (conntrack's original destination port) */
  origDport: number;
  /** destination address; null while it is still this machine's own address */
  dst: string | null;
  /** after DNAT: the packet is forwarded out of a Docker bridge */
  forwarded: boolean;
};

export type Outcome =
  | { action: "accept" | "drop" | "reject"; /** null when the chain policy decided */ rule: IptRule | null; chain: string }
  | { action: "dnat"; to: { address: string; port: number | null }; rule: IptRule; chain: string }
  | { action: "unknown"; rule: IptRule; chain: string; reason: string };

type Match = "yes" | "no" | "unknown";

const CONTINUE_TARGETS = new Set(["LOG", "NFLOG", "ULOG", "MARK", "CONNMARK", "TCPMSS", "CT", "AUDIT", "NOTRACK", "TRACE", "CHECKSUM", "MASQUERADE", "SNAT"]);
const NOT_PUBLIC = ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];

const isAny = (cidr: string) => /^(0\.0\.0\.0|::)\/0$/.test(cidr);
const isNotPublic = (cidr: string) => {
  const base = cidr.split("/")[0]!;
  return NOT_PUBLIC.some((n) => inCidr(base, n));
};

// `eth+` in a rule is a prefix
const ifaceName = (pattern: string) => (pattern.endsWith("+") ? pattern.slice(0, -1) : pattern);
/** Docker's bridges: docker0, docker_gwbridge, br-<network id> */
const isBridge = (pattern: string) => /^(docker|br-)/.test(ifaceName(pattern));
/** interfaces a packet from the internet never arrives on */
const isInternal = (pattern: string) => ifaceName(pattern) === "lo" || isBridge(pattern) || ifaceName(pattern).startsWith("veth");

/** "172.18.0.2:5432", "[fd00::2]:5432", "fd00::2", "172.18.0.2" → address and port. */
function parseDnatTarget(to: string): { address: string; port: number | null } {
  const bracketed = to.match(/^\[([^\]]+)\](?::(\d+))?/);
  if (bracketed) return { address: bracketed[1]!, port: bracketed[2] ? Number(bracketed[2]) : null };
  const v4 = to.match(/^([\d.]+)(?::(\d+))?/);
  if (v4) return { address: v4[1]!, port: v4[2] ? Number(v4[2]) : null };
  return { address: to, port: null };
}

function inPorts(spec: string, port: number): boolean {
  return spec.split(",").some((part) => {
    const [from, to] = part.split(":").map(Number);
    return port >= from! && port <= (to ?? from!);
  });
}

function matchOne(o: IptOption, pkt: Packet): Match {
  const v = o.args[0] ?? "";
  const flip = (m: Match): Match => (!o.negated || m === "unknown" ? m : m === "yes" ? "no" : "yes");
  switch (o.flag) {
    case "-p":
    case "--protocol": {
      const p = v.toLowerCase();
      const num: Record<string, string> = { "6": "tcp", "17": "udp" };
      return flip(p === "all" || p === "0" || (num[p] ?? p) === pkt.protocol ? "yes" : "no");
    }
    case "-s":
    case "--source":
      // the source is "somewhere on the internet": only an any-address rule is sure to match it
      return flip(v.split(",").some(isAny) ? "yes" : "no");
    case "-d":
    case "--destination": {
      const cidrs = v.split(",");
      if (pkt.dst !== null) return flip(cidrs.some((c) => inCidr(pkt.dst!, c)) ? "yes" : "no");
      if (cidrs.some(isAny)) return flip("yes");
      // this machine's public address is not known here, but it is not loopback, private or multicast
      if (cidrs.every(isNotPublic)) return flip("no");
      return "unknown";
    }
    case "-i":
    case "--in-interface":
      if (isInternal(v)) return flip("no");
      // a named outside interface (eth0): the internet arrives on one of those; `! -i eth0` cannot be judged
      return o.negated ? "unknown" : "yes";
    case "-o":
    case "--out-interface":
      if (!pkt.forwarded) return flip("no");
      return flip(isBridge(v) ? "yes" : "no");
    case "--dport":
    case "--destination-port":
    case "--dports":
    case "--destination-ports":
      return flip(inPorts(v, pkt.dport) ? "yes" : "no");
    case "--ctorigdstport":
      return flip(inPorts(v, pkt.origDport) ? "yes" : "no");
    case "--ctstate":
    case "--state": {
      const states = new Set(v.split(","));
      const here = pkt.forwarded ? ["NEW", "DNAT"] : ["NEW"];
      return flip(here.some((s) => states.has(s)) ? "yes" : "no");
    }
    case "--ctdir":
      return flip(v === "ORIGINAL" ? "yes" : "no");
    case "--tcp-flags": {
      if (pkt.protocol !== "tcp") return flip("no");
      const set = new Set((o.args[1] ?? "").split(","));
      return flip(set.has("SYN") && !set.has("ACK") ? "yes" : "no");
    }
    case "--syn":
      return flip(pkt.protocol === "tcp" ? "yes" : "no");
    case "--dst-type": {
      const types = v.split(",");
      const isLocal = pkt.dst === null;
      if (types.includes("LOCAL")) return flip(isLocal ? "yes" : "no");
      if (types.includes("UNICAST")) return flip("yes");
      return flip(types.every((t) => ["MULTICAST", "BROADCAST", "ANYCAST", "BLACKHOLE", "UNREACHABLE", "PROHIBIT"].includes(t)) ? "no" : "yes");
    }
    case "--src-type": {
      const types = v.split(",");
      if (types.includes("UNICAST")) return flip("yes");
      return flip(types.every((t) => ["LOCAL", "MULTICAST", "BROADCAST", "ANYCAST"].includes(t)) ? "no" : "yes");
    }
    // IPv6 routing header (UFW drops type 0 before anything else): an ordinary new connection carries none
    case "--rt-type":
    case "--rt-segsleft":
    case "--rt-len":
      return flip("no");
    // a first connection is never over a rate limit
    case "--update":
    case "--rcheck":
      return flip("no");
    case "-m":
    case "--match":
    case "--comment":
    case "--set":
    case "--remove":
    case "--seconds":
    case "--hitcount":
    case "--name":
    case "--mask":
    case "--rsource":
    case "--rdest":
    case "--rttl":
    case "--reap":
    case "--limit":
    case "--limit-burst":
    case "--limit-iface-in":
    case "--limit-iface-out":
    case "--icmp-type":
    case "--icmpv6-type":
    case "--ctproto":
      return "yes";
    default:
      return "unknown";
  }
}

const SOURCE_PORT = new Set(["--sport", "--source-port", "--sports", "--source-ports"]);

/**
 * The sender picks the source port, so a condition on it protects nothing: whoever wants in sends from the port
 * an ACCEPT asks for (UFW's own "--sport 67 --dport 68" for DHCP answers) and from any other port than a DROP's.
 * On a jump to another chain the best choice depends on what that chain does, which is not followed here.
 */
function sourcePort(rule: IptRule): Match {
  if (rule.target === "ACCEPT") return "yes";
  if (rule.target === "DROP" || rule.target === "REJECT") return "no";
  return "unknown";
}

/** Whether a rule matches the packet; `sourceOnly` is the source of a rule that matches for that source alone. */
function matchRule(rule: IptRule, pkt: Packet): { match: Match; unknownFlag: string | null; sourceOnly: string | null } {
  let unknownFlag: string | null = null;
  const failed: IptOption[] = [];
  for (const o of rule.matches) {
    const m = SOURCE_PORT.has(o.flag) ? sourcePort(rule) : matchOne(o, pkt);
    if (m === "no") failed.push(o);
    else if (m === "unknown") unknownFlag ??= o.flag;
  }
  const onlySource = failed.length === 1 && !failed[0]!.negated && (failed[0]!.flag === "-s" || failed[0]!.flag === "--source");
  if (failed.length) return { match: "no", unknownFlag: null, sourceOnly: onlySource && !unknownFlag ? failed[0]!.args[0]! : null };
  return { match: unknownFlag ? "unknown" : "yes", unknownFlag, sourceOnly: null };
}

export type Evaluation = { outcome: Outcome; /** sources an ACCEPT lets in that the internet at large is not */ allowedFrom: string[] };

const MAX_DEPTH = 32;

/** Follows the packet from a built-in chain until something decides. */
export function evaluate(ruleset: Ruleset, table: string, chain: string, pkt: Packet): Evaluation {
  const allowedFrom: string[] = [];
  const chains = ruleset.tables[table] ?? {};

  type Step = Outcome | { action: "return" };
  const walk = (name: string, depth: number): Step => {
    const c = chains[name];
    if (!c || depth > MAX_DEPTH) return { action: "return" };
    for (const rule of c.rules) {
      const target = rule.target;
      if (!target || CONTINUE_TARGETS.has(target)) continue;
      const { match, unknownFlag, sourceOnly } = matchRule(rule, pkt);
      if (match === "no") {
        if (sourceOnly && target === "ACCEPT") allowedFrom.push(sourceOnly);
        continue;
      }
      if (match === "unknown") return { action: "unknown", rule, chain: name, reason: `cannot judge ${unknownFlag} from outside the machine` };
      switch (target) {
        case "ACCEPT":
          return { action: "accept", rule, chain: name };
        case "DROP":
          return { action: "drop", rule, chain: name };
        case "REJECT":
          return { action: "reject", rule, chain: name };
        case "RETURN":
          return { action: "return" };
        case "DNAT": {
          const to = rule.targetOptions.find((o) => o.flag === "--to-destination")?.args[0] ?? "";
          return { action: "dnat", to: parseDnatTarget(to), rule, chain: name };
        }
        default: {
          if (!chains[target]) return { action: "unknown", rule, chain: name, reason: `target ${target} is not a chain exposure knows` };
          const r = walk(target, depth + 1);
          if (r.action !== "return") return r;
          // a RETURN from a goto'd chain returns from this chain as well
          if (rule.goto) return r;
        }
      }
    }
    return { action: "return" };
  };

  const r = walk(chain, 0);
  if (r.action !== "return") return { outcome: r, allowedFrom };
  const policy = (chains[chain]?.policy ?? "ACCEPT").toUpperCase();
  return { outcome: { action: policy === "DROP" ? "drop" : policy === "REJECT" ? "reject" : "accept", rule: null, chain }, allowedFrom };
}

