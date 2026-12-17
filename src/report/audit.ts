import type { Door } from "../audit/doors";
import type { Reach } from "../audit/firewall";
import type { AuditResult } from "../audit/run";
import type { AuditedDoor } from "../rules/audit";
import { colours, countsLine, findingLines } from "./terminal";

// The audit report: first the door map, every port the machine answers on with who holds it, which line asked for
// it and what the firewall does with it; then the findings. Most doors are fine and have no finding, which is why
// the map comes first: it is the answer to "what is open on this server".

export const owner = (door: Door): string => {
  if (door.container) return door.container.compose ? `${door.container.name} (${door.container.compose.service})` : `${door.container.name} (docker run)`;
  const names = [...new Set(door.processes.map((p) => p.name))];
  return names.length ? `${names.join(", ")} (host)` : "? (host)";
};

export const source = (door: Door): string => {
  const o = door.origin;
  if (o.kind === "compose") return `${o.file}:${o.line}`;
  if (o.kind === "drift") return `not in ${o.file}`;
  if (o.kind === "compose-unread") return "compose file not collected";
  return "-";
};

export const ufwCell = ({ verdict }: AuditedDoor, read: boolean): string => {
  if (verdict.reach === "local") return "-";
  // "off" is a statement about the server; without its output there is nothing to state
  if (!read) return "not read";
  if (!verdict.ufw) return "off";
  const from = verdict.ufw.allowedFrom.length ? `, allow ${verdict.ufw.allowedFrom.join(" ")}` : "";
  return verdict.ufw.action + from;
};

const reachCell = ({ verdict }: AuditedDoor): string => (verdict.reach === "restricted" && verdict.allowedFrom.length ? `restricted (${verdict.allowedFrom.join(" ")})` : verdict.reach);

export function renderAuditTerminal(result: AuditResult, opts: { color: boolean; from: string }): string {
  const k = colours(opts.color);
  const paint: Record<Reach, (s: string) => string> = { public: k.red, unknown: k.yellow, restricted: k.yellow, blocked: k.green, local: k.gray };
  const { doors, findings } = result;
  const out: string[] = [];

  const sorted = [...doors].sort((a, b) => a.door.port - b.door.port || a.door.protocol.localeCompare(b.door.protocol));
  const pub = doors.filter((d) => d.verdict.reach === "public").length;
  const unknown = sorted.filter((d) => d.verdict.reach === "unknown");
  out.push(k.dim(`exposure audit · ${doors.length} door${doors.length === 1 ? "" : "s"} from ${opts.from}`), "");

  if (doors.length) {
    const head = ["PORT", "ADDRESS", "REACH", "UFW", "OWNER", "SOURCE"];
    const rows = sorted.map((d) => [`${d.door.port}/${d.door.protocol}`, d.door.address, reachCell(d), ufwCell(d, result.read.ufw), owner(d.door), source(d.door)]);
    const width = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i]!.length)));
    const line = (cells: string[], style: (s: string, i: number) => string) => "  " + cells.map((c, i) => style(i === cells.length - 1 ? c : c.padEnd(width[i]!), i)).join("  ");
    out.push(line(head, (s) => k.dim(s)));
    sorted.forEach((d, n) => out.push(line(rows[n]!, (s, i) => (i === 2 ? paint[d.verdict.reach](s) : s))));
    out.push("");
  }

  out.push(...findingLines(findings, k));

  // A door without a verdict is not a closed door. It is said here, and it keeps the green line away.
  if (unknown.length) {
    out.push(k.bold(k.yellow(`${unknown.length} door${unknown.length === 1 ? "" : "s"} could not be judged, so nothing here says they are closed:`)));
    for (const d of unknown) out.push(`  ${k.yellow(`${d.door.port}/${d.door.protocol}`)} on ${d.door.address} · ${owner(d.door)} · ${d.verdict.note ?? "no verdict"}`);
    out.push("");
  }

  const summary = `${pub} of ${doors.length} door${doors.length === 1 ? "" : "s"} open to the internet`;
  if (findings.length) out.push(k.bold(countsLine(findings)) + k.dim(` · ${summary}`));
  else if (unknown.length) out.push(k.yellow(`? No findings, but the audit is incomplete.`) + k.dim(` ${summary}, ${unknown.length} not judged`));
  else out.push(k.green("✓ No findings.") + k.dim(` ${summary}; check the map above that each of them is meant to be.`));
  return out.join("\n") + "\n";
}
