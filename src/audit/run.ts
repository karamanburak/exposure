// The audit's core: collected command output in, door map and findings out. No file system and no commands here,
// so the same function serves `exposure audit --from <dir>`, the tests, and later a live run on the server.

import type { SourceFile } from "../core";
import { parseCompose } from "../parse/compose";
import { runAuditRules, type AuditedDoor } from "../rules/audit";
import type { ComposeFile, Finding } from "../types";
import { parseDockerInspect } from "./docker";
import { doorMap } from "./doors";
import { judge, type Firewall } from "./firewall";
import { parseIptables } from "./iptables";
import { parseSs } from "./ss";
import { parseUfwStatus } from "./ufw";

export type AuditSources = {
  /** `ss -tulnp` */
  ss: string;
  /** `docker inspect $(docker ps -q)`; empty when no container runs */
  docker: string;
  /** `ufw status verbose` */
  ufw?: string;
  /** `iptables-save` */
  iptables?: string;
  /** `ip6tables-save` */
  ip6tables?: string;
  /** compose files from the server; `path` is the absolute path they have there */
  composeFiles?: SourceFile[];
};

export type AuditResult = {
  /** every door, most of which are fine: the map is the report, the findings are its worst lines */
  doors: AuditedDoor[];
  findings: Finding[];
  /** doors without a verdict; above zero, "no findings" does not mean "nothing open" */
  unjudged: number;
  /** which inputs were there to read; a missing one limits what the verdicts can say */
  read: { ufw: boolean; iptables: boolean; ip6tables: boolean; composeFiles: string[] };
  warnings: string[];
};

const given = (text: string | undefined): text is string => text !== undefined && text.trim() !== "";

/** Judges a server from its collected output. Throws AuditParseError when an output is not what it should be. */
export function auditSources(src: AuditSources): AuditResult {
  const warnings: string[] = [];
  const listeners = parseSs(src.ss);
  const containers = parseDockerInspect(src.docker);
  if (!listeners.length) warnings.push("ss lists no listening socket: was it collected with `ss -tulnp`?");

  // An empty file is a command that failed (no root, not installed), not a firewall without rules: reading it
  // as a ruleset would call every port open on the strength of a default ACCEPT policy nobody saw.
  const fw: Firewall = {};
  if (given(src.ufw)) fw.ufw = parseUfwStatus(src.ufw);
  else warnings.push("no ufw output: what UFW was told is not known, so a port Docker opens past it (EXP101) cannot be told from one that is meant to be open");
  if (given(src.iptables)) fw.iptables = parseIptables(src.iptables);
  else warnings.push("no iptables-save output: the real firewall was not read, IPv4 doors are listed without a verdict");
  if (given(src.ip6tables)) fw.ip6tables = parseIptables(src.ip6tables);
  else warnings.push("no ip6tables-save output: the real firewall was not read, IPv6 doors are listed without a verdict");

  // only the files a running container was started from; anything else in the folder is not this server's stack
  const wanted = new Set(containers.flatMap((c) => c.compose?.configFiles ?? []));
  const composeFiles = new Map<string, ComposeFile>();
  for (const f of src.composeFiles ?? []) {
    if (!wanted.has(f.path)) continue;
    try {
      composeFiles.set(f.path, parseCompose(f.content, f.path));
    } catch (e) {
      warnings.push(`${f.path} could not be read as a compose file: ${(e as Error).message}`);
    }
  }

  const doors = doorMap({ listeners, containers, composeFiles }).map((door) => ({ door, verdict: judge(door, fw) }));

  const unread = new Set(doors.flatMap(({ door }) => (door.origin.kind === "compose-unread" ? door.origin.files.filter((f) => !composeFiles.has(f)) : [])));
  for (const file of unread) warnings.push(`compose file ${file} was not collected: its ports cannot be matched to a line, or checked against the running container`);

  return {
    doors,
    findings: runAuditRules({ doors }),
    unjudged: doors.filter((d) => d.verdict.reach === "unknown").length,
    read: { ufw: fw.ufw !== undefined, iptables: fw.iptables !== undefined, ip6tables: fw.ip6tables !== undefined, composeFiles: [...composeFiles.keys()] },
    warnings,
  };
}
