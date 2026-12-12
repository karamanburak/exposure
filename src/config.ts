import { isMap, isSeq, LineCounter, parseDocument } from "yaml";
import type { Finding } from "./types";

// .exposure.yml lets a team accept a risk on purpose: every ignore names a rule, says why, and can expire.
//
//   ignore:
//     - rule: EXP002
//       service: web                      # optional: only this service
//       file: infra/docker-compose.yml    # optional: only this file (relative to the scanned root)
//       reason: Only reachable through the office VPN
//       until: 2026-12-31                 # optional: the ignore stops working after this day

export const CONFIG_FILES = [".exposure.yml", ".exposure.yaml"];

export type Ignore = {
  rule: string;
  service?: string;
  file?: string;
  reason: string;
  /** YYYY-MM-DD, inclusive */
  until?: string;
  /** line in the config file, for messages */
  line: number;
};

export type Accepted = { finding: Finding; reason: string };

export class ConfigError extends Error {}

const IGNORE_KEYS = new Set(["rule", "service", "file", "reason", "until"]);
const posix = (p: string) => p.replaceAll("\\", "/");

export function parseConfig(source: string, ruleIds: string[], name = ".exposure.yml"): Ignore[] {
  const lc = new LineCounter();
  const doc = parseDocument(source, { lineCounter: lc });
  if (doc.errors.length) throw new ConfigError(`${name}: ${doc.errors[0]!.message}`);
  const fail = (line: number, msg: string): never => {
    throw new ConfigError(`${name}:${line}: ${msg}`);
  };
  const lineOf = (node: { range?: [number, number, number] | null } | null | undefined) => (node?.range ? lc.linePos(node.range[0]).line : 1);

  const root = doc.contents;
  if (root === null) return [];
  if (!isMap(root)) return fail(lineOf(root), "expected a mapping with an `ignore` list");
  for (const key of Object.keys(root.toJSON() ?? {})) if (key !== "ignore") fail(lineOf(root), `unknown key "${key}", expected "ignore"`);
  const list = root.get("ignore", true);
  if (list === undefined || list === null) return [];
  if (!isSeq(list)) return fail(lineOf(root), "`ignore` must be a list");

  return list.items.map((item) => {
    const line = lineOf(item as { range?: [number, number, number] });
    if (!isMap(item)) return fail(line, "each ignore must be a mapping with at least `rule` and `reason`");
    const entry = item.toJSON() as Record<string, unknown>;
    for (const key of Object.keys(entry)) if (!IGNORE_KEYS.has(key)) fail(line, `unknown key "${key}" (allowed: ${[...IGNORE_KEYS].join(", ")})`);
    const str = (key: string) => {
      const v = entry[key];
      if (v === undefined || v === null) return undefined;
      if (typeof v !== "string" && typeof v !== "number") fail(line, `"${key}" must be text`);
      return String(v).trim();
    };

    const rule = str("rule");
    if (!rule) return fail(line, "missing `rule`");
    if (!ruleIds.includes(rule)) fail(line, `unknown rule "${rule}"`);
    const reason = str("reason");
    if (!reason) return fail(line, `missing \`reason\` for ${rule}: say why this risk is accepted`);
    const until = str("until");
    if (until !== undefined && !/^\d{4}-\d{2}-\d{2}$/.test(until)) fail(line, `"until" must be a date like 2026-12-31`);
    const service = str("service");
    const file = str("file");
    return { rule, reason, line, ...(service ? { service } : {}), ...(file ? { file: posix(file) } : {}), ...(until ? { until } : {}) };
  });
}

const matches = (ig: Ignore, f: Finding) =>
  ig.rule === f.rule && (ig.service === undefined || ig.service === f.service) && (ig.file === undefined || ig.file === posix(f.file));

/** Splits findings into the ones that still count and the ones the config accepts. `today` is YYYY-MM-DD. */
export function applyIgnores(findings: Finding[], ignores: Ignore[], today: string, name = ".exposure.yml") {
  const active = ignores.filter((ig) => !ig.until || ig.until >= today);
  const used = new Set<Ignore>();
  const kept: Finding[] = [];
  const accepted: Accepted[] = [];
  for (const f of findings) {
    const ig = active.find((i) => matches(i, f));
    if (ig) {
      used.add(ig);
      accepted.push({ finding: f, reason: ig.reason });
    } else kept.push(f);
  }
  const warnings = [
    ...ignores.filter((ig) => ig.until && ig.until < today).map((ig) => `${name}:${ig.line}: ignore for ${ig.rule} expired on ${ig.until}; fix the finding or extend the date`),
    ...active.filter((ig) => !used.has(ig)).map((ig) => `${name}:${ig.line}: ignore for ${ig.rule} matches nothing, remove it`),
  ];
  return { findings: kept, accepted, warnings };
}
