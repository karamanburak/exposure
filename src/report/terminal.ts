import path from "node:path";
import type { ScanResult } from "../scan";
import { SEVERITY_ORDER, type Finding, type Severity } from "../types";

// Human-readable report: worst first, grouped by file, each finding with its fix.
// Colours only when writing to a terminal and NO_COLOR is not set (https://no-color.org).

export function colours(enabled: boolean) {
  const c = (code: string) => (s: string) => (enabled ? `\x1b[${code}m${s}\x1b[0m` : s);
  return { bold: c("1"), dim: c("2"), red: c("31"), yellow: c("33"), magenta: c("35"), cyan: c("36"), green: c("32"), gray: c("90") };
}

type Colours = ReturnType<typeof colours>;

/** Findings grouped by file, each with its evidence, the reason and the fix. Shared with the audit report. */
export function findingLines(findings: Finding[], k: Colours): string[] {
  const badge: Record<Severity, string> = {
    critical: k.bold(k.magenta("CRITICAL")),
    high: k.bold(k.red("HIGH    ")),
    medium: k.yellow("MEDIUM  "),
    low: k.gray("LOW     "),
  };
  const out: string[] = [];
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);
  for (const [file, list] of byFile) {
    out.push(k.bold(k.cyan(file)));
    for (const f of list) {
      out.push(`  ${badge[f.severity]} ${k.bold(f.title)} ${k.gray(`${f.rule} · line ${f.line}${f.service ? ` · ${f.service}` : ""}`)}`);
      out.push(`  ${k.gray("│")} ${k.dim(f.evidence)}`);
      out.push(`  ${k.gray("│")} ${f.detail}`);
      out.push(...f.fix.split("\n").map((l, i) => `  ${k.gray("│")} ${i === 0 ? k.green("fix: ") : "     "}${l}`));
      out.push("");
    }
  }
  return out;
}

/** "3 findings: 1 high, 2 medium" */
export function countsLine(findings: Finding[]): string {
  const counts = SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length] as const).filter(([, n]) => n);
  return `${findings.length} finding${findings.length === 1 ? "" : "s"}: ` + counts.map(([s, n]) => `${n} ${s}`).join(", ");
}

/**
 * What a scan without findings may claim. A scan that read no compose file has not looked at any published port,
 * so it must not print the same green line as a stack that was read and found clean.
 */
export function cleanVerdict(files: ScanResult["files"]): { clean: boolean; text: string } {
  const read = Object.values(files).reduce((a, b) => a + b, 0);
  if (!read) return { clean: false, text: "Nothing to check: no compose file, Dockerfile, package.json, .env file or Caddyfile under this path." };
  if (!files.compose) return { clean: false, text: "No findings, but no compose file was found here, so no published port was checked." };
  return { clean: true, text: "No open doors found." };
}

export function renderTerminal(result: ScanResult, opts: { color: boolean }): string {
  const k = colours(opts.color);
  const out: string[] = [];
  const { files, findings } = result;
  const scanned = [
    `${files.compose} compose file${files.compose === 1 ? "" : "s"}`,
    `${files.dockerfiles} Dockerfile${files.dockerfiles === 1 ? "" : "s"}`,
    `${files.packageJsons} package.json`,
    `${files.envFiles} env file${files.envFiles === 1 ? "" : "s"}`,
    ...(files.caddyfiles ? [`${files.caddyfiles} Caddyfile${files.caddyfiles === 1 ? "" : "s"}`] : []),
  ].join(", ");
  out.push(k.dim(`exposure · scanned ${scanned} in ${result.root}`), "");

  const accepted = result.accepted.length
    ? k.dim(` (${result.accepted.length} accepted in ${result.config ? path.basename(result.config) : ".exposure.yml"})`)
    : "";

  if (!findings.length) {
    const verdict = cleanVerdict(files);
    out.push((verdict.clean ? k.green(`✓ ${verdict.text}`) : k.yellow(`? ${verdict.text}`)) + accepted, "");
    return out.join("\n");
  }

  out.push(...findingLines(findings, k));
  out.push(k.bold(countsLine(findings)) + accepted);
  return out.join("\n") + "\n";
}
