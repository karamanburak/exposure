import path from "node:path";
import type { ScanResult } from "../scan";
import { atLeast, type Finding, type Severity } from "../types";
import { cleanVerdict } from "./terminal";

// GitHub Actions output without code scanning: workflow commands that put findings on the line in a pull request
// (works in private repositories without GitHub Advanced Security), and a Markdown table for the job summary.
// https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands

const COMMAND: Record<Severity, "error" | "warning" | "notice"> = { critical: "error", high: "error", medium: "warning", low: "notice" };

// Workflow commands are one line: the message and the properties escape what would end or split them.
const escapeData = (s: string) => s.replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");
const escapeProperty = (s: string) => escapeData(s).replace(/:/g, "%3A").replace(/,/g, "%2C");

/** Paths relative to `base`, which in an Action is the repository root, so GitHub finds the file in the diff. */
const relative = (result: ScanResult, f: Finding, base: string) => path.relative(base, path.join(result.root, f.file)).split(path.sep).join("/");

export function renderAnnotations(result: ScanResult, opts: { base: string }): string {
  return result.findings
    .map((f) => {
      const props = Object.entries({ file: relative(result, f, opts.base), line: String(f.line), title: `${f.severity.toUpperCase()} ${f.rule}: ${f.title}` })
        .map(([k, v]) => `${k}=${escapeProperty(v)}`)
        .join(",");
      const message = `${f.evidence}\n\n${f.detail}\n\nFix: ${f.fix}`;
      return `::${COMMAND[f.severity]} ${props}::${escapeData(message)}\n`;
    })
    .join("");
}

const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

/** The job summary: counts, whether the check failed and why, and one row per finding. */
export function renderSummary(result: ScanResult, opts: { base: string; failOn: Severity | "none" }): string {
  const { findings, accepted } = result;
  const failing = opts.failOn === "none" ? [] : findings.filter((f) => atLeast(f.severity, opts.failOn as Severity));
  const out = ["## exposure", ""];
  if (!findings.length) {
    const verdict = cleanVerdict(result.files);
    out.push(`${verdict.clean ? "✅" : "⚠️"} ${verdict.text}`);
  }
  else {
    const counts = (["critical", "high", "medium", "low"] as const)
      .map((s) => [s, findings.filter((f) => f.severity === s).length] as const)
      .filter(([, n]) => n)
      .map(([s, n]) => `${n} ${s}`);
    out.push(`**${findings.length} finding${findings.length === 1 ? "" : "s"}:** ${counts.join(", ")}`, "");
    out.push(
      failing.length
        ? `❌ ${failing.length} at \`${opts.failOn}\` or worse, so this check fails (\`fail-on: ${opts.failOn}\`).`
        : `☑️ Nothing at \`${opts.failOn}\` or worse, so this check passes (\`fail-on: ${opts.failOn}\`).`,
      "",
      "| Severity | Rule | Finding | Where |",
      "|---|---|---|---|",
      ...findings.map((f) => `| ${f.severity} | ${f.rule} | ${cell(f.title)} | \`${cell(relative(result, f, opts.base))}:${f.line}\` |`),
    );
  }
  if (accepted.length) out.push("", `${accepted.length} accepted in \`.exposure.yml\`, not counted.`);
  return out.join("\n") + "\n";
}
