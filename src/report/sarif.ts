import { createHash } from "node:crypto";
import path from "node:path";
import pkg from "../../package.json";
import type { ScanResult } from "../scan";
import { SEVERITY_ORDER, type Finding, type Severity } from "../types";

// SARIF 2.1.0, the format GitHub code scanning reads: findings show up as alerts on the line in pull requests.
// https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
// https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning

const LEVEL: Record<Severity, "error" | "warning" | "note"> = { critical: "error", high: "error", medium: "warning", low: "note" };

// GitHub maps security-severity to its own labels: >= 9.0 critical, >= 7.0 high, >= 4.0 medium, else low.
const SECURITY_SEVERITY: Record<Severity, string> = { critical: "9.5", high: "8.0", medium: "5.5", low: "3.0" };

export type SarifOptions = {
  /** directory the URIs are relative to; GitHub expects the repository root, which is where the Action runs */
  base: string;
};

export function renderSarif(result: ScanResult, rules: { id: string; title: string }[], opts: SarifOptions) {
  // A rule's severity can differ per finding (EXP010), but GitHub reads it per rule: use the worst one found.
  // Accepted findings are reported too, marked as suppressed with the reason from .exposure.yml.
  const all = [...result.findings.map((f) => ({ f, reason: null })), ...result.accepted.map((a) => ({ f: a.finding, reason: a.reason }))];
  const worst = new Map<string, Severity>();
  for (const { f } of all) {
    const seen = worst.get(f.rule);
    if (!seen || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(seen)) worst.set(f.rule, f.severity);
  }

  const seen = new Map<string, number>();
  const results = all.map(({ f, reason }) => {
    const uri = path.relative(opts.base, path.join(result.root, f.file)).split(path.sep).join("/");
    // Stable across runs so GitHub keeps one alert per problem; the counter separates identical findings.
    const key = [f.rule, uri, f.service ?? "", f.evidence].join("\0");
    const n = seen.get(key) ?? 0;
    seen.set(key, n + 1);
    return {
      ruleId: f.rule,
      ruleIndex: rules.findIndex((r) => r.id === f.rule),
      level: LEVEL[f.severity],
      message: { text: message(f) },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: f.line } } }],
      partialFingerprints: { "exposureFinding/v1": createHash("sha256").update(`${key}\0${n}`).digest("hex") },
      properties: { severity: f.severity, ...(f.service ? { service: f.service } : {}) },
      ...(reason ? { suppressions: [{ kind: "external", status: "accepted", justification: reason }] } : {}),
    };
  });

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "exposure",
            version: pkg.version,
            rules: rules.map((r) => {
              const severity = worst.get(r.id);
              return {
                id: r.id,
                name: r.id,
                shortDescription: { text: r.title },
                ...(severity
                  ? { defaultConfiguration: { level: LEVEL[severity] }, properties: { "security-severity": SECURITY_SEVERITY[severity], tags: ["security"] } }
                  : { properties: { tags: ["security"] } }),
              };
            }),
          },
        },
        results,
      },
    ],
  };
}

function message(f: Finding): string {
  return `${f.title}\n\n${f.evidence}\n\n${f.detail}\n\nFix: ${f.fix}`;
}
