#!/usr/bin/env bun
import { appendFileSync, existsSync } from "node:fs";
import { parseArgs } from "node:util";
import { ConfigError } from "./config";
import { renderAnnotations, renderSummary } from "./report/github";
import { renderSarif } from "./report/sarif";
import { renderTerminal } from "./report/terminal";
import { RULES, scan } from "./scan";
import { atLeast, SEVERITY_ORDER, type Severity } from "./types";

const FORMATS = ["terminal", "json", "sarif", "github"];

const HELP = `exposure: find the doors you left open

Usage
  exposure scan [path]        scan compose files, Dockerfiles, package.json, .env files and Caddyfiles
  exposure rules              list all rules

Options
  --format <terminal|json|sarif|github>
                              output format (default: terminal); sarif is for GitHub code scanning,
                              github prints annotations for a GitHub Actions log (no code scanning needed)
  --fail-on <severity>        exit with code 1 at this severity or worse (default: high)
                              critical | high | medium | low | none
  -f, --file <compose file>   compose files to merge, in order, like docker compose -f (repeatable);
                              default: each directory's compose file merged with its .override file
  --config <file>             accepted risks (default: .exposure.yml in the scanned directory)
  --summary <file>            also append a Markdown summary to this file (in Actions: $GITHUB_STEP_SUMMARY)
  --no-color                  plain output
  -h, --help                  show this help
`;

function main(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      format: { type: "string", default: "terminal" },
      "fail-on": { type: "string", default: "high" },
      config: { type: "string" },
      summary: { type: "string" },
      file: { type: "string", short: "f", multiple: true },
      "no-color": { type: "boolean", default: false },
      help: { type: "boolean", short: "h", default: false },
    },
  });
  const [command = "scan", target = "."] = positionals;

  if (values.help) {
    process.stdout.write(HELP);
    return 0;
  }
  if (command === "rules") {
    for (const r of RULES) process.stdout.write(`${r.id}  ${r.title}\n`);
    return 0;
  }
  if (command !== "scan") {
    process.stderr.write(`Unknown command "${command}".\n\n${HELP}`);
    return 2;
  }
  if (!existsSync(target)) {
    process.stderr.write(`Path not found: ${target}\n`);
    return 2;
  }
  const failOn = values["fail-on"];
  const missing = values.file?.find((f) => !existsSync(f));
  if (missing) {
    process.stderr.write(`Compose file not found: ${missing}\n`);
    return 2;
  }
  if (!FORMATS.includes(values.format)) {
    process.stderr.write(`--format must be one of ${FORMATS.join(", ")}\n`);
    return 2;
  }
  if (failOn !== "none" && !SEVERITY_ORDER.includes(failOn as Severity)) {
    process.stderr.write(`--fail-on must be one of ${SEVERITY_ORDER.join(", ")}, none\n`);
    return 2;
  }

  let result;
  try {
    result = scan(target, { config: values.config, composeFiles: values.file });
  } catch (e) {
    if (!(e instanceof ConfigError)) throw e;
    process.stderr.write(`${e.message}\n`);
    return 2;
  }
  // stderr, so JSON and SARIF on stdout stay valid
  for (const w of result.warnings) process.stderr.write(`warning: ${w}\n`);
  if (values.format === "json") process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else if (values.format === "sarif") process.stdout.write(JSON.stringify(renderSarif(result, RULES, { base: process.cwd() }), null, 2) + "\n");
  else if (values.format === "github") process.stdout.write(renderAnnotations(result, { base: process.cwd() }));
  else {
    const color = !values["no-color"] && !process.env.NO_COLOR && process.stdout.isTTY === true;
    process.stdout.write(renderTerminal(result, { color }));
  }
  if (values.summary) appendFileSync(values.summary, renderSummary(result, { base: process.cwd(), failOn: failOn as Severity | "none" }));
  return failOn !== "none" && result.findings.some((f) => atLeast(f.severity, failOn as Severity)) ? 1 : 0;
}

process.exitCode = main(process.argv.slice(2));
