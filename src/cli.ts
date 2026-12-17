#!/usr/bin/env bun
import { appendFileSync, existsSync } from "node:fs";
import { parseArgs } from "node:util";
import { AuditInputError, COMPOSE_DIR, readAuditDir } from "./audit/collect";
import { auditSources } from "./audit/run";
import { AuditParseError } from "./audit/ss";
import { ConfigError } from "./config";
import { serve } from "./mcp/server";
import { renderAuditTerminal } from "./report/audit";
import { renderAnnotations, renderSummary } from "./report/github";
import { renderSarif } from "./report/sarif";
import { renderTerminal } from "./report/terminal";
import { AUDIT_FILES, AUDIT_RULES } from "./rules/audit";
import { RULES, scan } from "./scan";
import { atLeast, SEVERITY_ORDER, type Finding, type Severity } from "./types";

const FORMATS = ["terminal", "json", "sarif", "github"];
// audit findings point at files on the server, not in a repository, so the two GitHub formats have nothing to attach to
const AUDIT_FORMATS = ["terminal", "json"];

const HELP = `exposure: find the doors you left open

Usage
  exposure scan [path]        scan compose files, Dockerfiles, package.json, .env files and Caddyfiles
  exposure audit --from <dir> judge a running server from command output collected on it
  exposure rules              list all rules
  exposure mcp                serve scan, audit and rules to an AI assistant (Model Context Protocol, over stdio)

Audit: collect on the server as root, into one folder, then run the audit on that folder
  ss -tulnp > ${AUDIT_FILES.ss}
  docker inspect $(docker ps -q) > ${AUDIT_FILES.docker}
  ufw status verbose > ${AUDIT_FILES.ufw}
  iptables-save > ${AUDIT_FILES.iptables}
  ip6tables-save > ${AUDIT_FILES.ip6tables}
  and each compose file under ${COMPOSE_DIR}/ with its full path, e.g. ${COMPOSE_DIR}/srv/shop/docker-compose.yml
  (audit prints terminal or json; --fail-on applies)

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
      from: { type: "string" },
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
    for (const r of [...RULES, ...AUDIT_RULES]) process.stdout.write(`${r.id}  ${r.title}\n`);
    return 0;
  }
  if (command === "mcp") {
    // from here on stdout belongs to the protocol; the process ends when the client closes stdin
    serve();
    return 0;
  }
  const failOn = values["fail-on"];
  const color = !values["no-color"] && !process.env.NO_COLOR && process.stdout.isTTY === true;
  const failed = (findings: Finding[]) => (failOn !== "none" && findings.some((f) => atLeast(f.severity, failOn as Severity)) ? 1 : 0);
  if (failOn !== "none" && !SEVERITY_ORDER.includes(failOn as Severity)) {
    process.stderr.write(`--fail-on must be one of ${SEVERITY_ORDER.join(", ")}, none\n`);
    return 2;
  }

  if (command === "audit") {
    if (!values.from) {
      process.stderr.write(`exposure audit reads output collected on the server: exposure audit --from <dir>\nSee exposure --help for the commands to collect it.\n`);
      return 2;
    }
    if (!existsSync(values.from)) {
      process.stderr.write(`Path not found: ${values.from}\n`);
      return 2;
    }
    if (!AUDIT_FORMATS.includes(values.format)) {
      process.stderr.write(`--format must be one of ${AUDIT_FORMATS.join(", ")} for audit\n`);
      return 2;
    }
    let audit;
    try {
      audit = auditSources(readAuditDir(values.from));
    } catch (e) {
      if (!(e instanceof AuditInputError) && !(e instanceof AuditParseError)) throw e;
      process.stderr.write(`${e.message}\n`);
      return 2;
    }
    for (const w of audit.warnings) process.stderr.write(`warning: ${w}\n`);
    if (values.format === "json") process.stdout.write(JSON.stringify(audit, null, 2) + "\n");
    else process.stdout.write(renderAuditTerminal(audit, { color, from: values.from }));
    return failed(audit.findings);
  }

  if (command !== "scan") {
    process.stderr.write(`Unknown command "${command}".\n\n${HELP}`);
    return 2;
  }
  if (!existsSync(target)) {
    process.stderr.write(`Path not found: ${target}\n`);
    return 2;
  }
  const missing = values.file?.find((f) => !existsSync(f));
  if (missing) {
    process.stderr.write(`Compose file not found: ${missing}\n`);
    return 2;
  }
  if (!FORMATS.includes(values.format)) {
    process.stderr.write(`--format must be one of ${FORMATS.join(", ")}\n`);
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
  else process.stdout.write(renderTerminal(result, { color }));
  if (values.summary) appendFileSync(values.summary, renderSummary(result, { base: process.cwd(), failOn: failOn as Severity | "none" }));
  return failed(result.findings);
}

process.exitCode = main(process.argv.slice(2));
