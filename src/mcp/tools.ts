import { existsSync, statSync } from "node:fs";
import path from "node:path";
import { AuditInputError, COMPOSE_DIR, readAuditDir } from "../audit/collect";
import { auditSources } from "../audit/run";
import { AuditParseError } from "../audit/ss";
import { ConfigError } from "../config";
import { owner, source, ufwCell } from "../report/audit";
import { AUDIT_FILES, AUDIT_RULES } from "../rules/audit";
import { RULES, scan } from "../scan";

// The tools an assistant can call. Each one is the CLI's own code path (scan, audit, rules) with the answer shaped
// for a reader that cannot see stderr or an exit code: warnings travel inside the result, and a result that found
// nothing because it read nothing says so in words.

/** Something the caller got wrong and can correct: a path that is not there, a folder that is not an audit folder. */
export class ToolInputError extends Error {}

export type Tool = {
  name: string;
  title: string;
  description: string;
  inputSchema: { type: "object"; [key: string]: unknown };
  run: (args: Record<string, unknown>) => Record<string, unknown>;
};

function text(args: Record<string, unknown>, key: string): string | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (typeof v !== "string" || !v.trim()) throw new ToolInputError(`"${key}" must be a non-empty string`);
  return v;
}

function required(args: Record<string, unknown>, key: string): string {
  const v = text(args, key);
  if (v === undefined) throw new ToolInputError(`"${key}" is required`);
  return v;
}

function texts(args: Record<string, unknown>, key: string): string[] | undefined {
  const v = args[key];
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v) || v.some((x) => typeof x !== "string" || !x.trim())) throw new ToolInputError(`"${key}" must be a list of file paths`);
  return v.length ? (v as string[]) : undefined;
}

const PATHS = "Give absolute paths: a relative path counts from the directory this server was started in.";

const scanTool: Tool = {
  name: "scan",
  title: "Scan compose files",
  description:
    "Scans a directory (or one file) for doors left open before deployment: Docker Compose files, Dockerfiles, package.json scripts, " +
    ".env files and Caddyfiles. Read-only and offline. Every finding names a file and line, says why it matters and gives a concrete fix. " +
    "Secrets in the evidence are masked. Zero findings is only a pass when `filesRead` is above zero; check `note` and `warnings`. " +
    "`accepted` lists findings the project's .exposure.yml accepts on purpose. " +
    PATHS,
  inputSchema: {
    type: "object",
    properties: {
      path: { type: "string", description: "Directory or single file to scan." },
      compose_files: {
        type: "array",
        items: { type: "string" },
        description: "Compose files to merge in this order, like `docker compose -f a.yml -f b.yml`. Default: each directory's compose file merged with its override.",
      },
      config: { type: "string", description: "Accepted-risks file. Default: .exposure.yml in the scanned directory, when present." },
    },
    required: ["path"],
    additionalProperties: false,
  },
  run(args) {
    const target = required(args, "path");
    const composeFiles = texts(args, "compose_files");
    const config = text(args, "config");
    if (!existsSync(target)) throw new ToolInputError(`Path not found: ${path.resolve(target)}`);
    const missing = composeFiles?.find((f) => !existsSync(f));
    if (missing) throw new ToolInputError(`Compose file not found: ${path.resolve(missing)}`);

    const result = scan(target, { config, composeFiles });
    const filesRead = Object.values(result.files).reduce((a, b) => a + b, 0);
    return {
      root: result.root,
      filesRead,
      files: result.files,
      findings: result.findings,
      accepted: result.accepted.map((a) => ({ rule: a.finding.rule, file: a.finding.file, line: a.finding.line, title: a.finding.title, reason: a.reason })),
      config: result.config,
      warnings: result.warnings,
      note: filesRead
        ? null
        : "Nothing was read: no compose file, Dockerfile, package.json, .env file or Caddyfile under this path. Zero findings here says nothing about the project.",
    };
  },
};

const auditTool: Tool = {
  name: "audit",
  title: "Audit a running server",
  description:
    "Judges a running server from command output collected on it into one folder: which ports answer, which container and compose line " +
    "is behind each, and whether the firewall really blocks it (Docker publishes ports past UFW). Read-only and offline: it reads the folder, " +
    "it does not connect to any server. Returns the door map (one row per port and address, `reach`: public, restricted, blocked, local or unknown) " +
    "and the findings. A door with reach `unknown` could not be judged and must not be reported as closed: when `unjudged` is above zero the audit " +
    "is incomplete, and `warnings` say which input was missing. " +
    `The folder holds ${AUDIT_FILES.ss} (ss -tulnp), ${AUDIT_FILES.docker} (docker inspect $(docker ps -q)), and optionally ${AUDIT_FILES.ufw} (ufw status verbose), ` +
    `${AUDIT_FILES.iptables} (iptables-save), ${AUDIT_FILES.ip6tables} (ip6tables-save) and the server's compose files under ${COMPOSE_DIR}/<their absolute path>. ` +
    PATHS,
  inputSchema: {
    type: "object",
    properties: { from: { type: "string", description: "The folder with the collected output." } },
    required: ["from"],
    additionalProperties: false,
  },
  run(args) {
    const from = required(args, "from");
    if (!existsSync(from)) throw new ToolInputError(`Path not found: ${path.resolve(from)}`);
    if (!statSync(from).isDirectory()) throw new ToolInputError(`Not a folder: ${path.resolve(from)}`);

    const result = auditSources(readAuditDir(from));
    const doors = [...result.doors]
      .sort((a, b) => a.door.port - b.door.port || a.door.protocol.localeCompare(b.door.protocol))
      // a row, not the whole door: the container behind a door carries its full inspect record
      .map((d) => ({
        port: d.door.port,
        protocol: d.door.protocol,
        address: d.door.address,
        reach: d.verdict.reach,
        allowedFrom: d.verdict.allowedFrom,
        ufw: ufwCell(d, result.read.ufw),
        owner: owner(d.door),
        source: source(d.door),
        decidedBy: d.verdict.decidedBy,
        note: d.verdict.note,
      }));
    return {
      from: path.resolve(from),
      summary: { doors: doors.length, public: doors.filter((d) => d.reach === "public").length, unjudged: result.unjudged },
      findings: result.findings,
      doors,
      unjudged: result.unjudged,
      read: result.read,
      warnings: result.warnings,
      note: result.unjudged
        ? `${result.unjudged} door${result.unjudged === 1 ? "" : "s"} could not be judged (reach "unknown"), so nothing here says they are closed. The audit is incomplete; see warnings.`
        : null,
    };
  },
};

const rulesTool: Tool = {
  name: "rules",
  title: "List rules",
  description:
    "Lists every rule with its id and title. `scope` is `scan` for rules over files in a repository and `audit` for rules over a running server. " +
    "The reason and the fix for a concrete case come with each finding of the scan and audit tools.",
  inputSchema: { type: "object", additionalProperties: false },
  run() {
    return {
      rules: [...RULES.map((r) => ({ id: r.id, title: r.title, scope: "scan" })), ...AUDIT_RULES.map((r) => ({ id: r.id, title: r.title, scope: "audit" }))],
    };
  },
};

export const TOOLS: Tool[] = [scanTool, auditTool, rulesTool];

/** Errors that belong to the caller's input, to be answered as a failed tool call and not as a crashed server. */
export const isInputError = (e: unknown): e is Error =>
  e instanceof ToolInputError || e instanceof ConfigError || e instanceof AuditInputError || e instanceof AuditParseError;
