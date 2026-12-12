import { applyIgnores, CONFIG_FILES, parseConfig, type Accepted } from "./config";
import { parseCaddyfile } from "./parse/caddy";
import { parseCompose } from "./parse/compose";
import { mergeCompose } from "./parse/merge";
import { COMPOSE_RULES } from "./rules/compose";
import { FILE_RULES } from "./rules/files";
import { PROXY_RULES } from "./rules/proxy";
import { SEVERITY_ORDER, type ComposeFile, type Finding, type Located, type ScanContext } from "./types";

// The scanner without a file system: it takes file contents and returns findings, so the CLI and the browser
// playground run exactly the same code. Paths are relative and use "/".

export const RULES = [...COMPOSE_RULES, ...FILE_RULES, ...PROXY_RULES];

export type SourceFile = { path: string; content: string };

export const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "vendor", ".venv", "venv", "target", "coverage"]);

const basename = (p: string) => p.slice(p.lastIndexOf("/") + 1);
const dirname = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : ".");

export const isCompose = (name: string) => /^(docker-)?compose([.-][\w.-]+)?\.ya?ml$/i.test(name);
export const isDockerfile = (name: string) => /^Dockerfile(\..+)?$|\.Dockerfile$/i.test(name);
// committed env files are what ends up on servers; real .env files are scanned too, values are never printed in full
export const isEnvFile = (name: string) => /^\.env(\..+)?$|\.env$/i.test(name);
export const isConfigFile = (name: string) => CONFIG_FILES.includes(name);
export const isCaddyfile = (name: string) => /^Caddyfile(\..+)?$|\.caddyfile$/i.test(name);

/** Whether a file is one exposure reads. */
export const isRelevant = (name: string) => isCompose(name) || isDockerfile(name) || isEnvFile(name) || isCaddyfile(name) || name === "package.json" || isConfigFile(name);

export function parseEnvFile(source: string): Record<string, Located<string>> {
  const vars: Record<string, Located<string>> = {};
  source.split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const m = line.match(/^(?:export\s+)?([A-Za-z_][\w.]*)\s*=\s*(.*)$/);
    if (!m) return;
    let value = m[2]!.trim();
    if (/^(['"]).*\1$/.test(value)) value = value.slice(1, -1);
    else value = value.replace(/\s+#.*$/, "");
    vars[m[1]!] = { value, line: i + 1 };
  });
  return vars;
}

export function packageScripts(source: string): Record<string, Located<string>> {
  const scripts: Record<string, Located<string>> = {};
  let parsed: { scripts?: Record<string, unknown> };
  try {
    parsed = JSON.parse(source);
  } catch {
    return scripts;
  }
  const lines = source.split(/\r?\n/);
  for (const [name, cmd] of Object.entries(parsed.scripts ?? {})) {
    if (typeof cmd !== "string") continue;
    const idx = lines.findIndex((l) => l.includes(`"${name}"`) && l.includes(":"));
    scripts[name] = { value: cmd, line: idx + 1 || 1 };
  }
  return scripts;
}

// The files `docker compose` reads by itself, in its order of preference, and the override it lays on top.
const DEFAULT_COMPOSE = ["compose.yaml", "compose.yml", "docker-compose.yaml", "docker-compose.yml"];
const overridesOf = (base: string) => {
  const stem = base.replace(/\.ya?ml$/, "");
  return [`${stem}.override.yaml`, `${stem}.override.yml`];
};

/**
 * Groups compose files the way they are run. In each directory with a default file:
 *   - the default file merged with its override, as plain `docker compose up` does
 *     (docker-compose.yml + docker-compose.override.yml)
 *   - every variant of it merged onto the default file, as `docker compose -f docker-compose.yml -f docker-compose.prod.yml`
 *     does; a variant on its own is only a fragment and would give wrong findings
 * Other compose files are scanned on their own. Findings that two stacks share are removed later (runRules).
 */
export function groupCompose(files: ComposeFile[]): ComposeFile[] {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const used = new Set<string>();
  const out: ComposeFile[] = [];
  for (const dir of new Set([...byPath.keys()].map(dirname))) {
    const at = (name: string) => (dir === "." ? name : `${dir}/${name}`);
    const base = DEFAULT_COMPOSE.map(at).find((p) => byPath.has(p));
    if (!base) continue;
    const overrides = overridesOf(base);
    const override = overrides.find((p) => byPath.has(p));
    out.push(override ? mergeCompose([byPath.get(base)!, byPath.get(override)!]) : byPath.get(base)!);
    used.add(base);
    if (override) used.add(override);

    const stem = basename(base).replace(/\.ya?ml$/, "");
    for (const p of byPath.keys()) {
      const name = basename(p);
      if (dirname(p) !== dir || used.has(p) || overrides.includes(p)) continue;
      if (!name.startsWith(`${stem}.`) || !/\.ya?ml$/.test(name)) continue;
      out.push(mergeCompose([byPath.get(base)!, byPath.get(p)!]));
      used.add(p);
    }
  }
  return [...out, ...files.filter((f) => !used.has(f.path))];
}

export type ContextOptions = {
  /** compose files to merge in this order, like `docker compose -f a.yml -f b.yml`; replaces the automatic lookup */
  composeFiles?: SourceFile[];
};

/** Sorts files into everything the rules look at. */
export function buildContext(root: string, sources: SourceFile[], opts: ContextOptions = {}): ScanContext {
  const ctx: ScanContext = { root, compose: [], dockerfiles: [], packageJsons: [], envFiles: [], caddyfiles: [] };
  const explicit = opts.composeFiles?.length ? opts.composeFiles : null;
  for (const { path, content } of sources) {
    const name = basename(path);
    if (isCompose(name)) {
      if (!explicit) ctx.compose.push(parseCompose(content, path));
    } else if (isDockerfile(name)) ctx.dockerfiles.push({ path, lines: content.split(/\r?\n/) });
    else if (isCaddyfile(name)) ctx.caddyfiles.push(parseCaddyfile(content, path));
    else if (isEnvFile(name)) ctx.envFiles.push({ path, vars: parseEnvFile(content) });
    else if (name === "package.json") ctx.packageJsons.push({ path, lines: content.split(/\r?\n/), scripts: packageScripts(content) });
  }
  if (explicit) {
    const parsed = explicit.map((f) => parseCompose(f.content, f.path));
    ctx.compose = [parsed.length === 1 ? parsed[0]! : mergeCompose(parsed)];
  } else ctx.compose = groupCompose(ctx.compose);
  return ctx;
}

export function runRules(ctx: ScanContext): Finding[] {
  // A base file merged into several stacks (dev override, prod variant) reports the same line more than once.
  const seen = new Set<string>();
  const unique = RULES.flatMap((r) => r.check(ctx)).filter((f) => {
    const key = [f.rule, f.file, f.line, f.service ?? "", f.evidence].join("\0");
    return !seen.has(key) && seen.add(key);
  });
  return unique.sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line,
  );
}

export type ScanResult = {
  root: string;
  files: { compose: number; dockerfiles: number; packageJsons: number; envFiles: number; caddyfiles: number };
  findings: Finding[];
  /** findings the config accepts on purpose; they never fail a build */
  accepted: Accepted[];
  /** the config file that was applied, if any */
  config: string | null;
  warnings: string[];
};

export type ScanSourcesOptions = ContextOptions & {
  /** .exposure.yml; when absent, one at the root of `sources` is used */
  config?: SourceFile;
  /** YYYY-MM-DD, for ignores with `until` */
  today?: string;
};

/** Scans file contents. Throws ConfigError for a broken .exposure.yml. */
export function scanSources(root: string, sources: SourceFile[], opts: ScanSourcesOptions = {}): ScanResult {
  const ctx = buildContext(root, sources, opts);
  const config = opts.config ?? sources.find((s) => isConfigFile(s.path));
  const ignores = config ? parseConfig(config.content, RULES.map((r) => r.id), basename(config.path)) : [];
  const today = opts.today ?? new Date().toISOString().slice(0, 10);
  const { findings, accepted, warnings } = applyIgnores(runRules(ctx), ignores, today, config ? basename(config.path) : undefined);
  return {
    root,
    files: {
      compose: new Set(ctx.compose.flatMap((c) => c.sources ?? [c.path])).size,
      dockerfiles: ctx.dockerfiles.length,
      packageJsons: ctx.packageJsons.length,
      envFiles: ctx.envFiles.length,
      caddyfiles: ctx.caddyfiles.length,
    },
    findings,
    accepted,
    config: config?.path ?? null,
    warnings,
  };
}
