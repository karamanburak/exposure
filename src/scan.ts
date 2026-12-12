import { existsSync } from "node:fs";
import path from "node:path";
import { ConfigError } from "./config";
import { scanSources, type ScanResult } from "./core";
import { readNamed, readSources } from "./parse/files";

// The CLI's entry to the scanner: reads files from disk and hands them to the core (src/core.ts).

export { RULES, runRules, type ScanResult } from "./core";

export type ScanOptions = {
  /** path given with --config; otherwise .exposure.yml in the scanned root is used when present */
  config?: string;
  /** YYYY-MM-DD, for ignores with `until` */
  today?: string;
  /** compose files to merge in order, like `docker compose -f`; otherwise found automatically */
  composeFiles?: string[];
};

export function scan(target: string, opts: ScanOptions = {}): ScanResult {
  const { root, sources } = readSources(target);
  if (opts.config && !existsSync(opts.config)) throw new ConfigError(`Config file not found: ${opts.config}`);
  const result = scanSources(root, sources, {
    today: opts.today,
    config: opts.config ? readNamed(root, opts.config) : undefined,
    composeFiles: opts.composeFiles?.map((f) => readNamed(root, f)),
  });
  // the CLI reports the config as a real path
  return { ...result, config: result.config && (opts.config ? path.resolve(opts.config) : path.join(root, result.config)) };
}
