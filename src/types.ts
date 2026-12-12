import type { CaddyFile } from "./parse/caddy";

export type Severity ="critical" | "high" | "medium" | "low";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export const atLeast = (s: Severity, min: Severity) => SEVERITY_ORDER.indexOf(s) <= SEVERITY_ORDER.indexOf(min);

export type Finding = {
  rule: string; // e.g. "EXP001"
  severity: Severity;
  title: string;
  /** why it matters, in one or two sentences */
  detail: string;
  file: string; // relative to the scanned root
  line: number; // 1-based
  service?: string;
  /** the offending text, as written */
  evidence: string;
  /** what to change, ideally copy-pasteable */
  fix: string;
};

export type Rule<Ctx> = {
  id: string;
  title: string;
  check: (ctx: Ctx) => Finding[];
};

/**
 * A value from the source together with the line it came from. `file` is set when compose files are merged
 * (base + override), so a finding points at the file that actually wrote the value.
 */
export type Located<T> = { value: T; line: number; file?: string };

export type PortBinding = {
  /** host interface; null means all interfaces (0.0.0.0 / ::) */
  hostIp: string | null;
  /** published host port; null when Docker picks a random one */
  published: string | null;
  target: string;
  protocol: string;
  raw: string;
  line: number;
  file?: string;
};

/** Fields that Compose merges across files and that `!reset` / `!override` can change. */
export type MergeField = "ports" | "environment" | "volumes" | "cap_add" | "cap_drop";

export type ComposeService = {
  name: string;
  line: number;
  image: string | null;
  build: boolean;
  ports: PortBinding[];
  environment: Record<string, Located<string>>;
  command: Located<string> | null;
  entrypoint: Located<string> | null;
  volumes: Located<string>[];
  privileged: Located<boolean> | null;
  networkMode: Located<string> | null;
  pid: Located<string> | null;
  capAdd: Located<string>[];
  capDrop: string[];
  /** line of the cap_drop key, if present */
  capDropLine: number | null;
  /** file that declares the service, when files were merged */
  file?: string;
  /** `!reset` / `!override` tags written on merged fields, applied when this file is laid over another */
  tags?: Partial<Record<MergeField, "reset" | "override">>;
};

export type ComposeFile = {
  path: string; // relative
  services: ComposeService[];
  /** every file merged into this one, in order (base first); absent for a single file */
  sources?: string[];
};

export type ScanContext = {
  root: string;
  compose: ComposeFile[];
  dockerfiles: { path: string; lines: string[] }[];
  packageJsons: { path: string; lines: string[]; scripts: Record<string, Located<string>> }[];
  envFiles: { path: string; vars: Record<string, Located<string>> }[];
  caddyfiles: CaddyFile[];
};
