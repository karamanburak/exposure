import { isAlias, isMap, isScalar, isSeq, LineCounter, parseDocument, type Document, type Node, type YAMLMap } from "yaml";
import type { ComposeFile, ComposeService, Located, MergeField, PortBinding } from "../types";

// Docker Compose parser that keeps the source line of every value, so a finding can say
// "docker-compose.yml:14" instead of "somewhere in your compose file".

type Ctx = { lc: LineCounter; doc: Document };

const lineOf = (ctx: Ctx, node: Node | null | undefined): number =>
  node?.range ? ctx.lc.linePos(node.range[0]).line : 0;

const str = (node: unknown): string | null => {
  if (!isScalar(node)) return null;
  return node.value === null || node.value === undefined ? "" : String(node.value);
};

type Pair = { key: string; keyNode: Node; value: unknown };

/**
 * Key/value pairs of a map with YAML merge keys resolved (`<<: *defaults`), the way Compose reads them:
 * merged values come first, keys written in the map itself override them.
 */
function pairs(map: YAMLMap, doc?: Document): Pair[] {
  const own: Pair[] = [];
  const merged: Pair[] = [];
  for (const p of map.items) {
    const raw = isScalar(p.key) ? p.key.value : p.key;
    // with `merge: true` the yaml library marks merge keys with a symbol instead of the string "<<"
    const isMerge = typeof raw === "symbol" || raw === "<<";
    const key = String(raw);
    if (isMerge && doc) {
      const sources = isSeq(p.value) ? p.value.items : [p.value];
      for (const src of sources) {
        const target = isAlias(src) ? src.resolve(doc) : src;
        if (isMap(target)) merged.push(...pairs(target, doc));
      }
    } else own.push({ key, keyNode: p.key as Node, value: p.value });
  }
  const ownKeys = new Set(own.map((p) => p.key));
  return [...merged.filter((p) => !ownKeys.has(p.key)), ...own];
}

/**
 * Short port syntax: "3000", "8000:8000", "127.0.0.1:8001:8001", "127.0.0.1::5000",
 * "[::1]:6001:6001", "6060:6060/udp", "3000-3005:3000-3005".
 */
export function parseShortPort(raw: string, line: number): PortBinding {
  let rest = raw.trim();
  let protocol = "tcp";
  const proto = rest.match(/\/(tcp|udp|sctp)$/i);
  if (proto) {
    protocol = proto[1]!.toLowerCase();
    rest = rest.slice(0, -proto[0].length);
  }
  let hostIp: string | null = null;
  const v6 = rest.match(/^\[([^\]]+)\]:(.*)$/);
  if (v6) {
    hostIp = v6[1]!;
    rest = v6[2]!;
  }
  const parts = rest.split(":");
  if (!v6 && parts.length === 3) {
    hostIp = parts[0] || null;
    parts.shift();
  }
  const [a, b] = parts;
  const published = parts.length === 2 ? a || null : null;
  const target = (parts.length === 2 ? b : a) ?? "";
  if (hostIp === "0.0.0.0" || hostIp === "::") hostIp = null;
  return { hostIp, published, target, protocol, raw, line };
}

function parsePorts(ctx: Ctx, node: unknown): PortBinding[] {
  if (!isSeq(node)) return [];
  const out: PortBinding[] = [];
  for (const item of node.items) {
    const line = lineOf(ctx, item as Node);
    const s = str(item);
    if (s !== null) out.push(parseShortPort(s, line));
    else if (isMap(item)) {
      // long syntax: { target, published, host_ip, protocol }
      const get = (k: string) => str(item.get(k, true));
      const hostIp = get("host_ip");
      out.push({
        hostIp: hostIp && hostIp !== "0.0.0.0" && hostIp !== "::" ? hostIp : null,
        published: get("published"),
        target: get("target") ?? "",
        protocol: (get("protocol") ?? "tcp").toLowerCase(),
        raw: `target: ${get("target")}${get("published") ? `, published: ${get("published")}` : ""}${hostIp ? `, host_ip: ${hostIp}` : ""}`,
        line,
      });
    }
  }
  return out;
}

function parseEnvironment(ctx: Ctx, node: unknown): Record<string, Located<string>> {
  const env: Record<string, Located<string>> = {};
  if (isMap(node)) {
    for (const { key, value, keyNode } of pairs(node)) env[key] = { value: str(value) ?? "", line: lineOf(ctx, keyNode) };
  } else if (isSeq(node)) {
    // list form: - KEY=value
    for (const item of node.items) {
      const s = str(item);
      if (s === null) continue;
      const eq = s.indexOf("=");
      const key = eq === -1 ? s : s.slice(0, eq);
      env[key.trim()] = { value: eq === -1 ? "" : s.slice(eq + 1), line: lineOf(ctx, item as Node) };
    }
  }
  return env;
}

function commandText(ctx: Ctx, node: unknown): Located<string> | null {
  if (node === undefined || node === null) return null;
  const line = lineOf(ctx, node as Node);
  const s = str(node);
  if (s !== null) return { value: s, line };
  if (isSeq(node)) return { value: node.items.map((i) => str(i) ?? "").join(" "), line };
  return null;
}

function stringList(ctx: Ctx, node: unknown): Located<string>[] {
  if (!isSeq(node)) return [];
  return node.items.flatMap((item) => {
    const s = str(item);
    if (s !== null) return [{ value: s, line: lineOf(ctx, item as Node) }];
    // long volume syntax: { type: bind, source: /var/run/docker.sock, target: … }
    if (isMap(item)) {
      const source = str(item.get("source", true));
      const target = str(item.get("target", true));
      return [{ value: `${source ?? ""}:${target ?? ""}`, line: lineOf(ctx, item as Node) }];
    }
    return [];
  });
}

function parseService(ctx: Ctx, name: string, keyNode: Node, node: unknown): ComposeService {
  const svc: ComposeService = {
    name,
    line: lineOf(ctx, keyNode),
    image: null,
    build: false,
    ports: [],
    environment: {},
    command: null,
    entrypoint: null,
    volumes: [],
    privileged: null,
    networkMode: null,
    pid: null,
    capAdd: [],
    capDrop: [],
    capDropLine: null,
  };
  if (!isMap(node)) return svc;
  for (const { key, keyNode: k, value } of pairs(node, ctx.doc)) {
    const line = lineOf(ctx, k);
    switch (key) {
      case "image":
        svc.image = str(value);
        break;
      case "build":
        svc.build = true;
        break;
      case "ports":
        svc.ports = parsePorts(ctx, value);
        break;
      case "environment":
        svc.environment = parseEnvironment(ctx, value);
        break;
      case "command":
        svc.command = commandText(ctx, value);
        break;
      case "entrypoint":
        svc.entrypoint = commandText(ctx, value);
        break;
      case "volumes":
        svc.volumes = stringList(ctx, value);
        break;
      case "privileged":
        svc.privileged = { value: str(value) === "true", line };
        break;
      case "network_mode":
        svc.networkMode = { value: str(value) ?? "", line };
        break;
      case "pid":
        svc.pid = { value: str(value) ?? "", line };
        break;
      case "cap_add":
        svc.capAdd = stringList(ctx, value).map((c) => ({ ...c, value: c.value.toUpperCase() }));
        break;
      case "cap_drop":
        svc.capDrop = stringList(ctx, value).map((c) => c.value.toUpperCase());
        svc.capDropLine = line;
        break;
    }
    // Compose 2.24+: `ports: !reset []` drops what earlier files set, `!override` replaces instead of merging
    const tag = (value as Node | null)?.tag;
    if ((tag === "!reset" || tag === "!override") && MERGE_FIELDS.includes(key as MergeField)) {
      svc.tags = { ...svc.tags, [key]: tag.slice(1) };
    }
  }
  return svc;
}

const MERGE_FIELDS: MergeField[] = ["ports", "environment", "volumes", "cap_add", "cap_drop"];

export function parseCompose(source: string, path: string): ComposeFile {
  const lc = new LineCounter();
  const doc = parseDocument(source, { lineCounter: lc, uniqueKeys: false, merge: true });
  const ctx: Ctx = { lc, doc };
  const services: ComposeService[] = [];
  const root = doc.contents;
  if (isMap(root)) {
    const svcNode = root.get("services", true);
    if (isMap(svcNode)) {
      for (const { key, keyNode, value } of pairs(svcNode, doc)) {
        const svc = isAlias(value) ? value.resolve(doc) : value;
        services.push(parseService(ctx, key, keyNode, svc));
      }
    }
  }
  return { path, services };
}

/** Compose files can pull defaults from the shell: "${GF_PASSWORD:-admin}" → default "admin". */
export function interpolationDefault(value: string): string | null {
  const m = value.match(/^\$\{[A-Za-z_][A-Za-z0-9_]*:?-([^}]*)\}$/);
  return m ? m[1]! : null;
}

export const isInterpolated = (value: string) => /\$\{?[A-Za-z_]/.test(value);
