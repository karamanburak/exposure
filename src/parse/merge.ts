import type { ComposeFile, ComposeService, Located, MergeField, PortBinding } from "../types";

// Lays compose files over each other the way `docker compose -f a.yml -f b.yml` does
// (https://docs.docker.com/reference/compose-file/merge/):
//   - single values (image, command, privileged, network_mode, …): the later file wins
//   - environment: merged by variable name, the later file wins
//   - ports, cap_add, cap_drop: added up, duplicates removed
//   - volumes: added up, a later mount on the same container path replaces the earlier one
//   - `!reset` empties a field, `!override` replaces it instead of merging
// Every value keeps the file it came from, so findings point at the file that wrote it.

/** Marks every located value in a file with that file's path. */
function stamp(file: ComposeFile): ComposeFile {
  const f = file.path;
  const loc = <T>(l: Located<T> | null) => (l ? { ...l, file: f } : null);
  return {
    ...file,
    services: file.services.map((s) => ({
      ...s,
      file: f,
      ports: s.ports.map((p) => ({ ...p, file: f })),
      environment: Object.fromEntries(Object.entries(s.environment).map(([k, v]) => [k, { ...v, file: f }])),
      command: loc(s.command),
      entrypoint: loc(s.entrypoint),
      volumes: s.volumes.map((v) => ({ ...v, file: f })),
      privileged: loc(s.privileged),
      networkMode: loc(s.networkMode),
      pid: loc(s.pid),
      capAdd: s.capAdd.map((c) => ({ ...c, file: f })),
    })),
  };
}

/** Earlier entries first; a later entry with the same key replaces the earlier one in place of appending twice. */
function addUp<T>(base: T[], over: T[], key: (x: T) => string): T[] {
  const overKeys = new Set(over.map(key));
  return [...base.filter((x) => !overKeys.has(key(x))), ...over];
}

const portKey = (p: PortBinding) => `${p.hostIp ?? ""}|${p.published ?? ""}|${p.target}|${p.protocol}`;
// "src:/data:ro" and "/data" both mount at /data
const volumeTarget = (v: Located<string>) => {
  const parts = v.value.split(":");
  return parts.length >= 2 ? parts[1]! : parts[0]!;
};

function field<T>(mode: "reset" | "override" | undefined, base: T, over: T, merge: (a: T, b: T) => T): T {
  return mode ? over : merge(base, over);
}

function mergeService(base: ComposeService, over: ComposeService): ComposeService {
  const tag = (f: MergeField) => over.tags?.[f];
  return {
    ...base,
    image: over.image ?? base.image,
    build: base.build || over.build,
    command: over.command ?? base.command,
    entrypoint: over.entrypoint ?? base.entrypoint,
    privileged: over.privileged ?? base.privileged,
    networkMode: over.networkMode ?? base.networkMode,
    pid: over.pid ?? base.pid,
    ports: field(tag("ports"), base.ports, over.ports, (a, b) => addUp(a, b, portKey)),
    environment: field(tag("environment"), base.environment, over.environment, (a, b) => ({ ...a, ...b })),
    volumes: field(tag("volumes"), base.volumes, over.volumes, (a, b) => addUp(a, b, volumeTarget)),
    capAdd: field(tag("cap_add"), base.capAdd, over.capAdd, (a, b) => addUp(a, b, (c) => c.value)),
    capDrop: field(tag("cap_drop"), base.capDrop, over.capDrop, (a, b) => addUp(a, b, (c) => c)),
    capDropLine: over.capDropLine ?? base.capDropLine,
    tags: undefined,
  };
}

/** Merges compose files in order (base first) into one, as Compose would run them. */
export function mergeCompose(files: ComposeFile[]): ComposeFile {
  const [first, ...rest] = files.map(stamp);
  if (!first) throw new Error("mergeCompose needs at least one file");
  const services = new Map<string, ComposeService>(first.services.map((s) => [s.name, { ...s, tags: undefined }]));
  for (const file of rest) {
    for (const svc of file.services) {
      const base = services.get(svc.name);
      services.set(svc.name, base ? mergeService(base, svc) : { ...svc, tags: undefined });
    }
  }
  return { path: first.path, services: [...services.values()], sources: files.map((f) => f.path) };
}
