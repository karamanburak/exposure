// Reader for `docker inspect` output (a JSON array, one object per container): which host ports each container
// publishes, on which address, and which compose project, service and file it came from. Compose writes that
// origin into labels on every container it starts, which is how the door map gets back to a file and a line.
//
// Only what the audit needs is read; the rest of the (large) inspect object is ignored.

import { familyOf, scopeOf, type Family, type Scope } from "./address";
import { AuditParseError } from "./ss";

export type PublishedPort = {
  /** port inside the container */
  containerPort: number;
  protocol: string;
  /** host address Docker bound, "0.0.0.0" / "::" for all interfaces */
  hostIp: string;
  hostPort: number;
  family: Family;
  scope: Scope;
};

export type ComposeOrigin = {
  project: string;
  service: string;
  /** absolute paths on the server, in the order compose merged them */
  configFiles: string[];
  workingDir: string | null;
  /** a container started with `docker compose run`, not part of the running stack */
  oneoff: boolean;
};

export type Container = {
  id: string;
  /** without the leading slash Docker adds */
  name: string;
  image: string;
  running: boolean;
  /** "bridge", "host", "none", "container:<id>" or a user network */
  networkMode: string;
  /** null for a container started outside compose (`docker run`) */
  compose: ComposeOrigin | null;
  published: PublishedPort[];
  /** container ports that are exposed but not published on the host, e.g. "6379/tcp" */
  unpublished: string[];
  /** address on each network, used later to match DNAT rules to containers */
  networks: { name: string; ip: string | null }[];
};

type Json = Record<string, unknown>;
const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** "5432/tcp" → port and protocol; Docker leaves the protocol out for TCP in some versions. */
function parsePortKey(key: string): { port: number; protocol: string } | null {
  const m = key.match(/^(\d+)(?:\/(\w+))?$/);
  return m ? { port: Number(m[1]), protocol: m[2] ?? "tcp" } : null;
}

function parseContainer(c: Json, index: number): Container {
  const id = str(c.Id);
  if (!id) throw new AuditParseError(`docker inspect output, entry ${index + 1}: no Id, is this \`docker inspect\` of a container?`);
  const config = obj(c.Config);
  const host = obj(c.HostConfig);
  const net = obj(c.NetworkSettings);
  const labels = obj(config.Labels);
  const label = (k: string) => str(labels[`com.docker.compose.${k}`]);

  const published: PublishedPort[] = [];
  const unpublished: string[] = [];
  for (const [key, bindings] of Object.entries(obj(net.Ports))) {
    const parsed = parsePortKey(key);
    if (!parsed) continue;
    if (!Array.isArray(bindings) || bindings.length === 0) {
      unpublished.push(key);
      continue;
    }
    for (const b of bindings) {
      const hostPort = Number(str(obj(b).HostPort));
      if (!Number.isInteger(hostPort) || hostPort <= 0) continue;
      // an empty HostIp means all interfaces, as in `-p 5432:5432`
      const hostIp = str(obj(b).HostIp) || "0.0.0.0";
      published.push({ containerPort: parsed.port, protocol: parsed.protocol, hostIp, hostPort, family: familyOf(hostIp), scope: scopeOf(hostIp) });
    }
  }

  const project = label("project");
  const service = label("service");
  return {
    id,
    name: (str(c.Name) ?? id.slice(0, 12)).replace(/^\//, ""),
    image: str(config.Image) ?? str(c.Image) ?? "",
    running: obj(c.State).Running === true,
    networkMode: str(host.NetworkMode) ?? "default",
    compose:
      project && service
        ? {
            project,
            service,
            configFiles: (label("project.config_files") ?? "").split(",").filter(Boolean),
            workingDir: label("project.working_dir"),
            oneoff: label("oneoff") === "True",
          }
        : null,
    published,
    unpublished,
    networks: Object.entries(obj(net.Networks)).map(([name, n]) => ({ name, ip: str(obj(n).IPAddress) || null })),
  };
}

export function parseDockerInspect(output: string): Container[] {
  if (!output.trim()) return [];
  let data: unknown;
  try {
    data = JSON.parse(output);
  } catch (e) {
    throw new AuditParseError(`docker inspect output is not JSON: ${(e as Error).message}`);
  }
  if (!Array.isArray(data)) throw new AuditParseError("docker inspect output should be a JSON array of containers");
  return data.map((c, i) => parseContainer(obj(c), i));
}
