// The door map: every port this machine answers on, joined from three sources.
//
//   ss              what is listening, on which address, held by which process
//   docker inspect  which container published that port, and which compose project and service started it
//   compose files   the file and line that asked for it (read from the paths in the compose labels)
//
// A door can come from either side. Most published ports show up in ss as a docker-proxy socket, but with
// `"userland-proxy": false` Docker forwards the port with iptables alone and nothing listens; the port is still
// open, so containers are a source of doors on their own and not only a label on ss lines.

import { identify, type ServiceKind } from "../knowledge";
import { isInterpolated } from "../parse/compose";
import { mergeCompose } from "../parse/merge";
import type { ComposeFile, PortBinding } from "../types";
import type { Family, Scope } from "./address";
import type { Container, PublishedPort } from "./docker";
import type { Listener, SocketProcess } from "./ss";

/** Where a door comes from. */
export type Origin =
  /** the compose line that publishes it */
  | { kind: "compose"; file: string; line: number; raw: string; /** host address the line asks for, null for all */ hostIp: string | null }
  /** the compose files were read, but none of them publishes this port: the running container differs from them */
  | { kind: "drift"; files: string[]; service: string; /** the file that declares the service */ file: string; serviceLine: number }
  /** started by compose, but its files were not available to read */
  | { kind: "compose-unread"; files: string[]; service: string }
  /** a container started by hand (`docker run`) */
  | { kind: "manual" }
  /** not a container: a program on the host */
  | { kind: "host" };

export type Door = {
  protocol: string;
  port: number;
  /** "0.0.0.0", "::", "*", "127.0.0.1" */
  address: string;
  family: Family;
  scope: Scope;
  container: Container | null;
  /** port inside the container, when a container answers */
  containerPort: number | null;
  /** owners according to ss; empty when ss ran without root or nothing listens (no userland proxy) */
  processes: SocketProcess[];
  /** the ss line, null when the port is open without a listening socket */
  listener: Listener | null;
  origin: Origin;
  /** what runs behind it, from image and container port (or the port alone on the host) */
  service: ServiceKind | null;
};

export type DoorMapInput = {
  listeners: Listener[];
  containers: Container[];
  /** compose files read from the server, keyed by the absolute path in the compose labels */
  composeFiles?: Map<string, ComposeFile>;
};

/** ss prints "*" for a socket on every address of both families; Docker writes the address it bound. */
function sameAddress(listener: Listener, port: PublishedPort): boolean {
  if (listener.address === port.hostIp) return true;
  return listener.address === "*" && port.scope === "all";
}

function publishes(binding: PortBinding, port: PublishedPort): boolean {
  if (binding.protocol !== port.protocol) return false;
  const published = binding.published;
  if (published && !isInterpolated(published)) {
    const [from, to] = published.split("-").map(Number);
    return port.hostPort >= from! && port.hostPort <= (to ?? from!);
  }
  // "${DB_PORT:-5432}:5432" or a random host port: only the container side can be compared
  const [from, to] = binding.target.split("-").map(Number);
  return port.containerPort >= from! && port.containerPort <= (to ?? from!);
}

function originOf(container: Container, port: PublishedPort, composeFiles: Map<string, ComposeFile>): Origin {
  const c = container.compose;
  if (!c) return { kind: "manual" };
  const files = c.configFiles.map((f) => composeFiles.get(f));
  if (!files.length || files.some((f) => !f)) return { kind: "compose-unread", files: c.configFiles, service: c.service };
  const merged = files.length === 1 ? files[0]! : mergeCompose(files as ComposeFile[]);
  const svc = merged.services.find((s) => s.name === c.service);
  const binding = svc?.ports.find((b) => publishes(b, port));
  if (!svc || !binding) return { kind: "drift", files: c.configFiles, service: c.service, file: svc?.file ?? merged.path, serviceLine: svc?.line ?? 1 };
  return { kind: "compose", file: binding.file ?? merged.path, line: binding.line, raw: binding.raw, hostIp: binding.hostIp };
}

export function doorMap({ listeners, containers, composeFiles = new Map() }: DoorMapInput): Door[] {
  const doors: Door[] = [];
  const claimed = new Set<Listener>();

  for (const container of containers) {
    if (!container.running) continue;
    for (const port of container.published) {
      const listener = listeners.find((l) => !claimed.has(l) && l.protocol === port.protocol && l.port === port.hostPort && sameAddress(l, port));
      if (listener) claimed.add(listener);
      doors.push({
        protocol: port.protocol,
        port: port.hostPort,
        address: port.hostIp,
        family: port.family,
        scope: port.scope,
        container,
        containerPort: port.containerPort,
        processes: listener?.processes ?? [],
        listener: listener ?? null,
        origin: originOf(container, port, composeFiles),
        service: identify(container.image, String(port.containerPort)),
      });
    }
  }

  for (const listener of listeners) {
    if (claimed.has(listener)) continue;
    doors.push({
      protocol: listener.protocol,
      port: listener.port,
      address: listener.address,
      family: listener.family,
      scope: listener.scope,
      container: null,
      containerPort: null,
      processes: listener.processes,
      listener,
      origin: { kind: "host" },
      service: identify(null, String(listener.port)),
    });
  }

  const familyRank = (f: Family) => (f === 4 ? 0 : f === 6 ? 1 : 2);
  return doors.sort((a, b) => a.port - b.port || a.protocol.localeCompare(b.protocol) || familyRank(a.family) - familyRank(b.family));
}
