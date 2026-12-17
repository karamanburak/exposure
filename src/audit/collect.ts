// The file system side of `exposure audit --from <dir>`: reads output that was collected on a server.
//
//   <dir>/ss.txt                 ss -tulnp                            required
//   <dir>/docker-inspect.json    docker inspect $(docker ps -q)       required (empty when no container runs)
//   <dir>/ufw.txt                ufw status verbose
//   <dir>/iptables.txt           iptables-save
//   <dir>/ip6tables.txt          ip6tables-save
//   <dir>/compose/…              the server's compose files under the absolute path they have there:
//                                /srv/shop/docker-compose.yml → <dir>/compose/srv/shop/docker-compose.yml
//
// Docker's compose labels name the files by absolute path, so keeping that path is what lets a door be matched
// to its line without asking which project a file belongs to.

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import type { SourceFile } from "../core";
import { AUDIT_FILES } from "../rules/audit";
import type { AuditSources } from "./run";

export const COMPOSE_DIR = "compose";

/** The folder is not an audit folder: a required file is missing. */
export class AuditInputError extends Error {}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir).sort()) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walk(full));
    else out.push(full);
  }
  return out;
}

export function readAuditDir(dir: string): AuditSources {
  const file = (name: string) => path.join(dir, name);
  const optional = (name: string) => (existsSync(file(name)) ? readFileSync(file(name), "utf8") : undefined);
  const required = (name: string, command: string) => {
    if (!existsSync(file(name))) throw new AuditInputError(`${name} not found in ${dir}. Collect it on the server with: ${command} > ${name}`);
    return readFileSync(file(name), "utf8");
  };

  const composeRoot = file(COMPOSE_DIR);
  const composeFiles: SourceFile[] =
    existsSync(composeRoot) && statSync(composeRoot).isDirectory()
      ? walk(composeRoot).map((full) => ({ path: "/" + path.relative(composeRoot, full).split(path.sep).join("/"), content: readFileSync(full, "utf8") }))
      : [];

  return {
    ss: required(AUDIT_FILES.ss, "ss -tulnp"),
    docker: required(AUDIT_FILES.docker, "docker inspect $(docker ps -q)"),
    ufw: optional(AUDIT_FILES.ufw),
    iptables: optional(AUDIT_FILES.iptables),
    ip6tables: optional(AUDIT_FILES.ip6tables),
    composeFiles,
  };
}
