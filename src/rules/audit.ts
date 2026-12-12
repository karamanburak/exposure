import type { Door } from "../audit/doors";
import type { Verdict } from "../audit/firewall";
import { SEVERITY_ORDER, type Finding, type Rule, type Severity } from "../types";

// Rules over a running server: the door map with the firewall's verdict on each door. They report what is really
// reachable, so a finding here is a fact about the machine, not a risk in a file.

/** The files `exposure audit` collects, by the name they have in an `--from` directory. */
export const AUDIT_FILES = {
  ss: "ss.txt",
  docker: "docker-inspect.json",
  ufw: "ufw.txt",
  iptables: "iptables.txt",
  ip6tables: "ip6tables.txt",
} as const;

export type AuditedDoor = { door: Door; verdict: Verdict };

export type AuditContext = { doors: AuditedDoor[] };

/**
 * One port of one owner, over every address it is published on (0.0.0.0 and ::), so a port open on both families
 * is one finding. `worst` is the most open of its verdicts.
 */
type Group = { doors: AuditedDoor[]; worst: AuditedDoor };

const OPENNESS = { public: 4, unknown: 3, restricted: 2, blocked: 1, local: 0 } as const;

function groups(ctx: AuditContext): Group[] {
  const byKey = new Map<string, AuditedDoor[]>();
  for (const d of ctx.doors) {
    const owner = d.door.container?.id ?? `host:${d.door.processes.map((p) => p.pid).join(",")}`;
    const key = [owner, d.door.port, d.door.protocol].join("\0");
    byKey.set(key, [...(byKey.get(key) ?? []), d]);
  }
  return [...byKey.values()].map((doors) => ({
    doors,
    worst: doors.reduce((a, b) => (OPENNESS[b.verdict.reach] > OPENNESS[a.verdict.reach] ? b : a)),
  }));
}

const publicDoors = (g: Group) => g.doors.filter((d) => d.verdict.reach === "public");
const addresses = (doors: AuditedDoor[]) => [...new Set(doors.map((d) => d.door.address))].join(" and ");
const portLabel = (door: Door) => `${door.port}/${door.protocol}`;

function owner(door: Door): string {
  if (door.container) return `container "${door.container.name}"${door.container.compose ? ` (service "${door.container.compose.service}")` : ""}`;
  const names = [...new Set(door.processes.map((p) => p.name))];
  return names.length ? `"${names.join(", ")}" on the host` : "an unknown program";
}

/** Where a finding points: the compose line when there is one, else the collected output that shows the door. */
function location(door: Door): Pick<Finding, "file" | "line" | "evidence" | "service"> {
  const service = door.container?.compose?.service ?? door.container?.name;
  const o = door.origin;
  if (o.kind === "compose") return { file: o.file, line: o.line, evidence: o.raw, service };
  if (o.kind === "drift") return { file: o.file, line: o.serviceLine, evidence: `${service}: ${door.address}:${door.port}->${door.containerPort}/${door.protocol}`, service };
  if (door.listener) return { file: AUDIT_FILES.ss, line: door.listener.line, evidence: door.listener.raw, service };
  return { file: AUDIT_FILES.docker, line: 1, evidence: `${door.container?.name}: ${door.address}:${door.port}->${door.containerPort}/${door.protocol}`, service };
}

const quote = (s: string) => `"${s}"`;

/** `ports:` entry bound to localhost, keeping the host and container ports. */
const localBinding = (door: Door) => quote(`127.0.0.1:${door.port}:${door.containerPort ?? door.port}${door.protocol === "tcp" ? "" : `/${door.protocol}`}`);

/** A DOCKER-USER rule that closes the port for everyone but `allowed`, matched on the port the client used. */
function dockerUserRule(door: Door, allowed: string[]): string {
  const base = `iptables -I DOCKER-USER -p ${door.protocol} -m conntrack --ctorigdstport ${door.port} --ctdir ORIGINAL`;
  // -I puts each rule at the top, so the DROP goes in first and the exceptions land above it
  return [`${base} -j DROP`, ...allowed.map((src) => `${base} -s ${src} -j RETURN`)].join("\n  ");
}

function bindFix(door: Door): string {
  const o = door.origin;
  if (o.kind === "manual") return `Start it again bound to localhost and reach it through an SSH tunnel:\n  docker run -p ${localBinding(door).slice(1, -1)} …`;
  const where = o.kind === "compose" || o.kind === "drift" ? ` in ${o.file}` : "";
  return `Bind it to localhost${where} and reach it through an SSH tunnel:\n  ports:\n    - ${localBinding(door)}`;
}

const severityFor = (door: Door, fallback: Severity): Severity => {
  const s = door.service?.exposed;
  return s && SEVERITY_ORDER.indexOf(s) < SEVERITY_ORDER.indexOf(fallback) ? s : fallback;
};

const denied = (v: Verdict) => v.ufw !== null && (v.ufw.action === "deny" || v.ufw.action === "reject");
const isBypass = (d: AuditedDoor) => d.verdict.reach === "public" && d.verdict.path === "docker" && denied(d.verdict);

export const dockerBypassesUfw: Rule<AuditContext> = {
  id: "EXP101",
  title: "Docker publishes a port that UFW denies",
  check: (ctx) =>
    groups(ctx).flatMap((g) => {
      const bypassed = g.doors.filter(isBypass);
      if (!bypassed.length) return [];
      const { door, verdict } = bypassed[0]!;
      const ufw = verdict.ufw!;
      const intent = ufw.rule ? `UFW denies it ("${ufw.rule.raw.replace(/\s{2,}/g, " ")}")` : "UFW's default policy denies it";
      const allowedFrom = ufw.allowedFrom.length ? ` UFW meant it for ${ufw.allowedFrom.join(", ")} only.` : "";
      const what = door.service ? `${door.service.label} on ${portLabel(door)}` : `Port ${portLabel(door)}`;
      return [
        {
          rule: "EXP101",
          severity: severityFor(door, "high"),
          title: `${what} is open to the internet although UFW denies it`,
          detail:
            `${intent}, but Docker forwards the connection to ${owner(door)} before UFW is asked: ` +
            `the packet is translated in nat PREROUTING and accepted in FORWARD by "${verdict.decidedBy}". ` +
            `Open on ${addresses(bypassed)}.${allowedFrom}${door.service ? ` ${door.service.why}` : ""}`,
          ...location(door),
          fix:
            `${bindFix(door)}\nor, if it has to stay published, close it where Docker's traffic passes (DOCKER-USER sees the container port, so match the original one):\n  ${dockerUserRule(door, ufw.allowedFrom)}\n` +
            `A rule added with iptables is gone after a reboot: put it in /etc/ufw/after.rules, or use ufw-docker.`,
        },
      ];
    }),
};

export const sensitiveServicePublic: Rule<AuditContext> = {
  id: "EXP102",
  title: "Sensitive service reachable from the internet",
  check: (ctx) =>
    groups(ctx).flatMap((g) => {
      const open = publicDoors(g).filter((d) => !isBypass(d));
      if (!open.length || g.doors.some(isBypass)) return [];
      const { door, verdict } = open[0]!;
      if (!door.service) return [];
      const why = verdict.ufw === null ? "No active UFW decides on it" : `UFW allows it${verdict.ufw.rule ? ` ("${verdict.ufw.rule.raw.replace(/\s{2,}/g, " ")}")` : ""}`;
      return [
        {
          rule: "EXP102",
          severity: door.service.exposed,
          title: `${door.service.label} on ${portLabel(door)} is reachable from the internet`,
          detail: `${door.service.why} ${why}, and the firewall lets a new connection through to ${owner(door)} ("${verdict.decidedBy}"). Open on ${addresses(open)}.`,
          ...location(door),
          fix: door.container
            ? `${bindFix(door)}\nor remove the port mapping if only other containers need it.`
            : `Make it listen on 127.0.0.1 only, or close the port: ufw deny ${portLabel(door)}`,
        },
      ];
    }),
};

export const drift: Rule<AuditContext> = {
  id: "EXP103",
  title: "Running container differs from its compose files",
  check: (ctx) =>
    groups(ctx).flatMap((g) => {
      const { door, verdict } = g.worst;
      const o = door.origin;
      const exposed = verdict.reach === "public" || verdict.reach === "unknown";
      if (o.kind === "drift") {
        return [
          {
            rule: "EXP103",
            severity: exposed && door.service ? "high" : "medium",
            title: `"${o.service}" publishes ${portLabel(door)}, but its compose files do not`,
            detail:
              `The running container has ${addresses(g.doors)}:${door.port} open; none of ${o.files.join(", ")} asks for it. ` +
              `It was started from an older version of the files, or changed by hand, and the next \`docker compose up\` will quietly change it again. Firewall: ${verdict.reach}.`,
            ...location(door),
            fix: `Recreate it from the files so the server matches them:\n  docker compose up -d --force-recreate ${o.service}\nor add the port to the compose file if it is meant to be there.`,
          },
        ];
      }
      // the file asks for one address, the container listens on all of them
      if (o.kind === "compose" && o.hostIp !== null && door.scope === "all" && g.doors.every((d) => d.door.scope === "all")) {
        return [
          {
            rule: "EXP103",
            severity: exposed ? severityFor(door, "medium") : "medium",
            title: `"${door.container?.compose?.service}" listens on ${door.address}:${door.port}, its compose file says ${o.hostIp}`,
            detail: `The line asks for ${o.hostIp} only, but the running container was created before that change and still publishes the port on every interface. Firewall: ${verdict.reach}.`,
            ...location(door),
            fix: `Recreate the container so the binding takes effect:\n  docker compose up -d --force-recreate ${door.container?.compose?.service}`,
          },
        ];
      }
      return [];
    }),
};

export const unknownPublicPort: Rule<AuditContext> = {
  id: "EXP104",
  title: "Public port with no known source",
  check: (ctx) =>
    groups(ctx).flatMap((g) => {
      const open = publicDoors(g);
      if (!open.length) return [];
      const { door, verdict } = open[0]!;
      const manual = door.origin.kind === "manual";
      const hidden = door.origin.kind === "host" && door.processes.length === 0;
      if (!manual && !hidden) return [];
      return [
        {
          rule: "EXP104",
          severity: severityFor(door, "medium"),
          title: manual ? `Container "${door.container!.name}" publishes ${portLabel(door)} and no file records it` : `Port ${portLabel(door)} is open and its owner is not known`,
          detail: manual
            ? `It was started with \`docker run\`, not compose, so no file in the project says this door exists and nothing will close it. Open on ${addresses(open)} ("${verdict.decidedBy}").`
            : `ss could not see which program holds it, which means it ran without root. Open on ${addresses(open)} ("${verdict.decidedBy}").`,
          ...location(door),
          fix: manual
            ? `Move it into a compose file, bound to localhost if it does not need to be public, or stop it:\n  docker rm -f ${door.container!.name}`
            : `Collect again as root (sudo exposure audit) to see the owner, then close the port if nothing should be there:\n  ufw deny ${portLabel(door)}`,
        },
      ];
    }),
};

export const AUDIT_RULES: Rule<AuditContext>[] = [dockerBypassesUfw, sensitiveServicePublic, drift, unknownPublicPort];

export function runAuditRules(ctx: AuditContext): Finding[] {
  return AUDIT_RULES.flatMap((r) => r.check(ctx)).sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) || a.file.localeCompare(b.file) || a.line - b.line,
  );
}
