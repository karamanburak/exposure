import { DEBUGGER_PATTERNS, DEFAULT_CREDENTIALS, identify, INSECURE_SETTINGS, isProxyImage } from "../knowledge";
import { interpolationDefault, isInterpolated } from "../parse/compose";
import type { ComposeFile, ComposeService, Finding, Rule, ScanContext } from "../types";

// Rules over Docker Compose files. Each rule is a pure function of the parsed files.

const each = (ctx: ScanContext, fn: (file: ComposeFile, svc: ComposeService) => Finding[]) =>
  ctx.compose.flatMap((file) => file.services.flatMap((svc) => fn(file, svc)));

const DOCKER_BYPASSES_UFW =
  "Ports published by Docker skip UFW and most host firewalls, so a firewall on the server does not protect this.";

const localBinding = (published: string | null, target: string) => `"127.0.0.1:${published ?? target}:${target}"`;

export const exposedService: Rule<ScanContext> = {
  id: "EXP001",
  title: "Sensitive service published on all interfaces",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      svc.ports.flatMap((p) => {
        if (p.hostIp !== null) return [];
        const kind = identify(svc.image, p.target);
        if (!kind) return [];
        return [
          {
            rule: "EXP001",
            severity: kind.exposed,
            title: `${kind.label} is reachable from the internet`,
            detail: `${kind.why} ${DOCKER_BYPASSES_UFW}`,
            file: p.file ?? file.path,
            line: p.line,
            service: svc.name,
            evidence: p.raw,
            fix: `Bind it to localhost and reach it through an SSH tunnel:\n  ports:\n    - ${localBinding(p.published, p.target)}\nor remove the port mapping if only other containers need it.`,
          },
        ];
      }),
    ),
};

export const publicPort: Rule<ScanContext> = {
  id: "EXP002",
  title: "Port published on all interfaces",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      svc.ports.flatMap((p) => {
        if (p.hostIp !== null || identify(svc.image, p.target)) return [];
        // a reverse proxy on 80/443 is the one door that should be open
        if (isProxyImage(svc.image) && ["80", "443"].includes(p.target)) return [];
        return [
          {
            rule: "EXP002",
            severity: "low" as const,
            title: `Port ${p.published ?? p.target} of "${svc.name}" is published on all interfaces`,
            detail: `Every published port is a door. If this service is meant to be public, put it behind your reverse proxy (TLS, one entry point); otherwise keep it on localhost. ${DOCKER_BYPASSES_UFW}`,
            file: p.file ?? file.path,
            line: p.line,
            service: svc.name,
            evidence: p.raw,
            fix: `ports:\n    - ${localBinding(p.published, p.target)}`,
          },
        ];
      }),
    ),
};

export const debuggerInCompose: Rule<ScanContext> = {
  id: "EXP003",
  title: "Debugger listening on all interfaces",
  check: (ctx) =>
    each(ctx, (file, svc) => {
      const sources = [svc.command, svc.entrypoint, svc.environment.NODE_OPTIONS, svc.environment.JAVA_TOOL_OPTIONS].filter(
        (s): s is NonNullable<typeof s> => Boolean(s),
      );
      return sources.flatMap((src) =>
        DEBUGGER_PATTERNS.filter((d) => d.re.test(src.value)).map((d) => ({
          rule: "EXP003",
          severity: "critical" as const,
          title: `${d.label} in "${svc.name}"`,
          detail:
            "A debugger accepts unauthenticated connections and can execute code. Listening on 0.0.0.0 makes that available to anyone who can reach the port.",
          file: src.file ?? file.path,
          line: src.line,
          service: svc.name,
          evidence: src.value.match(d.re)![0],
          fix: "Remove the debug flag from images that run on servers. For local debugging bind to 127.0.0.1 (e.g. --inspect=127.0.0.1:9229) and use an SSH tunnel.",
        })),
      );
    }),
};

/** A well-known default password, also when it is the fallback of ${VAR:-default}. */
export function defaultPassword(key: string, value: string) {
  const cred = DEFAULT_CREDENTIALS.find((c) => c.variable.test(key));
  if (!cred) return null;
  const effective = interpolationDefault(value) ?? (isInterpolated(value) ? null : value);
  if (effective === null || !cred.values.includes(effective.toLowerCase())) return null;
  return { cred, effective };
}

/** Settings that switch security off, also when they are the fallback of ${VAR:-default}. */
export function securityOff(key: string, value: string) {
  const effective = (interpolationDefault(value) ?? value).trim().toLowerCase();
  return INSECURE_SETTINGS.filter((s) => s.variable.test(key) && s.values.test(effective));
}

export const defaultCredentials: Rule<ScanContext> = {
  id: "EXP004",
  title: "Well-known default password",
  check: (ctx) => {
    const findings: Finding[] = [];
    const test = (key: string, value: string, file: string, line: number, service?: string) => {
      const found = defaultPassword(key, value);
      if (!found) return;
      const { cred, effective } = found;
      findings.push({
        rule: "EXP004",
        severity: "high",
        title: `${cred.service} uses a default password`,
        detail: `"${effective}" is the first password anyone tries. Bots try default credentials on every login page they find.`,
        file,
        line,
        service,
        evidence: `${key}=${value}`,
        fix: service
          ? `Generate a strong secret and pass it in without a default:\n  ${key}: \${${key}:?set ${key}}`
          : `Replace it with a long random value (e.g. openssl rand -base64 32) and keep this file out of git.`,
      });
    };
    each(ctx, (file, svc) => {
      for (const [k, v] of Object.entries(svc.environment)) test(k, v.value, v.file ?? file.path, v.line, svc.name);
      return [];
    });
    for (const env of ctx.envFiles) for (const [k, v] of Object.entries(env.vars)) test(k, v.value, env.path, v.line);
    return findings;
  },
};

export const dockerSocket: Rule<ScanContext> = {
  id: "EXP005",
  title: "Docker socket mounted into a container",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      svc.volumes
        .filter((v) => v.value.includes("docker.sock"))
        .map((v) => ({
          rule: "EXP005",
          severity: "high" as const,
          title: `"${svc.name}" can control the Docker host`,
          detail:
            "Access to the Docker socket is root on the host: the container can start privileged containers and read every volume. Mounting it read-only does not change that.",
          file: v.file ?? file.path,
          line: v.line,
          service: svc.name,
          evidence: v.value,
          fix: "Remove the mount, or put a filtering proxy in between (e.g. tecnativa/docker-socket-proxy) that only allows the API calls this service needs.",
        })),
    ),
};

export const privileged: Rule<ScanContext> = {
  id: "EXP006",
  title: "Privileged container",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      svc.privileged?.value
        ? [
            {
              rule: "EXP006",
              severity: "high" as const,
              title: `"${svc.name}" runs privileged`,
              detail: "A privileged container has nearly all host capabilities and device access; escaping to the host is trivial.",
              file: svc.privileged.file ?? file.path,
              line: svc.privileged.line,
              service: svc.name,
              evidence: "privileged: true",
              fix: "Remove privileged: true and add only the capabilities the service really needs with cap_add.",
            },
          ]
        : [],
    ),
};

export const hostNamespaces: Rule<ScanContext> = {
  id: "EXP007",
  title: "Container shares the host network or process namespace",
  check: (ctx) =>
    each(ctx, (file, svc) => {
      const out: Finding[] = [];
      if (svc.networkMode?.value === "host")
        out.push({
          rule: "EXP007",
          severity: "medium",
          title: `"${svc.name}" uses the host network`,
          detail:
            "With network_mode: host, port mappings are ignored: every port the process opens is opened directly on the server's interfaces.",
          file: svc.networkMode.file ?? file.path,
          line: svc.networkMode.line,
          service: svc.name,
          evidence: "network_mode: host",
          fix: "Use the default bridge network and publish only the ports you need, bound to 127.0.0.1.",
        });
      if (svc.pid?.value === "host")
        out.push({
          rule: "EXP007",
          severity: "medium",
          title: `"${svc.name}" sees every process on the host`,
          detail: "pid: host lets the container see and signal all host processes, and read their environment in some setups.",
          file: svc.pid.file ?? file.path,
          line: svc.pid.line,
          service: svc.name,
          evidence: "pid: host",
          fix: "Remove pid: host unless this is a monitoring agent that needs it.",
        });
      return out;
    }),
};

const DANGEROUS_CAPS: Record<string, "high" | "medium"> = { ALL: "high", SYS_ADMIN: "high", SYS_PTRACE: "medium", NET_ADMIN: "medium", SYS_MODULE: "high", DAC_READ_SEARCH: "medium" };

export const dangerousCapabilities: Rule<ScanContext> = {
  id: "EXP008",
  title: "Dangerous Linux capability added",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      svc.capAdd
        .filter((c) => DANGEROUS_CAPS[c.value.replace(/^CAP_/, "")])
        .map((c) => ({
          rule: "EXP008",
          severity: DANGEROUS_CAPS[c.value.replace(/^CAP_/, "")]!,
          title: `"${svc.name}" adds ${c.value}`,
          detail: `${c.value} gives the container powers close to root on the host and is a common container-escape path.`,
          file: c.file ?? file.path,
          line: c.line,
          service: svc.name,
          evidence: `cap_add: ${c.value}`,
          fix: "Remove it, or replace it with the narrowest capability that does the job.",
        })),
    ),
};

export const netRawNotDropped: Rule<ScanContext> = {
  id: "EXP009",
  title: "Containers keep NET_RAW",
  check: (ctx) => {
    // One finding per file that declares such services. With overlays a base file is part of several stacks
    // (dev override, prod variant), and a service may be declared in the override: group by the declaring file.
    const byFile = new Map<string, Map<string, number>>();
    for (const file of ctx.compose) {
      for (const s of file.services) {
        if (s.capDrop.includes("ALL") || s.capDrop.includes("NET_RAW") || s.networkMode?.value === "host") continue;
        const declared = s.file ?? file.path;
        const services = byFile.get(declared) ?? new Map<string, number>();
        if (!services.has(s.name)) services.set(s.name, s.line);
        byFile.set(declared, services);
      }
    }
    return [...byFile].map(([file, services]) => ({
      rule: "EXP009",
      severity: "low" as const,
      title: `${services.size} service(s) keep the NET_RAW capability`,
      detail:
        "Docker grants NET_RAW by default. It allows raw sockets, which is what a compromised container uses to scan networks or spoof traffic. Few applications need it.",
      file,
      line: Math.min(...services.values()),
      evidence: [...services.keys()].join(", "),
      fix: "Add to each service (or to an x- anchor shared by all):\n  cap_drop:\n    - NET_RAW",
    }));
  },
};

export const insecureSettings: Rule<ScanContext> = {
  id: "EXP010",
  title: "Security switched off by configuration",
  check: (ctx) => {
    const findings: Finding[] = [];
    const test = (key: string, value: string, file: string, line: number, service?: string) => {
      for (const s of securityOff(key, value)) {
        findings.push({ rule: "EXP010", severity: s.severity, title: s.title, detail: s.why, file, line, service, evidence: `${key}=${value}`, fix: s.fix });
      }
    };
    each(ctx, (file, svc) => {
      for (const [k, v] of Object.entries(svc.environment)) test(k, v.value, v.file ?? file.path, v.line, svc.name);
      return [];
    });
    for (const env of ctx.envFiles) for (const [k, v] of Object.entries(env.vars)) test(k, v.value, env.path, v.line);
    return findings;
  },
};

const SECRET_KEY = /(PASSWORD|PASSWD|SECRET|SECRET_?KEY|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIALS)$/i;
// scheme://user:password@host, with a literal password (not ${VAR})
const URL_CREDENTIALS = /^[a-z][a-z0-9+.-]*:\/\/[^:/@\s]+:([^@\s$]+)@/i;

/** "s3cr3t-value-123" → "s3…23 (16 chars)": enough to recognise it, not enough to use it. */
export const mask = (v: string) => (v.length <= 6 ? "•".repeat(v.length) : `${v.slice(0, 2)}…${v.slice(-2)} (${v.length} chars)`);

export const hardcodedSecret: Rule<ScanContext> = {
  id: "EXP011",
  title: "Secret written into the compose file",
  check: (ctx) =>
    each(ctx, (file, svc) =>
      Object.entries(svc.environment).flatMap(([key, v]) => {
        const urlPassword = v.value.match(URL_CREDENTIALS)?.[1];
        if (urlPassword && !isInterpolated(urlPassword)) {
          return [
            {
              rule: "EXP011",
              severity: "medium" as const,
              title: `${key} contains a password in "${svc.name}"`,
              detail: "Connection strings with credentials end up in git history, CI logs and every copy of the repository.",
              file: v.file ?? file.path,
              line: v.line,
              service: svc.name,
              evidence: `${key}=${v.value.replace(`:${urlPassword}@`, `:${mask(urlPassword)}@`)}`,
              fix: `Pass the whole URL from the environment:\n  ${key}: \${${key}:?set ${key}}`,
            },
          ];
        }
        if (!SECRET_KEY.test(key) || !v.value || isInterpolated(v.value)) return [];
        // default passwords have their own, stronger finding
        if (DEFAULT_CREDENTIALS.some((c) => c.variable.test(key) && c.values.includes(v.value.toLowerCase()))) return [];
        return [
          {
            rule: "EXP011",
            severity: "medium" as const,
            title: `${key} is hard-coded in "${svc.name}"`,
            detail: "Secrets in compose files end up in git history, CI logs and every copy of the repository.",
            file: v.file ?? file.path,
            line: v.line,
            service: svc.name,
            evidence: `${key}=${mask(v.value)}`,
            fix: `Read it from the environment or a secrets file:\n  ${key}: \${${key}:?set ${key}}\nand rotate the current value, it has been shared.`,
          },
        ];
      }),
    ),
};

export const COMPOSE_RULES = [
  exposedService,
  publicPort,
  debuggerInCompose,
  defaultCredentials,
  dockerSocket,
  privileged,
  hostNamespaces,
  dangerousCapabilities,
  netRawNotDropped,
  insecureSettings,
  hardcodedSecret,
];
