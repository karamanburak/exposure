import { identify } from "../knowledge";
import type { CaddyFile, CaddyRoute, Upstream } from "../parse/caddy";
import { SEVERITY_ORDER, type ComposeFile, type ComposeService, type Finding, type Rule, type ScanContext, type Severity } from "../types";
import { defaultPassword, securityOff } from "./compose";

// Rules over reverse proxies: a service does not need a published port to be public, the proxy can publish it.

const dirname = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : ".");

/** Joins and normalises relative paths: ("deploy", "./caddy/../Caddyfile") → "deploy/Caddyfile". */
function join(dir: string, rel: string): string {
  const out: string[] = [];
  for (const part of `${dir}/${rel}`.split("/")) {
    if (part === "" || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

/** The compose stacks a Caddyfile belongs to: the ones that mount it, else the ones in a directory above it. */
export function stacksOf(caddy: CaddyFile, compose: ComposeFile[]): ComposeFile[] {
  const mounts = compose.filter((stack) =>
    stack.services.some((svc) =>
      svc.volumes.some((v) => {
        const source = v.value.split(":")[0]!;
        return /^\.{1,2}\//.test(source) && join(dirname(v.file ?? svc.file ?? stack.path), source) === caddy.path;
      }),
    ),
  );
  if (mounts.length) return mounts;
  const dir = dirname(caddy.path);
  return compose.filter((stack) => {
    const d = dirname(stack.path);
    return d === "." || dir === d || dir.startsWith(`${d}/`);
  });
}

const HOST = new Set(["localhost", "127.0.0.1", "::1", "host.docker.internal"]);

/** The service and container port behind an upstream: by service name, or by published port when Caddy runs on the host. */
function resolve(up: Upstream, stack: ComposeFile): { svc: ComposeService; port: string } | null {
  if (HOST.has(up.host)) {
    for (const svc of stack.services) {
      const p = svc.ports.find((p) => p.published === up.port);
      if (p) return { svc, port: p.target };
    }
    return null;
  }
  const svc = stack.services.find((s) => s.name === up.host);
  return svc ? { svc, port: up.port } : null;
}

/** What makes a published service worse: a default password or security switched off. */
function weaknesses(svc: ComposeService): string[] {
  return Object.entries(svc.environment).flatMap(([key, v]) => {
    const pw = defaultPassword(key, v.value);
    return [...(pw ? [`default password "${pw.effective}" (${key})`] : []), ...securityOff(key, v.value).map((s) => s.title)];
  });
}

const raise = (s: Severity): Severity => SEVERITY_ORDER[Math.max(0, SEVERITY_ORDER.indexOf(s) - 1)]!;

const where = (route: CaddyRoute) => `${route.sites[0]}${route.path && route.path.startsWith("/") ? route.path : ""}`;

export const proxiedService: Rule<ScanContext> = {
  id: "EXP015",
  title: "Sensitive service published through a reverse proxy",
  check: (ctx) =>
    ctx.caddyfiles.flatMap((caddy) =>
      stacksOf(caddy, ctx.compose).flatMap((stack) =>
        caddy.routes
          .filter((route) => !route.guarded)
          .flatMap((route) =>
            route.upstreams.flatMap((up): Finding[] => {
              const target = resolve(up, stack);
              if (!target) return [];
              const kind = identify(target.svc.image, target.port);
              if (!kind) return [];
              const weak = weaknesses(target.svc);
              return [
                {
                  rule: "EXP015",
                  severity: weak.length ? raise(kind.exposed) : kind.exposed,
                  title: `${kind.label} is public through Caddy at ${where(route)}`,
                  detail:
                    `Caddy forwards every request for ${where(route)} to "${target.svc.name}", with no login in front. ${kind.why}` +
                    (weak.length ? ` It is worse here: ${weak.join("; ")}.` : "") +
                    " Keeping the port off the host does not help once the proxy publishes it.",
                  file: caddy.path,
                  line: route.line,
                  service: target.svc.name,
                  evidence: route.raw,
                  fix: `Remove the route if the service is not meant for the internet and reach it through an SSH tunnel instead,\nor put a login in front of it in the same block:\n  basic_auth {\n    admin <hash from: caddy hash-password>\n  }\nor forward_auth to your single sign-on.`,
                },
              ];
            }),
          ),
      ),
    ),
};

export const PROXY_RULES = [proxiedService];
