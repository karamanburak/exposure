import { DEBUGGER_PATTERNS } from "../knowledge";
import type { Finding, Rule, ScanContext } from "../types";

// Rules over Dockerfiles and package.json scripts.

export const debuggerInDockerfile: Rule<ScanContext> = {
  id: "EXP012",
  title: "Debugger enabled in a Dockerfile",
  check: (ctx) =>
    ctx.dockerfiles.flatMap((df) =>
      df.lines.flatMap((text, i) => {
        if (!/^\s*(CMD|ENTRYPOINT|ENV|ARG)\b/i.test(text)) return [];
        return DEBUGGER_PATTERNS.filter((d) => d.re.test(text)).map((d) => ({
          rule: "EXP012",
          severity: "critical" as const,
          title: `${d.label} baked into the image`,
          detail: "Every container started from this image opens an unauthenticated debugger that can execute code.",
          file: df.path,
          line: i + 1,
          evidence: text.trim(),
          fix: "Remove the flag from the image. Debug locally with --inspect=127.0.0.1:9229, never in images that run on servers.",
        }));
      }),
    ),
};

export const debuggerInScripts: Rule<ScanContext> = {
  id: "EXP013",
  title: "npm script starts a debugger on all interfaces",
  check: (ctx) =>
    ctx.packageJsons.flatMap((pkg) =>
      Object.entries(pkg.scripts).flatMap(([name, s]) =>
        DEBUGGER_PATTERNS.filter((d) => d.re.test(s.value)).map((d) => ({
          rule: "EXP013",
          severity: "high" as const,
          title: `"npm run ${name}" opens the ${d.label.replace(/ on all interfaces$/, "")} to the network`,
          detail:
            "Scripts like this tend to end up as a container command. Fine on a laptop behind NAT, remote code execution on a server.",
          file: pkg.path,
          line: s.line,
          evidence: s.value.match(d.re)![0],
          fix: `Use 127.0.0.1 instead of 0.0.0.0 in "${name}".`,
        })),
      ),
    ),
};

export const dockerfileRunsAsRoot: Rule<ScanContext> = {
  id: "EXP014",
  title: "Image runs as root",
  check: (ctx) =>
    ctx.dockerfiles.flatMap((df): Finding[] => {
      // only the final stage matters
      const lastFrom = df.lines.findLastIndex((l) => /^\s*FROM\b/i.test(l));
      if (lastFrom === -1) return [];
      const finalStage = df.lines.slice(lastFrom);
      const user = finalStage.findLast((l) => /^\s*USER\b/i.test(l));
      if (user && !/^\s*USER\s+(root|0)(:|\s|$)/i.test(user)) return [];
      return [
        {
          rule: "EXP014",
          severity: "low",
          title: "The container process runs as root",
          detail: "If the application is compromised, the attacker is root inside the container, one step closer to the host.",
          file: df.path,
          line: user ? lastFrom + 1 + finalStage.indexOf(user) : lastFrom + 1,
          evidence: user?.trim() ?? df.lines[lastFrom]!.trim(),
          fix: "Add a non-root user to the final stage, e.g. for Node images:\n  USER node",
        },
      ];
    }),
};

export const FILE_RULES = [debuggerInDockerfile, debuggerInScripts, dockerfileRunsAsRoot];
