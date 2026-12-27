import { afterAll, describe, expect, test } from "bun:test";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { identify } from "../src/knowledge";
import { interpolationDefault, parseCompose, parseShortPort } from "../src/parse/compose";
import { parseEnvFile, scanSources } from "../src/core";
import { parseCaddyfile, parseUpstream } from "../src/parse/caddy";
import { applyIgnores, ConfigError, parseConfig } from "../src/config";
import { mergeCompose } from "../src/parse/merge";
import { renderAnnotations, renderSummary } from "../src/report/github";
import { renderSarif } from "../src/report/sarif";
import { renderTerminal } from "../src/report/terminal";
import { mask } from "../src/rules/compose";
import { stacksOf } from "../src/rules/proxy";
import { RULES, runRules, scan } from "../src/scan";
import type { ScanContext } from "../src/types";

const LAB = path.join(import.meta.dir, "..", "lab");

/** Runs every rule over one inline compose file. */
function scanCompose(yaml: string) {
  const ctx: ScanContext = { root: "/", compose: [parseCompose(yaml, "docker-compose.yml")], dockerfiles: [], packageJsons: [], envFiles: [], caddyfiles: [] };
  return runRules(ctx);
}
const rules = (yaml: string) => scanCompose(yaml).map((f) => f.rule);

describe("port syntax", () => {
  test.each([
    ["3000", null, null, "3000"],
    ["8000:8000", null, "8000", "8000"],
    ["127.0.0.1:8001:8001", "127.0.0.1", "8001", "8001"],
    ["0.0.0.0:5432:5432", null, "5432", "5432"],
    ["127.0.0.1::5000", "127.0.0.1", null, "5000"],
    ["[::1]:6001:6001", "::1", "6001", "6001"],
    ["6060:6060/udp", null, "6060", "6060"],
  ])("%s", (raw, hostIp, published, target) => {
    expect(parseShortPort(raw, 1)).toMatchObject({ hostIp, published, target });
  });

  test("long syntax with host_ip", () => {
    const [svc] = parseCompose("services:\n  db:\n    image: postgres\n    ports:\n      - target: 5432\n        published: 5432\n        host_ip: 127.0.0.1\n", "c.yml").services;
    expect(svc!.ports[0]).toMatchObject({ hostIp: "127.0.0.1", target: "5432", line: 5 });
  });
});

describe("compose parsing", () => {
  test("keeps source lines for services, ports and environment", () => {
    const [svc] = parseCompose("services:\n  api:\n    image: node\n    ports:\n      - \"9229:9229\"\n    environment:\n      - NODE_OPTIONS=--inspect\n", "c.yml").services;
    expect(svc).toMatchObject({ name: "api", line: 2 });
    expect(svc!.ports[0]!.line).toBe(5);
    expect(svc!.environment.NODE_OPTIONS).toEqual({ value: "--inspect", line: 7 });
  });

  test("resolves YAML merge keys like Compose does, own keys win", () => {
    const yaml = "x-base: &base\n  cap_drop: [NET_RAW]\n  image: wrong\nservices:\n  api:\n    <<: *base\n    image: right\n";
    const [svc] = parseCompose(yaml, "c.yml").services;
    expect(svc!.capDrop).toEqual(["NET_RAW"]);
    expect(svc!.image).toBe("right");
  });

  test("interpolation defaults", () => {
    expect(interpolationDefault("${GF_PASSWORD:-admin}")).toBe("admin");
    expect(interpolationDefault("${GF_PASSWORD-admin}")).toBe("admin");
    expect(interpolationDefault("${GF_PASSWORD:?required}")).toBeNull();
  });

  test("env files: comments, quotes, export", () => {
    expect(parseEnvFile("# c\nexport A=1\nB='two'\nC=3 # note\n")).toEqual({
      A: { value: "1", line: 2 },
      B: { value: "two", line: 3 },
      C: { value: "3", line: 4 },
    });
  });
});

describe("service identification", () => {
  test.each([
    ["redis:7-alpine", "6379", "redis"],
    ["rabbitmq:3-management", "15672", "rabbitmq-mgmt"],
    ["rabbitmq:3-management", "5672", "rabbitmq"],
    ["grafana/grafana:11", "3000", "grafana"],
    ["node:22", "9229", "node-inspector"],
    [null, "9229", "node-inspector"],
    ["my-app", "8080", undefined],
  ])("%s on %s", (image, port, id) => {
    expect(identify(image, port)?.id).toBe(id);
  });
});

describe("rules", () => {
  test("EXP001: localhost bindings are fine, all-interface bindings of sensitive services are not", () => {
    expect(rules('services:\n  db:\n    image: postgres:16\n    ports: ["127.0.0.1:5432:5432"]\n')).toEqual(["EXP009"]);
    const [f] = scanCompose('services:\n  db:\n    image: postgres:16\n    cap_drop: [ALL]\n    ports: ["5432:5432"]\n');
    expect(f).toMatchObject({ rule: "EXP001", severity: "high", line: 5, service: "db" });
    expect(f!.fix).toContain('"127.0.0.1:5432:5432"');
  });

  test("EXP002: reverse proxies may publish 80/443, anything else is a door", () => {
    expect(rules('services:\n  proxy:\n    image: caddy:2\n    cap_drop: [ALL]\n    ports: ["80:80", "443:443"]\n')).toEqual([]);
    expect(rules('services:\n  app:\n    image: my-app\n    cap_drop: [ALL]\n    ports: ["8080:8080"]\n')).toEqual(["EXP002"]);
  });

  test("EXP003: debugger flags in command and NODE_OPTIONS, not when bound to localhost", () => {
    const base = "services:\n  api:\n    image: node\n    cap_drop: [ALL]\n";
    expect(rules(`${base}    command: node --inspect=0.0.0.0:9229 app.js\n`)).toEqual(["EXP003"]);
    expect(rules(`${base}    environment:\n      NODE_OPTIONS: "--inspect-brk=0.0.0.0"\n`)).toEqual(["EXP003"]);
    expect(rules(`${base}    command: node --inspect=127.0.0.1:9229 app.js\n`)).toEqual([]);
  });

  test("EXP004: default passwords, also as interpolation defaults; real secrets pass", () => {
    const base = "services:\n  g:\n    image: grafana/grafana\n    cap_drop: [ALL]\n    environment:\n";
    expect(rules(`${base}      GF_SECURITY_ADMIN_PASSWORD: admin\n`)).toEqual(["EXP004"]);
    expect(rules(`${base}      GF_SECURITY_ADMIN_PASSWORD: \${GF_PW:-admin}\n`)).toEqual(["EXP004"]);
    expect(rules(`${base}      GF_SECURITY_ADMIN_PASSWORD: \${GF_PW:?required}\n`)).toEqual([]);
  });

  test("EXP005-EXP008: socket, privileged, host namespaces, capabilities", () => {
    const yaml = [
      "services:",
      "  a:",
      "    image: x",
      "    cap_drop: [ALL]",
      "    privileged: true",
      "    network_mode: host",
      "    pid: host",
      "    cap_add: [SYS_ADMIN, CHOWN]",
      "    volumes:",
      "      - /var/run/docker.sock:/var/run/docker.sock:ro",
    ].join("\n");
    expect(rules(yaml).sort()).toEqual(["EXP005", "EXP006", "EXP007", "EXP007", "EXP008"]);
  });

  test("EXP009: one finding per file listing the services that keep NET_RAW", () => {
    const f = scanCompose("services:\n  a:\n    image: x\n  b:\n    image: y\n    cap_drop: [NET_RAW]\n  c:\n    image: z\n");
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ rule: "EXP009", evidence: "a, c" });
  });

  test("EXP011: literal secrets are masked; interpolated ones pass", () => {
    const base = "services:\n  a:\n    image: x\n    cap_drop: [ALL]\n    environment:\n";
    const [f] = scanCompose(`${base}      STRIPE_SECRET_KEY: sk_live_abcdefghijklmnop\n`);
    expect(f).toMatchObject({ rule: "EXP011", evidence: "STRIPE_SECRET_KEY=sk…op (24 chars)" });
    expect(rules(`${base}      API_TOKEN: \${API_TOKEN}\n`)).toEqual([]);
    expect(rules(`${base}      DATABASE_URL: postgres://u:\${DB_PW}@db/app\n`)).toEqual([]);
    expect(scanCompose(`${base}      DATABASE_URL: postgres://u:hunter2@db/app\n`)[0]!.evidence).toBe("DATABASE_URL=postgres://u:hu…r2 (7 chars)@db/app");
    expect(mask("abc")).toBe("•••");
  });
});

describe("the lab", () => {
  test("vulnerable stack: every planted mistake is found", () => {
    const { findings } = scan(path.join(LAB, "vulnerable"));
    const ids = new Set(findings.map((f) => f.rule));
    for (const id of ["EXP001", "EXP002", "EXP003", "EXP004", "EXP005", "EXP009", "EXP010", "EXP011", "EXP012", "EXP013", "EXP014", "EXP015"]) {
      expect(ids.has(id)).toBe(true);
    }
    expect(findings.filter((f) => f.severity === "critical")).toHaveLength(4);
    // the reverse proxy is the only intended door and is not reported
    expect(findings.some((f) => f.service === "proxy" && f.rule !== "EXP009")).toBe(false);
  });

  test("fixed stack: no findings at all", () => {
    expect(scan(path.join(LAB, "fixed")).findings).toEqual([]);
  });
});

describe("cli", () => {
  const run = (...args: string[]) => Bun.spawnSync(["bun", path.join(import.meta.dir, "..", "src", "cli.ts"), ...args]);

  test("exit code 1 when findings reach --fail-on, 0 otherwise", () => {
    expect(run("scan", path.join(LAB, "vulnerable"), "--no-color").exitCode).toBe(1);
    expect(run("scan", path.join(LAB, "vulnerable"), "--fail-on", "none").exitCode).toBe(0);
    expect(run("scan", path.join(LAB, "fixed")).exitCode).toBe(0);
  });

  test("--format json is machine-readable", () => {
    const out = JSON.parse(run("scan", path.join(LAB, "vulnerable"), "--format", "json").stdout.toString());
    expect(out.findings.length).toBeGreaterThan(10);
    expect(out.findings[0]).toHaveProperty("fix");
  });

  test("bad input gives exit code 2", () => {
    expect(run("scan", "/does/not/exist").exitCode).toBe(2);
    expect(run("scan", ".", "--fail-on", "sometimes").exitCode).toBe(2);
    expect(run("scan", ".", "--format", "xml").exitCode).toBe(2);
  });

  test("--format sarif writes SARIF 2.1.0", () => {
    const out = JSON.parse(run("scan", path.join(LAB, "vulnerable"), "--format", "sarif").stdout.toString());
    expect(out.version).toBe("2.1.0");
    expect(out.runs[0].results.length).toBeGreaterThan(10);
  });
});

describe("sarif", () => {
  const result = scan(path.join(LAB, "vulnerable"));
  const sarif = renderSarif(result, RULES, { base: path.join(LAB, "..") });
  const [run] = sarif.runs;

  test("every result points at a rule, a file relative to the base and a line", () => {
    expect(run!.results).toHaveLength(result.findings.length);
    for (const r of run!.results) {
      expect(run!.tool.driver.rules[r.ruleIndex]!.id).toBe(r.ruleId);
      const { artifactLocation, region } = r.locations[0]!.physicalLocation;
      expect(artifactLocation.uri.startsWith("lab/vulnerable/")).toBe(true);
      expect(region.startLine).toBeGreaterThan(0);
    }
  });

  test("severity maps to SARIF level and GitHub security-severity", () => {
    const critical = run!.results.find((r) => r.properties.severity === "critical")!;
    expect(critical.level).toBe("error");
    const rule = run!.tool.driver.rules.find((r) => r.id === critical.ruleId)!;
    expect(rule.properties).toMatchObject({ "security-severity": "9.5" });
  });

  test("fingerprints are stable across runs and unique per finding", () => {
    const again = renderSarif(scan(path.join(LAB, "vulnerable")), RULES, { base: path.join(LAB, "..") });
    const prints = run!.results.map((r) => r.partialFingerprints["exposureFinding/v1"]);
    expect(again.runs[0]!.results.map((r) => r.partialFingerprints["exposureFinding/v1"])).toEqual(prints);
    expect(new Set(prints).size).toBe(prints.length);
  });

  test("secrets from the compose file never reach the SARIF output", () => {
    const text = JSON.stringify(sarif);
    expect(text).toContain("STRIPE_SECRET_KEY=sk…00");
    expect(text).not.toContain("sk_test_51HxExampleNotARealKey00000000");
    expect(text).not.toContain("postgres://shop:shop@");
  });
});

describe(".exposure.yml", () => {
  const IDS = RULES.map((r) => r.id);
  const ACCEPTED = path.join(import.meta.dir, "fixtures", "accepted");
  const finding = (rule: string, service?: string) =>
    ({ rule, severity: "high", title: "", detail: "", file: "docker-compose.yml", line: 1, evidence: "", fix: "", ...(service ? { service } : {}) }) as const;

  test("parses ignores with their config line", () => {
    const yaml = "ignore:\n  - rule: EXP002\n    service: web\n    reason: VPN only\n    until: 2026-12-31\n";
    expect(parseConfig(yaml, IDS)).toEqual([{ rule: "EXP002", service: "web", reason: "VPN only", until: "2026-12-31", line: 2 }]);
    expect(parseConfig("", IDS)).toEqual([]);
  });

  test.each([
    ["ignore:\n  - rule: EXP002\n", /missing `reason`/],
    ["ignore:\n  - rule: EXP099\n    reason: x\n", /unknown rule "EXP099"/],
    ["ignore:\n  - rule: EXP002\n    reasn: typo\n", /unknown key "reasn"/],
    ["ignore:\n  - rule: EXP002\n    reason: x\n    until: next year\n", /must be a date/],
    ["ignores:\n  - rule: EXP002\n", /unknown key "ignores"/],
    ["ignore: EXP002\n", /must be a list/],
  ])("rejects %p", (yaml, message) => {
    expect(() => parseConfig(yaml, IDS)).toThrow(ConfigError);
    expect(() => parseConfig(yaml, IDS)).toThrow(message);
  });

  test("an ignore only accepts the rule and service it names", () => {
    const ignores = parseConfig("ignore:\n  - rule: EXP002\n    service: web\n    reason: VPN only\n", IDS);
    const out = applyIgnores([finding("EXP002", "web"), finding("EXP002", "api"), finding("EXP001", "web")], ignores, "2026-01-01");
    expect(out.accepted.map((a) => a.finding.service)).toEqual(["web"]);
    expect(out.accepted[0]!.reason).toBe("VPN only");
    expect(out.findings).toHaveLength(2);
    expect(out.warnings).toEqual([]);
  });

  test("expired ignores stop working and say so; unused ignores are reported", () => {
    const ignores = parseConfig("ignore:\n  - rule: EXP002\n    reason: temporary\n    until: 2026-03-31\n  - rule: EXP005\n    reason: fixed long ago\n", IDS);
    expect(applyIgnores([finding("EXP002")], ignores, "2026-03-31").accepted).toHaveLength(1); // the last day still counts
    const out = applyIgnores([finding("EXP002")], ignores, "2026-04-01");
    expect(out.findings).toHaveLength(1);
    expect(out.warnings).toEqual([
      ".exposure.yml:2: ignore for EXP002 expired on 2026-03-31; fix the finding or extend the date",
      ".exposure.yml:5: ignore for EXP005 matches nothing, remove it",
    ]);
  });

  test("scan picks up .exposure.yml next to the compose file", () => {
    const result = scan(ACCEPTED);
    expect(result.config).toBe(path.join(ACCEPTED, ".exposure.yml"));
    expect(result.accepted.map((a) => a.finding.service)).toEqual(["web"]);
    expect(result.findings.map((f) => f.service)).toEqual(["db"]);
  });

  test("accepted findings never fail the build; a broken config exits with 2", () => {
    const run = (...args: string[]) => Bun.spawnSync(["bun", path.join(import.meta.dir, "..", "src", "cli.ts"), ...args]);
    expect(run("scan", ACCEPTED, "--fail-on", "high").exitCode).toBe(1); // db is still open
    expect(run("scan", ACCEPTED, "--fail-on", "critical").exitCode).toBe(0);
    expect(run("scan", ACCEPTED, "--config", "/does/not/exist.yml").exitCode).toBe(2);
  });

  test("SARIF marks accepted findings as suppressed with the reason", () => {
    const sarif = renderSarif(scan(ACCEPTED), RULES, { base: ACCEPTED });
    const suppressed = sarif.runs[0]!.results.filter((r) => "suppressions" in r);
    expect(suppressed).toHaveLength(1);
    expect(suppressed[0]).toMatchObject({ ruleId: "EXP002", suppressions: [{ kind: "external", status: "accepted", justification: "Only reachable through the office VPN" }] });
  });
});

describe("compose overlays", () => {
  const OVERLAY = path.join(import.meta.dir, "fixtures", "overlay");
  const merge = (...files: string[]) => mergeCompose(files.map((yaml, i) => parseCompose(yaml, `f${i}.yml`)));
  const svc = (file: ReturnType<typeof merge>, name: string) => file.services.find((s) => s.name === name)!;

  test("single values: the later file wins; ports and capabilities add up", () => {
    const merged = merge(
      'services:\n  api:\n    image: node:20\n    ports: ["3000:3000"]\n    cap_add: [NET_ADMIN]\n',
      'services:\n  api:\n    image: node:22\n    ports: ["3000:3000", "9229:9229"]\n    cap_add: [NET_ADMIN, SYS_ADMIN]\n',
    );
    const api = svc(merged, "api");
    expect(api.image).toBe("node:22");
    expect(api.ports.map((p) => p.raw)).toEqual(["3000:3000", "9229:9229"]);
    expect(api.capAdd.map((c) => c.value)).toEqual(["NET_ADMIN", "SYS_ADMIN"]);
    expect(merged.sources).toEqual(["f0.yml", "f1.yml"]);
  });

  test("environment merges by name, volumes by container path, and values remember their file", () => {
    const merged = merge(
      "services:\n  api:\n    image: node\n    environment:\n      A: base\n      B: base\n    volumes:\n      - ./src:/app\n      - logs:/logs\n",
      "services:\n  api:\n    environment:\n      B: override\n    volumes:\n      - ./other:/app\n",
    );
    const api = svc(merged, "api");
    expect(api.environment.A).toEqual({ value: "base", line: 5, file: "f0.yml" });
    expect(api.environment.B).toEqual({ value: "override", line: 4, file: "f1.yml" });
    expect(api.volumes.map((v) => `${v.file}:${v.value}`)).toEqual(["f0.yml:logs:/logs", "f1.yml:./other:/app"]);
    expect(api.file).toBe("f0.yml"); // declared in the base
  });

  test("!reset empties a field, !override replaces it", () => {
    const merged = merge(
      'services:\n  db:\n    image: postgres\n    ports: ["5432:5432"]\n    environment:\n      A: "1"\n      B: "2"\n',
      'services:\n  db:\n    ports: !reset []\n    environment: !override\n      B: "3"\n',
    );
    const db = svc(merged, "db");
    expect(db.ports).toEqual([]);
    expect(Object.keys(db.environment)).toEqual(["B"]);
  });

  test("a service only in the later file is added", () => {
    const merged = merge("services:\n  api:\n    image: node\n", "services:\n  debug:\n    image: alpine\n    privileged: true\n");
    expect(merged.services.map((s) => s.name)).toEqual(["api", "debug"]);
  });

  test("docker-compose.override.yml is merged automatically, findings point into it", () => {
    const result = scan(OVERLAY);
    // the override only adds ports; the base's image tells which service is behind them
    expect(result.findings.map((f) => [f.rule, f.file, f.line, f.service, f.title])).toEqual([
      ["EXP001", "docker-compose.override.yml", 5, "api", "Node.js inspector is reachable from the internet"],
      ["EXP001", "docker-compose.override.yml", 11, "db", "PostgreSQL is reachable from the internet"],
    ]);
    expect(result.files.compose).toBe(3);
  });

  test("a variant like docker-compose.prod.yml is scanned on top of the base, not as a fragment", () => {
    // on its own the prod file has a service without cap_drop and would be reported (EXP009)
    expect(scan(OVERLAY).findings.some((f) => f.file === "docker-compose.prod.yml")).toBe(false);
  });

  test("NET_RAW: one finding per declaring file, even when a base is part of several stacks", () => {
    const base = parseCompose("services:\n  api:\n    image: node\n  db:\n    image: postgres\n", "docker-compose.yml");
    const override = parseCompose("services:\n  debug:\n    image: alpine\n", "docker-compose.override.yml");
    const prod = parseCompose("services:\n  proxy:\n    image: caddy\n", "docker-compose.prod.yml");
    const ctx: ScanContext = { root: "/", compose: [mergeCompose([base, override]), mergeCompose([base, prod])], dockerfiles: [], packageJsons: [], envFiles: [], caddyfiles: [] };
    const netRaw = runRules(ctx).filter((f) => f.rule === "EXP009");
    expect(netRaw.map((f) => [f.file, f.line, f.evidence])).toEqual([
      ["docker-compose.override.yml", 2, "debug"],
      ["docker-compose.prod.yml", 2, "proxy"],
      ["docker-compose.yml", 2, "api, db"],
    ]);
  });

  test("-f merges exactly the given files, in order", () => {
    const run = (...args: string[]) => Bun.spawnSync(["bun", path.join(import.meta.dir, "..", "src", "cli.ts"), ...args], { cwd: OVERLAY });
    const prod = run("scan", ".", "-f", "docker-compose.yml", "-f", "docker-compose.prod.yml", "--format", "json");
    expect(prod.exitCode).toBe(0);
    expect(JSON.parse(prod.stdout.toString()).findings).toEqual([]);
    const dev = run("scan", ".", "-f", "docker-compose.yml", "-f", "docker-compose.override.yml", "--format", "json");
    expect(JSON.parse(dev.stdout.toString()).findings).toHaveLength(2);
    expect(run("scan", ".", "-f", "missing.yml").exitCode).toBe(2);
  });
});

describe("Caddyfile", () => {
  test.each([
    ["app:3000", "app", "3000"],
    ["http://app:3000", "app", "3000"],
    ["https://app", "app", "443"],
    ["app", "app", "80"],
    ["[::1]:3000", "::1", "3000"],
  ])("upstream %s", (raw, host, port) => {
    expect(parseUpstream(raw)).toEqual({ host, port });
  });

  test("placeholders and sockets are not resolved", () => {
    expect(parseUpstream("{$UPSTREAM}")).toBeNull();
    expect(parseUpstream("unix//run/app.sock")).toBeNull();
  });

  test("sites, paths, the `to` subdirective and line numbers", () => {
    const { routes } = parseCaddyfile(
      [
        "{",
        "\temail ops@example.com",
        "}",
        "(logging) {",
        "\tlog",
        "}",
        "example.com, www.example.com {",
        "\treverse_proxy /api/* api:8080",
        "\thandle_path /admin/* {",
        "\t\treverse_proxy {",
        "\t\t\tto admin:9000 admin2:9000",
        "\t\t}",
        "\t}",
        "}",
      ].join("\n"),
      "Caddyfile",
    );
    expect(routes).toHaveLength(2);
    expect(routes[0]).toMatchObject({ sites: ["example.com", "www.example.com"], path: "/api/*", line: 8, guarded: false });
    expect(routes[1]).toMatchObject({ path: "/admin/*", line: 10, upstreams: [{ host: "admin", port: "9000" }, { host: "admin2", port: "9000" }] });
  });

  test("a single site may leave out the braces", () => {
    const { routes } = parseCaddyfile("example.com\n\nreverse_proxy app:3000\n", "Caddyfile");
    expect(routes[0]).toMatchObject({ sites: ["example.com"], line: 3 });
  });

  test("a login guards its block; one with a matcher only guards that matcher", () => {
    const { routes } = parseCaddyfile(
      ["a.example.com {", "\tbasic_auth {", "\t\tadmin hash", "\t}", "\treverse_proxy app:3000", "}",
       "b.example.com {", "\tbasic_auth /admin/* {", "\t\tadmin hash", "\t}", "\treverse_proxy /admin/* app:3000", "\treverse_proxy /other/* app:3000", "}"].join("\n"),
      "Caddyfile",
    );
    expect(routes.map((r) => r.guarded)).toEqual([true, true, false]);
  });

  test("sites only served on this machine are skipped", () => {
    expect(parseCaddyfile("localhost:8080 {\n\treverse_proxy app:3000\n}\n", "Caddyfile").routes).toEqual([]);
  });
});

describe("EXP015 · services published through Caddy", () => {
  const compose = (extra = "") =>
    `services:\n  proxy:\n    image: caddy:2\n    ports:\n      - "443:443"\n${extra}  grafana:\n    image: grafana/grafana\n    environment:\n      GF_SECURITY_ADMIN_PASSWORD: admin\n  app:\n    build: .\n    ports:\n      - "127.0.0.1:8080:8080"\n`;
  const run = (caddy: string, files: { path: string; content: string }[] = [{ path: "docker-compose.yml", content: compose() }]) =>
    scanSources("/", [...files, { path: "Caddyfile", content: caddy }]).findings.filter((f) => f.rule === "EXP015");

  test("a sensitive service behind a route, worse with a default password", () => {
    const [f] = run("dash.example.com {\n\treverse_proxy grafana:3000\n}\n");
    expect(f).toMatchObject({ file: "Caddyfile", line: 2, service: "grafana", severity: "high", evidence: "reverse_proxy grafana:3000" });
    expect(f!.detail).toContain('default password "admin"');
  });

  test("an ordinary app is the point of a proxy and not reported", () => {
    expect(run("example.com {\n\treverse_proxy app:8080\n}\n")).toEqual([]);
  });

  test("Caddy on the host reaches a service through its published port", () => {
    const [f] = run("example.com {\n\treverse_proxy localhost:8080\n}\n", [
      { path: "docker-compose.yml", content: 'services:\n  nb:\n    image: jupyter/base-notebook\n    ports:\n      - "127.0.0.1:8080:8888"\n' },
    ]);
    expect(f).toMatchObject({ service: "nb", severity: "critical" });
  });

  test("a route with a login in front is not reported", () => {
    expect(run("dash.example.com {\n\tforward_auth sso:9091 {\n\t\turi /verify\n\t}\n\treverse_proxy grafana:3000\n}\n")).toEqual([]);
  });

  test("a Caddyfile belongs to the stack that mounts it, else to the stacks above it", () => {
    const root = parseCompose('services:\n  proxy:\n    image: caddy:2\n    volumes:\n      - ./proxy/../edge/Caddyfile:/etc/caddy/Caddyfile:ro\n', "docker-compose.yml");
    const edge = parseCompose("services:\n  web:\n    image: nginx\n", "edge/docker-compose.yml");
    const other = parseCompose("services:\n  web:\n    image: nginx\n", "other/docker-compose.yml");
    const stacks = (caddyPath: string) => stacksOf({ path: caddyPath, routes: [] }, [root, edge, other]).map((s) => s.path);
    expect(stacks("edge/Caddyfile")).toEqual(["docker-compose.yml"]);
    expect(stacks("other/Caddyfile")).toEqual(["docker-compose.yml", "other/docker-compose.yml"]);
  });
});

describe("GitHub Actions output", () => {
  const base = path.join(LAB, "..");
  const result = scan(path.join(LAB, "vulnerable"));
  const lines = renderAnnotations(result, { base }).trimEnd().split("\n");

  test("one annotation per finding, on one line each, at the right file and line", () => {
    expect(lines).toHaveLength(result.findings.length);
    const caddy = lines.find((l) => l.includes("EXP015"))!;
    expect(caddy.startsWith("::error file=lab/vulnerable/Caddyfile,line=8,title=CRITICAL EXP015%3A ")).toBe(true);
    expect(lines.filter((l) => l.startsWith("::notice "))).toHaveLength(result.findings.filter((f) => f.severity === "low").length);
  });

  test("properties and messages are escaped so nothing ends the command early", () => {
    const one = { ...result, findings: [{ ...result.findings[0]!, title: "a, b: 100%", evidence: "x\r\ny", detail: "d", fix: "f" }] };
    const [line] = renderAnnotations(one, { base }).trimEnd().split("\n");
    expect(line).toContain("title=CRITICAL EXP015%3A a%2C b%3A 100%25::");
    expect(line!.endsWith("::x%0D%0Ay%0A%0Ad%0A%0AFix: f")).toBe(true);
  });

  test("the summary says whether the check fails and why", () => {
    expect(renderSummary(result, { base, failOn: "high" })).toContain("❌ 14 at `high` or worse");
    expect(renderSummary(result, { base, failOn: "none" })).not.toContain("❌");
    const clean = renderSummary(scan(path.join(LAB, "fixed")), { base, failOn: "high" });
    expect(clean).toContain("No open doors found");
  });

  const dir = mkdtempSync(path.join(os.tmpdir(), "exposure-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  test("--format github and --summary, as the Action runs them", () => {
    const summary = path.join(dir, "summary.md");
    const res = Bun.spawnSync(["bun", path.join(import.meta.dir, "..", "src", "cli.ts"), "scan", "lab/vulnerable", "--format", "github", "--summary", summary], { cwd: base });
    expect(res.exitCode).toBe(1);
    expect(res.stdout.toString()).toContain("::error file=lab/vulnerable/docker-compose.yml,line=9,");
    expect(readFileSync(summary, "utf8")).toContain("| critical | EXP001 |");
  });
});

describe("a scan without findings says what it looked at", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "exposure-clean-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));
  const folder = (name: string, files: Record<string, string>) => {
    const dir = path.join(root, name);
    mkdirSync(dir);
    for (const [file, content] of Object.entries(files)) writeFileSync(path.join(dir, file), content);
    return dir;
  };

  test("an empty folder is not a clean result", () => {
    const result = scan(folder("empty", {}));
    expect(renderTerminal(result, { color: false })).toContain("? Nothing to check");
    expect(renderTerminal(result, { color: false })).not.toContain("No open doors found");
    expect(renderSummary(result, { base: root, failOn: "high" })).toContain("⚠️ Nothing to check");
  });

  test("a project without a compose file is told that no published port was checked", () => {
    const result = scan(folder("node-only", { "package.json": JSON.stringify({ scripts: { start: "node server.js" } }) }));
    expect(result.findings).toEqual([]);
    expect(renderTerminal(result, { color: false })).toContain("? No findings, but no compose file was found here");
    expect(renderTerminal(result, { color: false })).not.toContain("✓");
  });

  test("a stack that was read and is clean keeps the green line", () => {
    expect(renderTerminal(scan(path.join(LAB, "fixed")), { color: false })).toContain("✓ No open doors found.");
  });
});
