import { afterAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { readAuditDir } from "../src/audit/collect";
import { auditSources } from "../src/audit/run";
import { renderAuditTerminal } from "../src/report/audit";

// `exposure audit --from <dir>` end to end, on a folder laid out the way the help text says to collect it.

const FIXTURES = path.join(import.meta.dir, "fixtures", "audit");
const COLLECTED = { "ss-tulnp.txt": "ss.txt", "docker-inspect.json": "docker-inspect.json", "ufw-status.txt": "ufw.txt", "iptables-save.txt": "iptables.txt", "ip6tables-save.txt": "ip6tables.txt" };
const COMPOSE = ["docker-compose.yml", "docker-compose.prod.yml"];

const tmp = mkdtempSync(path.join(tmpdir(), "exposure-audit-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

/** A collected folder; `without` leaves files out, "compose" leaves out the compose files. */
function collected(name: string, without: string[] = []): string {
  const dir = path.join(tmp, name);
  mkdirSync(dir, { recursive: true });
  for (const [from, to] of Object.entries(COLLECTED)) if (!without.includes(to)) cpSync(path.join(FIXTURES, from), path.join(dir, to));
  if (!without.includes("compose")) {
    mkdirSync(path.join(dir, "compose", "srv", "shop"), { recursive: true });
    for (const f of COMPOSE) cpSync(path.join(FIXTURES, f), path.join(dir, "compose", "srv", "shop", f));
  }
  return dir;
}

const run = (...args: string[]) => {
  const res = Bun.spawnSync(["bun", path.join(import.meta.dir, "..", "src", "cli.ts"), ...args]);
  return { code: res.exitCode, out: res.stdout.toString(), err: res.stderr.toString() };
};

describe("audit --from on the fixture server", () => {
  const dir = collected("full");

  test("findings land on the compose line, read from compose/<absolute path>", () => {
    const res = run("audit", "--from", dir, "--format", "json");
    const out = JSON.parse(res.out);
    expect(out.findings.map((f: { rule: string; file: string; line: number }) => [f.rule, f.file, f.line])).toEqual([
      ["EXP101", "/srv/shop/docker-compose.prod.yml", 4],
      ["EXP104", "ss.txt", 3],
    ]);
    expect(out.read).toEqual({ ufw: true, iptables: true, ip6tables: true, composeFiles: ["/srv/shop/docker-compose.prod.yml", "/srv/shop/docker-compose.yml"] });
    expect(res.err).toBe("");
    expect(res.code).toBe(1);
  });

  test("--fail-on decides the exit code", () => {
    expect(run("audit", "--from", dir, "--fail-on", "critical").code).toBe(0);
    expect(run("audit", "--from", dir, "--fail-on", "none").code).toBe(0);
    expect(run("audit", "--from", dir, "--fail-on", "medium").code).toBe(1);
  });

  test("the terminal report shows the door map before the findings", () => {
    const { out } = run("audit", "--from", dir, "--no-color");
    const row = (port: string) => out.split("\n").find((l) => l.trim().startsWith(port))!;
    expect(row("5432/tcp")).toMatch(/0\.0\.0\.0\s+public\s+deny\s+shop-db-1 \(db\)\s+\/srv\/shop\/docker-compose\.prod\.yml:4/);
    expect(row("6379/tcp")).toMatch(/127\.0\.0\.1\s+local/);
    expect(row("22/tcp")).toMatch(/public\s+allow\s+sshd \(host\)/);
    expect(out.indexOf("PORT")).toBeLessThan(out.indexOf("EXP101"));
    expect(out).toContain("2 findings: 1 high, 1 medium");
    expect(out).not.toContain("✓");
  });
});

describe("an incomplete folder never reads as an all-clear", () => {
  test("no iptables output: no findings, exit 0, and the report says the doors were not judged", () => {
    const res = run("audit", "--from", collected("no-firewall", ["iptables.txt", "ip6tables.txt"]), "--no-color");
    expect(res.code).toBe(0);
    expect(res.out).not.toContain("✓");
    expect(res.out).toContain("could not be judged");
    expect(JSON.parse(run("audit", "--from", collected("no-firewall", ["iptables.txt", "ip6tables.txt"]), "--format", "json").out).unjudged).toBe(10);
    expect(res.out).toContain("? No findings, but the audit is incomplete.");
    expect(res.out).toContain("no iptables-save output, the real firewall was not read");
    expect(res.err).toContain("warning: no iptables-save output");
    expect(res.err).toContain("warning: no ip6tables-save output");
  });

  test("an empty iptables.txt is a failed command, not a firewall with no rules", () => {
    const dir = collected("empty-firewall");
    writeFileSync(path.join(dir, "iptables.txt"), "\n");
    const result = auditSources(readAuditDir(dir));
    expect(result.read.iptables).toBe(false);
    expect(result.doors.filter((d) => d.door.family === 4 && d.door.scope !== "loopback").every((d) => d.verdict.reach === "unknown")).toBe(true);
  });

  test("no UFW output: the bypass cannot be named, and a warning says so", () => {
    const res = run("audit", "--from", collected("no-ufw", ["ufw.txt"]), "--format", "json");
    expect(JSON.parse(res.out).findings.map((f: { rule: string }) => f.rule)).not.toContain("EXP101");
    expect(res.err).toContain("warning: no ufw output");
    // "off" would be a claim about the server; the file was never read
    const table = run("audit", "--from", collected("no-ufw", ["ufw.txt"]), "--no-color").out;
    expect(table.split("\n").find((l) => l.trim().startsWith("5432/tcp"))).toMatch(/public\s+not read/);
    expect(table).not.toMatch(/\soff\s/);
  });

  test("compose files not collected: the finding falls back to the collected output, with a warning", () => {
    const res = run("audit", "--from", collected("no-compose", ["compose"]), "--format", "json");
    const [bypass] = JSON.parse(res.out).findings;
    expect([bypass.rule, bypass.file]).toEqual(["EXP101", "ss.txt"]);
    expect(res.err).toContain("warning: compose file /srv/shop/docker-compose.prod.yml was not collected");
  });

  test("a clean server gets the green line, with the count of public doors", () => {
    const dir = collected("clean");
    // the fix from EXP101 applied, and the ownerless socket gone
    const save = readFileSync(path.join(dir, "iptables.txt"), "utf8").split("\n");
    save.splice(save.findIndex((l) => l.startsWith("-A DOCKER-USER ")), 0, "-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 --ctdir ORIGINAL -j DROP");
    writeFileSync(path.join(dir, "iptables.txt"), save.join("\n"));
    writeFileSync(path.join(dir, "ss.txt"), readFileSync(path.join(dir, "ss.txt"), "utf8").split("\n").filter((l) => !l.includes(":51820 ")).join("\n"));
    const result = auditSources(readAuditDir(dir));
    expect(result.findings).toEqual([]);
    const out = renderAuditTerminal(result, { color: false, from: dir });
    expect(out).toContain("✓ No findings.");
    expect(out).toMatch(/\d+ of \d+ doors open to the internet/);
  });
});

// Collected on an Ubuntu virtual machine running lab/vulnerable (without the api service) behind UFW, with
// `ufw allow 22/tcp` and `ufw deny 5432`. The four text files are as the commands printed them; docker-inspect.json
// is cut down to the fields exposure reads, which leaves out the containers' environment variables.
describe("a real server: Ubuntu, Docker and UFW running the vulnerable lab", () => {
  const result = auditSources(readAuditDir(path.join(import.meta.dir, "fixtures", "audit-ubuntu")));
  const COMPOSE_FILE = "/home/ubuntu/exposure/lab/vulnerable/docker-compose.yml";
  const reach = (port: number, address: string) => result.doors.find((d) => d.door.port === port && d.door.address === address)!.verdict.reach;

  test("every door gets a verdict and nothing is skipped with a warning", () => {
    expect(result.doors.length).toBe(25);
    expect(result.unjudged).toBe(0);
    expect(result.warnings).toEqual([]);
  });

  test("every port Docker publishes is public over IPv4 although UFW's default is deny, each on its compose line", () => {
    expect(result.findings.map((f) => [f.rule, f.service, f.file, f.line])).toEqual([
      ["EXP101", "db", COMPOSE_FILE, 18],
      ["EXP101", "cache", COMPOSE_FILE, 26],
      ["EXP101", "queue", COMPOSE_FILE, 31],
      ["EXP101", "queue", COMPOSE_FILE, 32],
      ["EXP101", "grafana", COMPOSE_FILE, 40],
      ["EXP101", "proxy", COMPOSE_FILE, 53],
      ["EXP101", "proxy", COMPOSE_FILE, 54],
    ]);
    expect(result.findings[0]!.detail).toContain('UFW denies it ("5432 DENY IN Anywhere")');
  });

  test("over IPv6 the same ports go through docker-proxy and INPUT, where UFW holds", () => {
    for (const port of [80, 443, 3001, 5432, 5672, 6379, 15672]) {
      expect([port, reach(port, "0.0.0.0")]).toEqual([port, "public"]);
      expect([port, reach(port, "::")]).toEqual([port, "blocked"]);
    }
  });

  test("host sockets: sshd is allowed on both families, loopback is local, the link-local DHCPv6 client is blocked", () => {
    expect([reach(22, "0.0.0.0"), reach(22, "::")]).toEqual(["public", "public"]);
    expect([reach(53, "127.0.0.53"), reach(323, "::1"), reach(46465, "127.0.0.1")]).toEqual(["local", "local", "local"]);
    expect(reach(546, "fe80::5054:ff:fe9d:61ae")).toBe("blocked");
    // UFW's own rule for DHCP answers accepts anything sent from port 67
    expect(reach(68, "192.168.252.2")).toBe("public");
  });
});

describe("audit: bad input gives exit code 2", () => {
  test("no --from, a folder that is not there, a format audit does not write", () => {
    expect(run("audit").code).toBe(2);
    expect(run("audit", "--from", "/does/not/exist").code).toBe(2);
    expect(run("audit", "--from", collected("formats"), "--format", "sarif").code).toBe(2);
  });

  test("a required file is missing: the message names the command that collects it", () => {
    const res = run("audit", "--from", collected("no-ss", ["ss.txt"]));
    expect(res.code).toBe(2);
    expect(res.err).toContain("ss.txt not found");
    expect(res.err).toContain("ss -tulnp > ss.txt");
  });

  test("output that is not what it should be", () => {
    const dir = collected("broken");
    writeFileSync(path.join(dir, "docker-inspect.json"), "Cannot connect to the Docker daemon");
    const res = run("audit", "--from", dir);
    expect(res.code).toBe(2);
    expect(res.err).toContain("docker inspect output is not JSON");
  });
});

test("exposure rules lists the audit rules too", () => {
  const { out } = run("rules");
  expect(out).toContain("EXP001");
  expect(out).toContain("EXP101  Docker publishes a port that UFW denies");
  expect(out).toContain("EXP104");
});
