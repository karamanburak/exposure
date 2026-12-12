import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { parseDockerInspect, type Container } from "../src/audit/docker";
import { doorMap } from "../src/audit/doors";
import { judge, type Firewall } from "../src/audit/firewall";
import { parseIptables } from "../src/audit/iptables";
import { parseSs } from "../src/audit/ss";
import { parseUfwStatus } from "../src/audit/ufw";
import { parseCompose } from "../src/parse/compose";
import { runAuditRules } from "../src/rules/audit";
import type { ComposeFile } from "../src/types";

const FIXTURES = path.join(import.meta.dir, "fixtures", "audit");
const fixture = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8");

const listeners = parseSs(fixture("ss-tulnp.txt"));
const containers = parseDockerInspect(fixture("docker-inspect.json"));
const composeFiles = new Map<string, ComposeFile>(
  ["docker-compose.yml", "docker-compose.prod.yml"].map((name) => [`/srv/shop/${name}`, parseCompose(fixture(name), `/srv/shop/${name}`)]),
);
const fw: Firewall = {
  ufw: parseUfwStatus(fixture("ufw-status.txt")),
  iptables: parseIptables(fixture("iptables-save.txt")),
  ip6tables: parseIptables(fixture("ip6tables-save.txt")),
};

function audit(firewall: Firewall, opts: { containers?: Container[]; composeFiles?: Map<string, ComposeFile> } = {}) {
  const doors = doorMap({ listeners, containers: opts.containers ?? containers, composeFiles: opts.composeFiles ?? composeFiles });
  return runAuditRules({ doors: doors.map((door) => ({ door, verdict: judge(door, firewall) })) });
}

/** Runs the `iptables -I DOCKER-USER …` lines of a fix against iptables-save text: each -I lands at the top. */
function applyFix(save: string, fix: string): string {
  const commands = fix.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("iptables -I DOCKER-USER "));
  expect(commands.length).toBeGreaterThan(0);
  const lines = save.split("\n");
  for (const cmd of commands) {
    const first = lines.findIndex((l) => l.startsWith("-A DOCKER-USER "));
    lines.splice(first, 0, cmd.replace("iptables -I DOCKER-USER ", "-A DOCKER-USER "));
  }
  return lines.join("\n");
}

describe("audit rules on the fixture server", () => {
  const findings = audit(fw);

  test("finds the bypass and the port nobody owns, nothing else", () => {
    expect(findings.map((f) => [f.rule, f.severity, f.file, f.line])).toEqual([
      ["EXP101", "high", "/srv/shop/docker-compose.prod.yml", 4],
      ["EXP104", "medium", "ss.txt", 3],
    ]);
  });

  test("EXP101 explains intent against reality and points at the compose line", () => {
    const [f] = findings;
    expect(f).toMatchObject({ service: "db", evidence: "5432:5432", title: "PostgreSQL on 5432/tcp is open to the internet although UFW denies it" });
    expect(f!.detail).toContain('UFW denies it ("5432 DENY IN Anywhere")');
    expect(f!.detail).toContain("-A DOCKER -d 172.18.0.2/32");
    // IPv6 goes through docker-proxy and INPUT, where UFW holds
    expect(f!.detail).toContain("Open on 0.0.0.0.");
    expect(f!.fix).toContain('"127.0.0.1:5432:5432"');
    expect(f!.fix).toContain("iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 5432 --ctdir ORIGINAL -j DROP");
  });

  test("the suggested DOCKER-USER rule really closes the port", () => {
    const fixed = parseIptables(applyFix(fixture("iptables-save.txt"), findings[0]!.fix));
    const after = audit({ ...fw, iptables: fixed });
    expect(after.some((f) => f.rule === "EXP101")).toBe(false);
  });

  test("EXP104: a public socket whose owner ss could not see", () => {
    expect(findings[1]).toMatchObject({ title: "Port 51820/udp is open and its owner is not known", evidence: expect.stringContaining("0.0.0.0:51820") });
  });
});

test("EXP101 keeps a source UFW meant to let in, and its fix still lets it in", () => {
  const ufw = parseUfwStatus(
    "Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n\nTo                         Action      From\n--                         ------      ----\n5432/tcp                   ALLOW IN    203.0.113.0/24\n",
  );
  const [f] = audit({ ...fw, ufw }).filter((x) => x.rule === "EXP101");
  expect(f!.detail).toContain("UFW's default policy denies it");
  expect(f!.detail).toContain("UFW meant it for 203.0.113.0/24 only.");
  expect(f!.fix).toContain("--ctorigdstport 5432 --ctdir ORIGINAL -s 203.0.113.0/24 -j RETURN");

  const fixed = parseIptables(applyFix(fixture("iptables-save.txt"), f!.fix));
  const door = doorMap({ listeners, containers, composeFiles }).find((d) => d.port === 5432 && d.family === 4)!;
  expect(judge(door, { iptables: fixed }).reach).toBe("blocked");
  // the RETURN for the allowed network comes before the DROP
  const dockerUser = fixed.tables.filter!["DOCKER-USER"]!.rules.map((r) => r.target);
  expect(dockerUser.slice(0, 2)).toEqual(["RETURN", "DROP"]);
});

test("EXP102: without UFW, a public postgres is just public", () => {
  const findings = audit({ iptables: fw.iptables, ip6tables: fw.ip6tables });
  const f = findings.find((x) => x.rule === "EXP102");
  expect(f).toMatchObject({ severity: "high", file: "/srv/shop/docker-compose.prod.yml", line: 4, title: "PostgreSQL on 5432/tcp is reachable from the internet" });
  expect(f!.detail).toContain("No active UFW decides on it");
  expect(findings.some((x) => x.rule === "EXP101")).toBe(false);
});

describe("EXP103 drift", () => {
  test("a port the compose files do not publish", () => {
    const files = new Map(composeFiles);
    files.set("/srv/shop/docker-compose.prod.yml", parseCompose("services: {}\n", "/srv/shop/docker-compose.prod.yml"));
    const f = audit(fw, { composeFiles: files }).find((x) => x.rule === "EXP103");
    expect(f).toMatchObject({ severity: "high", file: "/srv/shop/docker-compose.yml", line: 2, title: '"db" publishes 5432/tcp, but its compose files do not' });
    expect(f!.fix).toContain("docker compose up -d --force-recreate db");
  });

  test("the file says 127.0.0.1, the container still listens everywhere", () => {
    const wider = containers.map((c) =>
      c.name === "shop-cache-1" ? { ...c, published: c.published.map((p) => ({ ...p, hostIp: "0.0.0.0", scope: "all" as const })) } : c,
    );
    const f = audit(fw, { containers: wider }).find((x) => x.rule === "EXP103");
    expect(f).toMatchObject({ file: "/srv/shop/docker-compose.yml", line: 10, title: '"cache" listens on 0.0.0.0:6379, its compose file says 127.0.0.1' });
  });

  test("nothing when the server matches the files", () => {
    expect(audit(fw).some((x) => x.rule === "EXP103")).toBe(false);
  });
});

test("EXP104: a container started by hand, published past the firewall", () => {
  const [adminer] = parseDockerInspect(
    JSON.stringify([{ Id: "m".repeat(64), Name: "/adminer", State: { Running: true }, Config: { Image: "adminer" }, NetworkSettings: { Ports: { "8080/tcp": [{ HostIp: "0.0.0.0", HostPort: "8081" }] } } }]),
  );
  const open = parseIptables("*filter\n:FORWARD ACCEPT [0:0]\nCOMMIT\n*nat\n:PREROUTING ACCEPT [0:0]\n:DOCKER - [0:0]\n-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER\n-A DOCKER -p tcp -m tcp --dport 8081 -j DNAT --to-destination 172.17.0.5:8080\nCOMMIT\n");
  const f = runAuditRules({ doors: doorMap({ listeners: [], containers: [adminer!] }).map((door) => ({ door, verdict: judge(door, { iptables: open }) })) });
  // an admin UI is sensitive on its own, and nothing records it: two separate facts
  expect(f.map((x) => [x.rule, x.severity])).toEqual([
    ["EXP102", "high"],
    ["EXP104", "high"],
  ]);
  expect(f[1]).toMatchObject({ file: "docker-inspect.json", title: 'Container "adminer" publishes 8081/tcp and no file records it' });
  expect(f[1]!.fix).toContain("docker rm -f adminer");
  // no compose file to edit: the fix is a docker run flag
  expect(f[0]!.fix).toContain("docker run -p 127.0.0.1:8081:8080");
});

test("unknown verdicts are not findings: the report lists them as blind spots instead", () => {
  expect(audit({})).toEqual([]);
});
