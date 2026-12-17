import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { scopeOf } from "../src/audit/address";
import { parseDockerInspect } from "../src/audit/docker";
import { doorMap, type Door } from "../src/audit/doors";
import { parseCompose } from "../src/parse/compose";
import type { ComposeFile } from "../src/types";
import { AuditParseError, parseLocal, parseProcesses, parseSs } from "../src/audit/ss";

// recorded-style output, written by hand: no real server's data goes into the fixtures
const FIXTURES = path.join(import.meta.dir, "fixtures", "audit");
const fixture = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8");

describe("address scope", () => {
  test.each([
    ["0.0.0.0", "all"],
    ["::", "all"],
    ["*", "all"],
    ["", "all"],
    ["127.0.0.1", "loopback"],
    ["127.0.0.53", "loopback"],
    ["::1", "loopback"],
    ["::ffff:127.0.0.1", "loopback"],
    ["10.0.0.5", "address"],
    ["203.0.113.10", "address"],
  ])("%s → %s", (address, scope) => {
    expect(scopeOf(address)).toBe(scope as ReturnType<typeof scopeOf>);
  });
});

describe("ss local address", () => {
  test.each([
    ["0.0.0.0:22", "0.0.0.0", null, 22],
    ["[::]:22", "::", null, 22],
    [":::22", "::", null, 22],
    ["*:80", "*", null, 80],
    ["127.0.0.53%lo:53", "127.0.0.53", "lo", 53],
    ["[::1]:631", "::1", null, 631],
    ["[fe80::1%eth0]:546", "fe80::1", "eth0", 546],
    // what ss on Ubuntu prints for a link-local socket (fixtures/audit-ubuntu): the interface comes after the bracket
    ["[fe80::5054:ff:fe9d:61ae]%ens3:546", "fe80::5054:ff:fe9d:61ae", "ens3", 546],
    ["[::ffff:127.0.0.1]:9000", "::ffff:127.0.0.1", null, 9000],
  ])("%s", (raw, address, iface, port) => {
    expect(parseLocal(raw)).toEqual({ address, iface, port });
  });

  test("a port that is not a number is not an address", () => {
    expect(parseLocal("0.0.0.0:*")).toBeNull();
  });
});

describe("ss process column", () => {
  test("reads every process, each pid once", () => {
    expect(parseProcesses('users:(("nginx",pid=900,fd=6),("nginx",pid=901,fd=6),("nginx",pid=900,fd=7))')).toEqual([
      { name: "nginx", pid: 900 },
      { name: "nginx", pid: 901 },
    ]);
  });

  test("empty without root", () => {
    expect(parseProcesses("")).toEqual([]);
  });
});

describe("ss output", () => {
  const listeners = parseSs(fixture("ss-tulnp.txt"));

  test("keeps listening sockets only", () => {
    expect(listeners).toHaveLength(13);
    expect(listeners.some((l) => l.port === 53114)).toBe(false);
  });

  test("a public postgres held by docker-proxy, on both families", () => {
    const pg = listeners.filter((l) => l.port === 5432);
    expect(pg.map((l) => [l.address, l.family, l.scope])).toEqual([
      ["0.0.0.0", 4, "all"],
      ["::", 6, "all"],
    ]);
    expect(pg[0]).toMatchObject({ protocol: "tcp", processes: [{ name: "docker-proxy", pid: 1820 }], line: 6 });
  });

  test("loopback, interface and wildcard sockets", () => {
    expect(listeners.find((l) => l.port === 6379)).toMatchObject({ scope: "loopback" });
    expect(listeners.find((l) => l.port === 53 && l.protocol === "udp")).toMatchObject({ address: "127.0.0.53", iface: "lo", scope: "loopback" });
    expect(listeners.find((l) => l.port === 8080)).toMatchObject({ address: "*", family: "any", scope: "all" });
  });

  test("a UDP socket whose owner ss could not see", () => {
    expect(listeners.find((l) => l.port === 51820)).toMatchObject({ protocol: "udp", scope: "all", processes: [] });
  });

  test("`ss -tln` leaves out the Netid column", () => {
    const out = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0      128          0.0.0.0:22        0.0.0.0:*\n";
    expect(parseSs(out)).toEqual([expect.objectContaining({ protocol: "tcp", address: "0.0.0.0", port: 22, line: 2 })]);
  });

  test("`ss -H` without a header, other socket types skipped", () => {
    const out = "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\nu_str LISTEN 0 4096 /run/docker.sock 12345 * 0\n";
    expect(parseSs(out).map((l) => l.port)).toEqual([22]);
  });

  test("says which line it cannot read", () => {
    expect(() => parseSs("tcp LISTEN 0 128 nonsense 0.0.0.0:*\n")).toThrow(new AuditParseError('ss output, line 1: cannot read the local address "nonsense"'));
  });
});

describe("docker inspect output", () => {
  const containers = parseDockerInspect(fixture("docker-inspect.json"));
  const byName = (name: string) => containers.find((c) => c.name === name)!;

  test("reads every container, without the leading slash", () => {
    expect(containers.map((c) => c.name)).toEqual(["shop-db-1", "shop-cache-1", "shop-caddy-1", "debug-shell"]);
  });

  test("compose origin from labels, overlay files in order", () => {
    expect(byName("shop-db-1").compose).toEqual({
      project: "shop",
      service: "db",
      configFiles: ["/srv/shop/docker-compose.yml", "/srv/shop/docker-compose.prod.yml"],
      workingDir: "/srv/shop",
      oneoff: false,
    });
  });

  test("published ports with their host address", () => {
    expect(byName("shop-db-1").published).toEqual([
      { containerPort: 5432, protocol: "tcp", hostIp: "0.0.0.0", hostPort: 5432, family: 4, scope: "all" },
      { containerPort: 5432, protocol: "tcp", hostIp: "::", hostPort: 5432, family: 6, scope: "all" },
    ]);
    expect(byName("shop-cache-1").published).toEqual([expect.objectContaining({ hostIp: "127.0.0.1", hostPort: 6379, scope: "loopback" })]);
  });

  test("exposed but not published ports are kept apart", () => {
    expect(byName("shop-caddy-1").unpublished).toEqual(["443/udp", "2019/tcp"]);
    expect(byName("shop-caddy-1").published.map((p) => p.hostPort)).toEqual([80, 80, 443, 443]);
  });

  test("a container started outside compose, on the host network", () => {
    expect(byName("debug-shell")).toMatchObject({ compose: null, networkMode: "host", published: [], networks: [{ name: "host", ip: null }] });
  });

  test("an empty HostIp means all interfaces", () => {
    const [c] = parseDockerInspect(JSON.stringify([{ Id: "x".repeat(64), NetworkSettings: { Ports: { "8000/tcp": [{ HostIp: "", HostPort: "8000" }] } } }]));
    expect(c!.published[0]).toMatchObject({ hostIp: "0.0.0.0", scope: "all" });
  });

  test("no containers, and output that is not docker inspect", () => {
    expect(parseDockerInspect("")).toEqual([]);
    expect(parseDockerInspect("[]")).toEqual([]);
    expect(() => parseDockerInspect("Error: No such object: abc")).toThrow(AuditParseError);
    expect(() => parseDockerInspect('{"Id":"abc"}')).toThrow("should be a JSON array");
    expect(() => parseDockerInspect('[{"Name":"/x"}]')).toThrow("entry 1: no Id");
  });
});

describe("door map", () => {
  const listeners = parseSs(fixture("ss-tulnp.txt"));
  const containers = parseDockerInspect(fixture("docker-inspect.json"));
  // the files as the compose labels name them on the server
  const composeFiles = new Map<string, ComposeFile>(
    ["docker-compose.yml", "docker-compose.prod.yml"].map((name) => [`/srv/shop/${name}`, parseCompose(fixture(name), `/srv/shop/${name}`)]),
  );
  const doors = doorMap({ listeners, containers, composeFiles });
  const at = (port: number, family: Door["family"] = 4) => doors.find((d) => d.port === port && d.family === family)!;

  test("one door per open port and address, docker-proxy sockets folded into their container", () => {
    expect(doors).toHaveLength(13);
    expect(doors.filter((d) => d.processes.some((p) => p.name === "docker-proxy")).every((d) => d.container !== null)).toBe(true);
  });

  test("public postgres: container, process and the overlay line that published it", () => {
    expect(at(5432)).toMatchObject({
      address: "0.0.0.0",
      scope: "all",
      container: { name: "shop-db-1" },
      containerPort: 5432,
      processes: [{ name: "docker-proxy", pid: 1820 }],
      origin: { kind: "compose", file: "/srv/shop/docker-compose.prod.yml", line: 4, raw: "5432:5432", hostIp: null },
      service: { id: "postgres" },
    });
    expect(at(5432, 6).origin).toMatchObject({ kind: "compose", line: 4 });
  });

  test("loopback redis keeps its compose line and address", () => {
    expect(at(6379)).toMatchObject({ scope: "loopback", origin: { kind: "compose", file: "/srv/shop/docker-compose.yml", line: 10, hostIp: "127.0.0.1" } });
  });

  test("programs on the host", () => {
    expect(at(22)).toMatchObject({ container: null, origin: { kind: "host" }, processes: [{ name: "sshd" }] });
    expect(at(8080, "any")).toMatchObject({ container: null, scope: "all", processes: [{ name: "node" }] });
  });

  test("a port the running container publishes but its compose files do not: drift", () => {
    const files = new Map(composeFiles);
    files.set("/srv/shop/docker-compose.prod.yml", parseCompose("services: {}\n", "/srv/shop/docker-compose.prod.yml"));
    expect(doorMap({ listeners, containers, composeFiles: files }).find((d) => d.port === 5432)!.origin).toEqual({
      kind: "drift",
      files: ["/srv/shop/docker-compose.yml", "/srv/shop/docker-compose.prod.yml"],
      service: "db",
      file: "/srv/shop/docker-compose.yml",
      serviceLine: 2,
    });
  });

  test("compose files that were not read, and a container started by hand", () => {
    expect(doorMap({ listeners, containers }).find((d) => d.port === 5432)!.origin).toMatchObject({ kind: "compose-unread", service: "db" });
    const [manual] = parseDockerInspect(JSON.stringify([{ Id: "m".repeat(64), Name: "/adminer", State: { Running: true }, Config: { Image: "adminer" }, NetworkSettings: { Ports: { "8080/tcp": [{ HostIp: "0.0.0.0", HostPort: "8081" }] } } }]));
    expect(doorMap({ listeners: [], containers: [manual!] })[0]).toMatchObject({ port: 8081, origin: { kind: "manual" } });
  });

  test("without the userland proxy nothing listens, the published port is still a door", () => {
    const withoutProxy = listeners.filter((l) => !l.processes.some((p) => p.name === "docker-proxy"));
    expect(doorMap({ listeners: withoutProxy, containers, composeFiles }).find((d) => d.port === 5432)).toMatchObject({ listener: null, processes: [], container: { name: "shop-db-1" } });
  });

  test("a stopped container opens nothing", () => {
    const stopped = containers.map((c) => ({ ...c, running: false }));
    expect(doorMap({ listeners: [], containers: stopped })).toEqual([]);
  });
});
