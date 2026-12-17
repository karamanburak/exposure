import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import path from "node:path";
import { inCidr } from "../src/audit/address";
import { parseDockerInspect } from "../src/audit/docker";
import { doorMap, type Door } from "../src/audit/doors";
import { judge, type Firewall } from "../src/audit/firewall";
import { evaluate, parseIptables, type Packet } from "../src/audit/iptables";
import { AuditParseError, parseSs } from "../src/audit/ss";
import { parseEndpoint, parseUfwStatus, ufwDecision } from "../src/audit/ufw";

// written by hand after the chains UFW and Docker create; no real server's rules go into the fixtures
const FIXTURES = path.join(import.meta.dir, "fixtures", "audit");
const fixture = (name: string) => readFileSync(path.join(FIXTURES, name), "utf8");

describe("cidr", () => {
  test.each([
    ["172.18.0.2", "172.16.0.0/12", true],
    ["172.32.0.1", "172.16.0.0/12", false],
    ["10.1.2.3", "10.1.2.3", true],
    ["0.0.0.0", "0.0.0.0/0", true],
    ["2001:db8::1", "2001:db8::/32", true],
    ["2001:db9::1", "2001:db8::/32", false],
    ["::ffff:127.0.0.1", "::ffff:0:0/96", true],
    ["172.18.0.2", "::/0", false],
  ])("%s in %s", (address, cidr, expected) => {
    expect(inCidr(address, cidr)).toBe(expected);
  });
});

describe("ufw status", () => {
  const status = parseUfwStatus(fixture("ufw-status.txt"));

  test("status, defaults and every rule", () => {
    expect(status.active).toBe(true);
    expect(status.defaults).toEqual({ incoming: "deny", outgoing: "allow", routed: "deny" });
    expect(status.rules).toHaveLength(10);
  });

  test("a multi-port rule with a comment", () => {
    expect(status.rules[1]).toMatchObject({
      action: "allow",
      direction: "in",
      to: { ports: [{ from: 80, to: 80 }, { from: 443, to: 443 }], protocol: "tcp" },
      from: { address: null },
      v6: false,
      comment: "web",
      line: 9,
    });
  });

  test("source-limited and v6 rules", () => {
    expect(status.rules[3]!.from.address).toBe("203.0.113.0/24");
    expect(status.rules[7]).toMatchObject({ action: "deny", v6: true, to: { ports: [{ from: 5432, to: 5432 }], protocol: null } });
  });

  test.each([
    ["Anywhere", { address: null, ports: null }],
    ["10.0.0.5 5432/tcp", { address: "10.0.0.5", ports: [{ from: 5432, to: 5432 }], protocol: "tcp" }],
    ["443/tcp on eth0", { ports: [{ from: 443, to: 443 }], iface: "eth0" }],
    ["Anywhere on eth0", { address: null, iface: "eth0" }],
    ["3000:3010/udp", { ports: [{ from: 3000, to: 3010 }], protocol: "udp" }],
    ["OpenSSH", { app: "OpenSSH", ports: [{ from: 22, to: 22 }], protocol: "tcp" }],
    ["Some Custom App", { app: "Some Custom App", ports: null }],
    ["2001:db8::/32 (v6)", { address: "2001:db8::/32", v6: true }],
  ])("endpoint %s", (text, expected) => {
    expect(parseEndpoint(text)).toMatchObject(expected);
  });

  test("numbered and plain output, routed rules", () => {
    const out = parseUfwStatus("Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] 22/tcp                     ALLOW IN    Anywhere\n[ 2] 172.18.0.4 443/tcp         ALLOW FWD   Anywhere\n");
    expect(out.defaults).toBeNull();
    expect(out.rules.map((r) => [r.direction, r.to.address])).toEqual([["in", null], ["fwd", "172.18.0.4"]]);
    expect(parseUfwStatus("Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\n").rules[0]!.direction).toBe("in");
  });

  test("inactive UFW decides nothing", () => {
    expect(ufwDecision(parseUfwStatus("Status: inactive\n"), 5432, "tcp", 4)).toBeNull();
  });

  test("output that is not ufw", () => {
    expect(() => parseUfwStatus("ERROR: You need to be root to run this script")).toThrow(AuditParseError);
  });

  describe("decision for a connection from anywhere", () => {
    test.each([
      [22, "tcp", 4, "allow", 8],
      [5432, "tcp", 4, "deny", 10],
      [5432, "udp", 6, "deny", 15],
      [51820, "udp", 4, "allow", 12],
      [443, "tcp", 6, "allow", 14],
    ] as const)("%i/%s v%i → %s (line %i)", (port, protocol, family, action, line) => {
      expect(ufwDecision(status, port, protocol, family)).toMatchObject({ action, rule: { line } });
    });

    test("a port allowed for one network only falls to the default for everyone else", () => {
      expect(ufwDecision(status, 8080, "tcp", 4)).toEqual({ action: "deny", rule: null, allowedFrom: ["203.0.113.0/24"] });
    });

    test("a port no rule mentions gets the default", () => {
      expect(ufwDecision(status, 3000, "tcp", 4)).toMatchObject({ action: "deny", rule: null, allowedFrom: [] });
    });
  });
});

describe("iptables-save", () => {
  const rules = parseIptables(fixture("iptables-save.txt"));

  test("tables, policies and rules", () => {
    expect(Object.keys(rules.tables)).toEqual(["filter", "nat"]);
    expect(rules.tables.filter!.INPUT!.policy).toBe("DROP");
    expect(rules.tables.filter!["DOCKER-USER"]!.policy).toBeNull();
    expect(rules.tables.nat!.DOCKER!.rules).toHaveLength(6);
  });

  test("negation, quoted comments and target options", () => {
    const dnat = rules.tables.nat!.DOCKER!.rules[2]!;
    expect(dnat.matches[0]).toEqual({ flag: "-i", args: ["br-1a2b3c4d5e6f"], negated: true });
    expect(dnat).toMatchObject({ target: "DNAT", targetOptions: [{ flag: "--to-destination", args: ["172.18.0.2:5432"] }] });
    const web = rules.tables.filter!["ufw-user-input"]!.rules[1]!;
    expect(web.matches.find((o) => o.flag === "--comment")!.args).toEqual(["'dapp_web'"]);
  });

  test("`iptables -S` output and the older `-s ! x` negation", () => {
    const r = parseIptables("-P INPUT DROP\n-N DOCKER-USER\n-A DOCKER-USER -s ! 10.0.0.0/8 -j DROP\n");
    expect(r.tables.filter!.INPUT!.policy).toBe("DROP");
    expect(r.tables.filter!["DOCKER-USER"]!.rules[0]!.matches[0]).toEqual({ flag: "-s", args: ["10.0.0.0/8"], negated: true });
  });

  test("says which line it cannot read", () => {
    expect(() => parseIptables("*filter\n-I INPUT -j DROP\n")).toThrow("line 2");
  });

  const pkt = (port: number, protocol = "tcp"): Packet => ({ family: 4, protocol, dport: port, origDport: port, dst: null, forwarded: false });

  test("sshd: UFW's INPUT chains accept it", () => {
    expect(evaluate(rules, "filter", "INPUT", pkt(22)).outcome).toMatchObject({ action: "accept", chain: "ufw-user-input" });
  });

  test("postgres: DNAT in PREROUTING, to the container", () => {
    expect(evaluate(rules, "nat", "PREROUTING", pkt(5432)).outcome).toMatchObject({ action: "dnat", to: { address: "172.18.0.2", port: 5432 } });
  });

  test("redis on 127.0.0.1: the DNAT rule does not apply to traffic from outside", () => {
    expect(evaluate(rules, "nat", "PREROUTING", pkt(6379)).outcome).toMatchObject({ action: "accept", rule: null });
  });

  test("a port nobody allows ends at the INPUT policy", () => {
    expect(evaluate(rules, "filter", "INPUT", pkt(3000)).outcome).toEqual({ action: "drop", rule: null, chain: "INPUT" });
  });
});

describe("firewall verdict", () => {
  const listeners = parseSs(fixture("ss-tulnp.txt"));
  const containers = parseDockerInspect(fixture("docker-inspect.json"));
  const doors = doorMap({ listeners, containers });
  const fw: Firewall = {
    ufw: parseUfwStatus(fixture("ufw-status.txt")),
    iptables: parseIptables(fixture("iptables-save.txt")),
    ip6tables: parseIptables(fixture("ip6tables-save.txt")),
  };
  const at = (port: number, family: Door["family"] = 4, protocol = "tcp") => doors.find((d) => d.port === port && d.family === family && d.protocol === protocol)!;

  test("Docker bypassing UFW: UFW denies 5432, iptables forwards it to the container", () => {
    expect(judge(at(5432), fw)).toMatchObject({
      reach: "public",
      path: "docker",
      ufw: { action: "deny", rule: { line: 10 } },
      decidedBy: "-A DOCKER -d 172.18.0.2/32 ! -i br-1a2b3c4d5e6f -o br-1a2b3c4d5e6f -p tcp -m tcp --dport 5432 -j ACCEPT",
    });
  });

  test("the same port over IPv6 reaches docker-proxy through INPUT, where UFW does apply", () => {
    expect(judge(at(5432, 6), fw)).toMatchObject({ reach: "blocked", path: "host", decidedBy: "-A ufw6-user-input -p tcp -m tcp --dport 5432 -j DROP" });
  });

  test("host programs follow UFW", () => {
    expect(judge(at(22), fw)).toMatchObject({ reach: "public", path: "host", ufw: { action: "allow" } });
    expect(judge(at(51820, 4, "udp"), fw)).toMatchObject({ reach: "public", path: "host" });
  });

  test("allowed for one network only: restricted, with the sources", () => {
    expect(judge(at(8080, "any"), fw)).toMatchObject({ reach: "restricted", allowedFrom: ["203.0.113.0/24"], decidedBy: "policy DROP (INPUT)" });
  });

  test("loopback is local, whatever the firewall says", () => {
    expect(judge(at(6379), fw).reach).toBe("local");
    expect(judge(at(53, 4, "udp"), fw).reach).toBe("local");
  });

  test("without ip6tables output, IPv6 doors are unknown, not closed", () => {
    expect(judge(at(5432, 6), { ...fw, ip6tables: undefined })).toMatchObject({ reach: "unknown", note: "no ip6tables-save output, the real firewall was not read" });
    expect(judge(at(8080, "any"), { ...fw, ip6tables: undefined }).reach).toBe("unknown");
  });

  test("the ufw-docker fix in DOCKER-USER closes the bypass, a `ufw route allow` opens one port again", () => {
    const fixed = fixture("iptables-save.txt")
      .replace(":DOCKER-USER - [0:0]", ":DOCKER-USER - [0:0]\n:ufw-docker-logging-deny - [0:0]")
      .replace(
        "-A DOCKER-USER -j RETURN",
        [
          "-A DOCKER-USER -j ufw-user-forward",
          "-A DOCKER-USER -s 10.0.0.0/8 -j RETURN",
          "-A DOCKER-USER -s 172.16.0.0/12 -j RETURN",
          "-A DOCKER-USER -s 192.168.0.0/16 -j RETURN",
          "-A DOCKER-USER -p udp -m udp --sport 53 --dport 1024:65535 -j RETURN",
          "-A DOCKER-USER -d 192.168.0.0/16 -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ufw-docker-logging-deny",
          "-A DOCKER-USER -d 10.0.0.0/8 -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ufw-docker-logging-deny",
          "-A DOCKER-USER -d 172.16.0.0/12 -p tcp -m tcp --tcp-flags FIN,SYN,RST,ACK SYN -j ufw-docker-logging-deny",
          "-A DOCKER-USER -j RETURN",
          "-A ufw-docker-logging-deny -m limit --limit 3/min --limit-burst 10 -j LOG --log-prefix \"[UFW DOCKER BLOCK] \"",
          "-A ufw-docker-logging-deny -j DROP",
          "-A ufw-user-forward -d 172.18.0.4/32 -p tcp -m tcp --dport 443 -j ACCEPT",
        ].join("\n"),
      );
    const withFix = { ...fw, iptables: parseIptables(fixed) };
    expect(judge(at(5432), withFix)).toMatchObject({ reach: "blocked", path: "docker", decidedBy: "-A ufw-docker-logging-deny -j DROP" });
    expect(judge(at(443), withFix)).toMatchObject({ reach: "public", decidedBy: "-A ufw-user-forward -d 172.18.0.4/32 -p tcp -m tcp --dport 443 -j ACCEPT" });
    expect(judge(at(80), withFix).reach).toBe("blocked");
  });

  // Both found on a real Ubuntu machine with UFW (fixtures/audit-ubuntu): each made the walk stop at "cannot judge" before a rule decided.
  describe("rules UFW writes on every machine", () => {
    const pkt = (family: 4 | 6, protocol: string, dport: number): Packet => ({ family, protocol, dport, origDport: dport, dst: null, forwarded: false });
    const v6 = parseIptables(
      [
        "*filter",
        ":INPUT DROP [0:0]",
        ":ufw6-before-input - [0:0]",
        ":ufw6-user-input - [0:0]",
        "-A INPUT -j ufw6-before-input",
        "-A ufw6-before-input -i lo -j ACCEPT",
        "-A ufw6-before-input -m rt --rt-type 0 -j DROP",
        "-A ufw6-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
        "-A ufw6-before-input -j ufw6-user-input",
        "-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT",
        "-A ufw6-user-input -p tcp -m tcp --dport 5432 -j DROP",
        "COMMIT",
      ].join("\n"),
    );

    test("the IPv6 routing-header drop does not hide the rules after it", () => {
      expect(evaluate(v6, "filter", "INPUT", pkt(6, "tcp", 22)).outcome).toMatchObject({ action: "accept", rule: { raw: "-A ufw6-user-input -p tcp -m tcp --dport 22 -j ACCEPT" } });
      expect(evaluate(v6, "filter", "INPUT", pkt(6, "tcp", 5432)).outcome).toMatchObject({ action: "drop", rule: { raw: "-A ufw6-user-input -p tcp -m tcp --dport 5432 -j DROP" } });
      expect(evaluate(v6, "filter", "INPUT", pkt(6, "tcp", 6379)).outcome).toMatchObject({ action: "drop", rule: null, chain: "INPUT" });
    });

    const v4 = (rule: string) => parseIptables(["*filter", ":INPUT DROP [0:0]", ":elsewhere - [0:0]", rule, "COMMIT"].join("\n"));

    test("a source port is the sender's choice: an ACCEPT on it lets anyone in, a DROP on it stops no one", () => {
      const dhcp = v4("-A INPUT -p udp -m udp --sport 67 --dport 68 -j ACCEPT");
      expect(evaluate(dhcp, "filter", "INPUT", pkt(4, "udp", 68)).outcome.action).toBe("accept");
      expect(evaluate(dhcp, "filter", "INPUT", pkt(4, "udp", 69)).outcome).toMatchObject({ action: "drop", rule: null });
      const low = parseIptables(["*filter", ":INPUT ACCEPT [0:0]", "-A INPUT -p tcp -m tcp --sport 0:1023 --dport 8080 -j DROP", "COMMIT"].join("\n"));
      expect(evaluate(low, "filter", "INPUT", pkt(4, "tcp", 8080)).outcome).toMatchObject({ action: "accept", rule: null });
    });

    test("a source port on a jump to another chain stays unjudged", () => {
      const jump = v4("-A INPUT -p udp -m udp --sport 67 --dport 68 -j elsewhere");
      expect(evaluate(jump, "filter", "INPUT", pkt(4, "udp", 68)).outcome).toMatchObject({ action: "unknown", reason: "cannot judge --sport from outside the machine" });
    });
  });

  describe("DOCKER-USER sees the container port, not the host port", () => {
    // `ports: ["15432:5432"]`
    const ruleset = (dockerUser: string) =>
      parseIptables(
        [
          "*filter",
          ":FORWARD DROP [0:0]",
          ":DOCKER - [0:0]",
          ":DOCKER-USER - [0:0]",
          "-A FORWARD -j DOCKER-USER",
          "-A FORWARD -o br-1a2b3c4d5e6f -j DOCKER",
          "-A DOCKER -d 172.18.0.2/32 ! -i br-1a2b3c4d5e6f -o br-1a2b3c4d5e6f -p tcp -m tcp --dport 5432 -j ACCEPT",
          dockerUser,
          "COMMIT",
          "*nat",
          ":PREROUTING ACCEPT [0:0]",
          ":DOCKER - [0:0]",
          "-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER",
          "-A DOCKER ! -i br-1a2b3c4d5e6f -p tcp -m tcp --dport 15432 -j DNAT --to-destination 172.18.0.2:5432",
          "COMMIT",
        ].join("\n"),
      );
    const door: Door = { ...at(5432), port: 15432 };

    test("a DROP on the host port never matches", () => {
      expect(judge(door, { iptables: ruleset("-A DOCKER-USER -p tcp -m tcp --dport 15432 -j DROP") }).reach).toBe("public");
    });

    test("--ctorigdstport matches the port the client used", () => {
      expect(judge(door, { iptables: ruleset("-A DOCKER-USER -p tcp -m conntrack --ctorigdstport 15432 -j DROP") }).reach).toBe("blocked");
    });

    test("so does the container port", () => {
      expect(judge(door, { iptables: ruleset("-A DOCKER-USER -p tcp -m tcp --dport 5432 -j DROP") }).reach).toBe("blocked");
    });

    test("a condition it cannot judge makes the verdict unknown, with the reason", () => {
      expect(judge(door, { iptables: ruleset("-A DOCKER-USER -m set --match-set allowlist src -j ACCEPT") })).toMatchObject({
        reach: "unknown",
        note: "cannot judge --match-set from outside the machine",
        decidedBy: "-A DOCKER-USER -m set --match-set allowlist src -j ACCEPT",
      });
    });
  });

  test("ufw limit: a first connection is not rate limited", () => {
    const limited = fixture("iptables-save.txt").replace(
      "-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT",
      [
        "-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --set --name DEFAULT --mask 255.255.255.255 --rsource",
        "-A ufw-user-input -p tcp -m tcp --dport 22 -m conntrack --ctstate NEW -m recent --update --seconds 30 --hitcount 6 --name DEFAULT --mask 255.255.255.255 --rsource -j ufw-user-limit",
        "-A ufw-user-input -p tcp -m tcp --dport 22 -j ufw-user-limit-accept",
      ].join("\n"),
    );
    expect(judge(at(22), { iptables: parseIptables(limited) })).toMatchObject({ reach: "public", decidedBy: "-A ufw-user-limit-accept -j ACCEPT" });
  });

  test("Docker's rules missing from iptables: judged as host traffic, and the report says why", () => {
    const noDocker = parseIptables("*filter\n:INPUT DROP [0:0]\n-A INPUT -p tcp -m tcp --dport 5432 -j ACCEPT\nCOMMIT\n");
    expect(judge(at(5432), { iptables: noDocker })).toMatchObject({ reach: "public", path: "host", note: expect.stringContaining("nftables backend") });
  });
});
