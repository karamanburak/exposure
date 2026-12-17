import { afterAll, describe, expect, test } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { handle, handleLine, LEGACY_VERSIONS, MODERN_VERSIONS } from "../src/mcp/server";

// `exposure mcp`: the messages are written the way the specification's examples write them. That checks this
// server against a reading of the specification; a real client is the other half and is tried by hand.

const ROOT = path.join(import.meta.dir, "..");
const LAB = path.join(ROOT, "lab", "vulnerable");
const UBUNTU = path.join(import.meta.dir, "fixtures", "audit-ubuntu");

const tmp = mkdtempSync(path.join(tmpdir(), "exposure-mcp-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const META = {
  "io.modelcontextprotocol/protocolVersion": "2026-07-28",
  "io.modelcontextprotocol/clientInfo": { name: "test", version: "0" },
  "io.modelcontextprotocol/clientCapabilities": {},
};

let nextId = 1;
const request = (method: string, params?: Record<string, unknown>) => handle({ jsonrpc: "2.0", id: nextId++, method, params })!;
/** A request the way a client of the 2026-07-28 revision sends it: version and capabilities on every request. */
const modern = (method: string, params: Record<string, unknown> = {}) => request(method, { ...params, _meta: META });
const call = (name: string, args: Record<string, unknown>) => {
  const { result } = modern("tools/call", { name, arguments: args });
  return result as { content: { type: string; text: string }[]; structuredContent?: any; isError: boolean };
};

describe("handshake of the revisions up to 2025-11-25", () => {
  test("initialize answers with the client's version when it is supported", () => {
    const res = request("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "0" } });
    expect(res.result).toMatchObject({ protocolVersion: "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "exposure" } });
    expect(typeof res.result!.instructions).toBe("string");
  });

  test("an unknown version is answered with the newest one of that kind", () => {
    const res = request("initialize", { protocolVersion: "1999-01-01", capabilities: {}, clientInfo: { name: "test", version: "0" } });
    expect(res.result!.protocolVersion).toBe(LEGACY_VERSIONS[0]);
  });

  test("notifications get no reply", () => {
    expect(handle({ jsonrpc: "2.0", method: "notifications/initialized" })).toBeNull();
    expect(handle({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 1 } })).toBeNull();
  });

  test("ping answers with an empty result", () => {
    expect(request("ping").result).toEqual({});
  });

  test("requests without _meta get the result shape those revisions know", () => {
    const list = request("tools/list").result!;
    expect(Object.keys(list)).toEqual(["tools"]);
    const res = request("tools/call", { name: "rules", arguments: {} }).result!;
    expect(res.resultType).toBeUndefined();
    expect(res.isError).toBe(false);
  });
});

describe("per-request metadata of revision 2026-07-28", () => {
  test("server/discover names the versions, the capability and the server", () => {
    const res = modern("server/discover").result!;
    expect(res).toMatchObject({ resultType: "complete", supportedVersions: MODERN_VERSIONS, capabilities: { tools: {} }, cacheScope: "public" });
    expect(typeof res.ttlMs).toBe("number");
    expect((res._meta as any)["io.modelcontextprotocol/serverInfo"].name).toBe("exposure");
  });

  test("results carry resultType", () => {
    expect(modern("tools/list").result).toMatchObject({ resultType: "complete", cacheScope: "public" });
    expect(modern("tools/call", { name: "rules", arguments: {} }).result!.resultType).toBe("complete");
  });

  test("a version this server does not speak is refused with the ones it does", () => {
    const res = request("tools/list", { _meta: { ...META, "io.modelcontextprotocol/protocolVersion": "2099-01-01" } });
    expect(res.error).toMatchObject({ code: -32022, data: { requested: "2099-01-01" } });
    expect((res.error!.data as any).supported).toContain("2026-07-28");
  });

  test("a request without client capabilities is malformed", () => {
    const res = request("tools/list", { _meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" } });
    expect(res.error!.code).toBe(-32602);
  });
});

describe("tools/list", () => {
  const tools = modern("tools/list").result!.tools as any[];

  test("offers scan, audit and rules, in a fixed order", () => {
    expect(tools.map((t) => t.name)).toEqual(["scan", "audit", "rules"]);
  });

  test("every tool has an object schema, a description and is marked read-only", () => {
    for (const t of tools) {
      expect(t.inputSchema.type).toBe("object");
      expect(t.description.length).toBeGreaterThan(40);
      expect(t.annotations).toEqual({ readOnlyHint: true, openWorldHint: false });
      expect(t.run).toBeUndefined();
    }
  });
});

describe("scan tool", () => {
  test("the vulnerable lab: findings with file, line and fix, as structured content and as text", () => {
    const res = call("scan", { path: LAB });
    expect(res.isError).toBe(false);
    const out = res.structuredContent;
    expect(out.filesRead).toBeGreaterThan(0);
    expect(out.findings.length).toBeGreaterThan(5);
    for (const f of out.findings) {
      expect(f.rule).toMatch(/^EXP\d{3}$/);
      expect(f.line).toBeGreaterThan(0);
      expect(f.fix.length).toBeGreaterThan(0);
    }
    expect(out.note).toBeNull();
    expect(JSON.parse(res.content[0]!.text)).toEqual(out);
  });

  test("a folder with nothing to read is not reported as clean", () => {
    const empty = path.join(tmp, "empty");
    mkdirSync(empty);
    const out = call("scan", { path: empty }).structuredContent;
    expect(out.findings).toEqual([]);
    expect(out.filesRead).toBe(0);
    expect(out.note).toContain("Nothing was read");
  });

  test("accepted risks are listed with their reason", () => {
    const out = call("scan", { path: path.join(import.meta.dir, "fixtures", "accepted") }).structuredContent;
    expect(out.accepted.length + out.findings.length).toBeGreaterThan(0);
    for (const a of out.accepted) expect(typeof a.reason).toBe("string");
  });

  test("a missing path is a failed call the caller can correct, not a protocol error", () => {
    const res = call("scan", { path: path.join(tmp, "nope") });
    expect(res.isError).toBe(true);
    expect(res.content[0]!.text).toContain("Path not found");
  });

  test("a missing or mistyped argument is a failed call", () => {
    expect(call("scan", {}).isError).toBe(true);
    expect(call("scan", { path: 5 }).isError).toBe(true);
    expect(call("scan", { path: LAB, compose_files: "docker-compose.yml" }).isError).toBe(true);
  });
});

describe("audit tool", () => {
  test("the Ubuntu VM: door rows and the seven EXP101, without the containers' inspect records", () => {
    const res = call("audit", { from: UBUNTU });
    expect(res.isError).toBe(false);
    const out = res.structuredContent;
    expect(out.summary).toEqual({ doors: 25, public: 10, unjudged: 0 });
    expect(out.findings.filter((f: any) => f.rule === "EXP101")).toHaveLength(7);
    expect(out.note).toBeNull();
    expect(Object.keys(out.doors[0]).sort()).toEqual(["address", "allowedFrom", "decidedBy", "note", "owner", "port", "protocol", "reach", "source", "ufw"]);
    const pg = out.doors.filter((d: any) => d.port === 5432);
    expect(pg.map((d: any) => [d.address, d.reach])).toEqual(expect.arrayContaining([["0.0.0.0", "public"], ["::", "blocked"]]));
    expect(res.content[0]!.text).not.toContain("NetworkSettings");
  });

  test("without the firewall files the result says it is incomplete", () => {
    const dir = path.join(tmp, "no-firewall");
    mkdirSync(dir);
    for (const f of ["ss.txt", "docker-inspect.json"]) cpSync(path.join(UBUNTU, f), path.join(dir, f));
    const out = call("audit", { from: dir }).structuredContent;
    expect(out.unjudged).toBeGreaterThan(0);
    expect(out.note).toContain("could not be judged");
    expect(out.warnings.length).toBeGreaterThan(0);
    expect(out.doors.some((d: any) => d.reach === "unknown")).toBe(true);
  });

  test("a folder that is not an audit folder is a failed call that names the missing file", () => {
    const res = call("audit", { from: tmp });
    expect(res.isError).toBe(true);
    expect(res.content[0]!.text).toContain("ss.txt not found");
  });
});

describe("rules tool", () => {
  test("lists the scan rules and the audit rules", () => {
    const { rules } = call("rules", {}).structuredContent;
    expect(rules.find((r: any) => r.id === "EXP001").scope).toBe("scan");
    expect(rules.find((r: any) => r.id === "EXP101").scope).toBe("audit");
    for (const r of rules) expect(r.title.length).toBeGreaterThan(0);
  });
});

describe("protocol errors", () => {
  test("an unknown tool", () => {
    expect(modern("tools/call", { name: "nope", arguments: {} }).error).toMatchObject({ code: -32602, message: "Unknown tool: nope" });
  });

  test("an unknown method", () => {
    expect(modern("resources/list").error!.code).toBe(-32601);
  });

  test("a line that is not JSON, a batch, and a message that is not JSON-RPC", () => {
    expect(JSON.parse(handleLine("{not json")!).error.code).toBe(-32700);
    expect(handle([{ jsonrpc: "2.0", id: 1, method: "ping" }])!.error!.code).toBe(-32600);
    expect(handle({ id: 1, method: "ping" })!.error!.code).toBe(-32600);
  });

  test("blank lines and responses are ignored", () => {
    expect(handleLine("   ")).toBeNull();
    expect(handle({ jsonrpc: "2.0", id: 1, result: {} })).toBeNull();
  });
});

describe("exposure mcp, as a process", () => {
  const lines = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "test", version: "0" } } },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "scan", arguments: { path: LAB } } },
    { jsonrpc: "2.0", id: "d", method: "server/discover", params: { _meta: META } },
  ];
  const res = Bun.spawnSync(["bun", path.join(ROOT, "src", "cli.ts"), "mcp"], { stdin: Buffer.from(lines.map((l) => JSON.stringify(l)).join("\n") + "\n"), cwd: tmp });
  const out = res.stdout.toString();

  test("exits cleanly when stdin closes", () => {
    expect(res.exitCode).toBe(0);
  });

  test("stdout holds one JSON-RPC message per line and nothing else, one per request, in order", () => {
    const replies = out.trimEnd().split("\n").map((l) => JSON.parse(l));
    expect(replies.map((r) => r.id)).toEqual([1, 2, 3, "d"]);
    for (const r of replies) expect(r.jsonrpc).toBe("2.0");
    expect(replies[2].result.structuredContent.findings.length).toBeGreaterThan(5);
    expect(replies[3].result.supportedVersions).toEqual(MODERN_VERSIONS);
  });
});
