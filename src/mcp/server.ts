import { createInterface } from "node:readline";
import pkg from "../../package.json";
import { isInputError, TOOLS } from "./tools";

// A Model Context Protocol server over stdio, so an assistant can run the scanner itself: one JSON-RPC message per
// line on stdin, one per line on stdout, nothing else on stdout. Written against the specification directly, with
// no SDK: the server offers three tools and needs five methods.
//
// The protocol changed shape in revision 2026-07-28. Before it, a client opened with an `initialize` handshake;
// since then every request carries its protocol version in `_meta` and there is no handshake. A client of either
// kind can connect: `initialize` selects the old behaviour, a request with a version in `_meta` gets the new one.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning

export const MODERN_VERSIONS = ["2026-07-28"];
export const LEGACY_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

const META_VERSION = "io.modelcontextprotocol/protocolVersion";
const META_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER = "io.modelcontextprotocol/serverInfo";

const SERVER_INFO = { name: "exposure", title: "exposure", version: pkg.version };

const INSTRUCTIONS =
  "exposure finds doors left open in Docker Compose setups. `scan` reads a project's files before deployment; `audit` judges a running server " +
  "from command output collected on it. Both only read local files. Findings come from fixed rules and each names a file and line: report them as " +
  "they are, and do not present a result as clean when it read no files (`filesRead` 0) or left doors unjudged (`unjudged` above 0).";

const ERR = { parse: -32700, invalidRequest: -32600, methodNotFound: -32601, invalidParams: -32602, internal: -32603, unsupportedVersion: -32022 };

type Id = string | number;
type Json = Record<string, unknown>;
export type Reply = { jsonrpc: "2.0"; id?: Id; result?: Json; error?: { code: number; message: string; data?: unknown } };

const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);

const fail = (id: Id | undefined, code: number, message: string, data?: unknown): Reply => ({
  jsonrpc: "2.0",
  ...(id === undefined ? {} : { id }),
  error: { code, message, ...(data === undefined ? {} : { data }) },
});

const toolList = () => TOOLS.map(({ name, title, description, inputSchema }) => ({ name, title, description, inputSchema, annotations: { readOnlyHint: true, openWorldHint: false } }));

function callTool(params: Json): Json | { code: number; message: string } {
  const tool = TOOLS.find((t) => t.name === params.name);
  if (!tool) return { code: ERR.invalidParams, message: `Unknown tool: ${String(params.name)}` };
  if (params.arguments !== undefined && !isObject(params.arguments)) return { code: ERR.invalidParams, message: "arguments must be an object" };
  try {
    const out = tool.run(params.arguments ?? {});
    return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }], structuredContent: out, isError: false };
  } catch (e) {
    // the caller can correct these, so they are an answer; anything else is this server's fault and goes up
    if (!isInputError(e)) throw e;
    return { content: [{ type: "text", text: e.message }], isError: true };
  }
}

/** One message in, at most one message out. Notifications, and anything that is not a request, get no reply. */
export function handle(msg: unknown): Reply | null {
  if (Array.isArray(msg)) return fail(undefined, ERR.invalidRequest, "Batches are not supported: send one message per line");
  if (!isObject(msg) || msg.jsonrpc !== "2.0") return fail(undefined, ERR.invalidRequest, "Not a JSON-RPC 2.0 message");
  if (typeof msg.method !== "string") return null; // a response; this server sends no requests, so there is nothing to match it to
  const id = typeof msg.id === "string" || typeof msg.id === "number" ? msg.id : undefined;
  if (id === undefined) return null; // a notification (notifications/initialized, notifications/cancelled)

  const params = isObject(msg.params) ? msg.params : {};
  const ok = (result: Json): Reply => ({ jsonrpc: "2.0", id, result });

  try {
    if (msg.method === "initialize") {
      const asked = params.protocolVersion;
      // the handshake belongs to the old revisions: agree to the client's when it is one of them, else offer the newest of them
      const version = typeof asked === "string" && LEGACY_VERSIONS.includes(asked) ? asked : LEGACY_VERSIONS[0]!;
      return ok({ protocolVersion: version, capabilities: { tools: {} }, serverInfo: SERVER_INFO, instructions: INSTRUCTIONS });
    }
    if (msg.method === "ping") return ok({});

    const meta = isObject(params._meta) ? params._meta : {};
    const version = meta[META_VERSION];
    const modern = version !== undefined;
    if (modern) {
      if (typeof version !== "string" || !MODERN_VERSIONS.includes(version)) {
        return fail(id, ERR.unsupportedVersion, "Unsupported protocol version", { supported: [...MODERN_VERSIONS, ...LEGACY_VERSIONS], requested: version });
      }
      if (!isObject(meta[META_CAPABILITIES])) return fail(id, ERR.invalidParams, `Missing _meta["${META_CAPABILITIES}"]`);
    }
    // what the new revision adds to every result; a client of the old ones gets the result it knows
    const shaped = (result: Json, cache?: Json): Reply => ok(modern ? { resultType: "complete", ...result, ...cache, _meta: { [META_SERVER]: SERVER_INFO } } : result);
    const forever = { ttlMs: 3_600_000, cacheScope: "public" };

    switch (msg.method) {
      case "server/discover":
        if (!modern) return fail(id, ERR.invalidParams, `Missing _meta["${META_VERSION}"]`);
        return shaped({ supportedVersions: MODERN_VERSIONS, capabilities: { tools: {} }, instructions: INSTRUCTIONS }, forever);
      case "tools/list":
        return shaped({ tools: toolList() }, forever);
      case "tools/call": {
        const out = callTool(params);
        return "code" in out && typeof out.code === "number" ? fail(id, out.code, String(out.message)) : shaped(out as Json);
      }
      default:
        return fail(id, ERR.methodNotFound, `Method not found: ${msg.method}`);
    }
  } catch (e) {
    return fail(id, ERR.internal, e instanceof Error ? e.message : String(e));
  }
}

/** A line of input to a line of output, or null when the line asks for no answer. */
export function handleLine(line: string): string | null {
  if (!line.trim()) return null;
  let msg: unknown;
  try {
    msg = JSON.parse(line);
  } catch {
    return JSON.stringify(fail(undefined, ERR.parse, "Parse error: not JSON"));
  }
  const reply = handle(msg);
  return reply && JSON.stringify(reply);
}

/** Serves until stdin closes, which is how a client says it is done. */
export function serve(input: NodeJS.ReadableStream = process.stdin, output: NodeJS.WritableStream = process.stdout): void {
  const lines = createInterface({ input, crlfDelay: Infinity });
  lines.on("line", (line) => {
    const reply = handleLine(line);
    if (reply !== null) output.write(reply + "\n");
  });
}
