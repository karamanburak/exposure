// Caddyfile reader: which site and path a Caddy server forwards to which upstream.
// Only what exposure needs: site addresses, reverse_proxy upstreams, the handle/route blocks around them and
// whether a login (basic_auth, forward_auth) guards the route. Snippets and `import` are not expanded.

export type CaddyNode = {
  tokens: string[];
  line: number;
  /** the directive's block, null when it has none */
  children: CaddyNode[] | null;
};

export type Upstream = { host: string; port: string };

export type CaddyRoute = {
  /** site addresses as written, e.g. ["shop.example.com", "www.shop.example.com"] */
  sites: string[];
  /** path matcher of the route, as written (e.g. "/api/*" or "@admin"); null for the whole site */
  path: string | null;
  upstreams: Upstream[];
  /** a basic_auth / forward_auth that covers this route */
  guarded: boolean;
  line: number;
  /** the reverse_proxy line as written */
  raw: string;
};

export type CaddyFile = { path: string; routes: CaddyRoute[] };

type Token = { text: string; line: number; /** first token on its line */ start: boolean };

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let line = 1;
  let start = true;
  let i = 0;
  while (i < source.length) {
    const c = source[i]!;
    if (c === "\n") {
      line++;
      start = true;
      i++;
    } else if (c === "\\" && source[i + 1] === "\n") {
      // line continuation: the next line belongs to this directive
      line++;
      i += 2;
    } else if (/\s/.test(c)) i++;
    else if (c === "#") while (i < source.length && source[i] !== "\n") i++;
    else {
      let text = "";
      const at = line;
      if (c === '"' || c === "`") {
        i++;
        while (i < source.length && source[i] !== c) {
          if (c === '"' && source[i] === "\\" && i + 1 < source.length) i++;
          if (source[i] === "\n") line++;
          text += source[i++];
        }
        i++;
      } else while (i < source.length && !/\s/.test(source[i]!)) text += source[i++];
      tokens.push({ text, line: at, start });
      start = false;
    }
  }
  return tokens;
}

/** Groups tokens into directives (one per line) and their blocks. */
export function parseBlocks(source: string): CaddyNode[] {
  const tokens = tokenize(source);
  let i = 0;
  const block = (): CaddyNode[] => {
    const nodes: CaddyNode[] = [];
    while (i < tokens.length) {
      const t = tokens[i]!;
      if (t.text === "}") {
        i++;
        return nodes;
      }
      const node: CaddyNode = { tokens: [], line: t.line, children: null };
      do {
        node.tokens.push(tokens[i]!.text);
        i++;
      } while (i < tokens.length && !tokens[i]!.start && tokens[i]!.text !== "}");
      if (node.tokens[node.tokens.length - 1] === "{") {
        node.tokens.pop();
        node.children = block();
      }
      nodes.push(node);
    }
    return nodes;
  };
  return block();
}

const AUTH = new Set(["basic_auth", "basicauth", "forward_auth"]);
const ROUTE_BLOCKS = new Set(["handle", "handle_path", "route"]);
const isMatcher = (t: string | undefined) => t !== undefined && (t.startsWith("/") || t.startsWith("@") || t === "*");

/** "http://app:3000", "app:3000", "app", "[::1]:3000" → host and port; null for placeholders and sockets. */
export function parseUpstream(raw: string): Upstream | null {
  if (raw.includes("{") || raw.startsWith("unix/")) return null;
  const scheme = raw.match(/^([a-z0-9+]+):\/\//i)?.[1]?.toLowerCase();
  const rest = scheme ? raw.slice(scheme.length + 3) : raw;
  const m = rest.match(/^(\[[^\]]+\]|[^:/]+)(?::(\d+))?/);
  if (!m) return null;
  return { host: m[1]!.replace(/^\[|\]$/g, ""), port: m[2] ?? (scheme === "https" ? "443" : "80") };
}

const LOCAL_SITE = /^(?:https?:\/\/)?(localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i;

export function parseCaddyfile(source: string, path: string): CaddyFile {
  const lines = source.split(/\r?\n/);
  let top = parseBlocks(source).filter((n) => {
    // global options `{ ... }` and snippets `(name) { ... }` are not sites
    if (n.tokens.length === 0) return false;
    return !(n.tokens.length === 1 && /^\(.+\)$/.test(n.tokens[0]!));
  });
  // a file with a single site may leave out the braces: the first line is the address, the rest its directives
  if (top.length && top.every((n) => n.children === null)) {
    top = [{ tokens: top[0]!.tokens, line: top[0]!.line, children: top.slice(1) }];
  }

  const routes: CaddyRoute[] = [];
  for (const site of top) {
    if (!site.children) continue;
    const sites = site.tokens.flatMap((t) => t.split(",")).filter(Boolean);
    // a site only served on this machine is not a public door
    if (sites.every((s) => LOCAL_SITE.test(s))) continue;
    const walk = (nodes: CaddyNode[], path: string | null, auth: (string | null)[]) => {
      // a login in this block covers everything in it; one with a matcher only covers that matcher
      const here = [...auth, ...nodes.filter((n) => AUTH.has(n.tokens[0]!)).map((n) => (isMatcher(n.tokens[1]) ? n.tokens[1]! : null))];
      for (const n of nodes) {
        const [name, ...args] = n.tokens;
        if (name && ROUTE_BLOCKS.has(name) && n.children) walk(n.children, isMatcher(args[0]) ? args[0]! : path, here);
        if (name !== "reverse_proxy") continue;
        const matcher = isMatcher(args[0]) ? args.shift()! : null;
        const targets = [...args, ...(n.children ?? []).filter((c) => c.tokens[0] === "to").flatMap((c) => c.tokens.slice(1))];
        const upstreams = targets.map(parseUpstream).filter((u): u is Upstream => u !== null);
        if (!upstreams.length) continue;
        const routePath = matcher ?? path;
        routes.push({
          sites,
          path: routePath,
          upstreams,
          guarded: here.some((a) => a === null || a === routePath),
          line: n.line,
          raw: lines[n.line - 1]!.trim(),
        });
      }
    };
    walk(site.children, null, []);
  }
  return { path, routes };
}
