# exposure

[![ci](https://github.com/karamanburak/exposure/actions/workflows/ci.yml/badge.svg)](https://github.com/karamanburak/exposure/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Find the doors you left open, before they reach a server.**

A security scanner for Docker Compose setups. It reads your compose files, Dockerfiles, `package.json` scripts,
`.env` files and Caddyfiles and tells you what would be reachable from the internet, what sits behind it, and exactly which line
to change. On a running server it goes one step further and checks what the firewall really does with each port.

```
$ exposure scan ./lab/vulnerable

docker-compose.yml
  CRITICAL Node.js inspector is reachable from the internet   EXP001 · line 9 · api
  │ 9229:9229
  │ The inspector protocol has no authentication. Anyone who reaches it can run code inside the container.
  │ Ports published by Docker skip UFW and most host firewalls, so a firewall on the server does not protect this.
  │ fix: Bind it to localhost and reach it through an SSH tunnel:
  │        ports:
  │          - "127.0.0.1:9229:9229"
  …
23 findings: 4 critical, 10 high, 6 medium, 3 low
```

## Contents

- [Why](#why)
- [Install & run](#install--run)
- Three ways to use it: [in pull requests](#in-pull-requests-github-action), [on the server](#on-the-server-audit),
  [with an AI assistant](#with-an-ai-assistant-mcp)
- [Rules](#rules)
- How it reads your setup: [overlays](#overlays), [reverse proxies](#reverse-proxies),
  [accepting a risk](#accepting-a-risk)
- [How it compares](#how-it-compares) to Shodan and to general IaC scanners
- [The lab](#the-lab), [as a game](#as-a-game), [roadmap](#roadmap), [scope](#scope)

## Why

Small teams run their dev and staging stacks on a single server with Docker Compose. The mistakes are always the
same: a debug port published "just for a day", a database or Redis on `0.0.0.0`, Grafana with `admin/admin`, an
admin UI still on its default login. Docker's published ports bypass UFW, so "but we have a firewall" often isn't true.

Any one of these is enough to lose the server: the Node.js inspector, for example, runs code for anyone who reaches
it, no password asked. Every one of those doors is visible in the compose file. This tool reads it for you.

## Install & run

With Node.js 20 or newer, nothing to install:

```sh
npx exposure-cli scan path/to/project
```

Every command below works the same way (`npx exposure-cli audit --from audit`, `npx exposure-cli rules`,
`npx exposure-cli mcp`); the examples in this README write `exposure` for short.

To work on the code, or to build the standalone binary, clone it. This needs [Bun](https://bun.sh):

```sh
git clone https://github.com/karamanburak/exposure.git
cd exposure
bun install
bun src/cli.ts scan path/to/project      # or: bun run scan path/to/project
bun run build                             # standalone binary at dist/exposure
bun run playground                        # browser UI at http://localhost:4173
```

To see it work before pointing it at your own project, scan the two stacks that ship with the repository:

```sh
bun src/cli.ts scan lab/vulnerable        # 23 findings
bun src/cli.ts scan lab/fixed             # none
```

The playground runs the same scanner in the browser: open or drop a project folder, or paste a compose file. Files
are read locally and never uploaded.

| Command | Does |
|---|---|
| `exposure scan [path]` | scans compose files, Dockerfiles, `package.json`, `.env` files and Caddyfiles |
| `exposure audit --from <dir>` | judges a running server from command output collected on it |
| `exposure rules` | lists all rules |
| `exposure mcp` | serves scan, audit and rules to an AI assistant |

Options: `--format terminal|json|sarif|github` (SARIF 2.1.0 for GitHub code scanning, `github` for annotations in
a GitHub Actions log; paths are relative to the current directory, so run it from the repository root),
`--summary <file>` (append a Markdown summary), `--fail-on critical|high|medium|low|none` (exit code 1 at that severity or worse,
default `high`), `-f <compose file>`, `--config <file>`, `--no-color`.

## In pull requests (GitHub Action)

```yaml
# .github/workflows/exposure.yml
name: exposure
on: pull_request

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # for the code scanning upload
    steps:
      - uses: actions/checkout@v5
      - uses: karamanburak/exposure@v1
        with:
          fail-on: high          # critical | high | medium | low | none
          # path: infra          # where your compose files are (default: repository root)
          # config: infra/.exposure.yml
```

Findings appear as alerts on the changed lines and in the repository's Security tab, and the check fails at
`fail-on` or worse. Every run also writes a summary table to the job page.

Code scanning is free for public repositories; private ones need GitHub Advanced Security. Without it, set
`upload-sarif: "false"` (and drop `security-events: write`): findings then show up as annotations on the lines
instead, the same way linters report. Pull requests from forks get a read-only token and cannot upload SARIF either,
so `upload-sarif: "false"` is the setting for them too.

The same output is available outside the Action: `--format github` prints annotations, `--summary <file>` appends
the Markdown summary.

## On the server (audit)

`exposure scan` reads what the files ask for. `exposure audit` reads what a server really does, from the output of
five commands. Collect them on the server as root, into one folder:

```sh
mkdir audit && cd audit
ss -tulnp > ss.txt
docker inspect $(docker ps -q) > docker-inspect.json
ufw status verbose > ufw.txt
iptables-save > iptables.txt
ip6tables-save > ip6tables.txt
# each compose file under compose/ with its full path, so a port can be matched to its line
mkdir -p compose/srv/shop && cp /srv/shop/docker-compose*.yml compose/srv/shop/
```

Treat that folder like a secret. `docker inspect` prints every container's environment variables, passwords
included, and the compose files and firewall rules describe the server to anyone who reads them. Keep it out of
git, and delete it when you are done. exposure reads ports, labels and image names from it; environment variables
are not read and do not appear in its output.

Then, on the server or on your own machine with the folder copied over:

```sh
exposure audit --from audit
```

The report starts with the door map: every port the machine answers on, the container or program that holds it,
the compose line that asked for it, what UFW was told and what the firewall really does with a new connection
from the internet.

```
  PORT       ADDRESS     REACH    UFW    OWNER                 SOURCE
  22/tcp     0.0.0.0     public   allow  sshd (host)           -
  443/tcp    0.0.0.0     public   allow  shop-caddy-1 (caddy)  /srv/shop/docker-compose.yml:16
  5432/tcp   0.0.0.0     public   deny   shop-db-1 (db)        /srv/shop/docker-compose.prod.yml:4
  6379/tcp   127.0.0.1   local    -      shop-cache-1 (cache)  /srv/shop/docker-compose.yml:10
```

The third row is the one to look for: UFW denies 5432, and it is public anyway, because Docker forwards published
ports before UFW's rules are asked. Findings follow the map (EXP101–EXP104), each with the rule that let the packet
through and a fix.

Limits, so the report is not read for more than it is:

- It reads iptables rules. A server whose firewall is written in nftables alone is not judged yet.
- A door the firewall output cannot settle is listed as `unknown`, never as closed. Without `iptables.txt` every
  door is unknown and the report says the audit is incomplete.
- `ufw.txt` is optional (no UFW, no file); `ss.txt` and `docker-inspect.json` are required.
- It has been run against one real setup so far: an Ubuntu virtual machine with Docker and UFW running
  `lab/vulnerable`. That output is in `test/fixtures/audit-ubuntu` and part of the tests; the other fixtures
  (`test/fixtures/audit`) are written by hand in the format of each command's output. Other distributions and
  firewall setups may print things it does not read yet.
- Output is `terminal` or `json`; `--fail-on` works as in `scan`. Accepted risks in `.exposure.yml` apply to
  `scan` only.

## With an AI assistant (MCP)

`exposure mcp` serves the scanner over the [Model Context Protocol](https://modelcontextprotocol.io), so an
assistant that speaks it can run exposure itself instead of you pasting output into a chat:

| Tool    | Does                                                                                         |
| ------- | -------------------------------------------------------------------------------------------- |
| `scan`  | what `exposure scan` does: findings with file, line, reason and fix                          |
| `audit` | what `exposure audit --from` does: the door map as rows, and the findings                    |
| `rules` | every rule id with its title                                                                 |

The rules find; the assistant explains, orders and edits. It gets the same findings the CLI prints and adds
none of its own.

The server is a local process the assistant's client starts and talks to over stdin and stdout. The command to
register is:

```sh
npx -y exposure-cli mcp                           # or from a clone: bun /absolute/path/to/exposure/src/cli.ts mcp
```

In Claude Code, for example: `claude mcp add --transport stdio exposure -- npx -y exposure-cli mcp`. Other
clients take the same command and arguments in their own configuration.

What to know:

- It only reads files on your machine. It runs no commands, changes nothing and opens no network connection.
- What a tool returns goes to the assistant, and with a hosted assistant to its provider. Secrets in scan
  findings are masked as in every other output; the audit tool returns the door rows and findings, not the
  collected `docker inspect` records.
- A result that read nothing is not a pass: `scan` returns `filesRead` and a note when it is zero, `audit`
  returns `unjudged` and the warnings the CLI would print to stderr.
- It answers both forms of the protocol: the `initialize` handshake of the revisions up to 2025-11-25 and the
  per-request metadata of revision 2026-07-28. It is written against the specification without an SDK and tested
  with messages in the specification's format (`test/mcp.test.ts`); Claude Code connects to it and
  lists the three tools; tool calls made by an assistant have not been tried yet.

## Rules

In the files (`exposure scan`):

| Id | What it finds |
|---|---|
| EXP001 | A sensitive service (database, cache, broker, admin UI, debugger, Docker API) published on all interfaces |
| EXP002 | Any other port published on all interfaces (reverse proxies on 80/443 are the intended door and pass) |
| EXP003 | Debugger flags on 0.0.0.0 in `command`, `entrypoint`, `NODE_OPTIONS`, `JAVA_TOOL_OPTIONS` |
| EXP004 | Well-known default passwords, including `${VAR:-admin}` defaults and `.env` files |
| EXP005 | The Docker socket mounted into a container |
| EXP006 | `privileged: true` |
| EXP007 | `network_mode: host`, `pid: host` |
| EXP008 | Dangerous capabilities (`ALL`, `SYS_ADMIN`, `SYS_MODULE`, …) |
| EXP009 | Containers that keep `NET_RAW` (used for scanning and spoofing from a compromised container) |
| EXP010 | Security switched off: TLS checks disabled, database dev modes, anonymous Grafana, Elasticsearch without auth |
| EXP011 | Secrets and passwords in connection strings written into compose files (values are masked in the report) |
| EXP012 | A debugger baked into a Dockerfile `CMD` / `ENTRYPOINT` / `ENV` |
| EXP013 | npm scripts that open a debugger on all interfaces |
| EXP014 | Images whose final stage runs as root |
| EXP015 | A sensitive service that a Caddyfile publishes without a login in front; one level worse with a default password or security switched off |

On a running server (`exposure audit`):

| Id | What it finds |
|---|---|
| EXP101 | A port UFW denies that is open to the internet anyway, because Docker publishes it past UFW |
| EXP102 | A sensitive service (database, cache, admin UI, debugger) the firewall lets the internet reach |
| EXP103 | A running container that differs from its compose files: a port they do not publish, or one they bind to localhost |
| EXP104 | A public port no file accounts for: a container started by hand, or a socket whose owner is not known |

Every rule is a pure function with unit tests (`test/`). Compose YAML is parsed with source positions, including
merge keys (`<<: *defaults`), so every finding points at a real line.

## Overlays

exposure reads compose files the way they are run, because a port added "just for debugging" usually lives in an
override, not in the main file:

- `docker-compose.yml` is merged with `docker-compose.override.yml`, as plain `docker compose up` does.
- Variants such as `docker-compose.prod.yml` are merged onto `docker-compose.yml`, as
  `docker compose -f docker-compose.yml -f docker-compose.prod.yml` does. On its own a variant is only a fragment.
- `-f` (repeatable) takes over and merges exactly the files you name, in order.

Merging follows [Compose's rules](https://docs.docker.com/reference/compose-file/merge/): single values are replaced,
`environment` merges by name, `ports` and capabilities add up, `volumes` replace by container path, and `!reset` /
`!override` work. Every finding points at the file and line that wrote the value, so a debug port added in the
override is reported there, while the base file's `image:` still tells exposure that the port is a Node.js inspector.

## Reverse proxies

A port kept off the host is not the end of the story: the proxy can publish the service anyway. exposure reads
Caddyfiles (`Caddyfile`, `Caddyfile.*`, `*.caddyfile`) and follows every `reverse_proxy` to the compose service
behind it, by service name, or by published port when Caddy runs on the host (`reverse_proxy localhost:8080`).

```caddyfile
grafana.shop.example.com {
	reverse_proxy grafana:3000        # EXP015: Grafana is public, and still has the default password
}
```

An ordinary app behind the proxy is the point of having one and is not reported. A route behind `basic_auth` or
`forward_auth` counts as guarded; a login with a path matcher only guards that path. A Caddyfile belongs to the
stack that mounts it (`./Caddyfile:/etc/caddy/Caddyfile`), otherwise to the compose files in a directory above it.
Snippets and `import` are not expanded yet; nginx and Traefik labels come next.

## Accepting a risk

Sometimes an open port is fine: it sits behind a VPN, or it is a public service on purpose. Say so in
`.exposure.yml` next to your compose file, and say why:

```yaml
ignore:
  - rule: EXP002
    service: web                      # optional: only this service
    file: infra/docker-compose.yml    # optional: only this file
    reason: Only reachable through the office VPN
    until: 2026-12-31                 # optional: stops working after this day
```

`reason` is required, because an accepted risk should be a decision someone can read later. Accepted findings never
fail a build, but they stay visible: the terminal report counts them and SARIF marks them as suppressed with the
reason. An ignore that has expired, or no longer matches anything, prints a warning. Typos and unknown rules stop the
scan with exit code 2 instead of being silently ignored.

## How it compares

### Shodan

Shodan is great, and attackers use it too. It tells you a port is open **after** it is open, at the same moment it
tells everyone else. exposure works earlier and goes deeper:

| | Shodan | exposure |
|---|---|---|
| When | after the port is live, at the next crawl | before deploy, in the pull request |
| What | open ports and banners, from outside | the config: which service, which line, why |
| Fix | — | the exact change to make |
| Latent risks | can't see a service on `0.0.0.0` that a cloud firewall happens to block today | flags it |
| Beyond ports | — | privileged containers, Docker socket, capabilities, default passwords, debug flags |

### General IaC scanners

Tools like [KICS](https://docs.kics.io/) and [Trivy](https://trivy.dev/) cover many formats (Terraform, Kubernetes,
Dockerfiles) and are a good choice if you need all of them. exposure does one setup, a small team running Docker
Compose on a server, and goes deeper there:

- It knows the services. Port 9229 is a Node.js inspector that runs code without authentication, 15672 is a RabbitMQ
  UI whose default login is `guest/guest`. The finding says that, not just "port open".
- It reads the files around the compose file: a debugger flag hidden in an npm script, a default password in `.env`.
- It follows the reverse proxy. A service with no published port is still public when the Caddyfile routes a
  subdomain to it, and a default password makes that worse.
- Every finding points at a line and comes with a change you can paste.
- It checks the running server too (`exposure audit`, above): a compose line is matched with the socket that is
  actually listening and the firewall rule that does, or does not, block it.

## The lab

`lab/vulnerable` is a typical "it works, ship it" stack with every mistake planted on purpose (23 findings).
`lab/fixed` is the same stack with one public door, Caddy on 80/443 routing only the API (and Grafana behind a
login), and no findings. Both are part of the test
suite. Never deploy `lab/vulnerable`.

## As a game

[Backlot](https://karamanburak.github.io/backlot/) is a browser puzzle built on this scanner: eight scenes on a
film studio lot, each one a compose file, and the verdict comes from `scanSources` and `auditSources` running in
the page. Source: [karamanburak/backlot](https://github.com/karamanburak/backlot).

## Roadmap

See [docs/ROADMAP.md](docs/ROADMAP.md): collecting the audit's input on the server in one step, nftables,
safe service fingerprinting, an HTML report and an optional local-LLM explanation.

## Scope

exposure is for systems you own. It reads files; it does not scan other people's servers.

## License

[MIT](LICENSE)
