# exposure · Roadmap

**Principle:** rules find, humans fix. Every finding points at a line and comes with a concrete change.
An LLM may explain and prioritise, never discover.

## Phase 1 · Static scanner ✅
- [x] Compose parser with source lines, short and long port syntax, list and map environments, merge keys
- [x] Dockerfile, package.json and .env readers
- [x] Knowledge base: 19 service kinds by image and port, default credentials, insecure settings, debugger flags
- [x] 14 rules (EXP001–EXP014) with fixes; secrets masked in output
- [x] Terminal and JSON reports, exit codes for CI (`--fail-on`)
- [x] Vulnerable and fixed lab, used as end-to-end tests
- [x] Standalone binary (`bun build --compile`)

## Phase 2 · CI
- [x] SARIF output → findings as inline annotations in GitHub code scanning
- [x] GitHub Action (`uses: karamanburak/exposure@v1`) with a short setup in the README: code scanning upload, or
      annotations for private repositories without Advanced Security; job summary; CI self-test on the lab
- [x] Compose overlays: merge `docker-compose.yml` + `.override.yml` + `-f` files the way Compose does
- [x] Config file: ignore a finding with a reason (`.exposure.yml`), so teams can accept a risk explicitly
- [x] Caddyfile: which routes publish which internal service (EXP015), raised by default passwords
- [ ] nginx and Traefik labels: the same for the other common proxies

## Phase 3 · Runtime audit (on the server)
- [x] `exposure audit --from <dir>`: listening sockets (`ss -tulnp`) ↔ containers (`docker inspect`) ↔ firewall (UFW, iptables),
      read from command output collected on the server
- [x] Door map: every reachable port, the container and compose line behind it, and whether a firewall actually blocks it
- [x] Detect Docker's UFW bypass per port (EXP101), sensitive public services (EXP102), drift from the compose files (EXP103),
      public ports no file accounts for (EXP104)
- [x] Parsers and rules tested against fixtures written in each command's output format, no real server needed for tests
- [x] Run against a real machine (an Ubuntu VM running the vulnerable lab behind UFW); its output is a fixture, with
      `docker inspect` cut down to the fields that are read
- [ ] Run against a server that carries real traffic, and other distributions
- [ ] `exposure audit` on the server itself: run the commands and read the compose files in place
- [ ] nftables rulesets
- [ ] A host-network container's socket is listed as a host program: map the pid back to its container

## Phase 4 · Safe fingerprinting
- [ ] Read-only probes on your own host: Node inspector `/json/version`, Redis `PING` without auth, Grafana default login,
      RabbitMQ `guest`, Mongo without auth, Docker API `/version`
- [ ] Optional: what the internet already sees (Shodan API for your own IP), mapped back to compose lines
- [ ] Unexpected processes inside containers (anything that is not the image's entrypoint or one of its children)

## Phase 5 · Report & explanation
- [x] MCP server (`exposure mcp`, stdio): scan, audit and rules as tools, so an assistant runs the rules and explains
      their findings; no SDK, both the `initialize` handshake and the 2026-07-28 per-request form
- [ ] Try the MCP server with a real assistant client
- [ ] Single-file HTML report: door map, findings, fixes, before/after diff
- [ ] Optional LLM explanation (local Ollama by default): prioritise, explain combined risk, draft a fix PR description
- [ ] Every LLM claim cites finding ids; uncited claims are dropped

## Phase 6 · Release
- [ ] Demo video: vulnerable lab → scan → fixes → clean scan
- [ ] Blog post: "One public door: a tool that finds the others"
- [ ] npm package and GitHub release with binaries
