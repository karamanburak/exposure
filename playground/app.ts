/// <reference lib="dom" />
// The playground: the same core as the CLI (src/core.ts), fed with files from a dropped folder, an example
// or a pasted compose file. Everything stays in the browser.
import fixedCaddyfile from "../lab/fixed/Caddyfile" with { type: "text" };
import fixedCompose from "../lab/fixed/docker-compose.yml" with { type: "text" };
import fixedDockerfile from "../lab/fixed/Dockerfile" with { type: "text" };
import fixedPackage from "../lab/fixed/package.json" with { type: "text" };
import vulnerableCaddyfile from "../lab/vulnerable/Caddyfile" with { type: "text" };
import vulnerableEnv from "../lab/vulnerable/.env" with { type: "text" };
import vulnerableCompose from "../lab/vulnerable/docker-compose.yml" with { type: "text" };
import vulnerableDockerfile from "../lab/vulnerable/Dockerfile" with { type: "text" };
import vulnerablePackage from "../lab/vulnerable/package.json" with { type: "text" };
import { ConfigError } from "../src/config";
import { isRelevant, scanSources, SKIP_DIRS, type ScanResult, type SourceFile } from "../src/core";
import { SEVERITY_ORDER, type Finding, type Severity } from "../src/types";

type Project = { name: string; files: SourceFile[]; skipped: number };

const PRESETS: Record<string, () => Project> = {
  vulnerable: () => ({
    name: "lab/vulnerable",
    skipped: 0,
    files: [
      { path: "docker-compose.yml", content: vulnerableCompose },
      { path: "Dockerfile", content: vulnerableDockerfile },
      { path: "package.json", content: vulnerablePackage },
      { path: ".env", content: vulnerableEnv },
      { path: "Caddyfile", content: vulnerableCaddyfile },
    ],
  }),
  fixed: () => ({
    name: "lab/fixed",
    skipped: 0,
    files: [
      { path: "docker-compose.yml", content: fixedCompose },
      { path: "Dockerfile", content: fixedDockerfile },
      { path: "package.json", content: fixedPackage },
      { path: "Caddyfile", content: fixedCaddyfile },
    ],
  }),
  paste: () => ({ name: "pasted", skipped: 0, files: [{ path: "docker-compose.yml", content: "# Paste your docker-compose.yml here\nservices:\n" }] }),
};

const MAX_FILE_BYTES = 1024 * 1024;

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const source = $<HTMLTextAreaElement>("source");
const gutter = $("gutter");
const tabs = $("tabs");
const results = $("results");
const summary = $("summary");
const status = $("status");
const drop = $("drop");

let project: Project = PRESETS.vulnerable!();
let current = project.files[0]!.path;
let result: ScanResult | null = null;

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
const worstOf = (findings: Finding[]): Severity | null =>
  findings.reduce<Severity | null>((w, f) => (w === null || SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(w) ? f.severity : w), null);

// ---------- scanning and rendering ----------

function scan() {
  try {
    result = scanSources(project.name, project.files);
  } catch (e) {
    result = null;
    summary.textContent = "cannot scan";
    results.innerHTML = `<div class="error">${esc(e instanceof ConfigError || e instanceof Error ? e.message : String(e))}</div>`;
  }
  render();
}

function render() {
  const findings = result?.findings ?? [];
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) byFile.set(f.file, [...(byFile.get(f.file) ?? []), f]);

  // tabs: every file, with the worst severity found in it
  tabs.innerHTML = project.files
    .map((f) => {
      const list = byFile.get(f.path) ?? [];
      const worst = worstOf(list);
      return `<button class="tab ${f.path === current ? "active" : ""}" data-file="${esc(f.path)}">${esc(f.path)}${
        list.length ? `<span class="pill ${worst}">${list.length}</span>` : ""
      }</button>`;
    })
    .join("");

  // editor
  const file = project.files.find((f) => f.path === current)!;
  if (source.value !== file.content) source.value = file.content;
  const marks = new Map<number, Severity>();
  for (const f of byFile.get(current) ?? []) if (!marks.has(f.line)) marks.set(f.line, f.severity);
  gutter.innerHTML = Array.from({ length: file.content.split("\n").length }, (_, i) => {
    const sev = marks.get(i + 1);
    return `<div class="ln ${sev ? `mark ${sev}` : ""}" data-line="${i + 1}">${i + 1}</div>`;
  }).join("");
  gutter.scrollTop = source.scrollTop;

  // status line
  if (result) {
    const { files } = result;
    const parts = [plural(files.compose, "compose file"), plural(files.dockerfiles, "Dockerfile"), `${files.packageJsons} package.json`, plural(files.envFiles, "env file"), ...(files.caddyfiles ? [plural(files.caddyfiles, "Caddyfile")] : [])];
    status.innerHTML =
      `<span class="project">${esc(project.name)}</span> · scanned ${parts.join(", ")}` +
      (project.skipped ? ` · ${project.skipped} large file(s) skipped` : "") +
      (result.warnings.length ? `<div class="warnings">${result.warnings.map((w) => `warning: ${esc(w)}`).join("<br>")}</div>` : "");
  }
  if (!result) return;

  const accepted = result.accepted.length ? ` <span class="dim">· ${result.accepted.length} accepted in .exposure.yml</span>` : "";
  if (!findings.length) {
    summary.innerHTML = `0 findings${accepted}`;
    results.innerHTML = `<div class="clean">✓ No open doors found.</div>`;
    return;
  }
  const counts = SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length] as const).filter(([, n]) => n);
  summary.innerHTML = plural(findings.length, "finding") + counts.map(([s, n]) => ` <span class="count ${s}">${n} ${s}</span>`).join("") + accepted;
  results.innerHTML = [...byFile]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(
      ([path, list]) => `
      <div class="file-group">
        <button class="file-head" data-file="${esc(path)}">${esc(path)} <span class="dim">${plural(list.length, "finding")}</span></button>
        ${list.map(card).join("")}
      </div>`,
    )
    .join("");
}

const card = (f: Finding) => `
  <article class="finding ${f.severity}" data-file="${esc(f.file)}" data-line="${f.line}">
    <div class="head">
      <span class="badge ${f.severity}">${f.severity.toUpperCase()}</span>
      <span class="title">${esc(f.title)}</span>
    </div>
    <div class="meta">${f.rule} · line ${f.line}${f.service ? ` · ${esc(f.service)}` : ""}</div>
    <code class="evidence">${esc(f.evidence)}</code>
    <p class="detail">${esc(f.detail)}</p>
    <div class="fix"><span class="fix-label">fix</span><pre>${esc(f.fix)}</pre></div>
  </article>`;

function open(file: string, line?: number) {
  current = file;
  source.scrollTop = 0;
  render();
  if (line) goToLine(line);
}

/** Selects a line in the editor and scrolls it into view. */
function goToLine(line: number) {
  const lines = source.value.split("\n");
  const start = lines.slice(0, line - 1).reduce((n, l) => n + l.length + 1, 0);
  source.focus();
  source.setSelectionRange(start, start + (lines[line - 1]?.length ?? 0));
  source.scrollTop = Math.max(0, (line - 4) * parseFloat(getComputedStyle(source).lineHeight));
}

function load(next: Project) {
  if (!next.files.length) {
    status.innerHTML = `<span class="project">${esc(next.name)}</span> · no compose files, Dockerfiles, package.json, .env files or Caddyfiles found`;
    return;
  }
  // compose files first: they are what the findings are mostly about
  const rank = (p: string) => (/compose/i.test(p) ? 0 : /Dockerfile|Caddyfile/i.test(p) ? 1 : 2);
  next.files.sort((a, b) => rank(a.path) - rank(b.path) || a.path.localeCompare(b.path));
  project = next;
  current = next.files[0]!.path;
  source.scrollTop = 0;
  scan();
}

// ---------- reading a folder ----------

const wanted = (path: string) => {
  const parts = path.split("/");
  return isRelevant(parts[parts.length - 1]!) && !parts.slice(0, -1).some((d) => SKIP_DIRS.has(d));
};

async function readFiles(name: string, entries: { path: string; file: File }[]): Promise<Project> {
  const picked = entries.filter((e) => wanted(e.path));
  const small = picked.filter((e) => e.file.size <= MAX_FILE_BYTES);
  const files = await Promise.all(small.map(async (e) => ({ path: e.path, content: await e.file.text() })));
  return { name, files, skipped: picked.length - small.length };
}

/** From <input webkitdirectory>: paths start with the folder name, which becomes the project name. */
async function fromInput(list: FileList): Promise<Project> {
  const all = [...list];
  const first = all[0]?.webkitRelativePath.split("/")[0] ?? "folder";
  return readFiles(
    first,
    all.map((file) => ({ path: file.webkitRelativePath.split("/").slice(1).join("/") || file.name, file })),
  );
}

/** From drag and drop: walks the dropped directory, skipping node_modules and friends without reading them. */
async function fromDrop(items: DataTransferItemList): Promise<Project> {
  const all = [...items].filter((i) => i.kind === "file");
  const roots = all.map((i) => i.webkitGetAsEntry()).filter((e): e is FileSystemEntry => e !== null);
  const out: { path: string; file: File }[] = [];
  if (!roots.length) {
    // browsers without the entries API still give plain files
    const files = all.map((i) => i.getAsFile()).filter((f): f is File => f !== null);
    return readFiles("dropped files", files.map((file) => ({ path: file.name, file })));
  }
  const fileOf = (entry: FileSystemFileEntry) => new Promise<File>((res, rej) => entry.file(res, rej));
  const children = async (dir: FileSystemDirectoryEntry) => {
    const reader = dir.createReader();
    const all: FileSystemEntry[] = [];
    for (;;) {
      const batch = await new Promise<FileSystemEntry[]>((res, rej) => reader.readEntries(res, rej));
      if (!batch.length) return all;
      all.push(...batch);
    }
  };
  const walk = async (entry: FileSystemEntry, rel: string): Promise<void> => {
    if (entry.isDirectory) {
      if (SKIP_DIRS.has(entry.name)) return;
      for (const child of await children(entry as FileSystemDirectoryEntry)) await walk(child, rel ? `${rel}/${child.name}` : child.name);
    } else if (wanted(rel)) out.push({ path: rel, file: await fileOf(entry as FileSystemFileEntry) });
  };
  const single = roots.length === 1 && roots[0]!.isDirectory;
  for (const root of roots) await walk(root, single ? "" : root.name);
  return readFiles(single ? roots[0]!.name : "dropped files", out);
}

// ---------- events ----------

let timer: ReturnType<typeof setTimeout> | undefined;
source.addEventListener("input", () => {
  const file = project.files.find((f) => f.path === current)!;
  file.content = source.value;
  clearTimeout(timer);
  timer = setTimeout(scan, 120);
});
source.addEventListener("scroll", () => (gutter.scrollTop = source.scrollTop));

tabs.addEventListener("click", (e) => {
  const tab = (e.target as HTMLElement).closest<HTMLElement>("[data-file]");
  if (tab) open(tab.dataset.file!);
});
results.addEventListener("click", (e) => {
  const el = (e.target as HTMLElement).closest<HTMLElement>("[data-file]");
  if (el) open(el.dataset.file!, el.dataset.line ? Number(el.dataset.line) : undefined);
});
gutter.addEventListener("click", (e) => {
  const line = Number((e.target as HTMLElement).dataset.line);
  const card = results.querySelector<HTMLElement>(`.finding[data-file="${CSS.escape(current)}"][data-line="${line}"]`);
  if (!card) return;
  card.scrollIntoView({ behavior: "smooth", block: "center" });
  card.classList.add("flash");
  setTimeout(() => card.classList.remove("flash"), 900);
});

for (const button of document.querySelectorAll<HTMLButtonElement>("[data-preset]")) {
  button.addEventListener("click", () => load(PRESETS[button.dataset.preset!]!()));
}

const input = $<HTMLInputElement>("folder-input");
$("open-folder").addEventListener("click", () => input.click());
input.addEventListener("change", async () => {
  if (input.files?.length) load(await fromInput(input.files));
  input.value = "";
});

let depth = 0;
window.addEventListener("dragenter", (e) => {
  e.preventDefault();
  depth++;
  drop.hidden = false;
});
window.addEventListener("dragleave", () => {
  if (--depth <= 0) {
    depth = 0;
    drop.hidden = true;
  }
});
window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("drop", async (e) => {
  e.preventDefault();
  depth = 0;
  drop.hidden = true;
  if (e.dataTransfer?.items.length) load(await fromDrop(e.dataTransfer.items));
});

load(project);
