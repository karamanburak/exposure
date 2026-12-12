import { readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import { isRelevant, SKIP_DIRS, type SourceFile } from "../core";

// The file system side of the CLI: finds the files exposure reads and hands their contents to the core.

export { packageScripts, parseEnvFile } from "../core";

const MAX_FILES = 5000;

function walk(root: string): string[] {
  const out: string[] = [];
  const stack = [root];
  while (stack.length && out.length < MAX_FILES) {
    const dir = stack.pop()!;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      continue;
    }
    for (const name of entries) {
      const full = path.join(dir, name);
      let st;
      try {
        st = statSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(name)) stack.push(full);
      } else if (isRelevant(name)) {
        out.push(full);
      }
    }
  }
  return out.sort();
}

const relative = (root: string, full: string) => (path.relative(root, full) || path.basename(full)).split(path.sep).join("/");

function read(root: string, full: string): SourceFile | null {
  try {
    return { path: relative(root, full), content: readFileSync(full, "utf8") };
  } catch {
    return null;
  }
}

/** Reads a directory (or a single file): the scanned root and the contents of every file exposure looks at. */
export function readSources(target: string): { root: string; sources: SourceFile[] } {
  const abs = path.resolve(target);
  const isFile = statSync(abs).isFile();
  const root = isFile ? path.dirname(abs) : abs;
  const files = isFile ? [abs] : walk(abs);
  return { root, sources: files.map((f) => read(root, f)).filter((s): s is SourceFile => s !== null) };
}

/** Reads files named on the command line (-f, --config); relative paths count from where the command runs. */
export function readNamed(root: string, file: string): SourceFile {
  const full = path.resolve(file);
  return { path: relative(root, full), content: readFileSync(full, "utf8") };
}
