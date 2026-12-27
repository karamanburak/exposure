// Builds the CLI as one JavaScript file that Node can run. This is the file the npm package ships, so that
// `npx exposure-cli scan .` works on a machine without Bun.
import { chmodSync, readFileSync, writeFileSync } from "node:fs";

const OUT = "dist/cli.js";

const built = await Bun.build({ entrypoints: ["src/cli.ts"], target: "node", outdir: "dist", naming: "cli.js" });
if (!built.success) {
  for (const log of built.logs) console.error(log);
  process.exit(1);
}

// The source asks for Bun in its first line, and the bundler keeps that line. The published file must ask for Node.
const body = readFileSync(OUT, "utf8")
  .replace(/^#!.*\n/, "")
  .replace(/^\/\/ @bun\n/, "");
writeFileSync(OUT, `#!/usr/bin/env node\n${body}`);
chmodSync(OUT, 0o755);
console.log(`built ${OUT} (${Math.round(body.length / 1024)} KB)`);
