import { build } from "esbuild";
import { existsSync } from "node:fs";
import { copyFile, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { prepareExecutorEngine } from "../scripts/operations/prepare-executor.mjs";
import {
  platformImportChains,
  platformViolations,
} from "./platform-boundary.mjs";

const root = fileURLToPath(new URL("../", import.meta.url));
const DISTRIBUTION_DIR = join(root, "dist/selfhost");
// The schema source the distribution installs next to the bundle. The
// derivation check below needs the hosted schema; the file itself does not.
const SELFHOST_SCHEMA_PATH = "schema/selfhost-schema.sql";
const HOSTED_SCHEMA_PATH = "schema/schema.sql";

// The process entry points: the Coordinator, the WhoIs relay that holds the
// tailnet daemon's socket instead of the Coordinator, and the thread the local
// operation Executor spawns for each invocation. Each is bundled on its own;
// the platform boundary gate below covers all of them.
const ENTRY_POINTS = [
  "selfhost/server.mjs",
  "selfhost/whois-proxy.mjs",
  "selfhost/operation-executor-worker.ts",
];

/**
 * Bundle the self-hosted Coordinator and its sibling process entry points.
 * Nothing is written when any bundle contains platform-only code.
 * @param {{ entryPoint?: string, entryPoints?: string[], outputDir?: string, metafilePath?: string, verifySchema?: boolean }} [options]
 */
export async function buildSelfhost({
  // A caller that builds a single entry instead; the gate test does.
  entryPoint,
  // A caller that builds a specific set; the Executor test does.
  entryPoints,
  outputDir = DISTRIBUTION_DIR,
  metafilePath = process.env.ATO_SELFHOST_METAFILE,
  // The distribution build refuses a stale derived schema; a scratch build
  // (a test's own bundle, or the generator's analysis build) does not need it.
  verifySchema = outputDir === DISTRIBUTION_DIR,
} = {}) {
  const entries = entryPoints ?? (entryPoint ? [entryPoint] : ENTRY_POINTS);
  // The Executor entries import the QuickJS engine the same way the hosted
  // Executor Worker does; prepare it where the import resolves.
  await prepareExecutorEngine(root);
  const result = await build({
    absWorkingDir: root,
    entryPoints: entries,
    outdir: outputDir,
    outExtension: { ".js": ".mjs" },
    format: "esm",
    platform: "node",
    target: "node22.22",
    bundle: true,
    metafile: true,
    write: false,
    plugins: [
      {
        name: "compiled-wasm",
        setup(builder) {
          builder.onLoad({ filter: /\.wasm$/ }, async ({ path }) => ({
            contents: `export default new WebAssembly.Module(Buffer.from("${(await readFile(path)).toString("base64")}", "base64"));`,
            loader: "js",
          }));
        },
      },
    ],
    banner: {
      js: 'import { createRequire as __createRequire } from "node:module"; const require = __createRequire(import.meta.url);',
    },
  });
  // The module graph, for analysis. Written before the gate so a refused
  // build can still be inspected.
  if (metafilePath)
    await writeFile(metafilePath, JSON.stringify(result.metafile));
  // The bundled module graph is shared by every entry point, and each emitted
  // bundle is checked for platform-only text.
  const violations = [
    ...new Set(
      result.outputFiles.flatMap((file) =>
        platformViolations(result.metafile, file.text),
      ),
    ),
  ].sort();
  if (violations.length) {
    const chains = platformImportChains(result.metafile, entries);
    throw new Error(
      `Self-hosted build includes platform-only code:\n${violations.join("\n")}` +
        (chains.length ? `\n\nImport chains:\n${chains.join("\n")}` : ""),
    );
  }
  // The distribution installs the derived schema only. Running the same check
  // as `node scripts/generate-selfhost-schema.mjs --check` before anything is
  // written keeps a stale derivation (and the hosted migration journal) out of
  // dist/selfhost/.
  if (verifySchema) {
    if (!existsSync(join(root, HOSTED_SCHEMA_PATH))) {
      // The open-source export ships the derived schema as its schema source and
      // has no hosted schema to derive it from. The staleness check is the only
      // part of the build that needs the hosted tree; skip it explicitly rather
      // than failing, and keep the platform gate above unchanged.
      console.log(
        "schema derivation check skipped: this tree has no hosted schema (open-source export)",
      );
    } else {
      // Loaded here, not at the top: the generator needs schema/schema.sql.
      const { checkSelfhostSchema } = await import(
        "../scripts/generate-selfhost-schema.mjs"
      );
      const { ok, problems } = await checkSelfhostSchema();
      if (!ok)
        throw new Error(
          "the derived self-hosted schema is stale; run: pnpm schema:selfhost\n" +
            problems.map((problem) => "  - " + problem).join("\n"),
        );
    }
  }
  await mkdir(outputDir, { recursive: true });
  for (const file of result.outputFiles)
    await writeFile(file.path, file.contents);
  await copyFile(
    join(root, SELFHOST_SCHEMA_PATH),
    join(outputDir, "schema.sql"),
  );
  // A release that shipped the hosted journal copied these next to the bundle.
  // Removing them on every build keeps a stale copy out of a new distribution.
  await rm(join(outputDir, "schema-baseline.sql"), { force: true });
  await rm(join(outputDir, "schema-baseline.json"), { force: true });
  return result.metafile;
}

// Run without a top-level await: the staleness check below dynamically imports
// scripts/generate-selfhost-schema.mjs, which imports this module back. A
// top-level await here would deadlock that cycle (the import would wait for
// this module to finish evaluating).
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  buildSelfhost().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
