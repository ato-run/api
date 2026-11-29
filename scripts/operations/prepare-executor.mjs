import { copyFile, mkdir, rename } from "node:fs/promises";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const require = createRequire(import.meta.url);

/**
 * Copies the QuickJS engine Wasm to the path the Executor entry imports. The
 * hosted Executor Worker runs this file as its Wrangler build command; the
 * self-hosted build calls the same function before bundling, so both run the
 * same engine. The copy is staged and renamed, so a concurrent build never
 * reads a half-written file.
 */
export async function prepareExecutorEngine(root = process.cwd()) {
  const directory = join(root, ".tmp");
  await mkdir(directory, { recursive: true });
  const target = join(directory, "operation-executor-engine.wasm");
  const staged = `${target}.${process.pid}.${Date.now()}.tmp`;
  await copyFile(
    require.resolve("@jitl/quickjs-wasmfile-release-sync/wasm"),
    staged,
  );
  await rename(staged, target);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  await prepareExecutorEngine();
