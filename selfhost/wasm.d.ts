/**
 * Compiled Wasm imported by a self-hosted entry. `selfhost/build.mjs` inlines
 * the bytes as a `WebAssembly.Module`; the QuickJS engine is imported from
 * `.tmp/operation-executor-engine.wasm`, the same file the Executor Worker
 * imports and `scripts/operations/prepare-executor.mjs` prepares.
 */
declare module "*.wasm" {
  const wasm: WebAssembly.Module;
  export default wasm;
}
