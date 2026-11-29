import type { SourceFile } from "./input";

/** Projection used by Formation source.rs common_prefix for our file-only tar.
 * Strip exactly one shared transport directory, never recursively. Runner
 * sidecars already contain the verified effective tree and must not use this
 * projection again (their filtered subset may have a different common prefix).
 * Retain the raw archive for source read/edit round trips.
 */
export function effectiveArchiveSource(files: SourceFile[]): SourceFile[] {
  if (files.length < 2) return files;
  const prefix = files[0].path.split("/")[0] + "/";
  if (!files.every((file) => file.path.startsWith(prefix))) return files;
  return files.map((file) => ({
    ...file,
    path: file.path.slice(prefix.length),
  }));
}
