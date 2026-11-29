import type { Bindings } from "../bindings";
import {
  normalizeSourcePath,
  SourceInputError,
  SOURCE_LIMITS,
  type SourceFile,
} from "./compute_sources/input";
import { stateArtifactR2Key } from "./dynamic_state/artifact_store";

/**
 * The declaration files of a portable bundle's validated workspace.
 *
 * The Rust validator extracts the workspace tree from a `.capsule` and uploads
 * it as one tar (`ato.workspace-artifact/v1`), content-addressed by
 * `report.workspace.artifact_digest`; the API stores those bytes untouched. The
 * self-hosted Coordinator has one reason to look inside: a Static Web App
 * installed from a bundle must register the Data Ports and operations its
 * workspace declares, and the declarations and the modules they name live only
 * in that tar.
 *
 * This reads the archive; it is not a second validator. Every member here is
 * part of a tree the Rust validator already accepted, and only the kinds the
 * declaration compiler consumes are collected — `ato.data.toml`,
 * `ato.operations.yaml`, `capsule.toml` (which the Port parser also checks) and
 * the JavaScript/HTML modules an operation can name — under the same bounds the
 * hosted source upload applies to an authored source.
 */
const BLOCK_BYTES = 512;
/** The workspace artifact is stored in one object; the upload route caps it here. */
export const WORKSPACE_ARTIFACT_MAX_BYTES = 64 * 1024 * 1024;
const DECLARATION_PATHS = new Set([
  "ato.data.toml",
  "ato.operations.yaml",
  "capsule.toml",
]);
const MODULE_PATH = /.(?:m?js|html)$/;
const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export type WorkspaceArtifactFailure =
  | "workspace_artifact_missing"
  | "workspace_artifact_too_large"
  | "workspace_artifact_invalid";

export class WorkspaceArtifactError extends Error {
  constructor(readonly code: WorkspaceArtifactFailure) {
    super(code);
    this.name = "WorkspaceArtifactError";
  }
}

/** One regular-file member of the archive, as an offset into its bytes. */
type TarEntry = { path: string; offset: number; size: number };

function invalid(): never {
  throw new WorkspaceArtifactError("workspace_artifact_invalid");
}

function field(header: Uint8Array, start: number, length: number): string {
  const bytes = header.subarray(start, start + length);
  const end = bytes.indexOf(0);
  return decoder.decode(end < 0 ? bytes : bytes.subarray(0, end));
}

function octal(header: Uint8Array, start: number, length: number): number | null {
  const value = field(header, start, length)
    .replace(/[\0 ]/g, "")
    .trim();
  if (!/^[0-7]+$/.test(value)) return null;
  const parsed = Number.parseInt(value, 8);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

/** The tar checksum, accepting the historical signed-byte form. */
function tarHeaderValid(header: Uint8Array): boolean {
  const encoded = field(header, 148, 8).replace(/[\0 ]/g, "");
  if (!/^[0-7]+$/.test(encoded)) return false;
  const declared = Number.parseInt(encoded, 8);
  const unsigned = header.reduce(
    (sum, value, index) => sum + (index >= 148 && index < 156 ? 32 : value),
    0,
  );
  const signed = header.reduce(
    (sum, value, index) =>
      sum +
      (index >= 148 && index < 156 ? 32 : value > 127 ? value - 256 : value),
    0,
  );
  return unsigned === declared || signed === declared;
}

/**
 * Walk the tar headers and return the regular files it names.
 *
 * Directories and every other entry type are ignored: the header walk skips
 * their payload, so a workspace carrying a link or a device node can never
 * make this reader materialize one. Duplicate names keep the first entry.
 */
function tarEntries(bytes: Uint8Array): TarEntry[] {
  const entries: TarEntry[] = [];
  const names = new Set<string>();
  let offset = 0;
  while (offset + BLOCK_BYTES <= bytes.length) {
    const header = bytes.subarray(offset, offset + BLOCK_BYTES);
    if (header.every((value) => value === 0)) {
      // The end marker is two zero blocks; anything after them is not a tree.
      const rest = bytes.subarray(offset);
      if (rest.length < 2 * BLOCK_BYTES || rest.some((value) => value !== 0))
        invalid();
      return entries;
    }
    if (!tarHeaderValid(header)) invalid();
    const magic = field(header, 257, 6);
    if (magic !== "ustar" && magic !== "ustar ") invalid();
    const size = octal(header, 124, 12);
    if (size === null) invalid();
    const type = header[156];
    const name = field(header, 0, 100);
    const prefix = magic === "ustar" ? field(header, 345, 155) : "";
    const path = (prefix ? prefix + "/" : "") + name;
    const dataAt = offset + BLOCK_BYTES;
    offset = dataAt + Math.ceil(size / BLOCK_BYTES) * BLOCK_BYTES;
    if (offset > bytes.length) invalid();
    if (!name || names.has(path)) continue;
    names.add(path);
    // 0 and '0' are regular files; every other type is skipped, not followed.
    if (type !== 0 && type !== 48) continue;
    entries.push({ path, offset: dataAt, size });
  }
  return invalid();
}

/** One member path as the declaration compiler names files. */
function memberPath(path: string): string {
  const normalized = path.replace(/^(?:\.\/)+/, "");
  try {
    return normalizeSourcePath(normalized);
  } catch (error) {
    if (error instanceof SourceInputError)
      throw new WorkspaceArtifactError("workspace_artifact_invalid");
    throw error;
  }
}

/**
 * Read the workspace artifact and return the files a declaration can use.
 *
 * The result is `SourceFile[]`, the same shape a hosted source upload stages,
 * so the Port and Operation compilers run on a bundle's workspace without a
 * second parser. A tree without declarations returns the empty list; the
 * caller decides whether that means "nothing to register".
 */
export async function readValidatedWorkspaceDeclarationFiles(
  env: Pick<Bindings, "ARTIFACT_BUCKET">,
  workspace: { artifact_digest: string },
): Promise<SourceFile[]> {
  const object = await env.ARTIFACT_BUCKET.get(
    stateArtifactR2Key(workspace.artifact_digest),
  );
  if (!object) throw new WorkspaceArtifactError("workspace_artifact_missing");
  if (object.size > WORKSPACE_ARTIFACT_MAX_BYTES) {
    await object.body.cancel().catch(() => undefined);
    throw new WorkspaceArtifactError("workspace_artifact_too_large");
  }
  const bytes = new Uint8Array(await object.arrayBuffer());
  let entries: TarEntry[];
  try {
    entries = tarEntries(bytes);
  } catch (error) {
    // A malformed header, a non-UTF-8 name or a truncated payload is one
    // failure: the artifact is not a workspace this reader can trust.
    if (error instanceof WorkspaceArtifactError) throw error;
    throw new WorkspaceArtifactError("workspace_artifact_invalid");
  }
  const files: SourceFile[] = [];
  const seen = new Set<string>();
  let total = 0;
  for (const entry of entries) {
    const path = memberPath(entry.path);
    if (seen.has(path)) continue;
    const declaration = DECLARATION_PATHS.has(path);
    if (!declaration && !MODULE_PATH.test(path)) continue;
    // A declaration is the point of the read and is always taken; modules are
    // taken while the authored-source bounds allow. A module that does not fit
    // those bounds is one the hosted source upload could not have staged
    // either, and the compiler refuses a declaration that names it.
    if (
      !declaration &&
      (files.length + 1 > SOURCE_LIMITS.files ||
        entry.size > SOURCE_LIMITS.fileBytes ||
        total + entry.size > SOURCE_LIMITS.totalBytes)
    )
      continue;
    if (declaration && entry.size > SOURCE_LIMITS.fileBytes)
      throw new WorkspaceArtifactError("workspace_artifact_invalid");
    seen.add(path);
    total += entry.size;
    files.push({ path, bytes: bytes.slice(entry.offset, entry.offset + entry.size) });
  }
  return files;
}