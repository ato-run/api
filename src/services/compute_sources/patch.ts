import {
  normalizeSourceFiles,
  normalizeSourcePath,
  normalizeTextSource,
  SOURCE_LOCAL_EDIT_LIMITS,
  type SourceFile,
  type SourcePatchChange,
} from "./input";
import { digest, SourceServiceError } from "./service";
import { sourceTreeDigest } from "./source_tree";

const encoder = new TextEncoder();
const editableDecoder = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
});
const controlCharacters = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;
const loneSurrogates =
  /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u;

type ErrorDetails = Record<string, unknown>;
type ResolvedEdit = {
  start: number;
  end: number;
  newText: string;
  editIndex: number;
};

export type SourcePatchFileSummary = {
  path: string;
  before_digest: string | null;
  after_digest: string | null;
  bytes_before: number;
  bytes_after: number;
  edits_applied: number;
};

export type EvaluatedSourcePatch = {
  files: SourceFile[];
  baseSourceDigest: string;
  resultSourceDigest: string;
  changedFiles: SourcePatchFileSummary[];
  diff: string;
  diffTruncated: boolean;
};

function patchError(
  code: string,
  status: 400 | 404 | 409 | 410 | 413 | 503,
  details: ErrorDetails,
): never {
  throw new SourceServiceError(code, status, details);
}

function decodeEditable(bytes: Uint8Array, details: ErrorDetails): string {
  try {
    const text = editableDecoder.decode(bytes);
    if (controlCharacters.test(text)) throw new Error("binary controls");
    return text;
  } catch {
    return patchError("unsupported_binary_source", 400, {
      ...details,
      next_action: "use_upsert_or_remove_the_text_patch",
      retryable_without_change: false,
    });
  }
}

function utf8Length(value: string, details: ErrorDetails): number {
  if (loneSurrogates.test(value))
    return patchError("source_invalid_utf8", 400, {
      ...details,
      next_action: "replace_invalid_unicode",
      retryable_without_change: false,
    });
  if (controlCharacters.test(value))
    return patchError("unsupported_binary_source", 400, {
      ...details,
      next_action: "remove_binary_control_characters",
      retryable_without_change: false,
    });
  return encoder.encode(value).length;
}

function locations(text: string, indexes: number[]) {
  return indexes.slice(0, 5).map((index) => ({
    line: text.slice(0, index).split("\n").length,
  }));
}

function findOccurrences(text: string, needle: string): number[] {
  const found: number[] = [];
  for (let from = 0; from <= text.length - needle.length; ) {
    const at = text.indexOf(needle, from);
    if (at < 0) break;
    found.push(at);
    if (found.length === 6) break;
    // Count overlapping occurrences as distinct matches.
    from = at + 1;
  }
  return found;
}

function applyResolvedEdits(text: string, edits: ResolvedEdit[]): string {
  let result = "";
  let cursor = 0;
  for (const edit of edits) {
    result += text.slice(cursor, edit.start);
    result += edit.newText;
    cursor = edit.end;
  }
  return result + text.slice(cursor);
}

function sameBytes(
  left: Uint8Array | undefined,
  right: Uint8Array | undefined,
) {
  if (!left || !right || left.length !== right.length) return left === right;
  return left.every((byte, index) => byte === right[index]);
}

function safeUtf8Prefix(value: string, maxBytes: number): string {
  const bytes = encoder.encode(value);
  if (bytes.length <= maxBytes) return value;
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) end--;
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
    bytes.slice(0, end),
  );
}

function diffText(
  path: string,
  before: SourceFile | undefined,
  after: SourceFile | undefined,
): string {
  const header = `--- ${before ? `a/${path}` : "/dev/null"}\n+++ ${after ? `b/${path}` : "/dev/null"}\n`;
  let oldText: string;
  let newText: string;
  try {
    oldText = before ? decodeEditable(before.bytes, { path }) : "";
    newText = after ? decodeEditable(after.bytes, { path }) : "";
  } catch (error) {
    if (
      error instanceof SourceServiceError &&
      error.code === "unsupported_binary_source"
    )
      return `${header}Binary files differ\n`;
    throw error;
  }
  const lines = (text: string, exists: boolean) => {
    if (!exists || text === "") return [];
    const result = text.split("\n");
    if (result.at(-1) === "") result.pop();
    return result;
  };
  const oldLines = lines(oldText, Boolean(before));
  const newLines = lines(newText, Boolean(after));
  return (
    header +
    `@@ -1,${oldLines.length} +1,${newLines.length} @@\n` +
    oldLines.map((line) => `-${line}\n`).join("") +
    newLines.map((line) => `+${line}\n`).join("")
  );
}

function buildBoundedDiff(
  paths: string[],
  before: Map<string, SourceFile>,
  after: Map<string, SourceFile>,
) {
  const max = SOURCE_LOCAL_EDIT_LIMITS.previewDiffBytes;
  let output = "";
  let size = 0;
  let truncated = false;
  for (const path of paths) {
    const next = diffText(path, before.get(path), after.get(path));
    const bytes = encoder.encode(next);
    if (size + bytes.length <= max) {
      output += next;
      size += bytes.length;
      continue;
    }
    output += safeUtf8Prefix(next, max - size);
    truncated = true;
    break;
  }
  return { diff: output, diffTruncated: truncated };
}

async function fileDigest(file: SourceFile | undefined) {
  return file ? `sha256:${await digest(file.bytes)}` : null;
}

/**
 * Evaluate every change against one immutable base tree. This function has no
 * persistence, queue or network side effects; callers decide whether to show a
 * preview or pass the resulting full tree to Formation.
 */
export async function evaluateSourcePatch(
  baseFiles: readonly SourceFile[],
  expectedSourceDigest: string,
  changes: readonly SourcePatchChange[],
  options: { includeDiff?: boolean } = {},
): Promise<EvaluatedSourcePatch> {
  if (
    changes.length < 1 ||
    changes.length > SOURCE_LOCAL_EDIT_LIMITS.totalEdits
  )
    patchError("source_patch_limit_exceeded", 413, {
      limit: "changes",
      next_action: "provide_between_1_and_512_changes",
      retryable_without_change: false,
    });
  const baseSourceDigest = await sourceTreeDigest([...baseFiles]);
  if (baseSourceDigest !== expectedSourceDigest)
    patchError("source_digest_mismatch", 409, {
      next_action: "reread_base_source",
      retryable_without_change: false,
    });

  const before = new Map(baseFiles.map((file) => [file.path, file]));
  const byPath = new Map(before);
  const seen = new Set<string>();
  const changedCandidates: string[] = [];
  const editsApplied = new Map<string, number>();
  const recordChange = (path: string, count: number) => {
    if (!editsApplied.has(path)) changedCandidates.push(path);
    editsApplied.set(path, (editsApplied.get(path) ?? 0) + count);
  };
  let totalEdits = 0;
  let editBytes = 0;
  let searchWorkBytes = 0;
  const hasReplaceText = changes.some((change) => change.op === "replace_text");

  for (const [changeIndex, change] of changes.entries()) {
    const path = normalizeSourcePath(change.path);
    if (seen.has(path))
      patchError("source_patch_duplicate_path", 400, {
        path,
        change_index: changeIndex,
        next_action: "combine_changes_for_the_same_path",
        retryable_without_change: false,
      });
    seen.add(path);

    switch (change.op) {
      case "delete": {
        if (!byPath.delete(path))
          patchError("source_patch_delete_missing", 400, {
            path,
            change_index: changeIndex,
            next_action: "reread_source_paths",
            retryable_without_change: false,
          });
        recordChange(path, 1);
        break;
      }
      case "upsert": {
        const normalized = normalizeTextSource([
          { path, content: change.content },
        ])[0];
        if (normalized.path !== path) {
          if (
            byPath.has(normalized.path) ||
            (hasReplaceText && seen.has(normalized.path))
          )
            patchError("source_patch_duplicate_path", 400, {
              path: normalized.path,
              change_index: changeIndex,
              next_action: "choose_a_unique_path",
              retryable_without_change: false,
            });
          if (hasReplaceText) seen.add(normalized.path);
        }
        byPath.delete(path);
        byPath.set(normalized.path, normalized);
        recordChange(path, 1);
        if (normalized.path !== path) recordChange(normalized.path, 1);
        break;
      }
      case "replace_text": {
        if (change.edits.length > SOURCE_LOCAL_EDIT_LIMITS.editsPerFile)
          patchError("source_patch_limit_exceeded", 413, {
            path,
            change_index: changeIndex,
            limit: "edits_per_file",
            next_action: "reduce_the_number_of_edits",
            retryable_without_change: false,
          });
        totalEdits += change.edits.length;
        if (totalEdits > SOURCE_LOCAL_EDIT_LIMITS.totalEdits)
          patchError("source_patch_limit_exceeded", 413, {
            change_index: changeIndex,
            limit: "total_edits",
            next_action: "reduce_the_number_of_edits",
            retryable_without_change: false,
          });
        const file = byPath.get(path);
        if (!file)
          patchError("source_path_not_found", 404, {
            path,
            change_index: changeIndex,
            next_action: "reread_source_paths",
            retryable_without_change: false,
          });
        const actualDigest = await fileDigest(file);
        if (actualDigest !== change.expected_file_digest)
          patchError("source_file_digest_mismatch", 409, {
            path,
            change_index: changeIndex,
            next_action: "reread_target_file",
            retryable_without_change: false,
          });
        const text = decodeEditable(file.bytes, {
          path,
          change_index: changeIndex,
        });
        const resolved: ResolvedEdit[] = [];
        for (const [editIndex, edit] of change.edits.entries()) {
          const details = {
            path,
            change_index: changeIndex,
            edit_index: editIndex,
          };
          if (edit.old_text === edit.new_text)
            patchError("source_patch_no_change", 400, {
              ...details,
              next_action: "remove_or_change_the_edit",
              retryable_without_change: false,
            });
          editBytes +=
            utf8Length(edit.old_text, details) +
            utf8Length(edit.new_text, details);
          if (editBytes > SOURCE_LOCAL_EDIT_LIMITS.editBytes)
            patchError("source_patch_limit_exceeded", 413, {
              ...details,
              limit: "edit_bytes",
              next_action: "reduce_the_edit_payload",
              retryable_without_change: false,
            });
          searchWorkBytes += file.bytes.length;
          if (searchWorkBytes > SOURCE_LOCAL_EDIT_LIMITS.searchWorkBytes)
            patchError("source_patch_limit_exceeded", 413, {
              ...details,
              limit: "match_search_work",
              next_action: "split_the_patch_into_smaller_requests",
              retryable_without_change: false,
            });
          const matches = findOccurrences(text, edit.old_text);
          if (matches.length === 0)
            patchError("source_patch_no_match", 400, {
              ...details,
              match_count: 0,
              next_action: "reread_exact_source_text",
              retryable_without_change: false,
            });
          if (matches.length > 1)
            patchError("source_patch_ambiguous_match", 400, {
              ...details,
              match_count_lower_bound: matches.length,
              locations: locations(text, matches),
              next_action: "read_more_context",
              retryable_without_change: false,
            });
          resolved.push({
            start: matches[0],
            end: matches[0] + edit.old_text.length,
            newText: edit.new_text,
            editIndex,
          });
        }
        resolved.sort((a, b) => a.start - b.start || a.end - b.end);
        for (let index = 1; index < resolved.length; index++)
          if (resolved[index].start < resolved[index - 1].end)
            patchError("source_patch_overlapping_edits", 400, {
              path,
              change_index: changeIndex,
              edit_indexes: [
                resolved[index - 1].editIndex,
                resolved[index].editIndex,
              ],
              next_action: "combine_overlapping_edits",
              retryable_without_change: false,
            });
        const bytes = encoder.encode(applyResolvedEdits(text, resolved));
        byPath.set(path, { path, bytes });
        recordChange(path, resolved.length);
        break;
      }
      default: {
        const exhaustive: never = change;
        throw new Error(`Unhandled source patch operation: ${exhaustive}`);
      }
    }
  }

  let files: SourceFile[];
  try {
    files = normalizeSourceFiles([...byPath.values()], {
      preserveStandaloneHtmlPath: hasReplaceText,
    });
  } catch (error) {
    if (
      error instanceof Error &&
      "code" in error &&
      (error.code === "source_size_limit" ||
        error.code === "source_file_count_limit")
    )
      patchError("source_patch_limit_exceeded", 413, {
        limit: "result_source_size",
        next_action: "reduce_the_result_size",
        retryable_without_change: false,
      });
    throw error;
  }
  const after = new Map(files.map((file) => [file.path, file]));
  const resultSourceDigest = await sourceTreeDigest(files);
  for (const path of new Set([...before.keys(), ...after.keys()]))
    if (!editsApplied.has(path)) changedCandidates.push(path);
  const changedPaths = changedCandidates.filter(
    (path) => !sameBytes(before.get(path)?.bytes, after.get(path)?.bytes),
  );
  const changedFiles = await Promise.all(
    changedPaths.map(async (path) => {
      const oldFile = before.get(path);
      const newFile = after.get(path);
      return {
        path,
        before_digest: await fileDigest(oldFile),
        after_digest: await fileDigest(newFile),
        bytes_before: oldFile?.bytes.length ?? 0,
        bytes_after: newFile?.bytes.length ?? 0,
        edits_applied: editsApplied.get(path) ?? 0,
      };
    }),
  );
  const preview = options.includeDiff
    ? buildBoundedDiff(changedPaths, before, after)
    : { diff: "", diffTruncated: false };
  return {
    files,
    baseSourceDigest,
    resultSourceDigest,
    changedFiles,
    ...preview,
  };
}
