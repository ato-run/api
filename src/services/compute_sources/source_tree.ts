import { and, eq } from "drizzle-orm";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import {
  computes,
  computeSchemas,
  computeSourceRequests,
  capsuleRevisions,
  formationResults,
  formationJobs,
  sourceMaterializations,
  sourceRevisions,
} from "../../db/schema";
import { assertSourceTreeDisclosable } from "./disclosure";
import { decodeSourceArchive } from "./archive";
import {
  normalizeSourcePath,
  SOURCE_LOCAL_EDIT_LIMITS,
  SOURCE_LIMITS,
  SOURCE_READ_LIMITS,
  SourceInputError,
  type SourceFile,
} from "./input";
import { digest, readBounded, SourceServiceError } from "./service";
import { blake3DigestLabel } from "../hash";
import {
  archiveTransportFromEnv,
  authorizeArchiveDownload,
} from "../submission_wizard/archive_transport";

const SOURCE_ARCHIVE_FORMAT_V1 = "ato.source-archive/v1";
const SOURCE_ARCHIVE_DIGEST = /^(?:sha256|blake3):[0-9a-f]{64}$/;
const encoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", {
  fatal: true,
  ignoreBOM: true,
});
const binaryControls = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u;

type SourceReadCursor = {
  schemaId: string;
  path: string;
  fileDigest: string;
  startByte: number;
};

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary)
    .replace(/\+/gu, "-")
    .replace(/\//gu, "_")
    .replace(/=+$/u, "");
}

function base64UrlToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new Error("invalid cursor");
  const padded = value
    .replace(/-/gu, "+")
    .replace(/_/gu, "/")
    .padEnd(Math.ceil(value.length / 4) * 4, "=");
  return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
}

async function encodeSourceReadCursor(cursor: SourceReadCursor) {
  const payload = JSON.stringify([
    "ato.source-read-cursor.v1",
    cursor.schemaId,
    cursor.path,
    cursor.fileDigest,
    cursor.startByte,
  ]);
  const checksum = (await digest(encoder.encode(payload))).slice(0, 16);
  return bytesToBase64Url(encoder.encode(JSON.stringify([payload, checksum])));
}

async function decodeSourceReadCursor(
  value: string,
): Promise<SourceReadCursor> {
  try {
    const outer = JSON.parse(textDecoder.decode(base64UrlToBytes(value)));
    if (
      !Array.isArray(outer) ||
      outer.length !== 2 ||
      typeof outer[0] !== "string" ||
      typeof outer[1] !== "string" ||
      (await digest(encoder.encode(outer[0]))).slice(0, 16) !== outer[1]
    )
      throw new Error("invalid cursor");
    const payload = JSON.parse(outer[0]);
    if (
      !Array.isArray(payload) ||
      payload.length !== 5 ||
      payload[0] !== "ato.source-read-cursor.v1" ||
      typeof payload[1] !== "string" ||
      typeof payload[2] !== "string" ||
      typeof payload[3] !== "string" ||
      !Number.isSafeInteger(payload[4]) ||
      payload[4] < 0
    )
      throw new Error("invalid cursor");
    return {
      schemaId: payload[1],
      path: payload[2],
      fileDigest: payload[3],
      startByte: payload[4],
    };
  } catch {
    throw new SourceServiceError("source_read_cursor_invalid", 400, {
      next_action: "use_a_cursor_returned_by_search_or_read",
      retryable_without_change: false,
    });
  }
}

function decodeTextFile(bytes: Uint8Array): string {
  try {
    const content = textDecoder.decode(bytes);
    if (binaryControls.test(content)) throw new Error("binary controls");
    return content;
  } catch {
    throw new SourceServiceError("unsupported_binary_source");
  }
}

function isUtf8Boundary(bytes: Uint8Array, offset: number) {
  return offset === bytes.length || (bytes[offset] & 0xc0) !== 0x80;
}

function previousUtf8Boundary(bytes: Uint8Array, offset: number) {
  let result = Math.min(offset, bytes.length);
  while (result > 0 && !isUtf8Boundary(bytes, result)) result--;
  return result;
}

function lineAtByte(bytes: Uint8Array, offset: number) {
  let line = 1;
  for (let index = 0; index < offset; index++)
    if (bytes[index] === 0x0a) line++;
  return line;
}

function byteAtLine(bytes: Uint8Array, line: number) {
  if (line === 1) return 0;
  let current = 1;
  for (let index = 0; index < bytes.length; index++) {
    if (bytes[index] !== 0x0a) continue;
    current++;
    if (current === line) return index + 1;
  }
  throw new SourceServiceError("source_read_range_invalid", 400, {
    field: "start_line",
    next_action: "choose_a_line_within_the_file",
    retryable_without_change: false,
  });
}

function endAfterLines(bytes: Uint8Array, start: number, lineCount: number) {
  let remaining = lineCount;
  for (let index = start; index < bytes.length; index++) {
    if (bytes[index] !== 0x0a) continue;
    remaining--;
    if (remaining === 0) return index + 1;
  }
  return bytes.length;
}

async function verifiedArchiveDigest(
  bytes: Uint8Array,
  expectedDigest: string,
): Promise<string> {
  if (!SOURCE_ARCHIVE_DIGEST.test(expectedDigest))
    throw new SourceServiceError("schema_source_unavailable", 404);
  if (expectedDigest.startsWith("sha256:"))
    return `sha256:${await digest(bytes)}`;
  return blake3DigestLabel(bytes);
}

async function getVerifiedSourceMaterialization(
  env: Bindings,
  userId: string,
  schemaId: string,
  computeId: string,
) {
  const db = createDb(env.DB);
  const [materialization] = await db
    .select({
      sourceTreeDigest: sourceRevisions.sourceTreeDigest,
      materializationTreeDigest: sourceMaterializations.sourceTreeDigest,
      archiveFormatVersion: sourceMaterializations.archiveFormatVersion,
      archiveDigest: sourceMaterializations.sourceArchiveDigest,
      archiveSize: sourceMaterializations.sizeBytes,
    })
    .from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .innerJoin(
      capsuleRevisions,
      eq(capsuleRevisions.id, computeSchemas.capsuleRevisionId),
    )
    .innerJoin(
      sourceRevisions,
      eq(sourceRevisions.id, capsuleRevisions.sourceRevisionId),
    )
    .innerJoin(
      sourceMaterializations,
      and(
        eq(sourceMaterializations.sourceRevisionId, sourceRevisions.id),
        eq(
          sourceMaterializations.archiveFormatVersion,
          SOURCE_ARCHIVE_FORMAT_V1,
        ),
        eq(
          sourceMaterializations.sourceTreeDigest,
          sourceRevisions.sourceTreeDigest,
        ),
      ),
    )
    .where(
      and(
        eq(computeSchemas.id, schemaId),
        eq(computeSchemas.computeId, computeId),
        eq(computes.ownerUserId, userId),
      ),
    );
  if (!materialization) return null;
  if (
    materialization.archiveFormatVersion !== SOURCE_ARCHIVE_FORMAT_V1 ||
    materialization.sourceTreeDigest !==
      materialization.materializationTreeDigest
  )
    throw new SourceServiceError("schema_source_unavailable", 404);
  if (!SOURCE_ARCHIVE_DIGEST.test(materialization.archiveDigest))
    throw new SourceServiceError("schema_source_unavailable", 404);
  const config = archiveTransportFromEnv(env);
  if (!config) return null;
  if (
    materialization.archiveSize >
    SOURCE_LIMITS.totalBytes + SOURCE_LIMITS.files * 1024 + 4096
  )
    throw new SourceServiceError("source_read_too_large", 413);
  let url: string;
  try {
    url = (
      await authorizeArchiveDownload(config, {
        sourceArchiveDigest: materialization.archiveDigest,
        now: new Date(),
      })
    ).url;
    const response = await fetch(url);
    if (response.status === 404 || response.status === 403) return null;
    if (!response.ok) return null;
    const bytes = await readBounded(
      response.body,
      SOURCE_LIMITS.totalBytes + SOURCE_LIMITS.files * 1024 + 4096,
    );
    if (
      bytes.length !== materialization.archiveSize ||
      (await verifiedArchiveDigest(bytes, materialization.archiveDigest)) !==
        materialization.archiveDigest
    )
      throw new SourceServiceError("source_integrity_mismatch", 409);
    let files: SourceFile[];
    try {
      files = decodeSourceArchive(bytes);
    } catch (error) {
      if (
        error instanceof SourceInputError &&
        error.code.startsWith("source_secret")
      )
        throw new SourceServiceError("source_contains_secrets");
      throw error;
    }
    assertSourceTreeDisclosable(files);
    return {
      compute_id: computeId,
      compute_schema_id: schemaId,
      files,
    };
  } catch (error) {
    if (error instanceof SourceServiceError) throw error;
    return null;
  }
}

export async function sourceTreeDigest(files: SourceFile[]): Promise<string> {
  const entries = await Promise.all(
    [...files]
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
      .map(async (f) => ({
        path: f.path,
        size: f.bytes.length,
        digest: `sha256:${await digest(f.bytes)}`,
      })),
  );
  return `sha256:${await digest(
    new TextEncoder().encode(
      JSON.stringify([
        "ato.source-tree.v1",
        entries.map((f) => [f.path, f.size, f.digest]),
      ]),
    ),
  )}`;
}

/** Stable, versioned, transport-independent tree identity. Paths are sorted by
 * Unicode code units; UTF-8 file bytes (including BOM) are hashed unchanged. */
export async function projectSourceTree(files: SourceFile[], paths?: string[]) {
  if (paths && paths.length > SOURCE_READ_LIMITS.paths)
    throw new SourceServiceError("source_read_too_large", 413);
  const requested = paths?.map(normalizeSourcePath);
  if (requested && new Set(requested).size !== requested.length)
    throw new SourceServiceError("source_duplicate_path");
  const sorted = [...files].sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0,
  );
  if (requested?.some((path) => !sorted.some((f) => f.path === path)))
    throw new SourceServiceError("source_path_not_found", 404);
  const selected = sorted.filter(
    (f) => !requested || requested.includes(f.path),
  );
  if (
    selected.length > SOURCE_READ_LIMITS.files ||
    selected.some((f) => f.bytes.length > SOURCE_READ_LIMITS.fileBytes) ||
    selected.reduce((sum, f) => sum + f.bytes.length, 0) >
      SOURCE_READ_LIMITS.totalBytes
  )
    throw new SourceServiceError("source_read_too_large", 413);
  const entries = await Promise.all(
    sorted.map(async (f) => ({
      path: f.path,
      size: f.bytes.length,
      digest: `sha256:${await digest(f.bytes)}`,
    })),
  );
  const source_digest = await sourceTreeDigest(files);
  const output = selected.map((f) => {
    let content: string;
    try {
      content = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: true,
      }).decode(f.bytes);
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(content))
        throw new Error();
    } catch {
      throw new SourceServiceError("unsupported_binary_source");
    }
    return { ...entries.find((e) => e.path === f.path)!, content };
  });
  const result = { source_digest, files: output };
  if (
    new TextEncoder().encode(JSON.stringify(result)).length >
    SOURCE_READ_LIMITS.jsonBytes
  )
    throw new SourceServiceError("source_read_too_large", 413);
  return result;
}

/** Read only a verified source closure for this exact Schema. Prefer the source
 * archive supplied to its successful Formation, then use the pinned
 * source-revision/materialization fallback only when its identity and archive
 * bytes can be re-verified. Never inspect live workspaces, build outputs or
 * arbitrary R2 keys. */
export async function getAppSchemaSource(
  env: Bindings,
  userId: string,
  schemaId: string,
  paths?: string[],
) {
  const loaded = await loadAppSchemaFiles(env, userId, schemaId);
  return {
    compute_id: loaded.compute_id,
    compute_schema_id: schemaId,
    ...(await projectSourceTree(loaded.files, paths)),
  };
}

/** Read-only provenance/retention preflight. Object presence is reported
 * separately from byte integrity; no large source is decoded in the Worker. */
export async function getAppSchemaSourceReference(env: Bindings, userId: string, schemaId: string) {
  const db = createDb(env.DB);
  const [owned] = await db.select({ computeId: computes.id }).from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .where(and(eq(computeSchemas.id, schemaId), eq(computes.ownerUserId, userId))).limit(1);
  if (!owned) throw new SourceServiceError("compute_schema_not_found", 404);
  const receipts = await db.select({ request: computeSourceRequests, job: formationJobs }).from(formationResults)
    .innerJoin(computeSourceRequests, eq(computeSourceRequests.jobId, formationResults.jobId))
    .innerJoin(formationJobs, eq(formationJobs.id, formationResults.jobId))
    .where(and(eq(formationResults.computeSchemaId, schemaId), eq(formationJobs.status, "succeeded"))).limit(2);
  const receipt = receipts[0];
  const base = { compute_schema_id: schemaId, compute_id: owned.computeId, environment: env.APP_ENV,
    byte_integrity_verified: false as const };
  if (receipts.length !== 1 || receipt.request.computeId !== owned.computeId || receipt.request.userId !== userId)
    return { ...base, status: "source_reference_unavailable" as const };
  let source;
  try { source = JSON.parse(receipt.job.jobJson).source; }
  catch { return { ...base, status: "source_reference_invalid" as const }; }
  if (source?.kind !== "uploaded_archive" || source.archive_ref !== receipt.request.uploadId ||
      source.subdirectory !== "" || !/^upl_[A-Za-z0-9_-]{1,120}$/.test(source.archive_ref) ||
      !/^sha256:[a-f0-9]{64}$/.test(source.expected_archive_digest ?? ""))
    return { ...base, status: "source_reference_invalid" as const };
  const object = await env.ASSETS_BUCKET.head(`authoring-source-uploads/${source.archive_ref}.tar.zst`);
  return { ...base, status: object ? "source_reference_retained" as const : "source_object_missing" as const,
    formation_job_id: receipt.job.id, upload_id: source.archive_ref,
    source_archive_digest: source.expected_archive_digest, compressed_bytes: object?.size ?? null,
    normalized_source_read_route: "available_with_existing_limits" as const };
}

export async function readAppSchemaSourceFile(
  env: Bindings,
  userId: string,
  input: {
    compute_schema_id: string;
    path: string;
    start_line?: number;
    line_count?: number;
    cursor?: string;
    max_bytes?: number;
  },
) {
  const loaded = await loadAppSchemaFiles(env, userId, input.compute_schema_id);
  return readVerifiedSourceFileWindow(loaded, input);
}

/** Same bounded UTF-8/cursor projection for already authorized public sources. */
export async function readVerifiedSourceFileWindow(
  loaded: { files: SourceFile[] },
  input: {
    compute_schema_id: string;
    path: string;
    start_line?: number;
    line_count?: number;
    cursor?: string;
    max_bytes?: number;
  },
) {
  const path = normalizeSourcePath(input.path);
  const file = loaded.files.find((candidate) => candidate.path === path);
  if (!file) throw new SourceServiceError("source_path_not_found", 404);
  // Validate the entire file before returning any window. A valid prefix of an
  // invalid/binary file must not bypass the source disclosure contract.
  decodeTextFile(file.bytes);
  const fileDigest = `sha256:${await digest(file.bytes)}`;
  let startByte: number;
  if (input.cursor) {
    const cursor = await decodeSourceReadCursor(input.cursor);
    if (
      cursor.schemaId !== input.compute_schema_id ||
      cursor.path !== path ||
      cursor.fileDigest !== fileDigest
    )
      throw new SourceServiceError("source_read_cursor_mismatch", 409, {
        path,
        next_action: "use_a_cursor_for_this_schema_and_file",
        retryable_without_change: false,
      });
    startByte = cursor.startByte;
  } else {
    startByte = byteAtLine(file.bytes, input.start_line ?? 1);
  }
  if (
    startByte > file.bytes.length ||
    !isUtf8Boundary(file.bytes, startByte) ||
    (startByte > 0 &&
      startByte < file.bytes.length &&
      file.bytes[startByte - 1] === 0x0d &&
      file.bytes[startByte] === 0x0a)
  )
    throw new SourceServiceError("source_read_cursor_invalid", 400, {
      path,
      next_action: "use_a_cursor_returned_by_search_or_read",
      retryable_without_change: false,
    });

  const lineCount =
    input.line_count ?? SOURCE_LOCAL_EDIT_LIMITS.readDefaultLines;
  const maxBytes = input.max_bytes ?? SOURCE_LOCAL_EDIT_LIMITS.readDefaultBytes;
  const lineEnd = endAfterLines(file.bytes, startByte, lineCount);
  let endByte = previousUtf8Boundary(
    file.bytes,
    Math.min(lineEnd, startByte + maxBytes),
  );
  // Never hand a continuation cursor the middle of CRLF.
  if (
    endByte > startByte &&
    endByte < file.bytes.length &&
    file.bytes[endByte - 1] === 0x0d &&
    file.bytes[endByte] === 0x0a
  )
    endByte--;
  if (endByte === startByte && startByte < file.bytes.length)
    throw new SourceServiceError("source_read_range_invalid", 400, {
      field: "max_bytes",
      next_action: "increase_max_bytes_to_fit_the_next_utf8_character",
      retryable_without_change: false,
    });
  const truncated = endByte < file.bytes.length;
  const result = {
    compute_schema_id: input.compute_schema_id,
    source_digest: await sourceTreeDigest(loaded.files),
    path,
    file_digest: fileDigest,
    file_size: file.bytes.length,
    content: textDecoder.decode(file.bytes.slice(startByte, endByte)),
    start_byte: startByte,
    end_byte: endByte,
    start_line: lineAtByte(file.bytes, startByte),
    end_line: lineAtByte(file.bytes, endByte),
    starts_mid_line: startByte > 0 && file.bytes[startByte - 1] !== 0x0a,
    ends_mid_line:
      endByte < file.bytes.length && file.bytes[endByte - 1] !== 0x0a,
    truncated,
    ...(truncated
      ? {
          next_cursor: await encodeSourceReadCursor({
            schemaId: input.compute_schema_id,
            path,
            fileDigest,
            startByte: endByte,
          }),
        }
      : {}),
  };
  if (
    encoder.encode(JSON.stringify(result)).length >
    SOURCE_LOCAL_EDIT_LIMITS.readJsonBytes
  )
    throw new SourceServiceError("source_read_too_large", 413);
  return result;
}

type FoldedText = {
  value: string;
  expansions: {
    foldedStart: number;
    foldedEnd: number;
    originalStart: number;
    originalEnd: number;
  }[];
};

function foldWithOffsets(value: string): FoldedText {
  const folded = value.toLocaleLowerCase();
  if (folded.length === value.length) return { value: folded, expansions: [] };
  const expansions: FoldedText["expansions"] = [];
  let foldedStart = 0;
  for (let start = 0; start < value.length; ) {
    const codePoint = value.codePointAt(start)!;
    const character = String.fromCodePoint(codePoint);
    const end = start + character.length;
    const lower = character.toLocaleLowerCase();
    const foldedEnd = foldedStart + lower.length;
    if (lower.length !== character.length)
      expansions.push({
        foldedStart,
        foldedEnd,
        originalStart: start,
        originalEnd: end,
      });
    foldedStart = foldedEnd;
    start = end;
  }
  return { value: folded, expansions };
}

function originalOffset(
  folded: FoldedText,
  offset: number,
  side: "start" | "end",
) {
  let delta = 0;
  for (const expansion of folded.expansions) {
    if (offset < expansion.foldedStart) break;
    if (offset < expansion.foldedEnd)
      return side === "start" ? expansion.originalStart : expansion.originalEnd;
    delta = expansion.originalEnd - expansion.foldedEnd;
  }
  return offset + delta;
}

function scalarBoundaryBefore(value: string, offset: number) {
  let result = Math.max(0, Math.min(offset, value.length));
  if (
    result > 0 &&
    result < value.length &&
    /[\uD800-\uDBFF]/u.test(value[result - 1]) &&
    /[\uDC00-\uDFFF]/u.test(value[result])
  )
    result--;
  return result;
}

function searchMatches(
  text: string,
  query: string,
  caseSensitive: boolean,
  max: number,
) {
  const folded = caseSensitive ? null : foldWithOffsets(text);
  const haystack = folded?.value ?? text;
  const needle = caseSensitive ? query : foldWithOffsets(query).value;
  const matches: { start: number; end: number }[] = [];
  for (let from = 0; from <= haystack.length - needle.length; ) {
    const at = haystack.indexOf(needle, from);
    if (at < 0) break;
    const start = folded ? originalOffset(folded, at, "start") : at;
    const end = folded
      ? originalOffset(folded, at + needle.length, "end")
      : at + needle.length;
    const exactFold = caseSensitive
      ? text.slice(start, end)
      : foldWithOffsets(text.slice(start, end)).value;
    if (exactFold === needle) matches.push({ start, end });
    if (matches.length >= max) break;
    // Search overlapping occurrences so repeated text is never presented as
    // unique merely because one match begins inside another.
    from = at + 1;
  }
  return matches;
}

export async function searchAppSchemaSource(
  env: Bindings,
  userId: string,
  input: {
    compute_schema_id: string;
    queries: string[];
    paths?: string[];
    limit_per_query?: number;
    case_sensitive?: boolean;
  },
) {
  const loaded = await loadAppSchemaFiles(env, userId, input.compute_schema_id);
  const requested = input.paths
    ? new Set(input.paths.map((path) => normalizeSourcePath(path)))
    : null;
  const files = requested
    ? loaded.files.filter((file) => requested.has(file.path))
    : loaded.files;
  const decoded: {
    path: string;
    bytes: Uint8Array;
    text: string;
    fileDigest: string;
  }[] = [];
  for (const file of files) {
    let text: string;
    try {
      text = decodeTextFile(file.bytes);
    } catch (error) {
      if (
        error instanceof SourceServiceError &&
        error.code === "unsupported_binary_source"
      )
        continue;
      throw error;
    }
    decoded.push({
      path: file.path,
      bytes: file.bytes,
      text,
      fileDigest: `sha256:${await digest(file.bytes)}`,
    });
  }

  const limit = input.limit_per_query ?? 5;
  let total = 0;
  let workBytes = 0;
  const results = [];
  for (const query of input.queries) {
    if (total >= 100) {
      results.push({ query, matches: [], truncated: true });
      continue;
    }
    const available = Math.min(limit, 100 - total);
    const found: {
      path: string;
      fileDigest: string;
      bytes: Uint8Array;
      text: string;
      start: number;
      end: number;
    }[] = [];
    let queryTruncated = false;
    for (const file of decoded) {
      workBytes += file.bytes.length;
      if (workBytes > SOURCE_LOCAL_EDIT_LIMITS.searchWorkBytes)
        throw new SourceServiceError("source_read_too_large", 413, {
          limit: "search_work_bytes",
          next_action: "restrict_paths_or_queries",
          retryable_without_change: false,
        });
      const remaining = available + 1 - found.length;
      if (remaining <= 0) {
        queryTruncated = true;
        break;
      }
      for (const match of searchMatches(
        file.text,
        query,
        input.case_sensitive ?? false,
        remaining,
      ))
        found.push({ ...file, ...match });
      if (found.length > available) {
        queryTruncated = true;
        break;
      }
    }
    const matches = await Promise.all(
      found.slice(0, available).map(async (match) => {
        const startByte = encoder.encode(
          match.text.slice(0, match.start),
        ).length;
        const endByte =
          startByte +
          encoder.encode(match.text.slice(match.start, match.end)).length;
        const contextStart = scalarBoundaryBefore(
          match.text,
          match.start - 180,
        );
        let contextEnd = scalarBoundaryBefore(match.text, match.end + 180);
        if (contextEnd < match.end) contextEnd = match.end;
        let cursorByte = previousUtf8Boundary(
          match.bytes,
          Math.max(0, startByte - 2048),
        );
        if (
          cursorByte > 0 &&
          cursorByte < match.bytes.length &&
          match.bytes[cursorByte - 1] === 0x0d &&
          match.bytes[cursorByte] === 0x0a
        )
          cursorByte--;
        return {
          path: match.path,
          file_digest: match.fileDigest,
          line: match.text.slice(0, match.start).split("\n").length,
          start_byte: startByte,
          end_byte: endByte,
          snippet: match.text.slice(contextStart, contextEnd),
          read_cursor: await encodeSourceReadCursor({
            schemaId: input.compute_schema_id,
            path: match.path,
            fileDigest: match.fileDigest,
            startByte: cursorByte,
          }),
        };
      }),
    );
    total += matches.length;
    results.push({ query, matches, truncated: queryTruncated });
  }
  const result = {
    source_digest: await sourceTreeDigest(loaded.files),
    results,
    truncated: results.some((entry) => entry.truncated),
  };
  if (
    encoder.encode(JSON.stringify(result)).length >
    SOURCE_LOCAL_EDIT_LIMITS.searchJsonBytes
  )
    throw new SourceServiceError("source_read_too_large", 413);
  return result;
}

/** Load the verified immutable authoring tree for internal server-side tools.
 * This deliberately bypasses the compact read projection limits; callers must
 * never return the resulting bytes directly to an MCP client. */
export async function loadAppSchemaFiles(
  env: Bindings,
  userId: string,
  schemaId: string,
) {
  const db = createDb(env.DB);
  const [owned] = await db
    .select({ computeId: computes.id })
    .from(computeSchemas)
    .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
    .where(
      and(eq(computeSchemas.id, schemaId), eq(computes.ownerUserId, userId)),
    );
  if (!owned) throw new SourceServiceError("compute_schema_not_found", 404);
  const receipts = await db
    .select({ request: computeSourceRequests, job: formationJobs })
    .from(formationResults)
    .innerJoin(
      computeSourceRequests,
      eq(computeSourceRequests.jobId, formationResults.jobId),
    )
    .innerJoin(formationJobs, eq(formationJobs.id, formationResults.jobId))
    .where(
      and(
        eq(formationResults.computeSchemaId, schemaId),
        eq(formationJobs.status, "succeeded"),
      ),
    ).limit(2);
  if (receipts.length > 1)
    throw new SourceServiceError("schema_source_unavailable", 404);
  const receipt = receipts[0];
  if (
    !receipt ||
    receipt.request.computeId !== owned.computeId ||
    receipt.request.userId !== userId ||
    !/^upl_[A-Za-z0-9_-]{1,120}$/.test(receipt.request.uploadId)
  ) {
    const fallback = await getVerifiedSourceMaterialization(
      env,
      userId,
      schemaId,
      owned.computeId,
    );
    if (fallback)
      return {
        compute_id: owned.computeId,
        compute_schema_id: schemaId,
        files: fallback.files,
      };
    throw new SourceServiceError("schema_source_unavailable", 404);
  }
  let source;
  try { source = JSON.parse(receipt.job.jobJson).source; }
  catch { throw new SourceServiceError("schema_source_unavailable", 404); }
  if (
    source?.kind !== "uploaded_archive" ||
    source.archive_ref !== receipt.request.uploadId ||
    source.subdirectory !== "" ||
    !/^sha256:[a-f0-9]{64}$/.test(source.expected_archive_digest ?? "")
  ) {
    const fallback = await getVerifiedSourceMaterialization(
      env,
      userId,
      schemaId,
      owned.computeId,
    );
    if (fallback)
      return {
        compute_id: owned.computeId,
        compute_schema_id: schemaId,
        files: fallback.files,
      };
    throw new SourceServiceError("schema_source_unavailable", 404);
  }
  const object = await env.ASSETS_BUCKET.get(
    `authoring-source-uploads/${receipt.request.uploadId}.tar.zst`,
  );
  if (!object) {
    const fallback = await getVerifiedSourceMaterialization(
      env,
      userId,
      schemaId,
      owned.computeId,
    );
    if (fallback)
      return {
        compute_id: owned.computeId,
        compute_schema_id: schemaId,
        files: fallback.files,
      };
    throw new SourceServiceError("schema_source_unavailable", 404);
  }
  const bytes = await readBounded(
    object.body,
    SOURCE_LIMITS.totalBytes + SOURCE_LIMITS.files * 1024 + 4096,
  );
  if (`sha256:${await digest(bytes)}` !== source.expected_archive_digest)
    throw new SourceServiceError("source_integrity_mismatch", 409);
  // Decoder retains the existing path policy, including secret file names.
  let files: SourceFile[];
  try {
    files = decodeSourceArchive(bytes);
  } catch (error) {
    if (
      error instanceof SourceInputError &&
      error.code.startsWith("source_secret")
    )
      throw new SourceServiceError("source_contains_secrets");
    throw error;
  }
  // Return normalized authoring input, not the resolver's output. Stripping
  // a wrapper here would strip another directory on every no-op version.
  // Scan the entire tree before selection, including unrequested files.
  assertSourceTreeDisclosable(files);
  return {
    compute_id: owned.computeId,
    compute_schema_id: schemaId,
    files,
  };
}
