/**
 * Instance data limits — the single policy every boundary reads.
 *
 * Routes, services and the Executor import these values instead of declaring
 * their own. A boundary that needs framing overhead (a JSON-RPC envelope, an
 * executor request that carries both arguments and state) derives its bound
 * from these constants rather than restating a number.
 *
 * The Operation Bridge hard limit is a size contract, not a storage
 * recommendation: a 50 MiB inline JSON value is accepted, but binary bodies
 * (images, ZIP, PDF) belong in Instance Assets and are referenced by
 * `ato-asset://<asset_id>` from state.
 */

export const KIB = 1024;
export const MIB = 1024 * KIB;
export const GIB = 1024 * MIB;

/**
 * Hard limit shared by operation arguments, operation result, state transform
 * output, persisted browser state and the executor request/response payloads.
 */
export const OPERATION_BRIDGE_MAX_BYTES = 50 * MIB;

/**
 * Browser state is materialized as parsed entries plus a canonical JSON string
 * during a compare-and-set write. Keep its contract below the general bridge
 * payload ceiling so every admitted write fits in the Worker's 128 MiB isolate
 * with headroom for the current state and request envelope.
 */
export const INSTANCE_STATE_MAX_BYTES = 16 * MIB;

/**
 * Framing allowance for boundaries that wrap one bridge payload: JSON-RPC
 * envelopes, `{operation_ref, idempotency_key}` and error bodies. It never
 * admits a second payload.
 */
export const OPERATION_BRIDGE_ENVELOPE_BYTES = 256 * KIB;

/** Request body bound for an HTTP/MCP boundary carrying one bridge payload. */
export const OPERATION_BRIDGE_REQUEST_MAX_BYTES =
  OPERATION_BRIDGE_MAX_BYTES + OPERATION_BRIDGE_ENVELOPE_BYTES;

/** Request body bound for the browser-state delta lane. */
export const INSTANCE_STATE_REQUEST_MAX_BYTES =
  INSTANCE_STATE_MAX_BYTES + OPERATION_BRIDGE_ENVELOPE_BYTES;

/**
 * D1 keeps a row below ~2 MB. Bodies up to this size stay inline in their D1
 * row; larger bodies are written to R2 and the row keeps only the object key.
 */
export const D1_INLINE_BODY_MAX_BYTES = 1 * MIB;

export const INSTANCE_ASSET_LIMITS = {
  /** One Asset body. */
  assetBytes: 50 * MIB,
  /** Admission quota per Instance: available + unexpired pending uploads. */
  instanceQuotaBytes: 500 * MIB,
  /** Admission quota per owning account across all of its Instances. */
  accountQuotaBytes: 5 * GIB,
  /** Metadata rows retained at once, including pending/deleted tombstones. */
  instanceAssetCount: 1_000,
  accountAssetCount: 10_000,
  /** Assets declared with purpose `preview` or `thumbnail`. */
  previewBytes: 1 * MIB,
  /** Display filename, UTF-8 bytes. The object key never uses it. */
  filenameBytes: 255,
  contentTypeBytes: 255,
  purposeBytes: 64,
  /** Signed upload URL lifetime. */
  uploadUrlTtlSeconds: 15 * 60,
  /** Signed download URL lifetime (returned to MCP clients, never stored). */
  downloadUrlTtlSeconds: 5 * 60,
  /** A pending upload is collectable this long after its URL expired. */
  pendingGcGraceSeconds: 60 * 60,
  /** Keep purged metadata briefly for audit/idempotency, then reclaim the row. */
  purgedMetadataRetentionSeconds: 7 * 24 * 60 * 60,
  listPageSize: 100,
} as const;

export const PREVIEW_ASSET_PURPOSES: ReadonlySet<string> = new Set([
  "preview",
  "thumbnail",
]);

export type SizeLimitDetails = {
  limit_bytes: number;
  actual_bytes?: number;
};

export function sizeLimitDetails(
  limitBytes: number,
  actualBytes?: number,
): SizeLimitDetails {
  return actualBytes === undefined
    ? { limit_bytes: limitBytes }
    : { limit_bytes: limitBytes, actual_bytes: actualBytes };
}

/**
 * UTF-8 length without allocating an encoded copy — at 50 MiB a second buffer
 * is a meaningful share of a Worker's memory. Lone surrogates count as the
 * 3-byte U+FFFD that TextEncoder would write.
 */
export function utf8Bytes(value: string): number {
  let bytes = 0;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x80) bytes += 1;
    else if (code < 0x800) bytes += 2;
    else if (code >= 0xd800 && code <= 0xdbff && i + 1 < value.length) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4;
        i += 1;
      } else bytes += 3;
    } else bytes += 3;
  }
  return bytes;
}

export class SizeLimitError extends Error {
  readonly status = 413 as const;
  constructor(
    readonly code: string,
    readonly details: SizeLimitDetails,
  ) {
    super(code);
  }
}

/**
 * Reads a request or response body up to `maxBytes`, failing with an explicit
 * size-limit error instead of buffering past the bound.
 */
export async function readBoundedBody(
  body: ReadableStream<Uint8Array> | null,
  maxBytes: number,
  code: string,
  declaredLength?: string | null,
): Promise<Uint8Array> {
  const declared = Number(declaredLength ?? "");
  if (declaredLength && Number.isFinite(declared) && declared > maxBytes)
    throw new SizeLimitError(code, sizeLimitDetails(maxBytes, declared));
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  // With a trustworthy length the body is written into one buffer as it
  // arrives; collecting chunks and concatenating would hold it twice.
  const exact =
    declaredLength && Number.isSafeInteger(declared) && declared >= 0
      ? new Uint8Array(declared)
      : null;
  const chunks: Uint8Array[] = [];
  let size = 0;
  let filled = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      if (size + next.value.length > maxBytes) {
        await reader.cancel();
        throw new SizeLimitError(code, sizeLimitDetails(maxBytes));
      }
      if (
        exact &&
        chunks.length === 0 &&
        filled + next.value.length <= exact.length
      ) {
        exact.set(next.value, filled);
        filled += next.value.length;
      } else chunks.push(next.value);
      size += next.value.length;
    }
  } finally {
    reader.releaseLock();
  }
  if (exact && filled === exact.length && chunks.length === 0) return exact;
  if (exact && filled > 0) chunks.unshift(exact.subarray(0, filled));
  if (chunks.length === 1) return chunks[0];
  const bytes = new Uint8Array(size);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}

const TEXT_CHUNK_CHARS = 1 << 20;

/** Encodes a string as UTF-8 in bounded chunks without splitting a surrogate pair. */
export function* utf8Chunks(text: string): Generator<Uint8Array> {
  const encoder = new TextEncoder();
  for (let at = 0; at < text.length; ) {
    let end = Math.min(text.length, at + TEXT_CHUNK_CHARS);
    const last = text.charCodeAt(end - 1);
    if (end < text.length && last >= 0xd800 && last <= 0xdbff) end -= 1;
    yield encoder.encode(text.slice(at, end));
    at = end;
  }
}

/**
 * `sha256:<hex>` of a string's UTF-8 bytes, identical to hashing the whole
 * encoding, but without materializing that encoding for large bodies.
 */
export async function sha256OfText(text: string): Promise<string> {
  let digest: Uint8Array;
  const DigestStream = (
    crypto as unknown as {
      DigestStream?: new (algorithm: string) => WritableStream<Uint8Array> & {
        digest: Promise<ArrayBuffer>;
      };
    }
  ).DigestStream;
  if (DigestStream && text.length > TEXT_CHUNK_CHARS) {
    const stream = new DigestStream("SHA-256");
    const writer = stream.getWriter();
    for (const chunk of utf8Chunks(text)) await writer.write(chunk);
    await writer.close();
    digest = new Uint8Array(await stream.digest);
  } else {
    digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)),
    );
  }
  return `sha256:${Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}

/** A request/response body streamed from string parts, encoded chunk by chunk. */
export function textPartsStream(parts: string[]): ReadableStream<Uint8Array> {
  const chunks = (function* () {
    for (const part of parts) yield* utf8Chunks(part);
  })();
  return new ReadableStream({
    pull(controller) {
      const next = chunks.next();
      if (next.done) controller.close();
      else controller.enqueue(next.value);
    },
  });
}

export function textPartsLength(parts: string[]): number {
  return parts.reduce((total, part) => total + utf8Bytes(part), 0);
}
