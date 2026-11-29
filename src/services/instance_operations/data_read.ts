import { z } from "zod";
import type { BrowserStateEntry } from "../compute_instances/browser_state";
import {
  describeValue,
  humanLabel,
  type DataItem,
} from "../compute_instances/data_preview";
import { signCompactHmac, verifyCompactHmac } from "../compact_hmac";
import { utf8Bytes } from "../instance_limits";
import { OperationError } from "./declaration";

export const DATA_READ_DEFAULT_BYTES = 16 * 1024;
export const DATA_READ_MAX_BYTES = 64 * 1024;
export const DATA_READ_CURSOR_MAX_CHARS = 12 * 1024;
// Four bytes always permit progress, even when the next character is an emoji.
export const dataReadMaxBytesSchema = z
  .number()
  .int()
  .min(4)
  .max(DATA_READ_MAX_BYTES);

const metadataSchema = z
  .object({
    shape: z.enum(["text", "number", "boolean", "list", "record", "empty"]),
    summary: z.string().max(256),
    bytes: z.number().int().nonnegative().safe(),
    item_count: z.number().int().nonnegative().safe(),
    total_bytes: z.number().int().nonnegative().safe(),
  })
  .strict();
export type DataReadMetadata = z.infer<typeof metadataSchema>;
export type DataReadContext = {
  instance_id: string;
  revision: number;
  generation: number;
};

const cursorSchema = z
  .object({
    kind: z.literal("data_detail"),
    instance_id: z.string(),
    item_id: z.string(),
    revision: z.number().int().nonnegative().safe(),
    generation: z.number().int().nonnegative().safe(),
    offset: z.number().int().positive().safe(),
    code_unit_offset: z.number().int().positive().safe(),
    metadata: metadataSchema,
  })
  .strict();
export type DataReadCursor = z.infer<typeof cursorSchema>;

export function assertDataReadRevision(
  cursor: DataReadCursor,
  context: DataReadContext,
) {
  if (
    cursor.revision !== context.revision ||
    cursor.generation !== context.generation
  )
    throw new OperationError("data_revision_changed", 409);
}

/** Integrity protects positions and original metadata; the cursor grants no access. */
export async function parseDataReadCursor(
  secret: string,
  token: string,
  context: DataReadContext,
  itemId: string,
): Promise<DataReadCursor> {
  const verified = await verifyCompactHmac(secret, token);
  const parsed = verified.ok ? cursorSchema.safeParse(verified.payload) : null;
  if (!parsed?.success) throw new OperationError("invalid_data_cursor");
  const cursor = parsed.data;
  if (cursor.instance_id !== context.instance_id || cursor.item_id !== itemId)
    throw new OperationError("invalid_data_cursor");
  assertDataReadRevision(cursor, context);
  return cursor;
}

export function describeDataRead(
  entry: BrowserStateEntry,
  totals?: { item_count: number; total_bytes: number },
): DataReadMetadata {
  const bytes = utf8Bytes(entry.value);
  return {
    ...describeValue(entry.value),
    bytes,
    ...(totals ?? { item_count: 1, total_bytes: bytes }),
  };
}

/** Cut only the next chunk, preserving the original code units (including lone surrogates). */
export async function readBrowserDataItem(
  entry: BrowserStateEntry,
  context: DataReadContext,
  options: {
    max_bytes?: number;
    continuation?: DataReadCursor;
    metadata?: DataReadMetadata;
  },
  secret: string,
): Promise<DataItem & { detail_next_cursor: string | null }> {
  const maxBytes = dataReadMaxBytesSchema.parse(
    options.max_bytes ?? DATA_READ_DEFAULT_BYTES,
  );
  const cursor = options.continuation;
  const metadata =
    cursor?.metadata ?? options.metadata ?? describeDataRead(entry);
  const start = cursor?.code_unit_offset ?? 0;
  const offset = cursor?.offset ?? 0;
  const isHigh = (code: number) => code >= 0xd800 && code <= 0xdbff;
  const isLow = (code: number) => code >= 0xdc00 && code <= 0xdfff;
  if (
    cursor &&
    (start >= entry.value.length ||
      offset >= metadata.bytes ||
      offset < start ||
      offset > start * 3 ||
      (isLow(entry.value.charCodeAt(start)) &&
        isHigh(entry.value.charCodeAt(start - 1))))
  )
    throw new OperationError("invalid_data_cursor");

  let end = start;
  let chunkBytes = 0;
  while (end < entry.value.length) {
    const code = entry.value.charCodeAt(end);
    const pair = isHigh(code) && isLow(entry.value.charCodeAt(end + 1));
    const size = pair ? 4 : code < 0x80 ? 1 : code < 0x800 ? 2 : 3;
    if (chunkBytes + size > maxBytes) break;
    chunkBytes += size;
    end += pair ? 2 : 1;
  }
  const truncated = end < entry.value.length;
  const nextCursor = truncated
    ? await signCompactHmac(secret, {
        kind: "data_detail",
        ...context,
        item_id: entry.key,
        offset: offset + chunkBytes,
        code_unit_offset: end,
        metadata,
      } satisfies DataReadCursor)
    : null;
  return {
    id: entry.key,
    lane: "browser_local_storage",
    label: humanLabel(entry.key),
    shape: metadata.shape,
    summary: metadata.summary,
    bytes: metadata.bytes,
    detail: entry.value.slice(start, end),
    detail_truncated: truncated,
    detail_next_cursor: nextCursor,
  };
}
