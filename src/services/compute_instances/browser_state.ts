/**
 * `ato.materialize.browser@1` instance state, server side.
 *
 * The stored document is byte-identical to what the Rust Browser Materializer
 * would encode for the same state: `BrowserStateV1`, key-sorted and
 * JCS-canonical. That is not decoration — the delivery edge injects these
 * bytes verbatim into the served entry HTML, so a document this module can
 * produce but the Materializer would not is a format fork.
 *
 * Writes arrive as DELTAS, never as snapshots. Two devices editing different
 * keys must both survive; a device that posted its whole `localStorage` would
 * silently erase whatever the other one had added since it loaded.
 */

import { canonicalJson } from "../execution_contract_v1";
import {
  INSTANCE_STATE_MAX_BYTES,
  sha256OfText,
  utf8Bytes,
} from "../instance_limits";

export const BROWSER_STATE_PROTOCOL = "ato.materialize.browser@1";
export const BROWSER_STATE_DELTA_PROTOCOL = "ato.browser-instance-state@1";
export const BROWSER_STATE_VERSION = 1;

/**
 * The Operation Bridge hard limit. Canonical state above the D1 inline bound
 * is stored in R2 (see `state_body.ts`); the request/response shape does not
 * change with the storage location. Binary bodies belong in Instance Assets,
 * not in localStorage values.
 */
export const MAX_STATE_BYTES = INSTANCE_STATE_MAX_BYTES;
export const MAX_STATE_ITEMS = 4096;
export const MAX_KEY_BYTES = 16 * 1024;
/** Bounded per-request so one POST cannot be used to walk past the ceiling. */
export const MAX_OPERATIONS_PER_REQUEST = 512;

export interface BrowserStateEntry {
  key: string;
  value: string;
}

export interface BrowserStateV1 {
  version: typeof BROWSER_STATE_VERSION;
  local_storage: BrowserStateEntry[];
}

export type BrowserStateOperation =
  | { kind: "set"; key: string; value: string }
  | { kind: "remove"; key: string }
  | { kind: "clear" };

export type ParseResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string };

const byteLength = utf8Bytes;

export function emptyBrowserState(): BrowserStateV1 {
  return { version: BROWSER_STATE_VERSION, local_storage: [] };
}

/**
 * Canonical encoding. Entries are sorted by UTF-16 code-unit order, matching
 * both JCS object-key ordering and the Rust Materializer's sort, so the same
 * logical state always produces the same bytes and the same digest.
 */
export function encodeBrowserState(state: BrowserStateV1): string {
  const sorted = [...state.local_storage].sort((left, right) =>
    left.key < right.key ? -1 : left.key > right.key ? 1 : 0,
  );
  return canonicalJson({
    version: BROWSER_STATE_VERSION,
    local_storage: sorted.map((entry) => ({
      key: entry.key,
      value: entry.value,
    })),
  });
}

export async function digestBrowserState(canonical: string): Promise<string> {
  // Same digest as sha256Digest, hashed in chunks for large states.
  return sha256OfText(canonical);
}

export function parseBrowserState(raw: string): ParseResult<BrowserStateV1> {
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch {
    return { ok: false, code: "instance_state_invalid_json" };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, code: "instance_state_shape" };
  }
  const record = value as Record<string, unknown>;
  if (record.version !== BROWSER_STATE_VERSION) {
    return { ok: false, code: "instance_state_version" };
  }
  if (!Array.isArray(record.local_storage)) {
    return { ok: false, code: "instance_state_local_storage" };
  }
  const entries: BrowserStateEntry[] = [];
  for (const item of record.local_storage) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return { ok: false, code: "instance_state_entry_shape" };
    }
    const entry = item as Record<string, unknown>;
    if (typeof entry.key !== "string" || typeof entry.value !== "string") {
      return { ok: false, code: "instance_state_entry_shape" };
    }
    entries.push({ key: entry.key, value: entry.value });
  }
  return {
    ok: true,
    value: { version: BROWSER_STATE_VERSION, local_storage: entries },
  };
}

/**
 * Parses a delta request body. Unknown operation kinds are rejected rather
 * than skipped: silently dropping an operation a newer bridge sent would lose
 * a user's data while reporting success.
 */
export function parseStateDelta(
  body: unknown,
): ParseResult<BrowserStateOperation[]> {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return { ok: false, code: "instance_state_delta_shape" };
  }
  const record = body as Record<string, unknown>;
  if (record.protocol !== BROWSER_STATE_DELTA_PROTOCOL) {
    return { ok: false, code: "instance_state_delta_protocol" };
  }
  if (!Array.isArray(record.operations)) {
    return { ok: false, code: "instance_state_delta_operations" };
  }
  if (record.operations.length === 0) {
    return { ok: false, code: "instance_state_delta_empty" };
  }
  if (record.operations.length > MAX_OPERATIONS_PER_REQUEST) {
    return { ok: false, code: "instance_state_delta_too_many_operations" };
  }
  const operations: BrowserStateOperation[] = [];
  for (const item of record.operations) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      return { ok: false, code: "instance_state_delta_operation_shape" };
    }
    const operation = item as Record<string, unknown>;
    if (operation.kind === "clear") {
      operations.push({ kind: "clear" });
      continue;
    }
    if (typeof operation.key !== "string") {
      return { ok: false, code: "instance_state_delta_operation_key" };
    }
    if (byteLength(operation.key) > MAX_KEY_BYTES) {
      return { ok: false, code: "instance_state_key_too_large" };
    }
    if (operation.kind === "remove") {
      operations.push({ kind: "remove", key: operation.key });
      continue;
    }
    if (operation.kind === "set") {
      if (typeof operation.value !== "string") {
        return { ok: false, code: "instance_state_delta_operation_value" };
      }
      operations.push({
        kind: "set",
        key: operation.key,
        value: operation.value,
      });
      continue;
    }
    return { ok: false, code: "instance_state_delta_operation_kind" };
  }
  return { ok: true, value: operations };
}

export interface AppliedState {
  state: BrowserStateV1;
  canonical: string;
  digest: string;
  byteSize: number;
}

/**
 * Applies a delta to the current state and re-canonicalizes.
 *
 * Rejecting on overflow is deliberate: the caller must leave the last good
 * state in place rather than persist a truncated one, so a user who exceeds
 * the ceiling loses the newest write, never the data already saved.
 */
export async function applyStateDelta(
  current: BrowserStateV1,
  operations: readonly BrowserStateOperation[],
): Promise<ParseResult<AppliedState>> {
  const map = new Map<string, string>();
  for (const entry of current.local_storage) map.set(entry.key, entry.value);

  for (const operation of operations) {
    if (operation.kind === "clear") {
      map.clear();
      continue;
    }
    if (operation.kind === "remove") {
      map.delete(operation.key);
      continue;
    }
    map.set(operation.key, operation.value);
  }

  if (map.size > MAX_STATE_ITEMS) {
    return { ok: false, code: "instance_state_too_many_items" };
  }
  const state: BrowserStateV1 = {
    version: BROWSER_STATE_VERSION,
    local_storage: [...map].map(([key, value]) => ({ key, value })),
  };
  const canonical = encodeBrowserState(state);
  const byteSize = byteLength(canonical);
  if (byteSize > MAX_STATE_BYTES) {
    return { ok: false, code: "instance_state_too_large" };
  }
  return {
    ok: true,
    value: {
      state,
      canonical,
      digest: await digestBrowserState(canonical),
      byteSize,
    },
  };
}

/**
 * Escapes the state document for embedding in an HTML `<script>` element.
 *
 * The bytes are user-controlled App data placed inside a script element whose
 * content is raw text, so the only sequences that can end it early — or be
 * mistaken for a comment by legacy script parsing — start with `<`. Escaping
 * every `<` as `\u003c` removes both without touching the value: `JSON.parse`,
 * which is what the bridge uses, resolves the escape back to `<`.
 */
export function escapeStateForHtml(canonical: string): string {
  return canonical.replace(/</g, "\\u003c");
}
