/**
 * "What have I actually made with this app?"
 *
 * ## What this is NOT
 *
 * The obvious implementation is to list localStorage keys and their values.
 * That is a viewer for our storage backend, not an answer to the question —
 * and it is the same mistake as calling this screen "State". `gameState` and
 * `bestScore` are the App's internal variable names; a person did not choose
 * them and does not think in them.
 *
 * So the shape here is deliberately ABOUT THE DATA and not about where it
 * lives. Which storage backend produced it is metadata, reported once, beside
 * the items rather than as their structure. A filesystem-backed App, or
 * anything after it, produces the same `DataItem[]` — the screen that renders
 * this does not learn a second layout when a second backend arrives.
 *
 * ## How much meaning can honestly be extracted
 *
 * Without App-specific knowledge, exactly this much:
 *
 *   - a key can be turned back into words (`bestScore` → "Best score");
 *   - a value's SHAPE can be named (a list of 12, a record of 5 fields, a
 *     number, a piece of text);
 *   - a record's obviously-labelled fields can be surfaced (`score`, `name`,
 *     `title`, `count`, `updated`), because when an App bothers to name a
 *     field `score` it means score.
 *
 * That is where it stops. Guessing "you played 3 games and your best was 2048"
 * would require knowing what 2048 is, and an app-agnostic summariser that
 * pretended to would be confidently wrong on the first App that shaped its
 * data differently. Better a true "a saved record, score 2048" than a
 * plausible fiction.
 */

import { parseBrowserState } from "./browser_state";

/**
 * Where the data physically lives. METADATA — the UI reports it, and never
 * organises itself around it.
 */
export type DataStorageKind =
  | "browser_local_storage"
  | "instance_shared_storage"
  | "process_filesystem"
  | "none";

export type DataShape =
  | "text"
  | "number"
  | "boolean"
  | "list"
  | "record"
  | "empty";

export interface DataItem {
  /** The backend's own key or path. Stable, and never rendered raw. */
  id: string;
  /**
   * Which lane this item came out of. Two lanes may legitimately hold the same
   * key, so a renderer keys on `lane` + `id`, never `id` alone.
   */
  lane: DataStorageKind;
  /** The same thing, in words. */
  label: string;
  shape: DataShape;
  /** One line a person can read without expanding anything. */
  summary: string;
  /** The value itself, truncated. For the person who wants to look. */
  detail: string;
  detail_truncated: boolean;
  bytes: number;
}

/**
 * One internal persistence lane's own numbers.
 *
 * Each lane keeps its OWN revision line, and those lines are unrelated: a
 * localStorage save does not advance `window.storage`'s fence and vice versa.
 * There is deliberately no aggregate revision — `max(local, shared)` would be
 * a number that never described any actual save, and a client comparing it
 * across reads would see it move for a lane it was not asking about.
 */
export interface DataLane {
  kind: DataStorageKind;
  /** The protocol identifier, for support and for us. Not shown as a label. */
  protocol: string;
  revision: number;
  updated_at: string | null;
  item_count: number;
  total_bytes: number;
  /** Why this lane shows nothing. NOT the same thing as holding nothing. */
  unavailable_reason?: string;
}

export interface DataPreview {
  /**
   * The BrowserState lane, kept at the old name and position for wire
   * compatibility. It is not "the" storage any more — read `lanes`.
   */
  storage: {
    kind: DataStorageKind;
    /** The protocol identifier, for support and for us. Not shown as a label. */
    protocol: string;
  };
  /**
   * LEGACY: the BrowserState revision, and only that one.
   *
   * Left alone rather than turned into an aggregate, because existing clients
   * compare it against a BrowserState write they just made. Per-lane revisions
   * live in `lanes`.
   */
  revision: number;
  /** The most recent save across every lane. */
  updated_at: string | null;
  /** Across every lane. */
  item_count: number;
  /** Across every lane, counting the values themselves. */
  total_bytes: number;
  items: DataItem[];
  items_truncated: boolean;
  /**
   * Set when at least one lane could not be read. Present so the UI can say
   * WHY it is showing nothing, instead of implying emptiness — and it must
   * never be treated as "empty", because the difference between "you saved
   * nothing" and "we could not read what you saved" is the whole question
   * somebody is asking before they delete an App.
   */
  unavailable_reason?: string;
  /** Every internal persistence lane, reported separately. */
  lanes: DataLane[];
}

/** A single value can be megabytes; a preview is not a download. */
export const DETAIL_CHARS = 320;
/** A thousand keys must not become a thousand rows. */
export const MAX_ITEMS = 40;

const encoder = new TextEncoder();

/**
 * `bestScore` → "Best score". `game_state` → "Game state".
 * `ato:board-v2` → "Board v2".
 *
 * Namespacing prefixes are dropped: an App that writes `myapp:settings` is
 * saying "settings", and the prefix is bookkeeping to avoid collisions with
 * other scripts on the same origin.
 *
 * A trailing VERSION is not the name, though. `quick-notes:v1` labelled "V1"
 * throws away the only part a person would recognise — observed on staging —
 * so a segment that is nothing but a version is skipped over rather than
 * treated as the thing being named.
 */
/** `v1`, `V2`, `v1.4` — a version, not a name. */
const VERSION_SEGMENT = /^v?\d+(\.\d+)*$/i;

/**
 * The last segment that actually names something.
 *
 * Walks back from the end past version segments, and gives up rather than
 * returning nothing: a key that is ENTIRELY versions is better shown whole
 * than reduced to an empty label.
 */
function withoutNamespacePrefix(key: string): string {
  if (!key.includes(":")) return key;
  const segments = key.split(":").filter((segment) => segment.length > 0);
  for (let index = segments.length - 1; index >= 0; index -= 1) {
    if (!VERSION_SEGMENT.test(segments[index])) {
      // Everything from here to the end, so `notes:v1` reads "Notes v1" and
      // the version is kept as the qualifier it is.
      return segments.slice(index).join(" ");
    }
  }
  return key;
}

export function humanLabel(key: string): string {
  const withoutNamespace = withoutNamespacePrefix(key);
  const words = withoutNamespace
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    // A dot BETWEEN digits is part of a number — `v2.1` is one version, not
    // two words — so only dots that separate words become spaces.
    .replace(/(?<!\d)\.(?!\d)|[_\-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!words) return key;
  // Sentence case, like every other label in the product. Splitting `bestScore`
  // leaves "best Score", and keeping that capital would smuggle the App's
  // camelCase back into a line meant to read as language.
  const sentence = words.toLowerCase();
  return sentence.charAt(0).toUpperCase() + sentence.slice(1);
}

/** Fields that mean what they say, when an App bothers to name one. */
const TELLING_FIELDS = [
  "name",
  "title",
  "label",
  "score",
  "bestScore",
  "best",
  "count",
  "total",
  "status",
  "state",
  "version",
] as const;

function tellingField(record: Record<string, unknown>): string | null {
  for (const field of TELLING_FIELDS) {
    const value = record[field];
    if (typeof value === "number" || typeof value === "boolean") {
      return `${humanLabel(field).toLowerCase()} ${String(value)}`;
    }
    if (typeof value === "string" && value.length > 0 && value.length <= 40) {
      return `${humanLabel(field).toLowerCase()} ${value}`;
    }
  }
  return null;
}

function plural(count: number, one: string, many: string): string {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * Name what a stored value IS, without claiming to know what it means.
 */
export function describeValue(raw: string): {
  shape: DataShape;
  summary: string;
} {
  const trimmed = raw.trim();
  if (trimmed === "") return { shape: "empty", summary: "Empty" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    // Not JSON: it is text, and short text is its own best summary.
    return {
      shape: "text",
      summary:
        trimmed.length <= 60
          ? trimmed
          : `Text, ${plural(trimmed.length, "character", "characters")}`,
    };
  }

  if (parsed === null) return { shape: "empty", summary: "Empty" };
  if (typeof parsed === "number") {
    return { shape: "number", summary: String(parsed) };
  }
  if (typeof parsed === "boolean") {
    return { shape: "boolean", summary: parsed ? "Yes" : "No" };
  }
  if (typeof parsed === "string") {
    return {
      shape: "text",
      summary:
        parsed.length <= 60
          ? parsed
          : `Text, ${plural(parsed.length, "character", "characters")}`,
    };
  }
  if (Array.isArray(parsed)) {
    return { shape: "list", summary: plural(parsed.length, "item", "items") };
  }

  const record = parsed as Record<string, unknown>;
  const fields = Object.keys(record);
  const telling = tellingField(record);
  if (telling) {
    return { shape: "record", summary: `A saved record — ${telling}` };
  }
  return {
    shape: "record",
    summary: `A saved record, ${plural(fields.length, "field", "fields")}`,
  };
}

function itemFrom(key: string, value: string, lane: DataStorageKind): DataItem {
  const described = describeValue(value);
  const truncated = value.length > DETAIL_CHARS;
  return {
    id: key,
    lane,
    label: humanLabel(key),
    shape: described.shape,
    summary: described.summary,
    detail: truncated ? value.slice(0, DETAIL_CHARS) : value,
    detail_truncated: truncated,
    bytes: encoder.encode(value).length,
  };
}

/**
 * Turn one browser-materialized state into items.
 *
 * Exported separately from the row read so a second backend can be added as a
 * sibling function returning the same `DataItem[]`, with nothing above it
 * changing.
 */
export function itemsFromBrowserState(stateJson: string): DataItem[] {
  const parsed = parseBrowserState(stateJson);
  if (!parsed.ok) throw new Error(parsed.code);
  return parsed.value.local_storage.map((entry) =>
    itemFrom(entry.key, entry.value ?? "", "browser_local_storage"),
  );
}

/**
 * `window.storage` rows, which are the Claude-Artifact compatibility lane.
 *
 * A row whose `value` is SQL NULL is a tombstone: the key is gone, and only
 * its revision line survives so a later compare-and-set still fences. A
 * tombstone is not a saved item and must not be counted as one.
 *
 * A row whose value is the empty string, `{}`, `[]` or `null` IS a saved item.
 * Somebody stored that; "you have saved nothing" would be false.
 */
export function itemsFromSharedStorage(
  rows: { storageKey: string; value: string | null }[],
): DataItem[] {
  return rows
    .filter((row) => row.value !== null)
    .map((row) => itemFrom(row.storageKey, row.value as string, "instance_shared_storage"));
}

/** What the UI means by size: the bytes somebody stored, not our envelope. */
export function laneBytes(items: DataItem[]): number {
  return items.reduce((total, item) => total + item.bytes, 0);
}

/** An App that has saved nothing, or a backend with nothing to show yet. */
export function emptyPreview(
  storage: DataPreview["storage"],
  unavailableReason?: string,
): DataPreview {
  return {
    storage,
    revision: 0,
    updated_at: null,
    item_count: 0,
    total_bytes: 0,
    items: [],
    items_truncated: false,
    ...(unavailableReason ? { unavailable_reason: unavailableReason } : {}),
    lanes: [
      {
        kind: storage.kind,
        protocol: storage.protocol,
        revision: 0,
        updated_at: null,
        item_count: 0,
        total_bytes: 0,
        ...(unavailableReason
          ? { unavailable_reason: unavailableReason }
          : {}),
      },
    ],
  };
}

/**
 * Assemble one preview out of every internal lane.
 *
 * "Internal app data" is what somebody sees on one panel, so it has to be one
 * number. Reading a single lane and calling the result the App's data is how
 * an App with a full `window.storage` reported "Nothing saved yet" next to a
 * size and a last-saved time — in the same panel somebody reads before
 * permanently deleting it.
 */
export function previewFromLanes(input: {
  /** The lane whose numbers stay in the legacy top-level fields. */
  legacy: DataPreview["storage"];
  legacyRevision: number;
  lanes: { lane: DataLane; items: DataItem[] }[];
}): DataPreview {
  const readable = input.lanes.filter((entry) => !entry.lane.unavailable_reason);
  const items = readable.flatMap((entry) => entry.items);
  const listed = items.slice(0, MAX_ITEMS);
  const updatedAt = input.lanes
    .map((entry) => entry.lane.updated_at)
    .filter((value): value is string => value !== null)
    .sort()
    .at(-1);
  const unreadable = input.lanes.filter((entry) => entry.lane.unavailable_reason);
  return {
    storage: input.legacy,
    revision: input.legacyRevision,
    updated_at: updatedAt ?? null,
    item_count: items.length,
    total_bytes: input.lanes.reduce(
      (total, entry) => total + entry.lane.total_bytes,
      0,
    ),
    items: listed,
    items_truncated: items.length > listed.length,
    ...(unreadable.length
      ? {
          unavailable_reason: unreadable
            .map((entry) => entry.lane.unavailable_reason)
            .join(" "),
        }
      : {}),
    lanes: input.lanes.map((entry) => entry.lane),
  };
}

/**
 * Assemble the preview.
 *
 * The counts describe the WHOLE state; `items` is the truncated view of it. A
 * preview that under-reported size would tell somebody their data is smaller
 * than it is, which is the one thing this screen must not do.
 */
export function previewFrom(input: {
  storage: DataPreview["storage"];
  revision: number;
  updatedAt: string | null;
  totalBytes: number;
  items: DataItem[];
}): DataPreview {
  const listed = input.items.slice(0, MAX_ITEMS);
  return {
    storage: input.storage,
    revision: input.revision,
    updated_at: input.updatedAt,
    item_count: input.items.length,
    total_bytes: input.totalBytes,
    items: listed,
    items_truncated: input.items.length > listed.length,
    lanes: [
      {
        kind: input.storage.kind,
        protocol: input.storage.protocol,
        revision: input.revision,
        updated_at: input.updatedAt,
        item_count: input.items.length,
        total_bytes: input.totalBytes,
      },
    ],
  };
}
