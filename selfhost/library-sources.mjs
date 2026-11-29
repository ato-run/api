/**
 * The Library's add sources: the ordered ways a person may add an App.
 *
 * The host administrator sets this once for the installation; the PWA reads
 * it from the unauthenticated /v1/selfhost/info and renders the same order it
 * stored. A source is either the built-in import (an app bundle the person
 * already has) or a link to somewhere the app can be obtained. A link's URL is
 * https only: the PWA opens it, so a javascript: or http: target would be a
 * downgrade or a script on the management origin.
 *
 * One module owns the rules: the CLI now and a management endpoint later
 * accept exactly the same values, and the info route serves them unchanged.
 */

/** The most add sources one installation may show, so the Library stays usable. */
export const MAX_LIBRARY_SOURCES = 8;
/** The label a link source shows in the Library. */
const MAX_LABEL_LENGTH = 60;
/** Lower-case, no spaces: the PWA and the info document use it as a key. */
const ID_PATTERN = /^[a-z0-9][a-z0-9_-]{0,39}$/;

/** What a fresh installation offers before the administrator sets anything. */
export const DEFAULT_LIBRARY_SOURCES = Object.freeze([Object.freeze({ kind: "import" })]);

function plainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function onlyKeys(entry, allowed, label) {
  for (const key of Object.keys(entry))
    if (!allowed.includes(key))
      throw new Error(label + " has an unknown field " + JSON.stringify(key));
}

function normalizeLabel(value) {
  if (typeof value !== "string") throw new Error("A link's label must be text");
  const label = value.trim();
  const length = [...label].length;
  if (length < 1 || length > MAX_LABEL_LENGTH)
    throw new Error("A link's label must be 1-" + MAX_LABEL_LENGTH + " characters");
  return label;
}

function normalizeUrl(value) {
  if (typeof value !== "string") throw new Error("A link's URL must be text");
  const text = value.trim();
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error("A link's URL must be an absolute https:// URL");
  }
  if (url.protocol !== "https:")
    throw new Error("A link's URL must use https");
  return text;
}

function normalizeSource(entry, index) {
  const label = "Add source " + (index + 1);
  if (!plainObject(entry)) throw new Error(label + " must be an object");
  if (entry.kind === "import") {
    onlyKeys(entry, ["kind"], label);
    return { kind: "import" };
  }
  if (entry.kind !== "link")
    throw new Error(label + " must be kind import or link");
  onlyKeys(entry, ["kind", "id", "label", "url"], label);
  if (typeof entry.id !== "string" || !ID_PATTERN.test(entry.id))
    throw new Error(
      label +
        " id must be 1-40 characters of a-z, 0-9, _ or -, starting with a-z or 0-9",
    );
  return {
    kind: "link",
    id: entry.id,
    label: normalizeLabel(entry.label),
    url: normalizeUrl(entry.url),
  };
}

/**
 * One ordered list of add sources, validated before anything is stored. Every
 * entry keeps its position; the refusals name the entry that is wrong.
 */
export function validateLibrarySources(value) {
  if (!Array.isArray(value))
    throw new Error("Library add sources must be a JSON array");
  if (!value.length) throw new Error("At least one add source is required");
  if (value.length > MAX_LIBRARY_SOURCES)
    throw new Error("At most " + MAX_LIBRARY_SOURCES + " add sources are allowed");
  const sources = value.map(normalizeSource);
  const ids = new Set();
  for (const source of sources) {
    if (source.kind !== "link") continue;
    if (ids.has(source.id))
      throw new Error("Add source ids must be unique: " + source.id);
    ids.add(source.id);
  }
  return sources;
}

function freshDefaults() {
  return DEFAULT_LIBRARY_SOURCES.map((source) => ({ ...source }));
}

/** The stored list, or the built-in import when the administrator set none. */
export async function readLibrarySources(db) {
  const row = await db
    .prepare("SELECT sources_json FROM selfhost_library_sources WHERE id=1")
    .first();
  if (!row || typeof row.sources_json !== "string") return freshDefaults();
  try {
    return validateLibrarySources(JSON.parse(row.sources_json));
  } catch {
    // Only validated lists are written, so this is a damaged row: the
    // built-in default is the safe answer rather than an unbootable shell.
    return freshDefaults();
  }
}

/** Replace the whole ordered list; every value is validated first. */
export async function setLibrarySources(db, value) {
  const sources = validateLibrarySources(value);
  await db
    .prepare(
      "INSERT INTO selfhost_library_sources(id,sources_json,updated_at) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET sources_json=excluded.sources_json, updated_at=excluded.updated_at",
    )
    .bind(JSON.stringify(sources), Date.now())
    .run();
  return sources;
}

/** Go back to the built-in import; the stored row is gone, not emptied. */
export async function clearLibrarySources(db) {
  await db.prepare("DELETE FROM selfhost_library_sources WHERE id=1").run();
  return freshDefaults();
}

/** The exact JSON shape the PWA reads under info.library. */
export function describeLibrarySources(sources) {
  return { add_sources: sources };
}
