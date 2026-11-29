// The operating organization's branding: the name, tab title, accent colour,
// logo and favicon the self-hosted shell and sign-in screen show, plus the
// small "Powered by Ato". The host administrator sets it; the PWA reads it at
// runtime from the unauthenticated /v1/selfhost/branding route, before
// sign-in. Images are stored here, in the installation's SQLite, and served
// from it: never an external service, never arbitrary markup or SVG, which
// would run on the management origin.
//
// One module owns the rules so the CLI now and a management endpoint later
// accept exactly the same values.
import { createHash } from "node:crypto";

/** The largest image the host administrator may store, in bytes. */
export const MAX_IMAGE_BYTES = 524288;

/** Fields a host administrator can set and clear, in the CLI's order. */
export const BRANDING_FIELDS = [
  "display_name",
  "page_title",
  "accent_color",
  "logo",
  "favicon",
];

const TEXT_LIMIT = 80;
const CONTROL_CHARACTER = /\p{Cc}/u;

function brandingText(value, label) {
  if (typeof value !== "string") throw new Error(label + " must be text");
  const text = value.trim();
  const length = [...text].length;
  if (length < 1 || length > TEXT_LIMIT)
    throw new Error(label + " must be 1–" + TEXT_LIMIT + " characters");
  if (CONTROL_CHARACTER.test(text))
    throw new Error(label + " must not contain control characters");
  return text;
}

export function validateDisplayName(value) {
  return brandingText(value, "Display name");
}

export function validatePageTitle(value) {
  return brandingText(value, "Page title");
}

export function validateAccentColor(value) {
  if (typeof value !== "string" || !/^#[0-9a-fA-F]{6}$/.test(value))
    throw new Error("Accent colour must be #rrggbb");
  return value.toLowerCase();
}

// Magic bytes only: a declared file name or media type is not evidence.
const SIGNATURES = {
  png: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a],
  jpeg: [0xff, 0xd8, 0xff],
  ico: [0x00, 0x00, 0x01, 0x00],
};

const IMAGE_RULES = {
  logo: {
    label: "Logo",
    accepted: "a PNG, JPEG or WebP image",
    formats: [
      ["image/png", (bytes) => startsWith(bytes, SIGNATURES.png)],
      ["image/jpeg", (bytes) => startsWith(bytes, SIGNATURES.jpeg)],
      ["image/webp", (bytes) => isWebp(bytes)],
    ],
  },
  favicon: {
    label: "Favicon",
    accepted: "a PNG or ICO image",
    formats: [
      ["image/png", (bytes) => startsWith(bytes, SIGNATURES.png)],
      ["image/x-icon", (bytes) => startsWith(bytes, SIGNATURES.ico)],
    ],
  },
};

function startsWith(bytes, signature) {
  if (bytes.length < signature.length) return false;
  for (let index = 0; index < signature.length; index++)
    if (bytes[index] !== signature[index]) return false;
  return true;
}

// RIFF????WEBP: four bytes of size may follow the RIFF tag.
function isWebp(bytes) {
  return (
    bytes.length >= 12 &&
    startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) &&
    startsWith(bytes.subarray(8), [0x57, 0x45, 0x42, 0x50])
  );
}

/**
 * The media type an image's magic bytes identify, or a clear refusal that
 * names the types this field accepts. SVG, GIF, text and empty input are all
 * refused: the first would be script served from the management origin, and
 * the rest are not the formats the shell renders.
 */
export function detectImageType(kind, bytes) {
  const rule = IMAGE_RULES[kind];
  if (!rule) throw new Error("Unknown image field " + kind);
  if (!(bytes instanceof Uint8Array))
    throw new Error(rule.label + " must be image bytes");
  if (bytes.length > MAX_IMAGE_BYTES)
    throw new Error(
      rule.label + " must be at most " + MAX_IMAGE_BYTES + " bytes",
    );
  for (const [type, matches] of rule.formats) if (matches(bytes)) return type;
  throw new Error(rule.label + " must be " + rule.accepted);
}

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

const STORED_FIELDS = [
  "display_name",
  "page_title",
  "accent_color",
  "logo",
  "logo_type",
  "logo_sha256",
  "favicon",
  "favicon_type",
  "favicon_sha256",
];

const ROW_SQL =
  "SELECT " +
  STORED_FIELDS.join(",") +
  ", updated_at FROM selfhost_branding WHERE id=1";

/** The stored row, or null when the host administrator has set nothing. */
export async function readBranding(db) {
  return (await db.prepare(ROW_SQL).first()) ?? null;
}

/** Where the shell loads an image from: versioned, so it can be cached forever. */
function imageUrl(row, kind) {
  const hash = row?.[kind + "_sha256"];
  return typeof hash === "string" && hash.length >= 16
    ? "/v1/selfhost/branding/" + kind + "?v=" + hash.slice(0, 16)
    : null;
}

/** The exact JSON the PWA reads before sign-in. */
export function publicBranding(row) {
  return {
    display_name: row?.display_name ?? null,
    page_title: row?.page_title ?? null,
    accent_color: row?.accent_color ?? null,
    logo_url: imageUrl(row, "logo"),
    favicon_url: imageUrl(row, "favicon"),
  };
}

/** What the host CLI prints: no image bytes, just what is stored. */
export function describeBranding(row) {
  const image = (kind) => {
    const bytes = row?.[kind];
    if (!bytes) return null;
    return {
      type: row[kind + "_type"] ?? null,
      bytes: bytes.byteLength,
      sha256_prefix: (row[kind + "_sha256"] ?? "").slice(0, 16),
    };
  };
  return {
    display_name: row?.display_name ?? null,
    page_title: row?.page_title ?? null,
    accent_color: row?.accent_color ?? null,
    logo: image("logo"),
    favicon: image("favicon"),
    updated_at: row ? new Date(row.updated_at).toISOString() : null,
  };
}

function blank(row) {
  const stored = {};
  for (const field of STORED_FIELDS) stored[field] = row?.[field] ?? null;
  return stored;
}

async function writeBranding(db, row) {
  const now = Date.now();
  await db
    .prepare(
      "INSERT INTO selfhost_branding (id," +
        STORED_FIELDS.join(",") +
        ",updated_at) VALUES (1," +
        STORED_FIELDS.map(() => "?").join(",") +
        ",?) ON CONFLICT(id) DO UPDATE SET " +
        STORED_FIELDS.map((field) => field + "=excluded." + field).join(",") +
        ", updated_at=excluded.updated_at",
    )
    .bind(...STORED_FIELDS.map((field) => row[field] ?? null), now)
    .run();
  return await readBranding(db);
}

/**
 * Change only the given fields; everything else stays as it is. Every value is
 * validated before anything is written, so a refused value changes nothing.
 */
export async function setBranding(db, changes) {
  for (const field of Object.keys(changes))
    if (!BRANDING_FIELDS.includes(field))
      throw new Error("Unknown branding field " + field);
  if (!Object.keys(changes).length) return await readBranding(db);
  const row = blank(await readBranding(db));
  if (changes.display_name !== undefined)
    row.display_name = validateDisplayName(changes.display_name);
  if (changes.page_title !== undefined)
    row.page_title = validatePageTitle(changes.page_title);
  if (changes.accent_color !== undefined)
    row.accent_color = validateAccentColor(changes.accent_color);
  for (const kind of ["logo", "favicon"]) {
    if (changes[kind] === undefined) continue;
    const bytes = changes[kind];
    row[kind + "_type"] = detectImageType(kind, bytes);
    row[kind] = bytes;
    row[kind + "_sha256"] = digest(bytes);
  }
  return await writeBranding(db, row);
}

/** Clear the named fields; with no fields, remove the stored branding. */
export async function clearBranding(db, fields = BRANDING_FIELDS) {
  for (const field of fields)
    if (!BRANDING_FIELDS.includes(field))
      throw new Error("Unknown branding field " + field);
  const current = await readBranding(db);
  if (!current) return null;
  const row = blank(current);
  for (const field of fields) {
    if (field === "logo" || field === "favicon") {
      row[field] = null;
      row[field + "_type"] = null;
      row[field + "_sha256"] = null;
    } else {
      row[field] = null;
    }
  }
  if (BRANDING_FIELDS.every((field) => row[field] === null)) {
    await db.prepare("DELETE FROM selfhost_branding WHERE id=1").run();
    return null;
  }
  return await writeBranding(db, row);
}
