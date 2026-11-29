/**
 * What a person calls their App, and what its icon looks like to them.
 *
 * ## Why the server stores a colour NAME and not a colour
 *
 * The icon is drawn, never fetched — reading an App's own favicon would wake
 * it, so twelve tiles would start twelve Runs just to paint twelve squares.
 * What is drawn is a gradient the client owns. Storing `#da0d5e` here would
 * put half of that gradient in the database and leave the other half in the
 * stylesheet, and the two would drift the first time the palette was tuned.
 *
 * So a personalization stores `"rose"`. The client decides what rose looks
 * like; this module only decides that rose is a colour somebody may pick. An
 * INDEX would have been worse than either: reordering the palette would
 * silently repaint every App that had ever chosen one.
 */

import { and, eq, inArray } from "drizzle-orm";

import { selectInD1Chunks } from "../../db/batch";
import type { Database } from "../../db";
import { computePersonalizations } from "../../db/schema";

/**
 * The colours a person may pick. Names, not values.
 *
 * Kept in step with `AppIcon`'s palette in the PWA; a key this list does not
 * carry is refused rather than stored and silently ignored at render time.
 */
export const ICON_COLORS = [
  "rose",
  "sky",
  "green",
  "amber",
  "violet",
  "teal",
  "orange",
  "magenta",
] as const;

export type IconColor = (typeof ICON_COLORS)[number];

export function isIconColor(value: unknown): value is IconColor {
  return (
    typeof value === "string" &&
    (ICON_COLORS as readonly string[]).includes(value)
  );
}

/** Bytes, so a glyph cannot be used as a kilobyte of storage. */
export const MAX_GLYPH_BYTES = 32;
/**
 * Code points, so an emoji still fits.
 *
 * A family emoji is seven code points joined by zero-width joiners, and
 * refusing it would be refusing a perfectly ordinary icon. Two letters is two.
 * Eight admits every single glyph a person would actually pick and still
 * refuses a word.
 */
export const MAX_GLYPH_CODE_POINTS = 8;

export type PersonalizationInput = {
  /** `null` clears the override; `undefined` leaves it alone. */
  displayName?: string | null;
  iconColor?: string | null;
  iconGlyph?: string | null;
};

export type PersonalizationPatch = {
  displayName?: string | null;
  iconColor?: IconColor | null;
  iconGlyph?: string | null;
  /** The three image fields move together — see `ImagePatch`. */
  image?: ImagePatch;
};

/**
 * An uploaded picture, or its removal.
 *
 * One field for three columns, because a key without a type is unservable and
 * a type without a digest has no cache key. Letting them be set individually
 * would let a half-written icon exist, and the code that reads it would have
 * to decide what a half-written icon means.
 */
export type ImagePatch =
  | { key: string; type: string; digest: string }
  | null;

export type ValidationResult =
  | { ok: true; value: PersonalizationPatch }
  | { ok: false; code: string };

/**
 * Control characters, including the line breaks a single-line label cannot
 * hold. Built from a string so the source of this file stays printable.
 */
const CONTROL = new RegExp("[\\u0000-\\u001F\\u007F]", "u");

export function validatePersonalization(
  input: PersonalizationInput,
): ValidationResult {
  const patch: PersonalizationPatch = {};

  if (input.displayName !== undefined) {
    if (input.displayName === null) {
      patch.displayName = null;
    } else {
      const name = input.displayName.trim();
      // An empty name is a RESET, not an error: clearing the field is how a
      // person asks for the App's own name back, and refusing it would leave
      // them with no way to undo a rename.
      if (name.length === 0) patch.displayName = null;
      else if (name.length > 120) {
        return { ok: false, code: "display_name_too_long" };
      } else if (CONTROL.test(name)) {
        return { ok: false, code: "display_name_invalid" };
      } else patch.displayName = name;
    }
  }

  if (input.iconColor !== undefined) {
    if (input.iconColor === null || input.iconColor === "") {
      patch.iconColor = null;
    } else if (!isIconColor(input.iconColor)) {
      return { ok: false, code: "icon_color_unknown" };
    } else {
      patch.iconColor = input.iconColor;
    }
  }

  if (input.iconGlyph !== undefined) {
    if (input.iconGlyph === null) {
      patch.iconGlyph = null;
    } else {
      const glyph = input.iconGlyph.trim();
      if (glyph.length === 0) patch.iconGlyph = null;
      else if (CONTROL.test(glyph)) {
        return { ok: false, code: "icon_glyph_invalid" };
      } else if (new TextEncoder().encode(glyph).length > MAX_GLYPH_BYTES) {
        return { ok: false, code: "icon_glyph_too_long" };
      } else if ([...glyph].length > MAX_GLYPH_CODE_POINTS) {
        return { ok: false, code: "icon_glyph_too_long" };
      } else {
        patch.iconGlyph = glyph;
      }
    }
  }

  return { ok: true, value: patch };
}

export interface Personalization {
  displayName: string | null;
  iconColor: string | null;
  iconGlyph: string | null;
  /** An uploaded picture. All three or none. */
  iconImageKey: string | null;
  iconImageType: string | null;
  iconImageDigest: string | null;
}

const NONE: Personalization = {
  displayName: null,
  iconColor: null,
  iconGlyph: null,
  iconImageKey: null,
  iconImageType: null,
  iconImageDigest: null,
};

/**
 * Apply a patch, creating the row if this is the first override.
 *
 * A patch that leaves nothing overridden DELETES the row rather than storing
 * three nulls. "No personalization" and "a personalization that overrides
 * nothing" are the same state, and keeping two representations of one state is
 * how they come to disagree.
 */
export async function personalize(
  db: Database,
  input: { userId: string; computeId: string; patch: PersonalizationPatch },
): Promise<Personalization> {
  const current = await readPersonalization(db, input);
  const next: Personalization = {
    displayName:
      input.patch.displayName !== undefined
        ? input.patch.displayName
        : current.displayName,
    iconColor:
      input.patch.iconColor !== undefined
        ? input.patch.iconColor
        : current.iconColor,
    iconGlyph:
      input.patch.iconGlyph !== undefined
        ? input.patch.iconGlyph
        : current.iconGlyph,
    iconImageKey:
      input.patch.image !== undefined
        ? (input.patch.image?.key ?? null)
        : current.iconImageKey,
    iconImageType:
      input.patch.image !== undefined
        ? (input.patch.image?.type ?? null)
        : current.iconImageType,
    iconImageDigest:
      input.patch.image !== undefined
        ? (input.patch.image?.digest ?? null)
        : current.iconImageDigest,
  };

  const empty =
    next.displayName === null &&
    next.iconColor === null &&
    next.iconGlyph === null &&
    next.iconImageKey === null;
  if (empty) {
    await db
      .delete(computePersonalizations)
      .where(
        and(
          eq(computePersonalizations.userId, input.userId),
          eq(computePersonalizations.computeId, input.computeId),
        ),
      );
    return next;
  }

  await db
    .insert(computePersonalizations)
    .values({
      userId: input.userId,
      computeId: input.computeId,
      displayName: next.displayName,
      iconColor: next.iconColor,
      iconGlyph: next.iconGlyph,
      iconImageKey: next.iconImageKey,
      iconImageType: next.iconImageType,
      iconImageDigest: next.iconImageDigest,
    })
    .onConflictDoUpdate({
      target: [
        computePersonalizations.userId,
        computePersonalizations.computeId,
      ],
      set: {
        displayName: next.displayName,
        iconColor: next.iconColor,
        iconGlyph: next.iconGlyph,
        iconImageKey: next.iconImageKey,
        iconImageType: next.iconImageType,
        iconImageDigest: next.iconImageDigest,
        updatedAt: new Date().toISOString(),
      },
    });
  return next;
}

export async function readPersonalization(
  db: Database,
  input: { userId: string; computeId: string },
): Promise<Personalization> {
  const [row] = await db
    .select()
    .from(computePersonalizations)
    .where(
      and(
        eq(computePersonalizations.userId, input.userId),
        eq(computePersonalizations.computeId, input.computeId),
      ),
    )
    .limit(1);
  if (!row) return NONE;
  return {
    displayName: row.displayName,
    iconColor: row.iconColor,
    iconGlyph: row.iconGlyph,
    iconImageKey: row.iconImageKey,
    iconImageType: row.iconImageType,
    iconImageDigest: row.iconImageDigest,
  };
}

/**
 * Every personalization this person has, for the Computes given.
 *
 * One query for a whole home screen: a list of twelve Apps must not become
 * twelve reads, and D1 charges for each one.
 */
export async function readPersonalizations(
  db: Database,
  input: { userId: string; computeIds: readonly string[] },
): Promise<Map<string, Personalization>> {
  const found = new Map<string, Personalization>();
  if (input.computeIds.length === 0) return found;
  const rows = await selectInD1Chunks(
    [...new Set(input.computeIds)],
    (ids) =>
      db
        .select()
        .from(computePersonalizations)
        .where(
          and(
            eq(computePersonalizations.userId, input.userId),
            inArray(computePersonalizations.computeId, ids),
          ),
        ),
    { reservedParams: 1 },
  );
  for (const row of rows) {
    found.set(row.computeId, {
      displayName: row.displayName,
      iconColor: row.iconColor,
      iconGlyph: row.iconGlyph,
      iconImageKey: row.iconImageKey,
      iconImageType: row.iconImageType,
      iconImageDigest: row.iconImageDigest,
    });
  }
  return found;
}
