/**
 * NormalizedIconV1 — the canonical output contract for Capsule/App icons.
 *
 * Personal/source icon uploads enforce this normalized output contract.
 * Studio/authoring presentation images also accept validated PNG/JPEG/WebP/
 * static SVG at the public readiness boundary (see public_icon.ts).
 * Client normalization is convenience; the server inspects actual bytes.
 *
 * An attacker who produces the same `512×512 WebP ≤256 KiB` with their own
 * tooling is accepted without issue: the invariant being protected is "what
 * is stored is canonical", not "which UI produced it". A direct curl of a
 * tall JPEG is refused with `icon_not_normalized`.
 *
 * Contract (v1):
 * - square (`width === height`)
 * - `512×512`, with an explicit `384×384` fallback the client encoder may
 *   emit when 256 KiB cannot be met at full size
 * - `image/webp` first choice. `image/png` remains the last fallback, and
 *   `image/jpeg` is accepted for browsers that cannot encode WebP from a
 *   canvas (Safari on iOS answers a WebP request with a PNG, and a
 *   photo-sized PNG rarely fits 256 KiB). SVG/GIF are never normalized
 *   icons; animated GIF keeps its legacy pass-through lane.
 * - `1 byte ..= 256 KiB`
 * - format and dimensions are re-inspected from the actual bytes, never from
 *   the declared `Content-Type` alone
 */

import { binaryDimensions } from "./submission_wizard/authoring_image";

/** Client target and server ceiling are the same number on purpose: every
 *  icon fits the Personal App lane, so one pipeline serves all three. */
export const NORMALIZED_ICON_MAX_BYTES = 256 * 1024;

/** The only square dimensions a normalized icon may have. 384 exists because
 *  the client encoder steps down to it when 512 cannot meet the byte budget
 *  at acceptable quality — it is a documented output, not a loophole. */
export const NORMALIZED_ICON_DIMENSIONS = [512, 384] as const;

export const NORMALIZED_ICON_MEDIA_TYPES = [
  "image/webp",
  "image/png",
  "image/jpeg",
] as const;

export type NormalizedIconMediaType =
  (typeof NORMALIZED_ICON_MEDIA_TYPES)[number];

export type NormalizedIcon = {
  mediaType: NormalizedIconMediaType;
  extension: "webp" | "png" | "jpg";
  width: number;
  height: number;
  /** Lowercase hex SHA-256 of the exact bytes (Personal-lane convention:
   *  no `sha256:` prefix). */
  digest: string;
};

export type NormalizedIconErrorCode =
  | "icon_not_normalized"
  | "icon_too_large"
  | "icon_empty";

export class NormalizedIconError extends Error {
  constructor(
    public code: NormalizedIconErrorCode,
    message: string,
  ) {
    super(message);
  }
}

function isNormalizedIconMediaType(
  value: string,
): value is NormalizedIconMediaType {
  return (NORMALIZED_ICON_MEDIA_TYPES as readonly string[]).includes(value);
}

/**
 * Validate already-inspected image metadata against NormalizedIconV1. Used at
 * lanes where `inspectAuthoringImage` (or equivalent) has already run, so the
 * bytes are not re-parsed here — only the V1 shape rules are applied.
 */
export function assertNormalizedIconInspected(
  image: { mediaType: string; width: number; height: number },
  byteSize: number,
): void {
  if (byteSize < 1) {
    throw new NormalizedIconError("icon_empty", "Icon is empty.");
  }
  if (byteSize > NORMALIZED_ICON_MAX_BYTES) {
    throw new NormalizedIconError(
      "icon_too_large",
      "Icon must be 256 KiB or smaller.",
    );
  }
  if (!isNormalizedIconMediaType(image.mediaType)) {
    throw new NormalizedIconError(
      "icon_not_normalized",
      "Icon must be WebP, PNG, or JPEG.",
    );
  }
  if (image.width !== image.height) {
    throw new NormalizedIconError(
      "icon_not_normalized",
      `Icon must be square (got ${image.width}×${image.height}).`,
    );
  }
  if (
    image.width !== NORMALIZED_ICON_DIMENSIONS[0] &&
    image.width !== NORMALIZED_ICON_DIMENSIONS[1]
  ) {
    throw new NormalizedIconError(
      "icon_not_normalized",
      "Icon must be 512×512 (384×384 fallback).",
    );
  }
}

/** Receipt/row-level check for the published-listing PATCH lane, where only
 *  stored metadata (not bytes) is at hand. The bytes stay tied to the row by
 *  the existing digest+size object check; this adds the V1 shape on top. */
export function isNormalizedIconReceipt(receipt: {
  mediaType: string;
  width: number;
  height: number;
  byteSize: number;
}): boolean {
  try {
    assertNormalizedIconInspected(receipt, receipt.byteSize);
    return true;
  } catch {
    return false;
  }
}

/**
 * Full bytes-level inspection for lanes without a prior
 * `inspectAuthoringImage` (currently the Personal App icon PUT). Sniffs the
 * format and dimensions from the actual bytes. `declaredMediaType` (the
 * request's `Content-Type`) is only cross-checked when it claims a specific
 * image type — an absent header or `application/octet-stream` ("no claim")
 * does not fail, matching the lane's "sniffed, never believed" history.
 */
export async function inspectNormalizedIcon(
  body: ArrayBuffer,
  declaredMediaType = "",
): Promise<NormalizedIcon> {
  if (body.byteLength === 0) {
    throw new NormalizedIconError("icon_empty", "Icon is empty.");
  }
  if (body.byteLength > NORMALIZED_ICON_MAX_BYTES) {
    throw new NormalizedIconError(
      "icon_too_large",
      "Icon must be 256 KiB or smaller.",
    );
  }
  const declared = declaredMediaType.split(";")[0].trim().toLowerCase();
  const binary = binaryDimensions(new Uint8Array(body));
  if (binary === null || !isNormalizedIconMediaType(binary.mediaType)) {
    throw new NormalizedIconError(
      "icon_not_normalized",
      "Icon must be WebP, PNG, or JPEG.",
    );
  }
  if (
    declared !== "" &&
    declared !== "application/octet-stream" &&
    declared.startsWith("image/") &&
    declared !== binary.mediaType
  ) {
    throw new NormalizedIconError(
      "icon_not_normalized",
      "Content-Type does not match the image magic bytes.",
    );
  }
  assertNormalizedIconInspected(
    { mediaType: binary.mediaType, width: binary.width, height: binary.height },
    body.byteLength,
  );
  const digest = await crypto.subtle.digest("SHA-256", body);
  const hex = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return {
    mediaType: binary.mediaType,
    // `binaryDimensions` already pairs each sniffed media type with its
    // extension ("png" | "jpg" | "webp").
    extension: binary.extension,
    width: binary.width,
    height: binary.height,
    digest: hex,
  };
}
