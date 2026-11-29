/**
 * A picture somebody uploaded for their App's icon.
 *
 * ## Where the bytes live, and why not in the artifact store
 *
 * `ASSETS_BUCKET` — the existing bucket that already holds authoring uploads
 * and store assets. Deliberately NOT `STATIC_ARTIFACTS`, whose whole contract
 * is "the same bytes are the same object for everyone": content-addressed,
 * immutable, shared between accounts. A picture one person chose for their own
 * home screen is not that, and filing it there would blur the single boundary
 * this lane is careful about — artifacts are shared, user data is not.
 *
 * ## The type is sniffed, never believed
 *
 * A `Content-Type` header is written by whoever is uploading. If it decided
 * what a later response claims to serve, anyone could store a file that says
 * `image/png` and is served as something else. So the magic bytes decide, the
 * sniffed type is what gets stored, and that stored type is what the response
 * says — with `nosniff`, so the browser does not get a second opinion either.
 *
 * SVG is refused. It is an image everywhere else in this product, and here it
 * would be an image served from an origin that holds a session cookie, able to
 * carry script. The cost of that refusal is a format nobody has asked for; the
 * cost of allowing it is a stored XSS.
 *
 * ## The rules live here, not in the HTTP route
 *
 * Accepting the bytes and storing them is one service call so that every
 * entrance — the PWA's PUT, and the host administrator's CLI — accepts exactly
 * the same pictures and files them the same way. Only the route decides who
 * may ask; this module decides what a picture is and where it goes.
 */

import type { Database } from "../../db";
import { inspectNormalizedIcon, NormalizedIconError } from "../normalized_icon";
import { personalize, readPersonalization } from "./personalization";

/** Small. An icon renders at 72px, and 512 KB of it is somebody's mistake. */
export const MAX_ICON_BYTES = 256 * 1024;

export type IconImageType = "image/png" | "image/jpeg" | "image/webp" | "image/gif";

interface Signature {
  type: IconImageType;
  match: (bytes: Uint8Array) => boolean;
}

function startsWith(bytes: Uint8Array, prefix: readonly number[]): boolean {
  if (bytes.length < prefix.length) return false;
  return prefix.every((byte, index) => bytes[index] === byte);
}

const SIGNATURES: readonly Signature[] = [
  {
    type: "image/png",
    match: (bytes) =>
      startsWith(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  },
  { type: "image/jpeg", match: (bytes) => startsWith(bytes, [0xff, 0xd8, 0xff]) },
  {
    type: "image/gif",
    match: (bytes) =>
      startsWith(bytes, [0x47, 0x49, 0x46, 0x38]) &&
      (bytes[4] === 0x37 || bytes[4] === 0x39) &&
      bytes[5] === 0x61,
  },
  {
    // RIFF....WEBP — the size field sits between the two, so both ends are
    // checked rather than the first four bytes alone, which every RIFF
    // container shares.
    type: "image/webp",
    match: (bytes) =>
      startsWith(bytes, [0x52, 0x49, 0x46, 0x46]) &&
      bytes.length >= 12 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50,
  },
];

export function sniffIconType(bytes: Uint8Array): IconImageType | null {
  return SIGNATURES.find((signature) => signature.match(bytes))?.type ?? null;
}

export function isIconImageType(value: unknown): value is IconImageType {
  return (
    typeof value === "string" &&
    SIGNATURES.some((signature) => signature.type === value)
  );
}

/**
 * Where one person's icon for one App lives.
 *
 * Both ids are in the path, and the digest is the filename. Two people who
 * upload the same picture for the same App get two objects — a shared object
 * would mean deleting one person's icon deleted the other's, and saving a few
 * kilobytes is not worth an App silently losing its picture.
 */
export function iconObjectKey(input: {
  computeId: string;
  userId: string;
  digest: string;
}): string {
  return `personal-apps/icons/${input.computeId}/${input.userId}/${input.digest}`;
}

export type IconUploadError =
  | "icon_too_large"
  | "icon_empty"
  | "icon_type_unsupported";

export type IconUploadResult =
  | { ok: true; value: { bytes: Uint8Array; type: IconImageType; digest: string } }
  | { ok: false; code: IconUploadError };

/** Check the bytes, and say what they actually are. */
export async function acceptIconBytes(
  bytes: Uint8Array,
): Promise<IconUploadResult> {
  if (bytes.length === 0) return { ok: false, code: "icon_empty" };
  if (bytes.length > MAX_ICON_BYTES) return { ok: false, code: "icon_too_large" };
  const type = sniffIconType(bytes);
  if (!type) return { ok: false, code: "icon_type_unsupported" };

  const hash = await crypto.subtle.digest(
    "SHA-256",
    bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer,
  );
  const digest = Array.from(new Uint8Array(hash), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return { ok: true, value: { bytes, type, digest } };
}

/**
 * How the browser is told to hold on to an icon.
 *
 * Immutable and long, because the URL carries the digest: replacing an icon
 * changes the URL, so a cached copy can never be the wrong picture. `private`
 * because a shared cache must not hold one person's file, even though the
 * bytes themselves cannot change.
 */
export const ICON_CACHE_CONTROL = "private, max-age=31536000, immutable";

/**
 * Why an uploaded picture was refused, and what the entrance should answer.
 *
 * The status lives here because the two byte lanes disagree on nothing else:
 * an oversized picture is 413 in both, everything else is 400. The optional
 * message is the normalized lane's explanation; the GIF lane has never sent
 * one, so it stays absent and the response keeps its historical shape.
 */
export type PersonalAppIconRefusal = {
  code: string;
  message?: string;
  status: 400 | 413;
};

export type StorePersonalAppIconResult =
  | { ok: true; iconImagePath: string }
  | ({ ok: false } & PersonalAppIconRefusal);

/**
 * Accept one picture for one person's App and make it the stored icon.
 *
 * Validation, the bucket write and the personalization row move together: a
 * row is only written after the object is, so nothing points at bytes that
 * were never stored. Returns the path the client turns into a URL.
 */
export async function storePersonalAppIcon(input: {
  db: Database;
  bucket: R2Bucket;
  userId: string;
  computeId: string;
  bytes: Uint8Array;
  /** The request's Content-Type, if it had one. Only ever cross-checked. */
  contentType?: string;
}): Promise<StorePersonalAppIconResult> {
  // Animated GIFs are the legacy exception: they predate NormalizedIconV1
  // and cannot be re-encoded without losing animation, so they keep the
  // original sniff+size rule. Everything else must be a normalized icon —
  // a tall JPEG under 256 KiB is refused here, not just in the UI.
  let stored: { type: IconImageType; digest: string };
  if (sniffIconType(input.bytes) === "image/gif") {
    const accepted = await acceptIconBytes(input.bytes);
    if (!accepted.ok) {
      return {
        ok: false,
        code: accepted.code,
        status: accepted.code === "icon_too_large" ? 413 : 400,
      };
    }
    stored = { type: accepted.value.type, digest: accepted.value.digest };
  } else {
    try {
      const icon = await inspectNormalizedIcon(
        input.bytes.buffer.slice(
          input.bytes.byteOffset,
          input.bytes.byteOffset + input.bytes.byteLength,
        ) as ArrayBuffer,
        input.contentType ?? "",
      );
      stored = { type: icon.mediaType, digest: icon.digest };
    } catch (error) {
      if (error instanceof NormalizedIconError) {
        return {
          ok: false,
          code: error.code,
          message: error.message,
          status: error.code === "icon_too_large" ? 413 : 400,
        };
      }
      throw error;
    }
  }

  const key = iconObjectKey({
    computeId: input.computeId,
    userId: input.userId,
    digest: stored.digest,
  });
  await input.bucket.put(key, input.bytes, {
    // The SNIFFED type, never the request's. What is stored is what will be
    // served, and a header must not get to decide that.
    httpMetadata: { contentType: stored.type },
  });
  await personalize(input.db, {
    userId: input.userId,
    computeId: input.computeId,
    patch: {
      image: {
        key,
        type: stored.type,
        digest: stored.digest,
      },
    },
  });
  return {
    ok: true,
    iconImagePath: `/v1/computes/${input.computeId}/icon?v=${stored.digest}`,
  };
}

/**
 * Take the stored picture away. The row goes first, the object second.
 *
 * A dangling object costs a few kilobytes; a row pointing at bytes that are
 * gone is an icon that fails to load with no way for the person to fix it.
 * Clearing an App that has no picture is not an error.
 */
export async function clearPersonalAppIcon(input: {
  db: Database;
  bucket: R2Bucket;
  userId: string;
  computeId: string;
}): Promise<void> {
  const current = await readPersonalization(input.db, {
    userId: input.userId,
    computeId: input.computeId,
  });
  await personalize(input.db, {
    userId: input.userId,
    computeId: input.computeId,
    patch: { image: null },
  });
  if (current.iconImageKey) {
    await input.bucket.delete(current.iconImageKey).catch(() => {});
  }
}

