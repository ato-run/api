import { inspectSvgMarkup } from "./static_svg";
import { envFlagOn } from "../env_flags";

export const MAX_AUTHORING_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_DIMENSION = 16_384;

/**
 * Whether `image/svg+xml` metadata assets are accepted in this environment.
 * Fail-closed and stage-gated: the passive-SVG inspection and, crucially, the
 * DELIVERY of user-uploaded SVG are only enabled once the serving origin is
 * separated from the authenticated `*.ato.run` parent domain. In production
 * SVG stays OFF unless `SVG_METADATA_IMAGE_ENABLED` is truthy (deliberate,
 * reversible graduation switch). Non-production environments are enabled.
 */
export function svgMetadataImageEnabled(
  env:
    | { APP_ENV?: string; SVG_METADATA_IMAGE_ENABLED?: string }
    | string
    | undefined,
): boolean {
  const appEnv =
    typeof env === "string" || env === undefined ? env : env.APP_ENV;
  if (appEnv === "staging" || appEnv === "development" || appEnv === "test") {
    return true;
  }
  if (appEnv === "production" && typeof env === "object") {
    return envFlagOn(env.SVG_METADATA_IMAGE_ENABLED);
  }
  return false;
}


export const AUTHORING_IMAGE_MEDIA_TYPES = [
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/svg+xml",
] as const;

export type AuthoringImageMediaType =
  (typeof AUTHORING_IMAGE_MEDIA_TYPES)[number];

export type AuthoringImageExtension = "png" | "jpg" | "webp" | "svg";

export type InspectedImage = {
  mediaType: AuthoringImageMediaType;
  extension: AuthoringImageExtension;
  width: number;
  height: number;
  contentDigest: string;
};

// ── Static SVG (passive SVG profile) ────────────────────────────────────────
//
// An SVG accepted as a Store metadata asset is a STATIC document. The actual
// parsing/validation lives in `static_svg.ts` (namespace-aware, allow-listed,
// fail-closed: rejects DOCTYPE/entity/CDATA/PI, foreign namespaces, scripts,
// event handlers, external url()/style/xml:base). Here we only gate acceptance
// on the environment flag and bridge a strict UTF-8 decode onto the markup
// inspector. The digest is computed over the ORIGINAL bytes — never a
// regenerated form — so content_digest / artifact_ref stay stable.

function u16be(bytes: Uint8Array, offset: number): number {
  return (bytes[offset] << 8) | bytes[offset + 1];
}

function u24le(bytes: Uint8Array, offset: number): number {
  return bytes[offset] | (bytes[offset + 1] << 8) | (bytes[offset + 2] << 16);
}

function u32be(bytes: Uint8Array, offset: number): number {
  return (
    bytes[offset] * 0x1000000 +
    (bytes[offset + 1] << 16) +
    (bytes[offset + 2] << 8) +
    bytes[offset + 3]
  );
}

export function binaryDimensions(bytes: Uint8Array): {
  mediaType: "image/png" | "image/jpeg" | "image/webp";
  extension: "png" | "jpg" | "webp";
  width: number;
  height: number;
} | null {
  if (
    bytes.length >= 24 &&
    bytes
      .slice(0, 8)
      .every((byte, index) => byte === [137, 80, 78, 71, 13, 10, 26, 10][index])
  ) {
    return {
      mediaType: "image/png",
      extension: "png",
      width: u32be(bytes, 16),
      height: u32be(bytes, 20),
    };
  }

  if (bytes.length >= 12 && bytes[0] === 0xff && bytes[1] === 0xd8) {
    let offset = 2;
    while (offset + 9 < bytes.length) {
      if (bytes[offset] !== 0xff) {
        offset += 1;
        continue;
      }
      const marker = bytes[offset + 1];
      if (marker === 0xd8 || marker === 0xd9) {
        offset += 2;
        continue;
      }
      const length = u16be(bytes, offset + 2);
      if (length < 2 || offset + 2 + length > bytes.length) break;
      if (
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf)
      ) {
        return {
          mediaType: "image/jpeg",
          extension: "jpg",
          height: u16be(bytes, offset + 5),
          width: u16be(bytes, offset + 7),
        };
      }
      offset += 2 + length;
    }
  }

  const ascii = (offset: number, length: number) =>
    String.fromCharCode(...bytes.slice(offset, offset + length));
  if (bytes.length >= 30 && ascii(0, 4) === "RIFF" && ascii(8, 4) === "WEBP") {
    const chunk = ascii(12, 4);
    if (chunk === "VP8X") {
      return {
        mediaType: "image/webp",
        extension: "webp",
        width: u24le(bytes, 24) + 1,
        height: u24le(bytes, 27) + 1,
      };
    }
    if (chunk === "VP8L" && bytes[20] === 0x2f) {
      return {
        mediaType: "image/webp",
        extension: "webp",
        width: 1 + bytes[21] + ((bytes[22] & 0x3f) << 8),
        height:
          1 + (bytes[22] >> 6) + (bytes[23] << 2) + ((bytes[24] & 0x0f) << 10),
      };
    }
    if (
      chunk === "VP8 " &&
      bytes[23] === 0x9d &&
      bytes[24] === 0x01 &&
      bytes[25] === 0x2a
    ) {
      return {
        mediaType: "image/webp",
        extension: "webp",
        width: (bytes[26] | (bytes[27] << 8)) & 0x3fff,
        height: (bytes[28] | (bytes[29] << 8)) & 0x3fff,
      };
    }
  }
  return null;
}

function svgDimensions(
  bytes: Uint8Array,
  enabled: boolean,
): { width: number; height: number } {
  if (!enabled) {
    throw new Error(
      "SVG metadata images are not enabled for this environment.",
    );
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      bytes,
    );
  } catch {
    if (
      (bytes[0] === 0xff && bytes[1] === 0xfe) ||
      (bytes[0] === 0xfe && bytes[1] === 0xff)
    ) {
      throw new Error("SVG must be UTF-8; other encodings are rejected.");
    }
    throw new Error("SVG must be UTF-8 encoded.");
  }
  return inspectSvgMarkup(text);
}
export async function inspectAuthoringImage(
  body: ArrayBuffer,
  declaredMediaType: string,
  options?: { svgEnabled?: boolean },
): Promise<InspectedImage> {
  if (body.byteLength === 0 || body.byteLength > MAX_AUTHORING_IMAGE_BYTES) {
    throw new Error("Image must be between 1 byte and 5 MiB.");
  }
  const bytes = new Uint8Array(body);
  const declared = declaredMediaType.split(";")[0].trim().toLowerCase();

  if (declared === "image/svg+xml") {
    const svg = svgDimensions(bytes, options?.svgEnabled ?? false);
    const digest = await crypto.subtle.digest("SHA-256", body);
    const hex = Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join("");
    return {
      mediaType: "image/svg+xml",
      extension: "svg",
      width: svg.width,
      height: svg.height,
      contentDigest: `sha256:${hex}`,
    };
  }

  const binary = binaryDimensions(bytes);
  if (binary === null) {
    throw new Error("Image magic bytes or dimensions are unsupported.");
  }
  if (binary.mediaType !== declared) {
    throw new Error("Content-Type does not match the image magic bytes.");
  }
  if (
    binary.width < 1 ||
    binary.height < 1 ||
    binary.width > MAX_DIMENSION ||
    binary.height > MAX_DIMENSION
  ) {
    throw new Error(`Image dimensions must be within 1..=${MAX_DIMENSION}.`);
  }
  const digest = await crypto.subtle.digest("SHA-256", body);
  const hex = Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  return { ...binary, contentDigest: `sha256:${hex}` };
}

export async function verifyStoredAuthoringImage(
  receipt: {
    byteSize: number;
    mediaType: string;
    contentDigest: string;
  } | null,
  object: {
    size: number;
    customMetadata?: Record<string, string>;
    arrayBuffer(): Promise<ArrayBuffer>;
  } | null,
  options?: { svgEnabled?: boolean },
): Promise<{ body: ArrayBuffer; inspected: InspectedImage }> {
  if (!receipt || !object || object.size !== receipt.byteSize) {
    throw new Error(
      "Internal authoring asset is not backed by a valid receipt.",
    );
  }
  const body = await object.arrayBuffer();
  const inspected = await inspectAuthoringImage(
    body,
    receipt.mediaType,
    options,
  );
  if (
    inspected.contentDigest !== receipt.contentDigest ||
    object.customMetadata?.content_digest !== receipt.contentDigest
  ) {
    throw new Error(
      "Internal authoring asset bytes or digest metadata differ.",
    );
  }
  return { body, inspected };
}

function ipv4IsPrivate(hostname: string): boolean {
  // URL canonicalization renders mapped IPv4 as hexadecimal IPv6 groups.
  // Apply the same IPv4 boundary to its embedded address (RFC 4291 §2.5.5.2).
  const mapped = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(hostname);
  const words = mapped?.slice(1).map((word) => Number.parseInt(word, 16));
  const parts = words
    ? [words[0] >>> 8, words[0] & 255, words[1] >>> 8, words[1] & 255]
    : hostname.split(".").map(Number);
  if (
    parts.length !== 4 ||
    parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)
  ) {
    return false;
  }
  const [a, b] = parts;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a >= 224
  );
}

export function assertPublicAuthoringAssetUrl(value: string): URL {
  const url = new URL(value);
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.hash ||
    !hostname ||
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal") ||
    hostname === "metadata.google.internal" ||
    hostname === "169.254.169.254" ||
    hostname === "100.100.100.200" ||
    ipv4IsPrivate(hostname) ||
    hostname === "::1" ||
    hostname === "::" ||
    /^f[cd][0-9a-f]{2}:/.test(hostname) ||
    /^fe[89ab][0-9a-f]:/.test(hostname) ||
    /^ff[0-9a-f]{2}:/.test(hostname)
  ) {
    throw new Error(
      "External image URL must be a public credential-free HTTPS URL.",
    );
  }
  return url;
}

export async function fetchAuthoringImage(
  originalUrl: string,
  fetcher: typeof fetch,
  options?: { svgEnabled?: boolean },
): Promise<{
  body: ArrayBuffer;
  inspected: InspectedImage;
  finalUrl: string;
}> {
  const svgEnabled = options?.svgEnabled ?? false;
  const accept = svgEnabled
    ? "image/png,image/jpeg,image/webp,image/svg+xml"
    : "image/png,image/jpeg,image/webp";
  let url = assertPublicAuthoringAssetUrl(originalUrl);
  for (let redirect = 0; redirect <= 3; redirect += 1) {
    const response = await fetcher(url.toString(), {
      redirect: "manual",
      headers: {
        Accept: accept,
      },
    });
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      if (!location || redirect === 3) {
        throw new Error("External image exceeded the redirect limit.");
      }
      url = assertPublicAuthoringAssetUrl(new URL(location, url).toString());
      continue;
    }
    if (!response.ok) {
      throw new Error(`External image returned HTTP ${response.status}.`);
    }
    const declaredLength = Number(response.headers.get("content-length"));
    if (
      Number.isFinite(declaredLength) &&
      declaredLength > MAX_AUTHORING_IMAGE_BYTES
    ) {
      throw new Error("External image exceeds 5 MiB.");
    }
    if (!response.body) {
      throw new Error("External image returned no response body.");
    }
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_AUTHORING_IMAGE_BYTES) {
        await reader.cancel("authoring image exceeded byte limit");
        throw new Error("External image exceeds 5 MiB.");
      }
      chunks.push(value);
    }
    const bounded = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bounded.set(chunk, offset);
      offset += chunk.byteLength;
    }
    const body = bounded.buffer;
    const mediaType = (response.headers.get("content-type") || "")
      .split(";")[0]
      .trim()
      .toLowerCase();
    return {
      body,
      inspected: await inspectAuthoringImage(body, mediaType, { svgEnabled }),
      finalUrl: url.toString(),
    };
  }
  throw new Error("External image could not be resolved.");
}
