/**
 * Fixed App URL (`<host>.app.ato.run`) presentation edge.
 *
 * The fixed URL is the App's stable address. Its document identity AND its
 * social identity are both the App (unlike the Share URL, whose document
 * stays Ato). This module resolves that identity from the owner's
 * personalization — the URL is stable across renames because the slug never
 * changes and the title/icon are resolved per request, never baked into the
 * artifact or the schema.
 *
 * AUTHORIZATION BOUNDARY: everything here is resolved, generated and served
 * ONLY for requests that have already passed the app-proxy's authentication
 * and instance-membership / guest-authority gate (see handleComputeInstanceRequest).
 * Unauthenticated, non-member, and revoked/expired-guest requests never reach
 * this module — their 401/403/sign-in-redirect responses carry no App title,
 * icon, color/glyph or OG/Twitter metadata, and the icon/OG bytes are never
 * served. App-specific social previews therefore exist only on the
 * token-carrying Share URL (`/invite/:token`), where the invite authority is
 * the disclosure boundary.
 *
 *   GET /__ato/app-icon   the App icon (uploaded → listing → generated)
 *   GET /__ato/og-image   1200×630 PNG card (same visual identity as Share)
 *
 * None of these wake the App, and none expose InstanceState, owner identity,
 * participants, invite tokens, source secrets, runtime endpoints or private
 * icon URLs. The private `api.ato.run/.../icon` URL never appears in HTML.
 */

import { eq } from "drizzle-orm";

import type { Database } from "../../db";
import { computes } from "../../db/schema";
import { readPersonalization } from "./personalization";
import {
  APP_ICON_PALETTE,
  injectAppPresentation,
  renderGeneratedIconSvg,
  renderPresentationOgSvg,
  resolveAppPresentation,
  type AppPresentation,
  type ResolvedAppIcon,
} from "./presentation";
import type { ResolvedInstance } from "./instances";

export const FIXED_URL_APP_ICON_PATH = "/__ato/app-icon";
export const FIXED_URL_OG_IMAGE_PATH = "/__ato/og-image";

export interface FixedUrlMeta {
  title: string;
  description: string;
  canonicalUrl: string;
  imageUrl: string;
  iconHref: string;
  presentation: AppPresentation;
  computeId: string;
  ownerUserId: string;
}

/**
 * Resolve the fixed-URL identity from the OWNER's personalization.
 *
 * CALL ONLY AFTER AUTHORIZATION: the resolved value names the App (title,
 * icon, OG card) and must never be handed to an unauthorized caller, a 401/403
 * page or a sign-in redirect. The slug is the URL's stability anchor; the
 * title/icon float with the owner's App Detail. Viewers with their own rename
 * keep it in their list tile, while the shared address stays one App.
 */
export async function resolveFixedUrlMeta(
  db: Database,
  resolved: ResolvedInstance,
  host: string,
): Promise<FixedUrlMeta | null> {
  const { instance, schema } = resolved;
  const [compute] = await db
    .select()
    .from(computes)
    .where(eq(computes.id, schema.computeId))
    .limit(1);
  if (!compute) return null;
  const personal = await readPersonalization(db, {
    userId: instance.ownerUserId,
    computeId: compute.id,
  });
  const presentation = resolveAppPresentation({
    computeDisplayName: compute.displayName,
    listingTitle: instance.listingTitle,
    personalDisplayName: personal.displayName,
    iconColor: personal.iconColor,
    iconGlyph: personal.iconGlyph,
    iconImageKey: personal.iconImageKey,
    iconImageType: personal.iconImageType,
    iconImageDigest: personal.iconImageDigest,
    seed: compute.id,
    listingIconUrl: instance.listingIconUrl,
  });
  const canonicalUrl = `https://${host}/`;
  return {
    title: presentation.title,
    // Generic on purpose: no owner, no participants, no secrets.
    description: `Open ${presentation.title} on Ato.`,
    canonicalUrl,
    imageUrl: `https://${host}${FIXED_URL_OG_IMAGE_PATH}`,
    iconHref: FIXED_URL_APP_ICON_PATH,
    presentation,
    computeId: compute.id,
    ownerUserId: instance.ownerUserId,
  };
}

function authorizedShortCache(
  extra?: Record<string, string>,
): Record<string, string> {
  return {
    // PRIVATE, never shared: these bytes are authorized-only, so a shared
    // (edge/proxy) cache must never be able to hand them to a later
    // unauthorized request. Short: a rename/re-icon must surface quickly, and
    // a revoke must stop serving App-specific bytes quickly.
    "cache-control": "private, max-age=60",
    ...extra,
  };
}

/** Apply the fixed-URL presentation to an authenticated document. */
export function injectFixedUrlPresentation(
  html: string,
  meta: FixedUrlMeta,
): string {
  return injectAppPresentation(html, {
    title: meta.title,
    description: meta.description,
    canonicalUrl: meta.canonicalUrl,
    imageUrl: meta.imageUrl,
    iconHref: meta.iconHref,
  });
}

const MAX_LISTING_IMAGE_BYTES = 2_000_000;
const LISTING_FETCH_TIMEOUT_MS = 4_000;

async function fetchListingBytes(
  url: string,
): Promise<{ bytes: Uint8Array; type: string } | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), LISTING_FETCH_TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      headers: { Accept: "image/avif,image/webp,image/png,image/jpeg" },
      signal: controller.signal,
    });
    if (!response.ok || !response.body) return null;
    const contentType =
      response.headers.get("content-type")?.split(";")[0] || "";
    if (
      !new Set([
        "image/avif",
        "image/webp",
        "image/png",
        "image/jpeg",
      ]).has(contentType)
    ) {
      return null;
    }
    const declared = Number(response.headers.get("content-length"));
    if (Number.isFinite(declared) && declared > MAX_LISTING_IMAGE_BYTES) {
      return null;
    }
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_LISTING_IMAGE_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let position = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, position);
      position += chunk.byteLength;
    }
    return { bytes, type: contentType };
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

function toDataUri(bytes: Uint8Array, type: string): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return `data:${type};base64,${btoa(binary)}`;
}

/**
 * Same-origin platform icon. Uploaded → listing → generated. The private
 * `api.ato.run/.../icon` URL is never exposed; uploaded bytes are read from
 * R2 here, listing bytes are fetched server-side with a cap.
 */
export async function serveFixedUrlAppIcon(
  db: Database,
  assets: R2Bucket,
  meta: FixedUrlMeta,
): Promise<Response> {
  const icon = meta.presentation.icon;
  if (icon.kind === "uploaded") {
    const object = await assets.get(icon.key);
    if (object) {
      return new Response(object.body, {
        headers: {
          "Content-Type": icon.type,
          "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'; sandbox",
          ETag: `"${icon.digest}"`,
          "x-ato-app-proxy": "routed",
          ...authorizedShortCache(),
        },
      });
    }
    // R2 miss below falls through to generated — an icon row without bytes
    // must not become a broken favicon.
  }
  if (icon.kind === "listing") {
    const fetched = await fetchListingBytes(icon.url);
    if (fetched) {
      return new Response(fetched.bytes as unknown as BodyInit, {
        headers: {
          "Content-Type": fetched.type,
          "X-Content-Type-Options": "nosniff",
          "x-ato-app-proxy": "routed",
          ...authorizedShortCache(),
        },
      });
    }
  }
  const generated: Extract<ResolvedAppIcon, { kind: "generated" }> =
    icon.kind === "generated"
      ? icon
      : {
          kind: "generated",
          color: "sky",
          label: "",
          seed: meta.computeId,
        };
  // Same neutral glyph fallback as the PWA — no second icon design.
  const svg = renderGeneratedIconSvg(generated);
  void APP_ICON_PALETTE;
  return new Response(svg, {
    headers: {
      "Content-Type": "image/svg+xml",
      "X-Content-Type-Options": "nosniff",
      "x-ato-app-proxy": "routed",
      ...authorizedShortCache(),
    },
  });
}

async function presentationSourceImage(
  db: Database,
  assets: R2Bucket,
  meta: FixedUrlMeta,
): Promise<string | null> {
  const icon = meta.presentation.icon;
  if (icon.kind === "uploaded") {
    try {
      const object = await assets.get(icon.key);
      if (!object) return null;
      const allowed = new Set([
        "image/png",
        "image/jpeg",
        "image/webp",
        "image/gif",
      ]);
      if (!allowed.has(icon.type)) return null;
      // R2 icon bytes are bounded at upload (256 KB), safe to inline whole.
      const buffer = await object.arrayBuffer();
      return toDataUri(new Uint8Array(buffer), icon.type);
    } catch {
      return null;
    }
  }
  if (icon.kind === "listing") {
    const fetched = await fetchListingBytes(icon.url);
    if (!fetched) return null;
    return toDataUri(fetched.bytes, fetched.type);
  }
  return null;
}

async function rasterizePresentationPng(svg: string): Promise<Uint8Array> {
  const { Resvg } = await import("@cf-wasm/resvg/workerd");
  const renderer = await Resvg.async(svg, {
    fitTo: { mode: "width", value: 1200 },
  });
  return renderer.render().asPng();
}

/**
 * 1200×630 PNG card: App icon + App name + ato.run. Same visual identity as
 * the Share URL card (name/icon/style common; URL/description per surface).
 * Never wakes the App; generic description only.
 */
export async function serveFixedUrlOgImage(
  db: Database,
  assets: R2Bucket,
  meta: FixedUrlMeta,
): Promise<Response> {
  const headers = {
    "Content-Type": "image/png",
    "X-Content-Type-Options": "nosniff",
    "x-ato-app-proxy": "routed",
    ...authorizedShortCache(),
  };
  try {
    const sourceImageUrl = await presentationSourceImage(db, assets, meta);
    const svg = renderPresentationOgSvg({
      appName: meta.title,
      description: meta.description,
      eyebrow: "Run on Ato",
      sourceImageUrl,
      icon: meta.presentation.icon,
    });
    try {
      const png = await rasterizePresentationPng(svg);
      return new Response(png as unknown as BodyInit, { headers });
    } catch (error) {
      if (!sourceImageUrl) throw error;
      console.error(
        "[fixed-url-og] PNG render failed with source image, retrying without it",
        error,
      );
      const fallbackSvg = renderPresentationOgSvg({
        appName: meta.title,
        description: meta.description,
        eyebrow: "Run on Ato",
        sourceImageUrl: null,
        icon: meta.presentation.icon,
      });
      const png = await rasterizePresentationPng(fallbackSvg);
      return new Response(png as unknown as BodyInit, { headers });
    }
  } catch (error) {
    console.error("[fixed-url-og] PNG render failed, serving generated icon", error);
    // Last resort stays a real image, never an error JSON a crawler caches.
    const generated: Extract<ResolvedAppIcon, { kind: "generated" }> =
      meta.presentation.icon.kind === "generated"
        ? meta.presentation.icon
        : { kind: "generated", color: "sky", label: "", seed: meta.computeId };
    return new Response(renderGeneratedIconSvg(generated, 630), {
      headers: { ...headers, "Content-Type": "image/svg+xml" },
    });
  }
}
