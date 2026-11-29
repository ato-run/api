import type { Bindings } from "../bindings";
import type { Database } from "../db";
import { capsules } from "../db/schema";
import { eq } from "drizzle-orm";
import { assertDecodableIcon } from "./compute_sources/icon";
import {
  assertPublicAuthoringAssetUrl,
  binaryDimensions,
  fetchAuthoringImage,
  inspectAuthoringImage,
  MAX_AUTHORING_IMAGE_BYTES,
  svgMetadataImageEnabled,
  type InspectedImage,
} from "./submission_wizard/authoring_image";

export type PublicIconErrorCode =
  | "icon_required"
  | "icon_invalid"
  | "icon_unavailable";

export class PublicIconError extends Error {
  constructor(
    public code: PublicIconErrorCode,
    message: string,
  ) {
    super(message);
  }
}

export type PublicIconStorage = Pick<
  Bindings,
  | "ASSETS_BUCKET"
  | "ASSETS_PUBLIC_BASE_URL"
  | "APP_ENV"
  | "SVG_METADATA_IMAGE_ENABLED"
  | "AUTHORING_IMAGE_EGRESS"
>;

/** Private/unlisted release creation remains icon-optional. */
export async function validatePublicCapsuleIcon(
  db: Database,
  env: PublicIconStorage,
  capsuleId: string,
) {
  const [capsule] = await db
    .select({ visibility: capsules.visibility, icon: capsules.storeIcon })
    .from(capsules)
    .where(eq(capsules.id, capsuleId))
    .limit(1);
  if (capsule?.visibility === "public")
    await validatePublicIcon(capsule.icon, env);
}

/** Presentation metadata only: never changes Capsule or Compute identity. */
export function assertPublicIconShape(
  image: Pick<InspectedImage, "width" | "height">,
): void {
  if (image.width !== image.height || image.width < 256 || image.width > 4096) {
    throw new PublicIconError(
      "icon_invalid",
      "Use a square icon from 256×256 to 4096×4096. 512×512 or 1024×1024 is recommended.",
    );
  }
}

export async function inspectPublicIcon(
  body: ArrayBuffer,
  mediaType: string,
  env: PublicIconStorage,
) {
  try {
    const image = await inspectAuthoringImage(body, mediaType, {
      svgEnabled: svgMetadataImageEnabled(env),
    });
    assertPublicIconShape(image);
    if (image.mediaType !== "image/svg+xml") {
      await assertDecodableIcon(new Uint8Array(body), image);
    }
    return image;
  } catch (error) {
    if (error instanceof PublicIconError) throw error;
    throw new PublicIconError(
      "icon_invalid",
      "Use a valid PNG, JPEG, WebP or static SVG icon, square and at least 256×256.",
    );
  }
}

/** Recheck the actual bytes at every public write, including carried-over URLs.
 * Internal assets use R2 directly; external assets use the existing bounded,
 * credential-free HTTPS fetch and redirect checks. Runtime hosts are refused.
 */
export async function validatePublicIcon(
  url: string | null | undefined,
  env: PublicIconStorage,
): Promise<InspectedImage> {
  if (!url?.trim())
    throw new PublicIconError(
      "icon_required",
      "Add an icon image before publishing.",
    );
  try {
    const parsed = assertPublicAuthoringAssetUrl(url);
    if (/\.(?:app|stg-app)\.ato\.run$/i.test(parsed.hostname)) {
      throw new PublicIconError(
        "icon_invalid",
        "Use an image asset, not a running app URL.",
      );
    }
    const base = env.ASSETS_PUBLIC_BASE_URL?.replace(/\/+$/, "");
    let body: ArrayBuffer;
    let mediaType: string;
    if (base && url.startsWith(`${base}/`)) {
      const key = decodeURIComponent(
        url.slice(base.length + 1).split(/[?#]/)[0],
      );
      const object = await env.ASSETS_BUCKET.get(key);
      if (!object || object.size > MAX_AUTHORING_IMAGE_BYTES)
        throw new PublicIconError(
          "icon_unavailable",
          "The icon image is missing or too large. Upload it again.",
        );
      body = await object.arrayBuffer();
      mediaType =
        object.httpMetadata?.contentType ??
        binaryDimensions(new Uint8Array(body))?.mediaType ??
        "";
      const image = await inspectPublicIcon(body, mediaType, env);
      const digest = /^authoring-assets\/([0-9a-f]{64})\./.exec(key)?.[1];
      if (digest && image.contentDigest !== `sha256:${digest}`)
        throw new PublicIconError(
          "icon_invalid",
          "The icon image no longer matches its asset URL.",
        );
      return image;
    }
    if (!env.AUTHORING_IMAGE_EGRESS)
      throw new PublicIconError(
        "icon_unavailable",
        "Upload the icon to Ato before publishing.",
      );
    const fetched = await fetchAuthoringImage(
      url,
      ((input: RequestInfo | URL, init?: RequestInit) => {
        const target = new URL(
          input instanceof Request ? input.url : input.toString(),
        );
        if (/\.(?:app|stg-app)\.ato\.run$/i.test(target.hostname))
          throw new PublicIconError(
            "icon_invalid",
            "Use an image asset, not a running app URL.",
          );
        return env.AUTHORING_IMAGE_EGRESS!.fetch(input, {
          ...init,
          signal: AbortSignal.timeout(5000),
        });
      }) as typeof fetch,
      { svgEnabled: svgMetadataImageEnabled(env) },
    );
    body = fetched.body;
    mediaType = fetched.inspected.mediaType;
    return await inspectPublicIcon(body, mediaType, env);
  } catch (error) {
    if (error instanceof PublicIconError) throw error;
    throw new PublicIconError(
      "icon_unavailable",
      "The icon image could not be loaded. Upload an image and try again.",
    );
  }
}
