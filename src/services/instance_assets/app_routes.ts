/**
 * Same-origin Instance Asset routes on an Instance's app host.
 *
 *   GET|HEAD /__ato/assets/<asset_id>          body (authenticated, private)
 *   GET      /__ato/assets/<asset_id>/metadata metadata
 *   GET      /__ato/assets                     list
 *   POST     /__ato/assets/uploads             signed direct-upload URL
 *   POST     /__ato/assets/<asset_id>/complete make the upload available
 *   DELETE   /__ato/assets/<asset_id>          delete
 *
 * The app proxy has already authorized the request for THIS Instance, so a
 * Static App can use `<img src="/__ato/assets/<id>">` with its existing
 * session. Members who may use the App write; Public-link guests only read.
 */

import { z } from "zod";
import type { Bindings } from "../../bindings";
import { isSameOriginRequest } from "../../middleware/same_origin";
import {
  OPERATION_BRIDGE_ENVELOPE_BYTES,
  readBoundedBody,
  SizeLimitError,
} from "../instance_limits";
import {
  completeInstanceAssetUpload,
  deleteInstanceAsset,
  getInstanceAsset,
  InstanceAssetError,
  instanceOwner,
  listInstanceAssets,
  readInstanceAssetBody,
  requestInstanceAssetUpload,
  type AssetActor,
} from "./service";

export const INSTANCE_ASSETS_PATH_PREFIX = "/__ato/assets";

/** Types a browser would execute or render as a document on this origin. */
const ACTIVE_CONTENT =
  /^(?:text\/html|application\/xhtml\+xml|image\/svg\+xml|text\/xml|application\/xml|text\/javascript|application\/javascript|application\/ecmascript|text\/ecmascript)\b/;

const json = (value: unknown, status = 200) =>
  Response.json(value, {
    status,
    headers: { "cache-control": "private, no-store" },
  });

const uploadInput = z
  .object({
    filename: z.string().min(1).max(1024),
    content_type: z.string().min(1).max(255),
    byte_size: z.number().int().min(0),
    checksum_sha256: z.string().max(80).optional(),
    purpose: z.string().max(64).optional(),
  })
  .strict();

function contentDisposition(filename: string, attachment: boolean): string {
  const fallback = filename.replace(/[^\x20-\x7e]|["\\]/g, "_");
  return `${attachment ? "attachment" : "inline"}; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(filename)}`;
}

async function etagMatches(
  env: Bindings,
  actor: AssetActor,
  assetId: string,
  conditional: string,
): Promise<boolean> {
  const { asset } = await getInstanceAsset(env, actor, assetId);
  return conditional === `"${asset.checksum_sha256}"`;
}

/**
 * `/__ato/assets/<manifest digest>/<path>` is the Static App file namespace
 * (delivery.ts); Asset routes claim only the list path, `uploads`, and
 * segments shaped like an Asset id, which a digest can never be.
 */
const ASSET_ROUTE =
  /^\/__ato\/assets(?:\/?|\/uploads|\/ast_[0-9A-HJKMNP-TV-Z]{26}(?:\/metadata|\/complete)?)$/;

export function isInstanceAssetPath(pathname: string): boolean {
  return ASSET_ROUTE.test(pathname);
}

export async function handleInstanceAssetRequest(
  request: Request,
  env: Bindings,
  input: {
    instanceId: string;
    actorId: string;
    role: "owner" | "editor" | "viewer";
    publicGuest: boolean;
  },
): Promise<Response> {
  try {
    const url = new URL(request.url);
    const rest = url.pathname.slice(INSTANCE_ASSETS_PATH_PREFIX.length);
    const actor: AssetActor = {
      instanceId: input.instanceId,
      ownerUserId: await instanceOwner(env, input.instanceId),
      actorId: input.actorId,
      canWrite:
        !input.publicGuest &&
        (input.role === "owner" || input.role === "editor"),
    };
    const method = request.method.toUpperCase();
    const mutating = method !== "GET" && method !== "HEAD";
    if (mutating && !isSameOriginRequest(request.url, request.headers))
      return json({ error: "instance_asset_origin_forbidden" }, 403);

    if (rest === "" || rest === "/") {
      if (method !== "GET") return json({ error: "method_not_allowed" }, 405);
      const status = url.searchParams.get("status");
      const limit = url.searchParams.get("limit");
      return json(
        await listInstanceAssets(env, actor, {
          cursor: url.searchParams.get("cursor") ?? undefined,
          limit: limit ? Number(limit) : undefined,
          status:
            status === "pending" || status === "available" ? status : undefined,
        }),
      );
    }
    if (rest === "/uploads") {
      if (method !== "POST") return json({ error: "method_not_allowed" }, 405);
      const body = JSON.parse(
        new TextDecoder().decode(
          await readBoundedBody(
            request.body,
            OPERATION_BRIDGE_ENVELOPE_BYTES,
            "instance_asset_request_too_large",
            request.headers.get("content-length"),
          ),
        ),
      );
      return json(
        await requestInstanceAssetUpload(env, actor, uploadInput.parse(body)),
        201,
      );
    }
    const match = /^\/([^/]+)(\/metadata|\/complete)?$/.exec(rest);
    if (!match) return json({ error: "not_found" }, 404);
    const [, assetId, suffix] = match;
    if (suffix === "/complete") {
      if (method !== "POST") return json({ error: "method_not_allowed" }, 405);
      return json(await completeInstanceAssetUpload(env, actor, assetId));
    }
    if (suffix === "/metadata") {
      if (method !== "GET") return json({ error: "method_not_allowed" }, 405);
      return json(await getInstanceAsset(env, actor, assetId));
    }
    if (method === "DELETE")
      return json(await deleteInstanceAsset(env, actor, assetId));
    if (method !== "GET" && method !== "HEAD")
      return json({ error: "method_not_allowed" }, 405);

    const conditional = request.headers.get("if-none-match");
    const { row, object } = await readInstanceAssetBody(env, actor, assetId, {
      head:
        method === "HEAD" ||
        (conditional !== null &&
          (await etagMatches(env, actor, assetId, conditional))),
    });
    const etag = `"${row.checksum_sha256}"`;
    const active = ACTIVE_CONTENT.test(row.content_type);
    const headers = new Headers({
      "content-type": row.content_type,
      "content-length": String(row.byte_size),
      etag,
      // Bodies are immutable per id, but deletion and access changes must take
      // effect immediately: revalidate every use (a matching ETag is a 304).
      "cache-control": "private, no-cache",
      "x-content-type-options": "nosniff",
      "content-disposition": contentDisposition(row.filename, active),
      "cross-origin-resource-policy": "same-origin",
    });
    // Script-capable documents never execute with this origin's authority.
    if (active)
      headers.set("content-security-policy", "default-src 'none'; sandbox");
    if (conditional === etag) {
      headers.delete("content-length");
      return new Response(null, { status: 304, headers });
    }
    const body =
      method === "GET" && "body" in object
        ? (object as R2ObjectBody).body
        : null;
    return new Response(body, { status: 200, headers });
  } catch (error) {
    if (error instanceof InstanceAssetError)
      return json({ error: error.code, ...error.details }, error.status);
    if (error instanceof SizeLimitError)
      return json({ error: error.code, ...error.details }, 413);
    if (error instanceof z.ZodError || error instanceof SyntaxError)
      return json({ error: "invalid_input" }, 400);
    throw error;
  }
}
