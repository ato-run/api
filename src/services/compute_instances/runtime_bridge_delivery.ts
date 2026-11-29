/** Fixed SDK code only. Instance state, sessions and grants never enter this cache. */
import {
  authRecoveryBridgeJs,
  AUTH_RECOVERY_BRIDGE_PATH,
} from "../auth_recovery/bridge";
import { DATA_BRIDGE_JS, DATA_BRIDGE_PATH } from "../data_resources/bridge";
import { sha256Digest } from "../static_web/contract";
import { instanceStateBridgeJs } from "./bridge_asset";
import { APP_STARTUP_JS, APP_STARTUP_PATH } from "./startup_asset";
import {
  CLAUDE_STORAGE_BRIDGE_JS,
  CLAUDE_STORAGE_BRIDGE_PATH,
} from "./claude_storage_bridge";
import { INSTANCE_STATE_BRIDGE_PATH, matchesIfNoneMatch } from "./delivery";
import {
  INSTANCE_OPERATION_BRIDGE_JS,
  INSTANCE_OPERATION_BRIDGE_PATH,
} from "./operation_bridge_asset";

type Options = { parentOrigins: string[]; shellOrigin: string | null };
const paths = {
  auth: AUTH_RECOVERY_BRIDGE_PATH,
  storage: `/${CLAUDE_STORAGE_BRIDGE_PATH}`,
  state: `/${INSTANCE_STATE_BRIDGE_PATH}`,
  data: DATA_BRIDGE_PATH,
  operations: INSTANCE_OPERATION_BRIDGE_PATH,
  startup: APP_STARTUP_PATH,
} as const;
type Name = keyof typeof paths;
type Asset = { body: string; hash: string; path: string; size: number };
const pathNames = new Map<string, Name>(
  Object.entries(paths).map(([name, path]) => [path, name as Name]),
);
const cache = new Map<string, Readonly<Record<Name, Asset>>>();

async function assetsFor(
  options: Options,
): Promise<Readonly<Record<Name, Asset>>> {
  const key = JSON.stringify([options.parentOrigins, options.shellOrigin]);
  const hit = cache.get(key);
  if (hit) return hit;
  const sources: Record<Name, string> = {
    auth: authRecoveryBridgeJs(options.shellOrigin),
    storage: CLAUDE_STORAGE_BRIDGE_JS,
    state: instanceStateBridgeJs(options.parentOrigins),
    data: DATA_BRIDGE_JS,
    operations: INSTANCE_OPERATION_BRIDGE_JS,
    startup: APP_STARTUP_JS,
  };
  const assets = Object.fromEntries(
    await Promise.all(
      (Object.keys(paths) as Name[]).map(async (name) => {
        const body = sources[name];
        const hash = (await sha256Digest(body)).slice("sha256:".length);
        return [
          name,
          Object.freeze({
            body,
            hash,
            path: `${paths[name]}?sha256=${hash}`,
            size: new TextEncoder().encode(body).length,
          }),
        ];
      }),
    ),
  ) as Record<Name, Asset>;
  // Store completed strings only, not request-scoped I/O or unbounded env variants.
  if (cache.size >= 4) cache.delete(cache.keys().next().value!);
  cache.set(key, Object.freeze(assets));
  return assets;
}

export async function runtimeBridgeTags(
  options: Options,
  inline: boolean,
): Promise<Record<Name, string>> {
  const assets = await assetsFor(options);
  return Object.fromEntries(
    (Object.keys(paths) as Name[]).map((name) => {
      const asset = assets[name];
      // These are host-owned JS bodies. Escapes also cover environment-origin
      // literals so they cannot terminate or double-escape an HTML script block.
      const body = asset.body
        .replace(/<\/script/gi, "<\\/script")
        .replace(/<!--/g, "\\x3c!--");
      const marker = `data-ato-runtime="${paths[name]}"`;
      return [
        name,
        inline
          ? `<script ${marker}>${body}</script>`
          : `<script ${marker} src="${asset.path}"></script>`,
      ];
    }),
  ) as Record<Name, string>;
}

/**
 * A separate, credential-free SDK lane. Fixed bridge paths with a content
 * digest qualify; legacy URLs and every data operation keep their
 * existing authorization gates. A hash identifies environment-specific bytes.
 */
export async function runtimeBridgeResponse(
  request: Request,
  options: Options,
): Promise<Response | null> {
  const url = new URL(request.url);
  const name = pathNames.get(url.pathname);
  if (!name || (name !== "startup" && !url.searchParams.has("sha256")))
    return null;
  const noStore = {
    "cache-control": "private, no-store",
    "x-content-type-options": "nosniff",
  };
  if (request.method !== "GET" && request.method !== "HEAD") {
    return new Response(null, {
      status: 405,
      headers: { ...noStore, allow: "GET, HEAD" },
    });
  }
  const hash = url.searchParams.get("sha256");
  if (hash !== null && !/^[a-f0-9]{64}$/.test(hash))
    return new Response(null, { status: 400, headers: noStore });
  const asset = (await assetsFor(options))[name];
  if (hash !== null && hash !== asset.hash) {
    // A document can straddle a Worker rollout. The v1 SDK already follows the
    // host's current implementation; preserve that behavior via a noncacheable
    // redirect, never label different bytes as the requested immutable hash.
    return new Response(null, {
      status: 307,
      headers: { ...noStore, location: asset.path },
    });
  }
  const headers = new Headers({
    "content-type": "text/javascript; charset=utf-8",
    "content-length": String(asset.size),
    // The opt-in entry is revalidated; only digest-qualified bytes are immutable.
    "cache-control":
      hash === null
        ? "public, max-age=0, must-revalidate"
        : "public, max-age=31536000, immutable",
    etag: `"sha256:${asset.hash}"`,
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-ato-app-proxy": "routed",
  });
  if (
    matchesIfNoneMatch(
      request.headers.get("if-none-match"),
      headers.get("etag")!,
    )
  ) {
    return new Response(null, { status: 304, headers });
  }
  return new Response(request.method === "HEAD" ? null : asset.body, {
    headers,
  });
}
