import { httpTiming, timeRequest } from "./http_timing";
import {
  buildRunnerSurfaceAssertionCodec,
  resolveLiveRunnerSurfaceScope,
} from "./services/runner_surface_assertion";
import { appDetailsPath, appFramePath } from "./services/app_links";
import {
  hasAnimationPreparation,
  preparedImportForOwner,
  preparationDescriptor,
  preparationDocument,
  preparationRunOutputs,
} from "./services/process_preparation";
import { INSTANCE_FILES_PATH, instanceFilesDocument } from "./services/instance_assets/files_document";
import { isInstanceAssetsEnabled } from "./services/instance_assets/service";
import {
  DATA_BRIDGE_PATH,
  DATA_HOST_PREFIX,
  handleDataHostRequest,
} from "./services/data_resources/host";
import {
  DATA_PORTS_BRIDGE_JS,
  DATA_PORTS_BRIDGE_PATH,
} from "./services/data_resources/port_bridge_asset";
import {
  compatibleResources,
  connectDataPort,
  dataRequirements,
  revokeDataBinding,
} from "./services/data_resources/bindings";
import {
  boundedJson,
  DataResourceError,
  JSON_DOCUMENT_PROTOCOL,
  operationName,
} from "./services/data_resources/contract";
import { createResource } from "./services/data_resources/repository";
import {
  handleAppWorkspaceRequest,
  openWorkspaceInvite,
} from "./services/data_resources/app_workspaces";
import { invokeConsumerProtocolOperation } from "./services/data_resources/protocol_registry";
import { handleInstanceOperationBridge } from "./services/compute_instances/operation_bridge";
import {
  INSTANCE_OPERATION_BRIDGE_JS,
  INSTANCE_OPERATION_BRIDGE_PATH,
} from "./services/compute_instances/operation_bridge_asset";
/**
 * App proxy for authenticated app URLs served under wildcard hosts
 * `<host_slug>.app.ato.run`.
 *
 * Cloudflare routes `*.app.ato.run/*` to this Worker (see wrangler.toml
 * `[env.production].routes`). The bare host `app.ato.run` used to be the PWA
 * shell's custom domain on a different Worker; that shell was retired (the
 * shell is `ato.run` now) and the bare host is no longer routed. Only the
 * wildcard remains — `matchAppProxyHost` still excludes the bare base host.
 *
 * Request lifecycle for a session host:
 *   1. lookup binding by host_slug          → missing        → 404
 *   2. binding state gate                    → stopped/expired → 410
 *   3. authentication                        → anon browser   → 302 sign-in
 *                                            → anon API       → 401
 *   4. authorization (owns the run)          → not owner      → 404
 *   5. proxy to the binding's upstream       → 'direct' only for now
 *
 * Every app-proxy-controlled response carries `x-ato-app-proxy: routed` so
 * routing is smoke-verifiable end to end. The raw upstream URL is never exposed
 * to the client.
 */

import { and, desc, eq, gt, inArray, isNull, or } from "drizzle-orm";
import { ulid } from "ulid";
import { z } from "zod";

import { dispatchInstanceStateOutbox } from "./services/compute_instances/state_sync";
import type { AppEnv } from "./bindings";
import { scopedGuestEntryAllowed } from "./services/compute_instances/scoped_guest_entry";
import { getBetterAuthSessionFromRequest, getSessionFromRequest } from "./auth";
import {
  AUTH_RECOVERY_BRIDGE_PATH,
  AUTH_RECOVERY_CALLBACK_HTML,
  WORKSPACE_INVITE_PATH,
  AUTH_RECOVERY_CALLBACK_PATH,
  AUTH_RECOVERY_GATE_HEADER,
  AUTH_RECOVERY_STATUS_PATH,
  authRecoveryBridgeJs,
  authRecoveryShellOrigin,
  injectAuthRecovery,
} from "./services/auth_recovery/bridge";
import { classifyMissingSession } from "./services/auth_recovery/session_state";
import {
  INSTANCE_STATE_REQUEST_MAX_BYTES,
  readBoundedBody,
  SizeLimitError,
  sizeLimitDetails,
} from "./services/instance_limits";
import {
  handleInstanceAssetRequest,
  isInstanceAssetPath,
} from "./services/instance_assets/app_routes";
import { createDb } from "./db";
import { isCapsulePubliclyRunnable } from "./services/capsule_visibility";
import {
  appProxyBindings,
  capsules,
  capsuleSubmissionAttempts,
  runs,
  type AppProxyBinding,
  type NewAppProxyBinding,
} from "./db/schema";
import { withSessionCookieFromBearer } from "./middleware/auth";
import {
  PLAYGROUND_HOST_SLUG,
  isReservedAppHostSlug,
} from "./services/lobby/reserved_host";
import {
  applyEmbedFramingHeaders,
  classifyPayloadEmbedPolicy,
  frameAncestorOrigins,
  responseFrameAncestorOrigins,
  type BindingEmbedPolicy,
  type EmbedPolicy,
} from "./embed_policy";
import {
  deriveRuntimeState,
  detachRoutesForRun,
  instanceHasEndpoint,
  resolveReadyRoute,
  touchRoute,
} from "./services/runtime_routes/routes";
import { ensureReadyRoute } from "./services/runtime_routes/wake";
import { processApplicationAuthorization, injectProcessApplicationAuth } from "./services/process_application_auth";
import { readProcessRealization } from "./services/formation/registry";
import {
  SESSION_SURFACE_CONTRACT_VERSION,
  SURFACE_ASSERTION_AUDIENCE,
  SURFACE_ASSERTION_HEADER,
  surfaceOperationalControlsSchema,
  type SurfaceOperationalControls,
  readPersistedSurface,
  type SurfaceAssertionSigner,
  type SurfaceAssertionValidator,
  type SessionSurfaceDescriptor,
} from "./services/session_surface";
import {
  RUN_HTTP_ASSERTION_HEADER,
  mintRunnerHttpAssertion,
} from "./services/run_control_session";
import { resolveRunnerForwardAssertion } from "./services/runner_ingress_scope";
import {
  normalizePrincipal,
  persistedPrincipal,
  type Principal,
} from "./services/principal";
import {
  APP_VIEW_COOKIE,
  APP_VIEW_REFRESH_PATH,
  APP_VIEW_TOKEN_QUERY,
  appViewCookie,
  consumeGuestInviteAppViewToken,
  consumeGuestAppViewToken,
  guestInviteAuthorityForAppViewCookie,
  guestForAppViewCookie,
  publicInviteAuthorityIsLive,
  type GuestInviteAppAuthority,
} from "./services/guest_app_view";
import {
  APP_VIEW_REFRESH_BRIDGE_JS,
  APP_VIEW_REFRESH_BRIDGE_PATH,
  injectAppViewRefresh,
} from "./services/guest_app_view_bridge";
import { appNavigationBridgeJs } from "./services/compute_instances/navigation_asset";
import {
  appInfoChipBridgeJs,
  APP_INFO_CHIP_BRIDGE_PATH,
  APP_INFO_PATH,
  injectAppInfoChip,
  publicViewShowsAtoChip,
  resolvePublicAppInfo,
} from "./services/app_info_chip";
import {
  ATO_BRAND_ICON_PATH,
  ATO_BRAND_WORDMARK_PATH,
  ATO_BRAND_WORDMARK_SVG,
  atoBrandIconBytes,
} from "./services/ato_brand_assets";
import { isSameOriginRequest } from "./middleware/same_origin";
import { computeSchemas } from "./db/schema";
import {
  parseStateDelta,
  MAX_STATE_BYTES,
  emptyBrowserState,
  encodeBrowserState,
} from "./services/compute_instances/browser_state";
import {
  INSTANCE_STATE_BRIDGE_PATH,
  instanceAssetHeaders,
  instanceEntryHeaders,
  instanceAssetNamespaceDigest,
  injectCoopPresence,
  injectClaudeStorage,
  injectInstanceState,
  loadInstanceManifest,
  matchesIfNoneMatch,
  prepareInstanceAsset,
  resolveInstanceFile,
} from "./services/compute_instances/delivery";
import {
  runtimeBridgeTags,
  runtimeBridgeResponse,
} from "./services/compute_instances/runtime_bridge_delivery";

import { instanceStateBridgeJs } from "./services/compute_instances/bridge_asset";
import {
  CLAUDE_STORAGE_BRIDGE_JS,
  CLAUDE_STORAGE_BRIDGE_PATH,
} from "./services/compute_instances/claude_storage_bridge";
import {
  MAX_CLAUDE_STORAGE_VALUE_BYTES,
  deleteSharedStorageValue,
  getSharedStorageValue,
  listSharedStorageKeys,
  parseClaudeStorageRequest,
  setSharedStorageValue,
} from "./services/compute_instances/claude_storage";
import {
  COOP_PRESENCE_BRIDGE_JS,
  COOP_PRESENCE_BRIDGE_PATH,
} from "./services/coop_presence/bridge";
import { injectAppRoom } from "./services/app_room/bridge";
import { envFlagOn } from "./services/env_flags";
import {
  instanceRoleFor,
  mayUse,
  type InstanceRole,
} from "./services/compute_instances/members";
import { widgetsForSchema } from "./services/home_widgets/presentation";
import {
  resolveInstanceByHostSlug,
  writeInstanceStateDelta,
  type ResolvedInstance,
} from "./services/compute_instances/instances";
import { hasPrivateMigratedBoard, readAuthoritativeInstanceState } from "./services/data_resources/browser_state_migration";
import { resolveStaticWebDefinition } from "./services/compute_instances/static_definition";
import {
  FIXED_URL_APP_ICON_PATH,
  FIXED_URL_OG_IMAGE_PATH,
  injectFixedUrlPresentation,
  resolveFixedUrlMeta,
  serveFixedUrlAppIcon,
  serveFixedUrlOgImage,
} from "./services/compute_instances/fixed_url";
import { accountStorageQuotaBytes } from "./services/storage_quota";
import {
  platformPorts,
  type AppProxyLaneKind,
} from "./core/platform_ports";
import {
  APP_PROXY_HEADER,
  SURFACE_ACCESS_COOKIE,
  appProxyBaseHost,
  cookieValue,
  stripAtoCredentials,
  type AppProxyHostMatch,
} from "./core/app_proxy_host";
export {
  APP_PROXY_DEFAULT_BASE_HOST,
  APP_PROXY_HEADER,
  SURFACE_ACCESS_COOKIE,
  appProxyBaseHost,
  cookieValue,
  matchAppProxyHost,
  stripAtoCredentials,
} from "./core/app_proxy_host";
export type { AppProxyHostMatch } from "./core/app_proxy_host";

/**
 * How the proxy edge authorizes a binding. CODE allowlist (no DB CHECK):
 *   - 'owner'          — the run owner is the sole authorized subject (default);
 *   - 'public_preview' — anonymous, time-limited Public Preview (ato#1006):
 *                        served WITHOUT a session while active + unexpired.
 */
export const APP_PROXY_ACCESS_MODE_OWNER = "owner";
export const APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW = "public_preview";
export const APP_PROXY_ACCESS_MODE_GUEST = "guest";
export const APP_VIEW_ACCESS_EXCHANGE_PATH = "/__ato/app/access";
/**
 * Submission Wizard Step 4 (ADR-004). The submitting admin is authenticated AND
 * authorized AT THE GATEWAY (an Ato session matching `owner_user_id`), but NO
 * Ato identity is injected upstream: the held app is an UNREVIEWED third-party
 * build, so it must never learn who is looking at it or receive anything it
 * could replay against Ato. `wizardPreviewUpstreamHeaders` strips the Ato
 * cookies, the bearer, the surface assertion AND the builder lease-token header
 * before the request leaves. The upstream is registry-derived, never
 * self-reported, and the binding's `expires_at` is subordinate to the lease.
 */
export const APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW = "wizard_preview";

/**
 * Reserved `run_id` sentinel for a wizard hold. A wizard preview has NO `runs`
 * row (nothing was launched on a runner), but `app_proxy_bindings.run_id` is
 * NOT NULL and every lookup/revoke is run-keyed. This mirrors the existing
 * `preview:<run_id>` owner sentinel precedent: a documented reserved value that
 * can never collide with a real `run_<ULID>`, keeping the existing
 * `idx_app_proxy_bindings_run` index useful with zero migration.
 */
export function wizardPreviewRunSentinel(submissionAttemptId: string): string {
  return `wizard:${submissionAttemptId}`;
}

/**
 * ADR-007: while the owning attempt is in one of these DB-internal statuses the
 * proxy admits NO new request to the held upstream. That refusal is what makes
 * `quiesced{epoch, inflight: 0}` reachable at all — see `evaluateQuiesceDrain`
 * in services/submission_wizard/hold.ts, which grants the ack only after this
 * gate has been in force for the whole drain window. The constant lives HERE,
 * beside the gate that reads it: hold.ts imports this module for the binding
 * helpers, so putting it there would make that import a cycle.
 */
export const QUIESCED_ATTEMPT_STATUSES: readonly string[] = [
  "quiescing",
  "capturing",
];

/**
 * ADR-007, the other half of the quiesce gate: the LONGEST a single admitted
 * wizard_preview exchange may live. Refusing new requests only drains the
 * upstream if what was already admitted is bounded — a WebSocket (Vite/HMR is
 * the common case, not the exotic one), an SSE stream or a long poll opened a
 * second before the capture would otherwise stay attached to the guest through
 * the whole drain window and past it, and `pause_permitted` would go true with
 * traffic genuinely in flight.
 *
 * So for THIS access mode the edge (a) refuses `Upgrade` outright, so no
 * long-lived socket is ever established, (b) dials the upstream under an abort
 * signal armed at this deadline, so time-to-first-byte is bounded too — a slow
 * render or a long poll that never flushes cannot sit in the guest past it —
 * and (c) cuts any response body still streaming when what is LEFT of the same
 * budget runs out. (b) and (c) share one budget, so the whole exchange, not
 * either phase of it, is bounded by this constant.
 * `QUIESCE_DRAIN_WINDOW_MS` (hold.ts) is derived from it; a counted `inflight`
 * would need a Durable Object per binding, which is a transport change under
 * the same semantics.
 */
export const WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS = 5_000;

export const SURFACE_CONNECT_PATH = "/__ato/surface";
export const SURFACE_ACCESS_EXCHANGE_PATH = "/__ato/surface/access";
const surfaceAccessRequestSchema = z.object({
  surface_controls: surfaceOperationalControlsSchema.optional(),
}).strict();


function bridgeOptions(env: AppEnv["Bindings"]) {
  return {
    parentOrigins: frameAncestorOrigins(env),
    shellOrigin: authRecoveryShellOrigin(env.PUBLIC_APP_ORIGIN),
  };
}

export function surfaceAccessCookie(
  token: string,
  maxAgeSeconds: number,
): string {
  const maxAge = Math.max(1, Math.floor(maxAgeSeconds));
  return `${SURFACE_ACCESS_COOKIE}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`;
}

/** Build a JSON response that always carries the app-proxy routing marker. */
export function appProxyJson(
  body: unknown,
  status: number,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      [APP_PROXY_HEADER]: "routed",
      ...extraHeaders,
    },
  });
}

export type BindingServability = "ok" | "pending" | "stopped" | "expired";

/**
 * Classify a binding for serving. `stopped`/`expired` state → that state; an
 * `active` binding past its `expires_at` → `expired`; otherwise `ok`. Any
 * unknown state fails closed as `stopped`.
 */
export function bindingServability(
  binding: AppProxyBinding,
  now: number = Date.now(),
): BindingServability {
  if (binding.state === "stopped") return "stopped";
  if (binding.state === "expired") return "expired";
  if (binding.expiresAt) {
    const exp = Date.parse(binding.expiresAt);
    if (Number.isFinite(exp) && exp <= now) return "expired";
  }
  if (binding.state === "pending") return "pending";
  return binding.state === "active" ? "ok" : "stopped";
}

/** A navigation request from a browser (wants HTML) → redirect, not 401. */
export function isBrowserNavigation(request: Request): boolean {
  const accept = request.headers.get("accept") || "";
  return accept.includes("text/html");
}

/**
 * A top-level document navigation, not an embedded one. Fetch metadata marks
 * iframe/subframe loads (`sec-fetch-dest: iframe`); absent headers keep the
 * pre-Fetch-Metadata behavior so older clients still get the redirect.
 */
export function isTopLevelNavigation(request: Request): boolean {
  const dest = (request.headers.get("sec-fetch-dest") || "").toLowerCase();
  return !dest || dest === "document";
}

/** An error page an iframe can actually render — the nested-settings bug
 *  this replaces pushed the whole PWA into the embed via a 302. The link
 *  targets `_top` so following it leaves the embed and reaches the App's
 *  settings page as a real navigation. */
export function embeddedLaunchRefusedPage(
  settingsUrl: string,
  failureCode: string,
): Response {
  const safeCode = failureCode.replace(/[^a-z0-9_]/gi, "") || "launch_refused";
  const body =
    '<!doctype html><html><head><meta charset="utf-8">' +
    "<title>App unavailable</title>" +
    "<style>body{font-family:system-ui,sans-serif;display:flex;" +
    "align-items:center;justify-content:center;min-height:100vh;margin:0;" +
    "background:#0f172a;color:#e2e8f0}div{max-width:26rem;text-align:center;" +
    "padding:1.5rem}a{color:#93c5fd}</style></head><body><div>" +
    "<p>This app couldn’t start (" +
    safeCode +
    ").</p>" +
    '<p><a href="' +
    settingsUrl +
    '" target="_top" rel="noopener">' +
    "Open app settings</a></p></div></body></html>";
  return new Response(body, {
    status: 503,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      [APP_PROXY_HEADER]: "routed",
    },
  });
}

/** No Run is accepted while the bounded fleet is provisioning. A navigation
 * can retry the same owner-authorized endpoint; ordinary API requests receive
 * a retryable response and never get an HTML redirect. */
export function cpuProvisioningPage(): Response {
  const nonce = crypto.randomUUID();
  return new Response(
    `<!doctype html><html><head><meta charset="utf-8"><title>Starting app</title></head><body>
<p>Preparing an execution slot. This page retries every 5 seconds for up to 10 minutes.</p>
<p>Close this page to stop waiting.</p><script nonce="${nonce}">
const key='ato-cpu-wait:'+location.pathname;
let first=Number(sessionStorage.getItem(key)||Date.now());
sessionStorage.setItem(key,String(first));
if(Date.now()-first<600000)setTimeout(()=>location.reload(),5000);
else{sessionStorage.removeItem(key);document.querySelector('p').textContent='No execution slot became available. Please try again later.';}
</script></body></html>`,
    {
      status: 503,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Retry-After": "5",
        "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; frame-ancestors https://ato.run https://stg-app.ato.run`,
        [APP_PROXY_HEADER]: "routed",
      },
    },
  );
}

/** The run owner is the sole authorized subject for now. `workspace_id` is
 *  stored on the binding for a future workspace-membership check. */
export function authorizeOwner(
  binding: AppProxyBinding,
  userId: string,
): boolean {
  const principal = normalizePrincipal(
    binding.principalType,
    binding.ownerUserId,
  );
  return (
    Boolean(userId) && principal?.type === "user" && principal.id === userId
  );
}

/** Remove one query parameter without reserializing unrelated parameters.
 *
 * `URLSearchParams.delete()` rewrites a naked flag such as `?worker` into
 * `?worker=` even when the deleted parameter is absent. Vite distinguishes
 * those forms for worker-module transforms, so an app proxy must preserve the
 * caller's raw query syntax while removing only Ato's one-time credential.
 */
export function stripQueryParameter(
  search: string,
  parameterName: string,
): string {
  if (!search) return "";
  const kept = search
    .slice(1)
    .split("&")
    .filter((part) => {
      const rawName = part.split("=", 1)[0];
      try {
        return (
          decodeURIComponent(rawName.replace(/\+/g, " ")) !== parameterName
        );
      } catch {
        // Preserve malformed or non-UTF-8 upstream syntax byte-for-byte. It is
        // not equal to Ato's ASCII credential name and belongs to the capsule.
        return true;
      }
    });
  return kept.length > 0 ? `?${kept.join("&")}` : "";
}

/** The physical Host changes at the proxy; keep a same-origin WebSocket
 * handshake consistent with it. Foreign/opaque Origins are never rewritten,
 * so the upstream's own cross-origin rejection still applies. */
function rebaseSameOriginWebSocket(headers: Headers, publicUrl: URL, upstream: URL): void {
  if (headers.get("upgrade")?.toLowerCase() === "websocket" &&
      headers.get("origin") === publicUrl.origin) {
    headers.set("origin", upstream.origin);
  }
}

function setPublicForwardedHeaders(headers: Headers, publicHost: string): void {
  headers.set("x-forwarded-host", publicHost);
  headers.set("x-forwarded-proto", "https");
}

/**
 * Build the upstream request for a 'direct' binding: preserve method, path,
 * query and body; forward headers minus Ato credentials; add X-Forwarded-*.
 * A path prefix on `upstreamUrl` (e.g. Fly `/__ato_app/`) is preserved.
 */
export function buildUpstreamRequest(
  env: AppEnv["Bindings"],
  request: Request,
  upstreamUrl: string,
  publicHost: string,
  injectedHeaders?: HeadersInit,
  /** Bounds the WHOLE upstream exchange, time-to-first-byte included. Set only
   *  for `wizard_preview` (ADR-007); undefined everywhere else. */
  signal?: AbortSignal,
  /** Platform credential cookie names the caller resolved through a port. */
  extraCookieNames: readonly string[] = [],
): Request {
  const base = new URL(upstreamUrl);
  const reqUrl = new URL(request.url);
  const upstreamSearch = stripQueryParameter(
    reqUrl.search,
    APP_VIEW_TOKEN_QUERY,
  );
  const basePrefix =
    base.pathname === "/" ? "" : base.pathname.replace(/\/$/, "");
  const target = `${base.origin}${basePrefix}${reqUrl.pathname}${upstreamSearch}`;

  const headers = new Headers(request.headers);
  stripAtoCredentials(env, headers, extraCookieNames);
  rebaseSameOriginWebSocket(headers, reqUrl, base);
  headers.delete("host"); // fetch derives Host from the target URL
  setPublicForwardedHeaders(headers, publicHost);
  if (injectedHeaders) {
    const injected = new Headers(injectedHeaders);
    injected.forEach((value, name) => headers.set(name, value));
  }

  const method = request.method.toUpperCase();
  const hasBody = method !== "GET" && method !== "HEAD";
  return new Request(target, {
    method,
    headers,
    body: hasBody ? request.body : undefined,
    redirect: "manual",
    ...(signal ? { signal } : {}),
  });
}

/**
 * The fixed callback is the only cross-origin `next` the PWA accepts. The
 * original App path stays inside the callback fragment and is validated again
 * on the App origin before navigation, so neither query input nor a forged
 * `next` can turn sign-in into an open redirect.
 */
function authRecoveryReturnUrl(
  request: Request,
  match: AppProxyHostMatch,
): string {
  const requested = new URL(request.url);
  const callback = new URL(
    AUTH_RECOVERY_CALLBACK_PATH,
    `https://${match.host}`,
  );
  callback.hash = new URLSearchParams({
    mode: "tab",
    return: requested.pathname + requested.search,
  }).toString();
  return callback.toString();
}

/** The first-party sign-in URL. It must stay on the configured shell origin. */
function appProxySignInUrl(env: AppEnv["Bindings"]): URL {
  const shellOrigin =
    authRecoveryShellOrigin(env.PUBLIC_APP_ORIGIN) ?? "https://ato.run";
  const fallback = new URL("/sign-in", shellOrigin);
  const configured = env.APP_PROXY_SIGNIN_URL?.trim();
  if (!configured) return fallback;
  try {
    const candidate = new URL(configured);
    if (
      candidate.origin !== shellOrigin ||
      candidate.username ||
      candidate.password
    ) {
      return fallback;
    }
    return candidate;
  } catch {
    return fallback;
  }
}

/** 302 to ato.run sign-in via the App host's fixed recovery callback. */
function signInRedirect(
  env: AppEnv["Bindings"],
  request: Request,
  match: AppProxyHostMatch,
): Response {
  const location = appProxySignInUrl(env);
  location.searchParams.set("next", authRecoveryReturnUrl(request, match));
  return new Response(null, {
    status: 302,
    headers: {
      location: location.toString(),
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      [APP_PROXY_HEADER]: "routed",
    },
  });
}

/**
 * The callback must load before authentication. It contains no App data; after
 * sign-in it returns to the original same-origin path, where the normal access
 * gate runs again.
 */
function authRecoveryCallbackResponse(request: Request): Response | null {
  const url = new URL(request.url);
  if (
    (request.method !== "GET" && request.method !== "HEAD") ||
    url.pathname !== AUTH_RECOVERY_CALLBACK_PATH
  ) {
    return null;
  }
  return new Response(
    request.method === "HEAD" ? null : AUTH_RECOVERY_CALLBACK_HTML,
    {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
        [APP_PROXY_HEADER]: "routed",
      },
    },
  );
}

export interface MintBindingParams {
  runId: string;
  leaseId: string | null;
  runnerId: string | null;
  workspaceId: string | null;
  ownerUserId: string;
  /** Publicly reachable upstream origin (a validated runner `ready_url`). */
  upstreamUrl: string;
  /** Base host for the minted URL (e.g. `app.ato.run`). */
  baseHost: string;
  /** Optional hard expiry (ISO) for the binding. */
  expiresAt?: string | null;
  /** Embed policy to persist (default `sandboxed`). A binding always fronts an
   *  Ato-controlled origin, so it is never `external_only`. */
  embedPolicy?: BindingEmbedPolicy;
  surfaceDescriptor?: SessionSurfaceDescriptor | null;
}

export interface MintedBinding {
  binding: AppProxyBinding;
  host: string;
  /** User-facing authenticated URL, e.g. `https://01k…xy.app.ato.run/`. */
  appUrl: string;
}

/**
 * Create or refresh the app-proxy binding for a run's ready web session, and
 * return its user-facing `app_url`. Idempotent per run: a run that re-reports
 * ready keeps the SAME host_slug (so `app_url` is stable across retries); only
 * the upstream + liveness are refreshed. The upstream is always 'direct' here.
 */
export async function ensureAppProxyBinding(
  db: ReturnType<typeof createDb>,
  params: MintBindingParams,
  newSlug: () => string = () => ulid().toLowerCase(),
): Promise<MintedBinding> {
  const nowIso = new Date().toISOString();
  const existingRows = await db
    .select()
    .from(appProxyBindings)
    .where(eq(appProxyBindings.runId, params.runId))
    .limit(1);
  const existing = existingRows[0];

  if (existing) {
    const patch = {
      leaseId: params.leaseId,
      runnerId: params.runnerId,
      workspaceId: params.workspaceId,
      ownerUserId: params.ownerUserId,
      principalType: "user",
      upstreamKind: "direct",
      upstreamUrl: params.upstreamUrl,
      state: "active",
      embedPolicy: params.embedPolicy ?? existing.embedPolicy,
      surfaceContractVersion: params.surfaceDescriptor
        ? SESSION_SURFACE_CONTRACT_VERSION
        : existing.surfaceContractVersion,
      surfaceJson: params.surfaceDescriptor
        ? JSON.stringify(params.surfaceDescriptor)
        : existing.surfaceJson,
      updatedAt: nowIso,
      expiresAt: params.expiresAt ?? existing.expiresAt,
    };
    await db
      .update(appProxyBindings)
      .set(patch)
      .where(eq(appProxyBindings.id, existing.id));
    return {
      binding: { ...existing, ...patch },
      host: existing.host,
      appUrl: `https://${existing.host}/`,
    };
  }

  const slug = newSlug();
  const host = `${slug}.${params.baseHost}`;
  const row: NewAppProxyBinding = {
    id: ulid(),
    runId: params.runId,
    leaseId: params.leaseId,
    runnerId: params.runnerId,
    workspaceId: params.workspaceId,
    ownerUserId: params.ownerUserId,
    principalType: "user",
    hostSlug: slug,
    host,
    upstreamKind: "direct",
    upstreamUrl: params.upstreamUrl,
    state: "active",
    embedPolicy: params.embedPolicy ?? "sandboxed",
    surfaceContractVersion: params.surfaceDescriptor
      ? SESSION_SURFACE_CONTRACT_VERSION
      : null,
    surfaceJson: params.surfaceDescriptor
      ? JSON.stringify(params.surfaceDescriptor)
      : null,
    expiresAt: params.expiresAt ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  await db.insert(appProxyBindings).values(row);
  return { binding: row as AppProxyBinding, host, appUrl: `https://${host}/` };
}

export interface PreviewMintBindingParams {
  runId: string;
  /** Reference-only (the capsule the preview run serves); NOT persisted — there
   *  is no capsule column on the binding. Accepted for call-site symmetry. */
  capsuleId?: string | null;
  leaseId: string | null;
  runnerId: string | null;
  /** Publicly reachable upstream origin (the runner's `/__ato_app/` route). */
  /** Null only while a Surface Activation v2 binding is pending. */
  upstreamUrl: string | null;
  /** Base host for the minted URL (e.g. `app.ato.run`). */
  baseHost: string;
  /** Hard expiry (ISO) — the preview control-token / lease expiry. Past it the
   *  binding is a 410 even before revocation. */
  expiresAt: string | null;
  /** Embed policy to persist (default `sandboxed`). */
  embedPolicy?: BindingEmbedPolicy;
  guestId: string;
  surfaceDescriptor: SessionSurfaceDescriptor;
  /** Activation v2 mints a stable host in pending state; legacy defaults active. */
  state?: "pending" | "active";
}

/**
 * Create or refresh the ANONYMOUS Public Preview app-proxy binding for a preview
 * run (ato#1006), and return its user-facing `app_url`. Mirrors
 * {@link ensureAppProxyBinding} but with `access_mode = 'public_preview'`:
 *
 *   - `owner_user_id` carries the reserved sentinel `preview:<run_id>` (NON-NULL
 *     by schema, never used to authorize — the edge bypasses auth for this mode);
 *   - `embed_policy` defaults to `sandboxed` (a preview app is untrusted);
 *   - `state` defaults to `active`; Activation v2 explicitly mints `pending`
 *     until the public reachability probe succeeds;
 *   - the raw runner origin is PRIVATE and never returned in a public payload.
 *
 * Idempotent per run WHILE THE BINDING IS LIVE: a run that already has a
 * `pending`|`active` guest binding keeps that SAME row and host_slug (so
 * `app_url` is stable across the run's own lifecycle), refreshing only the
 * upstream + liveness + expiry.
 *
 * Live-binding preflight: `idx_app_proxy_bindings_live_guest_per_run`
 * (drizzle/0162) allows AT MOST ONE live (`pending`|`active`) guest row per
 * run, so this read-then-write MUST reuse the live row when one exists — a
 * second insert would fail at the DB instead of silently forking the run's
 * public host.
 *
 * TERMINAL ROWS ARE IMMUTABLE (review round 3): `stopped` / `expired` rows are
 * an audit record of a revoked host, exactly as drizzle/0162 states ("the
 * revoked rows are preserved for audit"), and this function never reads, patches
 * or revives one. When a run has no live row, a NEW row with a NEW id and a NEW
 * host_slug is inserted. Reviving a revoked row would silently un-revoke a host
 * the control plane already 410s (and whose guest_app_view_tokens were minted
 * against that binding id), and would rewrite history a takedown audit depends
 * on. No host-stability guarantee is lost: the slug is a fresh random ULID at
 * every mint — never derived from run_id — so a revoked row's host was never
 * reproducible anyway, and the only caller that can meet an existing row is a
 * run still inside its own live lifecycle, which keeps reusing the live row.
 */
export async function ensureGuestPreviewAppProxyBinding(
  db: ReturnType<typeof createDb>,
  params: PreviewMintBindingParams,
  newSlug: () => string = () => ulid().toLowerCase(),
): Promise<MintedBinding> {
  const nowIso = new Date().toISOString();
  const principal = persistedPrincipal({ type: "guest", id: params.guestId });
  // LIVE ONLY. The predicate is byte-identical to
  // `idx_app_proxy_bindings_live_guest_per_run`'s partial predicate, so this
  // read sees exactly the set the index constrains — at most one row. Terminal
  // (`stopped`/`expired`) siblings are deliberately NOT selected: they are the
  // audit record of a revoked host and are never patched back to life.
  const [existing] = await db
    .select()
    .from(appProxyBindings)
    .where(
      and(
        eq(appProxyBindings.runId, params.runId),
        eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_GUEST),
        inArray(appProxyBindings.state, ["pending", "active"]),
      ),
    )
    .limit(1);

  if (existing) {
    const patch = {
      leaseId: params.leaseId,
      runnerId: params.runnerId,
      ownerUserId: principal.ownerId,
      principalType: principal.principalType,
      upstreamKind: "direct",
      upstreamUrl: params.upstreamUrl,
      state: params.state ?? "active",
      accessMode: APP_PROXY_ACCESS_MODE_GUEST,
      embedPolicy: params.embedPolicy ?? existing.embedPolicy,
      surfaceContractVersion: SESSION_SURFACE_CONTRACT_VERSION,
      surfaceJson: JSON.stringify(params.surfaceDescriptor),
      updatedAt: nowIso,
      expiresAt: params.expiresAt ?? existing.expiresAt,
    };
    await db
      .update(appProxyBindings)
      .set(patch)
      .where(eq(appProxyBindings.id, existing.id));
    return {
      binding: { ...existing, ...patch },
      host: existing.host,
      appUrl: `https://${existing.host}/`,
    };
  }

  const slug = newSlug();
  const host = `${slug}.${params.baseHost}`;
  const row: NewAppProxyBinding = {
    id: ulid(),
    runId: params.runId,
    leaseId: params.leaseId,
    runnerId: params.runnerId,
    // Public Preview is not workspace-bound.
    workspaceId: null,
    // Reserved non-null sentinel — never an authorization subject.
    ownerUserId: principal.ownerId,
    principalType: principal.principalType,
    hostSlug: slug,
    host,
    upstreamKind: "direct",
    upstreamUrl: params.upstreamUrl,
    state: params.state ?? "active",
    accessMode: APP_PROXY_ACCESS_MODE_GUEST,
    embedPolicy: params.embedPolicy ?? "sandboxed",
    surfaceContractVersion: SESSION_SURFACE_CONTRACT_VERSION,
    surfaceJson: JSON.stringify(params.surfaceDescriptor),
    expiresAt: params.expiresAt ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  await db.insert(appProxyBindings).values(row);
  return { binding: row as AppProxyBinding, host, appUrl: `https://${host}/` };
}

/**
 * Legacy reader/mint bridge for preview rows created before SPEC-G approval.
 * New guest starts must use ensureGuestPreviewAppProxyBinding.
 */
export async function ensurePublicPreviewAppProxyBinding(
  db: ReturnType<typeof createDb>,
  params: Omit<PreviewMintBindingParams, "guestId" | "surfaceDescriptor">,
  newSlug: () => string = () => ulid().toLowerCase(),
): Promise<MintedBinding> {
  const nowIso = new Date().toISOString();
  const ownerSentinel = `preview:${params.runId}`;
  const [existing] = await db
    .select()
    .from(appProxyBindings)
    .where(
      and(
        eq(appProxyBindings.runId, params.runId),
        eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW),
      ),
    )
    .limit(1);
  if (existing) {
    const patch = {
      leaseId: params.leaseId,
      runnerId: params.runnerId,
      ownerUserId: ownerSentinel,
      principalType: "user",
      upstreamKind: "direct",
      upstreamUrl: params.upstreamUrl,
      state: "active",
      accessMode: APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW,
      embedPolicy: params.embedPolicy ?? existing.embedPolicy,
      updatedAt: nowIso,
      expiresAt: params.expiresAt ?? existing.expiresAt,
    };
    await db
      .update(appProxyBindings)
      .set(patch)
      .where(eq(appProxyBindings.id, existing.id));
    return {
      binding: { ...existing, ...patch },
      host: existing.host,
      appUrl: `https://${existing.host}/`,
    };
  }
  const slug = newSlug();
  const host = `${slug}.${params.baseHost}`;
  const row: NewAppProxyBinding = {
    id: ulid(),
    runId: params.runId,
    leaseId: params.leaseId,
    runnerId: params.runnerId,
    workspaceId: null,
    ownerUserId: ownerSentinel,
    principalType: "user",
    hostSlug: slug,
    host,
    upstreamKind: "direct",
    upstreamUrl: params.upstreamUrl,
    state: "active",
    accessMode: APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW,
    embedPolicy: params.embedPolicy ?? "sandboxed",
    surfaceContractVersion: null,
    surfaceJson: null,
    expiresAt: params.expiresAt ?? null,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  await db.insert(appProxyBindings).values(row);
  return { binding: row as AppProxyBinding, host, appUrl: `https://${host}/` };
}

export interface WizardPreviewMintBindingParams {
  /** `subatt_<ULID>` — the run id is derived from it (reserved sentinel). */
  submissionAttemptId: string;
  /** user.id of the submitting admin — the SOLE authorized viewer. */
  ownerUserId: string;
  /**
   * REGISTRY-DERIVED upstream origin (services/submission_wizard/
   * builder_ingress.ts). Never a value a builder reported: the §3.5 body has no
   * upstream field at all and is `.strict()`.
   */
  upstreamUrl: string;
  baseHost: string;
  /**
   * Hard expiry — ALWAYS subordinate to the lease/hold deadline. The lease
   * sweep revokes explicitly too; this is the belt to that braces, so a binding
   * can never outlive its attempt even if a sweep tick is missed.
   */
  expiresAt: string;
}

/**
 * Create or refresh the wizard-preview app-proxy binding for a held interactive
 * attempt (ADR-004). Idempotent per attempt: re-reporting hold-ready keeps the
 * SAME host_slug (so the admin's URL is stable) and refreshes only the upstream
 * and the deadline. Only ever touches this attempt's own `wizard_preview` row.
 *
 * `owner_user_id` is a REAL user id (the submitting admin), unlike the anonymous
 * preview lanes — the edge authenticates and authorizes against it, so an
 * unlisted, unreviewed submission is never anonymously reachable.
 */
export async function ensureWizardPreviewAppProxyBinding(
  db: ReturnType<typeof createDb>,
  params: WizardPreviewMintBindingParams,
  newSlug: () => string = () => ulid().toLowerCase(),
): Promise<MintedBinding> {
  const nowIso = new Date().toISOString();
  const runId = wizardPreviewRunSentinel(params.submissionAttemptId);
  const [existing] = await db
    .select()
    .from(appProxyBindings)
    .where(
      and(
        eq(appProxyBindings.runId, runId),
        eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW),
      ),
    )
    .limit(1);
  if (existing) {
    const patch = {
      ownerUserId: params.ownerUserId,
      principalType: "user",
      upstreamKind: "direct",
      upstreamUrl: params.upstreamUrl,
      state: "active",
      accessMode: APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW,
      embedPolicy: "sandboxed",
      updatedAt: nowIso,
      expiresAt: params.expiresAt,
    };
    await db
      .update(appProxyBindings)
      .set(patch)
      .where(eq(appProxyBindings.id, existing.id));
    return {
      binding: { ...existing, ...patch },
      host: existing.host,
      appUrl: `https://${existing.host}/`,
    };
  }
  const slug = newSlug();
  const host = `${slug}.${params.baseHost}`;
  const row: NewAppProxyBinding = {
    id: ulid(),
    runId,
    leaseId: null,
    runnerId: null,
    workspaceId: null,
    ownerUserId: params.ownerUserId,
    principalType: "user",
    hostSlug: slug,
    host,
    upstreamKind: "direct",
    upstreamUrl: params.upstreamUrl,
    state: "active",
    accessMode: APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW,
    // An unreviewed third-party build is never trusted-unsandboxed.
    embedPolicy: "sandboxed",
    surfaceContractVersion: null,
    surfaceJson: null,
    expiresAt: params.expiresAt,
    createdAt: nowIso,
    updatedAt: nowIso,
  };
  await db.insert(appProxyBindings).values(row);
  return { binding: row as AppProxyBinding, host, appUrl: `https://${host}/` };
}

/**
 * Push a held attempt's wizard-preview binding deadline forward (§3.2 renew).
 *
 * The binding is minted at min(lease, hold), and the lease TTL (300s) is far
 * shorter than the hold TTL (1800s), so without this the preview host would
 * answer `410 app_proxy_binding_expired` five minutes into a thirty-minute hold
 * while the hold itself stayed perfectly healthy. The caller passes the same
 * min(lease, hold) it just wrote to the attempt, so the binding stays
 * subordinate to both.
 *
 * Scoped exactly like the revoke: this attempt's sentinel run id + the wizard
 * access mode + `active` only, so it can never revive a revoked binding (a
 * `source_lost` report or a sweep stopped it deliberately) nor touch a real
 * run's row.
 */
export async function refreshWizardPreviewBindingExpiry(
  db: ReturnType<typeof createDb>,
  submissionAttemptId: string,
  expiresAt: string,
): Promise<void> {
  await db
    .update(appProxyBindings)
    .set({ expiresAt, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(
          appProxyBindings.runId,
          wizardPreviewRunSentinel(submissionAttemptId),
        ),
        eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW),
        eq(appProxyBindings.state, "active"),
      ),
    );
}

/**
 * Revoke an interactive attempt's wizard-preview binding(s). BINDING TTL IS
 * SUBORDINATE TO THE LEASE: every path that ends a lease — terminal ack, lease
 * sweep, hold expiry — calls this, so a dead lease can never leave a reachable
 * preview host behind. Idempotent (only touches `active` rows) and scoped to
 * this attempt's sentinel run id + the wizard access mode, so it can never
 * disturb a real run's binding.
 */
export async function revokeWizardPreviewBindingsForAttempt(
  db: ReturnType<typeof createDb>,
  submissionAttemptId: string,
  toState: "stopped" | "expired" = "stopped",
): Promise<void> {
  await db
    .update(appProxyBindings)
    .set({ state: toState, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(
          appProxyBindings.runId,
          wizardPreviewRunSentinel(submissionAttemptId),
        ),
        eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW),
        eq(appProxyBindings.state, "active"),
      ),
    );
}

/** Look up the most recent binding for a run (one row per run today). Used by
 *  status payloads to report the session's persisted embed policy. */
export async function lookupBindingForRun(
  db: ReturnType<typeof createDb>,
  runId: string,
): Promise<AppProxyBinding | null> {
  const rows = await db
    .select()
    .from(appProxyBindings)
    .where(eq(appProxyBindings.runId, runId))
    .limit(1);
  return rows[0] ?? null;
}

/** Look up the newest binding that can still serve traffic for a run. Status
 * payloads must never mint apparently-fresh access from stopped or expired
 * audit rows. */
export async function lookupLiveBindingForRun(
  db: ReturnType<typeof createDb>,
  runId: string,
  now: string = new Date().toISOString(),
): Promise<AppProxyBinding | null> {
  const rows = await db
    .select()
    .from(appProxyBindings)
    .where(
      and(
        eq(appProxyBindings.runId, runId),
        eq(appProxyBindings.state, "active"),
        or(
          isNull(appProxyBindings.expiresAt),
          gt(appProxyBindings.expiresAt, now),
        ),
      ),
    )
    .orderBy(desc(appProxyBindings.updatedAt), desc(appProxyBindings.createdAt))
    .limit(1);
  return rows[0] ?? null;
}

/** Look up a binding by its unique host_slug. */
export async function lookupBindingBySlug(
  db: ReturnType<typeof createDb>,
  hostSlug: string,
): Promise<AppProxyBinding | null> {
  const rows = await db
    .select()
    .from(appProxyBindings)
    .where(eq(appProxyBindings.hostSlug, hostSlug))
    .limit(1);
  return rows[0] ?? null;
}

/**
 * Revoke a run's live app-proxy binding(s) — flip `pending|active` → `stopped`
 * (run cancelled) or `expired` (TTL elapsed). After this, the edge serves 410
 * for the host (see {@link bindingServability}). Idempotent: only touches rows
 * still live, so re-revoking or revoking a never-bound run is a no-op. The
 * host_slug is preserved (the row is kept for audit, not deleted).
 */
export async function revokeAppProxyBindingForRun(
  db: ReturnType<typeof createDb>,
  runId: string,
  toState: "stopped" | "expired" = "stopped",
): Promise<void> {
  await db
    .update(appProxyBindings)
    .set({ state: toState, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(appProxyBindings.runId, runId),
        inArray(appProxyBindings.state, ["pending", "active"]),
      ),
    );

  // P4-A: the two routing systems retire together.
  //
  // Every teardown path in the codebase already funnels through this function
  // — owner stop, TTL expiry, reconciliation, cleanup sweeps — so the detach
  // belongs here rather than at ten call sites that could each forget. A Run's
  // binding going away while its runtime route stayed `ready` would leave a
  // stable Instance URL pointing at a process that is being torn down.
  //
  // Detaching does NOT touch the endpoint: the URL outlives every Run that
  // ever served it, which is the whole point of the split.
  await detachRoutesForRun(db, runId);
}

/**
 * ADR-007: is the attempt behind this wizard_preview binding currently draining
 * for a capture? Keyed on the reserved `wizard:<subatt_>` run id, so it is one
 * indexed read and can never match a real run. Fail-closed on a malformed
 * sentinel (treated as NOT quiescing only when the id cannot be parsed at all —
 * such a row cannot have an attempt to quiesce for).
 */
async function wizardPreviewIsQuiescing(
  db: ReturnType<typeof createDb>,
  runId: string,
): Promise<boolean> {
  const prefix = "wizard:";
  if (!runId.startsWith(prefix)) return false;
  const attemptId = runId.slice(prefix.length);
  if (!attemptId) return false;
  const [row] = await db
    .select({ status: capsuleSubmissionAttempts.status })
    .from(capsuleSubmissionAttempts)
    .where(eq(capsuleSubmissionAttempts.id, attemptId))
    .limit(1);
  return row ? QUIESCED_ATTEMPT_STATUSES.includes(row.status) : false;
}

/** Injectable seams (default to the real implementations in production); lets
 *  tests drive the auth + proxy branches without forging Better Auth sessions
 *  or reaching a live upstream. */
export interface AppProxyDeps {
  resolveSession?: typeof getSessionFromRequest;
  /** Better Auth's view before the access-grant recheck (auth recovery). */
  resolveRawSession?: typeof getBetterAuthSessionFromRequest;
  /**
   * This viewer's role on the Instance. Defaults to `instanceRoleFor`, the
   * per-Instance membership answer.
   *
   * A self-hosted installation shares an App with an organization instead of
   * materializing a membership row for every member, so its gateway resolves a
   * current member of that organization as an editor here. Hosted call sites
   * pass nothing and keep the membership-only answer.
   */
  resolveInstanceRole?: (
    db: ReturnType<typeof createDb>,
    input: { instanceId: string; userId: string },
  ) => Promise<InstanceRole | null>;
  /**
   * How a Static Web App's browser storage is persisted on this proxy.
   *
   * `"session"` keeps it in the viewer's own browser: the injected state-sync
   * meta carries `persistence: "session"`, the InstanceState bridge mirrors
   * nothing and `sync()` resolves, and no `/__ato/instance-state/` request is
   * made. Hosted call sites pass nothing and keep the Instance-level mirror
   * exactly as it was.
   */
  browserStatePersistence?: "session";
  fetchUpstream?: (request: Request) => Promise<Response>;
  /** Test seam for the cold-wake boundary and its execution-owner input. */
  ensureReadyRoute?: typeof ensureReadyRoute;
  /** Authenticated pixel-stream only. No default signer is installed: until
   * key distribution is configured by the composition root, the gateway path
   * fails closed with 503 instead of forwarding a user cookie/token. */
  surfaceAssertion?: {
    signer: SurfaceAssertionSigner;
    validator: SurfaceAssertionValidator;
    kid: string;
    ttlSeconds?: number;
    nowSeconds?: () => number;
    newJti?: () => string;
  };
}

/**
 * Bound the lifetime of a proxied response body (ADR-007).
 *
 * Relays `body` until it ends or `deadlineMs` elapses, whichever comes first;
 * on the deadline the upstream read is cancelled and the client sees a
 * truncated-but-well-formed body. Used ONLY for `wizard_preview`, where an
 * exchange that outlives the drain window would defeat the quiesce ack — every
 * other access mode streams unbounded exactly as before.
 *
 * The deadline is armed at CONSTRUCTION, not inside `pull`. `pull` is
 * demand-driven: a client that stops reading (backpressure, a paused tab, a
 * dead TCP peer) is never pulled from again, so a `pull`-local timer would
 * never be armed and the upstream connection would stay attached to the held
 * guest indefinitely — precisely the case the drain window must exclude.
 */
export function withStreamDeadline(
  body: ReadableStream<Uint8Array> | null,
  deadlineMs: number,
): ReadableStream<Uint8Array> | null {
  if (!body) return null;
  const reader = body.getReader();
  const deadline = Date.now() + deadlineMs;
  let cut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  /** Detach from the guest and end the client's body, once and idempotently. */
  const cutOff = (controller: ReadableStreamDefaultController<Uint8Array>) => {
    if (cut) return;
    cut = true;
    clearTimeout(timer);
    void reader.cancel().catch(() => undefined);
    try {
      controller.close();
    } catch {
      // Already closed/errored by the other path — nothing to do.
    }
  };
  return new ReadableStream<Uint8Array>({
    start(controller) {
      timer = setTimeout(
        () => cutOff(controller),
        Math.max(0, deadline - Date.now()),
      );
    },
    async pull(controller) {
      if (cut) return;
      if (Date.now() >= deadline) {
        cutOff(controller);
        return;
      }
      try {
        const next = await reader.read();
        // The construction-time timer may have fired while this read was
        // pending; the stream is already closed, so enqueue nothing.
        if (cut) return;
        if (next.done) {
          cut = true;
          clearTimeout(timer);
          controller.close();
          return;
        }
        controller.enqueue(next.value);
      } catch (error) {
        if (cut) return;
        cut = true;
        clearTimeout(timer);
        await reader.cancel().catch(() => undefined);
        controller.error(error);
      }
    },
    cancel(reason) {
      cut = true;
      clearTimeout(timer);
      void reader.cancel(reason).catch(() => undefined);
    },
  });
}

/**
 * Dial the upstream under a hard time-to-first-byte bound (ADR-007).
 *
 * `fetch` alone is unbounded until headers arrive: a slow render, a long poll
 * or an SSE endpoint that never flushes a first byte would keep executing
 * inside the held guest across the whole drain window, and `pause_permitted`
 * would go true over live traffic. The request carries the abort signal (so
 * aborting really detaches the connection) AND the wait is raced, so an
 * upstream implementation that ignores the signal still cannot outlive the
 * bound. The timer is cleared once headers are in — from there the body relay
 * owns the remaining budget, and an abort mid-body would corrupt the relay
 * rather than truncate it cleanly.
 */
export async function fetchUpstreamWithinDeadline(
  fetchUpstream: (request: Request) => Promise<Response>,
  buildRequest: (signal: AbortSignal) => Request,
  deadlineMs: number,
): Promise<Response | "deadline"> {
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const pending: Promise<Response | "deadline"> = fetchUpstream(
    buildRequest(controller.signal),
  ).catch((error) => {
    if (controller.signal.aborted) return "deadline" as const;
    throw error;
  });
  try {
    const expired = new Promise<"deadline">((resolve) => {
      timer = setTimeout(() => {
        controller.abort();
        resolve("deadline");
      }, deadlineMs);
    });
    const raced = await Promise.race([pending, expired]);
    if (raced === "deadline") {
      // Belt to the abort's braces: if the upstream ignored the signal and
      // answers anyway, drop its body so nothing stays attached to the guest.
      void pending
        .then((late) => {
          if (late !== "deadline")
            void late.body?.cancel().catch(() => undefined);
        })
        .catch(() => undefined);
    }
    return raced;
  } finally {
    clearTimeout(timer);
  }
}

/** The proxy-origin proof for one upstream dial, or a refusal.
 *
 *  Minted per request (never cached): the assertion is bound to exactly this
 *  run/lease/runner and lives 60s, so a reused slot — an existing ready lease
 *  serving a new request — gets a fresh one every time.
 *
 *  A binding with no runner scope (a Fly app URL) has nothing to gate and
 *  dials unsigned. A Runner binding that cannot be signed is only dialable
 *  when that Runner has no public ingress; anything reachable from the
 *  internet is refused here instead of being forwarded unsigned. */
async function resolveBindingRunAssertion(
  db: ReturnType<typeof createDb>,
  env: AppEnv["Bindings"],
  binding: Pick<AppProxyBinding, "runId" | "leaseId" | "runnerId">,
): Promise<{ ok: true; assertion: string | null } | { ok: false }> {
  const assertion =
    binding.runnerId && binding.leaseId
      ? await mintRunnerHttpAssertion(env, {
          runId: binding.runId,
          leaseId: binding.leaseId,
          runnerId: binding.runnerId,
        })
      : null;
  // Only a run/lease-scoped binding is a Runner gate. A legacy managed binding
  // carries a runner id but no lease: it predates the gate and its upstream is
  // a Fly app URL, not a Runner slot, so it keeps dialling as before.
  return resolveRunnerForwardAssertion(db, {
    runnerId: binding.leaseId ? binding.runnerId : null,
    assertion,
  });
}

/** Proxy an authorized request to the binding's direct upstream. Streams the
 *  response and passes WebSocket upgrades through — except under a
 *  `streamDeadlineMs`, which is the wizard-preview bound on the WHOLE exchange
 *  (dial + relay) and admits neither a socket, an unbounded wait for headers,
 *  nor an unbounded body. */
async function proxyToDirectUpstream(
  env: AppEnv["Bindings"],
  request: Request,
  binding: AppProxyBinding,
  publicHost: string,
  fetchUpstream: (request: Request) => Promise<Response>,
  frameAncestors: string[],
  surfaceAssertion?: string,
  streamDeadlineMs?: number,
  runAssertion?: string | null,
): Promise<Response> {
  // Resolved once per direct dial: the platform's credential cookie names are
  // stripped by the same filter as the core session cookies.
  const extraCookieNames =
    await platformPorts().anonymousTrial.credentialCookieNames(env);
  const buildProxyReq = (signal?: AbortSignal) => {
    const injected: Record<string, string> = {};
    if (surfaceAssertion) injected[SURFACE_ASSERTION_HEADER] = surfaceAssertion;
    // The runner-side gate proof: this request already passed the proxy's
    // auth boundary. Without it a direct hit on the slot host is
    // indistinguishable from a proxied one.
    if (runAssertion) injected[RUN_HTTP_ASSERTION_HEADER] = runAssertion;
    const proxyReq = buildUpstreamRequest(
      env,
      request,
      binding.upstreamUrl as string,
      publicHost,
      Object.keys(injected).length ? injected : undefined,
      signal,
      extraCookieNames,
    );
    if (surfaceAssertion) {
      // A pixel gateway receives only the short-lived internal assertion. No raw
      // browser cookie (Ato or otherwise) crosses the trust boundary.
      proxyReq.headers.delete("cookie");
    }
    return proxyReq;
  };

  // ADR-007: under a stream deadline the bound covers the WHOLE exchange —
  // time-to-first-byte plus body relay — so an exchange admitted an instant
  // before a quiesce is genuinely over once the drain window has elapsed.
  const exchangeDeadline =
    streamDeadlineMs === undefined ? undefined : Date.now() + streamDeadlineMs;
  const dialled =
    streamDeadlineMs === undefined
      ? await fetchUpstream(buildProxyReq())
      : await fetchUpstreamWithinDeadline(
          fetchUpstream,
          buildProxyReq,
          streamDeadlineMs,
        );
  if (dialled === "deadline") {
    return appProxyJson({ error: "app_proxy_upstream_timeout" }, 504, {
      "cache-control": "no-store",
    });
  }
  const upstream = dialled;

  // WebSocket upgrade (Vite/HMR, live apps): pass the socket straight through.
  // Never under a stream deadline: an unbounded socket is exactly what that
  // deadline exists to exclude, and the caller has already refused the upgrade
  // request — this is the belt to that braces (an upstream that answers 101 to
  // a non-upgrade request must not slip one past us).
  if (upstream.webSocket) {
    if (streamDeadlineMs !== undefined) {
      // The socket is never accepted, so it is never attached to anything and
      // the runtime tears it down with the request.
      return appProxyJson({ error: "app_proxy_upgrade_not_supported" }, 501);
    }
    // Preserve the runtime-owned upgrade response. Re-wrapping only its
    // WebSocket handle detaches the upstream fetch response lifecycle and can
    // close an otherwise healthy long-lived surface shortly after the Worker
    // returns.
    return upstream;
  }

  const headers = new Headers(upstream.headers);
  headers.set(APP_PROXY_HEADER, "routed");
  if (binding.accessMode === APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW) {
    // Every new request must pass the binding's stop/expiry gate.
    headers.set("cache-control", "no-store");
  }
  // Framing gate: decide who may iframe this session. Replaces any upstream
  // frame-ancestors / X-Frame-Options so the PWA console works (or is denied)
  // per the binding's persisted embed policy.
  applyEmbedFramingHeaders(
    headers,
    (binding.embedPolicy as EmbedPolicy) ?? "sandboxed",
    frameAncestors,
  );
  return new Response(
    exchangeDeadline === undefined
      ? upstream.body
      : // The relay inherits what is LEFT of the exchange budget, never a fresh
        // one — otherwise a slow first byte plus a slow body could reach twice
        // the deadline the drain window is derived from.
        withStreamDeadline(
          upstream.body,
          Math.max(0, exchangeDeadline - Date.now()),
        ),
    {
      status: upstream.status,
      statusText: upstream.statusText,
      headers,
    },
  );
}

/**
 * Handle a request to an app-proxy session host. See the module header for the
 * full lifecycle.
 */
/**
 * Reserved path, on the INSTANCE host only, that the State lane bridge posts
 * its `localStorage` deltas to. It is served here rather than on
 * `api.ato.run` so the write is same-origin with the document that produced
 * it: no CORS, no third-party cookie, and the origin check below is exact.
 */
export const INSTANCE_STATE_PATH = "/__ato/instance-state/local-storage";
/** COOP Presence WebSocket + bridge asset (shared_instance, ephemeral). */
export const COOP_PRESENCE_PATH = "/__ato/coop-presence";
/** Claude Artifact-compatible, ComputeInstance-scoped shared KV state. */
export const CLAUDE_STORAGE_PATH = "/__ato/instance-state/claude-storage";
/** App Room v0: per-instance realtime lane (WS + REST + injected SDK asset). */
export const APP_ROOM_PATH = "/__ato/app-room";
export const APP_ROOM_BRIDGE_ASSET_PATH = "/__ato/app-room-v1.js";
/** Plaza NPC conversation paths (App Room lane, platform-served). */
export const NPC_CHAT_PATH = `${APP_ROOM_PATH}/npc/chat`;
export const NPC_END_PATH = `${APP_ROOM_PATH}/npc/end`;
/** Public catalogue card projection (platform-served). */
export const CATALOG_CARDS_PATH = "/__ato/catalog/cards";

/** Exchange a one-time view grant before framing a clean URL. Both Instance
 * and Run hosts enforce the same origin/method/cookie boundary. */
async function exchangeAppViewAccess(
  request: Request,
  env: AppEnv["Bindings"],
  consume: (
    token: string,
  ) => Promise<{ ok: false } | { ok: true; cookie: string; expiresAt: string }>,
): Promise<Response> {
  const origin = request.headers.get("origin");
  if (
    !origin ||
    !new Set([
      `https://${new URL(request.url).host}`,
      ...frameAncestorOrigins(env),
    ]).has(origin)
  )
    return appProxyJson({ error: "app_view_origin_forbidden" }, 403);
  const headers = {
    "access-control-allow-origin": origin,
    "access-control-allow-credentials": "true",
    vary: "Origin",
    "cache-control": "no-store",
    "referrer-policy": "no-referrer",
    [APP_PROXY_HEADER]: "routed",
  };
  if (request.method === "OPTIONS")
    return new Response(null, {
      status: 204,
      headers: {
        ...headers,
        "access-control-allow-methods": "POST",
        "access-control-allow-headers": "authorization",
        "access-control-max-age": "60",
      },
    });
  if (request.method !== "POST")
    return appProxyJson(
      { error: "app_view_exchange_method_not_allowed" },
      405,
      { ...headers, allow: "POST" },
    );
  const authorization = request.headers.get("authorization") ?? "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7).trim()
    : "";
  const consumed = token ? await consume(token) : { ok: false as const };
  if (!consumed.ok)
    return appProxyJson(
      { error: "app_view_token_invalid_or_replayed" },
      403,
      headers,
    );
  const maxAge = Math.max(
    1,
    Math.floor((Date.parse(consumed.expiresAt) - Date.now()) / 1_000),
  );
  return new Response(null, {
    status: 204,
    headers: {
      ...headers,
      "set-cookie": appViewCookie(consumed.cookie, maxAge),
    },
  });
}
/** App-facing Data Resource creation, scoped to the resolved Instance host. */
const APP_DATA_RESOURCES_PATH = "/__ato/data-resources";

/** Same error envelope for every bridge endpoint (shared DataResourceError). */
function dataPortBridgeFailure(error: unknown): Response {
  return appProxyJson(
    {
      error: (error as { code?: string }).code ?? "data_port_request_invalid",
    },
    (error as { status?: number }).status ?? 400,
  );
}

function workspaceInvitePage(status: number, name: string | null, joined = false) {
  const valid = status === 200;
  const safeName = (name || "共有ワークスペース").replace(/[&<>]/g, character =>
    character === "&" ? "&amp;" : character === "<" ? "&lt;" : "&gt;");
  return new Response(`<!doctype html><html lang="ja"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Task Board · ワークスペースへの招待</title>
    <style>
    body{margin:0;background:#f5f6f7;color:#1b2430;font:16px/1.6 system-ui,sans-serif}
    main{box-sizing:border-box;max-width:32rem;margin:8vh auto;padding:1.5rem;background:white;border:1px solid #dbe0e5;border-radius:12px}
    h1{font-size:1.4rem;margin:0}p{overflow-wrap:anywhere}button{min-height:44px;padding:.55rem 1rem;border:0;border-radius:8px;background:#00645f;color:white;font:inherit;font-weight:600;cursor:pointer}
    button:focus-visible{outline:2px solid #00645f;outline-offset:3px}
    @media(max-width:36rem){main{margin:1rem}}
    </style>
    <main><h1>${valid ? "ワークスペースへの招待" : "招待を開けませんでした"}</h1>
    ${valid ? `<p><strong>${safeName}</strong>${joined ? " に参加済みです。" :
      " への招待が届いています。参加すると、このワークスペースのタスクとメンバーが見られるようになります。Personal のタスクは共有されません。"}</p>
    <form method="post"><button>${joined ? "ワークスペースを開く" : "参加する"}</button></form>` :
      `<p>${status >= 500 ? "参加処理を完了できませんでした。招待リンクをもう一度開いてください。" :
        "招待されたアカウントでログインしているか確認してください。リンクが無効になっている場合は、新しい招待リンクを発行してもらってください。"}</p>`}
    </main></html>`, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "private, no-store",
      "referrer-policy": "no-referrer",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
      "x-content-type-options": "nosniff",
      [APP_PROXY_HEADER]: "routed",
    },
  });
}

/** The App says read/write; the store calls a write capability read_write. */
function dataPortAccess(access: "read" | "write"): "read" | "read_write" {
  return access === "write" ? "read_write" : "read";
}

/** The App never names a Protocol: it is derived from its declared Ports. */
const appDataResourceRequest = z
  .object({
    display_name: z.string().trim().min(1).max(200),
    document: z.unknown().default({}),
  })
  .strict();

const dataPortConnectRequest = z
  .object({
    resource_id: z.string().min(1).max(200),
    expected_epoch: z.number().int().nonnegative(),
    access: z.enum(["read", "write"]),
    // Optional statement of the declared operations the App intends to use.
    // It must match the Port's declaration. The owner's operation grant can
    // further restrict what the binding may invoke.
    operations: z.array(operationName).max(32).optional(),
  })
  .strict();

const dataPortConnectionRequest = z
  .object({ expected_epoch: z.number().int().nonnegative().optional() })
  .strict();

/**
 * Create an independent Resource on behalf of the person using this App.
 *
 * The Protocol comes from the Ports this Instance declares — the request body
 * has no Protocol field at all, and the strict schema refuses one rather than
 * ignoring it. An Instance that declares more than one Protocol has no single
 * answer, so creation fails closed instead of guessing; an Instance with no
 * declared Port falls back to the document store's default label. The Resource
 * is owned by the person (not the App): removing the App leaves the data.
 */
async function createAppDataResource(
  db: D1Database,
  actor: { userId: string },
  instanceId: string,
  body: z.infer<typeof appDataResourceRequest>,
) {
  const requirements = await dataRequirements(db, actor, instanceId);
  const protocols = [
    ...new Set(requirements.requirements.map((port) => port.protocol_ref)),
  ];
  if (protocols.length > 1)
    throw new DataResourceError("data_protocol_ambiguous", 400);
  return createResource(db, actor, {
    displayName: body.display_name,
    document: body.document,
    protocol: protocols[0] ?? JSON_DOCUMENT_PROTOCOL,
  });
}

/**
 * Personal Apps v0 edge.
 *
 * Serves ONE owner their own ComputeInstance: the immutable Static Web
 * artifact named by the instance's schema, with that instance's state injected
 * into the entry document, plus the reserved endpoint the bridge writes back
 * to.
 *
 * Nothing here proxies to an upstream — a static personal App has no Runner —
 * so none of the credential-stripping the Run lane needs applies. The only
 * Ato credential in play is the owner's own session, and it never leaves the
 * edge: the bytes handed to the browser are artifact bytes plus that owner's
 * own data.
 */
export async function handleComputeInstanceRequest(
  request: Request,
  env: AppEnv["Bindings"],
  ctx: ExecutionContext,
  db: ReturnType<typeof createDb>,
  match: AppProxyHostMatch,
  resolved: ResolvedInstance,
  deps: {
    resolveSession: NonNullable<AppProxyDeps["resolveSession"]>;
    resolveRawSession?: AppProxyDeps["resolveRawSession"];
    /** Overrides the per-Instance membership role lookup (self-hosted sharing). */
    resolveInstanceRole?: AppProxyDeps["resolveInstanceRole"];
    /** How this gateway persists a Static Web App's browser storage. */
    browserStatePersistence?: AppProxyDeps["browserStatePersistence"];
    /** Revalidated, isolated Public guest; never account authority. */
    publicEmbedAuthority?: GuestInviteAppAuthority;
    ensureReadyRoute?: typeof ensureReadyRoute;
    fetchUpstream?: NonNullable<AppProxyDeps["fetchUpstream"]>;
  },
): Promise<Response> {
  const runtimeAsset = await runtimeBridgeResponse(request, bridgeOptions(env));
  if (runtimeAsset) return runtimeAsset;
  const { instance, schema } = resolved;

  // A slug is never reissued, so a link to a removed App can only ever mean
  // "this is gone" — never "this is now somebody else's App".
  if (instance.status === "deleted") {
    return appProxyJson({ error: "compute_instance_deleted" }, 410);
  }
  // P4-E, wake vs delete: an instance on its way out must never be woken.
  // Starting a Run for it would materialize state that is being destroyed, and
  // the Run would outlive the App it belongs to. 410, not 503: this is not
  // going to succeed on retry.
  if (instance.status === "deleting") {
    return appProxyJson({ error: "compute_instance_deleting" }, 410);
  }
  // Uninstalled: the data is kept for the owner, but the App is not in their
  // Library and must not run or be read through its URL until it is added
  // back. Not 404: the address is still theirs.
  if (instance.libraryRemovedAt) {
    // Never cacheable: unlike deletion this is reversible, and a browser that
    // kept this 410 would keep refusing the App after it is added back.
    return appProxyJson({ error: "compute_instance_uninstalled" }, 410, {
      "cache-control": "no-store",
    });
  }

  const url = new URL(request.url);

  // Public Discover Try: immutable, content-addressed bytes are shared by
  // every visitor. The platform owns that lane; a self-hosted installation
  // never mints a Try Instance, so the default answers null and the request
  // continues on the authenticated lane below exactly as it did before.
  const platformAsset = await platformPorts().appProxyAssets.asset({
    request,
    env,
    ctx,
    db,
    instance: { id: instance.id, ownerUserId: instance.ownerUserId },
    schema,
    url,
  });
  if (platformAsset) return platformAsset;

  if (url.pathname === APP_VIEW_ACCESS_EXCHANGE_PATH) {
    return exchangeAppViewAccess(request, env, (rawToken) =>
      consumeGuestInviteAppViewToken(env.DB, {
        instanceId: instance.id,
        rawToken,
        nowIso: new Date().toISOString(),
      }),
    );
  }

  // Auth recovery's own assets are static and carry nothing about the App, so
  // they are served before authentication: the callback page is exactly what a
  // browser without a session has to be able to load.
  if (
    (request.method === "GET" || request.method === "HEAD") &&
    url.pathname === AUTH_RECOVERY_BRIDGE_PATH
  ) {
    return new Response(
      request.method === "HEAD"
        ? null
        : authRecoveryBridgeJs(authRecoveryShellOrigin(env.PUBLIC_APP_ORIGIN)),
      {
        headers: {
          "content-type": "text/javascript; charset=utf-8",
          "cache-control": "private, no-store",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
          [APP_PROXY_HEADER]: "routed",
        },
      },
    );
  }
  const authRecoveryCallback = authRecoveryCallbackResponse(request);
  if (authRecoveryCallback) return authRecoveryCallback;

  // A one-time Public credential is consumed before account membership is
  // considered. This keeps signed-in and signed-out recipients on the same
  // Public path and strips the credential from the URL in both cases.
  const rawToken = deps.publicEmbedAuthority ? null : url.searchParams.get(APP_VIEW_TOKEN_QUERY);
  if (rawToken) {
    const consumed = await timeRequest(env.DB, "token_exchange", () =>
      consumeGuestInviteAppViewToken(env.DB, {
        instanceId: instance.id,
        rawToken,
        nowIso: new Date().toISOString(),
      }),
    );
    if (!consumed.ok) {
      return appProxyJson(
        { error: "app_view_token_invalid_or_replayed" },
        403,
        { "cache-control": "no-store", "referrer-policy": "no-referrer" },
      );
    }
    const maxAgeSeconds = Math.max(
      1,
      Math.floor((Date.parse(consumed.expiresAt) - Date.now()) / 1_000),
    );
    url.search = stripQueryParameter(url.search, APP_VIEW_TOKEN_QUERY);
    return new Response(null, {
      status: 303,
      headers: {
        location: url.toString(),
        "set-cookie": appViewCookie(consumed.cookie, maxAgeSeconds),
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
        [APP_PROXY_HEADER]: "routed",
      },
    });
  }

  const session = deps.publicEmbedAuthority ? null : await timeRequest(env.DB, "account_session", () =>
    deps.resolveSession(
      env,
      request.url,
      withSessionCookieFromBearer(request.headers, env),
    ),
  );
  // The intended recipient has no Instance access until they accept. Only
  // this reserved route can run before the normal membership check.
  if (url.pathname === WORKSPACE_INVITE_PATH) {
    if (!envFlagOn(env.DATA_RESOURCES_ENABLED) || deps.publicEmbedAuthority)
      return workspaceInvitePage(404, null);
    if (request.method !== "GET" && request.method !== "POST")
      return workspaceInvitePage(405, null);
    const accept = request.method === "POST";
    if (accept && !isSameOriginRequest(request.url, request.headers))
      return workspaceInvitePage(403, null);
    if (!session?.user?.id || !session.session?.id)
      return accept ? workspaceInvitePage(401, null) : signInRedirect(env, request, match);
    try {
      const invite = await openWorkspaceInvite(env, db,
        { userId: session.user.id, sessionId: session.session.id },
        instance.id, url.searchParams.get("invite") ?? "", accept);
      if (!accept) return workspaceInvitePage(200, invite.name, invite.joined);
      const destination = new URL("/", url);
      destination.searchParams.set("workspace", invite.resource);
      return new Response(null, {
        status: 303,
        headers: {
          location: destination.toString(),
          "cache-control": "private, no-store",
          "referrer-policy": "no-referrer",
          [APP_PROXY_HEADER]: "routed",
        },
      });
    } catch (error) {
      return workspaceInvitePage((error as { status?: number }).status ?? 500, null);
    }
  }
  const appViewCookieValue = cookieValue(request.headers, APP_VIEW_COOKIE);
  let publicAuthority: GuestInviteAppAuthority | null = null;
  let actorId: string;
  let role: "owner" | "editor" | "viewer";
  const sessionUserId = session?.user?.id;
  // Which role this viewer holds. The gateway may override the lookup (a
  // self-hosted organization member is an editor of an App shared with their
  // organization); hosted callers keep the per-Instance membership rule.
  const resolveInstanceRole = deps.resolveInstanceRole ?? instanceRoleFor;
  const memberRole = sessionUserId
    ? await timeRequest(env.DB, "member_grant", () =>
        resolveInstanceRole(db, {
          instanceId: instance.id,
          userId: sessionUserId,
        }),
      )
    : null;

  // What a document waiting on auth recovery polls. It answers only for the
  // calling browser and says nothing about the App beyond "you may use it".
  if (url.pathname === AUTH_RECOVERY_STATUS_PATH && request.method === "GET") {
    const state = session?.user?.id
      ? mayUse(memberRole) || memberRole === "viewer"
        ? "signed_in"
        : "forbidden"
      : await classifyMissingSession(env, request.url, request.headers, {
          resolveRawSession:
            deps.resolveRawSession ?? getBetterAuthSessionFromRequest,
        });
    return appProxyJson({ state }, 200, { "cache-control": "no-store" });
  }

  if (session?.user?.id && mayUse(memberRole)) {
    // An installed membership is independent from any Public link. Once it is
    // selected here, revoking a link cannot damage the stronger account grant.
    actorId = session.user.id;
    role = memberRole as "owner" | "editor";
  } else {
    publicAuthority = deps.publicEmbedAuthority ?? (appViewCookieValue
      ? await timeRequest(env.DB, "public_authority", () =>
          guestInviteAuthorityForAppViewCookie(env.DB, {
            instanceId: instance.id,
            cookie: appViewCookieValue,
            nowIso: new Date().toISOString(),
          }),
        )
      : null);
    if (publicAuthority) {
      actorId = `guest:${publicAuthority.guestId}`;
      role = "editor";
    } else if (session?.user?.id && memberRole === "viewer") {
      // Viewers reach only the room lane. A Public capability, when present,
      // is checked first and provides the fixed read/write data authority.
      const roomLanePath =
        url.pathname === APP_ROOM_BRIDGE_ASSET_PATH ||
        url.pathname === APP_ROOM_PATH ||
        url.pathname.startsWith(`${APP_ROOM_PATH}/`) ||
        url.pathname === CATALOG_CARDS_PATH;
      if (!roomLanePath) return appProxyJson({ error: "not_found" }, 404);
      actorId = session.user.id;
      role = "viewer";
    } else {
      // Nothing App-specific is resolved or injected on an unauthorized
      // request. Presentation metadata stays behind the same boundary.
      if (!session?.user?.id && isBrowserNavigation(request)) {
        return signInRedirect(env, request, match);
      }
      // Raised here, before any handler, so a 401 carrying the recovery
      // header proves the request was not applied and may be replayed.
      return session?.user?.id
        ? appProxyJson({ error: "not_found" }, 404)
        : appProxyJson({ error: "auth_required" }, 401, {
            [AUTH_RECOVERY_GATE_HEADER]: "required",
            "cache-control": "no-store",
          });
    }
  }

  // The hosted platform serves these paths through a port; a self-hosted
  // installation refuses them (see CORE_PORTS.appProxy). Authorization is
  // already decided above, so the context carries only resolved facts and each
  // lane re-applies its own path checks.
  const platformLane = (lane: AppProxyLaneKind) =>
    platformPorts().appProxy.lane({
      lane,
      request,
      env,
      db,
      instance: { id: instance.id, currentSchemaId: instance.currentSchemaId },
      actorId,
      sessionUserId: session?.user?.id ?? null,
      role,
      publicAuthority,
    });

  if (url.pathname === APP_VIEW_REFRESH_PATH) {
    if (request.method !== "POST") {
      return appProxyJson({ error: "method_not_allowed" }, 405);
    }
    if (!isSameOriginRequest(request.url, request.headers)) {
      return appProxyJson({ error: "forbidden" }, 403);
    }
    const headers = new Headers({ "cache-control": "no-store" });
    if (publicAuthority && appViewCookieValue) {
      const maxAgeSeconds = Math.max(
        1,
        Math.floor(
          (Date.parse(publicAuthority.credentialExpiresAt) - Date.now()) /
            1_000,
        ),
      );
      headers.set(
        "set-cookie",
        appViewCookie(appViewCookieValue, maxAgeSeconds),
      );
    }
    return new Response(null, { status: 204, headers });
  }

  // AUTHORIZED from here on. App presentation is resolved only past this line:
  // fixed-URL metadata endpoints and document injection all inherit the
  // authentication + instance-membership / guest-authority gate above. No
  // wake, no state, and the private api.ato.run icon URL is never exposed —
  // bytes are read here.
  if (
    (request.method === "GET" || request.method === "HEAD") &&
    (url.pathname === FIXED_URL_APP_ICON_PATH ||
      url.pathname === FIXED_URL_OG_IMAGE_PATH)
  ) {
    const meta = await resolveFixedUrlMeta(db, resolved, match.host);
    if (!meta) {
      return appProxyJson({ error: "compute_instance_not_found" }, 404);
    }
    if (request.method === "HEAD") {
      // Headers agree with GET; the body is omitted. Resolve once for the
      // status/type, then drop the body.
      const full =
        url.pathname === FIXED_URL_APP_ICON_PATH
          ? await serveFixedUrlAppIcon(db, env.ASSETS_BUCKET, meta)
          : await serveFixedUrlOgImage(db, env.ASSETS_BUCKET, meta);
      return new Response(null, { status: full.status, headers: full.headers });
    }
    return url.pathname === FIXED_URL_APP_ICON_PATH
      ? serveFixedUrlAppIcon(db, env.ASSETS_BUCKET, meta)
      : serveFixedUrlOgImage(db, env.ASSETS_BUCKET, meta);
  }

  const showAtoChip = publicAuthority
    ? await timeRequest(env.DB, "branding", () =>
        publicViewShowsAtoChip(db, publicAuthority),
      )
    : false;

  if (
    showAtoChip &&
    publicAuthority &&
    (url.pathname === APP_INFO_PATH ||
      url.pathname === `/${APP_INFO_CHIP_BRIDGE_PATH}` ||
      url.pathname === ATO_BRAND_ICON_PATH ||
      url.pathname === ATO_BRAND_WORDMARK_PATH)
  ) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return appProxyJson({ error: "method_not_allowed" }, 405);
    }
    if (
      url.pathname === ATO_BRAND_ICON_PATH ||
      url.pathname === ATO_BRAND_WORDMARK_PATH
    ) {
      const icon = url.pathname === ATO_BRAND_ICON_PATH;
      return new Response(
        request.method === "HEAD"
          ? null
          : icon
            ? atoBrandIconBytes()
            : ATO_BRAND_WORDMARK_SVG,
        {
          headers: {
            "content-type": icon ? "image/png" : "image/svg+xml",
            "cache-control": "private, max-age=86400",
            "x-content-type-options": "nosniff",
            [APP_PROXY_HEADER]: "routed",
          },
        },
      );
    }
    if (url.pathname === `/${APP_INFO_CHIP_BRIDGE_PATH}`) {
      return new Response(
        request.method === "HEAD"
          ? null
          : appInfoChipBridgeJs(frameAncestorOrigins(env)),
        {
          headers: {
            "content-type": "text/javascript; charset=utf-8",
            "cache-control": "private, max-age=3600",
            "x-content-type-options": "nosniff",
            [APP_PROXY_HEADER]: "routed",
          },
        },
      );
    }
    const meta = await resolveFixedUrlMeta(db, resolved, match.host);
    const info = await resolvePublicAppInfo(db, {
      authority: publicAuthority,
      appName: meta?.title ?? "App",
      atoOrigin: env.MANAGED_CLOUD_APP_ORIGIN || "https://ato.run",
    });
    return appProxyJson(info, 200, { "cache-control": "no-store" });
  }

  if (url.pathname === `/${APP_VIEW_REFRESH_BRIDGE_PATH}`) {
    if (request.method !== "GET" && request.method !== "HEAD") {
      return appProxyJson({ error: "method_not_allowed" }, 405);
    }
    return new Response(
      request.method === "HEAD"
        ? null
        : APP_VIEW_REFRESH_BRIDGE_JS +
            appNavigationBridgeJs(frameAncestorOrigins(env)),
      {
        headers: {
          "content-type": "text/javascript; charset=utf-8",
          "cache-control": "private, max-age=3600",
          "x-content-type-options": "nosniff",
          [APP_PROXY_HEADER]: "routed",
        },
      },
    );
  }

  if (
    url.pathname === DATA_BRIDGE_PATH ||
    url.pathname.startsWith(DATA_HOST_PREFIX)
  ) {
    return handleDataHostRequest(
      request,
      env,
      { userId: actorId, sessionId: session?.session?.id },
      instance.id,
      schema.id,
    );
  }

  // Platform-owned file UI performs existing Asset requests on this exact
  // Instance origin. It is available before any runtime wake or HTTP proxy.
  if (url.pathname === INSTANCE_FILES_PATH) {
    if (publicAuthority !== null || !mayUse(role) || !isInstanceAssetsEnabled(env))
      return appProxyJson({ error: "not_found" }, 404);
    if (request.method !== "GET" && request.method !== "HEAD")
      return appProxyJson({ error: "method_not_allowed" }, 405);
    const nonce = crypto.randomUUID().replaceAll("-", "");
    return new Response(request.method === "HEAD" ? null : instanceFilesDocument(nonce), {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "private, no-store",
        "referrer-policy": "no-referrer",
        "x-content-type-options": "nosniff",
        [APP_PROXY_HEADER]: "routed",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self' https://*.r2.cloudflarestorage.com; base-uri 'none'; form-action 'none'; frame-ancestors ${frameAncestorOrigins(env).join(" ")}`,
      },
    });
  }

  // Instance Assets are a platform route like the data bridge: answered here
  // for every Instance, before a process-backed one is proxied to its Run, with
  // the same authority the gate above established.
  if (isInstanceAssetPath(url.pathname)) {
    return handleInstanceAssetRequest(request, env, {
      instanceId: instance.id,
      actorId,
      role,
      publicGuest: publicAuthority !== null,
    });
  }

  // The platform preparation surface is evaluated before ANY runtime wake.
  // The PWA owns launch authority; capsule frames cannot call Run mutations.
  if (
    url.pathname === "/__ato/preparation" ||
    url.pathname === "/__ato/run-outputs"
  ) {
    if (role !== "owner" || publicAuthority !== null)
      return appProxyJson({ error: "not_found" }, 404);
    if (request.method !== "GET" && request.method !== "HEAD")
      return appProxyJson({ error: "method_not_allowed" }, 405);
    if (url.pathname === "/__ato/run-outputs") {
      const runId = url.searchParams.get("run_id");
      if (!runId || !/^run_[0-9A-HJKMNP-TV-Z]{26}$/.test(runId))
        return appProxyJson({ error: "invalid_input" }, 400);
      const output = await preparationRunOutputs(
        env.DB,
        instance.id,
        instance.ownerUserId,
        runId,
      );
      return output
        ? appProxyJson(output, 200, { "cache-control": "private, no-store" })
        : appProxyJson({ error: "not_found" }, 404);
    }
    try {
      const raw = url.searchParams.get("descriptor") ?? "";
      const channel = url.searchParams.get("channel") ?? "";
      if (raw.length > 4096 || !/^[a-zA-Z0-9-]{16,80}$/.test(channel))
        return appProxyJson({ error: "invalid_input" }, 400);
      const descriptor = preparationDescriptor.parse(JSON.parse(raw));
      const parentOrigin = new URL(
        env.MANAGED_CLOUD_APP_ORIGIN || env.PUBLIC_APP_ORIGIN || "https://ato.run",
      ).origin;
      const nonce = crypto.randomUUID().replaceAll("-", "");
      return new Response(
        request.method === "HEAD"
          ? null
          : preparationDocument(descriptor, parentOrigin, channel, nonce),
        {
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "private, no-store",
            "x-content-type-options": "nosniff",
            [APP_PROXY_HEADER]: "routed",
            "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; img-src 'self'; media-src 'self'; connect-src 'self' https://*.r2.cloudflarestorage.com; base-uri 'none'; frame-ancestors ${frameAncestorOrigins(env).join(" ")}`,
          },
        },
      );
    } catch (error) {
      if (error instanceof z.ZodError || error instanceof SyntaxError)
        return appProxyJson({ error: "invalid_input" }, 400);
      throw error;
    }
  }

  // A top-level owner navigation opens the staging presentation adapter,
  // without making a cold runtime request. Contract probes are unchanged.
  if (
    (env.APP_ENV === "staging" || env.APP_ENV === "development") &&
    role === "owner" &&
    publicAuthority === null &&
    url.pathname === "/" &&
    request.method === "GET" &&
    isTopLevelNavigation(request) &&
    await (async () => {
      const prepared = await preparedImportForOwner(env.DB, instance.id, instance.ownerUserId);
      return prepared?.realization === "native_oci_container" || hasAnimationPreparation(prepared);
    })()
  ) {
    return new Response(null, {
      status: 302,
      headers: {
        location: new URL(
          appFramePath("instance", instance.id),
          env.MANAGED_CLOUD_APP_ORIGIN || "https://ato.run",
        ).toString(),
        "cache-control": "private, no-store",
        [APP_PROXY_HEADER]: "routed",
      },
    });
  }

  // A bounded trial's lifecycle applies to static and process applications
  // alike; the platform answers whether this Instance has one.
  const trial = await platformPorts().anonymousTrial.state(db, instance.id);
  const trialEnded = await platformPorts().anonymousTrial.endedResponse({
    ctx,
    env,
    db,
    instanceId: instance.id,
    state: trial,
  });
  if (trialEnded) return trialEnded;
  const sessionOnly =
    Boolean(trial) ||
    Boolean(
      publicAuthority &&
        (await platformPorts().anonymousTrial.inviteIsTrial(
          publicAuthority.inviteId,
        )),
    );

  // P4-A: a process-backed instance is served by whatever Run currently holds
  // its endpoint — the URL is the App's, not the Run's.
  //
  // Membership is decided by the presence of an endpoint rather than by a
  // `kind` column: a Static App never has one, so the two lanes cannot
  // disagree about which they are. The state and bridge paths below belong to
  // the browser lane and are not consulted here; a process keeps its own
  // state through the Runner's state endpoints.
  if (
    await timeRequest(env.DB, "runtime_route", () => isProcessBacked(
      db, env, instance.id, schema.id, role === "owner" ? instance.ownerUserId : undefined,
    ))
  ) {
    const trialBootstrap =
      await platformPorts().anonymousTrial.bootstrapResponse({
        request,
        env,
        db,
        instanceId: instance.id,
        state: trial,
        publicEmbedAuthority: Boolean(deps.publicEmbedAuthority),
      });
    if (trialBootstrap) return trialBootstrap;
    let applicationAuthorization = processApplicationAuthorization(request);
    if (!applicationAuthorization) {
      applicationAuthorization =
        await platformPorts().anonymousTrial.applicationAuthorization({
          db,
          instanceId: instance.id,
          state: trial,
          headers: request.headers,
        });
    }
    return proxyToRuntimeRoute(
      request,
      env,
      ctx,
      db,
      resolved,
      publicAuthority?.executionOwnerUserId ?? instance.ownerUserId,
      match,
      deps.ensureReadyRoute,
      publicAuthority !== null,
      deps.fetchUpstream,
      showAtoChip,
      role === "owner",
      applicationAuthorization,
      trial,
    );
  }

  if (url.pathname === "/__ato/workspaces" || url.pathname.startsWith("/__ato/workspaces/")) {
    if (!envFlagOn(env.DATA_RESOURCES_ENABLED) || publicAuthority !== null)
      return appProxyJson({ error: "not_found" }, 404);
    if (!isSameOriginRequest(request.url, request.headers))
      return appProxyJson({ error: "origin_forbidden" }, 403);
    try {
      return appProxyJson(await handleAppWorkspaceRequest(request, env, db, {
        actor: { userId: actorId, sessionId: session?.session?.id },
        instanceId: instance.id,
        owner: role === "owner",
        appUrl: url.origin,
      }), 200, { "cache-control": "private, no-store" });
    } catch (error) {
      return dataPortBridgeFailure(error);
    }
  }

  // Data Ports: the consumer side of a DataResource. The app calls a declared
  // Protocol operation through its own Port; the origin authorizes the Port and
  // the grant and runs the publisher-registered handler.
  if (
    url.pathname === DATA_PORTS_BRIDGE_PATH ||
    url.pathname === "/__ato/data-ports" ||
    url.pathname.startsWith("/__ato/data-ports/")
  ) {
    if (!envFlagOn(env.DATA_RESOURCES_ENABLED))
      return appProxyJson({ error: "not_found" }, 404);
    if (url.pathname === DATA_PORTS_BRIDGE_PATH) {
      if (request.method !== "GET" && request.method !== "HEAD")
        return appProxyJson({ error: "method_not_allowed" }, 405);
      return new Response(
        request.method === "HEAD" ? null : DATA_PORTS_BRIDGE_JS,
        {
          headers: {
            "content-type": "application/javascript; charset=utf-8",
            "cache-control": "private, no-store",
          },
        },
      );
    }
    if (!isSameOriginRequest(request.url, request.headers))
      return appProxyJson({ error: "origin_forbidden" }, 403);
    const portActor = { userId: actorId };
    try {
      if (url.pathname === "/__ato/data-ports")
        return appProxyJson(
          await dataRequirements(env.DB, portActor, instance.id),
          200,
        );
      // Candidate data for a declared Port. The Instance is the resolved host
      // and the Protocol is the declared Port's: neither is caller-supplied.
      const candidatesMatch =
        /^\/__ato\/data-ports\/([^/]+)\/candidates$/.exec(url.pathname);
      if (candidatesMatch) {
        if (request.method !== "GET")
          return appProxyJson({ error: "method_not_allowed" }, 405);
        const page = await compatibleResources(
          env.DB,
          portActor,
          instance.id,
          decodeURIComponent(candidatesMatch[1]),
          dataPortAccess(
            z
              .enum(["read", "write"])
              .parse(url.searchParams.get("access") ?? "read"),
          ),
          z.string().max(200).parse(url.searchParams.get("after") ?? ""),
        );
        return appProxyJson(
          {
            schema_id: page.schema_id,
            port: page.port,
            resources: page.resources.map((resource) => ({
              resource_id: resource.resource_id,
              display_name: resource.display_name,
              protocol_ref: resource.protocol_ref,
              owner_kind: resource.owner_kind,
              // Only a self-hosted installation can name the organization
              // behind a Resource whose storage owner is a person.
              ...(resource.owner_id === undefined
                ? {}
                : { owner_id: resource.owner_id }),
              byte_size: resource.byte_size,
              revision: resource.revision,
              // A relay Resource has no local document: the App shows where it
              // lives (a connected computer) instead of a size/revision it
              // does not hold.
              authority_kind: resource.authority_kind,
              is_current: resource.is_current,
              // The listing is where the App reads the fence it echoes to
              // connect; connect advances the epoch, so a stale one is a 409.
              access_epoch: resource.access_epoch,
            })),
            next_cursor: page.next_cursor,
          },
          200,
        );
      }
      // An explicit user Binding for the declared Port. The Schema and
      // Protocol come from the Instance/Port; only the Resource is the App's
      // choice. The Port's declared operations stay the ceiling: an App may
      // state the Port's declared set. A Resource grant may permit fewer
      // operations, and its allowlist stays under the owner's control.
      const connectMatch =
        /^\/__ato\/data-ports\/([^/]+)\/connect$/.exec(url.pathname);
      if (connectMatch) {
        if (request.method !== "POST")
          return appProxyJson({ error: "method_not_allowed" }, 405);
        const portName = decodeURIComponent(connectMatch[1]);
        const input = dataPortConnectRequest.parse(await request.json());
        const requirements = await dataRequirements(
          env.DB,
          portActor,
          instance.id,
        );
        const declared = requirements.requirements.find(
          (port) => port.port_name === portName,
        );
        if (!declared)
          throw new DataResourceError("data_port_unavailable", 404);
        const access = dataPortAccess(input.access);
        if (access === "read_write" && declared.max_access !== "read_write")
          throw new DataResourceError("data_port_unavailable", 404);
        // The App may state the declared set it intends to use. Unknown
        // operations and proper subsets are refused. A connection does not
        // change an existing operation grant.
        if (input.operations) {
          const declaredOperations = new Set(declared.operations);
          if (
            input.operations.some(
              (operation) => !declaredOperations.has(operation),
            ) ||
            new Set(input.operations).size !== input.operations.length
          )
            throw new DataResourceError(
              "data_port_operation_not_declared",
              400,
            );
          if (
            declared.operations.some((op) => !input.operations!.includes(op))
          )
            throw new DataResourceError(
              "data_port_operation_narrowing_unsupported",
              400,
            );
        }
        const connected = await connectDataPort(
          env.DB,
          portActor,
          instance.id,
          portName,
          {
            resource_id: input.resource_id,
            schema_id: requirements.schema_id,
            access,
            expected_epoch: input.expected_epoch,
          },
        );
        const bound = connected.requirements.find(
          (port) => port.port_name === portName,
        );
        if (!bound?.binding)
          throw new DataResourceError("data_binding_conflict", 409);
        return appProxyJson(
          {
            binding_id: bound.binding.id,
            resource_id: bound.binding.resource_id,
            scope_mode: bound.scope_mode,
          },
          201,
        );
      }
      // Disconnect only what this Instance's Port has bound, for this actor.
      const connectionMatch =
        /^\/__ato\/data-ports\/([^/]+)\/connection$/.exec(url.pathname);
      if (connectionMatch) {
        if (request.method !== "DELETE")
          return appProxyJson({ error: "method_not_allowed" }, 405);
        const portName = decodeURIComponent(connectionMatch[1]);
        const requirements = await dataRequirements(
          env.DB,
          portActor,
          instance.id,
        );
        const declared = requirements.requirements.find(
          (port) => port.port_name === portName,
        );
        if (!declared)
          throw new DataResourceError("data_port_unavailable", 404);
        const binding = declared.binding;
        if (!binding)
          throw new DataResourceError("data_port_not_connected", 409);
        const raw = await request.text();
        const input = raw.trim()
          ? dataPortConnectionRequest.parse(JSON.parse(raw))
          : {};
        if (
          input.expected_epoch !== undefined &&
          input.expected_epoch !== binding.binding_epoch
        )
          throw new DataResourceError("data_binding_conflict", 409);
        await revokeDataBinding(
          env.DB,
          portActor,
          instance.id,
          binding.id,
          input.expected_epoch ?? binding.binding_epoch,
        );
        return appProxyJson({ status: "revoked" }, 200);
      }
      const portMatch = /^\/__ato\/data-ports\/([^/]+)\/invoke$/.exec(
        url.pathname,
      );
      if (!portMatch || request.method !== "POST")
        return appProxyJson({ error: "not_found" }, 404);
      const input = z
        .object({
          operation: z.string().min(1).max(64),
          arguments: z.unknown(),
          idempotency_key: z.string(),
          expected_binding_id: z.string().min(1).max(200).optional(),
        })
        .strict()
        .parse(await request.json());
      return appProxyJson(
        await invokeConsumerProtocolOperation(env, portActor, instance.id, {
          port: decodeURIComponent(portMatch[1]),
          ...input,
        }),
        200,
      );
    } catch (error) {
      return dataPortBridgeFailure(error);
    }
  }

  // Creating a Resource is a platform decision about identity, never a way for
  // the App to choose a Protocol. Same origin, same Instance scope and the
  // same DATA_RESOURCES_ENABLED gate as the Data Port bridge above.
  if (url.pathname === APP_DATA_RESOURCES_PATH) {
    if (!envFlagOn(env.DATA_RESOURCES_ENABLED))
      return appProxyJson({ error: "not_found" }, 404);
    if (!isSameOriginRequest(request.url, request.headers))
      return appProxyJson({ error: "origin_forbidden" }, 403);
    if (request.method !== "POST")
      return appProxyJson({ error: "method_not_allowed" }, 405);
    try {
      return appProxyJson(
        await createAppDataResource(
          env.DB,
          { userId: actorId },
          instance.id,
          appDataResourceRequest.parse(await boundedJson(request)),
        ),
        201,
      );
    } catch (error) {
      return dataPortBridgeFailure(error);
    }
  }

  if (
    url.pathname === "/__ato/operations" ||
    url.pathname.startsWith("/__ato/operations/")
  ) {
    return handleInstanceOperationBridge(
      request,
      env,
      instance.id,
      actorId,
      role,
    );
  }
  if (url.pathname === INSTANCE_OPERATION_BRIDGE_PATH) {
    if (!envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED))
      return appProxyJson({ error: "not_found" }, 404);
    return new Response(
      request.method === "HEAD" ? null : INSTANCE_OPERATION_BRIDGE_JS,
      {
        headers: {
          "content-type": "application/javascript; charset=utf-8",
          "cache-control": "private, no-store",
        },
      },
    );
  }
  if (url.pathname === INSTANCE_STATE_PATH) {
    if (actorId !== instance.ownerUserId && await hasPrivateMigratedBoard(db, instance.id))
      return appProxyJson({ error: "not_found" }, 404);
    return handleInstanceStateWrite(
      request,
      db,
      instance.id,
      instance.currentSchemaId,
      accountStorageQuotaBytes(env),
      env,
      ctx,
      publicAuthority,
      sessionOnly,
    );
  }
  if (url.pathname === CATALOG_CARDS_PATH) {
    return platformLane("catalog_cards");
  }
  if (
    url.pathname === CLAUDE_STORAGE_PATH
  ) {
    return handleClaudeStorageRequest(
      request,
      env.DB,
      instance.id,
      instance.currentSchemaId,
      accountStorageQuotaBytes(env),
      publicAuthority,
      sessionOnly,
    );
  }
  if (
    url.pathname === `/${CLAUDE_STORAGE_BRIDGE_PATH}`
  ) {
    return new Response(
      request.method === "HEAD" ? null : CLAUDE_STORAGE_BRIDGE_JS,
      {
        status: 200,
        headers: {
          "content-type": "text/javascript; charset=utf-8",
          "cache-control": "private, no-store",
          "referrer-policy": "no-referrer",
          "x-content-type-options": "nosniff",
          [APP_PROXY_HEADER]: "routed",
        },
      },
    );
  }
  if (url.pathname === COOP_PRESENCE_PATH) {
    return platformLane("coop_presence");
  }
  if (url.pathname === NPC_CHAT_PATH || url.pathname === NPC_END_PATH) {
    return platformLane("npc_conversation");
  }
  if (
    url.pathname === APP_ROOM_BRIDGE_ASSET_PATH ||
    url.pathname === APP_ROOM_PATH ||
    url.pathname.startsWith(`${APP_ROOM_PATH}/`)
  ) {
    return platformLane("app_room");
  }
  if (url.pathname === `/${COOP_PRESENCE_BRIDGE_PATH}`) {
    return new Response(COOP_PRESENCE_BRIDGE_JS, {
      status: 200,
      headers: {
        "content-type": "application/javascript; charset=utf-8",
        "cache-control": "private, max-age=3600",
        "x-content-type-options": "nosniff",
      },
    });
  }
  if (url.pathname === `/${INSTANCE_STATE_BRIDGE_PATH}`) {
    // Reserved runtime assets are always served by the host, including old bundles.
    const headers = new Headers({
      "Content-Type": "text/javascript; charset=utf-8",
      // The script carries the environment's exact framing-origin allow-list
      // and is served on a per-owner host, so a shared cache must not hold it.
      "Cache-Control": "private, no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      [APP_PROXY_HEADER]: "routed",
    });
    return new Response(
      request.method === "HEAD"
        ? null
        : instanceStateBridgeJs(frameAncestorOrigins(env)),
      { status: 200, headers },
    );
  }

  return serveInstanceArtifact(
    request,
    env,
    db,
    url,
    resolved,
    schema,
    publicAuthority !== null,
    showAtoChip,
    sessionOnly || (actorId !== instance.ownerUserId && await hasPrivateMigratedBoard(db, instance.id)),
    deps.browserStatePersistence,
  );
}

/**
 * Forward a request to the Run currently holding this instance's endpoint.
 *
 * The upstream address is read here and never leaves: a client that learned a
 * Runner's host-local address could address the workload directly and skip
 * every gate above this line.
 *
 * With no ready route the answer is a deterministic, retryable 503 — NOT a
 * redirect to a Run-specific URL. Redirecting would leak the very abstraction
 * this table exists to keep: the person would end up holding a link that dies
 * with the process. P4-C replaces this branch with an automatic wake; the
 * shape of the answer stays the same, because a cold request must not become
 * a different URL.
 */
/**
 * Is this instance served by a process rather than by its artifact?
 *
 * An existing endpoint answers immediately — that is the common case, one
 * indexed read, and it stays true for the rest of the instance's life.
 *
 * The schema is consulted only when there is no endpoint yet, which happens
 * exactly once: the FIRST request to an App that has never run. Deciding by
 * endpoint alone would have sent that request down the Static path and served
 * the artifact of a process App — the one moment in an App's life where being
 * wrong is most visible, because it is the first thing its owner ever sees.
 */
async function isProcessBacked(
  db: ReturnType<typeof createDb>,
  env: AppEnv["Bindings"],
  instanceId: string,
  schemaId: string,
  preparedOwnerId?: string,
): Promise<boolean> {
  if (await instanceHasEndpoint(db, instanceId)) return true;
  if (await readProcessRealization(db, schemaId)) return true;
  if (!preparedOwnerId) return false;
  // A prepared import of a platform placement is served as a process even
  // before its first Run; a self-hosted installation prepares none.
  return platformPorts().platformPlacement.preparedInstance(
    env,
    db,
    instanceId,
    preparedOwnerId,
  );
}

async function proxyToRuntimeRoute(
  request: Request,
  env: AppEnv["Bindings"],
  ctx: ExecutionContext,
  db: ReturnType<typeof createDb>,
  resolved: ResolvedInstance,
  ownerUserId: string,
  match: AppProxyHostMatch,
  wake: typeof ensureReadyRoute = ensureReadyRoute,
  refreshPublicAuthority = false,
  fetchUpstream: NonNullable<AppProxyDeps["fetchUpstream"]> = (req) =>
    fetch(req),
  showAtoChip = false,
  viewerIsOwner = false,
  applicationAuthorization: string | null = null,
  trial: unknown = null,
): Promise<Response> {
  const instance = resolved.instance;
  // P4-C: a cold request wakes the App and waits, on the SAME URL.
  //
  // Not a redirect to a Run-specific host: that would hand the person a link
  // that dies with the process, which is exactly what P4-A exists to prevent.
  // The abstraction has to hold hardest at the moment it is most tempting to
  // leak.
  //
  // Concurrent cold requests coalesce into one wake — see `beginWake`. Ten
  // people opening a sleeping App produce one Run, not ten.
  const expectedRunId = request.headers.get("x-ato-expected-run");
  const existingRoute = expectedRunId
    ? await resolveReadyRoute(db, instance.id)
    : null;
  if (
    expectedRunId &&
    (!existingRoute || existingRoute.runId !== expectedRunId)
  )
    return appProxyJson({ error: "runtime_run_unavailable" }, 409, {
      "cache-control": "no-store",
    });
  const outcome = existingRoute
    ? { ok: true as const, route: existingRoute }
    : await wake(
        db,
        env,
        {
          request,
          background: { executionCtx: ctx },
          origin: "app_proxy_cold_request",
        },
        { instanceId: instance.id, ownerUserId },
      );
  if (!outcome.ok) {
    if (outcome.retryAt !== undefined) {
      const retryAfter =
        await platformPorts().platformPlacement.retryAfterSeconds(
          outcome.retryAt,
        );
      return appProxyJson(
        { error: outcome.failureCode, retry_after_seconds: retryAfter },
        429,
        { "cache-control": "no-store", "retry-after": String(retryAfter) },
      );
    }
    if (outcome.failureCode === "runner_provisioning") {
      if (
        viewerIsOwner &&
        request.method === "GET" &&
        isBrowserNavigation(request)
      )
        return cpuProvisioningPage();
      return appProxyJson(
        { error: "runner_provisioning", retry_after_seconds: 5 },
        503,
        { "cache-control": "no-store", "retry-after": "5" },
      );
    }
    // A refused start needs the owner to decide something — confirm where it
    // runs, renew a plan, wait for capacity. A TOP-LEVEL browser navigation
    // by the owner goes back to the App's page on ato.run with the reason;
    // nobody else is sent to a page about somebody else's billing
    // (ato-api#632). An embedded navigation (the /a/ player iframe) must not
    // be 302'd into the settings page — that was the nested "ato inside ato"
    // render. It gets an embeddable error whose settings link targets _top.
    if (
      outcome.reason === "launch_refused" &&
      viewerIsOwner &&
      request.method === "GET" &&
      isBrowserNavigation(request)
    ) {
      const location = new URL(
        appDetailsPath("instance", instance.id, "app"),
        env.MANAGED_CLOUD_APP_ORIGIN || "https://ato.run",
      );
      location.searchParams.set(
        "start_error",
        outcome.failureCode ?? "launch_refused",
      );
      if (!isTopLevelNavigation(request)) {
        return embeddedLaunchRefusedPage(
          location.toString(),
          outcome.failureCode ?? "launch_refused",
        );
      }
      return new Response(null, {
        status: 302,
        headers: {
          location: location.toString(),
          "cache-control": "no-store",
          [APP_PROXY_HEADER]: "routed",
        },
      });
    }
    const state = await deriveRuntimeState(db, instance.id);
    // Retryable, and honest about which kind. A timeout means the wake is
    // probably still running and the next request will likely join it; a
    // refusal means something about this App will not start until it changes.
    const status = outcome.reason === "launch_refused" ? 503 : 504;
    return appProxyJson(
      {
        error: "instance_wake_failed",
        reason: outcome.reason,
        failure_code: outcome.failureCode ?? null,
        runtime_state: state,
      },
      status,
      { "cache-control": "no-store", "retry-after": "2" },
    );
  }
  const route = outcome.route;

  // The App is in use. Recorded without blocking the response and throttled to
  // one write per interval — an idle timer that cost a synchronous D1 write
  // per request would make every request slower in order to make sleeping
  // cheaper, which is the wrong trade for the only thing a person experiences.
  ctx.waitUntil(touchRoute(db, route).catch(() => {}));

  const requestUrl = new URL(request.url);
  // A route the platform itself operates is dialled by the platform; every
  // other route is the Runner's. A self-hosted installation has no such route.
  const platformRoute = await platformPorts().platformPlacement.proxyRoute({
    request,
    requestUrl,
    env,
    instanceId: instance.id,
    ownerUserId,
    route,
    trial,
  });
  if (platformRoute instanceof Response) return platformRoute;
  const platformFetch = platformRoute ? platformRoute.fetch : null;
  let upstream: URL;
  if (platformRoute) {
    upstream = platformRoute.upstream;
  } else {
    upstream = new URL(route.localEndpoint);
    upstream.pathname = requestUrl.pathname;
    upstream.search = requestUrl.search;
  }

  const headers = new Headers(request.headers);
  headers.delete("x-ato-expected-run");
  // The App keeps its own cookies; only Ato's credentials are removed. The
  // existing filter is the one used by every other upstream dial here — a
  // second copy of this list could disagree with it, and the disagreement
  // would be a credential leak. Platform credential cookie names are resolved
  // through the port before the filter runs.
  stripAtoCredentials(
    env,
    headers,
    await platformPorts().anonymousTrial.credentialCookieNames(env),
  );
  if (applicationAuthorization)
    headers.set("authorization", applicationAuthorization);
  headers.set("host", upstream.host);
  setPublicForwardedHeaders(headers, match.host);
  rebaseSameOriginWebSocket(headers, requestUrl, upstream);

  // Proxy-origin proof for the Runner's ingress gate: the slot host is
  // publicly reachable, so the gate needs evidence that this request already
  // passed the instance host's auth boundary. Scoped to exactly this route's
  // run/lease/runner; minted per request, never persisted.
  const runProof = platformFetch
    ? { ok: true as const, assertion: null }
    : await resolveBindingRunAssertion(db, env, route);
  if (!runProof.ok) {
    // Publicly ingressed Runner, no mintable proof: refuse rather than dial
    // its slot without the header its gate checks.
    return appProxyJson({ error: "surface_assertion_unavailable" }, 503, {
      "cache-control": "no-store",
      "retry-after": "1",
    });
  }
  if (runProof.assertion)
    headers.set(RUN_HTTP_ASSERTION_HEADER, runProof.assertion);

  const upstreamRequest = new Request(upstream.toString(), {
    method: request.method,
    headers,
    ...(request.method !== "GET" && request.method !== "HEAD" && request.body
      ? { body: request.body, duplex: "half" }
      : {}),
    redirect: "manual",
  });

  // The root navigation is the Hosted Surface acceptance path. Keep its
  // app-proxy hop independently observable from the Contract verifier's direct
  // Runner probe, without logging cookies, query strings, or response bodies.
  const traceSurface = request.method === "GET" && requestUrl.pathname === "/";
  const surfaceDialStartedAt = Date.now();
  if (traceSurface) {
    console.log(
      `INSTANCE_SURFACE_DIAL ${JSON.stringify({
        instance_id: instance.id,
        run_id: route.runId,
        lease_id: route.leaseId,
        runtime_route: route.id,
        public_host: match.hostSlug.startsWith("emb-") ? "<embed-session>" : match.host,
        upstream_host: upstream.host,
      })}`,
    );
  }

  let response: Response;
  try {
    response = platformFetch
      ? await platformFetch(upstreamRequest)
      : await fetchUpstream(upstreamRequest);
  } catch {
    if (traceSurface) {
      console.log(
        `INSTANCE_SURFACE_DIAL_FAILED run=${route.runId} route=${route.id} elapsed_ms=${Date.now() - surfaceDialStartedAt}`,
      );
    }
    // The route said ready and the upstream did not answer. Reporting this as
    // the App's own 5xx would blame the App for the platform; it is retryable
    // and the next request re-resolves, which is how a replaced Run heals.
    return appProxyJson({ error: "instance_upstream_unreachable" }, 502, {
      "cache-control": "no-store",
      "retry-after": "1",
    });
  }
  if (traceSurface) {
    console.log(
      `INSTANCE_SURFACE_HEADERS run=${route.runId} route=${route.id} status=${response.status} elapsed_ms=${Date.now() - surfaceDialStartedAt}`,
    );
  }

  // The upstream fetch owns the accepted WebSocket's lifetime. Re-wrapping a
  // 101 response detaches that ownership and closes otherwise healthy sockets
  // after the Worker returns. Keep this invariant aligned with
  // `proxyToDirectUpstream`: only ordinary HTTP responses enter the
  // presentation/header pipeline below.
  if (response.webSocket) return response;

  const outgoing = new Headers(response.headers);
  outgoing.set(APP_PROXY_HEADER, "routed");
  applyEmbedFramingHeaders(outgoing, "sandboxed", frameAncestorOrigins(env));

  // A browser retains custom headers across redirects. Never let an app auth
  // payload follow an upstream redirect to another origin.
  const location = response.headers.get("location");
  if (applicationAuthorization && response.status >= 300 && response.status < 400 && location &&
      new URL(location, request.url).origin !== new URL(request.url).origin) {
    return appProxyJson({ error: "application_auth_redirect_forbidden" }, 502, { "cache-control": "no-store" });
  }

  // Fixed-URL presentation for process-backed Apps: same rule as Static, no
  // branching. Only HTML documents are touched; JS/CSS/API/WebSocket/SSE/
  // images pass through byte-identical (gated on the UPSTREAM content type,
  // not the request Accept, so curl and crawlers see the same OG as browsers).
  // The upstream stays payload-opaque — this is the same normalization the
  // Static lane applies.
  if (
    request.method.toUpperCase() === "GET" &&
    (response.headers.get("content-type") || "")
      .toLowerCase()
      .includes("text/html")
  ) {
    const encoding = (response.headers.get("content-encoding") || "")
      .toLowerCase()
      .trim();
    if (!encoding || encoding === "identity") {
      try {
        const meta = await resolveFixedUrlMeta(db, resolved, match.host);
        const html = await response.text();
        if (traceSurface) {
          console.log(
            `INSTANCE_SURFACE_BODY run=${route.runId} route=${route.id} chars=${html.length} elapsed_ms=${Date.now() - surfaceDialStartedAt}`,
          );
        }
        const withAppAuth = injectProcessApplicationAuth(html);
        const presented = meta ? injectFixedUrlPresentation(withAppAuth, meta) : withAppAuth;
        const refreshed = refreshPublicAuthority
          ? injectAppViewRefresh(presented)
          : presented;
        const injected = showAtoChip ? injectAppInfoChip(refreshed) : refreshed;
        outgoing.delete("content-length");
        // The entry document is per-App presentation, never shared-cacheable
        // long; upstream caching headers must not pin a renamed title.
        outgoing.set("cache-control", "private, no-store");
        return new Response(injected, {
          status: response.status,
          statusText: response.statusText,
          headers: outgoing,
        });
      } catch {
        if (traceSurface) {
          console.log(
            `INSTANCE_SURFACE_BODY_FAILED run=${route.runId} route=${route.id} elapsed_ms=${Date.now() - surfaceDialStartedAt}`,
          );
        }
        // Fall through to the untouched upstream body on any injection fault:
        // a presentation failure must never break the App itself. The body was
        // consumed above, so refetch is impossible — return a retryable error
        // rather than an empty 200.
        return appProxyJson({ error: "instance_upstream_unreadable" }, 502, {
          "cache-control": "no-store",
        });
      }
    }
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: outgoing,
  });
}

const instanceStateSyncEnvelope = z.object({
  operation_id: z.string().regex(/^[a-zA-Z0-9_-]{16,128}$/),
  source_client_id: z.string().regex(/^[a-zA-Z0-9_-]{16,128}$/),
  generation: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
});

async function handleInstanceStateWrite(
  request: Request,
  db: ReturnType<typeof createDb>,
  instanceId: string,
  currentSchemaId: string,
  quotaBytes: number,
  env: AppEnv["Bindings"],
  ctx: ExecutionContext,
  publicAuthority: GuestInviteAppAuthority | null,
  sessionOnly: boolean,
): Promise<Response> {
  if (sessionOnly) {
    return appProxyJson({ error: "trial_storage_not_persistent" }, 403, {
      "cache-control": "private, no-store",
    });
  }
  if (request.method === "GET") {
    // The authoritative read: after a browser-state cutover the DataResource
    // document is served for the migrated key, the legacy payload otherwise.
    const state = await readAuthoritativeInstanceState(
      db,
      instanceId,
      env.ARTIFACT_BUCKET,
    );
    ctx.waitUntil(dispatchInstanceStateOutbox(env, instanceId));
    return appProxyJson(
      {
        protocol: "ato.browser-instance-state@1",
        state_key: "local_storage",
        revision: state.revision,
        generation: state.generation,
        schema_id: currentSchemaId,
        state: state.state,
      },
      200,
      { "cache-control": "private, no-store" },
    );
  }
  if (request.method.toUpperCase() !== "POST") {
    return appProxyJson({ error: "method_not_allowed" }, 405, {
      allow: "GET, POST",
    });
  }
  // Stale-software fence: a tab that hydrated under S1 must not write onto S2
  // state after an update. The sync envelope below also requires this header;
  // legacy, unfenced clients must reopen the host-managed bridge.
  const observed = request.headers.get("x-ato-observed-schema");
  if (observed && observed !== currentSchemaId) {
    return appProxyJson(
      { error: "stale_schema", current_schema_id: currentSchemaId },
      409,
      { "cache-control": "no-store" },
    );
  }
  // The document that legitimately writes here is served from this exact
  // origin. Anything else reaching this endpoint with the owner's cookie is
  // a cross-site write attempt against their data.
  if (!isSameOriginRequest(request.url, request.headers)) {
    return appProxyJson({ error: "instance_state_origin_forbidden" }, 403);
  }
  // Bound the body before parsing: the ceiling is enforced again on the
  // APPLIED state, but a request that could never fit should not be buffered.
  let body: unknown;
  try {
    body = JSON.parse(
      new TextDecoder().decode(
        await readBoundedBody(
          request.body,
          INSTANCE_STATE_REQUEST_MAX_BYTES,
          "instance_state_too_large",
          request.headers.get("content-length"),
        ),
      ),
    );
  } catch (error) {
    if (error instanceof SizeLimitError)
      return appProxyJson({ error: error.code, ...error.details }, 413);
    return appProxyJson({ error: "instance_state_invalid_json" }, 400);
  }
  const delta = parseStateDelta(body);
  if (!delta.ok) {
    return appProxyJson({ error: delta.code }, 400);
  }

  const envelope = instanceStateSyncEnvelope.safeParse(body);
  if (!envelope.success || !observed) {
    return appProxyJson(
      { error: "instance_state_sync_envelope_required" },
      400,
    );
  }
  if (
    publicAuthority &&
    !(await publicInviteAuthorityIsLive(env.DB, {
      instanceId,
      inviteId: publicAuthority.inviteId,
      guestId: publicAuthority.guestId,
      nowIso: new Date().toISOString(),
    }))
  ) {
    return appProxyJson({ error: "public_authority_expired" }, 401, {
      "cache-control": "no-store",
    });
  }
  const written = await writeInstanceStateDelta(db, {
    instanceId,
    operationId: envelope.data.operation_id,
    sourceClientId: envelope.data.source_client_id,
    generation: envelope.data.generation,
    schemaId: observed,
    operations: delta.value,
    quotaBytes,
    telemetryEnv: env,
    bodyStore: env.ARTIFACT_BUCKET,
    publicInviteAuthority: publicAuthority
      ? {
          inviteId: publicAuthority.inviteId,
          guestId: publicAuthority.guestId,
        }
      : undefined,
  });
  if (!written.ok) {
    if (
      publicAuthority &&
      !(await publicInviteAuthorityIsLive(env.DB, {
        instanceId,
        inviteId: publicAuthority.inviteId,
        guestId: publicAuthority.guestId,
        nowIso: new Date().toISOString(),
      }))
    ) {
      return appProxyJson({ error: "public_authority_expired" }, 401, {
        "cache-control": "no-store",
      });
    }
    // An oversize result leaves the LAST GOOD state in place; the client is
    // told the write was refused rather than being allowed to believe a
    // truncated state was saved.
    const status = written.code === "instance_state_operations_required" ? 403 : [
      "instance_state_write_contention",
      "stale_generation",
      "operation_id_conflict",
      // The legacy lane is frozen after a browser-state cutover; the Resource
      // document is authoritative, so this write is refused, never forked.
      "instance_state_cutover_active",
    ].includes(written.code)
      ? 409
      : // 507 Insufficient Storage, not 413: the request is not too large,
        // the ACCOUNT is full. The bridge inside the App shows the person a
        // save failure either way, but the two are different problems and a
        // 413 would send them looking at the wrong one.
        written.code === "instance_state_quota_exceeded"
        ? 507
        : written.code === "instance_state_too_large" ||
            written.code === "instance_state_too_many_items"
          ? 413
          : 400;
    return appProxyJson(
      {
        error: written.code,
        ...(written.code === "instance_state_too_large"
          ? sizeLimitDetails(MAX_STATE_BYTES)
          : {}),
      },
      status,
      { "cache-control": "no-store" },
    );
  }
  ctx.waitUntil(dispatchInstanceStateOutbox(env, instanceId));
  return appProxyJson(
    {
      protocol: "ato.browser-instance-state@1",
      generation: written.generation,
      replay: !!written.replay,
      revision: written.revision,
      state_digest: written.digest,
      byte_size: written.byte_size,
    },
    200,
    { "cache-control": "no-store" },
  );
}

/**
 * The `window.storage` lane.
 *
 * Same-origin only, POST only, and the instance id comes from the already
 * authorized app host — never from application JavaScript.
 *
 * The fence and the write id arrive in the body from the injected bridge. An
 * app could of course POST here itself with no fence and get last-writer-wins;
 * that is the same power it already has over its own instance's data, and the
 * fence exists to stop accidental loss between two honest clients, not to
 * defend the app from itself.
 */
async function handleClaudeStorageRequest(
  request: Request,
  d1: D1Database,
  instanceId: string,
  currentSchemaId: string,
  quotaBytes: number,
  publicAuthority: GuestInviteAppAuthority | null,
  sessionOnly: boolean,
): Promise<Response> {
  if (sessionOnly) {
    return appProxyJson({ error: "trial_storage_not_persistent" }, 403, {
      "cache-control": "private, no-store",
    });
  }
  if (request.method.toUpperCase() !== "POST") {
    return appProxyJson({ error: "method_not_allowed" }, 405, {
      allow: "POST",
    });
  }
  if (!isSameOriginRequest(request.url, request.headers)) {
    return appProxyJson({ error: "claude_storage_origin_forbidden" }, 403);
  }
  const declaredLength = Number(request.headers.get("content-length") ?? "0");
  if (
    Number.isFinite(declaredLength) &&
    declaredLength > MAX_CLAUDE_STORAGE_VALUE_BYTES + 64 * 1024
  ) {
    return appProxyJson({ error: "claude_storage_value_too_large" }, 413);
  }

  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return appProxyJson({ error: "claude_storage_invalid_json" }, 400);
  }
  const parsed = parseClaudeStorageRequest(body);
  if (!parsed.ok) {
    return appProxyJson(
      { error: parsed.code },
      parsed.code === "claude_storage_value_too_large"
        ? 413
        : parsed.code === "claude_storage_scope_unsupported"
          ? 422
          : 400,
      { "cache-control": "no-store" },
    );
  }

  const operation = parsed.value;
  if (operation.operation === "set" || operation.operation === "delete") {
    const observed = request.headers.get("x-ato-observed-schema");
    if (observed && observed !== currentSchemaId) {
      return appProxyJson(
        { error: "stale_schema", current_schema_id: currentSchemaId },
        409,
        { "cache-control": "no-store" },
      );
    }
  }

  // The revision rides in a header, never in the body: the body stays exactly
  // the shape Claude's API returns, so an app written against it sees nothing
  // new, while the bridge still learns the base for its next write.
  const noStore = { "cache-control": "no-store" };
  const withRevision = (revision: number) => ({
    ...noStore,
    "x-ato-storage-revision": String(revision),
  });

  if (operation.operation === "get") {
    const stored = await getSharedStorageValue(d1, instanceId, operation.key);
    return appProxyJson(
      stored.value === null
        ? null
        : { key: stored.key, value: stored.value, shared: true },
      200,
      withRevision(stored.revision),
    );
  }
  if (operation.operation === "set") {
    if (
      publicAuthority &&
      !(await publicInviteAuthorityIsLive(d1, {
        instanceId,
        inviteId: publicAuthority.inviteId,
        guestId: publicAuthority.guestId,
        nowIso: new Date().toISOString(),
      }))
    ) {
      return appProxyJson({ error: "public_authority_expired" }, 401, noStore);
    }
    const result = await setSharedStorageValue(d1, {
      instanceId,
      key: operation.key,
      value: operation.value,
      expectedRevision: operation.expectedRevision,
      writeId: operation.writeId,
      quotaBytes,
      publicInviteAuthority: publicAuthority
        ? {
            inviteId: publicAuthority.inviteId,
            guestId: publicAuthority.guestId,
          }
        : undefined,
    });
    if (!result.ok) {
      if (
        publicAuthority &&
        !(await publicInviteAuthorityIsLive(d1, {
          instanceId,
          inviteId: publicAuthority.inviteId,
          guestId: publicAuthority.guestId,
          nowIso: new Date().toISOString(),
        }))
      ) {
        return appProxyJson(
          { error: "public_authority_expired" },
          401,
          noStore,
        );
      }
      return storageRefusal(result);
    }
    return appProxyJson(
      { key: result.value.key, value: result.value.value, shared: true },
      200,
      withRevision(result.value.revision),
    );
  }
  if (operation.operation === "delete") {
    if (
      publicAuthority &&
      !(await publicInviteAuthorityIsLive(d1, {
        instanceId,
        inviteId: publicAuthority.inviteId,
        guestId: publicAuthority.guestId,
        nowIso: new Date().toISOString(),
      }))
    ) {
      return appProxyJson({ error: "public_authority_expired" }, 401, noStore);
    }
    const result = await deleteSharedStorageValue(d1, {
      instanceId,
      key: operation.key,
      expectedRevision: operation.expectedRevision,
      writeId: operation.writeId,
      quotaBytes,
      publicInviteAuthority: publicAuthority
        ? {
            inviteId: publicAuthority.inviteId,
            guestId: publicAuthority.guestId,
          }
        : undefined,
    });
    if (!result.ok) {
      if (
        publicAuthority &&
        !(await publicInviteAuthorityIsLive(d1, {
          instanceId,
          inviteId: publicAuthority.inviteId,
          guestId: publicAuthority.guestId,
          nowIso: new Date().toISOString(),
        }))
      ) {
        return appProxyJson(
          { error: "public_authority_expired" },
          401,
          noStore,
        );
      }
      return storageRefusal(result);
    }
    return appProxyJson(
      { key: result.key, deleted: result.deleted, shared: true },
      200,
      withRevision(result.revision),
    );
  }
  return appProxyJson(
    await listSharedStorageKeys(d1, instanceId, operation.prefix),
    200,
    noStore,
  );
}

/**
 * A refused write, said in a way the caller can act on.
 *
 * A conflict carries the revision that IS current, so the app can re-read and
 * decide. It is a 409 and never a retry: the bridge must not replay it, and
 * this host must not merge on the app's behalf.
 */
function storageRefusal(
  result:
    | { ok: false; code: "claude_storage_quota_exceeded" }
    | { ok: false; code: "claude_storage_conflict"; currentRevision: number },
): Response {
  if (result.code === "claude_storage_quota_exceeded")
    return appProxyJson({ error: result.code }, 507, {
      "cache-control": "no-store",
    });
  return appProxyJson(
    {
      error: result.code,
      current_revision: result.currentRevision,
      message:
        "This key changed since the value being saved was read. Nothing was overwritten.",
    },
    409,
    { "cache-control": "no-store" },
  );
}

/** The instance's current artifact manifest, verified against its digest. */
async function resolveArtifactManifest(
  env: AppEnv["Bindings"],
  db: ReturnType<typeof createDb>,
  schema: typeof computeSchemas.$inferSelect,
  requestedPath?: string,
) {
  // Readiness is ONE definition, shared with Discover publish and the feed:
  // a schema is servable while its Static Web definition resolves — a
  // Formation digest straight from R2, or a wizard materialization that is
  // ready. See `resolveStaticWebDefinition`.
  const definition = await timeRequest(env.DB, "definition", () =>
    resolveStaticWebDefinition(db, schema),
  );
  if (!definition.ok) {
    return { ok: false as const, code: "compute_instance_artifact_missing" };
  }
  const requested = requestedPath?.match(
    /^\/__ato\/assets\/(sha256:[a-f0-9]{64})\//,
  )?.[1];
  let manifestDigest = definition.manifestDigest;
  if (requested && requested !== definition.manifestDigest) {
    const schemaHistory = await db
      .select()
      .from(computeSchemas)
      .where(eq(computeSchemas.computeId, schema.computeId));
    const belongsToCompute = schemaHistory.some(
      (historicalSchema) =>
        historicalSchema.staticMaterializationId === requested,
    );
    if (!belongsToCompute) {
      for (const historicalSchema of schemaHistory) {
        const historicalDefinition = await resolveStaticWebDefinition(
          db,
          historicalSchema,
        );
        if (
          historicalDefinition.ok &&
          historicalDefinition.manifestDigest === requested
        ) {
          manifestDigest = requested;
          break;
        }
      }
    } else {
      manifestDigest = requested;
    }
    if (manifestDigest !== requested) {
      return { ok: false as const, code: "not_found" };
    }
  }
  const loaded = await timeRequest(env.DB, "manifest", () =>
    loadInstanceManifest(
      env.STATIC_ARTIFACTS,
      manifestDigest,
      httpTiming(env.DB),
    ),
  );
  return loaded.ok ? { ...loaded, manifestDigest, activeManifestDigest: definition.manifestDigest } : loaded;
}

async function serveInstanceArtifact(
  request: Request,
  env: AppEnv["Bindings"],
  db: ReturnType<typeof createDb>,
  url: URL,
  resolved: ResolvedInstance,
  schema: typeof computeSchemas.$inferSelect,
  refreshPublicAuthority: boolean,
  showAtoChip = false,
  sessionOnly = false,
  browserStatePersistence?: "session",
): Promise<Response> {
  if (
    request.method.toUpperCase() !== "GET" &&
    request.method.toUpperCase() !== "HEAD"
  ) {
    return appProxyJson({ error: "method_not_allowed" }, 405, {
      allow: "GET, HEAD",
    });
  }

  const assetStarted = performance.now();
  const manifest = await resolveArtifactManifest(env, db, schema, url.pathname);
  if (!manifest.ok) {
    return appProxyJson(
      { error: manifest.code },
      manifest.code === "compute_instance_artifact_missing" ||
        manifest.code === "not_found"
        ? 404
        : 502,
    );
  }

  const requestedNamespaceDigest = instanceAssetNamespaceDigest(url.pathname);
  const resolvedFile = resolveInstanceFile(
    manifest.manifest,
    request,
    url.pathname,
  );
  if (!resolvedFile) {
    return appProxyJson({ error: "not_found" }, 404);
  }
  if (requestedNamespaceDigest && resolvedFile.isEntry && !scopedGuestEntryAllowed({
    environment: env.APP_ENV, publicGuestAuthorized: refreshPublicAuthority,
    requestedDigest: requestedNamespaceDigest, activeDigest: manifest.activeManifestDigest,
    headers: request.headers,
  })) {
    return appProxyJson({ error: "not_found" }, 404);
  }

  const isWidgetDocument =
    !resolvedFile.isEntry &&
    requestedNamespaceDigest === null &&
    /^text\/html(?:;|$)/i.test(resolvedFile.file.media_type) &&
    (await widgetsForSchema(db, schema.id)).some(
      (widget) => widget.path === `/${resolvedFile.path}`,
    );

  let prepared: Awaited<ReturnType<typeof prepareInstanceAsset>>;
  try {
    prepared = await timeRequest(env.DB, "artifact", () =>
      prepareInstanceAsset(
        env.STATIC_ARTIFACTS,
        resolvedFile.file,
        manifest.manifest,
        manifest.manifestDigest,
        resolvedFile.path,
        resolvedFile.isEntry || isWidgetDocument,
        httpTiming(env.DB),
      ),
    );
  } catch (error) {
    if (
      error instanceof Error &&
      error.message === "static_web_blob_digest_mismatch"
    ) {
      return appProxyJson({ error: error.message }, 502);
    }
    throw error;
  }
  if (!prepared) {
    return appProxyJson({ error: "static_web_blob_missing" }, 502);
  }

  if (resolvedFile.isEntry || isWidgetDocument) {
    // Entry and declared Widget documents execute against this Instance, so
    // both carry its runtime bridges and are never cacheable. Other HTML files
    // remain ordinary immutable assets: declaring the path is what makes a
    // child document an Application-owned standalone Surface.
    const [stateResult, meta, tags] = await Promise.all([
      timeRequest(env.DB, "state", () =>
        sessionOnly
          ? Promise.resolve({
              canonical: encodeBrowserState(emptyBrowserState()),
              revision: 0,
              generation: 0,
            })
          : readAuthoritativeInstanceState(
              db,
              resolved.instance.id,
              env.ARTIFACT_BUCKET,
            ),
      ).then(
        (value) => ({ ok: true as const, value }),
        () => ({ ok: false as const }),
      ),
      timeRequest(env.DB, "presentation", () =>
        resolveFixedUrlMeta(db, resolved, url.host),
      ),
      timeRequest(env.DB, "bridges", () =>
        runtimeBridgeTags(
          bridgeOptions(env),
          prepared.allowsInlineRuntime === true,
        ),
      ),
    ]);
    if (!stateResult.ok)
      return appProxyJson({ error: "instance_state_unreadable" }, 500);
    const state = stateResult.value;
    const htmlStarted = performance.now();
    // Only verified, user-independent artifact/SDK code is cached. All state,
    // credentials and presentation below are generated after live authorization.
    const document = prepared.body as string;
    // State/schema JSON precede State, Data and Operations. Auth recovery and
    // window.storage are inserted ahead of them below, in their existing order.
    const afterState =
      (!refreshPublicAuthority && envFlagOn(env.DATA_RESOURCES_ENABLED)
        ? tags.data
        : "") +
      (envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED) ? tags.operations : "");
    // The persistence the bridge reads before it mirrors anything. A trial or
    // invite (sessionOnly) has always said session; a gateway that keeps
    // browser storage in each person's browser says so explicitly. Nothing
    // else about sessionOnly changes here.
    const persistence =
      sessionOnly || browserStatePersistence === "session"
        ? ("session" as const)
        : undefined;
    const withData = injectInstanceState(
      document,
      state.canonical,
      schema.id,
      {
        revision: state.revision,
        generation: state.generation,
        ...(persistence ? { persistence } : {}),
      },
      { state: tags.state, afterState },
    );
    const withAuthorityRefresh = refreshPublicAuthority
      ? injectAppViewRefresh(withData)
      : withData;
    const withCoop = injectCoopPresence(withAuthorityRefresh);
    // The App Room SDK tag is opt-in by design: it defines the API and
    // connects only when the app calls join(). Flag-gated so the surface
    // does not silently appear.
    const withRoom = envFlagOn(env.APP_ROOM_ENABLED)
      ? injectAppRoom(withCoop)
      : withCoop;
    // Parser-blocking, ahead of application code: an app that reads
    // `window.storage` at module scope must not see it undefined.
    const withStorage = injectClaudeStorage(withRoom, tags.storage);
    const presented = meta
      ? injectFixedUrlPresentation(withStorage, meta)
      : withStorage;
    const chipped = showAtoChip ? injectAppInfoChip(presented) : presented;
    // Account members only: a Public view has no session to recover, and its
    // own credential refresh already lives in the App View bridge. Injected
    // last so it lands ahead of every other script.
    const html = refreshPublicAuthority
      ? chipped
      : injectAuthRecovery(chipped, tags.auth);
    httpTiming(env.DB)?.record("html", htmlStarted);
    const headers = instanceEntryHeaders(resolvedFile.file.media_type);
    headers.set(APP_PROXY_HEADER, "routed");
    headers.set("x-ato-instance-state-revision", String(state.revision));
    headers.set("x-ato-current-schema", schema.id);
    applyEmbedFramingHeaders(headers, "sandboxed", frameAncestorOrigins(env));
    return new Response(request.method === "HEAD" ? null : html, {
      status: 200,
      headers,
    });
  }

  const headers = instanceAssetHeaders(resolvedFile.file, prepared.etag);
  headers.set(APP_PROXY_HEADER, "routed");
  // Every asset used to be invisible in Server-Timing, which made the
  // per-file authorization/resolution cost impossible to see in production.
  headers.set(
    "Server-Timing",
    `ato_asset;dur=${(performance.now() - assetStarted).toFixed(1)}, ato_asset_cache;desc="PRIVATE"`,
  );
  applyEmbedFramingHeaders(headers, "sandboxed", frameAncestorOrigins(env));
  if (matchesIfNoneMatch(request.headers.get("if-none-match"), prepared.etag)) {
    if (typeof prepared.body !== "string") await prepared.body.cancel();
    headers.set("Content-Length", String(prepared.size));
    return new Response(null, { status: 304, headers });
  }
  headers.set("Content-Length", String(prepared.size));
  if (request.method === "HEAD") {
    // The body was fetched to prove the blob exists; nothing will read it.
    if (typeof prepared.body !== "string") await prepared.body.cancel();
    return new Response(null, { status: 200, headers });
  }
  return new Response(prepared.body, { status: 200, headers });
}

export async function handleAppProxy(
  request: Request,
  env: AppEnv["Bindings"],
  _ctx: ExecutionContext,
  match: AppProxyHostMatch,
  deps: AppProxyDeps = {},
): Promise<Response> {
  if (match.hostSlug === "embed" || match.hostSlug.startsWith("emb-")) {
    return platformPorts().appProxyHosts.embedHost({
      request,
      env,
      ctx: _ctx,
      match,
      resolveSession: deps.resolveSession ?? getSessionFromRequest,
    });
  }
  if (new URL(request.url).pathname === "/__ato/mcp") {
    const instance = await resolveInstanceByHostSlug(
      createDb(env.DB),
      match.hostSlug,
    );
    if (!instance)
      return appProxyJson({ error: "compute_instance_not_found" }, 404);
    if (instance.instance.libraryRemovedAt)
      return appProxyJson({ error: "compute_instance_uninstalled" }, 410, {
        "cache-control": "no-store",
      });
    const { handleInstanceMcp } =
      await import("./services/instance_operations/gateway");
    return handleInstanceMcp(request, env, instance.instance.id);
  }
  const resolveSession = deps.resolveSession ?? getSessionFromRequest;
  const fetchUpstream = deps.fetchUpstream ?? ((req: Request) => fetch(req));

  // Reserved official hosts are decided BEFORE any lookup. Checking first is
  // what makes the reservation real: a row that somehow carried a reserved
  // slug could otherwise be served on a URL the product has promised.
  if (isReservedAppHostSlug(match.hostSlug)) {
    if (match.hostSlug === PLAYGROUND_HOST_SLUG) {
      // The official Playground host is served by the platform itself.
      return platformPorts().appProxyHosts.playgroundHost({
        request,
        env,
        ctx: _ctx,
        match,
        resolveSession,
      });
    }
    return appProxyJson({ error: "app_proxy_binding_not_found" }, 404);
  }

  const runtimeAsset = await runtimeBridgeResponse(request, bridgeOptions(env));
  if (runtimeAsset) return runtimeAsset;

  const db = createDb(env.DB);
  const [binding, instanceCandidate] = await Promise.all([
    timeRequest(env.DB, "binding", () =>
      lookupBindingBySlug(db, match.hostSlug),
    ),
    timeRequest(env.DB, "instance_lookup", () =>
      resolveInstanceByHostSlug(db, match.hostSlug),
    ),
  ]);
  if (!binding) {
    // Personal Apps v0: a stable ComputeInstance host, not a Run session.
    // Bindings are checked first so the Run lane keeps its exact behavior;
    // the two host namespaces are disjoint, so this is a fallthrough, not a
    // precedence decision.
    const resolved = instanceCandidate;
    if (resolved) {
      return handleComputeInstanceRequest(
        request,
        env,
        _ctx,
        db,
        match,
        resolved,
        {
          resolveSession,
          resolveRawSession: deps.resolveRawSession,
          resolveInstanceRole: deps.resolveInstanceRole,
          browserStatePersistence: deps.browserStatePersistence,
          ensureReadyRoute: deps.ensureReadyRoute,
          fetchUpstream,
        },
      );
    }
    return appProxyJson({ error: "app_proxy_binding_not_found" }, 404);
  }

  const authRecoveryCallback = authRecoveryCallbackResponse(request);
  if (authRecoveryCallback) return authRecoveryCallback;

  const responseOrigins = responseFrameAncestorOrigins(env, binding.accessMode);
  const bindingError = (
    body: Parameters<typeof appProxyJson>[0],
    status: Parameters<typeof appProxyJson>[1],
    extraHeaders?: Parameters<typeof appProxyJson>[2],
  ) => {
    const response = appProxyJson(body, status, extraHeaders);
    applyEmbedFramingHeaders(
      response.headers,
      (binding.embedPolicy as EmbedPolicy) ?? "sandboxed",
      responseOrigins,
    );
    response.headers.set("cache-control", "no-store");
    return response;
  };
  const servability = bindingServability(binding);
  if (servability === "stopped") {
    return bindingError({ error: "app_proxy_binding_stopped" }, 410);
  }
  if (servability === "expired") {
    // `reason: "session_expired"` is a stable alias of `error` for the client's
    // expiry-detection vocabulary (shared with the launch/web-run `status:
    // "expired"` + `remaining_ms: 0` contract) — the `error` code itself is
    // unchanged so existing callers matching on it keep working.
    return bindingError(
      { error: "app_proxy_binding_expired", reason: "session_expired" },
      410,
    );
  }
  if (servability === "pending") {
    // Activation v2: the host is minted but the surface has not passed the
    // control-plane readiness probe yet. Retryable, never cached, and short
    // circuited BEFORE auth or any upstream dial.
    return bindingError({ error: "app_proxy_binding_pending" }, 503, {
      "cache-control": "no-store",
      "retry-after": "1",
    });
  }

  if (binding.accessMode === APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW) {
    const [preview] = await db
      .select({
        userId: runs.userId,
        visibility: capsules.visibility,
        moderationStatus: capsules.moderationStatus,
      })
      .from(runs)
      .innerJoin(capsules, eq(capsules.id, runs.capsuleId))
      .where(eq(runs.id, binding.runId))
      .limit(1);
    // A persisted mode is not perpetual publication permission. Revocation
    // applies even with a live binding, and an owned Run never becomes public.
    if (!preview || preview.userId !== null || !isCapsulePubliclyRunnable(preview)) {
      return bindingError({ error: "not_found" }, 404);
    }
  }

  const requestUrl = new URL(request.url);
  const pathname = requestUrl.pathname;
  const isAppViewExchange = pathname === APP_VIEW_ACCESS_EXCHANGE_PATH;
  const isSurfaceExchange = pathname === SURFACE_ACCESS_EXCHANGE_PATH;
  const isSurfaceConnect = pathname === SURFACE_CONNECT_PATH;
  const isSurfaceControlPath = isSurfaceExchange || isSurfaceConnect;

  // App-host requests bypass API CORS middleware. A preflight authorizes no
  // viewer and reaches neither session authentication, signing nor upstream.
  if (isSurfaceExchange && request.method.toUpperCase() === "OPTIONS") {
    const origin = request.headers.get("origin");
    const allowedOrigins = new Set([
      `https://${match.host}`,
      ...frameAncestorOrigins(env),
    ]);
    const requestedHeaders = (
      request.headers.get("access-control-request-headers") ?? ""
    )
      .split(",")
      .map((value) => value.trim().toLowerCase())
      .filter(Boolean);
    if (
      !origin ||
      !allowedOrigins.has(origin) ||
      request.headers.get("access-control-request-method")?.toUpperCase() !==
        "POST" ||
      requestedHeaders.some(
        (value) => !["content-type", "authorization"].includes(value),
      )
    ) {
      return appProxyJson({ error: "surface_preflight_forbidden" }, 403);
    }
    return new Response(null, {
      status: 204,
      headers: {
        "access-control-allow-origin": origin,
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "POST",
        "access-control-allow-headers": "Content-Type, Authorization",
        "cache-control": "no-store",
        vary: "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
      },
    });
  }
  let authenticatedUserId: string | null = null;
  let guestId: string | null = null;
  let appViewSetCookie: string | null = null;
  if (binding.accessMode === APP_PROXY_ACCESS_MODE_GUEST) {
    if (isAppViewExchange) {
      return exchangeAppViewAccess(request, env, async (rawToken) => {
        const consumed = await consumeGuestAppViewToken(env.DB, {
          bindingId: binding.id,
          rawToken,
          nowIso: new Date().toISOString(),
        });
        const principal = normalizePrincipal(binding.principalType, binding.ownerUserId);
        return consumed.ok && principal?.type === "guest" && principal.id === consumed.guestId
          ? consumed : { ok: false as const };
      });
    }
    const rawToken = requestUrl.searchParams.get(APP_VIEW_TOKEN_QUERY);
    if (rawToken) {
      const consumed = await consumeGuestAppViewToken(env.DB, {
        bindingId: binding.id,
        rawToken,
        nowIso: new Date().toISOString(),
      });
      if (!consumed.ok) {
        return appProxyJson(
          { error: "app_view_token_invalid_or_replayed" },
          403,
          {
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
          },
        );
      }
      guestId = consumed.guestId;
      const maxAgeSeconds = Math.max(
        1,
        Math.floor((Date.parse(consumed.expiresAt) - Date.now()) / 1_000),
      );
      appViewSetCookie = appViewCookie(consumed.cookie, maxAgeSeconds);
    } else {
      const cookie = cookieValue(request.headers, APP_VIEW_COOKIE);
      guestId = cookie
        ? await guestForAppViewCookie(env.DB, {
            bindingId: binding.id,
            cookie,
            nowIso: new Date().toISOString(),
          })
        : null;
    }
    const principal = normalizePrincipal(
      binding.principalType,
      binding.ownerUserId,
    );
    if (!guestId || principal?.type !== "guest" || principal.id !== guestId) {
      return appProxyJson({ error: "app_view_access_required" }, 401, {
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
      });
    }
    if (rawToken && !isSurfaceControlPath) {
      requestUrl.search = stripQueryParameter(
        requestUrl.search,
        APP_VIEW_TOKEN_QUERY,
      );
      return new Response(null, {
        status: 303,
        headers: {
          location: requestUrl.toString(),
          "set-cookie": appViewSetCookie as string,
          "cache-control": "no-store",
          "referrer-policy": "no-referrer",
          [APP_PROXY_HEADER]: "routed",
        },
      });
    }
  } else if (binding.accessMode === APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW) {
    // Submission Wizard Step 4 preview (ADR-004). EXPLICIT branch: without it
    // an unknown access mode would fall into the generic owner branch below by
    // accident, which is fail-closed-ish but not intentional.
    //
    // Reserved surface routes are refused outright — a wizard preview holds no
    // SessionSurfaceDescriptor and must never mint a surface assertion (that
    // assertion IS an Ato identity, and no Ato identity crosses this boundary).
    if (isSurfaceControlPath) {
      return appProxyJson({ error: "surface_route_not_supported" }, 404);
    }
    // ADR-007 quiesce gate. While the owning attempt is quiescing/capturing the
    // proxy admits NO new request to the held upstream — that refusal is what
    // makes the `quiesced{inflight: 0}` ack reachable, and it is checked BEFORE
    // authentication so a slow sign-in cannot smuggle a request into a drain.
    if (await wizardPreviewIsQuiescing(db, binding.runId)) {
      return appProxyJson({ error: "app_proxy_binding_quiescing" }, 503, {
        "cache-control": "no-store",
        "retry-after": "2",
      });
    }
    // No WebSocket for a held preview. The quiesce gate above only refuses NEW
    // requests; a socket opened before it engaged would stay attached to the
    // guest for the whole drain window and beyond, so `quiesced{inflight: 0}`
    // would be asserted over live traffic. A socket is unbounded by nature and
    // cannot be reconciled with that ack without a per-binding Durable Object,
    // so this access mode refuses the upgrade rather than claim a drain it did
    // not get (see WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS).
    if ((request.headers.get("upgrade") || "").toLowerCase() === "websocket") {
      return appProxyJson({ error: "app_proxy_upgrade_not_supported" }, 501, {
        "cache-control": "no-store",
      });
    }
    const session = await resolveSession(
      env,
      request.url,
      withSessionCookieFromBearer(request.headers, env),
    );
    if (!session?.user?.id) {
      if (isBrowserNavigation(request)) {
        return signInRedirect(env, request, match);
      }
      return appProxyJson({ error: "auth_required" }, 401);
    }
    // The submitting admin is the SOLE authorized viewer of an unreviewed build.
    if (!authorizeOwner(binding, session.user.id)) {
      return appProxyJson({ error: "not_found" }, 404);
    }
    // NOTE the deliberate omission: `authenticatedUserId` stays null. It is only
    // ever used to derive a surface principal (an injected identity), and the
    // wizard preview injects nothing upstream — stripAtoCredentials removes the
    // Ato cookies, the bearer, the surface assertion and the lease-token header,
    // and no assertion is ever added back.
  } else if (binding.accessMode !== APP_PROXY_ACCESS_MODE_PUBLIC_PREVIEW) {
    // Authentication. Cross-subdomain Ato cookie (.ato.run) or a Bearer token.
    const session = await resolveSession(
      env,
      request.url,
      withSessionCookieFromBearer(request.headers, env),
    );
    if (!session?.user?.id) {
      if (isBrowserNavigation(request)) {
        return signInRedirect(env, request, match);
      }
      return appProxyJson({ error: "auth_required" }, 401);
    }

    // Authorization — the run owner only (workspace membership: future).
    if (!authorizeOwner(binding, session.user.id)) {
      return appProxyJson({ error: "not_found" }, 404);
    }
    authenticatedUserId = session.user.id;
  }

  // Proxy. Only 'direct' (publicly reachable) upstreams are wired today; the
  // 'tunnel' kind is a later slice. Surface routes fail closed as unavailable,
  // rather than pretending that an unconnected gateway can accept access.
  if (binding.upstreamKind !== "direct" || !binding.upstreamUrl) {
    return appProxyJson(
      {
        error: isSurfaceControlPath
          ? "surface_gateway_unavailable"
          : "app_proxy_upstream_unavailable",
      },
      isSurfaceControlPath ? 503 : 502,
    );
  }

  // Ordinary Web proxy requests do not depend on the additive launch table.
  // Only reserved surface routes load and enforce the descriptor contract.
  if (!isSurfaceControlPath) {
    // WebSocket upgrades, SSE and streamed bodies all leave through this one
    // dial, so the assertion decision is made before the socket can exist.
    const runProof = await resolveBindingRunAssertion(db, env, binding);
    if (!runProof.ok) {
      return appProxyJson({ error: "surface_assertion_unavailable" }, 503, {
        "cache-control": "no-store",
        "retry-after": "1",
      });
    }
    return proxyToDirectUpstream(
      env,
      request,
      binding,
      match.host,
      fetchUpstream,
      responseOrigins,
      undefined,
      // ADR-007: only the wizard preview is bounded — every other access mode
      // streams unbounded exactly as it did before.
      binding.accessMode === APP_PROXY_ACCESS_MODE_WIZARD_PREVIEW
        ? WIZARD_PREVIEW_UPSTREAM_DEADLINE_MS
        : undefined,
      runProof.assertion,
    );
  }

  const launch =
    binding.surfaceJson == null
      ? await platformPorts().launchSurfaces.surfaceForRun(db, binding.runId)
      : {
          surfaceJson: binding.surfaceJson,
          surfaceContractVersion: binding.surfaceContractVersion,
          appUrl: null,
        };
  if (!launch || launch.surfaceJson == null) {
    return appProxyJson({ error: "session_surface_not_found" }, 404);
  }
  const surface = readPersistedSurface({
    surfaceJson: launch.surfaceJson,
    contractVersion: launch.surfaceContractVersion,
    legacyAppUrl: launch.appUrl,
    legacySurfaceId: `surface:${binding.runId}`,
  });
  if (!surface.ok) {
    return appProxyJson({ error: surface.error }, 409);
  }
  if (
    surface.descriptor.kind !== "pixel_stream" &&
    surface.descriptor.kind !== "terminal"
  ) {
    return appProxyJson({ error: "surface_route_not_supported" }, 404);
  }
  // Terminal v1 exposes interactive workload input and is intentionally never
  // available through guest/public-preview principals. A signed-in owner is
  // required even though Pixel may still use the established guest grant path.
  if (
    surface.descriptor.kind === "terminal" &&
    (!authenticatedUserId || binding.accessMode === APP_PROXY_ACCESS_MODE_GUEST)
  ) {
    return appProxyJson({ error: "auth_required" }, 401);
  }
  const principal: Principal | null =
    binding.accessMode === APP_PROXY_ACCESS_MODE_GUEST
      ? normalizePrincipal(binding.principalType, binding.ownerUserId)
      : authenticatedUserId
        ? { type: "user", id: authenticatedUserId }
        : null;
  if (!principal) {
    return appProxyJson({ error: "auth_required" }, 401);
  }

  const origin = request.headers.get("origin");
  const allowedOrigins = new Set([
    `https://${match.host}`,
    ...frameAncestorOrigins(env),
  ]);
  if (!origin || !allowedOrigins.has(origin)) {
    return appProxyJson({ error: "surface_origin_forbidden" }, 403);
  }
  const nowSeconds = deps.surfaceAssertion?.nowSeconds?.() ?? Math.floor(Date.now() / 1000);
  const runnerScoped = !!binding.runnerId && !!binding.leaseId;
  const liveScope = runnerScoped ? await resolveLiveRunnerSurfaceScope(db, binding, nowSeconds) : null;
  if (runnerScoped && !liveScope) {
    return appProxyJson({ error: "surface_execution_scope_unavailable" }, 409);
  }
  // Modern Connected Runner bindings never fall back to a global keyring.
  // Legacy managed bindings have no lease id and retain their existing codec.
  const codec = liveScope ? await buildRunnerSurfaceAssertionCodec(env, liveScope.execution) : null;
  const assertionDeps: AppProxyDeps["surfaceAssertion"] = runnerScoped ? (codec ?? undefined) : deps.surfaceAssertion;
  if (!assertionDeps || !assertionDeps.kid.trim()) {
    return appProxyJson({ error: "surface_assertion_unavailable" }, 503);
  }
  const [legacyRun] = liveScope ? [] : await db.select({ sessionId: runs.sessionId })
    .from(runs).where(eq(runs.id, binding.runId)).limit(1);
  const run = liveScope ?? legacyRun;
  if (!run?.sessionId) {
    return appProxyJson({ error: "surface_session_identity_missing" }, 409);
  }

  if (isSurfaceExchange) {
    if (request.method.toUpperCase() !== "POST") {
      return appProxyJson(
        { error: "surface_access_exchange_method_not_allowed" },
        405,
        { allow: "POST" },
      );
    }
    const exchangeError = (error: string, status: number) =>
      appProxyJson({ error }, status, {
        "access-control-allow-origin": origin,
        "access-control-allow-credentials": "true",
        "cache-control": "no-store",
        vary: "Origin",
      });
    let requested: SurfaceOperationalControls | undefined;
    try {
      const bytes = await readBoundedBody(
        request.body,
        4096,
        "surface_access_too_large",
        request.headers.get("content-length"),
      );
      if (bytes.byteLength > 0) {
        if (
          request.headers
            .get("content-type")
            ?.split(";", 1)[0]
            .trim()
            .toLowerCase() !== "application/json"
        )
          return exchangeError("surface_access_media_type_unsupported", 415);
        const parsed = surfaceAccessRequestSchema.safeParse(
          JSON.parse(new TextDecoder().decode(bytes)),
        );
        if (!parsed.success)
          return exchangeError("surface_access_invalid_payload", 400);
        requested = parsed.data.surface_controls;
      }
    } catch (error) {
      return exchangeError(
        error instanceof SizeLimitError
          ? error.code
          : "surface_access_invalid_payload",
        error instanceof SizeLimitError ? 413 : 400,
      );
    }
    if (
      (requested?.clipboard_paste || requested?.framebuffer_resize) &&
      (principal.type !== "user" ||
        !liveScope ||
        surface.descriptor.kind !== "pixel_stream" ||
        (requested.clipboard_paste &&
          !liveScope.surfaceControls?.clipboard_paste) ||
        (requested.framebuffer_resize &&
          !liveScope.surfaceControls?.framebuffer_resize))
    )
      return exchangeError("surface_controls_unavailable", 403);
    const ttlSeconds = Math.max(
      1,
      Math.min(assertionDeps.ttlSeconds ?? 60, 300),
    );
    const bindingExpiry = binding.expiresAt
      ? Math.floor(Date.parse(binding.expiresAt) / 1000)
      : Number.POSITIVE_INFINITY;
    const exp = Math.min(nowSeconds + ttlSeconds, bindingExpiry, liveScope?.expiresAt ?? Number.POSITIVE_INFINITY);
    if (!Number.isFinite(exp) || exp <= nowSeconds) {
      return appProxyJson({ error: "app_proxy_binding_expired" }, 410);
    }
    const assertion = await assertionDeps.signer.sign({
      aud: SURFACE_ASSERTION_AUDIENCE,
      session_id: run.sessionId,
      surface_id: surface.descriptor.surface_id,
      principal: { kind: principal.type, id: principal.id },
      ...(requested?.clipboard_paste ? { clipboard_paste: true } : {}),
      ...(requested?.framebuffer_resize ? { framebuffer_resize: true } : {}),
      exp,
      jti: assertionDeps.newJti?.() ?? ulid(),
      kid: assertionDeps.kid,
    });
    if (!assertion) {
      return appProxyJson({ error: "surface_assertion_unavailable" }, 503);
    }
    // The assertion is never returned in a response body or persisted. A
    // host-only HttpOnly cookie carries it to the same session host's WS route.
    const headers = new Headers({
      [APP_PROXY_HEADER]: "routed",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "set-cookie": surfaceAccessCookie(assertion, exp - nowSeconds),
      "access-control-allow-origin": origin,
      "access-control-allow-credentials": "true",
      vary: "Origin",
    });
    if (appViewSetCookie) headers.append("set-cookie", appViewSetCookie);
    return new Response(null, {
      status: 204,
      headers,
    });
  }

  if ((request.headers.get("upgrade") || "").toLowerCase() !== "websocket") {
    return appProxyJson({ error: "surface_websocket_required" }, 426);
  }
  const surfaceAssertion = cookieValue(request.headers, SURFACE_ACCESS_COOKIE);
  if (!surfaceAssertion) {
    return appProxyJson({ error: "surface_access_required" }, 401);
  }
  const validation = await assertionDeps.validator.validate({
    token: surfaceAssertion,
    expected: {
      session_id: run.sessionId,
      surface_id: surface.descriptor.surface_id,
      principal: { kind: principal.type, id: principal.id },
    },
    nowSeconds,
  });
  if (!validation.ok) {
    return appProxyJson(
      {
        error:
          validation.reason === "scope_mismatch"
            ? "surface_access_scope_mismatch"
            : "surface_access_invalid",
      },
      validation.reason === "scope_mismatch" ? 403 : 401,
    );
  }
  if (
    (validation.claims.clipboard_paste &&
      !liveScope?.surfaceControls?.clipboard_paste) ||
    (validation.claims.framebuffer_resize &&
      !liveScope?.surfaceControls?.framebuffer_resize)
  )
    return appProxyJson({ error: "surface_controls_unavailable" }, 403);
  const runProof = await resolveBindingRunAssertion(db, env, binding);
  if (!runProof.ok) {
    return appProxyJson({ error: "surface_assertion_unavailable" }, 503, {
      "cache-control": "no-store",
      "retry-after": "1",
    });
  }
  return proxyToDirectUpstream(
    env,
    request,
    binding,
    match.host,
    fetchUpstream,
    frameAncestorOrigins(env),
    surfaceAssertion,
    undefined,
    runProof.assertion,
  );
}

function appEnvIsProduction(env: AppEnv["Bindings"]): boolean {
  return (env.APP_ENV || "").trim().toLowerCase() === "production";
}

/**
 * Whether a raw Fly `app_url` may be returned when the proxy is disabled. Limited
 * to a dev/staging compat flag (`MANAGED_CLOUD_MVP_ALLOW_RAW_APP_URL="true"`) and
 * NEVER in production — prod either fronts the app with the proxy or refuses.
 */
export function rawAppUrlFallbackAllowed(env: AppEnv["Bindings"]): boolean {
  if (appEnvIsProduction(env)) return false;
  return (
    (env.MANAGED_CLOUD_MVP_ALLOW_RAW_APP_URL || "").trim().toLowerCase() ===
    "true"
  );
}

/**
 * Embed policy + app origin to surface in a status payload, as a rendering hint
 * for the PWA console (ato-api#92). The proxy framing header stays authoritative.
 * A managed-cloud proxy `app_url` under the app-proxy base host carries its
 * binding's persisted policy; any other origin (raw Fly, Connected Runner
 * ready_url) is `external_only` — open-in-new-tab only.
 */
export async function resolveEmbedPolicyForPayload(
  db: ReturnType<typeof createDb>,
  env: AppEnv["Bindings"],
  runId: string | null,
  appUrl: string | null,
): Promise<{ embedPolicy: EmbedPolicy; appOrigin: string | null }> {
  let appOrigin: string | null = null;
  try {
    appOrigin = appUrl ? new URL(appUrl).origin : null;
  } catch {
    appOrigin = null;
  }
  const binding = appUrl && runId ? await lookupBindingForRun(db, runId) : null;
  const embedPolicy = classifyPayloadEmbedPolicy({
    appUrl,
    bindingPolicy:
      (binding?.embedPolicy as BindingEmbedPolicy | undefined) ?? null,
    baseHost: appProxyBaseHost(env),
  });
  return { embedPolicy, appOrigin };
}
