import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { handleAppProxy } from "../src/app_proxy";
import {
  applyIdentityHeaders,
  stripIdentityHeaders,
} from "../src/core/app_identity";
import { cookieValue, matchAppProxyHost, stripAtoCredentials } from "../src/core/app_proxy_host";
import type { AppEnv, Bindings } from "../src/bindings";
import { createDb } from "../src/db";
import { cookieNames, setCookieList } from "../src/auth_cookies";
import {
  normalizeCspFrameAncestors,
  responseForbidsFraming,
} from "../src/embed_policy";
import { requireAuth } from "../src/middleware/auth";
import { isSameOriginRequest } from "../src/middleware/same_origin";
import { platformPorts } from "../src/core/platform_ports";
import { APP_VIEW_COOKIE, appViewCookie } from "../src/services/guest_app_view";
import { instanceRoleFor } from "../src/services/compute_instances/members";
import { RUN_HTTP_ASSERTION_HEADER } from "../src/services/run_control_session";
import { randomTokenBody, sha256Hex } from "../src/services/runner_tokens";
import {
  APP_BINDING_COOKIE,
  appBindingCookie,
  computeAppBinding,
  expiredAppCookie,
  isCookieNameToken,
} from "./app-binding";
import {
  readAppIdentityConfig,
  resolveAppAccount,
  type AppIdentityConfig,
  type ResolvedAppAccount,
} from "./app-identity";
import {
  readAppEmbedMode,
  readAppFrameObserved,
  rememberAppFrameObserved,
} from "./app-embed";
import { retryAppProvisionOnOpen } from "./app-accounts";
import { VIEWER_MAY_USE_SQL } from "./instance-access";
import { readOidcClient } from "./oidc";
import {
  ensureOrganizationBindings,
  organizationInstanceRole,
} from "./organization-provision";
import { ensurePersonalBindings } from "./personal-provision";
import { fetchRunnerResponse } from "./runner-fetch";
import {
  WS_HANDOFF_RESPONSE_HEADER,
  WS_RECHECK_REQUEST_HEADER,
  WS_UPGRADE_REQUEST_HEADER,
  dialWebSocketUpstream,
  isWebSocketUpgrade,
  type WebSocketUpstreamDial,
  type WebSocketUpstreamHandoff,
} from "./websocket-upstream";
import {
  FIXED_URL_APP_ICON_PATH,
  resolveFixedUrlMeta,
  serveFixedUrlAppIcon,
} from "../src/services/compute_instances/fixed_url";
import { readInstanceWithSchemaByHostSlug } from "../src/services/compute_instances/instances";

const exchangePath = "/__ato/selfhost/open";
const slugPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const forbidden = () => new Response(null, { status: 403, headers: { "cache-control": "no-store" } });
// The management page that offers "Open" for one app host. Served by the PWA.
const OPEN_PAGE_PATH = "/apps/open";

/** Remove one cookie from a request's Cookie header, keeping the rest. */
function removeCookie(headers: Headers, name: string): void {
  const raw = headers.get("cookie");
  if (!raw) return;
  const kept = raw
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean)
    .filter((part) => {
      const separator = part.indexOf("=");
      return (separator === -1 ? part : part.slice(0, separator)).trim() !== name;
    });
  if (kept.length) headers.set("cookie", kept.join("; "));
  else headers.delete("cookie");
}

/**
 * The App's own response headers with no cookie this gateway owns.
 *
 * A workload may keep its host-only application cookies. Domain cookies would
 * also reach sibling surfaces or the control plane, and Ato's own cookies are
 * the gateway's, never the App's. Shared by the HTTP answer and the 101
 * hand-off so the two paths cannot disagree about which cookie is forwarded.
 */
function appResponseHeaders(headers: Headers): Headers {
  const out = new Headers(headers);
  out.delete("set-cookie");
  for (const value of setCookieList(headers)) {
    if (
      !/;\s*domain\s*=/i.test(value) &&
      !/^\s*(?:__Host-ato[_.]|(?:__Secure-)?better-auth\.)/i.test(value)
    )
      out.append("set-cookie", value);
  }
  return out;
}

/** What a 101 hand-off looks like to the Coordinator's upgrade listener. */
export interface SelfhostUpgradeAnswer {
  upgrade: WebSocketUpstreamHandoff;
}

/** Text for a minimal HTML page: the origin is configuration, never markup. */
function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) =>
    character === "&"
      ? "&amp;"
      : character === "<"
        ? "&lt;"
        : character === ">"
          ? "&gt;"
          : character === '"'
            ? "&quot;"
            : "&#39;",
  );
}

/** A person's browser loading a page: the only request worth sending elsewhere. */
function isTopLevelNavigation(request: Request) {
  const mode = request.headers.get("sec-fetch-mode");
  const dest = request.headers.get("sec-fetch-dest");
  return request.method === "GET" &&
    (request.headers.get("accept") ?? "").split(",").some(type => type.trim().split(";")[0].toLowerCase() === "text/html") &&
    (mode === null || mode === "navigate") && (dest === null || dest === "document");
}

/** A 3xx with somewhere to go: nothing of the App's is rendered from it. */
function isRedirectResponse(response: Response): boolean {
  return (
    response.status >= 300 &&
    response.status < 400 &&
    response.status !== 304 &&
    response.headers.has("location")
  );
}

/**
 * A document navigation the workspace made inside one of its tabs' iframes.
 *
 * A frame the App itself created navigates with a same-origin initiator; the
 * workspace tab's frame is initiated by the management origin, which is a
 * different host by construction. Only the latter is the navigation this
 * gateway speaks about, so an App's own nested frame keeps today's answer
 * instead of being replaced by the gateway's page.
 */
function isIframeNavigation(request: Request): boolean {
  if (
    (request.headers.get("sec-fetch-dest") ?? "").trim().toLowerCase() !==
    "iframe"
  )
    return false;
  return (
    (request.headers.get("sec-fetch-site") ?? "").trim().toLowerCase() !==
    "same-origin"
  );
}

/** Whether this response is the HTML document a frame would render. */
function isHtmlDocumentResponse(response: Response): boolean {
  // A redirect is followed before anything is rendered, and 204/304 have no
  // document; both pass through with whatever headers they already carry.
  if (response.status >= 300 && response.status < 400) return false;
  if (response.status === 204 || response.status === 304) return false;
  const mediaType = (response.headers.get("content-type") ?? "")
    .split(";")[0]
    .trim()
    .toLowerCase();
  return mediaType === "text/html" || mediaType === "application/xhtml+xml";
}

/**
 * The minimal page a framed App host answers with instead of the App.
 *
 * The management origin is the only parent it admits, and one message names
 * the only thing the workspace needs to know about this tab: its App needs a
 * session, or the App's own response cannot be framed. Nothing about the App —
 * not its name, its icon or its body — is placed in the page. The Instance id
 * is included when the host names an active one: the app-host refusal already
 * publishes that id inside `open` for any client on the same host.
 */
function embedGatewayPage(
  kind: "ato:app-session-required" | "ato:frame-refused",
  instanceId: string | null,
  managementOrigin: string,
): Response {
  const nonce = randomTokenBody();
  // Data, never markup: both values are JSON-encoded and `<` is escaped, so a
  // value can never close the script element.
  const payload = JSON.stringify({ type: kind, instance_id: instanceId }).replace(
    /</g,
    "\\u003c",
  );
  return new Response(
    `<!doctype html><meta charset=utf-8><script nonce="${nonce}">parent.postMessage(${payload}, ${JSON.stringify(managementOrigin)})</script>`,
    {
      status: 200,
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "no-store",
        "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; frame-ancestors ${managementOrigin}`,
      },
    },
  );
}

/**
 * The request an app receives.
 *
 * The proxy in src/app_proxy.ts copies the request and strips Ato credentials
 * again on its way out, so identity headers are removed here — for every
 * Instance, configured or not — and added only on the outbound request that
 * actually reaches the app, after that second copy.
 */
function applyIdentityToOutbound(
  outbound: Request,
  config: AppIdentityConfig,
  extraNames: readonly string[],
  account: ResolvedAppAccount | null,
): Request {
  const apply = (headers: Headers) => {
    stripIdentityHeaders(headers, extraNames);
    if (account)
      applyIdentityHeaders(
        headers,
        {
          accountHeader: config.accountHeader,
          emailHeader: config.emailHeader,
        },
        { account: account.account, email: account.email },
      );
  };
  try {
    apply(outbound.headers);
    return outbound;
  } catch (error) {
    // The Workers runtime and Node both hand out mutable request headers; a
    // runtime that does not gets a new Request rather than a silently
    // identity-less one.
    if (!(error instanceof TypeError)) throw error;
    const headers = new Headers(outbound.headers);
    apply(headers);
    return new Request(outbound, { headers });
  }
}

/**
 * The one definition, as SQL, of "this Instance is a Static Web App served by
 * this Coordinator".
 *
 * A portable import records the realization it selected on the ComputeSchema:
 * a `portable_runtime_*` materialization names a Runner workload, while a bare
 * `portable_*` materialization is the browser artifact. The Library already
 * reads that same marker for its execution class (`schemaExecutionClasses`);
 * the gateway asks the same question here instead of growing a second opinion
 * about which lane an App is in. `cs` is the joined `compute_schemas` row.
 */
const STATIC_WEB_APP_SQL =
  "(cs.capsule_revision_id LIKE 'portable:%' " +
  "AND cs.static_materialization_id GLOB 'portable_*' " +
  "AND cs.static_materialization_id NOT GLOB 'portable_runtime_*')";

/**
 * One `/__ato` URL a Static Web App loads from its own host.
 *
 * `path` is either the exact URL path, or — when `prefix` is set — a lane
 * prefix ending in "/" whose sub-paths the SDK appends itself (for example
 * `/__ato/data/ports/<slot>`). The table is deliberately closed: every other
 * path in the namespace belongs to the hosted platform's own surfaces (MCP,
 * the App Room and catalogue lanes, public Try, embed) or to a bridge this
 * stage does not forward, and a wider match would hand an App origin more of
 * the Coordinator than the App has any use for.
 */
type StaticAppRuntimeLane = {
  /** Exact path, or the lane prefix when `prefix` is set. */
  readonly path: string;
  /** True when the App appends its own sub-paths to `path`. */
  readonly prefix?: true;
  /** What the App loads or calls here. */
  readonly description: string;
};

const STATIC_APP_RUNTIME_LANES: readonly StaticAppRuntimeLane[] = Object.freeze([
  {
    path: "/__ato/data-v1.js",
    description: "The Data SDK script the entry document loads.",
  },
  {
    path: "/__ato/assets/",
    prefix: true,
    description:
      "The App's own versioned artifact namespace: the entry document rewrites every file reference into /__ato/assets/<manifest digest>/<path>.",
  },
  {
    path: "/__ato/data/",
    prefix: true,
    description:
      "The Data host: context, requirements, connect requests and Port reads/operations.",
  },
  {
    path: "/__ato/data-ports/",
    prefix: true,
    description:
      "The Data Ports lane, including its bridge-v1.js SDK and the candidates, connect, connection and invoke endpoints.",
  },
  {
    path: "/__ato/operations/",
    prefix: true,
    description:
      "The Instance Operations lane: manifests, invocations and their results.",
  },
  {
    path: "/__ato/operation-bridge-v1.js",
    description: "The Instance Operations SDK script.",
  },
  {
    path: "/__ato/data-resources",
    description: "The App's own DataResource creation route.",
  },
  {
    path: "/__ato/workspaces/",
    prefix: true,
    description: "The app-scoped Workspaces the App creates and joins.",
  },
  {
    path: "/__ato/startup-v1.js",
    description: "The startup SDK the entry document loads.",
  },
  {
    path: "/__ato/auth-recovery-v1.js",
    description: "The auth recovery SDK the entry document loads.",
  },
  {
    path: "/__ato/instance-state-bridge-v1.js",
    description: "The InstanceState SDK the entry document loads.",
  },
]);

/**
 * A `/__ato` lane whose request needs the viewer's personal Data Ports to be
 * connected first.
 *
 * Deliberately narrower than the lane allowlist: this is only the lanes that
 * read or mutate Data, and the data host is exactly `/__ato/data` or a path
 * below it — never the `/__ato/data-v1.js` script.
 */
function isPersonalProvisionPath(pathname: string): boolean {
  return (
    pathname === "/__ato/data-ports" ||
    pathname.startsWith("/__ato/data-ports/") ||
    pathname === "/__ato/data" ||
    pathname.startsWith("/__ato/data/") ||
    pathname === "/__ato/data-resources" ||
    pathname === "/__ato/operations" ||
    pathname.startsWith("/__ato/operations/")
  );
}

/** Is this path one of the lanes a Static Web App loads from its host? */
function isStaticAppRuntimePath(pathname: string): boolean {
  return STATIC_APP_RUNTIME_LANES.some(({ path, prefix }) =>
    prefix
      ? pathname === path.replace(/\/$/, "") || pathname.startsWith(path)
      : pathname === path,
  );
}

/** Whether this App host's current schema is the Static Web artifact. */
async function servesStaticApp(
  env: Bindings,
  hostSlug: string,
): Promise<boolean> {
  const row = await env.DB.prepare(
    `SELECT (CASE WHEN ${STATIC_WEB_APP_SQL} THEN 1 ELSE 0 END) AS static_app
       FROM compute_instances i
       JOIN compute_schemas cs ON cs.id=i.current_schema_id
      WHERE i.host_slug=? AND i.status='active' AND i.library_removed_at IS NULL`,
  )
    .bind(hostSlug)
    .first<{ static_app: number }>();
  return row?.static_app === 1;
}

export function selfhostSurfaces(
  env: Bindings,
  baseHost: string,
  // Every Runner ingress origin this Coordinator dials. One guest may run
  // several single-slot Runners, each with its own public origin, and an App is
  // dialled through the origin its route names. runnerIngressOrigins parses and
  // validates the configured set once at startup.
  ingressOrigins: Iterable<string> = [],
  // The final dial to the Runner. Tests capture the outbound request by
  // passing their own; production always reaches the real Runner.
  dialUpstream: (request: Request) => Promise<Response> = fetchRunnerResponse,
  // The final WebSocket dial to the Runner: the same seam, the same origin the
  // route names. Production always reaches the real ingress over TLS.
  dialWebSocket: (request: Request) => Promise<WebSocketUpstreamDial> =
    dialWebSocketUpstream,
) {
  const controlOrigin = new URL(env.PUBLIC_API_ORIGIN!);
  const ingresses = new Set(ingressOrigins);
  // Accepted upgrades live here, keyed by the opaque token of the 101 hand-off
  // the gateway returns. In process only: nothing a client sent, or could
  // forge, names an entry.
  const upgradeHandoffs = new Map<string, WebSocketUpstreamHandoff>();
  const control = new Hono<AppEnv>();
  function matches(host: string) {
    const match = matchAppProxyHost(host, baseHost);
    return Boolean(match && slugPattern.test(match.hostSlug));
  }
  control.post("/:id/open", requireAuth("apps:read"), async c => {
    if (c.req.header("origin") !== controlOrigin.origin) return forbidden();
    const session = c.get("session")!;
    const viewer = c.get("user")!.id;
    const now = Date.now();
    // The owner and the members the members service admits may open this App.
    // The session is joined here so a ticket is never issued from a session
    // that has ended, exactly as the grant insert below re-checks.
    const instance = await env.DB.prepare(
      `SELECT i.id AS id, i.host_slug AS host_slug,
          (CASE WHEN ${STATIC_WEB_APP_SQL} THEN 1 ELSE 0 END) AS static_app,
          COALESCE(i.listing_title, c.display_name) AS display_name
        FROM compute_instances i
        JOIN compute_schemas cs ON cs.id=i.current_schema_id
        LEFT JOIN computes c ON c.id=i.compute_id
        JOIN session s ON s.id=? AND s.userId=? AND s.expiresAt>?
        WHERE i.id=? AND i.status='active' AND i.library_removed_at IS NULL
        AND ${VIEWER_MAY_USE_SQL}`,
    )
      .bind(session.id, viewer, now, c.req.param("id"))
      .first<{
        id: string;
        host_slug: string;
        static_app: number;
        display_name: string | null;
      }>();
    if (!instance || !slugPattern.test(instance.host_slug)) return c.notFound();
    // The same entitlement answer the app-cookie path below reads, so a
    // suspended person is refused a ticket as well.
    if (
      await platformPorts().entitlements.accountBlocked(
        env,
        createDb(env.DB),
        viewer,
      )
    )
      return c.notFound();
    // A Static Web App is served by this Coordinator, so opening it never needs
    // a Runner. Every other realization dials the Runner this installation was
    // configured for, and without that ingress the Open page cannot be offered.
    if (!ingresses.size && instance.static_app !== 1)
      return c.json({ error: "runner_ingress_unconfigured" }, 503);
    const appOrigin = new URL(controlOrigin);
    appOrigin.hostname = instance.host_slug + "." + baseHost;
    appOrigin.protocol = "https:";
    const ticket = randomTokenBody();
    const ticketExpires = now + 60_000;
    await env.DB.batch([
      env.DB.prepare("DELETE FROM selfhost_surface_grants WHERE expires<=? OR (cookie_hash IS NULL AND ticket_expires<=?)").bind(now, now),
      env.DB.prepare(`INSERT INTO selfhost_surface_grants(ticket_hash,instance_id,session_id,ticket_expires,expires)
        SELECT ?,?,?,?,? FROM session WHERE id=? AND userId=? AND expiresAt>?`)
        .bind(await sha256Hex(ticket), instance.id, session.id, ticketExpires,
          Math.min(now + 3_600_000, session.expiresAt.getTime()), session.id, viewer, now),
    ]).then(results => {
      if (!results[1].meta.changes) throw new Error("Viewer session no longer current");
    });
    // A client that is not a browser (a Harness, a plain HTTP client) asks for
    // the same ticket as data instead of an auto-submitting form, then posts
    // it to exchange_url exactly as the form does. No check moves: the ticket,
    // its 60-second life and the exchange's Origin rule are the same.
    if (
      (c.req.header("accept") ?? "").toLowerCase().includes("application/json")
    ) {
      c.header("Cache-Control", "no-store");
      c.header("Referrer-Policy", "strict-origin");
      return c.json({
        exchange_url: appOrigin.origin + exchangePath,
        ticket,
        expires_at: new Date(ticketExpires).toISOString(),
      });
    }
    const nonce = randomTokenBody();
    c.header("Cache-Control", "no-store");
    c.header("Referrer-Policy", "strict-origin");
    // The page is CSS only: the spinner and the delayed fallback button are
    // inline styles under the same nonce as the auto-submit script, so no
    // external asset is loaded and neither 'unsafe-inline' nor a second origin
    // is admitted. Every other directive is the one this response always sent.
    // frame-ancestors admits this management origin and nothing else: opening
    // the App in a workspace tab posts this same page into the tab's iframe, so
    // the page must be frameable by the origin that served it — the workspace
    // never frames the App host directly, the page posts the ticket there.
    // form-action also governs every redirect that follows the form's POST.
    // An app that signs people in through this Coordinator (OpenID Connect)
    // redirects from its own origin to this origin's authorize endpoint and
    // back, so both origins are listed; any other destination stays blocked.
    c.header(
      "Content-Security-Policy",
      `default-src 'none'; base-uri 'none'; frame-ancestors 'self'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; form-action ${appOrigin.origin} ${controlOrigin.origin}`,
    );
    // The app's name, never its own markup: a name is data typed by a person.
    const appName = escapeHtml((instance.display_name ?? "").trim() || "this app");
    // The form, its target and its ticket are the ones the exchange has always
    // received. The noscript button is the only control, for a browser without
    // JavaScript. There is no button while the page waits: the script has
    // already posted the ticket, which is good once, so a second post while an
    // app is still starting can only be refused and would replace the app with
    // an error page.
    return c.html(
      `<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Opening ${appName}</title><style nonce="${nonce}">` +
        "html,body{margin:0;height:100%}" +
        'body{background:#fff;color:#111;font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;display:flex;align-items:center;justify-content:center}' +
        "main{padding:24px;text-align:center}" +
        ".spinner{width:32px;height:32px;margin:0 auto 16px;border:3px solid #d4d4d4;border-top-color:#111;border-radius:50%;animation:turn 1s linear infinite}" +
        "@keyframes turn{to{transform:rotate(360deg)}}" +
        "form{margin:16px 0 0}" +
        "button{font:inherit;padding:8px 16px;cursor:pointer}" +
        `</style><main><div class=spinner role=status aria-label=Loading></div><p>Opening ${appName}…</p><form method=post action="${appOrigin.origin}${exchangePath}"><input type=hidden name=ticket value="${ticket}"><noscript><button type=submit>Open app</button></noscript></form></main><script nonce="${nonce}">document.forms[0].submit()</script></html>`,
    );
  });
  // Whether the workspace tab may frame this App at all, asked before it opens
  // the tab's frame. The same session and Instance admission as `/open`: a
  // person who may not use the Instance is answered exactly as if it did not
  // exist. GET, so the same-origin rule the POST needs does not apply. Nothing
  // about the App is echoed — not a header, not a name — only the decision and
  // the observed fact.
  control.get("/:id/embed", requireAuth("apps:read"), async c => {
    const session = c.get("session")!;
    const viewer = c.get("user")!.id;
    const now = Date.now();
    const instance = await env.DB.prepare(
      `SELECT i.id AS id,
          (CASE WHEN ${STATIC_WEB_APP_SQL} THEN 1 ELSE 0 END) AS static_app
        FROM compute_instances i
        JOIN compute_schemas cs ON cs.id=i.current_schema_id
        JOIN session s ON s.id=? AND s.userId=? AND s.expiresAt>?
        WHERE i.id=? AND i.status='active' AND i.library_removed_at IS NULL
        AND ${VIEWER_MAY_USE_SQL}`,
    )
      .bind(session.id, viewer, now, c.req.param("id"))
      .first<{ id: string; static_app: number }>();
    if (!instance) return c.notFound();
    // The same entitlement answer the app-cookie path reads, so a suspended
    // person is refused this answer as well.
    if (
      await platformPorts().entitlements.accountBlocked(
        env,
        createDb(env.DB),
        viewer,
      )
    )
      return c.notFound();
    const mode = await readAppEmbedMode(env.DB, instance.id);
    // `allow` is the administrator's decision, and a Static Web App is served
    // by this Coordinator itself: both are frameable without an observation.
    // Every other App is frameable only as far as its own last forwarded
    // document said, and `null` means the gateway has not seen one yet.
    const frameable =
      mode === "allow" || instance.static_app === 1
        ? true
        : await readAppFrameObserved(env.DB, instance.id);
    c.header("Cache-Control", "no-store");
    return c.json({ mode, frameable });
  });
  const app = new Hono<AppEnv>();
  app.use(exchangePath, bodyLimit({ maxSize: 1024 }));
  app.post(exchangePath, async c => {
    if (c.req.header("origin") !== controlOrigin.origin ||
        c.req.header("content-type")?.split(";")[0] !== "application/x-www-form-urlencoded") return forbidden();
    const url = new URL(c.req.url);
    const host = matchAppProxyHost(url.hostname, baseHost)!;
    const ticket = new URLSearchParams(await c.req.text()).get("ticket");
    if (!ticket || !/^[A-Za-z0-9_-]{43}$/.test(ticket)) return forbidden();
    const now = Date.now();
    const cookie = randomTokenBody();
    const updated = await env.DB.prepare(`UPDATE selfhost_surface_grants SET cookie_hash=?
      WHERE ticket_hash=? AND cookie_hash IS NULL AND ticket_expires>? AND expires>?
        AND instance_id IN (SELECT i.id FROM compute_instances i
          JOIN session s ON s.id=selfhost_surface_grants.session_id
          WHERE i.host_slug=? AND i.status='active' AND i.library_removed_at IS NULL
          AND s.expiresAt>? AND ${VIEWER_MAY_USE_SQL})
      RETURNING expires`).bind(await sha256Hex(cookie), await sha256Hex(ticket), now, now, host.hostSlug, now)
      .first<{ expires: number }>();
    if (!updated) return forbidden();
    return new Response(null, { status: 303, headers: { location: "/", "cache-control": "no-store",
      "referrer-policy": "no-referrer", "set-cookie": appViewCookie(cookie, (updated.expires - now) / 1000) } });
  });
  app.all("*", async c => {
    const request = c.req.raw;
    const url = new URL(request.url);
    // The upgrade listener marks the Request it builds; the marker is stripped
    // from every client request by the listener, so it is this server's word,
    // not a client's. A WebSocket handshake is admitted exactly like the HTTP
    // request it is: same cookie, same grant/membership read, same identity.
    const upgradeRequest =
      request.headers.get(WS_UPGRADE_REQUEST_HEADER) === "1";
    const iframeRequest = isIframeNavigation(request);
    const match = matchAppProxyHost(url.hostname, baseHost)!;
    // The first distribution exposes only the workload HTTP surface.
    if (match.hostSlug === "embed" || match.hostSlug.startsWith("emb-")) return c.notFound();
    // The App's own icon is platform presentation, not one of the App's
    // runtime lanes: Ato injects the link into the document it serves, so it
    // must answer on the App host for every App — a Runner-backed one
    // included, and without the Runner being awake. Only GET/HEAD of this one
    // path are let past the namespace refusal below; every other method and
    // every other /__ato path keeps the existing answer.
    const appIconRequest =
      (request.method === "GET" || request.method === "HEAD") &&
      url.pathname === FIXED_URL_APP_ICON_PATH;
    if (/^\/__ato(?:\/|$)/.test(url.pathname) && !appIconRequest) {
      // A Static Web App loads its runtime bridges and calls the data and
      // operations lanes through its own origin; only those paths are
      // forwarded, and only for an App this Coordinator serves from its
      // artifact. A Runner-backed App keeps the whole namespace refused: its
      // runtime server belongs to the Runner, not to this gateway.
      if (!isStaticAppRuntimePath(url.pathname)) return c.notFound();
      if (!(await servesStaticApp(env, match.hostSlug))) return c.notFound();
    }
    if (!["GET", "HEAD"].includes(request.method) && !isSameOriginRequest(url.href, request.headers)) return forbidden();
    // Without an app session a browser navigation goes to the management
    // origin, where the viewer signs in and opens the app by form POST — the
    // origin and path come from configuration, and no ticket, session or
    // request path is ever placed in a URL.
    //
    // Anything else is a refusal, and the refusal carries a body: a
    // machine-readable answer for a non-browser client, and a minimal page for
    // an HTML request that is not a navigation. Which requests are refused and
    // with which status code is unchanged; only the empty 403 is gone.
    const appSessionRequired = async () => {
      const instance = await env.DB.prepare(
        "SELECT id FROM compute_instances WHERE host_slug=? AND status='active' AND library_removed_at IS NULL",
      )
        .bind(match.hostSlug)
        .first<{ id: string }>();
      // A tab's iframe gets the gateway's own page instead of the sign-in
      // redirect (which would navigate the frame to the management origin) or
      // the 403 page (which cannot tell the workspace what happened). The
      // Instance id is the one this host already names in the JSON refusal.
      if (iframeRequest)
        return embedGatewayPage(
          "ato:app-session-required",
          instance?.id ?? null,
          controlOrigin.origin,
        );
      const open = instance
        ? new URL(
            "/v1/selfhost/surfaces/" +
              encodeURIComponent(instance.id) +
              "/open",
            controlOrigin,
          ).href
        : null;
      const acceptsHtml = (request.headers.get("accept") ?? "")
        .split(",")
        .some(
          (type) => type.trim().split(";")[0].toLowerCase() === "text/html",
        );
      if (!acceptsHtml)
        return new Response(
          JSON.stringify(
            open === null
              ? { error: "app_session_required" }
              : { error: "app_session_required", open },
          ),
          {
            status: 403,
            headers: {
              "content-type": "application/json",
              "cache-control": "no-store",
            },
          },
        );
      const root = escapeHtml(controlOrigin.origin + "/");
      return new Response(
        '<!doctype html><meta charset=utf-8><title>Open this app from Ato</title>' +
          "<p>This app must be opened from Ato.</p>" +
          '<p><a href="' +
          root +
          '">Open Ato</a></p>',
        {
          status: 403,
          headers: {
            "content-type": "text/html; charset=utf-8",
            "cache-control": "no-store",
            "referrer-policy": "no-referrer",
            "content-security-policy":
              "default-src 'none'; base-uri 'none'; frame-ancestors 'none'",
          },
        },
      );
    };
    const signedOut = () => {
      if (!isTopLevelNavigation(request) || !slugPattern.test(match.hostSlug))
        return appSessionRequired();
      const location = new URL(OPEN_PAGE_PATH, controlOrigin);
      location.searchParams.set("host", match.hostSlug);
      return new Response(null, { status: 303, headers: {
        location: location.href, "cache-control": "no-store", "referrer-policy": "no-referrer" } });
    };
    const cookie = cookieValue(request.headers, APP_VIEW_COOKIE);
    if (!cookie || !/^[A-Za-z0-9_-]{43}$/.test(cookie)) return signedOut();
    const now = Date.now();
    // The viewer is the session's person, and the Instance is the one this
    // grant opens. Both are selected here once; admission (owner or a member
    // `mayUse` allows) and the identity lookup below run per request, so a
    // removed member, an unlink or a changed setting takes effect now.
    const live = await env.DB.prepare(`SELECT s.userId AS viewer, i.id AS instance_id,
        u.email AS viewer_email, g.expires AS grant_expires
      FROM selfhost_surface_grants g
      JOIN session s ON s.id=g.session_id
      JOIN compute_instances i ON i.id=g.instance_id
      JOIN user u ON u.id=s.userId
      WHERE cookie_hash=? AND g.expires>? AND s.expiresAt>? AND i.host_slug=?
      AND i.status='active' AND i.library_removed_at IS NULL
      AND ${VIEWER_MAY_USE_SQL}`)
      .bind(await sha256Hex(cookie), now, now, match.hostSlug)
      .first<{
        viewer: string;
        instance_id: string;
        viewer_email: string;
        grant_expires: number;
      }>();
    if (!live) return signedOut();
    if (await platformPorts().entitlements.accountBlocked(env, createDb(env.DB), live.viewer)) return forbidden();
    // The App is admitted for this viewer. A long-lived WebSocket is re-asked
    // this exact question every ATO_SELFHOST_WS_RECHECK_MS (default 30s): an
    // HTTP request is refused at its next request, and a socket within that
    // interval. 204 is the only "still admitted" answer; the listener closes
    // both sockets on anything else, before this handler would ever dial.
    if (request.headers.get(WS_RECHECK_REQUEST_HEADER) === "1")
      return new Response(null, {
        status: 204,
        headers: { "cache-control": "no-store" },
      });
    // Whether the management origin may frame this App. Read per request, so a
    // changed host setting applies on the next answer: every forwarded response
    // carries the framing the decision implies, not only one a frame asked for.
    const embedMode = await readAppEmbedMode(env.DB, live.instance_id);
    // The App's own framing headers, captured at the dial. `handleAppProxy`
    // replaces them for the platform's own parent origins before it answers,
    // and both the embedding decision and what the workspace is told need what
    // the App itself said. An array, not a nullable local: the capture happens
    // inside the dial callback below.
    const appDocumentHeaders: Headers[] = [];
    // AUTHORIZED from here on, exactly as the hosted proxy is at its own
    // presentation endpoints. The icon is served from the platform's own
    // resolution — the OWNER's personalization (uploaded → listing →
    // generated), the bytes and headers of the hosted route — so it never
    // needs the App or its Runner: a stopped App still has its Library icon.
    // The early refusal above already kept every other /__ato path away; this
    // is the one it lets through, and only for GET/HEAD.
    if (appIconRequest) {
      const db = createDb(env.DB);
      const resolved = await readInstanceWithSchemaByHostSlug(
        db,
        match.hostSlug,
      );
      if (!resolved || resolved.instance.id !== live.instance_id)
        return c.notFound();
      const meta = await resolveFixedUrlMeta(db, resolved, match.host);
      if (!meta) return c.notFound();
      const full = await serveFixedUrlAppIcon(db, env.ASSETS_BUCKET, meta);
      // HEAD agrees with GET on status and headers; only the body is omitted.
      return new Response(request.method === "HEAD" ? null : full.body, {
        status: full.status,
        headers: full.headers,
      });
    }
    // A Port that names its provisioner is connected on the first data request,
    // before the request is forwarded: a personal Port to the viewer's own
    // Resource, an organization Port to the one Resource the organization owns.
    // Both passes are idempotent and never throw, and the /__ato admission
    // above has already established that this host is the Static Web App this
    // gateway serves.
    if (isPersonalProvisionPath(url.pathname)) {
      await ensurePersonalBindings(
        env.DB,
        env,
        { userId: live.viewer },
        { id: live.instance_id },
      );
      await ensureOrganizationBindings(
        env.DB,
        env,
        { userId: live.viewer },
        { id: live.instance_id },
      );
    }
    const identity = await readAppIdentityConfig(env.DB, live.instance_id);
    // The Coordinator may be this Instance's OpenID Provider instead. When it
    // is, the app signs people in through OIDC and the gateway never adds an
    // identity header — it only resolves the person's app account to keep the
    // app's own cookies tied to one viewer.
    const oidcClient = await readOidcClient(env.DB, live.instance_id);
    const identityHeaders = [identity.accountHeader, identity.emailHeader].filter(
      (name): name is string => Boolean(name),
    );
    // The binding cookie the browser sent belongs to the gateway, not the app:
    // it is read here and then removed from every forwarding path below.
    const presentedBinding = cookieValue(request.headers, APP_BINDING_COOKIE);
    const headers = new Headers(request.headers);
    stripAtoCredentials(env, headers);
    removeCookie(headers, APP_BINDING_COOKIE);
    // A browser may ask an app for anything, but the identity the app trusts
    // is the host's to set. Every identity header is removed here — for every
    // Instance, including one with delivery off and one with no row at all.
    stripIdentityHeaders(headers, identityHeaders);
    // The account this viewer holds on the app. OIDC resolves it exactly as
    // header delivery does — the per-Instance link first, then the client's
    // automatic policy — because the binding cookie needs it; it is never
    // applied as a header. Without OIDC, header delivery resolves it and does
    // apply it. With neither, the app shows its own sign-in screen.
    let appAccount: ResolvedAppAccount | null = null;
    let headerIdentity: ResolvedAppAccount | null = null;
    if (oidcClient) {
      try {
        appAccount = await resolveAppAccount(env.DB, {
          instanceId: live.instance_id,
          userId: live.viewer,
          email: live.viewer_email,
          config: { ...identity, autoAccount: oidcClient.autoAccount },
        });
      } catch {
        // Deliberately without the address: a broken automatic link is an
        // operator problem, and the log is not the place for PII.
        console.error(
          "App identity link failed for Instance " + live.instance_id,
        );
      }
    } else if (identity.mode === "headers") {
      try {
        appAccount = await resolveAppAccount(env.DB, {
          instanceId: live.instance_id,
          userId: live.viewer,
          email: live.viewer_email,
          config: identity,
        });
        headerIdentity = appAccount;
      } catch {
        // Deliberately without the address: a broken automatic link is an
        // operator problem, and the log is not the place for PII.
        console.error(
          "App identity link failed for Instance " + live.instance_id,
        );
      }
    }
    // An identity-enabled app signs people in with the verified header and
    // then keeps its own session cookie; an OpenID Connect app keeps its own
    // session cookie after the code exchange. That cookie belongs to exactly
    // one viewer and one account, so when either answer changes every app
    // cookie in this browser is dropped rather than letting the app stay
    // signed in as the previous person. The check runs on every request, so an
    // unlink, a removed member or somebody else signing in takes effect on the
    // next one.
    //
    // A known limitation, accepted because turning delivery off is rare:
    // switching an Instance from "headers" to "none" leaves the app's cookies
    // alone from then on — the host no longer knows which viewer they belong
    // to, so the app keeps the session it established while delivery was on.
    // Turning delivery back on re-binds and the first request checks again.
    let appBinding: string | null = null;
    let droppedAppCookies: string[] = [];
    // Opening an App that provisions accounts is one of the retry paths for a
    // person whose account was not created yet (the App was not running when
    // they gained access). The attempt is recorded by the app-accounts module
    // and never changes this request's answer.
    if (identity.provisionPath) {
      const retry = retryAppProvisionOnOpen(env.DB, {
        instanceId: live.instance_id,
        userId: live.viewer,
      }).catch(() => undefined);
      try {
        c.executionCtx.waitUntil(retry);
      } catch {
        await retry;
      }
    }
    if (oidcClient || identity.mode === "headers") {
      appBinding = await computeAppBinding(
        env.RUN_CONTROL_SESSION_ROOT_SECRET ?? "",
        {
          instanceId: live.instance_id,
          userId: live.viewer,
          account: appAccount?.account ?? "",
        },
      );
      if (appBinding !== presentedBinding) {
        // Every cookie left here is the app's own: Ato's credentials were
        // stripped above and the binding cookie is not forwarded.
        droppedAppCookies = cookieNames(headers.get("cookie") ?? "");
        headers.delete("cookie");
      }
    }
    // The proxy requires only the pre-authorized viewer ID to check membership.
    // No control-plane credential is available to the workload or this resolver.
    const clean = new Request(request, { headers });
    // Hand-off tokens this request produced, so a fault between the dial and
    // the listener never leaves an accepted upstream socket open.
    const pendingUpgrades: string[] = [];
    let response: Response;
    try {
      response = await handleAppProxy(clean, env, c.executionCtx, match, {
        resolveSession: async () => ({ user: { id: live.viewer } }),
        resolveRawSession: async () => null,
        // The gateway's admission above already accepted this viewer; this is the
        // role the proxy and the operation bridge re-check. A current member of
        // the organization the App is shared with uses it as an editor, exactly
        // as an editor membership would say.
        resolveInstanceRole: async (db, input) =>
          (await instanceRoleFor(db, input)) ??
          (await organizationInstanceRole(env.DB, input)),
        // Self-host decision: one Instance is opened by many people, but an
        // InstanceState mirror is ONE localStorage per Instance, so mirroring
        // would mix people's browser state. This gateway therefore does not
        // offer the Instance-level localStorage mirror: a Static Web App's
        // browser storage stays in each person's own browser (the bridge's
        // existing `persistence: "session"` behaviour — no mirror, `sync()`
        // resolves) and durable shared data goes through Data Ports. The
        // `/__ato/instance-state/` lane stays closed.
        browserStatePersistence: "session",
        fetchUpstream: async outbound => {
          if (
            !ingresses.has(new URL(outbound.url).origin) ||
            !outbound.headers.has(RUN_HTTP_ASSERTION_HEADER)
          )
            return new Response(null, { status: 503 });
          // The proxy copied and re-stripped the request on the way out; the
          // verified identity belongs on THAT request, immediately before the
          // dial to the app.
          const prepared = applyIdentityToOutbound(
            outbound,
            identity,
            identityHeaders,
            headerIdentity,
          );
          // This server's marker, never the App's header.
          prepared.headers.delete(WS_UPGRADE_REQUEST_HEADER);
          // A WebSocket handshake passes the same admission, the same run
          // assertion and the same identity delivery as an HTTP request; only
          // the last hop differs, because Node's fetch cannot carry an Upgrade.
          // A 101 cannot be a Response either (its constructor accepts 200..599),
          // so the socket is held in the map above and the Response only carries
          // its token back to the surfaces.fetch caller.
          if (
            upgradeRequest &&
            isWebSocketUpgrade(outbound.method, outbound.headers)
          ) {
            const dialled = await dialWebSocket(prepared);
            if (dialled.kind === "response") {
              // The App refused the handshake with an ordinary HTTP answer. It
              // goes through the gateway's usual presentation unchanged.
              const upstream = dialled.response;
              appDocumentHeaders[0] = new Headers(upstream.headers);
              return upstream;
            }
            const token = randomTokenBody();
            upgradeHandoffs.set(token, dialled.handoff);
            pendingUpgrades.push(token);
            return new Response(null, {
              status: 200,
              headers: { [WS_HANDOFF_RESPONSE_HEADER]: token },
            });
          }
          const upstream = await dialUpstream(prepared);
          // The App's own headers, before the shared proxy replaces its framing:
          // every navigation — a top-level visit included — says what a frame
          // would get, so the capture is not limited to a frame's request.
          appDocumentHeaders[0] = new Headers(upstream.headers);
          return upstream;
        },
      });
    } catch (error) {
      for (const token of pendingUpgrades) {
        upgradeHandoffs.get(token)?.socket.destroy();
        upgradeHandoffs.delete(token);
      }
      throw error;
    }
    // A 101 hand-off is not a Response at all: the socket, its buffered bytes
    // and the App's response headers are in the map, and this Response only
    // carries the token. surfaces.fetch turns it back into the hand-off the
    // upgrade listener pipes.
    const handoffToken = response.headers.get(WS_HANDOFF_RESPONSE_HEADER);
    if (handoffToken)
      return new Response(null, {
        status: 200,
        headers: { [WS_HANDOFF_RESPONSE_HEADER]: handoffToken },
      });
    // No marker: no 101 reached the listener. A dial that produced one anyway
    // is destroyed here rather than leaked.
    for (const token of pendingUpgrades) {
      upgradeHandoffs.get(token)?.socket.destroy();
      upgradeHandoffs.delete(token);
    }
    // A workload may keep its host-only application cookies. Domain cookies
    // would also reach sibling surfaces or the control plane.
    const outHeaders = appResponseHeaders(response.headers);
    // Cookies the app set in this same response stay: they now belong to the
    // new binding. Cookies the browser held under the previous binding are
    // expired by name so the app starts it over, and the browser gets the
    // binding that matches this request's viewer and account.
    if (appBinding && appBinding !== presentedBinding) {
      // A name the app set in this response is not expired after it: the
      // browser applies Set-Cookie in order, so the expiry would delete the
      // cookie the app just issued. 2026-11-23: when the binding cookie ran out
      // with its grant, Grist's sign-in redirect set its session (holding the
      // OIDC state) and the appended expiry removed it, so the callback failed
      // with "Missing OIDC information" until the person tried again.
      const setByApp = new Set(
        setCookieList(outHeaders).map((line) => line.split("=", 1)[0].trim()),
      );
      for (const name of droppedAppCookies)
        if (isCookieNameToken(name) && !setByApp.has(name))
          outHeaders.append("set-cookie", expiredAppCookie(name));
      outHeaders.append(
        "set-cookie",
        appBindingCookie(appBinding, (live.grant_expires - now) / 1000),
      );
    }
    outHeaders.set("cache-control", "private, no-store");
    // ── Embedding: the App's own framing, and what a tab's iframe is told ──
    // The App's own answer, captured at the dial before the shared proxy
    // replaced it with the hosted platform's parent origins. A Static Web App
    // has none: this Coordinator serves it and owns its framing.
    const appHeaders = appDocumentHeaders[0] ?? null;
    // Remember what the App said about being framed, for every navigation and
    // not only a frame's: a top-level visit receives exactly the document a
    // frame would, and the workspace asks before it frames. Static Web Apps
    // are the platform's own framing and need no row.
    if (appHeaders && isHtmlDocumentResponse(response)) {
      await rememberAppFrameObserved(
        env.DB,
        live.instance_id,
        !responseForbidsFraming(appHeaders, controlOrigin.origin, url.origin),
      );
    }
    if (embedMode === "allow") {
      // The administrator explicitly lets this installation's own management
      // origin frame the App. X-Frame-Options cannot express an allow-list, so
      // it is dropped and frame-ancestors is replaced by that one origin in
      // place, keeping every other directive the App declared — on every
      // answer, not only one a frame asked for.
      outHeaders.delete("x-frame-options");
      outHeaders.set(
        "content-security-policy",
        normalizeCspFrameAncestors(
          outHeaders.get("content-security-policy"),
          controlOrigin.origin,
        ),
      );
    } else if (appHeaders) {
      // `app` (default): every forwarded answer carries the App's own framing,
      // exactly as it answered. The shared proxy's platform framing is replaced
      // by it. Only a frame's document can be replaced by the gateway's page: a
      // top-level navigation always reaches the App.
      for (const name of ["content-security-policy", "x-frame-options"]) {
        const value = appHeaders.get(name);
        if (value === null) outHeaders.delete(name);
        else outHeaders.set(name, value);
      }
      if (
        iframeRequest &&
        isHtmlDocumentResponse(response) &&
        responseForbidsFraming(appHeaders, controlOrigin.origin, url.origin)
      ) {
        // A document the management origin may not frame is never forwarded:
        // the tab is told, instead of showing a frame the browser refuses.
        try {
          await response.body?.cancel();
        } catch {
          // The body is discarded either way.
        }
        return embedGatewayPage(
          "ato:frame-refused",
          live.instance_id,
          controlOrigin.origin,
        );
      }
      if (iframeRequest && isRedirectResponse(response)) {
        // A redirect has nothing to show, and a browser refuses the whole frame
        // when a redirect on the way carries X-Frame-Options (an App commonly
        // sends it on every answer, e.g. "/" → 303 /inbox). The framing of the
        // document the redirect leads to decides — that answer is refused above
        // if the App forbids it — so the hop itself only names this
        // installation's management origin.
        outHeaders.delete("x-frame-options");
        outHeaders.set(
          "content-security-policy",
          normalizeCspFrameAncestors(
            outHeaders.get("content-security-policy"),
            controlOrigin.origin,
          ),
        );
      }
    } else if (isHtmlDocumentResponse(response)) {
      // No App response to read: the Coordinator serves this document from a
      // Static Web App artifact, so the platform owns its framing. It names the
      // management origin — this installation's own parent — instead of the
      // hosted ato.run shells the shared proxy would, for every navigation.
      outHeaders.delete("x-frame-options");
      outHeaders.set(
        "content-security-policy",
        normalizeCspFrameAncestors(
          outHeaders.get("content-security-policy"),
          controlOrigin.origin,
        ),
      );
    }
    return new Response(response.body, { status: response.status, headers: outHeaders });
  });
  return {
    control,
    matches,
    /**
     * The Hono app's answer, or the 101 hand-off behind it.
     *
     * A hand-off is returned as an object because Node cannot represent a 101
     * as a Response. Its headers are the App's own 101 headers with the
     * gateway's cookie rule applied; the listener writes them to the client
     * socket and pipes the two sockets. Everything else is the Response the
     * HTTP path would have sent.
     */
    fetch: async (
      request: Request,
      ctx: ExecutionContext,
    ): Promise<Response | SelfhostUpgradeAnswer> => {
      const response = await app.fetch(request, env, ctx);
      const token = response.headers.get(WS_HANDOFF_RESPONSE_HEADER);
      if (!token) return response;
      const handoff = upgradeHandoffs.get(token);
      upgradeHandoffs.delete(token);
      if (!handoff)
        return new Response(null, {
          status: 502,
          headers: { "cache-control": "no-store" },
        });
      const headers = appResponseHeaders(handoff.headers);
      // A 101 has no entity: these describe an HTTP body the hand-off does not
      // carry, and a client would wait for bytes that never come.
      headers.delete("content-length");
      headers.delete("transfer-encoding");
      return { upgrade: { ...handoff, headers } };
    },
  };
}
