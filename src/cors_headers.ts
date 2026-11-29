/**
 * Single source of truth for the CORS `allowHeaders` list passed to `cors()`
 * in `src/index.ts`.
 *
 * Why this lives in its own module: browsers enforce CORS preflight, the
 * server does not — so a route reading a custom request header that is
 * missing from this list fails ONLY from a real browser, invisibly to every
 * server-side integration test. That is exactly how the anon preview Stop
 * (`x-preview-control-token`, #245) was rejected at preflight for the
 * feature's entire life while all tests stayed green.
 *
 * The node-environment audit test (`src/tests/node/cors-headers-audit.test.ts`)
 * scans route sources for `req.header("x-...")` reads and fails when a header
 * is neither listed here nor in the test's justified `NON_BROWSER_HEADERS`
 * exception list. When a BROWSER client starts sending a new custom header,
 * add it HERE (#246).
 */
import type { Bindings } from "./bindings";

export const ALLOWED_CORS_REQUEST_HEADERS: string[] = [
  "Content-Type",
  "Authorization",
  "MCP-Protocol-Version",
  "Idempotency-Key",
  // Studio Capsule mutations use the resource ETag as an optimistic-lock
  // precondition. The first-party PWA is cross-origin from the API, so the
  // browser must be allowed to carry this standard header through preflight.
  // Authentication, ownership, trusted-Origin enforcement, and the exact
  // ETag comparison remain independent fail-closed gates.
  "If-Match",
  // Anonymous free-preview stop (POST /v1/preview-runs/:id/stop) presents
  // its per-run control token in this header. It MUST be preflight-allowed:
  // browsers on the PWA shell origin silently dropped the whole stop
  // request when it wasn't, so previews kept their slot until the idle
  // timeout and the anon's next start 429'd (found live on prod, #245).
  "X-Preview-Control-Token",
  // Submission Wizard double-submit CSRF echo (src/middleware/csrf.ts,
  // ADR-005). The wizard's intended browser client is the first-party PWA
  // (MANAGED_CLOUD_APP_ORIGIN), which calls this API CROSS-origin — so every
  // mutating wizard request preflights this header. Without this entry the
  // one origin the CSRF middleware explicitly trusts could never mutate:
  // blocked at preflight in real browsers only, invisible to server-side
  // tests (the exact #245 failure shape).
  "X-Ato-Wizard-Csrf",
  // Analytics identity carried by the PWA on user-action requests so the
  // server can attribute a server-recorded event to the same anonymous
  // browser (and tab session) that the client's ingest transport uses. The
  // PWA calls the API cross-origin, so both MUST be preflight-allowed or a
  // real browser silently drops them — the exact #245 failure shape. The raw
  // values never reach an analytics table (telemetry.ts hashes them).
  "X-Ato-Anonymous-Id",
  "X-Ato-Browser-Session",
  // Stale-software fence for Personal Apps InstanceState writes
  // (app_proxy.ts handleInstanceStateWrite). The browser bridge sends the
  // schema it hydrated under on every state POST; a mismatch is rejected as
  // stale_schema so an old tab cannot write onto post-update state.
  "X-Ato-Observed-Schema",
  // The process App preparation shell sends this from browser JavaScript to
  // fence runtime routes to the expected Run. It is not an authorization
  // credential; the server removes it before forwarding to the workload.
  "X-Ato-Expected-Run",
  // Local-dev auth bypass token (src/dev_auth_bypass.ts). The PWA calls this
  // API cross-origin, so the header must survive preflight or real browsers
  // silently drop it (the #245 failure shape). The entry is inert anywhere
  // hosted: the API only honors the header under the dev triple-gate, and the
  // PWA only sends it in `vite dev` builds (never in `vite build` output).
  "X-Ato-Dev-Bypass",
  // PWA/API compatibility contract (src/middleware/pwa_compatibility.ts).
  // The hosted PWA is cross-origin from this API in every real deployment
  // (`ato.run`/`app.ato.run`/`stg-app.ato.run` vs `api.ato.run`), so all three
  // headers must survive preflight or the browser silently drops the whole
  // request before the fence can even read the contract (#245 failure shape).
  // The enforceable one is `X-Ato-Client-Contract`; type/build are diagnostic.
  "X-Ato-Client-Type",
  "X-Ato-Client-Contract",
  "X-Ato-Client-Build",
  // A single bounded Coop attempt identity is propagated by browser Activity
  // clients so API, Runner, Adapter, and Agent milestones can be correlated.
  // This is diagnostic context only; authorization remains independently
  // enforced at every operation boundary.
  "X-Ato-Trace-Id",
];

/**
 * The narrow, per-environment allowlist of actual trusted frontend origins
 * (`ALLOWED_ORIGINS` + this small curated default set). Arbitrary App hosts
 * are excluded: they share the site's ambient cookies, but have authority only
 * through their own Instance's App Proxy endpoints.
 */
const DEFAULT_ALLOWED_ORIGINS = [
  "https://ato.run",
  "https://play.ato.run",
  "https://staging.ato.run",
  "https://stg-play.ato.run",
] as const;

/**
 * Application custom schemes whose WebView sends a real, non-`null` Origin.
 *
 * Tauri's macOS WebView sends `tauri://localhost` (measured on the real bundled
 * .app, not assumed). Windows' WebView2 sends `http://tauri.localhost`, which
 * is an ordinary https-family origin and needs nothing special here.
 *
 * This set is deliberately tiny and explicit. It is NOT "any non-http scheme":
 * a scheme is added here only once a real client has been observed sending it.
 */
const APPLICATION_CUSTOM_SCHEMES = new Set(["tauri:"]);

/**
 * Canonicalize a value into a comparable origin, or reject it.
 *
 * `new URL(raw).origin` cannot express this on its own. `tauri:` is a
 * NON-SPECIAL scheme, so the URL standard serializes its origin as the opaque
 * string `"null"` — which is both useless for comparison and, as an allowlist
 * entry, actively dangerous: it would match every sandboxed iframe and every
 * other opaque origin on the internet. So custom schemes are canonicalized from
 * their parts instead.
 *
 * Rejected in every scheme, because an "origin" carrying any of these is not an
 * origin at all and accepting it would let a longer string be compared equal to
 * a shorter one:
 *
 *   - userinfo   `tauri://user@localhost`
 *   - path       `tauri://localhost/path`
 *   - query      `tauri://localhost?x=1`
 *   - fragment   `tauri://localhost#f`
 *   - the literal `null` and `*`
 *
 * Comparison is exact on the canonical form, never a prefix or substring test:
 * `tauri://localhost.evil.example` canonicalizes fine and then simply is not in
 * the allowlist, which is the property that makes it safe.
 */
export function canonicalizeOrigin(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  // Neither is a real origin, and both are catastrophic as allowlist entries.
  if (trimmed === "null" || trimmed === "*") return null;

  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return null;
  }

  if (url.username !== "" || url.password !== "") return null;
  if (url.search !== "" || url.hash !== "") return null;

  if (url.protocol === "http:" || url.protocol === "https:") {
    // `new URL("https://example.com").pathname` is "/", so both forms are the
    // bare origin; anything else carries a path and is not an origin.
    if (url.pathname !== "" && url.pathname !== "/") return null;
    if (!url.host) return null;
    // Unchanged from the previous implementation for these schemes, so every
    // configured hosted origin canonicalizes exactly as it did before.
    return url.origin.toLowerCase();
  }

  if (APPLICATION_CUSTOM_SCHEMES.has(url.protocol)) {
    // A non-special scheme has no path-less form to fall back on: an empty
    // pathname is the only shape that is purely scheme + host[:port].
    if (url.pathname !== "") return null;
    if (!url.host) return null;
    return `${url.protocol}//${url.host}`.toLowerCase();
  }

  return null;
}

export function resolveAllowedOrigins(
  env: Partial<Bindings> | undefined,
): string[] {
  const envAllowed = (env?.ALLOWED_ORIGINS || "")
    .split(",")
    .map(canonicalizeOrigin)
    .filter((origin): origin is string => Boolean(origin));
  const fallbackAllowed = DEFAULT_ALLOWED_ORIGINS.map((origin) =>
    origin.toLowerCase(),
  );
  return Array.from(new Set([...envAllowed, ...fallbackAllowed]));
}

export function resolveBrowserRunnerPeerOrigins(
  env: Partial<Bindings> | undefined,
): string[] {
  return Array.from(
    new Set(
      (env?.ACTIVITY_BROWSER_RUNNER_PEER_ORIGINS || "")
        .split(",")
        .map(canonicalizeOrigin)
        .filter((origin): origin is string => Boolean(origin)),
    ),
  );
}

/** Shared CORS and server-side boundary; CORS alone cannot prevent a POST. */
export function isAllowedApiOrigin(
  env: Partial<Bindings> | undefined,
  requestUrl: string,
  origin: string,
): boolean {
  const canonical = canonicalizeOrigin(origin);
  if (canonical === null) return false;
  const request = new URL(requestUrl);
  if (canonical === request.origin.toLowerCase()) return true;
  if (resolveAllowedOrigins(env).includes(canonical)) return true;
  if (
    request.pathname === "/v1/browser-runner/peer-capability/verify" &&
    resolveBrowserRunnerPeerOrigins(env).includes(canonical)
  ) return true;
  if ((env?.APP_ENV ?? "dev") !== "dev") return false;
  const hostname = new URL(canonical).hostname;
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";
}

/** Shared fail-closed bare-origin validator behind both
 *  `resolveManagedCloudAppOrigin` and `resolveBetaActivationRouteOrigin` — see
 *  their doc comments for which one to call and why. Unset, unparseable,
 *  non-http(s), or carrying anything beyond a bare origin (path, query,
 *  fragment, or embedded credentials) all throw rather than silently
 *  accepting or truncating it. A path/query/fragment would otherwise get
 *  invisibly SILENTLY absorbed into the link built by `betaActivationLink`
 *  (e.g. a configured "https://ato.run/foo?x=1" would produce
 *  ".../foo?x=1/beta/activate?token=..." — broken, and not what the operator
 *  who set it almost certainly intended) — reject loudly instead of guessing
 *  what to strip. Returns the canonical `URL#origin` (scheme + host [+ port];
 *  no trailing slash, no userinfo). */
export function resolveBareOriginEnvVar(
  varName: string,
  rawValue: string | undefined,
): string {
  const configured = (rawValue ?? "").trim();
  if (!configured) {
    throw new Error(
      `${varName} is not configured; refusing to mint a beta activation link`,
    );
  }
  let url: URL;
  try {
    url = new URL(configured);
  } catch {
    throw new Error(`${varName} is not a valid absolute URL: "${configured}"`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error(
      `${varName} must be http or https, got "${url.protocol}": "${configured}"`,
    );
  }
  const isBareOrigin =
    (url.pathname === "" || url.pathname === "/") &&
    url.search === "" &&
    url.hash === "" &&
    url.username === "" &&
    url.password === "";
  if (!isBareOrigin) {
    throw new Error(
      `${varName} must be a bare origin (scheme://host[:port]) with no path, query, fragment, or credentials: "${configured}"`,
    );
  }
  return url.origin;
}

/**
 * Resolve + validate the first-party app (PWA) origin from
 * `MANAGED_CLOUD_APP_ORIGIN`. It is a pure env-origin resolver with no beta
 * logic: the hosted activation flow uses it for where a visitor is sent back to
 * after activation succeeds, and the synchronous origin predicates
 * (`trustedAppOrigins`) use it as the exact cross-origin app origin allowed to
 * make authenticated mutations.
 */
export function resolveManagedCloudAppOrigin(env: Bindings): string {
  return resolveBareOriginEnvVar(
    "MANAGED_CLOUD_APP_ORIGIN",
    env.MANAGED_CLOUD_APP_ORIGIN,
  );
}

