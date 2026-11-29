/**
 * Cloudflare Workers Bindings
 *
 * wrangler.toml で定義されたバインディングの型定義。
 * Hono の `Env` 型パラメータとして使用する。
 */

export interface Bindings {
  /** An embedded session authority supplied only by an independent Coordinator. */
  SESSION_AUTHORITY?: { handler(request: Request): Promise<Response> };
  /** Dedicated managed builder and exact binary allowed to claim private jobs. */
  PRIVATE_FORMATION_RUNNER_ID?: string;
  PRIVATE_FORMATION_WORKER_SHA256?: string;
  /** Optional separate pinned worker for private native Formation jobs. */
  PRIVATE_NATIVE_FORMATION_RUNNER_ID?: string;
  PRIVATE_NATIVE_FORMATION_WORKER_SHA256?: string;
  /** Optional distinct managed worker for hosted preparation and exploration. */
  HOSTED_EXPLORATION_RUNNER_ID?: string;
  HOSTED_EXPLORATION_WORKER_SHA256?: string;
  /** Default-off private unreviewed GitHub source intake. */
  PRIVATE_UNTRUSTED_PROCESS_ENABLED?: string;
  /** Staging-only native private Formation intake; default off. */
  PRIVATE_NATIVE_PIXEL_FORMATION_ENABLED?: string;
  /** Temporary operational pause for Capsule upload preparation; unset by default. */
  CAPSULE_UPLOAD_PREPARATION_PAUSED?: string;
  /** Account-wide server execution admission: free=1, paid=3. */
  ACCOUNT_RUN_CONCURRENCY_ENABLED?: string;
  /** Dedicated Hetzner baseline, followed by CF only on compatible saturation. */
  MANAGED_CPU_POOL_ENABLED?: string;
  MANAGED_CPU_OVERFLOW_ENABLED?: string;
  /** Operator JSON: exact listing ID -> { mode: "limited", seconds } | { mode: "unlimited" }. */
  PUBLIC_APP_TRIAL_POLICIES_JSON?: string;
  // ── Data ──
  DB: D1Database;
  /** Ephemeral presence plane for shared_instance COOP (cursor/focus/typing). */
  COOP_PRESENCE_ROOM: DurableObjectNamespace;
  /**
   * App Room v0 — the per-instance realtime room (presence + durable ops +
   * checkpoints). The execution/order authority for the
   * `ato.state.app-room@1` shared-state lane. See
   * docs/rfcs/draft/app-room-realtime-v0.md.
   */
  APP_ROOM?: DurableObjectNamespace;
  DATA_RESOURCE_ROOM?: DurableObjectNamespace;
  ARTIFACT_BUCKET: R2Bucket;
  ASSETS_BUCKET: R2Bucket;
  /** Existing source-archives bucket, required only by source-only storage intake. */
  SOURCE_ARCHIVES_BUCKET?: R2Bucket;
  ACCOUNT_IMAGES_BUCKET?: R2Bucket;
  /**
   * Service binding to the DNS-pinned public-only image egress Worker.
   * External authoring URLs fail closed when this boundary is unavailable.
   */
  AUTHORING_IMAGE_EGRESS?: Fetcher;
  PLAYGROUND_KV: KVNamespace;

  // ── App Config ──
  PUBLIC_API_ORIGIN: string;
  PUBLIC_APP_ORIGIN?: string;
  APP_ENV?: string;
  ALLOWED_ORIGINS: string;
  ASSETS_PUBLIC_BASE_URL: string;
  AUTH_COOKIE_DOMAIN?: string;
  AUTH_CROSS_SUBDOMAIN_COOKIES?: string;
  /**
   * Better Auth cookie namespace (`<prefix>.session_token`, `<prefix>.state`,
   * …) plus Ato's signed-out marker — see src/auth_cookies.ts. Production and
   * staging share `Domain=.ato.run`, so every deployed env needs a DISTINCT
   * prefix or their sessions clobber each other. Unset = `better-auth`
   * (production keeps the default; staging sets `ato-stg`).
   */
  AUTH_COOKIE_PREFIX?: string;
  /**
   * Local-dev auth bypass (multi-device testing over LAN/Tailscale — see
   * `src/dev_auth_bypass.ts`). `DEV_AUTH_BYPASS="true"` opts in AND
   * `DEV_AUTH_BYPASS_TOKEN` (>= 32 chars) arms it, but BOTH are honored ONLY
   * when `APP_ENV` is exactly `"dev"`. Never set either in any committed
   * `wrangler.*.toml` `[env.*.vars]` — `scripts/dev.mjs --bypass-auth` passes
   * them per-run via CLI `--var` (minting a fresh token it prints), so nothing
   * is ever committed or shared between runs.
   */
  DEV_AUTH_BYPASS?: string;
  DEV_AUTH_BYPASS_TOKEN?: string;
  /**
   * Base host under which authenticated app-proxy session subdomains are
   * served (`<session>.<APP_PROXY_BASE_HOST>`, e.g. `01kv2byt75.app.ato.run`).
   * Only strict subdomains route to the app proxy; the bare host is the PWA's.
   * Unset → defaults to the `app.ato.run` app-proxy base host in code (the
   * execution origin, unrelated to the retired shell host of the same name).
   * See `src/app_proxy.ts`.
   *
   * Genuinely config-driven, not production-hardcoded: the proxy logic reads
   * ONLY this value (never a literal hostname check), so pointing it at a
   * staging host makes staging behave exactly like production — same auth,
   * same owner authorization, same binding lookups. It is set ONLY in
   * `[env.production.vars]` today because that is the only host with a
   * matching Cloudflare wildcard DNS record + Worker route; activating it for
   * staging is a DNS + config exercise, not a code change. See
   * `docs/ops/staging-app-proxy-activation.md`.
   */
  APP_PROXY_BASE_HOST?: string;
  /**
   * Optional sign-in route on PUBLIC_APP_ORIGIN's origin. The proxy appends a
   * fixed App-host recovery callback as `next`; an off-origin or malformed
   * override is ignored. Unset → `<PUBLIC_APP_ORIGIN>/sign-in` (ato.run fallback).
   */
  APP_PROXY_SIGNIN_URL?: string;
  /**
   * Space/comma-separated parent origins the app proxy permits to frame an
   * embeddable session (Embedded Session Console, ato-api#92). Unset → the prod
   * + staging PWA shell origins (`https://ato.run https://stg-app.ato.run`).
   */
  APP_PROXY_FRAME_ANCESTORS?: string;
  /**
   * Rotation-ready Surface assertion keyring, encoded as a JSON object whose
   * keys are `kid` values and whose values are UTF-8 HMAC secrets. Configure as
   * a Wrangler secret; every key must be at least 32 bytes. Invalid or missing
   * configuration keeps the authenticated pixel gateway fail-closed.
   */
  SURFACE_ASSERTION_KEYS_JSON?: string;
  /** `kid` used to sign new Surface assertions; it must exist in the keyring. */
  SURFACE_ASSERTION_ACTIVE_KID?: string;
  /**
   * Control-plane root for short-lived hosted Run-control capabilities. The
   * API derives a distinct verification key for each assigned Runner; this
   * root is never installed on a Runner.
   */
  RUN_CONTROL_SESSION_ROOT_SECRET?: string;
  /** Rotation-ready HMAC keyring for the API-host guest identity cookie. */
  GUEST_IDENTITY_KEYS_JSON?: string;
  /** `kid` used to sign new guest identity cookies. */
  GUEST_IDENTITY_ACTIVE_KID?: string;
  /** Immediate SPEC-G D5 kill switch. Truthy disables all new guest runs. */
  GUEST_RUNS_DISABLED?: string;
  /** Guest service pool identifier. Membership is server-owned, never a device ID list. */
  GUEST_RUNNER_POOL_ID?: string;
  /** Environment-tunable SPEC-G D5 limits. */
  GUEST_GLOBAL_CONCURRENCY?: string;
  GUEST_IP_STARTS_PER_HOUR?: string;
  /** Shared by public Try and durable Sandbox starts, per UTC clock hour. */
  SANDBOX_GLOBAL_STARTS_PER_HOUR?: string;
  SANDBOX_IP_STARTS_PER_HOUR?: string;
  SANDBOX_GUEST_STARTS_PER_HOUR?: string;
  SANDBOX_ACCOUNT_STARTS_PER_HOUR?: string;
  SANDBOX_GLOBAL_STARTS_PER_MINUTE?: string;
  SANDBOX_IP_STARTS_PER_MINUTE?: string;
  GUEST_BROWSER_CONCURRENCY?: string;
  GUEST_MAX_DURATION_SECS?: string;
  GUEST_CLAIM_EXTENSION_SECS?: string;
  /**
   * When `"true"`, a verified Ato Store capsule's app-proxy session is minted
   * with `embed_policy = 'trusted_unsandboxed'` so the PWA frames it WITHOUT an
   * iframe sandbox. Default (off) → verified sessions DOWNGRADE to `'sandboxed'`
   * (still embeddable, but sandboxed). Only the sandbox-off behavior is gated;
   * the console itself works either way. See `src/embed_policy.ts`.
   */
  MANAGED_CLOUD_TRUSTED_EMBED_ENABLED?: string;
  /**
   * Dev/staging compat flag. When `"true"` (and APP_ENV is not production), a
   * Managed Cloud `/web-runs` start may return the RAW Fly `app_url` if the app
   * proxy is disabled (`APP_PROXY_BASE_HOST` unset). Production NEVER returns the
   * raw URL — it fronts the app with the authenticated proxy or refuses. Set
   * `"true"` in `[env.staging.vars]` so the staging demo keeps working while
   * `APP_PROXY_BASE_HOST` is unset there today (see
   * `docs/ops/staging-app-proxy-activation.md` for activating it). Once the
   * proxy is enabled for staging, a signed-in owner takes the proxy path
   * (this flag only ever applied to the disabled-proxy branch) — safe to
   * leave set. See `rawAppUrlFallbackAllowed`.
   */
  MANAGED_CLOUD_MVP_ALLOW_RAW_APP_URL?: string;
  /** Operator-set MINIMUM `ato` version for Connected Runners. A runner older
   *  than this is offered "Update", and POST /v1/runners/:id/update requests it
   *  self-update (to the latest release, which must satisfy this minimum). Must
   *  be a stable `x.y.z` (pre-release minimums are rejected). Unset = no updates
   *  offered. Named for the semantics: the runner updates to LATEST, not to this
   *  exact version. */
  RUNNER_MIN_AGENT_VERSION?: string;
  /**
   * Managed Cloud provisioning master switch / kill switch (#40). Default off.
   * When "true", a prepared managed-cloud run mints a single-use hosted-runner
   * enrollment token and hands the provision to a ProviderAdapter; the VM
   * self-enrolls and claims the run's lease through the existing loop. With this
   * off (or no provider configured) managed runs stay honestly `provisioning`.
   * Read ONLY by src/services/managed_provisioning.ts.
   */
  MANAGED_RUNNER_PROVISIONING_ENABLED?: string;

  /** Per-account saved-data limit in bytes. Defaults to 100 MB. */
  ACCOUNT_STORAGE_QUOTA_BYTES?: string;
  /** Internal Resource/legacy usage comparison; does not enable data APIs or enforcement. */
  DATA_RESOURCE_REGISTRY_SHADOW_ENABLED?: string;
  /** Authorized Data Resource runtime; public data APIs remain opt-in. */
  DATA_RESOURCES_ENABLED?: string;
  /** Acceptance gate for `image/svg+xml` Store metadata assets. SVG metadata
   *  images are enabled in staging/development/test by APP_ENV. In PRODUCTION
   *  they stay OFF unless this is truthy — a deliberate, reversible graduation
   *  switch. It stays off until SVG delivery moves off the authenticated
   *  `*.ato.run` parent domain to a separate registrable origin. */
  SVG_METADATA_IMAGE_ENABLED?: string;
  /** Self-host Runner network (ISSUE-02): Ed25519 device-key registration and
   *  signed control requests (RFC SELF_HOST_RUNNER_NETWORK_V1 §11). Only the
   *  exact string "true" enables it — every other value, including "1", keeps
   *  the feature off. Off ⇒ the four device-key endpoints 404, enroll ignores
   *  `device_key`, and control endpoints keep the bearer-only contract. */
  RUNNER_DEVICE_KEYS_ENABLED?: string;
  UITHUB_BASE_URL?: string;
  UITHUB_AUTH_TOKEN?: string;
  REPO_CONTEXT_CACHE_TTL_SECONDS?: string;
  REPO_CONTEXT_TOTAL_BYTES_LIMIT?: string;
  REPO_CONTEXT_MIN_VALID_BYTES?: string;

  // ── Auth Secrets ──
  BETTER_AUTH_SECRET: string;
  GITHUB_CLIENT_ID: string;
  GITHUB_CLIENT_SECRET: string;
  GITHUB_OAUTH_CLIENT_ID?: string;
  GITHUB_OAUTH_CLIENT_SECRET?: string;
  GITHUB_SYNC_TOKEN?: string;
  GITHUB_APP_ID?: string;
  GITHUB_APP_SLUG?: string;
  GITHUB_APP_PRIVATE_KEY?: string;
  // PWA origin Stripe redirects back to after cloud checkout (success/cancel).
  // PUBLIC_API_ORIGIN is the API origin (e.g. staging.api.ato.run), so it can't be used
  // for the app redirect. Defaults to https://ato.run when unset.
  MANAGED_CLOUD_APP_ORIGIN?: string;
  /** Origins explicitly granted authority to make authenticated mutations as
   *  the first-party app. Comma-separated, canonicalized before use. Kept
   *  separate from ALLOWED_ORIGINS (CORS breadth) so widening one never
   *  silently widens the other. Unset on hosted deployments. */
  TRUSTED_APP_ORIGINS?: string;
  /** Exact Cloudflare Access-protected Admin Console origin for step-up proxy calls. */
  ADMIN_CONSOLE_ORIGIN?: string;

  // ── Snapshot artifact transport (ato#1002) — S3-compatible presign for
  //    r2:// artifact locations in restore leases. Secrets (wrangler secret
  //    put); all unset ⇒ behavior identical to today (cas:// same-host only,
  //    and an r2:// snapshot fails lease creation fail-closed). Read ONLY via
  //    artifactFetchConfigFromEnv (src/services/external_runner_dispatch.ts). ──
  /** S3-compatible endpoint origin, e.g. "https://<account>.r2.cloudflarestorage.com". */
  ARTIFACT_S3_ENDPOINT?: string;
  ARTIFACT_S3_ACCESS_KEY_ID?: string;
  ARTIFACT_S3_SECRET_ACCESS_KEY?: string;
  /** SigV4 credential-scope region. Optional; defaults to "auto" (R2). */
  ARTIFACT_S3_REGION?: string;
  /**
   * Bucket for Submission Wizard source archives (F1B).
   *
   * A separate variable rather than a reuse of the artifact lane's bucket,
   * because that one is carried IN the `r2://<bucket>/…` location string while
   * a source-archive key (`source-archives/<algo>/<hex>`) is content-addressed
   * and names no bucket. Unset ⇒ the wizard's archive lane is unconfigured and
   * refuses, rather than silently writing somewhere else.
   *
   * Production: `ato-source-archives-production`. Staging:
   * `ato-source-archives-staging`. Never shared — a source archive written by
   * one environment must never be resolvable by the other.
   */
  SOURCE_ARCHIVE_S3_BUCKET?: string;
  /**
   * The credential that signs source-archive presigned URLs, scoped to
   * {@link SOURCE_ARCHIVE_S3_BUCKET} and nothing else.
   *
   * REQUIRED in production, where `archiveTransportFromEnv` resolves this or
   * refuses — see its doc for why the account-wide `R2_ACCESS_KEY_ID` is not an
   * acceptable substitute even though every URL it signs is still a one-object
   * grant. Optional in dev/staging, which still fall back.
   *
   * Issued as an R2 API token with Object Read & Write on that one bucket: no
   * other bucket, no bucket delete, no account-wide admin. Builders never
   * receive it — they receive presigned URLs minted with it.
   */
  SOURCE_ARCHIVE_S3_ACCESS_KEY_ID?: string;
  SOURCE_ARCHIVE_S3_SECRET_ACCESS_KEY?: string;
  /**
   * Endpoint override for the scoped credential. Defaults to the account's R2
   * S3 endpoint derived from `R2_ACCOUNT_ID`, which is right whenever the token
   * is an R2 token on this account — set this only when it is not.
   */
  SOURCE_ARCHIVE_S3_ENDPOINT?: string;

  // ── R2 S3-compatible (for Presigned URLs) ──
  R2_ACCESS_KEY_ID: string;
  R2_SECRET_ACCESS_KEY: string;
  R2_ACCOUNT_ID: string;
  R2_BUCKET_NAME: string;

  /**
   * Dedicated credential for the Capsule Bundle validation worker. The worker
   * runs the canonical Rust verifier; unset keeps claim/download/ack routes
   * hidden and therefore prevents unvalidated bundles from becoming ready.
   */
  CAPSULE_VALIDATOR_AGENT_TOKEN?: string;
  /** Optional overlap credential for zero-downtime validator rotation. */
  CAPSULE_VALIDATOR_AGENT_TOKEN_NEXT?: string;
  /** Base64-encoded 32-byte AES key for one-time recipient Binding grants.
   *  When absent, a domain-separated key is derived from the existing Run
   *  control root so an installation need not consume another platform
   *  binding slot. */
  CAPSULE_BINDING_ENCRYPTION_KEY?: string;

  // ── Static Web Materialization (vertical slice) ──
  /**
   * Immutable Static Web artifact bucket (manifests, receipts, blobs) — the
   * SAME R2 bucket `ato-edge` reads from. Never the Store/Assets bucket.
   */
  STATIC_ARTIFACTS: R2Bucket;
  INSTANCE_OPERATION_BRIDGE_ENABLED?: string;
  INSTANCE_OPERATION_EXECUTOR?: Fetcher;
  PUBLIC_TRY_SANDBOX?: Fetcher;
  DURABLE_SANDBOX?: Fetcher;
  COMPUTE_SANDBOX?: Fetcher;
  COMPUTE_SANDBOX_CANARY_INSTANCE?: string;
  /** Exact staging/preview Instance allowed to wake on the durable provider. */
  DURABLE_SANDBOX_CANARY_INSTANCE?: string;
  /** Explicit production Instance IDs eligible for durable Sandbox cutover. */
  DURABLE_SANDBOX_PRODUCTION_INSTANCES?: string;
  /** Start compatible first-time managed portable imports on durable Sandbox. */
  DURABLE_SANDBOX_NEW_MANAGED?: string;
  /** Staging/preview opt-in when no percentage is configured. */
  PUBLIC_TRY_SANDBOX_CANARY?: string;
  /** Integer 0–100. Applies only to new, eligible public Try allocations. */
  PUBLIC_TRY_SANDBOX_PERCENT?: string;
  /** Comma-separated app names enabled for allocation. Defaults to Memos. */
  PUBLIC_TRY_SANDBOX_WORKLOADS?: string;
  /**
   * Instance Assets: authoritative R2 bodies for files owned by one
   * account × Instance (metadata in D1 `instance_assets`). The lane is on
   * where this bucket is bound; unbound ⇒ routes 404 and MCP tools are not
   * offered.
   */
  INSTANCE_ASSETS_BUCKET?: R2Bucket;
  /** Model Objects (model-objects/sha256/<hex>). Unbound ⇒ the data plane
   *  has no models in this environment. Never the Runner artifact bucket. */
  MODEL_OBJECTS_BUCKET?: R2Bucket;
  /** Optional kill switch: "false" turns a bound lane off. */
  INSTANCE_ASSETS_ENABLED?: string;
  /** Override of the bucket name derived from APP_ENV for signed S3 URLs. */
  INSTANCE_ASSETS_S3_BUCKET?: string;
  INSTANCE_ASSETS_S3_ENDPOINT?: string;
  /** Bucket-scoped R2 API token. Required in production (fails closed). */
  INSTANCE_ASSETS_S3_ACCESS_KEY_ID?: string;
  INSTANCE_ASSETS_S3_SECRET_ACCESS_KEY?: string;
  /**
   * Extra exact file hosts the Management MCP may server-fetch a client-supplied
   * ChatGPT file reference from (comma-separated). The built-in default is the
   * OpenAI file-reference hosts only; there is no wildcard or suffix match, and
   * a URL outside the allowlist fails closed to the presigned direct-upload path.
   */
  MCP_FILE_FETCH_ALLOWED_HOSTS?: string;
  /**
   * App Room v0 (per-instance realtime shared-state lane). Default off
   * everywhere (fail closed → reserved paths 404); staging-on in v0. See
   * docs/rfcs/draft/app-room-realtime-v0.md.
   */
  APP_ROOM_ENABLED?: string;
  APP_ROOM_CONTROLLER_ENABLED?: string;
  APP_ROOM_CONTROLLER_INSTANCE_IDS?: string;
  /** Exact cooperative document origins allowed to call only the peer verifier. */
  ACTIVITY_BROWSER_RUNNER_PEER_ORIGINS?: string;

  // ── Source sync policy ──
  MIRROR_PROMOTION_DOWNLOADS?: string;
  ALLOW_UNVERIFIED_OVERRIDE?: string;

  // ── Owner Runner usage controls (ISSUE-07 / PR-07). Default OFF in EVERY
  //    environment: flag off ⇒ GET/POST /v1/runners/:id/usage* answer the
  //    app-wide 404 (hidden, fail-closed). Only the literal "true" enables it.
  //    Owner-scoped: another account's runner is 404, and no response carries a
  //    token, public_base_url or address.
  RUNNER_OWNER_CONTROLS_ENABLED?: string;

  // ── Runner data policy (ISSUE-08 / PR-08): Storage Binding + data/log
  //    opt-in. Default OFF in EVERY environment: flag off ⇒ GET/PUT
  //    /v1/runners/:id/data-policy* answer the app-wide 404 before auth, so the
  //    surface is hidden rather than merely forbidden. Only the literal "true"
  //    (trimmed, case-insensitive) enables it. Owner-scoped; no key material and
  //    no token is ever read back.
  RUNNER_DATA_OPTIN_ENABLED?: string;
}

/**
 * Hono Context に注入する変数の型。
 * ミドルウェアで `c.set()` / `c.get()` するフィールド。
 */
export interface Variables {
  /** Narrow public CPU-trial execution scope; never an authenticated account. */
  publicGuestExecution?: { guestId: string; listingId: string; ipHash: string };
  mcpDelegation?: import("./services/management_oauth/core").Delegation;
  user: AuthUser | null;
  session: AuthSession | null;
  /**
   * #83: the caller's membership row in the org named by the `:org_id` path
   * param, set by requireOrgAdmin() (admin/owner only). Read per-request from
   * the `member` table — never injected into the global session.
   */
  orgMember: OrgMember | null;
  /** Exact request-body bytes captured before a body validator runs, for the
   *  device-key rotate endpoint's optional §11.4 header verification. Never
   *  persisted and never logged. */
  runnerDeviceRawBody?: Uint8Array;
};

/** A row from the better-auth `member` table (subset the app reads). */
export type OrgMember = {
  id: string;
  organizationId: string;
  userId: string;
  role: string;
};

/**
 * Hono の Env 型
 */
export type AppEnv = {
  Bindings: Bindings;
  Variables: Variables;
};

// ── Auth types (Better Auth から返される型) ──

export type AuthUser = {
  id: string;
  email: string;
  name: string | null;
  image: string | null;
};

export type AuthSession = {
  id: string;
  userId: string;
  token: string;
  expiresAt: Date;
};
