import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { betterAuth } from "better-auth";
import { drizzleAdapter } from "better-auth/adapters/drizzle";
import { emailOTP } from "better-auth/plugins/email-otp";
import { passkey } from "@better-auth/passkey";
import { APIError, createAuthEndpoint } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import type { Context } from "hono";
import { checkRateLimit } from "../src/services/rate_limit";
import { sha256Hex } from "../src/services/runner_tokens";
import { advanceActiveVolumeOperations } from "../src/services/dynamic_state/volume_operations";
import { reconcileAlwaysOnInstances } from "../src/services/always_on";
import {
  advanceAppUpdate,
  advanceAppUpdates,
  readAppUpdate,
  requestAppUpdate,
  type AppUpdateError,
} from "./app-update";
import {
  requireAuth,
  withSessionCookieFromBearer,
} from "../src/middleware/auth";
import { reclaimUnreportedClaims } from "../src/services/runner_claim_reclaim";
import { DETACHED_RUN_ANALYTICS } from "../src/services/run_rows";
import { createDb, schema } from "../src/db";
import type { AppEnv, Bindings } from "../src/bindings";
import { setCookieList } from "../src/auth_cookies";
import {
  isSameOriginRequest,
  requireSameOriginForAppMutations,
} from "../src/middleware/same_origin";
import { createValidatorApp, mountCoreRoutes } from "../src/core/app";
import { selfhostOidc } from "./oidc";
import { selfhostAdminApi } from "./admin-api";
import {
  MAX_SESSION_LABEL_LENGTH,
  selfhostPersonApi,
  setSessionLabel,
  normalizeSessionLabel,
  type PasswordChangeResult,
  type PersonSessionInfo,
  type PersonSessionRow,
  type SelfhostPersonOptions,
} from "./me-api";
import { authenticate } from "../src/services/management_oauth/core";
import {
  AccountsError,
  isSuspended,
  readAccount,
  recordEvent,
  spendSetupCode,
} from "./accounts";
import { selfhostInstanceControllers } from "./instance-controller";
import {
  selfhostDataExplorerGuard,
  selfhostDataExplorerRoutes,
  selfhostDataResourceRoutes,
} from "./data-explorer";
import { selfhostInstanceIconRoutes } from "./instance-icon";
import { selfhostMcp } from "./mcp";
import { managementOAuthRoutes } from "../src/routes/management_oauth";
import { accountMcpPermissionRoutes } from "../src/routes/account";
import { selfhostTeamApi } from "./team-api";
import { CORE_PORTS, installPlatformPorts } from "../src/core/platform_ports";
import {
  accountImageRoutes,
  accountProfileRoutes,
} from "../src/routes/account_profile";
import { ownedAppIconRoutes } from "../src/routes/compute_instances";
import { publicBranding, readBranding } from "./branding.mjs";
import {
  describeLibrarySources,
  readLibrarySources,
} from "./library-sources.mjs";
import {
  describeWorkspacePresets,
  readWorkspacePresets,
} from "./workspace-presets.mjs";

/** The sign-in methods the host operator enabled, validated at startup. */
export type SelfhostAccess = {
  methods: readonly string[];
  /** Methods the sign-in screen tries without asking, in this order. */
  auto?: readonly string[];
  /**
   * `trusted_proxy`: resolves the subject the trusted proxy vouches for on a
   * request that arrived from it, or null.
   */
  trustedProxy?: {
    provider: string;
    verify: (headers: Headers) => Promise<string | null>;
  };
  /** Delivers a sign-in code; rejects with an error whose `kind` is loggable. */
  sendSignInCode?: (email: string, code: string) => Promise<void>;
  /**
   * Delivers the invitation an administrator sends instead of handing over a
   * setup code. Only meaningful beside email sign-in codes: the person signs in
   * with a code mailed to the address they already read. Absent when the host
   * cannot deliver mail.
   */
  sendInvitation?: (email: string) => Promise<void>;
};

const MINUTE = 60_000;
// [limit, window] per address and per connecting peer. The peer is the socket
// address, so behind a reverse proxy the second limit covers the installation.
const CODE_SEND_LIMITS = { email: [3, 10 * MINUTE], ip: [10, 10 * MINUTE] };
const CODE_CHECK_LIMITS = { email: [10, 10 * MINUTE], ip: [30, 10 * MINUTE] };
const PASSKEY_LIMITS = { ip: [30, 10 * MINUTE] };
const TRUSTED_PROXY_LIMITS = { ip: [60, 10 * MINUTE] };
// Per client address, and for the installation as a whole: the second bounds
// how many guesses all clients together get against the outstanding codes.
const PAIRING_LIMITS = { ip: [10, 10 * MINUTE] };
const NO_AUTH_LIMITS = { ip: [120, 10 * MINUTE] };
const PAIRING_ATTEMPTS = [30, 10 * MINUTE];
// How long a session opened through the trusted proxy stays valid without the
// network identity being confirmed again.
const IDENTITY_RECHECK = 5 * MINUTE;
// Adding or removing a sign-in credential needs a session this recent; an
// older session signs in again first.
const FRESH_SECONDS = 5 * 60;

/** Count one request against each limit; returns the refusal when exceeded. */
async function limited(
  c: Context<AppEnv>,
  name: string,
  limits: { ip: number[]; email?: number[] },
  email?: string,
) {
  const now = Date.now();
  const keys: [string, number[]][] = [
    [`selfhost_${name}:ip:${c.req.header("x-ato-client-ip")}`, limits.ip],
  ];
  if (limits.email && email !== undefined)
    keys.push([
      `selfhost_${name}:email:${await sha256Hex(email)}`,
      limits.email,
    ]);
  let retry = 0;
  for (const [key, [limit, window]] of keys) {
    const result = await checkRateLimit(c.env.DB, key, limit, window, now);
    if (!result.allowed)
      retry = Math.max(retry, Date.parse(result.resetAt) - now);
  }
  if (!retry) return null;
  c.header("Retry-After", String(Math.max(1, Math.ceil(retry / 1000))));
  return c.json({ error: "rate_limited" }, 429);
}

/** The same request with a canonical body, so both steps name one address. */
function withBody(c: Context<AppEnv>, body: Record<string, string>) {
  const headers = new Headers(c.req.raw.headers);
  headers.delete("content-length");
  headers.set("content-type", "application/json");
  return new Request(c.req.url, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

async function emailField(c: Context<AppEnv>) {
  const body: unknown = await c.req.json().catch(() => null);
  const fields = (body && typeof body === "object" ? body : {}) as Record<
    string,
    unknown
  >;
  const email =
    typeof fields.email === "string" ? fields.email.trim().toLowerCase() : "";
  return { fields, email };
}

/**
 * The account API a plain HTTP client uses, described where such a client
 * looks first: the unauthenticated /v1/selfhost/info. Every path is the route
 * this Coordinator actually serves, and none of it is a secret - a session
 * token is still what unlocks each of them. The PWA reads the same document.
 */
const ACCOUNT_API = {
  setup: {
    method: "POST",
    path: "/v1/selfhost/auth/setup",
    body: {
      code: "string",
      session_label:
        "string, optional, at most " + MAX_SESSION_LABEL_LENGTH + " characters",
    },
    returns: "token (use as Authorization: Bearer), expires_at, account",
  },
  me: { path: "/v1/selfhost/me" },
  session_label: {
    method: "PATCH",
    path: "/v1/selfhost/me/sessions/current",
    body: { label: "string" },
  },
  password: {
    method: "POST",
    path: "/v1/selfhost/me/password",
    body: {
      new_password: "string",
      current_password: "string, when the account already has one",
    },
  },
  app_passwords: { path: "/v1/selfhost/me/apps/{instance_id}/app-passwords" },
  mcp: { path: "/v1/mcp", auth: "Authorization: Bearer <session token>" },
} as const;

export function selfhostApp(
  env: Bindings,
  appsHost: string,
  access: SelfhostAccess = { methods: ["password"] },
) {
  const password = access.methods.includes("password");
  const sendSignInCode = access.methods.includes("email_otp")
    ? access.sendSignInCode
    : undefined;
  // An invitation only makes sense when the person can then sign in with a
  // mailed code: without email_otp the address is not a sign-in factor.
  const sendInvitation = access.methods.includes("email_otp")
    ? access.sendInvitation
    : undefined;
  const passkeys = access.methods.includes("passkey");
  const trustedProxy = access.methods.includes("trusted_proxy")
    ? access.trustedProxy
    : undefined;
  // One-use handles between a route that verified a person and the endpoint
  // below. They never leave this process.
  const issuing = new Map<string, string>();
  const sessionIssuer = {
    id: "selfhost-session-issuer",
    endpoints: {
      selfhostIssue: createAuthEndpoint(
        "/selfhost/issue",
        { method: "POST" },
        async (ctx) => {
          const handle = ctx.headers?.get("x-ato-issue") ?? "";
          const userId = issuing.get(handle);
          issuing.delete(handle);
          if (!userId) throw new APIError("NOT_FOUND");
          const user = await ctx.context.internalAdapter.findUserById(userId);
          if (!user) throw new APIError("UNAUTHORIZED");
          const session = await ctx.context.internalAdapter.createSession(
            user.id,
          );
          if (!session) throw new APIError("INTERNAL_SERVER_ERROR");
          await setSessionCookie(ctx, { session, user });
          return ctx.json({ id: session.id });
        },
      ),
    },
  };
  const auth = betterAuth({
    database: drizzleAdapter(createDb(env.DB), {
      provider: "sqlite",
      schema,
      camelCase: true,
      transaction: false,
    }),
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.PUBLIC_API_ORIGIN,
    basePath: "/api/auth",
    trustedOrigins: [env.PUBLIC_API_ORIGIN],
    emailAndPassword: { enabled: password, disableSignUp: true },
    // 30 days, extended while the person keeps using the installation.
    session: {
      expiresIn: 60 * 60 * 24 * 30,
      updateAge: 60 * 60 * 24,
      freshAge: FRESH_SECONDS,
    },
    plugins: [
      sessionIssuer,
      ...(passkeys
        ? [
            passkey({
              // Bound to the management host and origin. An application host
              // is another site and can neither create nor use a credential.
              rpID: new URL(env.PUBLIC_API_ORIGIN).hostname,
              rpName: "Ato",
              origin: env.PUBLIC_API_ORIGIN,
              registration: { requireSession: true },
            }),
          ]
        : []),
      ...(sendSignInCode
      ? [
          emailOTP({
            // Only registered people sign in; no method creates an account.
            disableSignUp: true,
            otpLength: 6,
            expiresIn: 600,
            allowedAttempts: 3,
            storeOTP: "hashed",
            // The persisted limits below are the ones that apply.
            rateLimit: { window: 60, max: 30 },
            // Reached only for an address with an account: the route above
            // answers the others itself. Delivery never delays or changes the
            // response for a registered address.
            sendVerificationOTP: async ({ email, otp, type }) => {
              if (type !== "sign-in") return;
              void sendSignInCode(email, otp).catch((error: unknown) =>
                console.error(
                  "Sign-in code delivery failed: " +
                    ((error as { kind?: unknown } | null)?.kind ?? "unknown"),
                ),
              );
            },
          }),
        ]
      : []),
    ],
    // One choke point for every sign-in method: Better Auth creates a session
    // through this hook (password, email OTP, passkey, and the self-host
    // methods' own issue endpoint), and a suspended person gets none. The
    // suspension is read from the installation on every attempt, never cached.
    databaseHooks: {
      session: {
        create: {
          before: async (session) => {
            const suspended = await env.DB.prepare(
              "SELECT 1 FROM selfhost_user_suspensions WHERE user_id=?",
            )
              .bind(session.userId)
              .first();
            return suspended ? false : undefined;
          },
        },
      },
    },
    telemetry: { enabled: false },
    rateLimit: { enabled: true },
    advanced: {
      cookiePrefix: env.AUTH_COOKIE_PREFIX,
      // Better Auth's automatic __Secure- prefix would hide the __Host-
      // prefix from browsers. Preserve the installed prefix and set Secure
      // explicitly for every cookie issued under TLS.
      useSecureCookies: false,
      defaultCookieAttributes: {
        secure: env.PUBLIC_API_ORIGIN.startsWith("https://"),
        path: "/",
      },
      ipAddress: { ipAddressHeaders: ["x-ato-client-ip"] },
    },
  });
  env.SESSION_AUTHORITY = auth;
  // The commercial entitlement port always said "not blocked" on self-host.
  // Here the answer is the suspension table, read on every request: the App
  // gateway refuses a suspended viewer's tickets and app-cookie requests from
  // the same rule every other entrance reads.
  installPlatformPorts({
    entitlements: {
      ...CORE_PORTS.entitlements,
      accountBlocked: async (bindings, _db, userId) => {
        const row = await bindings.DB.prepare(
          "SELECT 1 FROM selfhost_user_suspensions WHERE user_id=?",
        )
          .bind(userId)
          .first();
        return row !== null;
      },
    },
  });
  const app = new Hono<AppEnv>();
  app.use("*", async (c, next) => {
    c.header("Cache-Control", "private, no-store");
    if (!["GET", "HEAD", "OPTIONS"].includes(c.req.method)) {
      const headers = c.req.raw.headers;
      if (
        (headers.has("origin") ||
          headers.has("cookie") ||
          headers.has("sec-fetch-site")) &&
        !isSameOriginRequest(c.req.url, headers)
      )
        return c.json({ error: "origin_rejected" }, 403);
    }
    await next();
  });
  app.get("/health", async (c) => {
    await env.DB.prepare("SELECT 1").first();
    return c.json({ status: "ok" });
  });
  app.use("/api/auth/*", bodyLimit({ maxSize: 16 * 1024 }));
  app.use("/v1/runners/*", bodyLimit({ maxSize: 1024 * 1024 }));
  // Same-origin and unauthenticated: the sign-in screen offers exactly these.
  const auto = (access.auto ?? []).filter((method) =>
    access.methods.includes(method),
  );
  app.get("/v1/selfhost/auth", (c) =>
    c.json(
      auto.length
        ? { methods: access.methods, auto }
        : { methods: access.methods },
    ),
  );
  // What an HTTP client that is not a browser needs before it signs in: the
  // installation's name, where the sign-in methods live, and where the person
  // reads their own account. Unauthenticated and free of any secret.
  //
  // A signed-in person also reads the workspace's built-in app presets: the
  // Instance ids the installer chose for the tabs. The id grants nothing — the
  // web resolves it against the person's own Library and the App gateway
  // re-checks access — but it is only disclosed to a person this installation
  // has signed in, because it names an installation-level setting. Signed out,
  // the document is exactly what it was before the setting existed.
  app.get("/v1/selfhost/info", async (c) => {
    const branding = await readBranding(c.env.DB);
    let workspace: ReturnType<typeof describeWorkspacePresets> | null = null;
    try {
      const current = await auth.api.getSession({
        headers: withSessionCookieFromBearer(c.req.raw.headers, env),
      });
      if (current?.user?.id)
        workspace = describeWorkspacePresets(
          await readWorkspacePresets(c.env.DB),
        );
    } catch {
      // A damaged or racing session must not take the installation's public
      // description down; a signed-out caller sees the same document either way.
    }
    c.header("Cache-Control", "no-cache");
    return c.json({
      name: branding?.display_name ?? "Ato",
      sign_in: {
        methods: [...access.methods],
        password: "/api/auth/sign-in/email",
        setup: "/v1/selfhost/auth/setup",
      },
      me: "/v1/selfhost/me",
      api: ACCOUNT_API,
      library: describeLibrarySources(await readLibrarySources(c.env.DB)),
      ...(workspace ? { workspace } : {}),
    });
  });
  // The operating organization's branding. The shell loads it before anybody
  // signs in, so it is unauthenticated under every auth method, like the
  // method list above. Only the host administrator sets it, from the CLI.
  app.get("/v1/selfhost/branding", async (c) => {
    const branding = publicBranding(await readBranding(c.env.DB));
    c.header("Cache-Control", "no-cache");
    return c.json(branding);
  });
  for (const kind of ["logo", "favicon"] as const) {
    app.get(`/v1/selfhost/branding/${kind}`, async (c) => {
      const row = await readBranding(c.env.DB);
      const image = row?.[kind] ?? null;
      if (!row || !image) return c.json({ error: "not_found" }, 404);
      // The version is the image's hash prefix, so a matching address never
      // changes and a replaced image gets a new address.
      const versioned =
        c.req.query("v") === (row[`${kind}_sha256`] ?? "").slice(0, 16);
      // A copy into an ArrayBuffer-backed view, which is what c.body takes.
      const body = new Uint8Array(image);
      return c.body(body, 200, {
        "Content-Type": row[`${kind}_type`] ?? "application/octet-stream",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
        "Cache-Control": versioned
          ? "public, max-age=31536000, immutable"
          : "no-cache",
      });
    });
  }
  // The Coordinator as an OpenID Provider for the apps it hosts. The
  // authorize step is a browser navigation on this origin, so it reuses the
  // ordinary self-host session — the cookie a browser holds, or the same
  // session token an HTTP client presents as a Bearer — instead of
  // introducing a second sign-in.
  app.route(
    "/v1/selfhost/oidc",
    selfhostOidc(env, {
      getSession: async (headers) => {
        const current = await auth.api.getSession({ headers });
        if (!current?.user?.id) return null;
        return {
          user: { id: current.user.id, email: current.user.email ?? "" },
          session: {
            id: current.session.id,
            createdAt: new Date(current.session.createdAt).getTime(),
          },
        };
      },
    }),
  );
  // The Spaces (organizations) the signed-in viewer belongs to, so the PWA can
  // name the team Apps its Library lists. Membership is read on every request
  // — removing somebody from the organization changes this answer on the next
  // one — and only the viewer's own role is returned, never the roster.
  app.get("/v1/selfhost/spaces", requireAuth(), async (c) => {
    const rows = await c.env.DB.prepare(
      `SELECT o.id AS organization_id,o.name,o.slug,m.role
         FROM member m JOIN organization o ON o.id=m.organizationId
        WHERE m.userId=?
        ORDER BY o.name,o.slug,o.id`,
    )
      .bind(c.get("user")!.id)
      .all<{
        organization_id: string;
        name: string;
        slug: string;
        role: string;
      }>();
    c.header("Cache-Control", "private, no-store");
    return c.json(rows.results);
  });
  // The administrator's management API. Every route requires a signed-in,
  // not suspended, active administrator and the same Origin rule as the other
  // self-host cookie routes; the work itself is the account service the host
  // CLI also calls.
  app.route(
    "/v1/selfhost/admin",
    selfhostAdminApi(env, {
      getSession: async (headers) => {
        const current = await auth.api.getSession({ headers });
        if (!current?.user?.id || !current.session?.id) return null;
        return { userId: current.user.id, sessionId: current.session.id };
      },
      sendInvitation,
    }),
  );
  /** The cookie value a response issued for this environment's session. */
  function sessionCookieValue(cookies: string[]) {
    const name = env.AUTH_COOKIE_PREFIX + ".session_token=";
    const line = cookies.find((cookie) => cookie.startsWith(name));
    if (!line) return null;
    const end = line.indexOf(";");
    return line.slice(name.length, end === -1 ? undefined : end);
  }
  // ── The signed-in person's own API ──────────────────────────────────────
  /** The current session, with a Bearer token re-presented as the cookie. */
  async function currentPersonSession(
    headers: Headers,
  ): Promise<PersonSessionInfo | null> {
    const current = await auth.api.getSession({
      headers: withSessionCookieFromBearer(headers, env),
    });
    if (!current?.user?.id || !current.session?.id) return null;
    const row = await env.DB.prepare(
      "SELECT createdAt,expiresAt FROM session WHERE id=?",
    )
      .bind(current.session.id)
      .first<{ createdAt: number; expiresAt: number }>();
    if (!row) return null;
    return {
      userId: current.user.id,
      sessionId: current.session.id,
      createdAt: Number(row.createdAt),
      expiresAt: Number(row.expiresAt),
    };
  }
  /** One Better Auth password call, its refusals mapped to route answers. */
  async function runPasswordApi(
    run: () => Promise<unknown>,
  ): Promise<PasswordChangeResult> {
    try {
      await run();
      return "ok";
    } catch (error) {
      const code =
        (error as { body?: { code?: unknown } } | null)?.body?.code ??
        (error as { code?: unknown } | null)?.code;
      if (code === "INVALID_PASSWORD") return "invalid_password";
      if (code === "PASSWORD_ALREADY_SET") return "password_already_set";
      console.error(
        "Self-host password change failed: " +
          (typeof code === "string" ? code : "unknown"),
      );
      return "failed";
    }
  }
  const personApiOptions: SelfhostPersonOptions = {
      appsHost,
      getSession: currentPersonSession,
      // Better Auth owns the credential: these are its own set-password and
      // change-password endpoints, called server-side with this request's
      // session (or Bearer token) re-presented as the environment's cookie.
      setPassword: (headers, newPassword) =>
        runPasswordApi(() =>
          auth.api.setPassword({
            body: { newPassword },
            headers: withSessionCookieFromBearer(headers, env),
          }),
        ),
      changePassword: (headers, input) =>
        runPasswordApi(() =>
          auth.api.changePassword({
            body: {
              newPassword: input.newPassword,
              currentPassword: input.currentPassword,
            },
            headers: withSessionCookieFromBearer(headers, env),
          }),
        ),
      // Listing and ending sessions use Better Auth's own adapter, so "active
      // session" is defined by the same code that issues them. Better Auth's
      // list-sessions ROUTE is not exposed on self-host (and would demand a
      // five-minute-fresh session), so the adapter is the entry point here.
      listSessions: async (userId) => {
        const context = await auth.$context;
        const sessions = await context.internalAdapter.listSessions(userId, {
          onlyActiveSessions: true,
        });
        return sessions.map(
          (session): PersonSessionRow => ({
            id: session.id,
            token: session.token,
            createdAt: new Date(session.createdAt).getTime(),
            expiresAt: new Date(session.expiresAt).getTime(),
          }),
        );
      },
      revokeSession: async (token) => {
        const context = await auth.$context;
        await context.internalAdapter.deleteSession(token);
      },
  };
  const personApi = selfhostPersonApi(env, personApiOptions);
  /**
   * The same person API for the management MCP's internal REST app.
   *
   * A tool call carries the OAuth access token, which is not a Better Auth
   * session, so the one REST route a tool proxies here (GET /selfhost/me) has
   * to resolve the account from the delegation. The handlers, the account read
   * and the Library filter are unchanged; only the credential is.
   */
  const mcpPersonApi = selfhostPersonApi(env, {
    ...personApiOptions,
    getSession: async (headers) => {
      const match = /^Bearer (\S+)$/i.exec(
        headers.get("authorization") ?? "",
      );
      if (!match) return null;
      const delegation = await authenticate(env, match[1]);
      if (!delegation) return null;
      const connection = await env.DB.prepare(
        "SELECT created_at,expires_at FROM mcp_oauth_connections WHERE id=? AND user_id=? AND revoked_at IS NULL",
      )
        .bind(delegation.connectionId, delegation.user.id)
        .first<{ created_at: number; expires_at: number }>();
      if (!connection) return null;
      return {
        userId: delegation.user.id,
        sessionId: delegation.connectionId,
        createdAt: connection.created_at * 1000,
        expiresAt: connection.expires_at * 1000,
      };
    },
  });
  app.route("/v1/selfhost/me", personApi);
  // A team's owners and admins manage that team at their own entrance. It uses
  // the same session (cookie or Bearer) as the person's API and the same
  // account service as the administrator's REST; only the authority differs.
  app.route(
    "/v1/selfhost/teams",
    selfhostTeamApi(env, { getSession: currentPersonSession }),
  );
  // The first-party Data Explorer and its DataResource management. The hosted
  // routers are mounted unchanged; the guard in front of them serves exactly
  // the DataResource management paths the Explorer uses (list, document,
  // details, export, rename, delete, description, revoke grant), exactly the
  // Data Explorer paths (roots, folders, contents, search, placement, candidate
  // and default App), and nothing that connects a Resource to an App. The
  // account own session is the credential, cookie or the same session as a
  // Bearer; a suspended account is refused. App hosts and OAuth/MCP client
  // credentials for external apps cannot reach it.
  const dataExplorerGuard = selfhostDataExplorerGuard();
  app.use("/v1/data-resources", dataExplorerGuard);
  app.use("/v1/data-resources/*", dataExplorerGuard);
  app.route("/v1", selfhostDataResourceRoutes());
  app.use("/v1/data-explorer", dataExplorerGuard);
  app.use("/v1/data-explorer/*", dataExplorerGuard);
  app.route("/v1", selfhostDataExplorerRoutes());
  // The hosted management-OAuth authorization server (protected-resource and
  // authorization-server metadata, DCR, PKCE authorize/token/revoke, the
  // consent request API and the connection list/revoke API), on this
  // installation's own origin. External AI clients connect with the same
  // OAuth 2.1 flow as hosted; the consent page it redirects to is this
  // installation's own web on the same origin, and the per-account tables are
  // the existing mcp_oauth_* ones.
  app.route("/", managementOAuthRoutes);
  // The account's own management MCP. The tools are the shared definitions
  // (src/routes/management_mcp_core.ts), limited to the REST routes this
  // installation serves. The credential is the OAuth 2.1 access token from the
  // connection above; the Instance tools act as that delegation, so the
  // account x Instance MCP permission applies exactly as on hosted.
  app.route("/v1/mcp", selfhostMcp(appsHost, mcpPersonApi));
  // The hosted Instance Controller's REST surface, served by the account's own
  // session instead of a management-MCP delegation: list and invoke an App's
  // operations, read an invocation, read and mutate its connected Data Ports
  // and page its saved data. It calls the same services as the hosted
  // controller and the App gateway; the admission rule is the gateway's own.
  app.route("/v1", selfhostInstanceControllers());
  /**
   * Create the ordinary session another method just verified: the same Better
   * Auth session and cookie a password sign-in issues. Returns the issued
   * session id and the cookies, so an HTTP client can exchange the cookie for
   * a Bearer token in one step.
   */
  async function issueSessionRecord(
    c: Context<AppEnv>,
    userId: string,
    record: { method: string; provider?: string; subject?: string },
  ): Promise<{ sessionId: string; cookies: string[] } | Response> {
    if (await isSuspended(env.DB, userId))
      return c.json({ error: "account_suspended" }, 403);
    const handle = crypto.randomUUID() + crypto.randomUUID();
    issuing.set(handle, userId);
    let response: Response;
    try {
      const headers = new Headers({
        origin: env.PUBLIC_API_ORIGIN,
        "x-ato-issue": handle,
        "x-ato-client-ip": c.req.header("x-ato-client-ip") ?? "",
      });
      const agent = c.req.header("user-agent");
      if (agent) headers.set("user-agent", agent);
      response = await auth.handler(
        new Request(env.PUBLIC_API_ORIGIN + "/api/auth/selfhost/issue", {
          method: "POST",
          headers,
        }),
      );
    } finally {
      issuing.delete(handle);
    }
    const issued = response.ok
      ? ((await response.json().catch(() => null)) as { id?: unknown } | null)
      : null;
    if (typeof issued?.id !== "string")
      return c.json({ error: "sign_in_failed" }, 500);
    await env.DB.prepare(
      "INSERT INTO selfhost_session_methods (session_id,method,provider,subject,checked_at) VALUES (?,?,?,?,?)",
    )
      .bind(
        issued.id,
        record.method,
        record.provider ?? null,
        record.subject ?? null,
        Date.now(),
      )
      .run();
    return { sessionId: issued.id, cookies: setCookieList(response.headers) };
  }
  /** The same call, answered as the sign-in routes always have. */
  async function issueSession(
    c: Context<AppEnv>,
    userId: string,
    record: { method: string; provider?: string; subject?: string },
  ) {
    const issued = await issueSessionRecord(c, userId, record);
    if (issued instanceof Response) return issued;
    const headers = new Headers({ "content-type": "application/json" });
    for (const cookie of issued.cookies) headers.append("set-cookie", cookie);
    return new Response(JSON.stringify({ success: true }), { headers });
  }
  // Exchanging the administrator's one-time setup code for a session. Often
  // the client is not a browser (a Harness, or any plain HTTP client), so a
  // request that carries no Origin, Cookie or Sec-Fetch-Site is allowed: the
  // code is itself the credential, and the app-wide middleware still refuses a
  // cross-site browser request before it reaches this route.
  app.post("/v1/selfhost/auth/setup", async (c) => {
    const body: unknown = await c.req.json().catch(() => null);
    const fields =
      body && typeof body === "object" && !Array.isArray(body)
        ? (body as Record<string, unknown>)
        : {};
    let label: string | null = null;
    if (fields.session_label !== undefined) {
      try {
        label = normalizeSessionLabel(fields.session_label);
      } catch (error) {
        if (error instanceof AccountsError)
          return c.json({ error: error.code }, 400);
        throw error;
      }
    }
    let spent: { userId: string; email: string };
    try {
      spent = await spendSetupCode(env.DB, fields.code);
    } catch (error) {
      // A used, expired and unknown code answer alike.
      if (error instanceof AccountsError && error.code === "invalid_setup_code")
        return c.json({ error: "invalid_setup_code" }, 400);
      throw error;
    }
    // A person suspended after the code was issued gets no session; the answer
    // is the same as for a code that never existed.
    if (await isSuspended(env.DB, spent.userId))
      return c.json({ error: "invalid_setup_code" }, 400);
    const issued = await issueSessionRecord(c, spent.userId, {
      method: "setup_code",
    });
    if (issued instanceof Response) return issued;
    if (label !== null) await setSessionLabel(env.DB, issued.sessionId, label);
    const session = await env.DB.prepare(
      "SELECT expiresAt FROM session WHERE id=?",
    )
      .bind(issued.sessionId)
      .first<{ expiresAt: number }>();
    // The token is exactly the session credential a browser would hold (the
    // signed cookie value), shown once here so an HTTP client can present it
    // as `Authorization: Bearer`. It never reaches the event log.
    const token = sessionCookieValue(issued.cookies);
    if (!session || !token) return c.json({ error: "sign_in_failed" }, 500);
    await recordEvent(env.DB, {
      actorUserId: spent.userId,
      actorSessionId: issued.sessionId,
      action: "user.setup_code_use",
      targetKind: "user",
      targetId: spent.userId,
      detail: { email: spent.email },
    });
    const headers = new Headers({ "content-type": "application/json" });
    for (const cookie of issued.cookies) headers.append("set-cookie", cookie);
    return new Response(
      JSON.stringify({
        token,
        expires_at: new Date(Number(session.expiresAt)).toISOString(),
        account: { id: spent.userId, email: spent.email },
      }),
      { headers },
    );
  });
  /** A session is only issued to a request the browser made from this site. */
  const fromThisSite = (c: Context<AppEnv>) =>
    isSameOriginRequest(c.req.url, c.req.raw.headers);
  if (access.methods.includes("local_pairing")) {
    app.post("/v1/selfhost/auth/pairing", async (c) => {
      if (!fromThisSite(c)) return c.json({ error: "origin_rejected" }, 403);
      const refused = await limited(c, "pairing", PAIRING_LIMITS);
      if (refused) return refused;
      const now = Date.now();
      const [limit, window] = PAIRING_ATTEMPTS;
      const attempts = await checkRateLimit(
        c.env.DB,
        "selfhost_pairing:all",
        limit,
        window,
        now,
      );
      if (!attempts.allowed) return c.json({ error: "rate_limited" }, 429);
      const body: unknown = await c.req.json().catch(() => null);
      const code = (body as { code?: unknown } | null)?.code;
      // Spent in the same statement that finds it: a code works once.
      const userId =
        typeof code === "string" && /^[A-Za-z0-9_-]{43}$/.test(code)
          ? await env.DB.prepare(
              "DELETE FROM selfhost_pairing_codes WHERE code_hash=? AND expires_at>? RETURNING user_id",
            )
              .bind(await sha256Hex(code), now)
              .first<string>("user_id")
          : null;
      await env.DB.prepare(
        "DELETE FROM selfhost_pairing_codes WHERE expires_at<=?",
      )
        .bind(now)
        .run();
      // A wrong, expired and spent code answer alike.
      if (!userId) return c.json({ error: "invalid_code" }, 401);
      return issueSession(c, userId, { method: "local_pairing" });
    });
  }
  if (access.methods.includes("no_auth")) {
    // Startup established that the API listens on this machine only. The
    // session is still issued to a request, so the cookie, the Host and
    // Origin checks and the application tickets work as with any method.
    app.post("/v1/selfhost/auth/no-auth", async (c) => {
      if (!fromThisSite(c)) return c.json({ error: "origin_rejected" }, 403);
      const refused = await limited(c, "no_auth", NO_AUTH_LIMITS);
      if (refused) return refused;
      const users =
        c.req.header("x-ato-local-peer") === "1"
          ? (
              await env.DB.prepare("SELECT id FROM user LIMIT 2").all<{
                id: string;
              }>()
            ).results
          : [];
      // More than one user means this is no longer a single-owner machine.
      if (users.length !== 1)
        return c.json({ error: "not_authenticated" }, 401);
      return issueSession(c, users[0].id, { method: "no_auth" });
    });
  }
  if (trustedProxy) {
    const cookieName = env.AUTH_COOKIE_PREFIX + ".session_token=";
    // Only a request that arrived from the trusted proxy carries an identity.
    const networkIdentity = async (c: Context<AppEnv>) =>
      c.req.header("x-ato-trusted-peer") === "1"
        ? trustedProxy.verify(c.req.raw.headers)
        : null;
    const linkedUser = async (subject: string | null) =>
      subject === null
        ? null
        : await env.DB.prepare(
            "SELECT user_id FROM selfhost_identity_links WHERE provider=? AND subject=?",
          )
            .bind(trustedProxy.provider, subject)
            .first<string>("user_id");
    // A session opened through the proxy lives only while the network still
    // vouches for the same linked identity. Confirm it on a bounded interval;
    // a session that cannot be confirmed ends before this request is served.
    app.use("*", async (c, next) => {
      const cookie = (c.req.header("cookie") ?? "")
        .split(";")
        .map((item) => item.trim())
        .find((item) => item.startsWith(cookieName));
      let token = "";
      try {
        token = decodeURIComponent(
          cookie?.slice(cookieName.length) ?? "",
        ).split(".")[0];
      } catch {}
      if (token) {
        const opened = await env.DB.prepare(
          `SELECT s.id, s.userId, m.provider, m.subject, m.checked_at FROM session s
            JOIN selfhost_session_methods m ON m.session_id=s.id
            WHERE s.token=? AND m.method='trusted_proxy'`,
        )
          .bind(token)
          .first<{
            id: string;
            userId: string;
            provider: string;
            subject: string;
            checked_at: number;
          }>();
        if (opened && Date.now() - opened.checked_at >= IDENTITY_RECHECK) {
          const subject = await networkIdentity(c);
          const confirmed =
            subject !== null &&
            subject === opened.subject &&
            trustedProxy.provider === opened.provider &&
            (await linkedUser(subject)) === opened.userId;
          await (
            confirmed
              ? env.DB.prepare(
                  "UPDATE selfhost_session_methods SET checked_at=? WHERE session_id=?",
                ).bind(Date.now(), opened.id)
              : env.DB.prepare("DELETE FROM session WHERE id=?").bind(opened.id)
          ).run();
        }
      }
      await next();
    });
    app.post("/v1/selfhost/auth/trusted-proxy", async (c) => {
      if (!fromThisSite(c)) return c.json({ error: "origin_rejected" }, 403);
      const refused = await limited(c, "trusted_proxy", TRUSTED_PROXY_LIMITS);
      if (refused) return refused;
      const subject = await networkIdentity(c);
      const userId = await linkedUser(subject);
      // No identity, an unverifiable one and an unlinked one answer alike.
      if (subject === null || !userId)
        return c.json({ error: "not_authenticated" }, 401);
      return issueSession(c, userId, {
        method: "trusted_proxy",
        provider: trustedProxy.provider,
        subject,
      });
    });
  }
  if (password)
    app.post("/api/auth/sign-in/email", async (c) => {
      const raw: unknown = await c.req.json().catch(() => null);
      const fields =
        raw && typeof raw === "object" && !Array.isArray(raw)
          ? (raw as Record<string, unknown>)
          : {};
      const address =
        typeof fields.email === "string"
          ? fields.email.trim().toLowerCase()
          : "";
      if (address) {
        const account = await env.DB.prepare(
          "SELECT id FROM user WHERE lower(email)=?",
        )
          .bind(address)
          .first<{ id: string }>();
        if (account && (await isSuspended(env.DB, account.id)))
          return c.json({ error: "account_suspended" }, 403);
      }
      // A session name may accompany the sign-in, so the person can find that
      // session again ("Hermes (host-b)"). It is read here, before Better Auth
      // validates the body, and removed from the fields it receives — an
      // unknown body field would otherwise be its business, not ours.
      let label: string | null = null;
      if (fields.session_label !== undefined) {
        try {
          label = normalizeSessionLabel(fields.session_label);
        } catch (error) {
          if (error instanceof AccountsError)
            return c.json({ error: error.code }, 400);
          throw error;
        }
        delete fields.session_label;
      }
      const headers = new Headers(c.req.raw.headers);
      headers.delete("content-length");
      headers.set("content-type", "application/json");
      const response = await auth.handler(
        new Request(c.req.url, {
          method: "POST",
          headers,
          body: JSON.stringify(fields),
        }),
      );
      if (label === null || !response.ok) return response;
      // Better Auth answers a successful sign-in with the session's token;
      // the label belongs to that session and nothing else changes.
      const signedIn = (await response
        .clone()
        .json()
        .catch(() => null)) as { token?: unknown } | null;
      if (typeof signedIn?.token === "string") {
        const session = await env.DB.prepare(
          "SELECT id FROM session WHERE token=?",
        )
          .bind(signedIn.token)
          .first<{ id: string }>();
        if (session)
          await setSessionLabel(env.DB, session.id, label).catch(() =>
            console.error("Self-host session label failed"),
          );
      }
      return response;
    });
  if (sendSignInCode) {
    // The owner decided on 2026-11-21 that an address with no account must be
    // told so: a person who typed one otherwise waits for mail that never
    // comes. The per-address and per-peer limits above run first, so this
    // answer is not a free enumeration oracle, and every other answer below
    // still does not vary with the address.
    app.post("/api/auth/email-otp/send-verification-otp", async (c) => {
      const { fields, email } = await emailField(c);
      if (fields.type !== "sign-in" || !email || email.length > 254)
        return c.json({ error: "invalid_request" }, 400);
      const refused = await limited(c, "code_send", CODE_SEND_LIMITS, email);
      if (refused) return refused;
      // Looked up case-insensitively, like the rest of the self-hosted server.
      // No account means no Better Auth call: no verification row, no mail.
      const account = await env.DB.prepare(
        "SELECT id FROM user WHERE lower(email)=?",
      )
        .bind(email)
        .first<{ id: string }>();
      if (!account) return c.json({ error: "unknown_email" }, 404);
      if (await isSuspended(env.DB, account.id))
        return c.json({ error: "account_suspended" }, 403);
      const response = await auth.handler(
        withBody(c, { email, type: "sign-in" }),
      );
      if (response.ok) return c.json({ success: true });
      return response.status === 429
        ? c.json({ error: "rate_limited" }, 429)
        : c.json({ error: "invalid_request" }, 400);
    });
    app.post("/api/auth/sign-in/email-otp", async (c) => {
      const { fields, email } = await emailField(c);
      const otp = typeof fields.otp === "string" ? fields.otp.trim() : "";
      if (!email || email.length > 254 || !/^\d{6}$/.test(otp))
        return c.json({ error: "invalid_code" }, 401);
      const refused = await limited(c, "code_check", CODE_CHECK_LIMITS, email);
      if (refused) return refused;
      const account = await env.DB.prepare(
        "SELECT id FROM user WHERE lower(email)=?",
      )
        .bind(email)
        .first<{ id: string }>();
      if (account && (await isSuspended(env.DB, account.id)))
        return c.json({ error: "account_suspended" }, 403);
      const response = await auth.handler(withBody(c, { email, otp }));
      if (response.ok) return response;
      // A wrong, expired, spent or locked code and an unknown address all
      // answer alike.
      return response.status === 429
        ? c.json({ error: "rate_limited" }, 429)
        : c.json({ error: "invalid_code" }, 401);
    });
  }
  if (passkeys) {
    /** Refuses unless the caller signed in within the last few minutes. */
    const reauthenticated = async (c: Context<AppEnv>) => {
      const current = await auth.api.getSession({ headers: c.req.raw.headers });
      if (!current) return c.json({ error: "unauthorized" }, 401);
      const age = Date.now() - new Date(current.session.createdAt).getTime();
      return age < FRESH_SECONDS * 1000
        ? null
        : c.json({ error: "reauthentication_required" }, 403);
    };
    app.get("/api/auth/passkey/generate-authenticate-options", (c) =>
      auth.handler(c.req.raw),
    );
    app.post("/api/auth/passkey/verify-authentication", async (c) => {
      const refused = await limited(c, "passkey_check", PASSKEY_LIMITS);
      if (refused) return refused;
      const response = await auth.handler(c.req.raw);
      if (response.ok) return response;
      // An unknown or removed credential, a wrong origin and a bad signature
      // all answer alike.
      return response.status === 429
        ? c.json({ error: "rate_limited" }, 429)
        : c.json({ error: "invalid_passkey" }, 401);
    });
    app.get("/api/auth/passkey/list-user-passkeys", (c) =>
      auth.handler(c.req.raw),
    );
    app.get("/api/auth/passkey/generate-register-options", async (c) => {
      return (await reauthenticated(c)) ?? auth.handler(c.req.raw);
    });
    app.post("/api/auth/passkey/verify-registration", async (c) => {
      const refused = await reauthenticated(c);
      if (refused) return refused;
      const response = await auth.handler(c.req.raw);
      return response.ok
        ? response
        : c.json({ error: "passkey_registration_failed" }, 400);
    });
    app.post("/api/auth/passkey/delete-passkey", async (c) => {
      const refused = await reauthenticated(c);
      if (refused) return refused;
      const response = await auth.handler(c.req.raw);
      return response.ok
        ? response
        : c.json({ error: "passkey_not_found" }, 404);
    });
  }
  // The PWA's signed-in identity. The existing fields are unchanged; the
  // person's administrative standing and title are added to `user`.
  app.get("/api/auth/get-session", async (c) => {
    const response = await auth.handler(c.req.raw);
    if (!response.ok) return response;
    const body: unknown = await response.json().catch(() => null);
    const user =
      body && typeof body === "object" && "user" in body
        ? (body as { user?: { id?: unknown } }).user
        : undefined;
    if (!user || typeof user.id !== "string")
      return new Response(JSON.stringify(body), {
        status: response.status,
        headers: response.headers,
      });
    const account = await readAccount(c.env.DB, user.id).catch(() => null);
    if (!account)
      return new Response(JSON.stringify(body), {
        status: response.status,
        headers: response.headers,
      });
    const headers = new Headers(response.headers);
    headers.set("content-type", "application/json");
    return new Response(
      JSON.stringify({
        ...(body as Record<string, unknown>),
        user: {
          ...(body as { user: Record<string, unknown> }).user,
          is_admin: account.is_admin,
          title: account.title,
        },
      }),
      { status: response.status, headers },
    );
  });
  app.post("/api/auth/sign-out", (c) => auth.handler(c.req.raw));
  /**
   * In-place application update: the owner asks for a new bundle; the
   * Coordinator's sweep advances the recorded update. Refusals are preflight
   * decisions written by the same service the host CLI calls.
   */
  const APP_UPDATE_STATUS: Record<AppUpdateError, 400 | 404 | 409 | 422> = {
    instance_not_found: 404,
    target_bundle_not_found: 404,
    target_bundle_not_ready: 409,
    portable_import_not_found: 409,
    target_derivation_not_declared: 422,
    portable_derivation_not_hostable: 422,
    owned_runner_placement_required: 422,
    state_shape_incompatible: 409,
    state_volume_not_found: 409,
    state_volume_missing: 409,
    state_volume_runner_mismatch: 409,
    state_volume_operation_in_progress: 409,
    state_migration_in_progress: 409,
    restore_reapproval_required: 409,
    app_update_in_progress: 409,
    network_egress_binding_not_declared: 409,
    network_fixed_tcp_port_not_declared: 409,
    portable_binding_required: 409,
    portable_binding_not_declared: 422,
    tcp_egress_binding_is_operator_managed: 422,
    oidc_issuer_binding_is_runner_managed: 422,
    portable_binding_config_invalid: 409,
    checkpoint_failed: 409,
    checkpoint_not_current: 409,
    candidate_prepare_failed: 409,
    candidate_launch_failed: 409,
    stateful_service_stop_not_allowed: 409,
    replacement_build_failed: 409,
    service_replacement_unavailable: 409,
    service_replacement_failed: 409,
    service_replacement_timeout: 409,
    verification_failed: 409,
    verification_timeout: 409,
    switch_failed: 409,
    switched_inconsistent: 409,
    rollback_failed: 409,
    data_port_removed: 422,
    data_port_protocol_changed: 422,
    data_port_declaration_changed: 422,
    data_resources_disabled: 409,
    static_route_required: 422,
    data_contract_invalid: 422,
  };
  const ownedInstance = async (c: Context<AppEnv>, instanceId: string) =>
    c.env.DB.prepare(
      "SELECT id FROM compute_instances WHERE id=?1 AND owner_user_id=?2 AND status='active'",
    )
      .bind(instanceId, c.get("user")?.id ?? "")
      .first<{ id: string }>();
  app.get(
    "/v1/compute-instances/:id/update",
    requireAuth("apps:write"),
    async (c) => {
      const instanceId = c.req.param("id");
      if (!(await ownedInstance(c, instanceId)))
        return c.json({ error: "instance_not_found" }, 404);
      const db = createDb(c.env.DB);
      return c.json({ update: await readAppUpdate(db, instanceId) });
    },
  );
  app.post(
    "/v1/compute-instances/:id/update",
    requireAuth("apps:write"),
    bodyLimit({ maxSize: 64 * 1024 }),
    async (c) => {
      const instanceId = c.req.param("id");
      if (!(await ownedInstance(c, instanceId)))
        return c.json({ error: "instance_not_found" }, 404);
      const body: unknown = await c.req.json().catch(() => null);
      const fields =
        body && typeof body === "object" && !Array.isArray(body)
          ? (body as Record<string, unknown>)
          : {};
      const bundleId = fields.bundle_id;
      if (typeof bundleId !== "string" || bundleId.length === 0)
        return c.json({ error: "invalid_request" }, 400);
      if (
        fields.derivation_ref !== undefined &&
        typeof fields.derivation_ref !== "string"
      )
        return c.json({ error: "invalid_request" }, 400);
      const supplied = fields.bindings ?? {};
      if (
        !supplied ||
        typeof supplied !== "object" ||
        Array.isArray(supplied) ||
        Object.values(supplied).some((value) => typeof value !== "string")
      )
        return c.json({ error: "invalid_request" }, 400);
      if (
        fields.allow_stateful_stop !== undefined &&
        typeof fields.allow_stateful_stop !== "boolean"
      )
        return c.json({ error: "invalid_request" }, 400);
      const db = createDb(c.env.DB);
      const result = await requestAppUpdate(db, c.env, {
        instanceId,
        ownerUserId: c.get("user")!.id,
        requestedBy: c.get("user")!.id,
        bundleId,
        derivationRef:
          typeof fields.derivation_ref === "string"
            ? fields.derivation_ref
            : undefined,
        bindings: supplied as Record<string, string>,
        allowStatefulStop: fields.allow_stateful_stop === true,
      });
      if (!result.ok)
        return c.json(
          { error: result.code, ...(result.detail ? { detail: result.detail } : {}) },
          APP_UPDATE_STATUS[result.code] ?? 409,
        );
      await advanceAppUpdate(db, c.env, result.value.id).catch(() =>
        undefined,
      );
      return c.json(
        { update: await readAppUpdate(db, instanceId) },
        202,
      );
    },
  );
  // The person's own account profile and picture. These are the hosted
  // routers, validation and serving response unchanged (src/index.ts mounts
  // the same pair); the only self-hosted difference is the storage binding
  // above. Mounting them here also makes the Better Auth `user.image` the
  // account routes write visible to the session and to every listing that
  // shows the person.
  app.route("/v1/account", accountProfileRoutes);
  // The account-level MCP app permissions: the same handlers the hosted Worker
  // serves, session-only, so the Settings screen and the connect-time consent
  // edit the one shared permission set an AI connection is checked against. A
  // write must be a same-origin browser request: this installation's web is the
  // API's own origin, so there is no second trusted app origin to allow.
  app.use("/v1/account/mcp-permissions", requireSameOriginForAppMutations());
  app.use("/v1/account/mcp-permissions/*", requireSameOriginForAppMutations());
  app.route("/v1/account", accountMcpPermissionRoutes);
  app.route("/v1/account-images", accountImageRoutes);
  mountCoreRoutes(app, appsHost);
  // The Library lists `icon_image_path`; this is the same owner-authorized
  // route that serves it, so a self-hosted Library's uploaded picture loads.
  // The hosted Worker mounts it through computeInstanceRoutes instead.
  app.route("/v1", ownedAppIconRoutes);
  // A viewer who is not the owner is given the Instance's `owner-icon` path
  // instead. Hosted serves it with its role rule; a self-hosted installation
  // shares Apps with organizations, so the path is mounted here under the same
  // admission rule as the App gateway (selfhost/instance-icon.ts).
  app.route("/v1", selfhostInstanceIconRoutes());
  return app;
}

export async function reconcileInstances(env: Bindings) {
  const db = createDb(env.DB);
  // First, so the operation and the Instance it unblocks advance in this pass.
  await reclaimUnreportedClaims(db).catch(() =>
    console.error("Coordinator claim reclaim failed"),
  );
  await advanceActiveVolumeOperations(db);
  // Update steps may start a volume operation; the next sweep advances it.
  await advanceAppUpdates(db, env);
  await reconcileAlwaysOnInstances(db, env, DETACHED_RUN_ANALYTICS);
}

export function validatorApp() {
  return createValidatorApp();
}
