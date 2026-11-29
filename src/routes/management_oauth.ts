import { OperationError } from "../services/instance_operations/declaration";
import { Hono } from "hono";
import { z } from "zod";
import type { AppEnv, Bindings } from "../bindings";
import { requireAuth } from "../middleware/auth";
import {
  requireSameOriginForAppMutations,
  trustedAppOrigins,
} from "../middleware/same_origin";
import {
  readBounded,
  SourceServiceError,
} from "../services/compute_sources/service";
import {
  SCOPES,
  DEFAULT_SCOPES,
  clientAllowsScopes,
  OAuthError,
  issuer,
  resource,
  scopes,
  validRedirect,
  hash,
  random,
  now,
  csrf,
  rateLimit,
} from "../services/management_oauth/core";
import {
  client,
  authorizationRequest,
  authorizationScopeDetails,
  decide,
  exchange,
} from "../services/management_oauth/grants";

export const managementOAuthRoutes = new Hono<AppEnv>();
const r = managementOAuthRoutes;
r.use("*", async (c, next) => {
  if (
    !c.req.path.startsWith("/oauth/") &&
    !c.req.path.startsWith("/.well-known/oauth-") &&
    !c.req.path.startsWith("/v1/oauth/") &&
    !c.req.path.startsWith("/v1/connections/mcp")
  )
    return next();
  c.header("Cache-Control", "no-store");
  c.header("Pragma", "no-cache");
  c.header("Referrer-Policy", "no-referrer");
  if (
    c.req.path.startsWith("/oauth/") ||
    c.req.path.startsWith("/.well-known/")
  ) {
    if (c.req.method === "OPTIONS") return c.body(null, 204);
  }
  await next();
});
r.onError((err, c) => {
  if (err instanceof OperationError)
    return c.json({ error: err.code }, err.status);
  if (err instanceof OAuthError) return c.json({ error: err.code }, err.status);
  if (err instanceof SourceServiceError)
    return c.json({ error: "invalid_request" }, err.status);
  if (err instanceof SyntaxError || err instanceof z.ZodError)
    return c.json({ error: "invalid_request" }, 400);
  throw err;
});
async function json(request: Request): Promise<unknown> {
  if (!request.headers.get("content-type")?.startsWith("application/json"))
    throw new OAuthError("invalid_request");
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      await readBounded(request.body, 16 * 1024),
    ),
  );
}
function unique(p: URLSearchParams): URLSearchParams {
  if ([...p.keys()].some((k) => p.getAll(k).length !== 1))
    throw new OAuthError("invalid_request");
  return p;
}
async function form(request: Request) {
  if (
    !request.headers
      .get("content-type")
      ?.startsWith("application/x-www-form-urlencoded")
  )
    throw new OAuthError("invalid_request");
  return unique(
    new URLSearchParams(
      new TextDecoder().decode(await readBounded(request.body, 16 * 1024)),
    ),
  );
}
/**
 * The name an external AI shows for this MCP server. The hosted deployments
 * keep the product name their clients already show; a self-hosted installation
 * names itself, by the origin that serves this metadata, so its consent screen
 * never claims to belong to ato.run.
 */
function protectedResourceName(env: Bindings): string {
  if (env.APP_ENV !== "selfhost") return "ato.run app management";
  return `Ato app management (${new URL(issuer(env)).host})`;
}
for (const path of [
  "/.well-known/oauth-protected-resource",
  "/.well-known/oauth-protected-resource/v1/mcp",
])
  r.get(path, (c) =>
    c.json({
      resource: resource(c.env),
      authorization_servers: [issuer(c.env)],
      scopes_supported: SCOPES,
      bearer_methods_supported: ["header"],
      resource_name: protectedResourceName(c.env),
    }),
  );
r.get("/.well-known/oauth-authorization-server", (c) => {
  const base = issuer(c.env);
  return c.json({
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    registration_endpoint: `${base}/oauth/register`,
    revocation_endpoint: `${base}/oauth/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: SCOPES,
    token_endpoint_auth_methods_supported: [
      "none",
      "client_secret_post",
      "client_secret_basic",
    ],
    revocation_endpoint_auth_methods_supported: [
      "none",
      "client_secret_post",
      "client_secret_basic",
    ],
    authorization_response_iss_parameter_supported: true,
  });
});
r.post("/oauth/register", async (c) => {
  await rateLimit(
    c.env,
    `register:${c.req.header("cf-connecting-ip") ?? "unknown"}`,
    10,
  );
  const input = z
    .object({
      client_name: z.string().trim().min(1).max(100).optional(),
      redirect_uris: z.array(z.string().refine(validRedirect)).min(1).max(10),
      token_endpoint_auth_method: z
        .enum(["none", "client_secret_post", "client_secret_basic"])
        .default("none"),
      grant_types: z
        .array(z.enum(["authorization_code", "refresh_token"]))
        .optional(),
      response_types: z.array(z.literal("code")).optional(),
      scope: z.string().max(200).optional(),
    })
    .passthrough()
    .parse(await json(c.req.raw));
  const id = random("mcp_client_"),
    secret = input.token_endpoint_auth_method === "none" ? undefined : random(),
    allowed = scopes(input.scope ?? SCOPES.join(" ")).join(" "),
    t = now();
  await c.env.DB.prepare(
    "INSERT INTO mcp_oauth_clients(id,name,redirect_uris,auth_method,secret_hash,scopes,created_at) VALUES (?,?,?,?,?,?,?)",
  )
    .bind(
      id,
      input.client_name ?? "External app",
      JSON.stringify(input.redirect_uris),
      input.token_endpoint_auth_method,
      secret ? await hash(secret) : null,
      allowed,
      t,
    )
    .run();
  return c.json(
    {
      client_id: id,
      client_id_issued_at: t,
      ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      client_name: input.client_name ?? "External app",
      redirect_uris: input.redirect_uris,
      token_endpoint_auth_method: input.token_endpoint_auth_method,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      scope: allowed,
    },
    201,
  );
});
r.get("/oauth/authorize", async (c) => {
  await rateLimit(
    c.env,
    `authorize:${c.req.header("cf-connecting-ip") ?? "unknown"}`,
    30,
  );
  const p = unique(new URL(c.req.url).searchParams),
    cl = await client(c.env, p.get("client_id") ?? "");
  const redirect = p.get("redirect_uri") ?? "";
  if (!(JSON.parse(cl.redirect_uris) as string[]).includes(redirect))
    throw new OAuthError("invalid_redirect_uri");
  if (
    p.get("response_type") !== "code" ||
    p.get("code_challenge_method") !== "S256" ||
    !/^[A-Za-z0-9_-]{43}$/.test(p.get("code_challenge") ?? "") ||
    (p.get("state")?.length ?? 0) > 2048
  )
    throw new OAuthError("invalid_request");
  if (p.get("resource") !== resource(c.env))
    throw new OAuthError("invalid_target");
  const requested = scopes(p.get("scope") ?? DEFAULT_SCOPES);
  if (!clientAllowsScopes(cl.scopes, requested))
    throw new OAuthError("invalid_scope");
  const appOrigin = trustedAppOrigins(c.env)[0];
  if (!appOrigin) throw new Error("OAuth consent app origin is not configured");
  const id = random("mcp_req_");
  await c.env.DB.prepare(
    "INSERT INTO mcp_oauth_requests(id,client_id,redirect_uri,resource,scopes,challenge,state,expires_at) VALUES (?,?,?,?,?,?,?,?)",
  )
    .bind(
      id,
      cl.id,
      redirect,
      resource(c.env),
      requested.join(" "),
      p.get("code_challenge"),
      p.get("state"),
      now() + 600,
    )
    .run();
  return c.redirect(
    `${appOrigin}/oauth/authorize?request_id=${encodeURIComponent(id)}`,
  );
});
async function authenticatedClient(
  env: AppEnv["Bindings"],
  request: Request,
  p: URLSearchParams,
) {
  let id = p.get("client_id") ?? "",
    secret = p.get("client_secret"),
    method = secret === null ? "none" : "client_secret_post";
  const auth = request.headers.get("authorization");
  if (auth) {
    if (!auth.startsWith("Basic ") || secret !== null)
      throw new OAuthError("invalid_client", 401);
    try {
      const decoded = atob(auth.slice(6)),
        split = decoded.indexOf(":");
      if (split < 0) throw new Error();
      const basicId = decodeURIComponent(
        decoded.slice(0, split).replaceAll("+", " "),
      );
      if (id && id !== basicId) throw new Error();
      id = basicId;
      secret = decodeURIComponent(
        decoded.slice(split + 1).replaceAll("+", " "),
      );
      method = "client_secret_basic";
    } catch {
      throw new OAuthError("invalid_client", 401);
    }
  }
  const cl = await client(env, id);
  if (
    cl.auth_method !== method ||
    (method !== "none" && (!secret || (await hash(secret)) !== cl.secret_hash))
  )
    throw new OAuthError("invalid_client", 401);
  return cl;
}
r.post("/oauth/token", async (c) => {
  await rateLimit(
    c.env,
    `token:${c.req.header("cf-connecting-ip") ?? "unknown"}`,
    60,
  );
  const p = await form(c.req.raw),
    cl = await authenticatedClient(c.env, c.req.raw, p);
  return c.json(await exchange(c.env, cl, p));
});
r.post("/oauth/revoke", async (c) => {
  await rateLimit(
    c.env,
    `revoke:${c.req.header("cf-connecting-ip") ?? "unknown"}`,
    60,
  );
  const p = await form(c.req.raw),
    cl = await authenticatedClient(c.env, c.req.raw, p);
  await c.env.DB.prepare(
    `UPDATE mcp_oauth_connections SET revoked_at=COALESCE(revoked_at,?) WHERE client_id=? AND id IN
    (SELECT connection_id FROM mcp_oauth_tokens WHERE hash=?)`,
  )
    .bind(now(), cl.id, await hash(p.get("token") ?? ""))
    .run();
  return c.body(null, 200);
});
r.use(
  "/v1/oauth/*",
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
r.get("/v1/oauth/requests/:id", async (c) => {
  const request = await authorizationRequest(c.env, c.req.param("id"));
  const requested = scopes(request.scopes);
  return c.json({
    account_email: c.get("user")!.email,
    client_name: request.name,
    redirect_origin: new URL(request.redirect_uri).origin,
    scopes: requested,
    scope_details: await authorizationScopeDetails(
      c.env,
      request,
      c.get("user")!.id,
    ),
    expires_at: request.expires_at,
    csrf_token: await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      request.id,
    ),
  });
});
r.post("/v1/oauth/requests/:id", async (c) => {
  const request = await authorizationRequest(c.env, c.req.param("id"));
  const input = z
    .object({
      approve: z.boolean(),
      permission_edits: z
        .array(
          z
            .object({
              instance_id: z.string().min(1).max(256),
              access_level: z.enum(["no", "read", "write", "full"]),
              expected_version: z.number().int().nonnegative(),
              expected_catalog_ref: z.string().max(256).nullable(),
            })
            .strict(),
        )
        .max(100)
        .default([]),
      scopes: z.array(z.string().min(1).max(256)).max(32),
      csrf_token: z.string().max(100),
    })
    .strict()
    .parse(await json(c.req.raw));
  if (
    input.csrf_token !==
    (await csrf(c.env, c.get("user")!.id, c.get("session")!.id, request.id))
  )
    throw new OAuthError("invalid_csrf_token", 403);
  return c.json({
    redirect_url: await decide(
      c.env,
      request,
      c.get("user")!.id,
      input.scopes,
      input.approve,
      input.permission_edits,
    ),
  });
});
r.use(
  "/v1/connections/mcp/*",
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
r.get("/v1/connections/mcp", async (c) => {
  const cursor = c.req.query("cursor");
  if (cursor && !/^\d+:mcp_conn_[A-Za-z0-9_-]{43}$/.test(cursor))
    throw new OAuthError("invalid_request");
  const [time, id] = cursor
    ? cursor.split(":")
    : [String(Number.MAX_SAFE_INTEGER), ""];
  const result = await c.env.DB.prepare(
    `SELECT c.id,cl.name AS client_name,c.scopes,c.created_at,c.expires_at,c.revoked_at FROM mcp_oauth_connections c
    JOIN mcp_oauth_clients cl ON cl.id=c.client_id WHERE c.user_id=? AND c.expires_at>?
    AND (c.created_at<? OR (c.created_at=? AND c.id<?)) ORDER BY c.created_at DESC,c.id DESC LIMIT 51`,
  )
    .bind(c.get("user")!.id, now(), Number(time), Number(time), id)
    .all();
  const page = result.results.slice(0, 50),
    last = page.at(-1);
  return c.json({
    connections: page.map((row) => ({
      ...row,
      scopes: scopes(String(row.scopes)),
    })),
    next_cursor:
      result.results.length > 50 && last
        ? `${last.created_at}:${last.id}`
        : null,
  });
});
r.delete("/v1/connections/mcp/:id", async (c) => {
  const result = await c.env.DB.prepare(
    "UPDATE mcp_oauth_connections SET revoked_at=COALESCE(revoked_at,?) WHERE id=? AND user_id=?",
  )
    .bind(now(), c.req.param("id"), c.get("user")!.id)
    .run();
  if (!result.meta.changes) throw new OAuthError("connection_not_found", 404);
  return c.json({ status: "revoked" });
});
