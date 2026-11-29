import type { Bindings, AuthUser } from "../../bindings";
import { createDb } from "../../db";
import { platformPorts } from "../../core/platform_ports";

export const SCOPES = [
  "apps:read",
  "apps:write",
  "apps:delete",
  /** Publish or unpublish a Discover listing. Opt-in; never a default scope. */
  "apps:publish",
  "instance_access:request",
  "instance_data:read",
  "instance_operations:execute",
] as const;
export type StaticScope = (typeof SCOPES)[number];
export type Scope = StaticScope;
export const DEFAULT_SCOPES =
  "apps:read apps:write instance_access:request instance_data:read instance_operations:execute";
export const ACCESS_PREFIX = "ato_mcp_at_";
const LEGACY_INSTANCE_DATA_SCOPE =
  /^instance:cinst_[A-Za-z0-9_-]{1,128}:saved_data:read$/u;
const COMPATIBLE_INSTANCE_API_SCOPES = new Set<Scope>([
  "instance_access:request",
  "instance_data:read",
  "instance_operations:execute",
]);
export const now = () => Math.floor(Date.now() / 1000);
export function random(prefix = ""): string {
  return (
    prefix +
    btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", "")
  );
}
export async function hash(value: string): Promise<string> {
  return btoa(
    String.fromCharCode(
      ...new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)),
      ),
    ),
  )
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}
export class OAuthError extends Error {
  constructor(
    public code: string,
    public status: 400 | 401 | 403 | 404 | 409 | 413 | 429 = 400,
  ) {
    super(code);
  }
}
export function issuer(env: Bindings): string {
  const u = new URL(env.PUBLIC_API_ORIGIN);
  if (
    (u.protocol !== "https:" &&
      !(
        u.protocol === "http:" &&
        ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)
      )) ||
    u.username ||
    u.password ||
    u.search ||
    u.hash ||
    u.pathname !== "/"
  )
    throw new Error("Invalid OAuth issuer configuration");
  return u.origin;
}
export const resource = (env: Bindings) => `${issuer(env)}/v1/mcp`;
export function scopes(raw: string): Scope[] {
  if (raw.length > 2048) throw new OAuthError("invalid_scope");
  const values = [...new Set(raw.split(" ").filter(Boolean))];
  if (!values.length || values.some((s) => !SCOPES.includes(s as StaticScope)))
    throw new OAuthError("invalid_scope");
  return values as Scope[];
}
export function clientAllowsScopes(
  clientScopes: string,
  requested: Scope[],
): boolean {
  const allowed = scopes(clientScopes);
  return requested.every(
    (scope) =>
      allowed.includes(scope) ||
      (allowed.includes("apps:read") &&
        COMPATIBLE_INSTANCE_API_SCOPES.has(scope)) ||
      // Clients registered before publication existed may still ask for it;
      // the account owner approves it separately on the consent screen.
      (allowed.includes("apps:write") && scope === "apps:publish"),
  );
}
/**
 * Parse scopes stored on connections created before Instance consent was
 * separated from OAuth. Legacy dynamic data scopes no longer grant data, but
 * they must not make an otherwise live connection fail authentication. Treat
 * them only as the fixed API-category scopes needed to reach the Ato-level
 * Instance Grant check.
 */
function storedScopes(raw: string): Scope[] {
  if (raw.length > 2048) throw new OAuthError("invalid_scope");
  const values = [...new Set(raw.split(" ").filter(Boolean))];
  if (!values.length) throw new OAuthError("invalid_scope");
  const result: Scope[] = [];
  let hasLegacyDataScope = false;
  for (const value of values) {
    if (SCOPES.includes(value as StaticScope)) {
      result.push(value as Scope);
      continue;
    }
    if (LEGACY_INSTANCE_DATA_SCOPE.test(value)) {
      hasLegacyDataScope = true;
      continue;
    }
    throw new OAuthError("invalid_scope");
  }
  if (hasLegacyDataScope) {
    for (const scope of [
      "instance_access:request",
      "instance_data:read",
    ] as const)
      if (!result.includes(scope)) result.push(scope);
  }
  return result;
}
export function validRedirect(raw: string): boolean {
  try {
    const u = new URL(raw);
    return (
      raw.length <= 2048 &&
      !raw.includes("*") &&
      !u.username &&
      !u.password &&
      !raw.includes("#") &&
      (u.protocol === "https:" ||
        (u.protocol === "http:" &&
          ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)))
    );
  } catch {
    return false;
  }
}
export function challenge(
  env: Bindings,
  scope = DEFAULT_SCOPES,
  error?: string,
): string {
  return `Bearer resource_metadata="${issuer(env)}/.well-known/oauth-protected-resource/v1/mcp", scope="${scope}"${error ? `, error="${error}"` : ""}`;
}
export type Delegation = {
  connectionId: string;
  clientId: string;
  scopes: Scope[];
  user: AuthUser;
};
export async function authenticate(
  env: Bindings,
  token: string,
): Promise<Delegation | null> {
  if (!token.startsWith(ACCESS_PREFIX) || token.length > 256) return null;
  const row = await env.DB.prepare(
    `SELECT c.id AS connectionId,c.client_id AS clientId,c.scopes,u.id,u.email,u.name,u.image FROM mcp_oauth_tokens t
    JOIN mcp_oauth_connections c ON c.id=t.connection_id JOIN user u ON u.id=c.user_id
    WHERE t.hash=? AND t.kind='access' AND t.expires_at>? AND c.expires_at>? AND c.revoked_at IS NULL AND c.resource=?`,
  )
    .bind(await hash(token), now(), now(), resource(env))
    .first<
      AuthUser & { connectionId: string; clientId: string; scopes: string }
    >();
  if (!row) return null;
  // The account gate: the hosted platform answers with the request-time grant
  // decision. A self-hosted installation does not answer here; its MCP
  // entrance refuses a suspended account with `account_suspended`.
  if (
    await platformPorts().session.accessRevoked(
      env,
      createDb(env.DB),
      row.id,
    )
  )
    return null;
  try {
    return {
      connectionId: row.connectionId,
      clientId: row.clientId,
      scopes: storedScopes(row.scopes),
      user: { id: row.id, email: row.email, name: row.name, image: row.image },
    };
  } catch (error) {
    if (error instanceof OAuthError) return null;
    throw error;
  }
}
export async function rateLimit(
  env: Bindings,
  bucket: string,
  limit: number,
): Promise<void> {
  const key = await hash(bucket),
    until = now() + 60;
  const row = await env.DB.prepare(
    `INSERT INTO mcp_oauth_rate_limits(key,count,expires_at) VALUES (?,1,?)
    ON CONFLICT(key) DO UPDATE SET count=CASE WHEN expires_at<=? THEN 1 ELSE count+1 END,
    expires_at=CASE WHEN expires_at<=? THEN excluded.expires_at ELSE expires_at END RETURNING count`,
  )
    .bind(key, until, now(), now())
    .first<{ count: number }>();
  if (!row || row.count > limit)
    throw new OAuthError("rate_limit_exceeded", 429);
}
export async function csrf(
  env: Bindings,
  userId: string,
  sessionId: string,
  requestId: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.BETTER_AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const bytes = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(
      JSON.stringify(["mcp-consent", userId, sessionId, requestId]),
    ),
  );
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}
export async function cleanup(env: Bindings): Promise<void> {
  const t = now();
  await env.DB.batch([
    env.DB.prepare(
      "DELETE FROM instance_data_grants WHERE revoked_at IS NOT NULL OR expires_at<?",
    ).bind(t - 86400),
    env.DB.prepare("DELETE FROM mcp_oauth_tokens WHERE expires_at<?").bind(
      t - 86400,
    ),
    env.DB.prepare("DELETE FROM mcp_oauth_codes WHERE expires_at<?").bind(
      t - 86400,
    ),
    env.DB.prepare(
      "DELETE FROM mcp_oauth_requests WHERE expires_at<? AND id NOT IN (SELECT request_id FROM mcp_oauth_codes)",
    ).bind(t - 86400),
    env.DB.prepare(
      "DELETE FROM mcp_oauth_connections WHERE expires_at<? AND id NOT IN (SELECT connection_id FROM mcp_oauth_codes) AND id NOT IN (SELECT connection_id FROM instance_operation_grants) AND id NOT IN (SELECT connection_id FROM instance_data_grants)",
    ).bind(t - 86400),
    env.DB.prepare("DELETE FROM mcp_oauth_rate_limits WHERE expires_at<?").bind(
      t,
    ),
    env.DB.prepare(
      "DELETE FROM mcp_oauth_clients WHERE created_at<? AND id NOT IN (SELECT client_id FROM mcp_oauth_connections) AND id NOT IN (SELECT client_id FROM mcp_oauth_requests)",
    ).bind(t - 90 * 86400),
  ]);
}
