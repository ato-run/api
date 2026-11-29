import { fenceInstanceRoomController } from "../app_room/controller";
import { getMcpInstancePermission } from "../instance_operations/access";
import {
  permissionFence,
  permissionWrite,
  isMcpPermissionLevel,
  type McpPermissionLevel,
} from "../instance_operations/mcp_permissions";
export type PermissionEdit = {
  instance_id: string;
  access_level: McpPermissionLevel;
  expected_version: number;
  expected_catalog_ref: string | null;
};
import type { Bindings } from "../../bindings";
import {
  ACCESS_PREFIX,
  OAuthError,
  hash,
  now,
  random,
  resource,
  scopes,
  type Scope,
} from "./core";
export type Client = {
  id: string;
  name: string;
  redirect_uris: string;
  auth_method: string;
  secret_hash: string | null;
  scopes: string;
};
export type AuthorizationRequest = {
  id: string;
  client_id: string;
  redirect_uri: string;
  resource: string;
  scopes: string;
  challenge: string;
  state: string | null;
  expires_at: number;
  consumed_at: number | null;
  name: string;
};
export type AuthorizationScopeDetail = { scope: Scope; kind: "management" };
export async function client(env: Bindings, id: string): Promise<Client> {
  const row = await env.DB.prepare("SELECT * FROM mcp_oauth_clients WHERE id=?")
    .bind(id)
    .first<Client>();
  if (!row) throw new OAuthError("invalid_client", 401);
  return row;
}
export async function authorizationRequest(
  env: Bindings,
  id: string,
): Promise<AuthorizationRequest> {
  const row = await env.DB.prepare(
    `SELECT r.*,c.name FROM mcp_oauth_requests r JOIN mcp_oauth_clients c ON c.id=r.client_id
    WHERE r.id=? AND r.expires_at>? AND r.consumed_at IS NULL`,
  )
    .bind(id, now())
    .first<AuthorizationRequest>();
  if (!row) throw new OAuthError("authorization_request_expired", 404);
  return row;
}
export async function authorizationScopeDetails(
  env: Bindings,
  request: AuthorizationRequest,
  userId: string,
): Promise<AuthorizationScopeDetail[]> {
  const requested = scopes(request.scopes);
  void env;
  void userId;
  return requested.map((scope) => ({ scope, kind: "management" }));
}
export async function decide(
  env: Bindings,
  request: AuthorizationRequest,
  userId: string,
  granted: string[],
  approve: boolean,
  edits: PermissionEdit[] = [],
): Promise<string> {
  const requested = scopes(request.scopes);
  const selected = approve ? scopes(granted.join(" ")) : [];
  if (selected.some((s) => !requested.includes(s)))
    throw new OAuthError("invalid_scope");
  if (
    edits.length > 100 ||
    new Set(edits.map((e) => e.instance_id)).size !== edits.length ||
    edits.some((e) => !isMcpPermissionLevel(e.access_level))
  )
    throw new OAuthError("invalid_request");
  const fences = [];
  for (const edit of approve ? edits : []) {
    const permission = await getMcpInstancePermission(
      env,
      userId,
      edit.instance_id,
    );
    fences.push(
      permissionFence(
        userId,
        edit.instance_id,
        edit.expected_version,
        permission.schema_id,
        edit.expected_catalog_ref,
      ),
    );
  }
  // One JSON binding keeps large draft sets below D1's bound-parameter limit.
  let fenceIndex = 0;
  const combinedFence = fences.length
    ? {
        sql: `AND NOT EXISTS (SELECT 1 FROM json_each(?) f WHERE NOT (${fences[0].sql.replace(/\?/g, () => `json_extract(f.value,'$[${fenceIndex++}]')`)}))`,
        values: [JSON.stringify(fences.map((f) => f.values))],
      }
    : { sql: "", values: [] };
  const decision = random(),
    connection = random("mcp_conn_"),
    code = random(),
    t = now();
  const statements = [
    env.DB.prepare(
      `UPDATE mcp_oauth_requests SET consumed_at=?,decision_id=? WHERE id=? AND consumed_at IS NULL AND expires_at>?
       ${combinedFence.sql}`,
    ).bind(t, decision, request.id, t, ...combinedFence.values),
  ];
  if (approve)
    statements.push(
      env.DB.prepare(
        `INSERT INTO mcp_oauth_connections(id,user_id,client_id,scopes,resource,created_at,expires_at)
      SELECT ?,?,client_id,?,resource,?,? FROM mcp_oauth_requests WHERE id=? AND decision_id=?`,
      ).bind(
        connection,
        userId,
        selected.join(" "),
        t,
        t + 90 * 86400,
        request.id,
        decision,
      ),
      env.DB.prepare(
        `INSERT INTO mcp_oauth_codes(hash,request_id,connection_id,expires_at)
      SELECT ?,id,?,? FROM mcp_oauth_requests WHERE id=? AND decision_id=?`,
      ).bind(await hash(code), connection, t + 60, request.id, decision),
    );
  if (approve)
    for (const edit of edits)
      statements.push(
        permissionWrite(env, userId, edit.instance_id, edit.access_level, {
          sql: "EXISTS (SELECT 1 FROM mcp_oauth_requests WHERE id=? AND decision_id=?)",
          values: [request.id, decision],
        }),
      );
  const results = await env.DB.batch(statements);
  if (!results[0].meta.changes)
    throw new OAuthError(
      edits.length
        ? "mcp_permission_conflict"
        : "authorization_request_consumed",
      409,
    );
  if (approve)
    for (const edit of edits)
      await fenceInstanceRoomController(
        env,
        edit.instance_id,
        "permission_changed",
        userId,
      );
  const callback = new URL(request.redirect_uri);
  callback.searchParams.set(
    approve ? "code" : "error",
    approve ? code : "access_denied",
  );
  if (request.state !== null) callback.searchParams.set("state", request.state);
  // RFC 9207 issuer identification is returned on both redirected outcomes.
  callback.searchParams.set("iss", new URL(env.PUBLIC_API_ORIGIN).origin);
  return callback.toString();
}
export async function exchange(
  env: Bindings,
  c: Client,
  form: URLSearchParams,
) {
  if (form.get("resource") !== resource(env))
    throw new OAuthError("invalid_target");
  const type = form.get("grant_type"),
    t = now();
  let row: {
    hash: string;
    connection_id: string;
    scopes: string;
    expires_at: number;
    used_at: number | null;
    challenge?: string;
    redirect_uri?: string;
  } | null;
  let table: string;
  if (type === "authorization_code") {
    table = "mcp_oauth_codes";
    row = await env.DB.prepare(
      `SELECT g.hash,g.connection_id,g.used_at,c.scopes,c.expires_at,r.challenge,r.redirect_uri
      FROM mcp_oauth_codes g JOIN mcp_oauth_connections c ON c.id=g.connection_id JOIN mcp_oauth_requests r ON r.id=g.request_id
      WHERE g.hash=? AND g.expires_at>? AND c.client_id=? AND c.resource=? AND c.revoked_at IS NULL AND c.expires_at>?`,
    )
      .bind(await hash(form.get("code") ?? ""), t, c.id, resource(env), t)
      .first();
    const verifier = form.get("code_verifier") ?? "";
    if (
      !row ||
      !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ||
      (await hash(verifier)) !== row.challenge ||
      form.get("redirect_uri") !== row.redirect_uri
    )
      throw new OAuthError("invalid_grant");
  } else if (type === "refresh_token") {
    table = "mcp_oauth_tokens";
    row = await env.DB.prepare(
      `SELECT g.hash,g.connection_id,g.used_at,c.scopes,c.expires_at FROM mcp_oauth_tokens g
      JOIN mcp_oauth_connections c ON c.id=g.connection_id WHERE g.hash=? AND g.kind='refresh' AND g.expires_at>?
      AND c.client_id=? AND c.resource=? AND c.revoked_at IS NULL AND c.expires_at>?`,
    )
      .bind(
        await hash(form.get("refresh_token") ?? ""),
        t,
        c.id,
        resource(env),
        t,
      )
      .first();
    if (!row) throw new OAuthError("invalid_grant");
    if (
      form.has("scope") &&
      scopes(form.get("scope")!).join(" ") !== row.scopes
    )
      throw new OAuthError("invalid_scope");
  } else throw new OAuthError("unsupported_grant_type");
  if (row.used_at !== null) {
    await env.DB.prepare(
      "UPDATE mcp_oauth_connections SET revoked_at=COALESCE(revoked_at,?) WHERE id=?",
    )
      .bind(t, row.connection_id)
      .run();
    throw new OAuthError("invalid_grant");
  }
  const exchangeId = random(),
    access = random(ACCESS_PREFIX),
    refresh = random("ato_mcp_rt_");
  const accessExpiry = Math.min(t + 900, row.expires_at),
    refreshExpiry = Math.min(t + 30 * 86400, row.expires_at);
  const result = await env.DB.batch([
    env.DB.prepare(
      `UPDATE ${table} SET used_at=?,exchange_id=? WHERE hash=? AND used_at IS NULL AND expires_at>?
      AND EXISTS(SELECT 1 FROM mcp_oauth_connections WHERE id=? AND revoked_at IS NULL AND expires_at>?)`,
    ).bind(t, exchangeId, row.hash, t, row.connection_id, t),
    ...[
      [await hash(access), "access", accessExpiry],
      [await hash(refresh), "refresh", refreshExpiry],
    ].map(([h, k, e]) =>
      env.DB.prepare(
        `INSERT INTO mcp_oauth_tokens(hash,connection_id,kind,expires_at) SELECT ?,connection_id,?,? FROM ${table} WHERE hash=? AND exchange_id=?`,
      ).bind(h, k, e, row.hash, exchangeId),
    ),
  ]);
  if (!result[0].meta.changes) {
    await env.DB.prepare(
      "UPDATE mcp_oauth_connections SET revoked_at=COALESCE(revoked_at,?) WHERE id=?",
    )
      .bind(t, row.connection_id)
      .run();
    throw new OAuthError("invalid_grant");
  }
  return {
    access_token: access,
    token_type: "Bearer",
    expires_in: accessExpiry - t,
    refresh_token: refresh,
    scope: row.scopes,
  };
}
