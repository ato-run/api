import { ulid } from "ulid";
import type { Bindings } from "../../bindings";
import { createDb } from "../../db";
import { now, type Scope } from "../management_oauth/core";
import { canonicalJson } from "../static_web/contract";
import {
  getComputeInstance,
  readInstanceState,
  readInstanceStateFence,
  writeInstanceStateDelta,
} from "../compute_instances/instances";
import {
  hasPrivateMigratedBoard,
  readActiveBrowserStateCutover,
  readAuthoritativeInstanceState,
} from "../data_resources/browser_state_migration";
import {
  organizationInstanceAccessEnabled,
  organizationInstanceUseSql,
} from "../data_resources/instance_access";
import { itemsFromBrowserState } from "../compute_instances/data_preview";
import {
  assertDataReadRevision,
  describeDataRead,
  parseDataReadCursor,
  readBrowserDataItem,
  type DataReadMetadata,
} from "./data_read";
import {
  parseStateDelta,
  type BrowserStateEntry,
  type BrowserStateV1,
} from "../compute_instances/browser_state";
import { dispatchInstanceStateOutbox } from "../compute_instances/state_sync";
import { accountStorageQuotaBytes } from "../storage_quota";
import { readBounded } from "../compute_sources/service";
import {
  EXECUTOR_INVOCATION_CONTENT_TYPE,
  EXECUTOR_OUTPUT_CONTENT_TYPE,
  EXECUTOR_OUTPUT_MAX_BYTES,
  type ExecutorOutputHeader,
  isDataPortOperation,
  OperationError,
  operationDigest,
  validateValue,
  OP_LIMITS,
} from "./declaration";
import { invokeDataPortOperation } from "../data_resources/data_port";
import {
  OPERATION_BRIDGE_ENVELOPE_BYTES,
  readBoundedBody,
  sha256OfText,
  SizeLimitError,
  sizeLimitDetails,
  textPartsLength,
  textPartsStream,
  utf8Bytes,
} from "../instance_limits";
import {
  deleteBodyQuietly,
  getBody,
  needsExternalBody,
  operationResultBodyKey,
  putBody,
} from "../compute_instances/state_body";
import { bundleKey } from "./registration";
import type { Catalog, ExecutionBundle } from "./catalog";
import {
  allowsOperations,
  allowsSavedData,
  getMcpPermission,
  setMcpPermission as saveMcpPermission,
  type McpPermissionLevel,
} from "./mcp_permissions";
import { isInstanceOperationEnabled } from "./feature_policy";
import {
  assetReferencesIn,
  InstanceAssetError,
  instanceOwner,
  validateOperationAssetReferences,
} from "../instance_assets/service";
export type OperationPrincipal = {
  userId: string;
  connectionId?: string;
  clientId?: string;
  scopes?: Scope[];
  /**
   * Set only by the self-hosted Coordinator. The request is authenticated by
   * the account's own session, and this installation has no management-MCP
   * OAuth connection to delegate through: the session is the authority for
   * the per-Instance consent a hosted connection would be asked for. The
   * Instance admission rule and every Resource grant still run unchanged; the
   * marker never invents a connection row.
   */
  accountSession?: "selfhost";
  /** A live session id, re-checked by the Resource path like a browser request. */
  sessionId?: string;
};
export function requireOperations(env: Bindings) {
  if (!isInstanceOperationEnabled(env))
    throw new OperationError("instance_operation_bridge_disabled", 404);
}
type InstanceTarget = {
  id: string;
  schema_id: string;
  title: string;
  presentation: {
    compute_id: string;
    icon_color: string | null;
    icon_glyph: string | null;
    icon_image_path: string | null;
    listing_icon_url: string | null;
    created_at: string;
  } | null;
};
export async function instanceTarget(
  env: Bindings,
  userId: string,
  instanceId: string,
): Promise<InstanceTarget> {
  requireOperations(env);
  return instanceDataTarget(env, userId, instanceId);
}
/**
 * Resolve only the live browser Instance and its state materialization.
 * Saved-data reads deliberately use this predicate instead of the operation
 * catalog path so legacy Schemas remain readable without catalog repair.
 */
export async function instanceDataTarget(
  env: Bindings,
  userId: string,
  instanceId: string,
): Promise<InstanceTarget> {
  const row = await env.DB.prepare(
    `SELECT i.id,i.current_schema_id AS schema_id,co.display_name AS title FROM compute_instances i
 JOIN computes co ON co.id=i.compute_id JOIN compute_schemas s ON s.id=i.current_schema_id AND s.static_materialization_id IS NOT NULL AND s.state_protocol='ato.materialize.browser@1'
 WHERE i.id=? AND i.status='active'
 AND (i.owner_user_id=? OR EXISTS (
   SELECT 1 FROM compute_instance_members m
   WHERE m.instance_id=i.id AND m.user_id=? AND m.role IN ('owner','editor')
 )${
   organizationInstanceAccessEnabled()
     ? ` OR ${organizationInstanceUseSql("i.id", "?2")}`
     : ""
 })
 AND NOT EXISTS (SELECT 1 FROM instance_endpoints e WHERE e.compute_instance_id=i.id)
 AND NOT EXISTS (SELECT 1 FROM compute_schema_process_realizations p WHERE p.compute_schema_id=i.current_schema_id)`,
  )
    .bind(instanceId, userId, userId)
    .first<{
      id: string;
      schema_id: string;
      title: string;
    }>();
  if (!row) throw new OperationError("instance_not_found", 404);
  const app = await getComputeInstance(createDb(env.DB), {
    instanceId,
    viewerUserId: userId,
    baseHost: env.APP_PROXY_BASE_HOST ?? "",
  });
  return {
    ...row,
    // Keep consent and saved-data responses aligned with App Detail rather
    // than exposing the Compute's legacy filename fallback.
    title: app?.display_name ?? row.title,
    presentation: app
      ? {
          compute_id: app.compute_id,
          icon_color: app.icon_color,
          icon_glyph: app.icon_glyph,
          icon_image_path: app.icon_image_path,
          listing_icon_url: app.listing_icon_url,
          created_at: app.created_at,
        }
      : null,
  };
}
export async function instanceCatalog(
  env: Bindings,
  userId: string,
  instanceId: string,
) {
  const instance = await instanceTarget(env, userId, instanceId);
  const row = await env.DB.prepare(
    "SELECT catalog_ref,catalog_json FROM compute_operation_catalogs WHERE schema_id=?",
  )
    .bind(instance.schema_id)
    .first<{ catalog_ref: string; catalog_json: string }>();
  if (!row)
    throw new OperationError("instance_operation_catalog_not_found", 404);
  return {
    ...instance,
    ...row,
    catalog: JSON.parse(row.catalog_json) as Catalog,
  };
}
export async function connectionContext(
  env: Bindings,
  userId: string,
  connectionId: string,
) {
  const c = await env.DB.prepare(
    `SELECT c.expires_at,c.client_id AS client_id,cl.name AS client_name FROM mcp_oauth_connections c JOIN mcp_oauth_clients cl ON cl.id=c.client_id WHERE c.id=? AND c.user_id=? AND c.revoked_at IS NULL AND c.expires_at>?`,
  )
    .bind(connectionId, userId, now())
    .first<{ expires_at: number; client_id: string; client_name: string }>();
  if (!c) throw new OperationError("connection_not_found", 404);
  return c;
}
export async function consentContext(
  env: Bindings,
  userId: string,
  connectionId: string,
  instanceId: string,
) {
  const instance = await instanceCatalog(env, userId, instanceId);
  const c = await connectionContext(env, userId, connectionId);
  return {
    ...instance,
    ...c,
    connection_id: connectionId,
    instance_id: instanceId,
    operations: instance.catalog.operations
      .filter((op) => op.expose.mcp)
      .map((op) => ({
        id: op.id,
        title: op.title,
        state_access: op.state.access,
      })),
  };
}
export async function dataConsentContext(
  env: Bindings,
  userId: string,
  connectionId: string,
  instanceId: string,
) {
  const instance = await instanceDataTarget(env, userId, instanceId);
  const c = await connectionContext(env, userId, connectionId);
  return {
    ...instance,
    ...c,
    connection_id: connectionId,
    instance_id: instanceId,
  };
}
type DataGrant = {
  id: string;
  actor_ref: string;
};
export async function grantDataRead(
  env: Bindings,
  userId: string,
  connectionId: string,
  instanceId: string,
) {
  await dataConsentContext(env, userId, connectionId, instanceId);
  const id = "mcpag_" + ulid();
  await env.DB.prepare(
    `INSERT INTO mcp_instance_access_grants
      (id,user_id,instance_id,capability,created_at,expires_at)
     VALUES (?,?,?,'saved_data.read',?,NULL)
     ON CONFLICT(user_id,instance_id,capability) WHERE revoked_at IS NULL
     DO UPDATE SET expires_at=NULL,revoked_at=NULL`,
  )
    .bind(id, userId, instanceId, now())
    .run();
  const current = await getMcpPermission(env, userId, instanceId);
  await saveMcpPermission(
    env,
    userId,
    instanceId,
    current && current !== "no" ? current : "read",
  );
  const grant = await env.DB.prepare(
    "SELECT id FROM mcp_instance_access_grants WHERE user_id=? AND instance_id=? AND capability='saved_data.read' AND revoked_at IS NULL",
  )
    .bind(userId, instanceId)
    .first<{ id: string }>();
  if (!grant) throw new OperationError("instance_consent_conflict", 409);
  return {
    id: grant.id,
    actor_ref: "actor:mcp:" + userId + ":" + instanceId,
  };
}
export async function grantOperations(
  env: Bindings,
  p: OperationPrincipal,
  connectionId: string,
  instanceId: string,
  input: {
    schema_id: string;
    catalog_ref: string;
    mode: "observe" | "interact";
    data_read: boolean;
  },
) {
  const c = await consentContext(env, p.userId, connectionId, instanceId);
  if (c.schema_id !== input.schema_id || c.catalog_ref !== input.catalog_ref)
    throw new OperationError("operation_catalog_changed", 409);
  const id = "iogr_" + ulid();
  const insert = env.DB.prepare(
    `INSERT INTO instance_operation_grants(id,connection_id,instance_id,schema_id,catalog_ref,actor_ref,mode,data_read,created_at,expires_at)
 SELECT ?,?,?,?,?,?,?,?, ?,? WHERE EXISTS (SELECT 1 FROM mcp_oauth_connections c JOIN compute_instances i ON i.owner_user_id=c.user_id
 JOIN compute_operation_catalogs cat ON cat.schema_id=i.current_schema_id WHERE c.id=? AND c.revoked_at IS NULL AND c.expires_at>unixepoch() AND i.id=? AND i.status='active' AND i.current_schema_id=? AND cat.catalog_ref=?)
 ON CONFLICT(connection_id,instance_id) WHERE revoked_at IS NULL DO NOTHING`,
  ).bind(
    id,
    connectionId,
    instanceId,
    c.schema_id,
    c.catalog_ref,
    "actor:oauth:" + connectionId + ":" + instanceId,
    input.mode,
    input.data_read ? 1 : 0,
    now(),
    c.expires_at,
    connectionId,
    instanceId,
    c.schema_id,
    c.catalog_ref,
  );
  // Only the first-party consent route calls this service. Replace changed
  // permissions atomically; the revoke trigger fences old in-flight calls.
  // Identical consent is a no-op, preserving the existing grant and requests.
  const revoke = env.DB.prepare(
    `UPDATE instance_operation_grants SET revoked_at=unixepoch()
 WHERE connection_id=? AND instance_id=? AND revoked_at IS NULL
 AND (schema_id!=? OR catalog_ref!=? OR mode!=? OR data_read!=? OR expires_at<=unixepoch())
 AND EXISTS (SELECT 1 FROM mcp_oauth_connections c JOIN compute_instances i ON i.owner_user_id=c.user_id
 JOIN compute_operation_catalogs cat ON cat.schema_id=i.current_schema_id
 WHERE c.id=? AND c.user_id=? AND c.revoked_at IS NULL AND c.expires_at>unixepoch()
 AND i.id=? AND i.status='active' AND i.current_schema_id=? AND cat.catalog_ref=?)`,
  ).bind(
    connectionId,
    instanceId,
    c.schema_id,
    c.catalog_ref,
    input.mode,
    input.data_read ? 1 : 0,
    connectionId,
    p.userId,
    instanceId,
    c.schema_id,
    c.catalog_ref,
  );
  const dataGrantId = "idgr_" + ulid();
  const revokeData = env.DB.prepare(
    `UPDATE instance_data_grants SET revoked_at=unixepoch()
 WHERE connection_id=? AND instance_id=? AND revoked_at IS NULL
 AND expires_at<=unixepoch()`,
  ).bind(connectionId, instanceId);
  const insertData = env.DB.prepare(
    `INSERT INTO instance_data_grants(id,connection_id,instance_id,actor_ref,created_at,expires_at)
 SELECT ?,?,?,?,?,? WHERE ?=1 AND EXISTS (SELECT 1 FROM mcp_oauth_connections c JOIN compute_instances i ON i.owner_user_id=c.user_id
 WHERE c.id=? AND c.user_id=? AND c.revoked_at IS NULL AND c.expires_at>? AND i.id=? AND i.status='active')
 ON CONFLICT(connection_id,instance_id) WHERE revoked_at IS NULL DO NOTHING`,
  ).bind(
    dataGrantId,
    connectionId,
    instanceId,
    "actor:oauth:" + connectionId + ":" + instanceId,
    now(),
    c.expires_at,
    input.data_read ? 1 : 0,
    connectionId,
    p.userId,
    now(),
    instanceId,
  );
  await env.DB.batch([revoke, insert, revokeData, insertData]);
  const grant = await env.DB.prepare(
    "SELECT * FROM instance_operation_grants WHERE connection_id=? AND instance_id=? AND revoked_at IS NULL",
  )
    .bind(connectionId, instanceId)
    .first<Grant>();
  if (
    !grant ||
    grant.schema_id !== input.schema_id ||
    grant.catalog_ref !== input.catalog_ref ||
    grant.mode !== input.mode ||
    Boolean(grant.data_read) !== input.data_read
  )
    throw new OperationError("instance_consent_conflict", 409);
  return grant;
}
type Grant = {
  id: string;
  schema_id: string;
  catalog_ref: string;
  actor_ref: string;
  mode: "observe" | "interact";
  data_read: number;
};
type OperationAuthority = {
  kind: "human" | "connection" | "account";
  /** Used for idempotency. Account permissions are shared across connections. */
  invocationScope: string;
  /** Existing 0230 view scope used for structural commit fencing. */
  principalScope: string;
  /** Durable actor/authority marker independent from grant_id. */
  actorRef: string;
};
type OperationAuthorization = {
  instance: Awaited<ReturnType<typeof instanceCatalog>>;
  grant: Grant | null;
  accessLevel: McpPermissionLevel | null;
  authority: OperationAuthority;
};
async function authorize(
  env: Bindings,
  p: OperationPrincipal,
  instanceId: string,
  permission: "observe" | "interact" = "observe",
): Promise<OperationAuthorization> {
  const instance = await instanceCatalog(env, p.userId, instanceId);
  let grant: Grant | null = null;
  let accessLevel: McpPermissionLevel | null = null;
  // No connection means the account acting as itself: a browser session on
  // the hosted Worker, or the account's own session on a self-hosted
  // Coordinator. There is no per-connection consent to ask for; the Instance
  // admission rule that instanceCatalog applies and the Catalog below are the
  // authorization.
  let authority: OperationAuthority = {
    kind: "human",
    invocationScope: `human:${p.userId}`,
    principalScope: `human:${p.userId}`,
    actorRef: `actor:human:${p.userId}`,
  };
  if (p.connectionId) {
    await connectionContext(env, p.userId, p.connectionId);
    // The connection authenticates the MCP principal. Instance operation
    // authority is selected once per app in Settings and is deliberately not
    // gated by a per-connection OAuth capability scope.
    accessLevel = await getMcpPermission(env, p.userId, instanceId);
    if (accessLevel) {
      if (!allowsOperations(accessLevel))
        throw new OperationError("instance_consent_required", 403, {
          instance_id: instanceId,
          capability:
            permission === "interact"
              ? "operations.invoke"
              : "operations.observe",
          requestable: true,
        });
      // Settings permission is account-level, not an instance_operation_grants
      // row. Keep grant_id NULL and persist the authority in actor_ref. The
      // existing 0230 view accepts the owner principal scope; every prepare
      // and commit boundary re-runs this Settings check below.
      authority = {
        kind: "account",
        invocationScope: `account:${p.userId}`,
        principalScope: `human:${p.userId}`,
        actorRef: `actor:mcp:permission:${p.userId}:${instanceId}`,
      };
      return { instance, grant: null, accessLevel, authority };
    }
    // OAuth-backed MCP calls are governed by the app-level Settings row.
    // Do not let a historical connection-scoped operation grant bypass the
    // account-level selection when the Settings row is not present.
    if (p.scopes)
      throw new OperationError("instance_consent_required", 403, {
        instance_id: instanceId,
        capability:
          permission === "interact"
            ? "operations.invoke"
            : "operations.observe",
        requestable: true,
      });
    if (p.clientId) {
      const capability = permission === "interact" ? "operations.invoke" : null;
      const durable = await env.DB.prepare(
        `SELECT id,capability FROM instance_access_grants
         WHERE user_id=? AND connection_id=? AND instance_id=? AND catalog_ref=?
         AND capability IN ('operations.observe','operations.invoke')
         AND (? IS NULL OR capability='operations.invoke')
         AND revoked_at IS NULL AND expires_at>?`,
      )
        .bind(
          p.userId,
          p.connectionId,
          instanceId,
          instance.catalog_ref,
          capability,
          now(),
        )
        .first<{
          id: string;
          capability: "operations.observe" | "operations.invoke";
        }>();
      if (durable)
        authority = {
          kind: "connection",
          invocationScope: `connection:${p.connectionId}`,
          principalScope: `human:${p.userId}`,
          actorRef: `actor:oauth:${p.clientId}:${instanceId}`,
        };
      if (
        durable &&
        permission === "interact" &&
        durable.capability !== "operations.invoke"
      )
        throw new OperationError("instance_interact_required", 403);
      if (durable) return { instance, grant: null, accessLevel, authority };
    }
    if (!grant)
      grant = await env.DB.prepare(
        `SELECT g.* FROM instance_operation_grants g JOIN mcp_oauth_connections c ON c.id=g.connection_id WHERE g.connection_id=? AND g.instance_id=? AND g.schema_id=? AND g.catalog_ref=? AND g.revoked_at IS NULL AND g.expires_at>? AND c.revoked_at IS NULL AND c.expires_at>? AND c.user_id=?`,
      )
        .bind(
          p.connectionId,
          instanceId,
          instance.schema_id,
          instance.catalog_ref,
          now(),
          now(),
          p.userId,
        )
        .first<Grant>();
    if (!grant)
      throw new OperationError("instance_consent_required", 403, {
        instance_id: instanceId,
        capability:
          permission === "interact"
            ? "operations.invoke"
            : "operations.observe",
        requestable: true,
      });
    if (permission === "interact" && grant.mode !== "interact")
      throw new OperationError("instance_interact_required", 403);
    authority = {
      kind: "connection",
      invocationScope: `connection:${p.connectionId}`,
      principalScope: `connection:${p.connectionId}`,
      actorRef: grant.actor_ref,
    };
  }
  return { instance, grant, accessLevel, authority };
}
async function requireMigratedBoardOwner(env: Bindings, userId: string, instanceId: string) {
  if (
    await hasPrivateMigratedBoard(createDb(env.DB), instanceId) &&
    await instanceOwner(env, instanceId) !== userId
  ) throw new OperationError("instance_not_found", 404);
}

async function authorizeData(
  env: Bindings,
  p: OperationPrincipal,
  instanceId: string,
) {
  const instance = await instanceDataTarget(env, p.userId, instanceId);
  await requireMigratedBoardOwner(env, p.userId, instanceId);
  // A hosted request reaches saved data through its management-MCP connection:
  // the Settings permission, an explicit saved-data grant, or a legacy
  // operation consent. A self-hosted installation has none of those, and the
  // account's own session — authenticated by the route before it got here — is
  // the authority. The Instance rule and the private board's owner rule above
  // have already passed, exactly as they must for the app gateway to serve the
  // same state.
  if (!p.connectionId && p.accountSession === "selfhost")
    return { instance, grant: null };
  let grant: DataGrant | null = null;
  if (!p.connectionId)
    throw new OperationError("instance_consent_required", 403, {
      instance_id: instanceId,
      capability: "saved_data.read",
      requestable: true,
    });
  await connectionContext(env, p.userId, p.connectionId);
  // OAuth identifies the active MCP connection. The app-level Settings
  // permission below is the authority for saved-data access, so existing
  // connections do not need to be reauthorized per Instance.
  const accessLevel = await getMcpPermission(env, p.userId, instanceId);
  if (accessLevel) {
    if (!allowsSavedData(accessLevel))
      throw new OperationError(
        p.scopes
          ? "instance_consent_required"
          : "instance_data_consent_required",
        403,
        {
          instance_id: instanceId,
          capability: "saved_data.read",
          requestable: true,
        },
      );
    return {
      instance,
      grant: {
        id: `mcpperm:${p.userId}:${instanceId}`,
        actor_ref: `actor:mcp:${p.userId}:${instanceId}`,
      },
    };
  }
  const durable = await env.DB.prepare(
    `SELECT id FROM mcp_instance_access_grants
     WHERE user_id=? AND instance_id=? AND capability='saved_data.read'
     AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`,
  )
    .bind(p.userId, instanceId, now())
    .first<{ id: string }>();
  if (durable)
    return {
      instance,
      grant: {
        id: durable.id,
        actor_ref: `actor:mcp:${p.userId}:${instanceId}`,
      },
    };
  if (p.scopes)
    throw new OperationError("instance_consent_required", 403, {
      instance_id: instanceId,
      capability: "saved_data.read",
      requestable: true,
    });
  grant = await env.DB.prepare(
    `SELECT g.id,g.actor_ref FROM instance_data_grants g JOIN mcp_oauth_connections c ON c.id=g.connection_id
 WHERE g.connection_id=? AND g.instance_id=? AND g.revoked_at IS NULL AND g.expires_at>? AND c.revoked_at IS NULL AND c.expires_at>? AND c.user_id=?`,
  )
    .bind(p.connectionId, instanceId, now(), now(), p.userId)
    .first<DataGrant>();
  // Grants created before the dedicated table existed remain valid as an
  // explicit data consent. This compatibility read intentionally does not
  // join or validate an operation catalog.
  if (!grant)
    grant = await env.DB.prepare(
      `SELECT g.id,g.actor_ref FROM instance_operation_grants g JOIN mcp_oauth_connections c ON c.id=g.connection_id
 WHERE g.connection_id=? AND g.instance_id=? AND g.data_read=1 AND g.revoked_at IS NULL AND g.expires_at>? AND c.revoked_at IS NULL AND c.expires_at>? AND c.user_id=?`,
    )
      .bind(p.connectionId, instanceId, now(), now(), p.userId)
      .first<DataGrant>();
  if (!grant) throw new OperationError("instance_data_consent_required", 403);
  return { instance, grant };
}
export async function listOperations(
  env: Bindings,
  p: OperationPrincipal,
  id: string,
) {
  const instance = await instanceCatalog(env, p.userId, id);
  if (p.connectionId) await connectionContext(env, p.userId, p.connectionId);
  return {
    schema_id: instance.schema_id,
    catalog_ref: instance.catalog_ref,
    operations: instance.catalog.operations
      .filter((op) => !p.connectionId || op.expose.mcp)
      .map(({ execution: _execution, ...description }) => description),
    diagnostics: instance.catalog.diagnostics,
  };
}
export const reservedDataKey = (key: string) =>
  /^(?:__ato)|(?:^|[_.:/-])(?:token|password|secret|credential|credentials|binding|bindings|cookie|authorization|api_key|private_key)(?:$|[_.:/-])/i.test(
    key.replace(/([a-z])([A-Z])/g, "$1_$2"),
  );
export function operationState(state: BrowserStateV1): BrowserStateV1 {
  // Exclude whole records containing reserved fields. Partial redaction would
  // let a later transform overwrite hidden fields in the same storage value.
  function allowed(v: unknown, depth = 0): boolean {
    if (depth > 20) return false;
    if (Array.isArray(v)) return v.every((x) => allowed(x, depth + 1));
    if (v && typeof v === "object")
      return Object.entries(v).every(
        ([k, x]) => !reservedDataKey(k) && allowed(x, depth + 1),
      );
    return true;
  }
  return {
    version: 1,
    local_storage: state.local_storage.filter((e) => {
      if (reservedDataKey(e.key)) return false;
      let value: unknown;
      try {
        value = JSON.parse(e.value);
      } catch {
        return true;
      }
      return allowed(value);
    }),
  };
}
type CachedDataRead = {
  entry: BrowserStateEntry;
  metadata: DataReadMetadata;
  expiresAt: number;
};
const DATA_READ_CACHE_MAX_ENTRIES = 8;
const DATA_READ_CACHE_MAX_CODE_UNITS = 16 * 1024 * 1024;
const DATA_READ_CACHE_TTL_MS = 30_000;
// Only permitted values are retained; permission and the durable fence are
// checked before every lookup. Bindings isolate databases and test fixtures.
const dataReadCaches = new WeakMap<Bindings["DB"], Map<string, CachedDataRead>>();
function cacheDataRead(db: Bindings["DB"], key: string, value: CachedDataRead) {
  let cache = dataReadCaches.get(db);
  if (!cache) {
    cache = new Map();
    dataReadCaches.set(db, cache);
  }
  for (const [cachedKey, cached] of cache)
    if (cached.expiresAt <= Date.now()) cache.delete(cachedKey);
  cache.delete(key);
  cache.set(key, value);
  let units = [...cache.values()].reduce(
    (sum, cached) => sum + cached.entry.value.length,
    0,
  );
  while (
    cache.size > DATA_READ_CACHE_MAX_ENTRIES ||
    units > DATA_READ_CACHE_MAX_CODE_UNITS
  ) {
    const oldest = cache.keys().next().value!;
    units -= cache.get(oldest)!.entry.value.length;
    cache.delete(oldest);
  }
}
async function instanceDataItem(
  env: Bindings,
  id: string,
  options: { item_id: string; cursor?: string; max_bytes?: number },
) {
  const db = createDb(env.DB);
  // The cheap fence read comes first: a cached page must never reload a large
  // state body. The cutover marker joins the cache key but is itself cheap.
  const fence = await readInstanceStateFence(db, id);
  const cutover = await readActiveBrowserStateCutover(db, id);
  let context = {
    instance_id: id,
    revision: fence.revision,
    generation: fence.generation,
  };
  const continuation =
    options.cursor !== undefined
      ? await parseDataReadCursor(
          env.BETTER_AUTH_SECRET,
          options.cursor,
          context,
          options.item_id,
        )
      : undefined;
  const key = JSON.stringify([
    id,
    options.item_id,
    fence.revision,
    fence.generation,
    fence.digest,
    cutover ? cutover.migration_id : null,
    cutover ? cutover.resource_revision : null,
  ]);
  let saved = dataReadCaches.get(env.DB)?.get(key);
  if (!saved || saved.expiresAt <= Date.now()) {
    // After a cutover the migrated key is served from the DataResource
    // document; before it this is the legacy payload exactly as before.
    const state = await readAuthoritativeInstanceState(
      db,
      id,
      env.ARTIFACT_BUCKET,
    );
    context = {
      instance_id: id,
      revision: state.revision,
      generation: state.generation,
    };
    // A writer may advance the fence between the cheap read and materialization.
    if (continuation) assertDataReadRevision(continuation, context);
    const filtered = operationState(state.state);
    const entry = filtered.local_storage.find(
      (entry) => entry.key === options.item_id,
    );
    if (!entry) throw new OperationError("data_item_not_found", 404);
    const metadata =
      continuation?.metadata ??
      describeDataRead(entry, {
        item_count: filtered.local_storage.length,
        total_bytes: filtered.local_storage.reduce(
          (total, entry) => total + utf8Bytes(entry.value),
          0,
        ),
      });
    saved = { entry, metadata, expiresAt: Date.now() + DATA_READ_CACHE_TTL_MS };
    // Store under the original key only when materialization kept the same fence.
    if (
      state.revision === fence.revision &&
      state.generation === fence.generation
    )
      cacheDataRead(env.DB, key, saved);
  }
  return {
    storage: {
      kind: "browser_local_storage",
      protocol: "ato.materialize.browser@1",
    },
    revision: context.revision,
    generation: context.generation,
    item_count: saved.metadata.item_count,
    total_bytes: saved.metadata.total_bytes,
    items: [
      await readBrowserDataItem(
        saved.entry,
        context,
        {
          max_bytes: options.max_bytes,
          continuation,
          metadata: saved.metadata,
        },
        env.BETTER_AUTH_SECRET,
      ),
    ],
    items_truncated: false,
    next_cursor: null,
  };
}
export async function instanceData(
  env: Bindings,
  p: OperationPrincipal,
  id: string,
  options: {
    cursor?: string;
    limit?: number;
    item_id?: string;
    max_bytes?: number;
  } = {},
) {
  await authorizeData(env, p, id);
  if (options.item_id !== undefined)
    return instanceDataItem(env, id, { ...options, item_id: options.item_id });
  const state = await readAuthoritativeInstanceState(
      createDb(env.DB),
      id,
      env.ARTIFACT_BUCKET,
    ),
    filtered = operationState(state.state);
  const metadata = {
    storage: {
      kind: "browser_local_storage",
      protocol: "ato.materialize.browser@1",
    },
    revision: state.revision,
    generation: state.generation,
    item_count: filtered.local_storage.length,
    total_bytes: filtered.local_storage.reduce(
      (total, entry) => total + utf8Bytes(entry.value),
      0,
    ),
  };
  const items = itemsFromBrowserState(canonicalJson(filtered));
  let offset = 0;
  if (options.cursor) {
    let cursor: { revision: number; offset: number };
    try {
      cursor = JSON.parse(atob(options.cursor));
    } catch {
      throw new OperationError("invalid_data_cursor");
    }
    if (
      !cursor ||
      Object.keys(cursor).some((key) => key !== "revision" && key !== "offset")
    )
      throw new OperationError("invalid_data_cursor");
    if (cursor.revision !== state.revision)
      throw new OperationError("data_revision_changed", 409);
    if (!Number.isInteger(cursor.offset) || cursor.offset < 0)
      throw new OperationError("invalid_data_cursor");
    offset = cursor.offset;
  }
  const limit = Math.min(40, Math.max(1, options.limit ?? 20)),
    selected = items.slice(offset, offset + limit);
  return {
    ...metadata,
    items: selected,
    items_truncated: offset + selected.length < items.length,
    next_cursor:
      offset + selected.length < items.length
        ? btoa(
            JSON.stringify({
              revision: state.revision,
              offset: offset + selected.length,
            }),
          )
        : null,
  };
}
type Invocation = {
  id: string;
  principal_scope: string;
  instance_id: string;
  operation_ref: string;
  fingerprint: string;
  status: string;
  result_json: string | null;
  result_body_key: string | null;
  receipt_json: string | null;
  error: string | null;
  expires_at: number;
};
async function invocationResult(env: Bindings, v: Invocation) {
  if (v.status !== "succeeded") return null;
  if (v.result_body_key) {
    const body = await getBody(env.ARTIFACT_BUCKET, v.result_body_key);
    if (body === null)
      throw new OperationError("operation_result_unavailable", 503);
    return JSON.parse(body);
  }
  return v.result_json ? JSON.parse(v.result_json) : null;
}
const projection = async (env: Bindings, v: Invocation) => ({
  invocation_id: v.id,
  status: v.status,
  result: await invocationResult(env, v),
  persisted: Boolean(v.status === "succeeded" && v.receipt_json),
  receipt:
    v.status === "succeeded" && v.receipt_json
      ? JSON.parse(v.receipt_json)
      : null,
  error: v.error,
});
async function invocation(env: Bindings, id: string) {
  const v = await env.DB.prepare(
    "SELECT * FROM instance_operation_invocations WHERE id=?",
  )
    .bind(id)
    .first<Invocation>();
  if (!v) throw new OperationError("invocation_not_found", 404);
  return v;
}
export async function getInvocation(
  env: Bindings,
  p: OperationPrincipal,
  instanceId: string,
  id: string,
) {
  // Re-authorize with the permission the invocation actually required. A
  // connection downgraded from interact to observe (or a revoked capability)
  // must not be able to read the receipt of a write operation any more.
  const v = await invocation(env, id);
  if (v.instance_id !== instanceId)
    throw new OperationError("invocation_not_found", 404);
  const instance = await instanceCatalog(env, p.userId, instanceId);
  const op = instance.catalog.operations.find(
    (operation) => operation.operation_ref === v.operation_ref,
  );
  if (!op) throw new OperationError("invocation_not_found", 404);
  if (!isDataPortOperation(op))
    await requireMigratedBoardOwner(env, p.userId, instanceId);
  const { authority } = await assertOperationAuthority(
    env,
    p,
    instanceId,
    op,
  );
  if (v.principal_scope !== authority.principalScope)
    throw new OperationError("invocation_not_found", 404);
  if (
    v.expires_at <= now() &&
    ["reserved", "running", "prepared"].includes(v.status)
  ) {
    await env.DB.prepare(
      "UPDATE instance_operation_invocations SET status='failed',error='executor_interrupted',finished_at=? WHERE id=? AND status IN ('reserved','running','prepared')",
    )
      .bind(now(), id)
      .run();
    return projection(env, await invocation(env, id));
  }
  return projection(env, v);
}
/**
 * The consent gate every Protocol operation entry point shares: connection
 * exposure, the account/connection operation permission and the observe/interact
 * capability. Resource-level authorization happens after this, so a read-only
 * account can never reach a write operation and a non-exposed operation cannot
 * be invoked over MCP.
 */
export async function assertOperationAuthority(
  env: Bindings,
  p: OperationPrincipal,
  instanceId: string,
  operation: {
    state: { access: "read" | "read_write" };
    expose: { mcp: boolean };
  },
) {
  if (p.connectionId && !operation.expose.mcp)
    throw new OperationError("operation_reference_stale", 409);
  const { accessLevel, authority } = await authorize(
    env,
    p,
    instanceId,
    operation.state.access === "read_write" ? "interact" : "observe",
  );
  if (accessLevel === "write" && operation.state.access !== "read_write")
    throw new OperationError("instance_consent_required", 403, {
      instance_id: instanceId,
      capability: "operations.observe",
      requestable: true,
    });
  return { accessLevel, authority };
}
export async function invokeOperation(
  env: Bindings,
  p: OperationPrincipal,
  instanceId: string,
  input: {
    operation_ref: string;
    arguments?: unknown;
    idempotency_key: string;
  },
) {
  if (input.arguments === undefined)
    throw new OperationError("operation_invalid_arguments");
  const instance = await instanceCatalog(env, p.userId, instanceId);
  const op = instance.catalog.operations.find(
    (op) =>
      op.operation_ref === input.operation_ref &&
      (!p.connectionId || op.expose.mcp),
  );
  if (!op) throw new OperationError("operation_reference_stale", 409);
  const { grant, authority, accessLevel } = await authorize(
    env,
    p,
    instanceId,
    op.state.access === "read_write" ? "interact" : "observe",
  );
  if (accessLevel === "write" && op.state.access !== "read_write")
    throw new OperationError("instance_consent_required", 403, {
      instance_id: instanceId,
      capability: "operations.observe",
      requestable: true,
    });
  // ato.operations/v2 operations own their state in a DataResource Port. They
  // pass the same instance consent (account MCP level, connection permission,
  // expose.mcp) as v1 before the Resource path runs; that path then enforces the
  // Port/grant/operation intersection and the CAS commit.
  if (isDataPortOperation(op))
    return invokeDataPortOperation(env, p, instanceId, instance.schema_id, op, {
      arguments: input.arguments,
      idempotency_key: input.idempotency_key,
    });
  await requireMigratedBoardOwner(env, p.userId, instanceId);
  if (!/^[\x21-\x7e]{1,128}$/.test(input.idempotency_key))
    throw new OperationError("idempotency_key_required");
  // One canonical copy of the arguments serves the size check, the digest and
  // the Executor request; each extra copy of a 50 MiB payload counts against
  // the Worker's memory limit.
  const canonicalArguments = canonicalJson(input.arguments);
  const argumentBytes = utf8Bytes(canonicalArguments);
  if (argumentBytes > OP_LIMITS.inputBytes)
    throw new OperationError(
      "operation_input_limit",
      413,
      sizeLimitDetails(OP_LIMITS.inputBytes, argumentBytes),
    );
  if (!validateValue(op.input, input.arguments))
    throw new OperationError("operation_invalid_arguments");
  const argsDigest = await sha256OfText(canonicalArguments),
    fingerprint = await operationDigest([op.operation_ref, argsDigest]);
  const id =
    "iop_" +
    (
      await operationDigest([
        authority.invocationScope,
        instanceId,
        input.idempotency_key,
      ])
    ).slice(7);
  await env.DB.prepare(
    `INSERT INTO instance_operation_invocations(id,principal_scope,user_id,grant_id,actor_ref,instance_id,schema_id,catalog_ref,operation_ref,arguments_digest,fingerprint,status,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'reserved',?,?) ON CONFLICT(id) DO NOTHING`,
  )
    .bind(
      id,
      authority.principalScope,
      p.userId,
      grant?.id ?? null,
      authority.actorRef,
      instanceId,
      instance.schema_id,
      instance.catalog_ref,
      op.operation_ref,
      argsDigest,
      fingerprint,
      now(),
      now() + 120,
    )
    .run();
  const prior = await invocation(env, id);
  if (prior.fingerprint !== fingerprint)
    throw new OperationError("operation_idempotency_conflict", 409);
  if (prior.status !== "reserved") return getInvocation(env, p, instanceId, id);
  const state = await readInstanceState(
    createDb(env.DB),
    instanceId,
    env.ARTIFACT_BUCKET,
  );
  const claimed = await env.DB.prepare(
    `UPDATE instance_operation_invocations
     SET status='running',observed_revision=?,observed_generation=?
     WHERE id=? AND status='reserved'
       AND id IN (SELECT id FROM instance_operation_commit_authority)
       AND (
         actor_ref NOT LIKE 'actor:mcp:permission:%'
         OR EXISTS (
           SELECT 1 FROM mcp_instance_permissions p
           WHERE p.user_id=instance_operation_invocations.user_id
             AND p.instance_id=instance_operation_invocations.instance_id
             AND p.access_level IN ('write','full')
             AND p.revoked_at IS NULL
         )
       )`,
  )
    .bind(state.revision, state.generation, id)
    .run();
  if (!claimed.meta.changes) return projection(env, await invocation(env, id));
  let resultBodyKey: string | null = null;
  try {
    if (!env.INSTANCE_OPERATION_EXECUTOR)
      throw new OperationError("operation_executor_unavailable", 503);
    const object = await env.ASSETS_BUCKET.get(
      bundleKey(op.implementation_digest),
    );
    if (!object) throw new OperationError("operation_bundle_unavailable", 503);
    const bundle = JSON.parse(
      new TextDecoder().decode(
        await readBounded(object.body, OP_LIMITS.bundleBytes + 65536),
      ),
    ) as ExecutionBundle;
    if ((await operationDigest(bundle)) !== op.implementation_digest)
      throw new OperationError("operation_bundle_digest_mismatch", 409);
    const safeState = operationState(state.state),
      hiddenKeys = new Set(
        state.state.local_storage
          .filter((e) => !safeState.local_storage.some((s) => s.key === e.key))
          .map((e) => e.key),
      );
    const parts = [
      JSON.stringify({ bundle }),
      '\n{"arguments":',
      canonicalArguments,
      ',"state":',
      JSON.stringify(safeState),
      "}",
    ];
    const length = textPartsLength(parts);
    let requestBody: ReadableStream<Uint8Array> = textPartsStream(parts);
    const Fixed = (
      globalThis as unknown as {
        FixedLengthStream?: new (
          length: number,
        ) => TransformStream<Uint8Array, Uint8Array>;
      }
    ).FixedLengthStream;
    if (Fixed) {
      const fixed = new Fixed(length);
      void requestBody.pipeTo(fixed.writable).catch(() => undefined);
      requestBody = fixed.readable;
    }
    let response: Response;
    try {
      response = await env.INSTANCE_OPERATION_EXECUTOR.fetch(
        "https://operation-executor/invoke",
        {
          method: "POST",
          headers: {
            "content-type": EXECUTOR_INVOCATION_CONTENT_TYPE,
            "content-length": String(length),
          },
          body: requestBody,
        },
      );
    } catch {
      // A service binding call throws when the Executor isolate is terminated
      // (memory or CPU limit) before it can answer.
      throw new OperationError("operation_executor_resource_limit", 422);
    }
    parts.length = 0;
    const framedOutput =
      response.ok &&
      response.headers
        .get("content-type")
        ?.startsWith(EXECUTOR_OUTPUT_CONTENT_TYPE) === true;
    let outputHeader: ExecutorOutputHeader | null = null;
    let body = response.body;
    if (framedOutput && body) {
      // The header line carries byte counts, so an over-limit result or state
      // delta is refused before its body is buffered.
      const head = await readHeaderLine(body);
      outputHeader = head.header;
      body = head.rest;
      if (!outputHeader.shape_ok)
        throw new OperationError("operation_invalid_output", 422);
      if (outputHeader.result_bytes > OP_LIMITS.outputBytes)
        throw new OperationError(
          "operation_output_limit",
          413,
          sizeLimitDetails(OP_LIMITS.outputBytes, outputHeader.result_bytes),
        );
      if (
        outputHeader.operations_bytes >
        OP_LIMITS.stateBytes + OPERATION_BRIDGE_ENVELOPE_BYTES
      )
        throw new OperationError(
          "instance_state_too_large",
          413,
          sizeLimitDetails(OP_LIMITS.stateBytes),
        );
    }
    let responseBytes: Uint8Array;
    try {
      responseBytes = await readBoundedBody(
        body,
        EXECUTOR_OUTPUT_MAX_BYTES + OPERATION_BRIDGE_ENVELOPE_BYTES,
        "operation_output_limit",
        outputHeader
          ? String(
              outputHeader.result_bytes + 1 + outputHeader.operations_bytes,
            )
          : response.headers.get("content-length"),
      );
    } catch (error) {
      if (error instanceof SizeLimitError)
        throw new OperationError(error.code, 413, error.details);
      throw new OperationError("operation_executor_resource_limit", 422);
    }
    let operations: unknown[];
    let result: unknown;
    let resultJson: string;
    let resultBytes: number;
    if (outputHeader) {
      const header = outputHeader!;
      const text = new TextDecoder().decode(responseBytes);
      const resultEnd = text.indexOf("\n");
      if (resultEnd < 0)
        throw new OperationError("operation_executor_resource_limit", 422);
      resultJson = text.slice(0, resultEnd);
      resultBytes = utf8Bytes(resultJson);
      if (resultBytes > OP_LIMITS.outputBytes)
        throw new OperationError(
          "operation_output_limit",
          413,
          sizeLimitDetails(OP_LIMITS.outputBytes, resultBytes),
        );
      const parsedOperations = JSON.parse(text.slice(resultEnd + 1)) as unknown;
      if (!Array.isArray(parsedOperations))
        throw new OperationError("operation_invalid_output", 422);
      operations = parsedOperations;
      result = header.has_result
        ? op.output
          ? JSON.parse(resultJson)
          : undefined
        : undefined;
      if (op.output && !validateValue(op.output, result))
        throw new OperationError("operation_invalid_result", 422);
    } else {
      let executed: {
        output?: { operations?: unknown[]; result?: unknown };
        error?: string;
      };
      try {
        executed = JSON.parse(new TextDecoder().decode(responseBytes));
      } catch {
        // Workers replaces a response with a platform error page when the
        // Executor isolate exceeds its memory or CPU limit.
        throw new OperationError("operation_executor_resource_limit", 422);
      }
      if (!response.ok)
        throw new OperationError(
          executed.error ?? "operation_executor_rejected",
          response.status === 413 ? 413 : 422,
        );
      const output = executed.output;
      if (
        !output ||
        !Array.isArray(output.operations) ||
        Object.keys(output).some((k) => !["operations", "result"].includes(k))
      )
        throw new OperationError("operation_invalid_output", 422);
      operations = output.operations;
      result = output.result;
      resultJson = canonicalJson(output.result ?? null);
      resultBytes = utf8Bytes(resultJson);
      if (resultBytes > OP_LIMITS.outputBytes)
        throw new OperationError(
          "operation_output_limit",
          413,
          sizeLimitDetails(OP_LIMITS.outputBytes, resultBytes),
        );
      if (op.output && !validateValue(op.output, output.result))
        throw new OperationError("operation_invalid_result", 422);
    }
    if (op.state.access === "read" && operations.length)
      throw new OperationError("read_operation_returned_changes", 422);
    await authorize(
      env,
      p,
      instanceId,
      op.state.access === "read_write" ? "interact" : "observe",
    );
    const delta = operations.length
      ? parseStateDelta({
          protocol: "ato.browser-instance-state@1",
          operations,
        })
      : { ok: true as const, value: [] };
    // The persisted invocation error is the only channel a caller sees, so the
    // reason rides in the code itself. Reasons are static labels — never keys
    // or values — a hidden record's contents stay hidden.
    if (!delta.ok)
      throw new OperationError(
        'operation_invalid_delta:invalid_delta_format:' + delta.code,
        422,
      );
    const rejected = delta.value.find(
      (d) =>
        d.kind === "clear" || reservedDataKey(d.key) || hiddenKeys.has(d.key),
    );
    if (rejected)
      throw new OperationError(
        "operation_invalid_delta:" +
          (rejected.kind === "clear"
            ? "clear_not_allowed"
            : reservedDataKey(rejected.key)
              ? "reserved_key"
              : "hidden_key_overwrite"),
        422,
      );
    // An operation may only introduce references to this Instance's own,
    // available Assets — whether it received them as arguments or wrote them.
    const introduced = assetReferencesIn(canonicalArguments);
    for (const d of delta.value)
      if (d.kind === "set")
        for (const ref of assetReferencesIn(d.value)) introduced.add(ref);
    if (introduced.size)
      try {
        await validateOperationAssetReferences(env, {
          instanceId,
          ownerUserId: await instanceOwner(env, instanceId),
          introduced,
          alreadyPresent: assetReferencesIn(state.canonical),
        });
      } catch (error) {
        if (error instanceof InstanceAssetError)
          throw new OperationError(error.code, error.status, error.details);
        throw error;
      }
    if (needsExternalBody(resultBytes)) {
      resultBodyKey = operationResultBodyKey(id);
      await putBody(env.ARTIFACT_BUCKET, resultBodyKey, resultJson);
    }
    const prepared = await env.DB.prepare(
      `UPDATE instance_operation_invocations
       SET status='prepared',result_json=?,result_body_key=?
       WHERE id=? AND status='running'
         AND id IN (SELECT id FROM instance_operation_commit_authority)
         AND (
           actor_ref NOT LIKE 'actor:mcp:permission:%'
           OR EXISTS (
             SELECT 1 FROM mcp_instance_permissions p
             WHERE p.user_id=instance_operation_invocations.user_id
               AND p.instance_id=instance_operation_invocations.instance_id
               AND p.access_level IN ('write','full')
               AND p.revoked_at IS NULL
           )
         )`,
    )
      .bind(resultBodyKey ? null : resultJson, resultBodyKey, id)
      .run();
    if (!prepared.meta.changes) {
      await deleteBodyQuietly(env.ARTIFACT_BUCKET, resultBodyKey);
      return projection(env, await invocation(env, id));
    }
    if (delta.value.length) {
      await authorize(env, p, instanceId, "interact");
      const written = await writeInstanceStateDelta(createDb(env.DB), {
        instanceId,
        operationId: id,
        operationCommitId: id,
        sourceClientId: id,
        generation: state.generation,
        expectedRevision: state.revision,
        schemaId: instance.schema_id,
        accountPermissionUserId:
          authority.kind === "account" ? p.userId : undefined,
        operations: delta.value,
        quotaBytes: accountStorageQuotaBytes(env),
        bodyStore: env.ARTIFACT_BUCKET,
      });
      if (!written.ok)
        throw new OperationError(
          written.code,
          written.code === "instance_state_too_large" ? 413 : 409,
          written.code === "instance_state_too_large"
            ? sizeLimitDetails(OP_LIMITS.stateBytes)
            : undefined,
        );
      await dispatchInstanceStateOutbox(env, instanceId);
    } else {
      await authorize(
        env,
        p,
        instanceId,
        op.state.access === "read_write" ? "interact" : "observe",
      );
      await env.DB.prepare(
        `UPDATE instance_operation_invocations
         SET status='succeeded',finished_at=?
         WHERE id=? AND status='prepared'
           AND (
             actor_ref NOT LIKE 'actor:mcp:permission:%'
             OR EXISTS (
               SELECT 1 FROM mcp_instance_permissions p
               WHERE p.user_id=instance_operation_invocations.user_id
                 AND p.instance_id=instance_operation_invocations.instance_id
                 AND p.access_level IN ('write','full')
                 AND p.revoked_at IS NULL
             )
           )`,
      )
        .bind(now(), id)
        .run();
    }
  } catch (error) {
    const code =
      error instanceof OperationError
        ? error.code
        : "operation_commit_or_executor_failed";
    // A failed invocation never exposes its result; drop an externalized one.
    await deleteBodyQuietly(env.ARTIFACT_BUCKET, resultBodyKey);
    await env.DB.prepare(
      "UPDATE instance_operation_invocations SET status=?,error=?,finished_at=? WHERE id=? AND status IN ('reserved','running','prepared')",
    )
      .bind(
        error instanceof OperationError && error.status === 409
          ? "conflict"
          : "failed",
        code,
        now(),
        id,
      )
      .run();
  }
  return projection(env, await invocation(env, id));
}

/** Reads `<header JSON>\n` from a stream and returns the remaining stream. */
async function readHeaderLine(stream: ReadableStream<Uint8Array>): Promise<{
  header: ExecutorOutputHeader;
  rest: ReadableStream<Uint8Array>;
}> {
  const reader = stream.getReader();
  let buffered = new Uint8Array(0);
  while (true) {
    const next = await reader.read();
    if (next.done)
      throw new OperationError("operation_executor_resource_limit", 422);
    const joined = new Uint8Array(buffered.length + next.value.length);
    joined.set(buffered);
    joined.set(next.value, buffered.length);
    buffered = joined;
    const newline = buffered.indexOf(10);
    if (newline >= 0) {
      const header = JSON.parse(
        new TextDecoder().decode(buffered.subarray(0, newline)),
      ) as ExecutorOutputHeader;
      let first: Uint8Array | null = buffered.subarray(newline + 1);
      const rest = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (first) {
            const chunk = first;
            first = null;
            if (chunk.length) {
              controller.enqueue(chunk);
              return;
            }
          }
          const more = await reader.read();
          if (more.done) controller.close();
          else controller.enqueue(more.value);
        },
        cancel(reason) {
          return reader.cancel(reason);
        },
      });
      return { header, rest };
    }
    if (buffered.length > 64 * 1024)
      throw new OperationError("operation_executor_resource_limit", 422);
  }
}
