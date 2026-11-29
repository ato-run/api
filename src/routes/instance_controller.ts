import { DataResourceError, mutationRequest } from "../services/data_resources/contract";
import { dataRequirements, readDataPort, mutateDataPort } from "../services/data_resources/bindings";
import { invokeConsumerProtocolOperation } from "../services/data_resources/protocol_registry";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { z } from "zod";
import { bodyLimit } from "hono/body-limit";
import type { AppEnv } from "../bindings";
import { requireAuth } from "../middleware/auth";
import { requireManagementAuth } from "../middleware/management_oauth";
import { requireSameOriginForAppMutations } from "../middleware/same_origin";
import { setPrivateNoStore } from "../http_cache";
import {
  csrf,
  OAuthError,
  type Scope,
} from "../services/management_oauth/core";
import { OperationError } from "../services/instance_operations/declaration";
import {
  DATA_READ_CURSOR_MAX_CHARS,
  dataReadMaxBytesSchema,
} from "../services/instance_operations/data_read";
import { OPERATION_BRIDGE_REQUEST_MAX_BYTES } from "../services/instance_limits";
import {
  completeInstanceAssetUpload,
  deleteInstanceAsset,
  getInstanceAsset,
  InstanceAssetError,
  listInstanceAssets,
  requestInstanceAssetUpload,
} from "../services/instance_assets/service";
import { assetActorForMcp } from "../services/instance_assets/access";
import {
  decideInstanceAccessRequest,
  INSTANCE_CAPABILITIES,
  instanceAccessRequestContext,
  instanceAccessRequestStatus,
  createInstanceAccessRequest,
  listInstanceDataAccess,
  setInstanceDataAccess,
  type InstanceCapability,
} from "../services/instance_operations/access";
import {
  consentContext,
  dataConsentContext,
  grantDataRead,
  grantOperations,
  listOperations,
  invokeOperation,
  getInvocation,
  instanceData,
  type OperationPrincipal,
} from "../services/instance_operations/service";

/** The hosted Asset upload request, shared by the hosted-only Asset routes. */
export const assetUploadRequestSchema = z
  .object({
    filename: z.string().min(1).max(1024),
    content_type: z.string().min(1).max(255),
    byte_size: z.number().int().min(0),
    checksum_sha256: z.string().max(80).optional(),
    purpose: z.string().max(64).optional(),
  })
  .strict();

/** What one entry serves in addition to the controller itself. */
export type InstanceControllerOptions = {
  /**
   * Serve the hosted-only consent and Instance access-request routes. They are
   * the hosted management-MCP authorization surface; an entry without them
   * leaves them unmounted instead of answering a proxied 404.
   */
  hostedSurface?: boolean;
  /**
   * Serve the Instance Asset routes. They need the hosted signed-upload
   * bindings (INSTANCE_ASSETS_BUCKET), which a self-hosted installation does
   * not have; an entry that serves the consent surface without those bindings
   * passes false so they are absent rather than always refusing.
   */
  assetsSurface?: boolean;
  /** Authenticates a request to the controller itself. Default: the management OAuth bearer. */
  controllerAuth?: MiddlewareHandler<AppEnv>;
  /** Authenticates a data-port document mutation. Default: the management OAuth bearer. */
  dataPortWriteAuth?: MiddlewareHandler<AppEnv>;
  /** The principal one controller request acts as. Default: the MCP delegation. */
  principal?: (c: Context<AppEnv>) => OperationPrincipal;
};

/**
 * The Instance Controller's routes.
 *
 * The hosted Worker and the self-hosted Coordinator mount this one definition:
 * only the credential, the principal it resolves to and the hosted-only extras
 * differ. The operation catalog, operation invocation, invocation status,
 * saved data and Data Port handling below stay one implementation over one set
 * of services, so REST and MCP cannot disagree about what an account may do.
 *
 * The hosted controller is reached behind the management-MCP OAuth delegation
 * and asks that connection for each Instance's consent. A self-hosted
 * installation has no OAuth authorization server and no per-connection
 * consent; there the account's own session is the authority, and the entry
 * passes a principal saying so (see selfhost/instance-controller.ts).
 */
export function createInstanceControllerRoutes(
  options: InstanceControllerOptions = {},
): Hono<AppEnv> {
  const r = new Hono<AppEnv>();
  // Hosted-only routes register here so the shared code below stays one
  // definition instead of being duplicated per entry.
  const hostedOnly = (options.hostedSurface ?? true) ? r : new Hono<AppEnv>();
  const assetRoutes =
    (options.assetsSurface ?? options.hostedSurface ?? true)
      ? r
      : new Hono<AppEnv>();
  const controllerAuth =
    options.controllerAuth ?? requireManagementAuth("apps:read");
  const dataPortWriteAuth =
    options.dataPortWriteAuth ?? requireManagementAuth("apps:write");
  const principal =
    options.principal ??
    ((c: Context<AppEnv>): OperationPrincipal => ({
      userId: c.get("user")!.id,
      connectionId: c.get("mcpDelegation")!.connectionId,
      clientId: c.get("mcpDelegation")!.clientId,
      scopes: c.get("mcpDelegation")!.scopes as Scope[],
    }));
  r.onError((error, c) => {
  if (error instanceof DataResourceError) return c.json({error:error.code},error.status);
  if (error instanceof InstanceAssetError)
    return c.json({ error: error.code, ...error.details }, error.status);
  if (error instanceof OperationError || error instanceof OAuthError)
    return c.json(
      {
        error: error.code,
        ...(error instanceof OperationError ? error.details : {}),
      },
      error.status,
    );
  if (error instanceof z.ZodError)
    return c.json({ error: "invalid_input" }, 400);
  throw error;
});
const consentPath = "/connections/mcp/:connectionId/instances/:instanceId";
hostedOnly.use(
  consentPath,
  bodyLimit({ maxSize: 4096 }),
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
const csrfId = (v: {
  connection_id: string;
  instance_id: string;
  schema_id: string;
  catalog_ref: string;
}) =>
  `state-operation:${v.connection_id}:${v.instance_id}:${v.schema_id}:${v.catalog_ref}`;
const dataCsrfId = (connectionId: string, instanceId: string) =>
  `state-data:${connectionId}:${instanceId}`;
hostedOnly.get(consentPath, async (c) => {
  const v = await consentContext(
    c.env,
    c.get("user")!.id,
    c.req.param("connectionId"),
    c.req.param("instanceId"),
  );
  return c.json({
    connection_id: v.connection_id,
    instance_id: v.instance_id,
    schema_id: v.schema_id,
    catalog_ref: v.catalog_ref,
    title: v.title,
    client_name: v.client_name,
    operations: v.operations,
    account_email: c.get("user")!.email,
    csrf_token: await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      csrfId(v),
    ),
  });
});
hostedOnly.post(consentPath, async (c) => {
  const input = z
    .object({
      schema_id: z.string(),
      catalog_ref: z.string(),
      mode: z.enum(["observe", "interact"]),
      data_read: z.boolean(),
      csrf_token: z.string(),
    })
    .strict()
    .parse(await c.req.json());
  const context = await consentContext(
    c.env,
    c.get("user")!.id,
    c.req.param("connectionId"),
    c.req.param("instanceId"),
  );
  if (
    input.csrf_token !==
    (await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      csrfId(context),
    ))
  )
    throw new OperationError("invalid_csrf_token", 403);
  return c.json(
    {
      grant: await grantOperations(
        c.env,
        { userId: c.get("user")!.id },
        c.req.param("connectionId"),
        c.req.param("instanceId"),
        input,
      ),
    },
    201,
  );
});
hostedOnly.delete(consentPath, async (c) => {
  await consentContext(
    c.env,
    c.get("user")!.id,
    c.req.param("connectionId"),
    c.req.param("instanceId"),
  );
  await c.env.DB.prepare(
    "UPDATE instance_operation_grants SET revoked_at=unixepoch() WHERE connection_id=? AND instance_id=? AND revoked_at IS NULL",
  )
    .bind(c.req.param("connectionId"), c.req.param("instanceId"))
    .run();
  return c.json({ status: "revoked" });
});
const dataConsentPath =
  "/connections/mcp/:connectionId/instances/:instanceId/data";
hostedOnly.use(
  "/connections/mcp/:connectionId/instance-access",
  bodyLimit({ maxSize: 4096 }),
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
hostedOnly.use(
  "/connections/mcp/:connectionId/instance-access/*",
  bodyLimit({ maxSize: 4096 }),
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
hostedOnly.get("/connections/mcp/:connectionId/instance-access", async (c) => {
  setPrivateNoStore(c);
  return c.json(
    await listInstanceDataAccess(
      c.env,
      c.get("user")!.id,
      c.req.param("connectionId"),
    ),
  );
});
hostedOnly.put(
  "/connections/mcp/:connectionId/instance-access/:instanceId",
  async (c) => {
    setPrivateNoStore(c);
    const input = z
      .object({ saved_data_read: z.boolean() })
      .strict()
      .parse(await c.req.json());
    return c.json(
      await setInstanceDataAccess(
        c.env,
        c.get("user")!.id,
        c.req.param("connectionId"),
        c.req.param("instanceId"),
        input.saved_data_read,
      ),
    );
  },
);
hostedOnly.use(
  dataConsentPath,
  bodyLimit({ maxSize: 4096 }),
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
hostedOnly.get(dataConsentPath, async (c) => {
  const v = await dataConsentContext(
    c.env,
    c.get("user")!.id,
    c.req.param("connectionId"),
    c.req.param("instanceId"),
  );
  return c.json({
    connection_id: v.connection_id,
    instance_id: v.instance_id,
    title: v.title,
    client_name: v.client_name,
    capability: "saved_data.read",
    account_email: c.get("user")!.email,
    csrf_token: await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      dataCsrfId(v.connection_id, v.instance_id),
    ),
  });
});
hostedOnly.post(dataConsentPath, async (c) => {
  const input = z
    .object({ csrf_token: z.string() })
    .strict()
    .parse(await c.req.json());
  const connectionId = c.req.param("connectionId"),
    instanceId = c.req.param("instanceId"),
    context = await dataConsentContext(
      c.env,
      c.get("user")!.id,
      connectionId,
      instanceId,
    );
  if (
    input.csrf_token !==
    (await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      dataCsrfId(context.connection_id, context.instance_id),
    ))
  )
    throw new OperationError("invalid_csrf_token", 403);
  return c.json(
    {
      grant: await grantDataRead(
        c.env,
        c.get("user")!.id,
        connectionId,
        instanceId,
      ),
    },
    201,
  );
});
hostedOnly.delete(dataConsentPath, async (c) => {
  const connectionId = c.req.param("connectionId"),
    instanceId = c.req.param("instanceId");
  await dataConsentContext(c.env, c.get("user")!.id, connectionId, instanceId);
  await c.env.DB.prepare(
    "UPDATE mcp_instance_access_grants SET revoked_at=unixepoch() WHERE user_id=? AND instance_id=? AND capability='saved_data.read' AND revoked_at IS NULL",
  )
    .bind(c.get("user")!.id, instanceId)
    .run();
  return c.json({ status: "revoked" });
});
r.use(
  "/instance-controllers/*",
  // Data ports keep the Data Resource document bound; every other controller
  // route carries at most one Operation Bridge payload.
  (c, next) => {
    const dataPort = /^(?:\/v1)?\/instance-controllers\/[^/]+\/data-ports\//.test(
      c.req.path,
    );
    if (dataPort) return bodyLimit({ maxSize: 1024 * 1024 + 16384 })(c, next);
    return bodyLimit({
      maxSize: OPERATION_BRIDGE_REQUEST_MAX_BYTES,
      onError: (c) =>
        c.json(
          {
            error: "operation_request_too_large",
            limit_bytes: OPERATION_BRIDGE_REQUEST_MAX_BYTES,
          },
          413,
        ),
    })(c, next);
  },
  controllerAuth,
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
);
hostedOnly.get("/instance-controllers/access-requests/:requestId", async (c) => {
  const p = principal(c);
  return c.json(
    await instanceAccessRequestStatus(
      c.env,
      p.userId,
      c.req.param("requestId"),
      p.connectionId,
    ),
  );
});
hostedOnly.post("/instance-controllers/:instanceId/access", async (c) => {
  const input = z
    .object({
      capabilities: z
        .array(z.enum(INSTANCE_CAPABILITIES))
        .min(1)
        .max(INSTANCE_CAPABILITIES.length)
        .default(["saved_data.read"]),
    })
    .strict()
    .parse(await c.req.json());
  return c.json(
    await createInstanceAccessRequest(
      c.env,
      principal(c),
      c.req.param("instanceId"),
      input.capabilities as InstanceCapability[],
    ),
    201,
  );
});
hostedOnly.post("/instance-controllers/:instanceId/data-access", async (c) =>
  c.json(
    await createInstanceAccessRequest(
      c.env,
      principal(c),
      c.req.param("instanceId"),
      ["saved_data.read"],
      "settings",
    ),
    201,
  ),
);
r.get("/instance-controllers/:instanceId/operations", async (c) =>
  c.json(await listOperations(c.env, principal(c), c.req.param("instanceId"))),
);
r.post("/instance-controllers/:instanceId/data-ports/:portName/invoke", async (c) => {
  if (c.env.DATA_RESOURCES_ENABLED !== "true")
    return c.json({ error: "not_found" }, 404);
  const input = z
    .object({
      operation: z.string().min(1).max(64),
      arguments: z.unknown(),
      idempotency_key: z.string(),
    })
    .strict()
    .parse(await c.req.json());
  return c.json(
    await invokeConsumerProtocolOperation(
      c.env,
      principal(c),
      c.req.param("instanceId"),
      { port: c.req.param("portName"), ...input },
    ),
  );
});
r.post("/instance-controllers/:instanceId/invoke", async (c) => {
  const input = z
    .object({
      operation_ref: z.string(),
      arguments: z.unknown(),
      idempotency_key: z.string(),
    })
    .strict()
    .parse(await c.req.json());
  return c.json(
    await invokeOperation(
      c.env,
      principal(c),
      c.req.param("instanceId"),
      input,
    ),
  );
});
r.get(
  "/instance-controllers/:instanceId/invocations/:invocationId",
  async (c) =>
    c.json(
      await getInvocation(
        c.env,
        principal(c),
        c.req.param("instanceId"),
        c.req.param("invocationId"),
      ),
    ),
);
r.get("/instance-controllers/:instanceId/data", async (c) => {
  const options = z
    .object({
      cursor: z.string().max(DATA_READ_CURSOR_MAX_CHARS).optional(),
      limit: z.coerce.number().int().min(1).max(40).optional(),
      item_id: z.string().min(1).max(1024).optional(),
      max_bytes: z.coerce.number().pipe(dataReadMaxBytesSchema).optional(),
    })
    .strict()
    .parse(c.req.query());
  return c.json(
    await instanceData(c.env, principal(c), c.req.param("instanceId"), options),
  );
});

// ── Instance Assets ────────────────────────────────────────────────────────
assetRoutes.post("/instance-controllers/:instanceId/assets/uploads", async (c) => {
  const input = assetUploadRequestSchema.parse(await c.req.json());
  const actor = await assetActorForMcp(
    c.env,
    principal(c),
    c.req.param("instanceId"),
    "write",
  );
  return c.json(await requestInstanceAssetUpload(c.env, actor, input), 201);
});
assetRoutes.post(
  "/instance-controllers/:instanceId/assets/:assetId/complete",
  async (c) => {
    const actor = await assetActorForMcp(
      c.env,
      principal(c),
      c.req.param("instanceId"),
      "write",
    );
    return c.json(
      await completeInstanceAssetUpload(c.env, actor, c.req.param("assetId")),
    );
  },
);
assetRoutes.get("/instance-controllers/:instanceId/assets", async (c) => {
  const options = z
    .object({
      cursor: z.string().max(64).optional(),
      limit: z.coerce.number().int().min(1).max(100).optional(),
      status: z.enum(["available", "pending"]).optional(),
    })
    .strict()
    .parse(c.req.query());
  const actor = await assetActorForMcp(
    c.env,
    principal(c),
    c.req.param("instanceId"),
    "read",
  );
  return c.json(await listInstanceAssets(c.env, actor, options));
});
assetRoutes.get("/instance-controllers/:instanceId/assets/:assetId", async (c) => {
  const actor = await assetActorForMcp(
    c.env,
    principal(c),
    c.req.param("instanceId"),
    "read",
  );
  return c.json(
    await getInstanceAsset(c.env, actor, c.req.param("assetId"), {
      downloadUrl: true,
    }),
  );
});
assetRoutes.delete("/instance-controllers/:instanceId/assets/:assetId", async (c) => {
  const actor = await assetActorForMcp(
    c.env,
    principal(c),
    c.req.param("instanceId"),
    "write",
  );
  return c.json(
    await deleteInstanceAsset(c.env, actor, c.req.param("assetId")),
  );
});

const instanceAccessRequestPath = "/instance-access/requests/:requestId";
hostedOnly.use(
  instanceAccessRequestPath,
  bodyLimit({ maxSize: 4096 }),
  requireAuth(),
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
);
hostedOnly.get(instanceAccessRequestPath, async (c) => {
  const value = await instanceAccessRequestContext(
    c.env,
    c.get("user")!.id,
    c.req.param("requestId"),
  );
  return c.json({
    ...value,
    account_email: c.get("user")!.email,
    csrf_token: await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      `instance-access:${value.request_id}`,
    ),
  });
});
hostedOnly.post(instanceAccessRequestPath, async (c) => {
  const input = z
    .object({
      approve: z.boolean(),
      csrf_token: z.string(),
      access_level: z.enum(["no", "read", "write", "full"]).optional(),
      expected_version: z.number().int().nonnegative().optional(),
      expected_catalog_ref: z.string().max(256).nullable().optional(),
    })
    .strict()
    .refine(
      (v) =>
        !v.approve ||
        (v.access_level !== undefined &&
          v.expected_version !== undefined &&
          v.expected_catalog_ref !== undefined),
    )
    .parse(await c.req.json());
  const requestId = c.req.param("requestId"),
    value = await instanceAccessRequestContext(
      c.env,
      c.get("user")!.id,
      requestId,
    );
  if (
    input.csrf_token !==
    (await csrf(
      c.env,
      c.get("user")!.id,
      c.get("session")!.id,
      `instance-access:${value.request_id}`,
    ))
  )
    throw new OperationError("invalid_csrf_token", 403);
  return c.json(
    await decideInstanceAccessRequest(
      c.env,
      c.get("user")!.id,
      requestId,
      input.approve,
      input.approve
        ? {
            access_level: input.access_level!,
            expected_version: input.expected_version!,
            expected_catalog_ref: input.expected_catalog_ref!,
          }
        : undefined,
    ),
  );
});

const portPath='/instance-controllers/:instanceId/data-ports/:port';
r.get(portPath,async c=>{
 if(c.env.DATA_RESOURCES_ENABLED!=='true')return c.json({error:'not_found'},404);
 const p=principal(c),id=c.req.param('instanceId');
 const requirements=await dataRequirements(c.env.DB,p,id);
 return c.json(await readDataPort(c.env.DB,p,id,requirements.schema_id,c.req.param('port')));
});
r.post('/instance-controllers/:instanceId/data-ports/:port/operations',dataPortWriteAuth,async c=>{
 if(c.env.DATA_RESOURCES_ENABLED!=='true')return c.json({error:'not_found'},404);
 const input=mutationRequest.parse(await c.req.json()),p=principal(c),id=c.req.param('instanceId');
 const requirements=await dataRequirements(c.env.DB,p,id);
 return c.json(await mutateDataPort(c.env.DB,p,id,requirements.schema_id,c.req.param('port'),input));
});
  return r;
}

/** The hosted entry's Instance Controller routes. */
export const instanceControllerRoutes = createInstanceControllerRoutes();
