import { approvePersonalSlot } from "../services/data_resources/bindings";
import {
  exportDataResource,
  listDataResources,
  resourceDetail,
  renameDataResource,
} from "../services/data_resources/management";
import {
  bindingRequest,
  compatibleResources,
  connectDataPort,
  dataRequirements,
  revokeDataBinding,
} from "../services/data_resources/bindings";
import { Hono, type Context, type MiddlewareHandler } from "hono";
import { z } from "zod";
import type { AppEnv } from "../bindings";
import { requireAuth } from "../middleware/auth";
import {
  isSameOriginRequest,
  trustedAppOrigins,
} from "../middleware/same_origin";
import {
  boundedJson,
  DataResourceError,
  mutationRequest,
  type ResourceContext,
} from "../services/data_resources/contract";
import {
  createRemoteResource,
  createResource,
} from "../services/data_resources/repository";
import { readResourceDocument } from "../services/data_resources/documents";
import {
  approveConnectRequest,
  approveConnectRequestInput,
  denyConnectRequest,
  listAllConnectRequests,
  listConnectRequests,
} from "../services/data_resources/connect_requests";
import { mutateResource } from "../services/data_resources/operations";
import {
  descriptionRequest,
  readResourceDescription,
  setResourceDescription,
} from "../services/data_resources/description";
import {
  deleteResource,
  grantRequest,
  organizationGrantRequest,
  revokeResourceGrant,
  revokeResourceOrganizationGrant,
  setResourceGrant,
  setResourceOrganizationGrant,
} from "../services/data_resources/lifecycle";
import {
  abortBrowserStateMigration,
  browserStateMigrationStatus,
  cutoverBrowserStateMigration,
  prepareBrowserStateMigration,
  preflightBrowserStateMigration,
  rollbackBrowserStateMigration,
} from "../services/data_resources/browser_state_migration";
import { ensureFirstRunResource } from "../services/data_resources/first_run";

/**
 * One composition of the DataResource routes. The entry supplies the
 * credential: the hosted Worker leaves it unset (requireAuth), and the
 * self-hosted entry passes the middleware of its own signed-in session.
 */
export function createDataResourceRoutes(
  options: { auth?: MiddlewareHandler<AppEnv> } = {},
) {
    const routes = new Hono<AppEnv>().basePath("/data-resources");
  routes.use(
    "*",
    async (c, next) => {
      if (c.env.DATA_RESOURCES_ENABLED !== "true")
        return c.json({ error: "not_found" }, 404);
      c.header("Cache-Control", "private, no-store");
      c.header("X-Content-Type-Options", "nosniff");
      await next();
    },
    options.auth ?? requireAuth(),
    async (c, next) => {
      // Protect reads/listings too: an authorized third-party App must use its
      // declared port, not the first-party user's complete Resource directory.
      if (
        !isSameOriginRequest(
          c.req.url,
          c.req.raw.headers,
          trustedAppOrigins(c.env),
        )
      )
        return c.json({ error: "first_party_origin_required" }, 403);
      await next();
    },
  );
  routes.onError((e, c) => {
    if (e instanceof DataResourceError)
      return c.json({ error: e.code }, e.status);
    if (e instanceof z.ZodError)
      return c.json({ error: "invalid_data_request" }, 400);
    console.error("data_resource_request_failed");
    return c.json({ error: "data_resource_unavailable" }, 503);
  });
  const actor = (c: Context<AppEnv>) => ({
    userId: c.get("user")!.id as string,
    sessionId: c.get("session")!.id as string,
  });
  const context = (c: Context<AppEnv>): ResourceContext => ({
    ...actor(c),
    resourceId: c.req.param("resourceId") ?? "",
    kind: "resource",
  });
  const createRequest = z
    .object({
      display_name: z.string().trim().min(1).max(200).optional(),
      // No default: a relay adoption must not carry a document at all, and the
      // hosted path already defaults a missing document to {}.
      document: z.unknown().optional(),
      protocol: z.string().optional(),
      instance_id: z.string().optional(),
      organization_id: z.string().min(1).max(200).optional(),
      /**
       * 'relay' adopts a Coordinator Resource as a pointer. Absent means the
       * existing hosted create, byte for byte.
       */
      authority: z.literal("relay").optional(),
      relay_origin_id: z.string().min(1).max(200).optional(),
      remote_resource_id: z.string().min(1).max(200).optional(),
    })
    .strict();
  routes.post("/", async (c) => {
    const body = createRequest.parse(await boundedJson(c.req.raw));
    if (body.authority === "relay") {
      // Adopting an existing Resource is not creating a second one: an instance
      // or organization owner, a local document or a personal slot would make the
      // pointer describe two things.
      if (
        !body.protocol ||
        !body.relay_origin_id ||
        !body.remote_resource_id ||
        body.document !== undefined ||
        body.instance_id !== undefined ||
        body.organization_id !== undefined
      )
        throw new DataResourceError("invalid_remote_authority_request", 400);
      return c.json(
        await createRemoteResource(c.env.DB, actor(c), {
          relayOriginId: body.relay_origin_id,
          remoteResourceId: body.remote_resource_id,
          protocol: body.protocol,
          displayName: body.display_name,
        }),
        201,
      );
    }
    if (!body.display_name)
      throw new DataResourceError("invalid_display_name", 400);
    return c.json(
      await createResource(c.env.DB, actor(c), {
        displayName: body.display_name,
        document: body.document,
        protocol: body.protocol,
        instanceId: body.instance_id,
        organizationId: body.organization_id,
      }),
      201,
    );
  });
  routes.get("/:resourceId", async (c) =>
    c.json(await readResourceDocument(c.env.DB, context(c))),
  );
  routes.post("/:resourceId/operations", async (c) => {
    const body = mutationRequest.parse(await boundedJson(c.req.raw));
    return c.json(await mutateResource(c.env.DB, context(c), body));
  });
  routes.post("/:resourceId/grants", async (c) =>
    c.json(
      await setResourceGrant(
        c.env.DB,
        context(c),
        grantRequest.parse(await boundedJson(c.req.raw)),
      ),
    ),
  );
  routes.post("/:resourceId/organization-grants", async (c) =>
    c.json(
      await setResourceOrganizationGrant(
        c.env.DB,
        context(c),
        organizationGrantRequest.parse(await boundedJson(c.req.raw)),
      ),
    ),
  );
  routes.delete(
    "/:resourceId/organization-grants/:grantId",
    async (c) => {
      const body = z
        .object({ expected_epoch: z.number().int().nonnegative() })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await revokeResourceOrganizationGrant(c.env.DB, context(c), {
          grant_id: c.req.param("grantId"),
          expected_epoch: body.expected_epoch,
        }),
      );
    },
  );
  routes.delete("/:resourceId/grants/:grantId", async (c) => {
    const body = z
      .object({ expected_epoch: z.number().int().nonnegative() })
      .strict()
      .parse(await boundedJson(c.req.raw));
    await revokeResourceGrant(
      c.env.DB,
      context(c),
      c.req.param("grantId"),
      body.expected_epoch,
    );
    return c.json({ status: "revoked" });
  });
  routes.delete("/:resourceId", async (c) => {
    const body = z
      .object({
        expected_epoch: z.number().int().nonnegative(),
        confirmed_bindings: z.number().int().nonnegative(),
      })
      .strict()
      .parse(await boundedJson(c.req.raw));
    await deleteResource(c.env.DB, context(c), body);
    return c.json({ status: "deleted" });
  });

  routes.get("/instances/:instanceId/requirements", async (c) =>
    c.json(await dataRequirements(c.env.DB, actor(c), c.req.param("instanceId"))),
  );
  // Legacy browser-state migration: preflight reports what would move (counts and
  // a digest, never raw values); prepare stages a Resource from exactly that
  // board. Cutover is a separate fenced step.
  routes.post(
    "/instances/:instanceId/migrations/browser-state/preflight",
    async (c) =>
      c.json(
        await preflightBrowserStateMigration(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
        ),
      ),
  );
  // First run: exactly one independent Resource with an EMPTY board, bound to
  // the app's port. Existing binding / pending migration / unmigrated legacy
  // board are reported instead of creating a second Resource.
  routes.post(
    "/instances/:instanceId/first-run",
    async (c) => {
      const input = z
        .object({
          port: z.string().min(1).max(64),
          display_name: z.string().trim().min(1).max(200).optional(),
        })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await ensureFirstRunResource(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          input,
        ),
        201,
      );
    },
  );
  routes.get(
    "/instances/:instanceId/migrations/browser-state",
    async (c) =>
      c.json(
        await browserStateMigrationStatus(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
        ),
      ),
  );
  routes.post(
    "/instances/:instanceId/migrations/browser-state/cutover",
    async (c) => {
      const input = z
        .object({
          migration_id: z.string().min(1).max(200),
          expected_state_revision: z.number().int().nonnegative(),
          expected_resource_revision: z.number().int().positive(),
        })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await cutoverBrowserStateMigration(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          input,
        ),
      );
    },
  );
  routes.post(
    "/instances/:instanceId/migrations/browser-state/rollback",
    async (c) => {
      const input = z
        .object({
          migration_id: z.string().min(1).max(200),
          confirm_divergence: z.boolean().optional(),
        })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await rollbackBrowserStateMigration(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          input,
        ),
      );
    },
  );
  // Abort a staged (never cut over) migration so a wedged instance can prepare
  // again: the unique active index frees on 'aborted'. A migration that HAS cut
  // over must go through rollback instead — abort cannot restore authority
  // without discarding the Resource writes the cutover made real.
  routes.post(
    "/instances/:instanceId/migrations/browser-state/abort",
    async (c) => {
      const input = z
        .object({ migration_id: z.string().min(1).max(200).optional() })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await abortBrowserStateMigration(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          input,
        ),
      );
    },
  );
  routes.post(
    "/instances/:instanceId/migrations/browser-state/prepare",
    async (c) => {
      const input = z
        .object({
          display_name: z.string().trim().min(1).max(200).optional(),
          resource_id: z.string().min(1).max(200).optional(),
        })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await prepareBrowserStateMigration(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          input,
        ),
        201,
      );
    },
  );
  routes.get(
    "/instances/:instanceId/ports/:port/candidates",
    async (c) =>
      c.json(
        await compatibleResources(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("port"),
          z.enum(["read", "read_write"]).parse(c.req.query("access") ?? "read"),
          z
            .string()
            .max(200)
            .parse(c.req.query("after") ?? ""),
        ),
      ),
  );
  routes.get("/connect-requests", async (c) =>
    c.json(await listAllConnectRequests(c.env.DB, actor(c))),
  );
  routes.get(
    "/instances/:instanceId/connect-requests",
    async (c) =>
      c.json(
        await listConnectRequests(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
        ),
      ),
  );
  routes.post(
    "/instances/:instanceId/connect-requests/:requestId/approve",
    async (c) =>
      c.json(
        await approveConnectRequest(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("requestId"),
          approveConnectRequestInput.parse(await boundedJson(c.req.raw)),
        ),
      ),
  );
  routes.post(
    "/instances/:instanceId/connect-requests/:requestId/deny",
    async (c) =>
      c.json(
        await denyConnectRequest(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("requestId"),
        ),
      ),
  );
  routes.post(
    "/instances/:instanceId/ports/:port/bindings",
    async (c) =>
      c.json(
        await connectDataPort(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("port"),
          bindingRequest.parse(await boundedJson(c.req.raw)),
        ),
        201,
      ),
  );
  routes.delete(
    "/instances/:instanceId/bindings/:bindingId",
    async (c) => {
      const input = z
        .object({ binding_epoch: z.number().int().nonnegative() })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await revokeDataBinding(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("bindingId"),
          input.binding_epoch,
        ),
      );
    },
  );

  const listQuery = z
    .object({
      after: z.string().max(4096).optional(),
      limit: z.coerce.number().int().min(1).max(100).optional(),
      q: z.string().trim().max(200).optional(),
      owner: z.enum(["personal", "organization", "shared", "remote"]).optional(),
      protocol: z.string().trim().min(1).max(200).optional(),
      sort: z.enum(["updated_desc", "name_asc"]).optional(),
      internal: z.enum(["true", "false"]).optional(),
    })
    .strip();
  routes.get("/", async (c) => {
    const parsed = listQuery.safeParse(c.req.query());
    if (!parsed.success)
      throw new DataResourceError("invalid_list_query", 400);
    const query = parsed.data;
    return c.json(
      await listDataResources(
        c.env.DB,
        actor(c),
        {
          after: query.after,
          limit: query.limit,
          q: query.q,
          // Each value is the Explorer's own filter: `shared` is 共有データ
          // (what another person or the team shared with the viewer) and
          // `remote` stays the narrower authority-kind view.
          owner: query.owner,
          protocol: query.protocol,
          sort: query.sort,
        },
        query.internal === "true",
      ),
    );
  });
  routes.get("/:resourceId/details", async (c) =>
    c.json(await resourceDetail(c.env.DB, context(c))),
  );
  // The description is prose ABOUT the data, so reading it needs what reading
  // the data needs, and changing it needs manage — write access to a document is
  // not permission to rewrite what that document claims to be.
  routes.get("/:resourceId/description", async (c) =>
    c.json(await readResourceDescription(c.env.DB, context(c))),
  );
  routes.put("/:resourceId/description", async (c) =>
    c.json(
      await setResourceDescription(
        c.env.DB,
        context(c),
        descriptionRequest.parse(await boundedJson(c.req.raw)),
      ),
    ),
  );
  routes.get("/:resourceId/export", async (c) => {
    const bytes = await exportDataResource(c.env.DB, context(c));
    return new Response(bytes, {
      headers: {
        "content-type": "application/zip",
        "content-disposition": 'attachment; filename="data-resource.zip"',
        "cache-control": "private, no-store",
      },
    });
  });
  routes.patch("/:resourceId", async (c) => {
    const input = z
      .object({
        display_name: z.string().trim().min(1).max(200),
        expected_epoch: z.number().int().nonnegative(),
      })
      .strict()
      .parse(await boundedJson(c.req.raw));
    return c.json(
      await renameDataResource(
        c.env.DB,
        context(c),
        input.display_name,
        input.expected_epoch,
      ),
    );
  });

  routes.post(
    "/instances/:instanceId/personal/:slot/approve",
    async (c) => {
      const input = z
        .object({
          schema_id: z.string(),
          resource_id: z.string(),
          expected_epoch: z.number().int().nonnegative(),
        })
        .strict()
        .parse(await boundedJson(c.req.raw));
      return c.json(
        await approvePersonalSlot(
          c.env.DB,
          actor(c),
          c.req.param("instanceId"),
          c.req.param("slot"),
          input,
        ),
      );
    },
  );
  return routes;
}

/** The hosted composition: the credential is the ordinary management session. */
export const dataResourceRoutes = createDataResourceRoutes();