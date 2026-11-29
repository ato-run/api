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
  type ResourceActor,
} from "../services/data_resources/contract";
import {
  explorerContents,
  explorerCreateFolder,
  explorerDeleteFolder,
  explorerListFolders,
  explorerPlaceResource,
  explorerResourceApps,
  explorerRoots,
  explorerSearch,
  explorerSetDefaultApp,
  explorerUpdateFolder,
} from "../services/data_resources/explorer_folders";

/**
 * The Data Explorer's API (`/v1/data-explorer`): the folder tree of each owner
 * scope, the contents of a folder, search, placement of a Resource, and the
 * default App a person opens it with.
 *
 * One composition, exactly like the DataResource routes: the hosted Worker
 * leaves `auth` unset (requireAuth), and the self-hosted Coordinator passes the
 * middleware of its own signed-in session. The service behind it is the same
 * module on both, and neither entry lets a third-party App origin use this
 * directory.
 */
export function createDataExplorerRoutes(
  options: { auth?: MiddlewareHandler<AppEnv> } = {},
) {
  const routes = new Hono<AppEnv>().basePath("/data-explorer");
  routes.use(
    "*",
    async (c, next) => {
      // The Explorer arranges the DataResource directory; it is served exactly
      // where that directory is.
      if (c.env.DATA_RESOURCES_ENABLED !== "true")
        return c.json({ error: "not_found" }, 404);
      c.header("Cache-Control", "private, no-store");
      c.header("X-Content-Type-Options", "nosniff");
      await next();
    },
    options.auth ?? requireAuth(),
    async (c, next) => {
      // Reads too: a delegated App must use its declared Port, never the
      // person's whole Explorer directory.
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
    console.error("data_explorer_request_failed");
    return c.json({ error: "data_resource_unavailable" }, 503);
  });
  const actor = (c: Context<AppEnv>): ResourceActor => ({
    userId: c.get("user")!.id as string,
    sessionId: c.get("session")!.id as string,
  });
  /** A scope is required, and it is parsed by the service (invalid_scope). */
  const scopeOf = (c: Context<AppEnv>): string => {
    const scope = c.req.query("scope");
    if (typeof scope !== "string" || scope.length < 1 || scope.length > 200)
      throw new DataResourceError("invalid_scope", 400);
    return scope;
  };
  const folderId = z.string().min(1).max(200);
  const contentsQuery = z
    .object({
      after: z.string().max(4096).optional(),
      limit: z.coerce.number().int().min(1).max(100).optional(),
      sort: z.enum(["updated_desc", "name_asc"]).optional(),
    })
    .strip();
  const createFolderRequest = z
    .object({
      scope: z.string().min(1).max(200),
      parent_id: folderId.nullable().optional(),
      name: z.string(),
    })
    .strict();
  const updateFolderRequest = z
    .object({
      name: z.string().optional(),
      parent_id: folderId.nullable().optional(),
    })
    .strict()
    .refine(
      (value) => value.name !== undefined || value.parent_id !== undefined,
      { message: "empty_folder_update" },
    );
  const placementRequest = z
    .object({ folder_id: folderId.nullable() })
    .strict();
  const defaultAppRequest = z
    .object({ instance_id: z.string().min(1).max(200).nullable() })
    .strict();

  routes.get("/roots", async (c) =>
    c.json(await explorerRoots(c.env.DB, actor(c))),
  );
  routes.get("/folders", async (c) =>
    c.json(await explorerListFolders(c.env.DB, actor(c), scopeOf(c))),
  );
  routes.get("/contents", async (c) => {
    const scope = scopeOf(c);
    const parsed = contentsQuery.safeParse(c.req.query());
    if (!parsed.success)
      throw new DataResourceError("invalid_list_query", 400);
    return c.json(
      await explorerContents(c.env.DB, actor(c), {
        scope,
        folder: c.req.query("folder") || null,
        after: parsed.data.after,
        limit: parsed.data.limit,
        sort: parsed.data.sort,
      }),
    );
  });
  routes.get("/search", async (c) => {
    const query = c.req.query("q");
    if (typeof query !== "string")
      throw new DataResourceError("invalid_search_query", 400);
    return c.json(await explorerSearch(c.env.DB, actor(c), query));
  });
  routes.post("/folders", async (c) => {
    const body = createFolderRequest.parse(await boundedJson(c.req.raw));
    return c.json(
      await explorerCreateFolder(c.env.DB, actor(c), {
        scope: body.scope,
        parent_id: body.parent_id ?? null,
        name: body.name,
      }),
      201,
    );
  });
  routes.patch("/folders/:folderId", async (c) => {
    const body = updateFolderRequest.parse(await boundedJson(c.req.raw));
    return c.json(
      await explorerUpdateFolder(c.env.DB, actor(c), c.req.param("folderId"), {
        name: body.name,
        parent_id: body.parent_id,
      }),
    );
  });
  routes.delete("/folders/:folderId", async (c) =>
    c.json(await explorerDeleteFolder(c.env.DB, actor(c), c.req.param("folderId"))),
  );
  routes.put("/placements/:resourceId", async (c) => {
    const body = placementRequest.parse(await boundedJson(c.req.raw));
    return c.json(
      await explorerPlaceResource(
        c.env.DB,
        actor(c),
        c.req.param("resourceId"),
        body.folder_id,
      ),
    );
  });
  routes.get("/resources/:resourceId/apps", async (c) =>
    c.json(
      await explorerResourceApps(c.env.DB, actor(c), c.req.param("resourceId")),
    ),
  );
  routes.put("/resources/:resourceId/default-app", async (c) => {
    const body = defaultAppRequest.parse(await boundedJson(c.req.raw));
    return c.json(
      await explorerSetDefaultApp(
        c.env.DB,
        actor(c),
        c.req.param("resourceId"),
        body.instance_id,
      ),
    );
  });
  return routes;
}

/** The hosted composition: the credential is the ordinary management session. */
export const dataExplorerRoutes = createDataExplorerRoutes();
