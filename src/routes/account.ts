/**
 * Account-scoped routes the open-source Coordinator also serves: the
 * account-level MCP app permissions. The hosted platform's account surface
 * (Managed Cloud usage, profile writes) lives in `src/platform/account_routes.ts`.
 */

import { Hono } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";

import type { AppEnv } from "../bindings";
import { requireAuth } from "../middleware/auth";
import { setPrivateNoStore } from "../http_cache";
import {
  getMcpInstancePermission,
  listMcpInstanceDataAccess,
  setMcpInstancePermission,
} from "../services/instance_operations/access";
import { OperationError } from "../services/instance_operations/declaration";

/**
 * Account-level MCP app permissions: what every AI connection of this account
 * may do with each App. Kept as its own router because the self-hosted
 * Coordinator serves exactly this account surface - its web has the same
 * Settings page and connect-time consent - while the rest of the account
 * surface (Managed Cloud usage, profile writes) is the hosted platform's.
 *
 * Session only: requireAuth() refuses an MCP OAuth access token here (it is
 * not a browser session), exactly as the hosted Worker does, so an AI cannot
 * widen its own permissions.
 *
 * The cross-origin guard is the mounting entry's: hosted applies
 * requireTrustedOriginForCookieAuth() to every /v1/account route above, and a
 * self-hosted deployment - whose web is the API's own origin, so its browser
 * requests carry no Origin on reads - applies its same-origin rule to writes
 * instead. Keeping it out of this router is what lets both mount the same
 * handlers without one deployment inheriting the other's cookie policy.
 */
export const accountMcpPermissionRoutes = new Hono<AppEnv>()
  .onError((error, c) => {
    if (error instanceof OperationError)
      return c.json(
        { error: error.code, ...(error.details ?? {}) },
        error.status,
      );
    throw error;
  })
  .use("*", async (c, next) => {
    setPrivateNoStore(c);
    await next();
  })
  .get("/mcp-permissions", requireAuth(), async (c) => {
    const user = c.get("user");
    if (!user) return c.json({ error: "auth_required" }, 401);
    return c.json(await listMcpInstanceDataAccess(c.env, user.id));
  })
  .get("/mcp-permissions/:instanceId", requireAuth(), async (c) => {
    return c.json(
      await getMcpInstancePermission(
        c.env,
        c.get("user")!.id,
        c.req.param("instanceId"),
      ),
    );
  })
  .put(
    "/mcp-permissions/:instanceId",
    requireAuth(),
    zValidator(
      "json",
      z
        .object({
          access_level: z.enum(["no", "read", "write", "full"]),
          expected_version: z.number().int().nonnegative().optional(),
          expected_catalog_ref: z.string().max(256).nullable().optional(),
        })
        .strict(),
    ),
    async (c) => {
      const user = c.get("user");
      if (!user) return c.json({ error: "auth_required" }, 401);
      const input = c.req.valid("json");
      return c.json(
        await setMcpInstancePermission(
          c.env,
          user.id,
          c.req.param("instanceId"),
          input.access_level,
          input.expected_version,
          input.expected_catalog_ref,
        ),
      );
    },
  );
