/**
 * A shared App's picture, for every person who may use it.
 *
 * The Library gives a viewer who is not the owner the path
 * `/v1/compute-instances/<instance>/owner-icon?v=<digest>`
 * (src/services/compute_instances/instances.ts). The hosted platform mounts
 * that path in src/routes/compute_instances.ts and authorizes it with the
 * hosted role rule, which knows Instance members and the owner. A self-hosted
 * installation shares Apps with organizations instead, so the same path here
 * admits the owner, a member whose role may use the App, and a CURRENT member
 * of an organization the App is shared with — the rule the App gateway and the
 * OpenID Provider already ask (selfhost/instance-access.ts), re-read on every
 * request, so a removal from the organization ends the access on the next one.
 *
 * The response is not restated: it is the hosted route's own serving call
 * (serveInstanceOwnerIcon), so the digest fence, the stored Content-Type,
 * `nosniff`, the sandbox CSP and `private, no-store` are one definition. Only
 * the admission differs.
 */
import { Hono } from "hono";

import type { AppEnv } from "../src/bindings";
import { createDb } from "../src/db";
import { requireAuth } from "../src/middleware/auth";
import {
  iconNotFound,
  serveInstanceOwnerIcon,
} from "../src/routes/compute_instances";
import { PERSON_MAY_USE_INSTANCE_SQL } from "./instance-access";

/**
 * The hosted owner-icon path, admitted by the self-hosted rule.
 *
 * The Instance lookup carries the same "active or being deleted" condition the
 * hosted route reads — a deleted or unknown Instance is the same 404 — and the
 * admission rule is asked in SQL so the answer comes from the one definition of
 * "may use this Instance", not from a second one written here.
 */
export function selfhostInstanceIconRoutes(): Hono<AppEnv> {
  const routes = new Hono<AppEnv>();
  routes.get(
    "/compute-instances/:id/owner-icon",
    requireAuth("apps:read"),
    async (c) => {
      const viewerId = c.get("user")!.id;
      const instance = await c.env.DB.prepare(
        `SELECT i.owner_user_id AS owner_user_id, i.compute_id AS compute_id
           FROM compute_instances i
          WHERE i.id=? AND i.status IN ('active','deleting')
            AND ${PERSON_MAY_USE_INSTANCE_SQL}`,
      )
        .bind(c.req.param("id"), viewerId, viewerId, viewerId)
        .first<{ owner_user_id: string; compute_id: string }>();
      if (!instance) return iconNotFound(c);
      return serveInstanceOwnerIcon(c, createDb(c.env.DB), {
        ownerUserId: instance.owner_user_id,
        computeId: instance.compute_id,
      });
    },
  );
  return routes;
}
