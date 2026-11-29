/**
 * Owner-facing Runner usage controls (ISSUE-07 / PR-07).
 *
 * Mounted at /v1/runners on the MAIN worker next to the existing runner group.
 * These are the owner's own controls over their own runner — NOT an operator
 * surface and NOT a host control surface:
 *
 *   GET  /:id/usage          read the caller's own runner usage
 *   GET  /:id/runs           list the ACTIVE Runs on the caller's own runner
 *   POST /:id/usage/drain    stop NEW assignments (existing leases keep running)
 *   POST /:id/usage/undrain  clear the drain
 *   POST /:id/usage/stop     request a stop for the caller's active leases
 *
 * Gate order, each fail-closed:
 *  1. RUNNER_OWNER_CONTROLS_ENABLED (default OFF everywhere): flag off ⇒ the
 *     WHOLE group answers the app-wide 404 body BEFORE auth runs, so the surface
 *     is hidden rather than merely forbidden — an anonymous prober cannot tell
 *     an existing-but-gated endpoint from a nonexistent route.
 *  2. requireAuth: no session ⇒ 401. A runner session never authorizes these
 *     routes; only the account that owns the runner device does.
 *  3. Ownership in the service layer: a runner owned by another account is
 *     answered as 404 (identical to an unknown id), so ids cannot be probed.
 *
 * No response carries a runner token/token hash, public_base_url, host or
 * address. No endpoint executes, inspects or signals anything on the host: the
 * stop path only records the request the runner already knows how to act on.
 */
import { Hono, type Context, type MiddlewareHandler } from "hono";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import { CACHE_CONTROL_PRIVATE_NO_STORE } from "../http_cache";
import { notFoundJson } from "../http_not_found";
import { requireAuth } from "../middleware/auth";
import {
  ownerRunnerControlsEnabled,
  ownerRunnerRuns,
  ownerRunnerUsage,
  setOwnerRunnerDrained,
  stopOwnerRunnerUsage,
  type OwnerRunnerControlOutcome,
} from "../services/runner_owner_controls";

export const runnerOwnerControlsRoutes = new Hono<AppEnv>();

// ── Gate 1: feature flag — hidden 404 BEFORE auth (fail closed) ─────────────
// The body is byte-identical to the app-wide notFound handler via notFoundJson.
//
// The gate must be scoped to this router's own paths. A bare `use("*")` also
// matches sibling routers mounted on the same base (`/v1/runners`), so with
// the owner-controls flag OFF it would hide the data-policy routes behind a
// 404 even when their own flag is ON.
const ownerControlGate: MiddlewareHandler<AppEnv> = async (c, next) => {
  if (!ownerRunnerControlsEnabled(c.env)) {
    return notFoundJson(c);
  }
  await next();
};
for (const path of ["/:id/usage", "/:id/usage/*", "/:id/runs"] as const) {
  runnerOwnerControlsRoutes.use(path, ownerControlGate);
}

// Per-caller responses are never cacheable.
runnerOwnerControlsRoutes.use("*", async (c, next) => {
  c.header("Cache-Control", CACHE_CONTROL_PRIVATE_NO_STORE);
  await next();
});

runnerOwnerControlsRoutes.get("/:id/usage", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const usage = await ownerRunnerUsage(db, c.req.param("id"), user.id);
  if (!usage) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  return c.json(usage);
});

runnerOwnerControlsRoutes.get("/:id/runs", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const runs = await ownerRunnerRuns(db, c.req.param("id"), user.id);
  if (!runs) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  return c.json(runs);
});

runnerOwnerControlsRoutes.post("/:id/usage/drain", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const result = await setOwnerRunnerDrained(
    db,
    c.req.param("id"),
    user.id,
    true,
  );
  return ownerControlResponse(c, result);
});

runnerOwnerControlsRoutes.post(
  "/:id/usage/undrain",
  requireAuth(),
  async (c) => {
    const user = c.get("user");
    if (!user) {
      return c.json({ error: "auth_required" }, 401);
    }
    const db = createDb(c.env.DB);
    const result = await setOwnerRunnerDrained(
      db,
      c.req.param("id"),
      user.id,
      false,
    );
    return ownerControlResponse(c, result);
  },
);

runnerOwnerControlsRoutes.post("/:id/usage/stop", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const result = await stopOwnerRunnerUsage(db, c.req.param("id"), user.id);
  if (result.kind === "not_found") {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  if (result.kind === "revoked") {
    return c.json(
      {
        error: "runner_revoked",
        message: "A revoked runner accepts no control requests",
      },
      409,
    );
  }
  return c.json({
    ok: true,
    stop_requested: result.lease_ids.length,
    lease_ids: result.lease_ids,
    not_stoppable: result.not_stoppable,
    usage: result.usage,
  });
});

function ownerControlResponse(
  c: Context<AppEnv>,
  result: OwnerRunnerControlOutcome,
) {
  if (result.kind === "not_found") {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  if (result.kind === "revoked") {
    return c.json(
      {
        error: "runner_revoked",
        message: "A revoked runner accepts no control requests",
      },
      409,
    );
  }
  return c.json(result.usage);
}
