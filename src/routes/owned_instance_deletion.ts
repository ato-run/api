/**
 * Owner removal of an Instance whose data and fixed TCP sockets live on the
 * owner's own Runner. Mounted by the self-hosted Coordinator.
 *
 * The paths and answers are those of the hosted "Delete data" and "Remove
 * app", so the same client calls work. The preconditions are stricter: both
 * act only on an Instance that is already at rest, and neither stops one.
 * A browser session on this origin is required; delegated credentials and
 * requests without a same-origin proof are refused.
 */

import { Hono } from "hono";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import { requireAuth } from "../middleware/auth";
import { requireSameOriginForAppMutations } from "../middleware/same_origin";
import {
  deleteStoppedInstance,
  instanceRestBlockers,
} from "../services/compute_instances/stopped_instance_deletion";
import { startVolumeOperation } from "../services/dynamic_state/volume_operations";
import { volumeOperationView } from "./compute_instances";

export const ownedInstanceDeletionRoutes = new Hono<AppEnv>();

// Delete data: the explicit `delete` operation on the Runner-local volume.
ownedInstanceDeletionRoutes.post(
  "/compute-instances/:id/reset-state",
  requireAuth(),
  requireSameOriginForAppMutations(),
  async (c) => {
    const db = createDb(c.env.DB);
    const owner = c.get("user")!.id;
    const instance = await c.env.DB.prepare(
      "SELECT id FROM compute_instances WHERE id = ?1 AND owner_user_id = ?2 AND status = 'active'",
    )
      .bind(c.req.param("id"), owner)
      .first<{ id: string }>();
    if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);
    // The volume is what this call deletes, so it is not a reason to refuse.
    const blockers = (await instanceRestBlockers(db, instance.id)).filter(
      (code) => code !== "state_volume_retained",
    );
    if (blockers.length) {
      return c.json({ error: "instance_not_stopped", blockers }, 409);
    }
    const started = await startVolumeOperation(db, {
      instanceId: instance.id,
      kind: "delete",
      requestedBy: owner,
    });
    if (!started.ok) return c.json({ error: started.code }, 409);
    return c.json(
      { status: "deleting", operation: volumeOperationView(started.value) },
      202,
    );
  },
);

ownedInstanceDeletionRoutes.delete(
  "/compute-instances/:id",
  requireAuth(),
  requireSameOriginForAppMutations(),
  async (c) => {
    const removed = await deleteStoppedInstance(createDb(c.env.DB), {
      instanceId: c.req.param("id"),
      ownerUserId: c.get("user")!.id,
    });
    if (removed.ok) return c.json({ status: "deleted" });
    if (removed.code === "compute_instance_not_found") {
      return c.json({ error: removed.code }, 404);
    }
    return c.json({ error: removed.code, blockers: removed.blockers }, 409);
  },
);
