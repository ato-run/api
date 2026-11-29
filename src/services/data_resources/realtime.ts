import type { Bindings } from "../../bindings";
import { authorizeResource } from "./authorize";
import type { ResourceContext } from "./contract";
/** Context is constructed by authenticated host code; it is never a browser header. */
export async function subscribeResource(
  env: Bindings,
  context: ResourceContext,
) {
  await authorizeResource(env.DB, context, "read");
  if (!env.DATA_RESOURCE_ROOM)
    return new Response(
      JSON.stringify({ error: "data_subscription_unavailable" }),
      { status: 503, headers: { "content-type": "application/json" } },
    );
  return env.DATA_RESOURCE_ROOM.get(
    env.DATA_RESOURCE_ROOM.idFromName(context.resourceId),
  ).fetch("https://data-resource/subscribe", {
    headers: {
      Upgrade: "websocket",
      "x-data-context": JSON.stringify(context),
    },
  });
}
/** Conditional ACKs preserve a newer outbox/invalidation produced during delivery. */
export async function dispatchDataResourceOutbox(env: Bindings) {
  if (env.DATA_RESOURCES_ENABLED !== "true" || !env.DATA_RESOURCE_ROOM) return;
  const invalid = (
    await env.DB.prepare(
      "SELECT resource_id,version FROM data_resource_invalidations ORDER BY updated_at LIMIT 100",
    ).all<{ resource_id: string; version: number }>()
  ).results;
  const changes = (
    await env.DB.prepare(
      "SELECT resource_id,revision_id,access_epoch FROM data_resource_outbox ORDER BY updated_at LIMIT 100",
    ).all<{ resource_id: string; revision_id: string; access_epoch: number }>()
  ).results;
  const ids = [...new Set([...invalid, ...changes].map((r) => r.resource_id))];
  for (const id of ids) {
    const res = await env.DATA_RESOURCE_ROOM.get(
      env.DATA_RESOURCE_ROOM.idFromName(id),
    ).fetch("https://data-resource/deliver", { method: "POST" });
    if (!res.ok) throw new Error("data_resource_delivery_failed");
    const invalidation = invalid.find((r) => r.resource_id === id),
      change = changes.find((r) => r.resource_id === id);
    if (invalidation)
      await env.DB.prepare(
        "DELETE FROM data_resource_invalidations WHERE resource_id=? AND version=?",
      )
        .bind(id, invalidation.version)
        .run();
    if (change)
      await env.DB.prepare(
        "DELETE FROM data_resource_outbox WHERE resource_id=? AND revision_id=? AND access_epoch=?",
      )
        .bind(id, change.revision_id, change.access_epoch)
        .run();
  }
}
