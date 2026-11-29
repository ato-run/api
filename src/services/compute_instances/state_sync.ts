import type { Bindings } from "../../bindings";

/** The outbox is written by the state CAS transaction, never by this worker.
 * Delivery is at least once; revision comparisons make duplicate notices inert.
 * An exception leaves the row durable for the next request / scheduled sweep. */
export async function dispatchInstanceStateOutbox(
  env: Pick<Bindings, "DB" | "APP_ROOM">,
  instanceId?: string,
): Promise<void> {
  if (!env.APP_ROOM) return;
  const rows = await env.DB.prepare(
    `SELECT instance_id, revision, generation, source_client_id
     FROM instance_state_outbox ${instanceId ? "WHERE instance_id = ?" : ""}
     ORDER BY revision LIMIT 100`,
  )
    .bind(...(instanceId ? [instanceId] : []))
    .all<{
      instance_id: string;
      revision: number;
      generation: number;
      source_client_id: string | null;
    }>();
  for (const row of rows.results) {
    try {
      const room = env.APP_ROOM.get(env.APP_ROOM.idFromName(row.instance_id));
      const response = await room.fetch(
        "https://app-room/control/state-changed",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-app-room-internal": "state-sync",
          },
          body: JSON.stringify({
            kind: "state_changed",
            state_key: "local_storage",
            ...row,
          }),
        },
      );
      if (!response.ok) {
        await response.body?.cancel();
        continue;
      }
      await response.body?.cancel();
      // Never delete a newer revision queued while the notification was sent.
      await env.DB.prepare(
        "DELETE FROM instance_state_outbox WHERE instance_id = ? AND revision = ?",
      )
        .bind(row.instance_id, row.revision)
        .run();
    } catch {
      // Scheduled delivery and foreground reads retry independently of tabs.
      console.warn("[instance-state] notification pending");
    }
  }
}
