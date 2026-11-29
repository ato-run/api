/**
 * Where a large body lives when it cannot stay in its D1 row.
 *
 * D1 bounds a row below ~2 MB while the Operation Bridge admits 50 MiB. Bodies
 * up to `D1_INLINE_BODY_MAX_BYTES` stay inline exactly as before; a larger
 * body is written to R2 under a unique key FIRST and the row's compare-and-set
 * then publishes that key. A writer that loses the CAS deletes its own object;
 * the winner deletes the object its update replaced. Objects left behind by a
 * crash between the two steps are unreferenced and collected by
 * `sweepUnreferencedBodies`.
 *
 * Keys are unique per write rather than content-addressed so that deleting a
 * replaced or losing body can never remove an object another row references.
 */

import { ulid } from "ulid";
import { D1_INLINE_BODY_MAX_BYTES } from "../instance_limits";

export type BodyStore = Pick<R2Bucket, "get" | "put" | "delete" | "list">;

export const STATE_BODY_PREFIX = "instance-state-bodies/";
export const OPERATION_RESULT_BODY_PREFIX = "instance-operation-results/";
/** An unreferenced body younger than this may belong to an in-flight write. */
export const BODY_SWEEP_GRACE_MS = 60 * 60 * 1000;

export class BodyStoreError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export function needsExternalBody(byteSize: number): boolean {
  return byteSize > D1_INLINE_BODY_MAX_BYTES;
}

export function stateBodyKey(instanceId: string): string {
  return `${STATE_BODY_PREFIX}${instanceId}/${ulid()}.json`;
}

export function operationResultBodyKey(invocationId: string): string {
  return `${OPERATION_RESULT_BODY_PREFIX}${invocationId}/${ulid()}.json`;
}

export async function putBody(
  store: BodyStore | undefined,
  key: string,
  body: string,
): Promise<void> {
  if (!store) throw new BodyStoreError("instance_body_store_unavailable");
  await store.put(key, body, {
    httpMetadata: { contentType: "application/json; charset=utf-8" },
  });
}

/** Returns null when the object is gone, so callers can re-read their row. */
export async function getBody(
  store: BodyStore | undefined,
  key: string,
): Promise<string | null> {
  if (!store) throw new BodyStoreError("instance_body_store_unavailable");
  const object = await store.get(key);
  return object ? await object.text() : null;
}

export async function deleteBodyQuietly(
  store: BodyStore | undefined,
  key: string | null | undefined,
): Promise<void> {
  if (!store || !key) return;
  try {
    await store.delete(key);
  } catch {
    // Unreferenced objects are collected by the sweep.
  }
}

/**
 * Deletes bodies under `prefix` that no row references and that are older than
 * the grace window. `isReferenced` receives a page of keys and returns the
 * referenced subset.
 */
export async function sweepUnreferencedBodies(
  store: BodyStore,
  prefix: string,
  isReferenced: (keys: string[]) => Promise<Set<string>>,
  options: { now?: number; maxPages?: number } = {},
): Promise<{ scanned: number; deleted: number }> {
  const now = options.now ?? Date.now();
  let cursor: string | undefined;
  let scanned = 0;
  let deleted = 0;
  for (let page = 0; page < (options.maxPages ?? 10); page += 1) {
    const listed = await store.list({ prefix, cursor, limit: 500 });
    const candidates = listed.objects.filter(
      (object) => now - object.uploaded.getTime() > BODY_SWEEP_GRACE_MS,
    );
    scanned += listed.objects.length;
    if (candidates.length) {
      const referenced = await isReferenced(candidates.map((o) => o.key));
      const stale = candidates
        .map((o) => o.key)
        .filter((key) => !referenced.has(key));
      if (stale.length) {
        await store.delete(stale);
        deleted += stale.length;
      }
    }
    if (!listed.truncated) break;
    cursor = listed.cursor;
  }
  return { scanned, deleted };
}

async function referencedKeys(
  db: D1Database,
  sqlText: string,
  keys: string[],
): Promise<Set<string>> {
  const found = new Set<string>();
  // D1 bounds bound parameters per statement.
  for (let at = 0; at < keys.length; at += 90) {
    const chunk = keys.slice(at, at + 90);
    const rows = await db
      .prepare(sqlText.replace("?", chunk.map(() => "?").join(",")))
      .bind(...chunk)
      .all<{ key: string }>();
    for (const row of rows.results) found.add(row.key);
  }
  return found;
}

/** Cron: collect bridge bodies whose rows were replaced, deleted or never published. */
export async function sweepInstanceBridgeBodies(env: {
  DB: D1Database;
  ARTIFACT_BUCKET: R2Bucket;
}) {
  const states = await sweepUnreferencedBodies(
    env.ARTIFACT_BUCKET,
    STATE_BODY_PREFIX,
    (keys) =>
      referencedKeys(
        env.DB,
        "SELECT state_body_key AS key FROM instance_states WHERE state_body_key IN (?)",
        keys,
      ),
  );
  const results = await sweepUnreferencedBodies(
    env.ARTIFACT_BUCKET,
    OPERATION_RESULT_BODY_PREFIX,
    (keys) =>
      referencedKeys(
        env.DB,
        "SELECT result_body_key AS key FROM instance_operation_invocations WHERE result_body_key IN (?)",
        keys,
      ),
  );
  return { states, results };
}
