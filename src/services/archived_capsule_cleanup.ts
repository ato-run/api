/**
 * Control-poll backstop for archived Capsule teardown.
 *
 * The DELETE transaction makes archival authoritative before best-effort
 * remote cleanup. If that cleanup is interrupted, a runner already serving
 * the Capsule must still fail closed on its next control poll.
 */
export async function ensureArchivedCapsuleStopRequest(
  d1: D1Database,
  input: {
    leaseId: string;
    runId: string;
    existingStopRequestedAt: string | null;
  },
): Promise<string | null> {
  if (input.existingStopRequestedAt) return input.existingStopRequestedAt;

  const capsule = await d1
    .prepare(
      `SELECT capsule.lifecycle
       FROM runs AS run
       JOIN capsules AS capsule ON capsule.id = run.capsule_id
       WHERE run.id = ?`,
    )
    .bind(input.runId)
    .first<{ lifecycle: string | null }>();
  if (capsule?.lifecycle !== "archived") return null;

  const now = new Date().toISOString();
  await d1.batch([
    d1
      .prepare(
        `UPDATE runner_leases
         SET stop_requested_at = COALESCE(stop_requested_at, ?),
             updated_at = ?
         WHERE id = ? AND run_id = ? AND stopped_at IS NULL`,
      )
      .bind(now, now, input.leaseId, input.runId),
    d1
      .prepare(
        `UPDATE runs
         SET status = 'stopping',
             error_json = '{"code":"CAPSULE_ARCHIVED","message":"Capsule archived by its owner."}',
             updated_at = ?
         WHERE id = ?`,
      )
      .bind(now, input.runId),
  ]);
  return now;
}
