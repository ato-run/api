/** Owner-only presentation of an imported native Surface and its Formation source.
 * This is not an execution grant; admission still checks the exact job and Run. */
export async function ownedNativePresentations(db: D1Database, ownerId: string) {
  const rows = await db.prepare(`
    SELECT a.instance_id AS instance_id,
      json_extract(route.value, '$.session_surface.kind') AS surface_kind,
      EXISTS (
        SELECT 1 FROM formation_portable_candidates f
        JOIN formation_jobs j ON j.id = f.job_id AND j.status = 'succeeded'
        JOIN formation_results r ON r.job_id = j.id AND r.attempt_id = f.attempt_id
        JOIN computes c ON c.id = j.compute_id AND c.owner_user_id = ?1
        WHERE f.bundle_id = a.bundle_id AND f.derivation_ref = a.selected_derivation_ref
          AND (a.private_formation_job_id IS NULL OR j.id = a.private_formation_job_id)
          AND j.requested_by_user_id = ?1 AND c.origin_kind = 'github_public'
      ) AS github_formation
    FROM portable_application_imports a
    JOIN compute_instances i ON i.id = a.instance_id AND i.owner_user_id = ?1
    JOIN capsule_bundles b ON b.id = a.bundle_id AND b.owner_user_id = ?1
    JOIN json_each(CASE WHEN json_valid(b.validator_report_json) THEN b.validator_report_json ELSE '{}' END, '$.routes') route
      ON json_extract(route.value, '$.derivation_ref') = a.selected_derivation_ref
    WHERE a.owner_user_id = ?1 AND b.validation_status = 'ready'
      AND json_extract(route.value, '$.realization') = 'native_oci_container'
      AND json_extract(route.value, '$.session_surface.kind') IN ('pixel_stream', 'terminal')
    ORDER BY a.updated_at DESC, a.id DESC
  `).bind(ownerId).all<{ instance_id: string; surface_kind: 'pixel_stream' | 'terminal'; github_formation: number }>();
  const result = new Map<string, { surface_kind: 'pixel_stream' | 'terminal'; formation_origin_kind: 'github_public' | null }>();
  for (const row of rows.results) if (!result.has(row.instance_id)) result.set(row.instance_id, {
    surface_kind: row.surface_kind,
    formation_origin_kind: row.github_formation ? 'github_public' : null,
  });
  return result;
}
