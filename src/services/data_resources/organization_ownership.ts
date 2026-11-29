/**
 * Deployment policy: how a self-hosted installation reports who owns a
 * Resource.
 *
 * The hosted platform records that an organization owns a Resource in
 * `data_resource_organization_owners`, and every listing reads that relation.
 * A self-hosted installation ALSO records the organization's shared Resource
 * for a Static Web App's Port in `selfhost_org_port_resources`: the
 * `data_resources` row itself stays owned by a user, so a listing that reads
 * only the hosted relation shows the organization's board as that user's own.
 *
 * The self-hosted Coordinator installs this policy once at startup
 * (`selfhost/server.mjs`); a hosted deployment never installs it, so every
 * hosted query and every hosted answer is exactly what it was. The policy only
 * changes what a listing REPORTS: no access rule reads this relation, and the
 * hosted ownership tables keep deciding who may do what.
 */

let selfhostOwnership = false;

/** Install the self-hosted ownership relation. Called once by its entry point. */
export function installSelfhostOrganizationOwnership(): void {
  selfhostOwnership = true;
}

/** Whether the self-hosted ownership relation is installed. */
export function selfhostOrganizationOwnershipEnabled(): boolean {
  return selfhostOwnership;
}

/**
 * The organization each of these Resources belongs to, as recorded by the
 * self-hosted relation; empty on a hosted deployment, where the hosted tables
 * already answer the question.
 *
 * Ids are chunked well below D1's bound-parameter limit, so a full page of
 * candidates stays one bounded query per chunk.
 */
export async function selfhostOrganizationOwners(
  db: D1Database,
  resourceIds: readonly string[],
): Promise<Map<string, string>> {
  const ids = [...new Set(resourceIds)];
  const owners = new Map<string, string>();
  if (!selfhostOwnership || ids.length === 0) return owners;
  const CHUNK = 90;
  for (let index = 0; index < ids.length; index += CHUNK) {
    const chunk = ids.slice(index, index + CHUNK);
    const rows = await db
      .prepare(
        `SELECT resource_id, organization_id FROM selfhost_org_port_resources
          WHERE resource_id IN (${chunk.map(() => "?").join(",")})`,
      )
      .bind(...chunk)
      .all<{ resource_id: string; organization_id: string }>();
    for (const row of rows.results)
      owners.set(row.resource_id, row.organization_id);
  }
  return owners;
}
