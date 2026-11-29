/**
 * Deployment policy: does the Library show a team's shared Apps as that team's
 * Space?
 *
 * The hosted platform shares an App person by person: joining materializes a
 * `compute_instance_members` row, and the Library list is exactly that table.
 * A self-hosted installation shares an App with an ORGANIZATION instead
 * (`compute_instance_organizations`) and admits the organization's CURRENT
 * members at the App gateway, so no per-person Instance row ever exists. The
 * Library list therefore has to add the organization's Instances itself —
 * otherwise a member cannot find an App the gateway already lets them open.
 *
 * The policy is off by default, which leaves a hosted deployment's Library
 * exactly as it was. The self-hosted Coordinator installs it once at startup
 * (`selfhost/server.mjs`). When it is installed, every listed App that is
 * shared with an organization also carries the Space it belongs to (`space`),
 * so the owner can see which team an App is for.
 */

/**
 * The organization ("Space") an App is shared with, as the Library reports it.
 * Only ever present in an installation that installed the policy above, and
 * only for an App that is shared with an organization.
 */
export interface InstanceOrganizationSpace {
  organization_id: string;
  name: string;
  slug: string;
}

let organizationSpaces = false;

/** Install the self-hosted organization Space policy. Called once by its entry point. */
export function installOrganizationSpaces(): void {
  organizationSpaces = true;
}

/** Whether the self-hosted organization Space policy is installed. */
export function organizationSpacesEnabled(): boolean {
  return organizationSpaces;
}
