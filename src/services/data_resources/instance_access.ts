/**
 * Deployment policy: may a CURRENT member of the organization an Instance is
 * shared with use that Instance?
 *
 * The hosted platform answers Instance use from per-Instance membership rows
 * (owner or an editor member): its sharing flows materialize one row per person
 * who joins. A self-hosted installation shares an App with an organization
 * instead of adding every member to the App, so no per-person Instance row ever
 * exists there. The gateway admits the organization's current members
 * (`selfhost/surfaces.ts`), and the data and operation paths behind it
 * re-authorize every read, connect and invocation from the Instance's own
 * tables — so the same rule has to be available to those SQL predicates.
 *
 * The policy is off by default, which leaves a hosted deployment's SQL exactly
 * as it was. The self-hosted Coordinator installs it once at startup
 * (`selfhost/server.mjs`). It only ever ADDS an alternative to the existing
 * membership predicate: an Instance that is not shared with an organization, or
 * a person who is not a current member of that organization, is refused exactly
 * as before.
 */

let organizationMemberAccess = false;

/** Install the self-hosted organization-sharing policy. Called once by its entry point. */
export function installOrganizationInstanceAccess(): void {
  organizationMemberAccess = true;
}

/** Whether the self-hosted organization-sharing policy is installed. */
export function organizationInstanceAccessEnabled(): boolean {
  return organizationMemberAccess;
}

/**
 * The policy as SQL: the person is a current `member` of the organization the
 * Instance is shared with (`compute_instance_organizations`), and both the
 * Instance and the organization still exist.
 *
 * Membership is read from `member` on every statement, so removing somebody
 * from the organization — or unsharing the App — refuses the next request
 * without any bookkeeping on the data rows. `instance` and `user` are SQL
 * expressions supplied by the caller (a column reference or a numbered
 * parameter), so this fragment composes into the surrounding query.
 */
export function organizationInstanceUseSql(
  instance: string,
  user: string,
): string {
  return `EXISTS (
  SELECT 1 FROM compute_instance_organizations cio
    JOIN member om ON om.organizationId=cio.organization_id AND om.userId=${user}
    JOIN compute_instances oi ON oi.id=cio.instance_id AND oi.status='active'
  WHERE cio.instance_id=${instance}
)`;
}
