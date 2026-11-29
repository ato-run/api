/**
 * "May this person use this Instance?", spelled once as SQL.
 *
 * Two shapes ask this question and they must never disagree about the answer:
 *
 *   - the self-hosted App gateway / OpenID Provider / owner-icon path, where a
 *     person is known by id and the person's id is bound as a parameter;
 *   - a live session, where the person is the session's own `userId` column.
 *
 * The roles come from the members service's own `mayUse` list rather than being
 * written out again: an editor may open and use a shared App, only the owner
 * decides what happens to it, and neither entrance may start disagreeing about
 * which of those roles is "may use".
 *
 * The organization clause is what a self-hosted installation adds on top of
 * per-Instance membership: an Instance is shared with an organization instead of
 * adding every member to it, so membership is read on every statement. The
 * policy that INSTALLS organization sharing is separate
 * (services/data_resources/instance_access.ts); this file only carries the SQL
 * shape both self-host and core callers compose.
 */
import { INSTANCE_ROLES, mayUse } from "./members";

/** The roles the members service's `mayUse` lets use an App, as SQL. */
export const MAY_USE_ROLE_SQL = INSTANCE_ROLES.filter(mayUse)
  .map((role) => `'${role}'`)
  .join(", ");

/**
 * The admission rule for one Instance row and one person.
 *
 * `instance` is a SQL expression for the Instance (an alias or a column
 * reference) exposing `.id` and `.owner_user_id`; `user` is a SQL expression
 * for the person (a numbered placeholder bound once per occurrence, or a
 * session column such as `s.userId`). Both are supplied by the caller so this
 * fragment composes into the surrounding query instead of assuming one shape.
 */
export function mayUseInstanceSql(input: {
  instance: string;
  user: string;
}): string {
  const { instance, user } = input;
  return `(${instance}.owner_user_id=${user} OR EXISTS (
  SELECT 1 FROM compute_instance_members m
  WHERE m.instance_id=${instance}.id AND m.user_id=${user} AND m.role IN (${MAY_USE_ROLE_SQL})
) OR EXISTS (
  SELECT 1 FROM compute_instance_organizations cio
    JOIN member om ON om.organizationId=cio.organization_id AND om.userId=${user}
  WHERE cio.instance_id=${instance}.id
))`;
}

/** The rule with the person's id bound three times after the Instance's own
 *  `?`, for entrances that have a person id but no session to join. */
export const PERSON_MAY_USE_INSTANCE_SQL = mayUseInstanceSql({
  instance: "i",
  user: "?",
});

/** The same rule against a live session alias `s` (`s.userId`). */
export const VIEWER_MAY_USE_SQL = mayUseInstanceSql({
  instance: "i",
  user: "s.userId",
});
