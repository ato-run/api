/**
 * Who may use a ComputeInstance.
 *
 * ## Why this exists before anything was shared
 *
 * Every access check in Personal Apps v0 was `instance.ownerUserId === me`.
 * Sharing could have been added by relaxing those checks one at a time, and
 * that is the version of this feature that ends up handing somebody's data to
 * a stranger: each relaxed check is a separate chance to get it wrong, and
 * nothing states what the rule now is.
 *
 * So membership comes first and answers ONE question — what is this person's
 * role on this instance? — with the owner recorded as a member like anybody
 * else. A caller cannot forget to also check ownership, because ownership is
 * not a separate thing to check.
 *
 * ## What a role may do
 *
 *   owner   everything, including destroying the App and everyone's access
 *   editor  open the App, read and write its data
 *   viewer  reserved; nothing issues one yet, and it is refused where it
 *           would be indistinguishable from `editor` rather than quietly
 *           treated as one
 *
 * The split that matters is not read-vs-write. It is "uses the App" versus
 * "decides what happens to the App": deleting it, replacing its software, and
 * inviting more people stay with the owner, because those are decisions about
 * somebody else's property.
 */

import { and, eq } from "drizzle-orm";

import type { Database } from "../../db";
import { computeInstanceMembers, computeInstances } from "../../db/schema";

export type InstanceRole = "owner" | "editor" | "viewer";

export const INSTANCE_ROLES: readonly InstanceRole[] = [
  "owner",
  "editor",
  "viewer",
];

export function isInstanceRole(value: unknown): value is InstanceRole {
  return (
    typeof value === "string" &&
    (INSTANCE_ROLES as readonly string[]).includes(value)
  );
}

/**
 * This person's role on this instance, or null.
 *
 * Falls back to the instance's `owner_user_id` when no member row exists.
 * Membership was backfilled for every instance that existed when it shipped,
 * but a row can still be missing — a restored backup, a future creation path
 * that forgets — and an owner locked out of their own App by a bookkeeping gap
 * is a worse failure than one redundant read.
 */
export async function instanceRoleFor(
  db: Database,
  input: { instanceId: string; userId: string },
): Promise<InstanceRole | null> {
  const [member] = await db
    .select({ role: computeInstanceMembers.role })
    .from(computeInstanceMembers)
    .where(
      and(
        eq(computeInstanceMembers.instanceId, input.instanceId),
        eq(computeInstanceMembers.userId, input.userId),
      ),
    )
    .limit(1);
  if (member && isInstanceRole(member.role)) return member.role;

  const [instance] = await db
    .select({ ownerUserId: computeInstances.ownerUserId })
    .from(computeInstances)
    .where(eq(computeInstances.id, input.instanceId))
    .limit(1);
  return instance?.ownerUserId === input.userId ? "owner" : null;
}

/** May this person open the App and change what it holds? */
export function mayUse(role: InstanceRole | null): boolean {
  return role === "owner" || role === "editor";
}

/**
 * May this person decide what happens TO the App?
 *
 * Deleting it, replacing its software, sharing it further. An editor uses
 * somebody else's App; they do not get to destroy it.
 */
export function mayAdminister(role: InstanceRole | null): boolean {
  return role === "owner";
}

/**
 * Record a role, without ever lowering one that already exists.
 *
 * An owner who follows their own invite link must not be demoted to editor by
 * it, and a second invite at `can_use` must not take away an edit grant
 * somebody already has. Access changes downward only when a person asks for
 * that explicitly — which nothing does yet.
 */
export async function grantInstanceAccess(
  db: Database,
  input: { instanceId: string; userId: string; role: InstanceRole },
): Promise<InstanceRole> {
  const current = await instanceRoleFor(db, input);
  if (current === "owner") return "owner";
  if (current === "editor" && input.role === "viewer") return "editor";

  await db
    .insert(computeInstanceMembers)
    .values({
      instanceId: input.instanceId,
      userId: input.userId,
      role: input.role,
    })
    .onConflictDoUpdate({
      target: [
        computeInstanceMembers.instanceId,
        computeInstanceMembers.userId,
      ],
      set: { role: input.role },
    });
  return input.role;
}

export interface InstanceMember {
  userId: string;
  role: InstanceRole;
}

/** Everyone on an instance, owner first. */
export async function listInstanceMembers(
  db: Database,
  instanceId: string,
): Promise<InstanceMember[]> {
  const rows = await db
    .select()
    .from(computeInstanceMembers)
    .where(eq(computeInstanceMembers.instanceId, instanceId));
  const members: InstanceMember[] = rows
    .filter((row) => isInstanceRole(row.role))
    .map((row) => ({ userId: row.userId, role: row.role as InstanceRole }));

  // The owner may predate membership; include them rather than showing an
  // App with no owner in it.
  if (!members.some((member) => member.role === "owner")) {
    const [instance] = await db
      .select({ ownerUserId: computeInstances.ownerUserId })
      .from(computeInstances)
      .where(eq(computeInstances.id, instanceId))
      .limit(1);
    if (instance?.ownerUserId) {
      members.unshift({ userId: instance.ownerUserId, role: "owner" });
    }
  }
  return members.sort((left, right) =>
    left.role === "owner" ? -1 : right.role === "owner" ? 1 : 0,
  );
}
