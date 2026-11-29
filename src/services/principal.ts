export type PrincipalType = "user" | "guest";

export type Principal =
  | { type: "user"; id: string }
  | { type: "guest"; id: string };

const GUEST_OWNER_PREFIX = "guest:";

function validPrincipalId(id: string): boolean {
  return id.length > 0 && id.length <= 160 && !/\s/.test(id);
}

/**
 * The sole parser for persisted owner/principal pairs. Callers compare the
 * returned typed value; they must never inspect the `guest:` prefix directly.
 */
export function normalizePrincipal(
  principalType: string | null | undefined,
  ownerId: string | null | undefined,
): Principal | null {
  if (!ownerId) return null;
  const type = principalType ?? "user";
  if (type === "user") {
    return validPrincipalId(ownerId) && !ownerId.startsWith(GUEST_OWNER_PREFIX)
      ? { type: "user", id: ownerId }
      : null;
  }
  if (type !== "guest" || !ownerId.startsWith(GUEST_OWNER_PREFIX)) return null;
  const id = ownerId.slice(GUEST_OWNER_PREFIX.length);
  return validPrincipalId(id) ? { type: "guest", id } : null;
}

export function persistedPrincipal(principal: Principal): {
  principalType: PrincipalType;
  ownerId: string;
} {
  return principal.type === "guest"
    ? {
        principalType: "guest",
        ownerId: `${GUEST_OWNER_PREFIX}${principal.id}`,
      }
    : { principalType: "user", ownerId: principal.id };
}

