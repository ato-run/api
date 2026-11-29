/**
 * Reserved app-host slugs.
 *
 * `<slug>.app.ato.run` is one flat namespace shared by Run session bindings,
 * Personal App instances, and — from this slice — official surfaces that are
 * served by the gateway itself. Every slug a user can end up with today is
 * random and prefixed (`cinst-…`, and `newSlug()` in app_proxy.ts), so an
 * official label like `playground` is unreachable by accident.
 *
 * "Unreachable by accident" is not the same as reserved. This module is the
 * one place that says so out loud, so that:
 *   - the gateway can route a reserved host to its official handler without
 *     that decision living inside an `if (slug === "playground")` buried in
 *     request dispatch, and
 *   - any future lane that lets a person CHOOSE a slug (a vanity host, an
 *     import that carries its own name) has an obvious, testable guard to
 *     call, instead of rediscovering this problem after someone has taken
 *     `playground` and been served their own App on the official URL.
 *
 * Reservation is checked at allocation AND at serving. Serving-side is what
 * actually protects the URL: even if a reserved slug somehow reached the
 * bindings table, the reserved branch wins and the row is never served.
 */

/** The one global Playground Lobby's host label. */
export const PLAYGROUND_HOST_SLUG = "playground";

/**
 * Slugs the gateway owns. Kept deliberately small: each entry is a URL the
 * product has promised, not a general vanity namespace.
 */
export const RESERVED_APP_HOST_SLUGS: ReadonlySet<string> = new Set([
  PLAYGROUND_HOST_SLUG,
  "embed",
]);

export function isReservedAppHostSlug(slug: string | null | undefined): boolean {
  if (!slug) return false;
  return RESERVED_APP_HOST_SLUGS.has(slug.trim().toLowerCase()) || slug.trim().toLowerCase().startsWith("emb-");
}

/**
 * Guard for slug ALLOCATION. Random generators cannot produce these, so this
 * is defense in depth for a future caller that accepts a requested slug.
 */
export function assertAllocatableHostSlug(slug: string): string {
  if (isReservedAppHostSlug(slug)) {
    throw new Error(`host slug is reserved: ${slug}`);
  }
  return slug;
}
