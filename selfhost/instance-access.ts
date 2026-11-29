/**
 * The admission rule both the app gateway, the Coordinator's OpenID Provider
 * and the rest of the self-hosted surface ask: may this person use this
 * Instance?
 *
 * The gateway asks it with the signed-in session's user id (alias `s` in its
 * grant query). The OpenID Provider asks it again when an authorization code
 * is issued and when a token is presented — there is no session cookie on
 * those requests, only the person the code or token names — so the same rule
 * is spelled once, for both shapes.
 *
 * The rule itself now lives in the core module
 * `src/services/compute_instances/instance_use.ts` so the hosted and
 * self-hosted entrants can share one definition; these exports keep the
 * self-hosted entry's existing imports unchanged.
 */
export {
  MAY_USE_ROLE_SQL,
  PERSON_MAY_USE_INSTANCE_SQL,
  VIEWER_MAY_USE_SQL,
} from "../src/services/compute_instances/instance_use";
