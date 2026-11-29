import type { Context, Env } from "hono";

/**
 * The single app-wide "route does not exist" 404 body. Any surface that
 * deliberately answers 404 in order to STAY indistinguishable from a
 * nonexistent route — e.g. the flag-off submission-wizard group
 * (src/routes/submission_wizard.ts) — must emit this exact body so that an
 * anonymous prober cannot tell "endpoint exists but is gated off" from
 * "endpoint does not exist". Sharing one constant keeps them byte-identical.
 */
export const NOT_FOUND_BODY = {
  error: "not_found",
  message: "Endpoint not found",
} as const;

/** Emit the canonical app-wide 404 (used by app.notFound and any hidden gate). */
export function notFoundJson<E extends Env>(c: Context<E>): Response {
  return c.json(NOT_FOUND_BODY, 404);
}
