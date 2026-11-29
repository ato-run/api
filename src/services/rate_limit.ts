import type { Context } from "hono";
import type { AppEnv } from "../bindings";
/**
 * Minimal fixed-window rate limit, shared across the app: email OTP sign-in/
 * resend, step-up auth, beta activation/waitlist, capsule report/vouch, public
 * GitHub/Codeberg repo inspection, and anonymous preview-launch throttling all
 * key into the same `managed_cloud_mvp_rate_limits` table. (Originally written
 * for the Managed Cloud MVP web-run route — the table name is a historical
 * artifact and intentionally NOT renamed here; see the legacy-Fly-MVP-removal
 * tracking issue for a planned copy-then-switch-then-drop migration to a
 * neutrally-named table.)
 * Best-effort (not strictly atomic across concurrent requests) — sufficient
 * for every consumer above. Raw D1 for the upsert.
 */

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  resetAt: string;
}

/**
 * Count one hit against `key` in a fixed window. Returns allowed=false once the
 * window count reaches `limit`; the window resets after `windowMs`.
 */
export async function checkRateLimit(
  db: D1Database,
  key: string,
  limit: number,
  windowMs: number,
  nowMs: number,
): Promise<RateLimitResult> {
  const nowIso = new Date(nowMs).toISOString();
  const row = await db
    .prepare(
      `SELECT count, reset_at FROM managed_cloud_mvp_rate_limits WHERE key = ?`,
    )
    .bind(key)
    .first<{ count: number; reset_at: string }>();

  // Fresh window (no row, or the previous window elapsed) → reset to 1.
  if (!row || Date.parse(row.reset_at) <= nowMs) {
    const resetAt = new Date(nowMs + windowMs).toISOString();
    await db
      .prepare(
        `INSERT INTO managed_cloud_mvp_rate_limits (key, count, reset_at, updated_at) VALUES (?, 1, ?, ?)
         ON CONFLICT(key) DO UPDATE SET count = 1, reset_at = ?, updated_at = ?`,
      )
      .bind(key, resetAt, nowIso, resetAt, nowIso)
      .run();
    return { allowed: true, remaining: limit - 1, resetAt };
  }

  if (row.count >= limit) {
    return { allowed: false, remaining: 0, resetAt: row.reset_at };
  }

  await db
    .prepare(
      `UPDATE managed_cloud_mvp_rate_limits SET count = count + 1, updated_at = ? WHERE key = ?`,
    )
    .bind(nowIso, key)
    .run();
  return {
    allowed: true,
    remaining: limit - row.count - 1,
    resetAt: row.reset_at,
  };
}

/** Best-effort client IP from Cloudflare/forwarded headers. */
export function clientIpFromHeaders(headers: Headers): string {
  const cf = headers.get("cf-connecting-ip");
  if (cf) return cf.trim();
  const fwd = (headers.get("x-forwarded-for") || "").split(",")[0].trim();
  return fwd || "unknown";
}

/**
 * Per-IP two-tier window (burst + sustained) for the public repo-inspection
 * routes (`/repos/:owner/:repo`, `/install-draft`, `/install-draft/retry`,
 * `/hint-stream`) — these read a third-party API, run rule-based inference,
 * and can trigger LLM calls, so they're materially more expensive than a
 * typical GET. `routeKey` namespaces the bucket per host (e.g. "github-repo",
 * "codeberg-repo") so GitHub and Codeberg traffic don't share one budget.
 */
export async function checkRepoInspectionRateLimit(
  db: D1Database,
  routeKey: string,
  clientIp: string,
  nowMs: number,
): Promise<RateLimitResult> {
  const ipKey = `${routeKey}:${clientIp}`;
  const sustained = await checkRateLimit(db, ipKey, 60, 60 * 60 * 1000, nowMs);
  if (!sustained.allowed) return sustained;
  return checkRateLimit(db, `${ipKey}:burst`, 10, 60 * 1000, nowMs);
}

// Two-tier start limit: a short BURST cap stops rapid-fire retries, while the
// SUSTAINED cap bounds total starts over a longer window. A start must pass both.
export const PUBLIC_START_BURST_LIMIT = 5;

export const PUBLIC_START_BURST_WINDOW_MS = 60 * 1000; // 5 / minute

export const PUBLIC_START_LIMIT = 100;

export const PUBLIC_START_WINDOW_MS = 30 * 60 * 1000; // 100 / 30 minutes

/**
 * Enforce the two-tier start rate limit for `key`. Checks the SUSTAINED window
 * first (so a burst rejection costs at most one sustained hit), then the BURST
 * window under a `:burst` sub-key. Returns the first failing window's result, or
 * the burst result when both allow. Each allowed start counts against both.
 */
export async function enforceStartRateLimit(
  db: D1Database,
  key: string,
  nowMs: number,
): Promise<RateLimitResult> {
  const sustained = await checkRateLimit(
    db,
    key,
    PUBLIC_START_LIMIT,
    PUBLIC_START_WINDOW_MS,
    nowMs,
  );
  if (!sustained.allowed) return sustained;
  return checkRateLimit(
    db,
    `${key}:burst`,
    PUBLIC_START_BURST_LIMIT,
    PUBLIC_START_BURST_WINDOW_MS,
    nowMs,
  );
}

/** Best-effort client IP for the start rate limit. */
export function clientIp(c: Context<AppEnv>): string {
  const cf = c.req.header("cf-connecting-ip");
  if (cf) return cf.trim();
  const fwd = (c.req.header("x-forwarded-for") || "").split(",")[0].trim();
  return fwd || "unknown";
}
