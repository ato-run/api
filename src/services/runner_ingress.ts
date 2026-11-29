/**
 * Runner ingress — official fixed-IP runner reachability (ato#1006 ingress PR A).
 *
 * An ATO-MANAGED ingress (runner_ingress.managed_by='ato', status='active')
 * gives a runner a hierarchical hostname family Ato provisioned:
 *
 *   <slug>.runner.ato.run        → Caddy → http://127.0.0.1:8420 (slot 0 / root)
 *   s0.<slug>.runner.ato.run     → Caddy → http://127.0.0.1:8420
 *   s1.<slug>.runner.ato.run     → Caddy → http://127.0.0.1:8421
 *
 * Caddy on the box terminates public HTTPS; `ato runner serve` binds slot
 * ports to loopback only. The API therefore validates a managed runner's
 * ready_url against the runner_ingress_slots public-origin ALLOWLIST (exact
 * https origin, including an explicitly declared port) instead of the legacy
 * public_base_url + port-range
 * check (readyUrlUnderBase) — which stays byte-identical for every runner
 * WITHOUT managed ingress (dual-path; the current staging preview runner keeps
 * working unchanged).
 *
 * "Official runner" (model-level) = runner with an ACTIVE ato-managed ingress.
 * The legacy preview-lease-kind signal remains a compatibility alias in the
 * admin console until existing staging runners migrate.
 *
 * This module owns the DATA MODEL + validation only. DNS creation, Caddyfile
 * generation, and setup automation land in later slices (PR B/C).
 */
import { and, eq, inArray } from "drizzle-orm";

import type { Database } from "../db";
import {
  runnerIngress,
  runnerIngressSlots,
  type RunnerIngressSlot,
} from "../db/schema";

/** True when `host` is an IPv4 or IPv6 LITERAL (not a hostname). A raw-IP
 *  upstream is BLOCKED everywhere: a Cloudflare Worker's fetch() cannot use a
 *  raw-IP app-proxy upstream (Cloudflare error 1003), so the app proxy could
 *  never reach it — use a DNS hostname instead. (Moved here from runner_admin
 *  so both the admin validate path and ingress validation share one parser;
 *  runner_admin re-exports it.) */
export function isRawIpHost(host: string): boolean {
  const h = host.replace(/^\[/, "").replace(/\]$/, "").toLowerCase();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) {
    return h.split(".").every((o) => Number(o) >= 0 && Number(o) <= 255);
  }
  // IPv6 literal: only hex digits + colons, and at least one colon.
  return h.includes(":") && /^[0-9a-f:]+$/.test(h);
}

/** Loopback hostnames rejected on every ingress path. */
export function isLoopbackHost(host: string): boolean {
  const h = host.toLowerCase();
  return (
    h === "localhost" ||
    h === "::1" ||
    h === "[::1]" ||
    h === "0.0.0.0" ||
    h.startsWith("127.")
  );
}

export type ManagedIngressState = {
  /** True when the runner has an ACTIVE ato-managed ingress row — the
   *  FAIL-CLOSED branch signal: once true, ready_url is ONLY ever validated
   *  against the slot allowlist, even when `slots` is empty (slot rows not yet
   *  generated / all revoked / inconsistent ⇒ every ready_url rejected), never
   *  by falling back to the legacy port-range path. */
  active: boolean;
  /** The ACTIVE slot allowlist rows (empty ⇒ nothing is accepted). */
  slots: RunnerIngressSlot[];
};

/** The runner's ato-managed ingress state. A pending/drained/revoked/error
 *  ingress (or none) reads as `active: false` — the caller uses the legacy
 *  validation path. */
export async function getManagedIngressState(
  db: Database,
  runnerId: string,
): Promise<ManagedIngressState> {
  const ingressRows = await db
    .select({ id: runnerIngress.id })
    .from(runnerIngress)
    .where(
      and(
        eq(runnerIngress.runnerId, runnerId),
        eq(runnerIngress.managedBy, "ato"),
        eq(runnerIngress.status, "active"),
      ),
    );
  if (ingressRows.length === 0) return { active: false, slots: [] };
  const slots = await db
    .select()
    .from(runnerIngressSlots)
    .where(
      and(
        inArray(
          runnerIngressSlots.runnerIngressId,
          ingressRows.map((r) => r.id),
        ),
        eq(runnerIngressSlots.status, "active"),
      ),
    );
  return { active: true, slots };
}

/**
 * Managed-ingress ready_url validation: exact public-origin allowlist.
 *
 *   - https only (Caddy terminates TLS; plain http never crosses the internet)
 *   - origin must EXACTLY match an active slot's declared `public_url`, so a
 *     non-default port is accepted only when the operator registered it
 *   - the matched slot's index must fall under the runner's live max_slots
 *   - raw-IP / loopback hosts rejected outright (defence in depth — an
 *     Ato-provisioned allowlist never contains them)
 *
 * `slots` must already be scoped to the runner (getManagedIngressState).
 */
export function readyUrlAllowedBySlots(
  readyUrl: string,
  slots: RunnerIngressSlot[],
  runnerMaxSlots: number,
): boolean {
  let url: URL;
  try {
    url = new URL(readyUrl);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username || url.password) return false;
  const host = url.hostname.toLowerCase();
  if (isLoopbackHost(host) || isRawIpHost(host)) return false;
  const maxSlots =
    Number.isFinite(runnerMaxSlots) && runnerMaxSlots > 1
      ? Math.floor(runnerMaxSlots)
      : 1;
  return slots.some((s) => {
    if (s.status !== "active" || s.slotIndex >= maxSlots) return false;
    let declared: URL;
    try {
      declared = new URL(s.publicUrl);
    } catch {
      return false;
    }
    if (declared.protocol !== "https:") return false;
    if (declared.username || declared.password) return false;
    if (isLoopbackHost(declared.hostname) || isRawIpHost(declared.hostname)) {
      return false;
    }
    return declared.origin.toLowerCase() === url.origin.toLowerCase();
  });
}

/** Official-runner model definition: the runner has an ACTIVE ato-managed
 *  ingress. (The admin console additionally keeps the legacy preview-lease-kind
 *  signal as a compatibility alias until staging runners migrate.) */
export async function hasActiveManagedIngress(
  db: Database,
  runnerId: string,
): Promise<boolean> {
  const rows = await db
    .select({ id: runnerIngress.id })
    .from(runnerIngress)
    .where(
      and(
        eq(runnerIngress.runnerId, runnerId),
        eq(runnerIngress.managedBy, "ato"),
        eq(runnerIngress.status, "active"),
      ),
    )
    .limit(1);
  return rows.length > 0;
}

/** runner_ids of every runner with an active ato-managed ingress — one query,
 *  for cross-runner listings (admin console). */
export async function listRunnerIdsWithActiveManagedIngress(
  db: Database,
): Promise<Set<string>> {
  const rows = await db
    .select({ runnerId: runnerIngress.runnerId })
    .from(runnerIngress)
    .where(
      and(
        eq(runnerIngress.managedBy, "ato"),
        eq(runnerIngress.status, "active"),
      ),
    );
  return new Set(rows.map((r) => r.runnerId));
}
