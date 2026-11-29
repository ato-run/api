/**
 * Submission Wizard — builder ingress registry (ADR-004, SSRF).
 *
 * The §3.5 hold-ready message carries `{builder_id, slot_id, session_id,
 * guest_port}` and DELIBERATELY no upstream URL/host/address — the body schema
 * is `.strict()`, so a self-reported upstream is a 400 before this module is
 * even reached. The proxy upstream is derived HERE, from the operator-registered
 * `snapshot_builder_ingress_slots` row for `(builder_id, slot_id)`. A builder
 * therefore cannot point the app proxy at an address of its choosing: the only
 * thing it controls is WHICH registered row is selected, and every registered
 * row was written out of band by an operator.
 *
 * `session_id` and `guest_port` never participate in host construction. They are
 * recorded on the attempt for audit/diagnostics only. If a future builder
 * multiplexes sessions on one origin keyed by session_id, THAT is a joint
 * decision with the Rust side and a new registered `public_url` shape — never a
 * unilateral concatenation here.
 *
 * The registered URL is re-validated on every read with the same host predicates
 * the managed runner-ingress lane uses (services/runner_ingress.ts): https only,
 * default port only, no raw IP, no loopback. A registry row that fails these
 * (hand-edited, or written before a rule tightened) resolves to nothing rather
 * than to a dangerous upstream — fail-closed on read as well as on write.
 */

import { and, eq } from "drizzle-orm";

import type { Database } from "../../db";
import { snapshotBuilderIngressSlots } from "../../db/schema";
import { isLoopbackHost, isRawIpHost } from "../runner_ingress";

/** Live registry rows only; a revoked slot resolves to nothing. */
export const BUILDER_INGRESS_SLOT_ACTIVE = "active" as const;
export const BUILDER_INGRESS_SLOT_REVOKED = "revoked" as const;

export type BuilderIngressLookupFailure =
  | "slot_not_registered"
  | "slot_upstream_invalid";

export type BuilderIngressLookup =
  | { ok: true; upstreamUrl: string }
  | { ok: false; reason: BuilderIngressLookupFailure };

/**
 * Normalize + validate an operator-registered origin. Returns the canonical
 * origin-with-trailing-path form the app proxy stores as `upstream_url`, or null
 * when the value is not a safe public https origin.
 */
export function normalizeBuilderIngressUrl(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  // https only — a builder slot is a public internet origin, never plaintext.
  if (url.protocol !== "https:") return null;
  // Default port only: an explicit port on a registered ingress is how an
  // operator typo turns into an internal-service probe.
  if (url.port !== "") return null;
  const host = url.hostname.toLowerCase();
  if (!host) return null;
  if (isRawIpHost(host)) return null;
  if (isLoopbackHost(host)) return null;
  if (url.username || url.password) return null;
  // Query/fragment are meaningless on an upstream base and would be silently
  // dropped by buildUpstreamRequest — reject rather than half-honour them.
  if (url.search || url.hash) return null;
  return `${url.origin}${url.pathname.replace(/\/+$/, "")}` || url.origin;
}

/**
 * Resolve the app-proxy upstream for a held builder slot. The ONLY inputs are
 * the two registry keys; nothing the builder sent is concatenated into the
 * result.
 */
export async function resolveBuilderIngressUpstream(
  db: Database,
  input: { builderId: string; slotId: string },
): Promise<BuilderIngressLookup> {
  const [row] = await db
    .select({ publicUrl: snapshotBuilderIngressSlots.publicUrl })
    .from(snapshotBuilderIngressSlots)
    .where(
      and(
        eq(snapshotBuilderIngressSlots.builderId, input.builderId),
        eq(snapshotBuilderIngressSlots.slotId, input.slotId),
        eq(snapshotBuilderIngressSlots.status, BUILDER_INGRESS_SLOT_ACTIVE),
      ),
    )
    .limit(1);
  if (!row) return { ok: false, reason: "slot_not_registered" };
  const normalized = normalizeBuilderIngressUrl(row.publicUrl);
  if (!normalized) return { ok: false, reason: "slot_upstream_invalid" };
  return { ok: true, upstreamUrl: normalized };
}

// ── Operator registration ───────────────────────────────────────────────────
//
// The table had NO writer outside tests, so `holdReady` could only ever answer
// `builder_slot_not_registered` in production. These are that missing half.
//
// Registration is deliberately operator-driven, never self-reported by the
// builder: ADR-004's whole point is that the app proxy's upstream is derived
// from a registry the control plane owns. A builder that could name its own
// upstream could point the proxy anywhere (SSRF).

export type BuilderIngressRegistration = {
  id: string;
  builderId: string;
  slotId: string;
  publicUrl: string;
  status: string;
  createdAt: string;
  revokedAt: string | null;
};

export type RegisterBuilderIngressResult =
  | { ok: true; slot: BuilderIngressRegistration; replaced: boolean }
  | { ok: false; error: "invalid_public_url"; message: string };

/**
 * Register (or replace) the public origin that fronts one builder slot.
 *
 * The origin is normalized and validated with the SAME rule every read applies,
 * so a row that could not be resolved can never be stored in the first place.
 * Re-registering a live `(builder_id, slot_id)` revokes the previous row rather
 * than editing it — the partial-unique live index allows exactly one active row
 * per slot, and keeping the old one as `revoked` preserves the audit trail of
 * what a slot used to point at.
 */
export async function registerBuilderIngressSlot(
  db: Database,
  input: { builderId: string; slotId: string; publicUrl: string; now?: Date },
): Promise<RegisterBuilderIngressResult> {
  const normalized = normalizeBuilderIngressUrl(input.publicUrl);
  if (!normalized) {
    return {
      ok: false,
      error: "invalid_public_url",
      message:
        "public_url must be a public https origin: no explicit port, no raw IP, no loopback, no credentials, no query or fragment.",
    };
  }
  const nowIso = (input.now ?? new Date()).toISOString();
  const revoked = await db
    .update(snapshotBuilderIngressSlots)
    .set({ status: BUILDER_INGRESS_SLOT_REVOKED, revokedAt: nowIso })
    .where(
      and(
        eq(snapshotBuilderIngressSlots.builderId, input.builderId),
        eq(snapshotBuilderIngressSlots.slotId, input.slotId),
        eq(snapshotBuilderIngressSlots.status, BUILDER_INGRESS_SLOT_ACTIVE),
      ),
    )
    .returning({ id: snapshotBuilderIngressSlots.id });

  const id = `bslot_${crypto.randomUUID()}`;
  await db.insert(snapshotBuilderIngressSlots).values({
    id,
    builderId: input.builderId,
    slotId: input.slotId,
    publicUrl: normalized,
    status: BUILDER_INGRESS_SLOT_ACTIVE,
    createdAt: nowIso,
  });
  return {
    ok: true,
    replaced: revoked.length > 0,
    slot: {
      id,
      builderId: input.builderId,
      slotId: input.slotId,
      publicUrl: normalized,
      status: BUILDER_INGRESS_SLOT_ACTIVE,
      createdAt: nowIso,
      revokedAt: null,
    },
  };
}

/**
 * Revoke a slot's live registration.
 *
 * A revoked slot resolves to nothing, so the next `hold-ready` for it refuses
 * rather than fronting a proxy at an origin the operator has taken down.
 * Returns false when there was nothing live to revoke.
 */
export async function revokeBuilderIngressSlot(
  db: Database,
  input: { builderId: string; slotId: string; now?: Date },
): Promise<boolean> {
  const revoked = await db
    .update(snapshotBuilderIngressSlots)
    .set({
      status: BUILDER_INGRESS_SLOT_REVOKED,
      revokedAt: (input.now ?? new Date()).toISOString(),
    })
    .where(
      and(
        eq(snapshotBuilderIngressSlots.builderId, input.builderId),
        eq(snapshotBuilderIngressSlots.slotId, input.slotId),
        eq(snapshotBuilderIngressSlots.status, BUILDER_INGRESS_SLOT_ACTIVE),
      ),
    )
    .returning({ id: snapshotBuilderIngressSlots.id });
  return revoked.length > 0;
}

/** Every live slot registration, for the operator surface. */
export async function listLiveBuilderIngressSlots(
  db: Database,
): Promise<BuilderIngressRegistration[]> {
  const rows = await db
    .select()
    .from(snapshotBuilderIngressSlots)
    .where(eq(snapshotBuilderIngressSlots.status, BUILDER_INGRESS_SLOT_ACTIVE));
  return rows.map((r) => ({
    id: r.id,
    builderId: r.builderId,
    slotId: r.slotId,
    publicUrl: r.publicUrl,
    status: r.status,
    createdAt: r.createdAt,
    revokedAt: r.revokedAt ?? null,
  }));
}
