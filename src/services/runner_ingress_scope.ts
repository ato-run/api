/**
 * P0 runner-ingress authentication scope.
 *
 * A Runner is "publicly ingressed" when its Slot Surface can be dialled from
 * the internet without the API in front of it:
 *
 *   - it advertises a `public_base_url` (reverse proxy / tunnel / Caddy),
 *   - it is a slot in an Ato-managed CPU pool (the fleet publishes every slot
 *     at a provider hostname), or
 *   - it belongs to an on-demand provision (a rented machine sits behind the
 *     provider's public URL, even before it reports one).
 *
 * Only these Runners are required to carry the proxy-origin assertion on every
 * dial and to receive a gated lease. A self-host Runner with no public ingress
 * keeps working without the root secret: its slot port is not reachable from
 * outside, so there is no authentication boundary for an unsigned dial to
 * bypass. That is the deliberate compatibility carve-out; it is decided by
 * this ONE helper, never by a forwarding path guessing for itself.
 */
import { eq } from "drizzle-orm";

import type { Database } from "../db";
import { runnerDevices } from "../db/schema";
import { isManagedCpuPool } from "./runner_pools";

export type RunnerIngressSignals = {
  publicBaseUrl?: string | null;
  managementKind?: string | null;
  managementPoolId?: string | null;
  /** True when this Runner is the Runner of an on-demand machine. */
  provisioned?: boolean;
};

/** Pure decision over already-loaded signals. */
export function hasPublicRunnerIngress(
  signals: RunnerIngressSignals,
): boolean {
  return (
    (signals.publicBaseUrl ?? "").trim() !== "" ||
    (signals.managementKind === "ato_managed" &&
      isManagedCpuPool(signals.managementPoolId)) ||
    signals.provisioned === true
  );
}

/** Does this persisted Runner publish its Surface outside the API?
 *
 *  An unknown Runner id publishes nothing, so it reads as "no public
 *  ingress". Provisions are deliberately not consulted here: a provisioned
 *  Runner cannot be handed a lease without the signing key (both claim routes
 *  refuse it), so by the time a forwarding path asks, a provisioned Runner
 *  always has an assertion and this lookup is never reached. */
export async function runnerDeviceHasPublicIngress(
  db: Database,
  runnerId: string,
): Promise<boolean> {
  const [runner] = await db
    .select({
      publicBaseUrl: runnerDevices.publicBaseUrl,
      managementKind: runnerDevices.managementKind,
      managementPoolId: runnerDevices.managementPoolId,
    })
    .from(runnerDevices)
    .where(eq(runnerDevices.id, runnerId))
    .limit(1);
  return runner ? hasPublicRunnerIngress(runner) : false;
}

export type RunnerForwardAssertion =
  | { ok: true; assertion: string | null }
  | { ok: false };

/**
 * The single fail-closed decision every Runner HTTP dial makes: a publicly
 * ingressed Runner must carry a freshly minted assertion, so a null mint is a
 * refusal — never an unsigned forward. Non-public Runner upstreams (and
 * non-Runner upstreams, which have no runner id) still dial unsigned, exactly
 * as before the root secret existed.
 */
export async function resolveRunnerForwardAssertion(
  db: Database,
  input: { runnerId: string | null | undefined; assertion: string | null },
): Promise<RunnerForwardAssertion> {
  if (input.assertion) return { ok: true, assertion: input.assertion };
  if (!input.runnerId) return { ok: true, assertion: null };
  if (await runnerDeviceHasPublicIngress(db, input.runnerId))
    return { ok: false };
  return { ok: true, assertion: null };
}
