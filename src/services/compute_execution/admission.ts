import type { Database } from "../../db";
import type { ManagedCpuPoolEnv } from "../../core/platform_ports";
import {
  planComputeInstanceExecution,
  type ComputeInstanceExecutionPlan,
} from "./offer";

export type ExecutionAdmissionResult =
  | { ok: true; plan: ComputeInstanceExecutionPlan }
  | {
      ok: false;
      error:
        | "execution_quote_invalid"
        | "execution_quote_expired"
        | "execution_quote_stale";
    };

function expiryFromQuoteId(quoteId: string): string | null {
  const match = /^eq1\.(\d+)\.[0-9a-f]{64}$/.exec(quoteId);
  if (!match) return null;
  const timestamp = Number(match[1]);
  if (!Number.isSafeInteger(timestamp)) return null;
  return new Date(timestamp).toISOString();
}

/** Recompute the read-only plan; a quote is never accepted as authority. */
export async function admitComputeInstanceExecution(
  db: Database,
  input: {
    instanceId: string;
    userId: string;
    quoteId: string;
    provider?: "personal_runner" | "managed_cloud";
    poolEnv?: ManagedCpuPoolEnv;
  },
): Promise<ExecutionAdmissionResult> {
  const expiresAt = expiryFromQuoteId(input.quoteId);
  if (!expiresAt) return { ok: false, error: "execution_quote_invalid" };
  if (Date.parse(expiresAt) <= Date.now()) {
    return { ok: false, error: "execution_quote_expired" };
  }
  const replanned = await planComputeInstanceExecution(db, {
    instanceId: input.instanceId,
    userId: input.userId,
    expiresAt,
    provider: input.provider,
    poolEnv: input.poolEnv,
  });
  if (!replanned.ok || replanned.plan.offer.quote_id !== input.quoteId) {
    return { ok: false, error: "execution_quote_stale" };
  }
  return { ok: true, plan: replanned.plan };
}
