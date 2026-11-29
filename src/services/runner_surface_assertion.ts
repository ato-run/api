/** Native Surface uses the existing Runner key and live Run/lease relationship.
 * No global HMAC key is sent to a Connected/User Runner. */
import { and, eq, gt, inArray, isNull, isNotNull, ne, or } from "drizzle-orm";
import { isOnline } from "../routes/runners";
import { parseSupportedLeaseKinds } from "./connected_runner_select";
import { splitRuntimeReadyEvidence } from "./capsule_bundle";
import type { Bindings } from "../bindings";
import type { createDb } from "../db";
import {
  portableApplicationImports,
  portableApplicationVerificationJobs,
  runnerDevices,
  runnerLeases,
  runs,
  type AppProxyBinding,
} from "../db/schema";
import { runnerHttpAssertionKey } from "./run_control_session";
import {
  hmacSurfaceAssertionSigner,
  validateSurfaceAssertion,
  surfaceExecutionScopeSchema,
  type SurfaceExecutionScope,
  type SurfaceOperationalControls,
} from "./session_surface";
import type { SurfaceAssertionCodec } from "./surface_assertion_keyring";

export const RUNNER_SURFACE_ASSERTION_KID = "ato.runner-surface@1";

/** Called only after app-proxy ownership/origin checks, using its persisted binding. */
export async function resolveLiveRunnerSurfaceScope(
  db: ReturnType<typeof createDb>,
  binding: Pick<AppProxyBinding, "runId" | "runnerId" | "leaseId"> &
    Partial<Pick<AppProxyBinding, "ownerUserId">>,
  nowSeconds: number,
): Promise<{
  sessionId: string;
  execution: SurfaceExecutionScope;
  expiresAt: number | null;
  surfaceControls?: SurfaceOperationalControls;
} | null> {
  if (!binding.runnerId || !binding.leaseId) return null;
  const nowIso = new Date(nowSeconds * 1000).toISOString();
  const [row] = await db
    .select({
      sessionId: runs.sessionId,
      userId: runs.userId,
      expiresAt: runnerLeases.expiresAt,
      commandJson: runnerLeases.commandJson,
      executionEvidenceJson: runnerLeases.executionEvidenceJson,
      runner: runnerDevices,
    })
    .from(runs)
    .innerJoin(runnerLeases, eq(runnerLeases.runId, runs.id))
    .innerJoin(runnerDevices, eq(runnerDevices.id, runnerLeases.runnerId))
    .where(
      and(
        eq(runs.id, binding.runId),
        inArray(runs.status, ["ready", "running"]),
        ne(runnerDevices.status, "revoked"),
        eq(runnerLeases.id, binding.leaseId),
        eq(runnerLeases.runnerId, binding.runnerId),
        eq(runnerLeases.status, "ready"),
        isNull(runnerLeases.stopRequestedAt),
        isNull(runnerLeases.stoppedAt),
        or(isNull(runnerLeases.expiresAt), gt(runnerLeases.expiresAt, nowIso)),
      ),
    )
    .limit(1);
  if (!row?.sessionId) return null;
  let native = false;
  let nativePixel = false;
  try {
    const command = JSON.parse(row.commandJson);
    native = command?.launch_spec?.realization?.native_surface !== undefined;
    nativePixel =
      command?.session_surface?.kind === "pixel_stream" &&
      command?.launch_spec?.realization?.kind === "oci" &&
      command.launch_spec.realization.native_surface?.adapter?.surface?.kind ===
        "pixel_stream";
  } catch {
    return null;
  }
  if (native) {
    if (!row.userId) return null;
    // Trust the existing Rust-receipt acceptance write, never re-evaluate K
    // here. A transport-ready lease cannot mint viewer credentials until the
    // same import/Run/lease's completed verification job committed its receipt.
    const [accepted] = await db
      .select({ id: portableApplicationImports.id })
      .from(portableApplicationImports)
      .innerJoin(
        portableApplicationVerificationJobs,
        and(
          eq(
            portableApplicationVerificationJobs.importId,
            portableApplicationImports.id,
          ),
          eq(
            portableApplicationVerificationJobs.runId,
            portableApplicationImports.runId,
          ),
          eq(
            portableApplicationVerificationJobs.leaseId,
            portableApplicationImports.leaseId,
          ),
        ),
      )
      .where(
        and(
          eq(portableApplicationImports.ownerUserId, row.userId),
          eq(portableApplicationImports.runId, binding.runId),
          eq(portableApplicationImports.leaseId, binding.leaseId),
          eq(portableApplicationImports.verificationStatus, "verified"),
          eq(portableApplicationVerificationJobs.status, "completed"),
          isNotNull(portableApplicationImports.verificationReceiptJson),
          eq(
            portableApplicationVerificationJobs.verificationReceiptJson,
            portableApplicationImports.verificationReceiptJson,
          ),
        ),
      )
      .limit(1);
    if (!accepted) return null;
  }
  let surfaceControls: SurfaceOperationalControls | undefined;
  if (
    nativePixel &&
    row.userId &&
    binding.ownerUserId === row.userId &&
    isOnline(row.runner, new Date(nowSeconds * 1000))
  ) {
    try {
      const saved = splitRuntimeReadyEvidence(
        JSON.parse(row.executionEvidenceJson ?? "null"),
      );
      if (saved?.controls) {
        const features = parseSupportedLeaseKinds(row.runner.capabilitiesJson);
        const available = {
          clipboard_paste:
            saved.controls.clipboard_paste &&
            features.includes("runtime_feature=native_text_paste_v1"),
          framebuffer_resize:
            saved.controls.framebuffer_resize &&
            features.includes("runtime_feature=native_framebuffer_resize_v1"),
        };
        if (available.clipboard_paste || available.framebuffer_resize)
          surfaceControls = available;
      }
    } catch {
      /* Missing/malformed physical evidence grants neither control. */
    }
  }
  return {
    ...(surfaceControls ? { surfaceControls } : {}),
    sessionId: row.sessionId,
    execution: {
      run_id: binding.runId,
      lease_id: binding.leaseId,
      runner_id: binding.runnerId,
    },
    expiresAt: row.expiresAt
      ? Math.floor(Date.parse(row.expiresAt) / 1000)
      : null,
  };
}

/** Root stays in the API. The per-Runner key is the one already sent in its lease. */
export async function buildRunnerSurfaceAssertionCodec(
  env: Bindings,
  execution: SurfaceExecutionScope,
): Promise<SurfaceAssertionCodec | null> {
  const parsed = surfaceExecutionScopeSchema.safeParse(execution);
  if (!parsed.success) return null;
  const secret = await runnerHttpAssertionKey(env, parsed.data.runner_id);
  if (!secret) return null;
  const signer = hmacSurfaceAssertionSigner({ secret });
  return {
    kid: RUNNER_SURFACE_ASSERTION_KID,
    signer: {
      sign: (claims) =>
        signer.sign({
          ...claims,
          kid: RUNNER_SURFACE_ASSERTION_KID,
          execution: parsed.data,
        }),
    },
    validator: {
      validate: (params) =>
        validateSurfaceAssertion({
          secret,
          ...params,
          expected: { ...params.expected, execution: parsed.data },
        }),
    },
  };
}
