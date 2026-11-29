import { surfaceOperationalControlsSchema } from "../services/session_surface";
import { parseSupportedLeaseKinds } from "../services/connected_runner_select";
import { requiredRouteParam } from "../http_route_params";
import {
  ociExecutionPrincipalSchema,
  hasNativeDisplayEvidence,
  validateOciPrincipalPlacement,
} from "../services/oci_execution_principal";
/**
 * Runner lease status reporting — Connected Runner run dispatch (PR C).
 *
 * The runner that claimed a lease reports its execution progress here with
 * its runner token. Every runs.status change for an external-runner run
 * originates from one of these reports — the API never invents progress.
 *
 * Status vocabulary (lease → mirrored runs.status):
 *   preparing → provisioning   (fetching source / provisioning toolchains)
 *   running   → starting       (workload launched, readiness NOT confirmed —
 *                               the honest StartedWithoutReadiness state)
 *   ready     → ready          (the device's local honest-readiness chain
 *                               (ato#608–#611) observed a real ready signal)
 *   failed    → failed         (exit before ready / launch error)
 *
 * `ready` is terminal-success for the dispatch; `failed` is terminal-failure.
 * Transitions only move forward; reports on someone else's lease are 404 to
 * the wrong runner, and a revoked runner fails closed.
 */

import {
  findPendingRouteForRun,
  markRouteReady,
} from "../services/runtime_routes/routes";
import { recordRunOutcome, runAnalytics } from "../services/run_rows";
import { runInBackground } from "../core/background";
import { platformPorts } from "../core/platform_ports";
import { openLeaseComputeIntervalStatement } from "../services/lease_compute_intervals";
import { Hono, type Context } from "hono";
import { z } from "zod";
import { zValidator } from "@hono/zod-validator";
import {
  and,
  asc,
  eq,
  exists,
  inArray,
  isNull,
  notInArray,
  sql,
} from "drizzle-orm";
import type { BatchItem } from "drizzle-orm/batch";

import type { ContentfulStatusCode } from "hono/utils/http-status";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import {
  appProxyBindings,
  capsuleBundles,
  capsuleBundleValidationJobs,
  capsuleComposeJobs,
  capsuleHostedCaptureAttempts,
  capsuleHostedSessions,
  capsuleObjectGraphObjects,
  capsuleObjectGraphs,
  capsulePresentationAssets,
  portableApplicationImports,
  runnerDevices,
  runnerLeases,
  runs,
} from "../db/schema";
import {
  MAX_CAPSULE_BUNDLE_BYTES,
  mintCapsuleBundleId,
  mintCapsulePostId,
  mintCapsuleShareId,
  mintCapsuleValidationJobId,
  portableBundleVerificationReportSchema,
  sha256Ref,
} from "../services/capsule_bundle";
import { parseRuntimeSecretGrants } from "../services/runtime_binding_grants";
import {
  CAPSULE_OBJECT_UPLOAD_TTL_MS,
  indexStorageKey,
  mintCapsuleObjectGraphId,
  mintCapsuleObjectValidationJobId,
  objectStorageKey,
  objectUploadStorageKey,
  prepareCapsuleObjectGraphSchema,
  tenantScope,
  validateObjectGraph,
} from "../services/capsule_object_transport";
import { openCapsuleBindings } from "../services/capsule_binding_grant";
import {
  APP_PROXY_ACCESS_MODE_GUEST,
  ensureAppProxyBinding,
  ensureGuestPreviewAppProxyBinding,
} from "../app_proxy";
import {
  findRunnerByToken,
  bearerToken,
  runnerDeviceSignatureMiddleware,
} from "./runners";
import {
  RUNNER_TOKEN_PREFIX,
  sha256Hex,
  runnerTokenAudienceMatches,
} from "../services/runner_tokens";
import { setPrivateNoStore } from "../http_cache";
import { createFailureReport } from "../services/diagnostics";
import {
  getManagedIngressState,
  readyUrlAllowedBySlots,
} from "../services/runner_ingress";
import {
  recordConfirmedLeaseTeardown,
  repairExactTerminalStop,
  repairTerminalRunResources,
  TERMINAL_RUN_STATUSES,
  TerminalResourceCleanupError,
} from "../services/run_stop";
import {
  runReadyEventInsertViaRunsLookup,
  runReadyEventInsertWithKnownCapsule,
} from "../services/run_count";
import {
  SESSION_SURFACE_CONTRACT_VERSION,
  sessionSurfaceDescriptorSchema,
  type SessionSurfaceDescriptor,
} from "../services/session_surface";
import {
  markAlwaysOnRunReady,
  scheduleAlwaysOnRestartForRun,
} from "../services/always_on";
import { reconcilePortableImportForLease } from "../services/portable_attempt_lifecycle";
import {
  activateRuntimeTcpBindings,
  detachRuntimeTcpBindings,
} from "../services/network_authorization";
import { renewExecutionAuthorization } from "../services/execution_authorization";
import {
  SURFACE_ACTIVATION_VERSION,
  probeSurfaceActivation,
} from "../services/surface_activation";
import {
  RUN_HTTP_ASSERTION_HEADER,
  mintRunnerHttpAssertion,
} from "../services/run_control_session";
import { resolveRunnerForwardAssertion } from "../services/runner_ingress_scope";
import {
  acknowledgeSessionHorizon,
  getRunnerSessionHorizon,
  markRunSessionServing,
  runnerSupportsSessionHorizonExtension,
  SESSION_HORIZON_MAX_DURATION_SECS,
  SESSION_HORIZON_MAX_IDLE_GRACE_SECS,
  SessionContinuationError,
} from "../services/session_continuation";
import { ensureArchivedCapsuleStopRequest } from "../services/archived_capsule_cleanup";
import { blake3DigestLabel } from "../services/hash";
import { settleConfirmedRunState } from "../services/dynamic_state/settlement";
import { readBoundedBody, SizeLimitError } from "../services/instance_limits";
import {
  readRunnerVerificationAssignment,
  recordProcessRunReceipt,
} from "../services/compute_runs/contract_verification";
import {
  portableServiceReplacementEnabled,
  readPendingServiceReplacement,
  recordServiceReplacementReport,
} from "../services/portable_service_replacement";

export const runnerLeasesRoutes = new Hono<AppEnv>();

runnerLeasesRoutes.use("*", async (c, next) => {
  setPrivateNoStore(c);
  await next();
});

// ISSUE-02 §11.4: the lease control endpoints listed in the contract require a
// device-key signature when the Runner has an active key. The middleware is a
// no-op for a flag-off deployment and for a Runner that never registered a key.
runnerLeasesRoutes.use("/:id/status", runnerDeviceSignatureMiddleware);
runnerLeasesRoutes.use("/:id/control", runnerDeviceSignatureMiddleware);
runnerLeasesRoutes.use("/:id/stopped", runnerDeviceSignatureMiddleware);
runnerLeasesRoutes.use(
  "/:id/service-replacements/:replacementId",
  runnerDeviceSignatureMiddleware,
);

// The assignment is server-owned and lease-bound. A Runner may observe only
// the immutable K/D for its own claimed Run; it cannot select a different K.
runnerLeasesRoutes.get("/:id/contract-verification", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const runner = await findRunnerByToken(createDb(c.env.DB), token);
  if (!runner || runner.status !== "active") return c.json({ error: "invalid_runner_token" }, 401);
  const row = await readRunnerVerificationAssignment(c.env.DB, c.req.param("id"), runner.id);
  if (!row) return c.json({ error: "not_found" }, 404);
  if (row.status !== "pending" || row.stop_requested_at || row.stopped_at ||
      (row.expires_at !== null && Date.parse(row.expires_at) <= Date.now()) ||
      !["claimed", "preparing", "running", "ready"].includes(row.lease_status))
    return c.json({ error: "assignment_no_longer_current" }, 409);
  let frozen: unknown;
  try { frozen = JSON.parse(row.frozen_input_json); }
  catch { return c.json({ error: "assignment_invalid" }, 409); }
  return c.json({ assignment: {
    run_id: row.run_id, lease_id: row.lease_id,
    compute_instance_id: row.compute_instance_id, compute_schema_id: row.compute_schema_id,
    materialization_ref: row.materialization_ref, source_closure_ref: row.source_closure_ref,
    contract_ref: row.contract_ref, derivation_ref: row.derivation_ref,
    frozen_input: frozen,
  } });
});

runnerLeasesRoutes.post("/:id/contract-verification", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const runner = await findRunnerByToken(createDb(c.env.DB), token);
  if (!runner || runner.status !== "active") return c.json({ error: "invalid_runner_token" }, 401);
  let body: unknown;
  try {
    const bytes = await readBoundedBody(c.req.raw.body, 256 * 1024, "receipt_too_large", c.req.header("content-length"));
    body = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes));
  } catch (error) {
    return error instanceof SizeLimitError ? c.json({ error: "receipt_too_large" }, 413) : c.json({ error: "invalid_json" }, 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body) ||
      Object.keys(body).length !== 1 || !("receipt" in body))
    return c.json({ error: "invalid_body" }, 400);
  const recorded = await recordProcessRunReceipt(c.env.DB, {
    leaseId: c.req.param("id"), runnerId: runner.id, receipt: body.receipt,
  });
  if (!recorded.ok)
    return recorded.error === "assignment_not_found"
      ? c.json({ error: "not_found" }, 404)
      : c.json({ error: recorded.error }, 409);
  return c.json(recorded);
});

const computationHeadUpdateSchema = z
  .object({
    operation_id: z.string().regex(/^[A-Za-z0-9:_-]{1,160}$/),
    run_seq: z.number().int().min(1).max(Number.MAX_SAFE_INTEGER),
    head_before: z.string().regex(/^blake3:[0-9a-f]{64}$/),
    head_after: z.string().regex(/^blake3:[0-9a-f]{64}$/),
  })
  .strict();

type CurrentHeadRow = {
  run_id: string;
  current_computation_ref: string;
  current_run_seq: number;
  current_head_operation_id: string | null;
  current_head_before: string | null;
};

async function currentHeadForAssignedLease(
  c: Context<AppEnv>,
  leaseId: string,
  runnerId: string,
): Promise<CurrentHeadRow | null> {
  return c.env.DB.prepare(
    `SELECT s.run_id, s.current_computation_ref, s.current_run_seq,
            s.current_head_operation_id, s.current_head_before
       FROM capsule_hosted_sessions s
       JOIN runner_leases l ON l.id = s.lease_id AND l.run_id = s.run_id
      WHERE s.lease_id = ?1 AND l.runner_id = ?2
        AND l.status IN ('claimed', 'preparing', 'running', 'ready')
        AND l.stop_requested_at IS NULL AND l.stopped_at IS NULL
      LIMIT 1`,
  )
    .bind(leaseId, runnerId)
    .first<CurrentHeadRow>();
}

function isIdempotentHeadRetry(
  row: CurrentHeadRow,
  body: z.infer<typeof computationHeadUpdateSchema>,
): boolean {
  return (
    row.current_computation_ref === body.head_after &&
    row.current_run_seq === body.run_seq &&
    row.current_head_operation_id === body.operation_id &&
    row.current_head_before === body.head_before
  );
}

/** Runner-authoritative CAS projection of an already accepted logical step.
 * The control plane validates lease ownership and order only; it never
 * re-executes Semantics or infers a ComputationRef from Records/physical data. */
runnerLeasesRoutes.post(
  "/:id/computation-head",
  zValidator("json", computationHeadUpdateSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return c.json({ error: "auth_required" }, 401);
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner || runner.status === "revoked") {
      return c.json({ error: "invalid_runner_token" }, 401);
    }

    const leaseId = c.req.param("id");
    const body = c.req.valid("json");
    const before = await currentHeadForAssignedLease(c, leaseId, runner.id);
    if (!before) return c.json({ error: "not_found" }, 404);
    if (isIdempotentHeadRetry(before, body)) {
      return c.json({
        ok: true,
        idempotent: true,
        current_head: before.current_computation_ref,
        run_seq: before.current_run_seq,
      });
    }

    const now = new Date().toISOString();
    const update = await c.env.DB.prepare(
      `UPDATE capsule_hosted_sessions
          SET current_computation_ref = ?1,
              current_run_seq = ?2,
              current_head_updated_at = ?3,
              current_head_operation_id = ?4,
              current_head_before = ?5,
              updated_at = ?3
        WHERE lease_id = ?6
          AND current_computation_ref = ?5
          AND current_run_seq = ?7
          AND EXISTS (
            SELECT 1 FROM runner_leases l
             WHERE l.id = ?6 AND l.run_id = capsule_hosted_sessions.run_id
               AND l.runner_id = ?8
               AND l.status IN ('claimed', 'preparing', 'running', 'ready')
               AND l.stop_requested_at IS NULL AND l.stopped_at IS NULL
          )`,
    )
      .bind(
        body.head_after,
        body.run_seq,
        now,
        body.operation_id,
        body.head_before,
        leaseId,
        body.run_seq - 1,
        runner.id,
      )
      .run();
    if (update.meta.changes === 1) {
      return c.json({
        ok: true,
        idempotent: false,
        current_head: body.head_after,
        run_seq: body.run_seq,
      });
    }

    // Re-read after the atomic CAS to distinguish a lost response retry from
    // a stale/concurrent request. We never accept same-sequence alternatives.
    const after = await currentHeadForAssignedLease(c, leaseId, runner.id);
    if (after && isIdempotentHeadRetry(after, body)) {
      return c.json({
        ok: true,
        idempotent: true,
        current_head: after.current_computation_ref,
        run_seq: after.current_run_seq,
      });
    }
    return c.json(
      {
        error: "stale_computation_head",
        current_head: after?.current_computation_ref ?? null,
        current_run_seq: after?.current_run_seq ?? null,
      },
      409,
    );
  },
);

type RuntimeGraphAccess = {
  graphId: string;
  indexDigest: string;
  indexStorageKey: string;
  rootComputationRef: string;
  bundleId: string;
};

/** Resolve one immutable ready graph through an assigned hosted-session lease.
 * The lease is the short-lived capability: no endpoint accepts an arbitrary
 * tenant CAS digest without first binding it to this exact graph. */
async function authorizedRuntimeGraph(
  c: Context<AppEnv>,
): Promise<RuntimeGraphAccess | Response> {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const access = await platformPorts().capsuleShares.sessionGraphAccess(db, {
    leaseId: requiredRouteParam(c.req.param("id")),
    runnerId: runner.id,
    now: new Date().toISOString(),
  });
  if (!access) return c.json({ error: "not_found" }, 404);
  try {
    const command = JSON.parse(access.commandJson) as Record<string, unknown>;
    const portable =
      (command.kind === "portable_capsule_v2" ||
        command.kind === "portable_capsule_replay_v1") &&
      command.bundle_id === access.bundleId;
    const activity =
      command.kind === "activity_browser_executor_v0" &&
      command.activity_run_id === access.runId &&
      typeof command.activity_id === "string";
    if (!portable && !activity) {
      return c.json({ error: "wrong_bundle_graph" }, 404);
    }
  } catch {
    return c.json({ error: "wrong_bundle_graph" }, 404);
  }
  return {
    graphId: access.graphId,
    indexDigest: access.indexDigest,
    indexStorageKey: access.indexStorageKey,
    rootComputationRef: access.rootComputationRef,
    bundleId: access.bundleId,
  };
}

runnerLeasesRoutes.get("/:id/object-graph", async (c) => {
  const access = await authorizedRuntimeGraph(c);
  if (access instanceof Response) return access;
  const object = await c.env.ARTIFACT_BUCKET.get(access.indexStorageKey);
  if (!object) return c.json({ error: "index_missing" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/vnd.ato.capsule-object-index+json",
      "cache-control": "private, no-store",
      "x-ato-bundle-index-digest": access.indexDigest,
      "x-ato-root-computation-ref": access.rootComputationRef,
      "x-ato-object-graph-id": access.graphId,
      "x-ato-bundle-id": access.bundleId,
    },
  });
});

runnerLeasesRoutes.get("/:id/object-graph/objects/:contentRef", async (c) => {
  const access = await authorizedRuntimeGraph(c);
  if (access instanceof Response) return access;
  const row = await c.env.DB.prepare(
    `SELECT storage_key, size_bytes FROM capsule_object_graph_objects
      WHERE graph_id = ?1 AND content_ref = ?2`,
  )
    .bind(access.graphId, c.req.param("contentRef"))
    .first<{ storage_key: string; size_bytes: number }>();
  if (!row) return c.json({ error: "undeclared_object" }, 404);
  const object = await c.env.ARTIFACT_BUCKET.get(row.storage_key);
  if (!object) return c.json({ error: "object_missing" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(row.size_bytes),
      "cache-control": "private, no-store",
      "x-ato-content-ref": c.req.param("contentRef"),
      "x-ato-object-graph-id": access.graphId,
    },
  });
});

/** Lease-scoped immutable bundle fetch. The command carries a bundle_id but
 * never an R2 key; only the runner assigned to this lease can resolve bytes. */
runnerLeasesRoutes.get("/:id/capsule-bundle", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [lease] = await db
    .select()
    .from(runnerLeases)
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  if (!lease || lease.runnerId !== runner.id || lease.status === "pending") {
    return c.json({ error: "not_found" }, 404);
  }
  let bundleId: string | null = null;
  let activityScope: { activityId: string; activityRunId: string } | null =
    null;
  try {
    const command = JSON.parse(lease.commandJson) as Record<string, unknown>;
    if (
      (command.kind === "portable_capsule_v2" ||
        command.kind === "portable_capsule_replay_v1") &&
      typeof command.bundle_id === "string"
    ) {
      bundleId = command.bundle_id;
    } else if (
      command.kind === "activity_browser_executor_v0" &&
      typeof command.activity_id === "string" &&
      typeof command.activity_run_id === "string"
    ) {
      activityScope = {
        activityId: command.activity_id,
        activityRunId: command.activity_run_id,
      };
    }
  } catch {
    bundleId = null;
  }
  if (activityScope) {
    bundleId = await platformPorts().capsuleShares.activitySourceBundle(db, {
      activityRunId: activityScope.activityRunId,
      activityId: activityScope.activityId,
      leaseId: lease.id,
    });
  }
  if (!bundleId) return c.json({ error: "not_portable_capsule_lease" }, 409);
  const [bundle] = await db
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, bundleId))
    .limit(1);
  if (!bundle || bundle.validationStatus !== "ready") {
    return c.json({ error: "bundle_not_ready" }, 409);
  }
  const object = await c.env.ARTIFACT_BUCKET.get(bundle.storageKey);
  if (!object) return c.json({ error: "bundle_missing" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/vnd.ato.capsule",
      "cache-control": "private, no-store",
      "x-ato-transport-digest": bundle.transportDigest,
      "x-ato-root-computation-ref": bundle.rootComputationRef ?? "",
    },
  });
});

runnerLeasesRoutes.get("/:id/compose-inputs/:bundleId", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [lease] = await db
    .select()
    .from(runnerLeases)
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  if (!lease || lease.runnerId !== runner.id || lease.status === "pending") {
    return c.json({ error: "not_found" }, 404);
  }
  let allowed = false;
  try {
    const command = JSON.parse(lease.commandJson) as {
      kind?: unknown;
      compose_inputs?: Array<{ bundle_id?: unknown }>;
    };
    allowed =
      command.kind === "portable_capsule_compose_v1" &&
      Array.isArray(command.compose_inputs) &&
      command.compose_inputs.some(
        (input) => input.bundle_id === c.req.param("bundleId"),
      );
  } catch {
    allowed = false;
  }
  if (!allowed) return c.json({ error: "not_found" }, 404);
  const [bundle] = await db
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, c.req.param("bundleId")))
    .limit(1);
  if (!bundle || bundle.validationStatus !== "ready") {
    return c.json({ error: "bundle_not_ready" }, 409);
  }
  const object = await c.env.ARTIFACT_BUCKET.get(bundle.storageKey);
  if (!object) return c.json({ error: "bundle_missing" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/vnd.ato.capsule",
      "cache-control": "private, no-store",
      "x-ato-transport-digest": bundle.transportDigest,
    },
  });
});

runnerLeasesRoutes.put("/:id/compose-output", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [row] = await db
    .select({ lease: runnerLeases, job: capsuleComposeJobs })
    .from(runnerLeases)
    .innerJoin(
      capsuleComposeJobs,
      eq(capsuleComposeJobs.leaseId, runnerLeases.id),
    )
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  if (
    !row ||
    row.lease.runnerId !== runner.id ||
    row.lease.status === "pending" ||
    row.job.status !== "queued"
  ) {
    return c.json({ error: "compose_not_uploadable" }, 409);
  }
  const declaredSize = Number(c.req.header("content-length") ?? "0");
  if (declaredSize > MAX_CAPSULE_BUNDLE_BYTES) {
    return c.json({ error: "bundle_too_large" }, 413);
  }
  const bytes = await c.req.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_CAPSULE_BUNDLE_BYTES) {
    return c.json({ error: "bundle_size_invalid" }, 413);
  }
  const bundleId = mintCapsuleBundleId();
  const validationJobId = mintCapsuleValidationJobId();
  const storageKey = `capsule-bundles/quarantine/${bundleId}.capsule`;
  const digest = await sha256Ref(bytes);
  const now = new Date().toISOString();
  await c.env.ARTIFACT_BUCKET.put(storageKey, bytes, {
    httpMetadata: { contentType: "application/vnd.ato.capsule" },
  });
  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO capsule_bundles (
         id, owner_user_id, transport_digest, size_bytes, storage_key,
         validation_status, upload_expires_at, created_at, updated_at
       ) VALUES (?1, ?2, ?3, ?4, ?5, 'validating', ?6, ?6, ?6)`,
    ).bind(
      bundleId,
      row.job.ownerUserId,
      digest,
      bytes.byteLength,
      storageKey,
      now,
    ),
    c.env.DB.prepare(
      `INSERT INTO capsule_bundle_validation_jobs (
         id, bundle_id, status, created_at, updated_at
       ) VALUES (?1, ?2, 'queued', ?3, ?3)`,
    ).bind(validationJobId, bundleId, now),
    c.env.DB.prepare(
      `UPDATE capsule_compose_jobs
          SET status = 'validating', output_bundle_id = ?2, updated_at = ?3
        WHERE id = ?1 AND status = 'queued'`,
    ).bind(row.job.id, bundleId, now),
  ]);
  return c.json({ bundle_id: bundleId, validation_status: "validating" }, 202);
});

const replayRecordProgressSchema = z
  .object({
    id: z
      .object({
        stream: z.string().min(1).max(160),
        seq: z.number().int().min(0),
      })
      .strict(),
    protocol_id: z.string().min(1).max(160),
    port_id: z.string().min(1).max(160),
    direction: z.enum(["inbound", "outbound", "internal"]),
  })
  .strict();
const replayWorkerEventSchema = z.discriminatedUnion("type", [
  z
    .object({
      type: z.literal("prepared"),
      anchor_root: z.string().regex(/^blake3:[0-9a-f]{64}$/),
      target_root: z.string().regex(/^blake3:[0-9a-f]{64}$/),
      cursor: z.literal(0),
      total_records: z.number().int().min(0).max(1_000_000),
    })
    .strict(),
  z
    .object({
      type: z.literal("progress"),
      cursor: z.number().int().min(1).max(1_000_000),
      total_records: z.number().int().min(1).max(1_000_000),
      current_head: z.string().regex(/^blake3:[0-9a-f]{64}$/),
      current_record: replayRecordProgressSchema,
    })
    .strict(),
  z
    .object({
      type: z.literal("complete"),
      cursor: z.number().int().min(0).max(1_000_000),
      total_records: z.number().int().min(0).max(1_000_000),
      current_head: z.string().regex(/^blake3:[0-9a-f]{64}$/),
      surface: z
        .object({
          root_computation_ref: z.string().regex(/^blake3:[0-9a-f]{64}$/),
          branch: z.literal("replay-session"),
          exported_ports: z
            .array(
              z
                .object({
                  port_id: z.string().min(1).max(160),
                  protocol: z.string().min(1).max(160),
                  local_endpoint: z.string().max(256).nullable(),
                })
                .passthrough(),
            )
            .max(128),
        })
        .strict(),
    })
    .strict(),
]);
const replayProgressReportSchema = z
  .object({
    status: z.enum(["playing", "complete"]),
    event: replayWorkerEventSchema,
  })
  .strict();

/** Runner-authoritative, payload-free progress for a temporary Replay
 * Session. It updates only the Replay run projection and never appends a
 * Record, advances a branch, or touches Capsule Post/Fork resources. */
runnerLeasesRoutes.post(
  "/:id/replay-progress",
  zValidator("json", replayProgressReportSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return c.json({ error: "auth_required" }, 401);
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner || runner.status === "revoked") {
      return c.json({ error: "invalid_runner_token" }, 401);
    }
    const [row] = await db
      .select({ lease: runnerLeases, run: runs })
      .from(runnerLeases)
      .innerJoin(runs, eq(runs.id, runnerLeases.runId))
      .where(eq(runnerLeases.id, c.req.param("id")))
      .limit(1);
    if (
      !row ||
      row.lease.runnerId !== runner.id ||
      row.lease.status === "pending"
    ) {
      return c.json({ error: "not_found" }, 404);
    }
    let command: { kind?: unknown; expected_root_computation_ref?: unknown };
    let replay: Record<string, unknown>;
    try {
      command = JSON.parse(row.lease.commandJson) as typeof command;
      replay = JSON.parse(row.run.sourceJson ?? "null") as Record<
        string,
        unknown
      >;
    } catch {
      return c.json({ error: "invalid_replay_state" }, 409);
    }
    if (
      command.kind !== "portable_capsule_replay_v1" ||
      replay.kind !== "portable_capsule_replay_v1" ||
      typeof command.expected_root_computation_ref !== "string"
    ) {
      return c.json({ error: "not_replay_lease" }, 409);
    }
    const body = c.req.valid("json");
    const event = body.event;
    const previousCursor =
      typeof replay.cursor === "number" ? replay.cursor : 0;
    const previousTotal =
      typeof replay.total_records === "number" ? replay.total_records : null;
    if (
      (body.status === "complete") !== (event.type === "complete") ||
      (event.type === "prepared" &&
        (previousCursor !== 0 ||
          event.target_root !== command.expected_root_computation_ref)) ||
      (event.type === "progress" &&
        (event.cursor !== previousCursor + 1 ||
          (previousTotal !== null && event.total_records !== previousTotal))) ||
      (event.type === "complete" &&
        (event.cursor !== event.total_records ||
          event.cursor !== previousCursor ||
          event.current_head !== command.expected_root_computation_ref ||
          event.surface.root_computation_ref !==
            command.expected_root_computation_ref))
    ) {
      return c.json({ error: "invalid_replay_progress" }, 409);
    }
    const next = {
      ...replay,
      status: body.status,
      anchor_root:
        event.type === "prepared" ? event.anchor_root : replay.anchor_root,
      target_root: command.expected_root_computation_ref,
      cursor: event.cursor,
      total_records: event.total_records,
      current_head:
        event.type === "prepared" ? event.anchor_root : event.current_head,
      current_record:
        event.type === "progress"
          ? event.current_record
          : replay.current_record,
    };
    await db
      .update(runs)
      .set({
        sourceJson: JSON.stringify(next),
        updatedAt: new Date().toISOString(),
      })
      .where(eq(runs.id, row.run.id));
    return c.json({ ok: true, cursor: event.cursor, status: body.status });
  },
);

/** Lease/Run states in which a Binding value has no Run left to be useful to.
 * A stopped Run keeps no readable secret, so delivery is refused before the
 * grant is decrypted. */
const BINDING_DELIVERY_REFUSED_LEASE_STATUSES = ["stopped", "failed", "cancelled"];
const BINDING_DELIVERY_REFUSED_RUN_STATUSES = [
  "stopping",
  "stopped",
  "cancelled",
  "failed",
];

type BindingDeliveryRefusal = { error: string; status: 409 | 410 };

/**
 * The one liveness rule both Binding delivery routes apply, before and inside
 * the consuming DELETE. Stop requested, stopped, a terminal Run/lease, or an
 * elapsed lease horizon all refuse: the one-time grant is neither decrypted
 * nor consumed by a Run that cannot use it.
 */
async function bindingDeliveryRefusal(
  env: AppEnv["Bindings"],
  leaseId: string,
  runId: string,
): Promise<BindingDeliveryRefusal | null> {
  const row = await env.DB.prepare(
    `SELECT l.status AS lease_status, l.stop_requested_at, l.stopped_at,
            l.expires_at, r.status AS run_status
       FROM runner_leases l
       LEFT JOIN runs r ON r.id = l.run_id
      WHERE l.id = ?1 AND l.run_id = ?2`,
  )
    .bind(leaseId, runId)
    .first<{
      lease_status: string;
      stop_requested_at: string | null;
      stopped_at: string | null;
      expires_at: string | null;
      run_status: string | null;
    }>();
  if (
    !row ||
    row.stop_requested_at !== null ||
    row.stopped_at !== null ||
    BINDING_DELIVERY_REFUSED_LEASE_STATUSES.includes(row.lease_status) ||
    (row.run_status !== null &&
      BINDING_DELIVERY_REFUSED_RUN_STATUSES.includes(row.run_status))
  )
    return { error: "binding_lease_inactive", status: 409 };
  if (row.expires_at !== null && Date.parse(row.expires_at) <= Date.now())
    return { error: "binding_lease_expired", status: 410 };
  return null;
}

/** One-time recipient Binding delivery. Raw values are never persisted in
 * lease commands and only the runner assigned to the claimed lease may redeem
 * the encrypted, short-lived grant. */
runnerLeasesRoutes.get("/:id/capsule-bindings", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [row] = await db
    .select({ lease: runnerLeases, session: capsuleHostedSessions })
    .from(runnerLeases)
    .innerJoin(
      capsuleHostedSessions,
      eq(capsuleHostedSessions.leaseId, runnerLeases.id),
    )
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  const lease = row?.lease;
  if (!lease || lease.runnerId !== runner.id || lease.status === "pending") {
    return c.json({ error: "not_found" }, 404);
  }
  let bundleId: string | null = null;
  try {
    const command = JSON.parse(lease.commandJson) as {
      kind?: unknown;
      bundle_id?: unknown;
    };
    if (
      command.kind === "portable_capsule_v2" &&
      typeof command.bundle_id === "string"
    ) {
      bundleId = command.bundle_id;
    }
  } catch {
    bundleId = null;
  }
  if (!bundleId) return c.json({ error: "not_portable_capsule_lease" }, 409);
  const [bundle] = await db
    .select({ requiredBindingsJson: capsuleBundles.requiredBindingsJson })
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, bundleId))
    .limit(1);
  let requiredBindings: unknown = [];
  try {
    requiredBindings = JSON.parse(bundle?.requiredBindingsJson ?? "[]");
  } catch {
    requiredBindings = [];
  }
  const requiresBindings =
    Array.isArray(requiredBindings) && requiredBindings.length > 0;
  const inactive = await bindingDeliveryRefusal(
    c.env,
    lease.id,
    lease.runId,
  );
  if (inactive) return c.json({ error: inactive.error }, inactive.status);
  // Consuming DELETE: the same liveness guard rides in the statement, so a
  // stop that lands between the read above and here cannot consume the grant.
  const grant = await c.env.DB.prepare(
    `DELETE FROM capsule_hosted_binding_grants
     WHERE run_id = ?1
       AND EXISTS (
         SELECT 1 FROM runner_leases l
          LEFT JOIN runs r ON r.id = l.run_id
          WHERE l.id = ?2 AND l.run_id = ?1
            AND l.stop_requested_at IS NULL AND l.stopped_at IS NULL
            AND l.status NOT IN ('stopped', 'failed', 'cancelled')
            AND COALESCE(r.status, '') NOT IN ('stopping', 'stopped', 'cancelled', 'failed')
            AND (l.expires_at IS NULL OR l.expires_at > ?3)
       )
     RETURNING encrypted_payload, expires_at`,
  )
    .bind(lease.runId, lease.id, new Date().toISOString())
    .first<{ encrypted_payload: string; expires_at: string }>();
  if (!grant) {
    const raced = await bindingDeliveryRefusal(c.env, lease.id, lease.runId);
    if (raced) return c.json({ error: raced.error }, raced.status);
    return requiresBindings
      ? c.json({ error: "binding_grant_consumed" }, 410)
      : c.json({ bindings: {} });
  }
  if (Date.parse(grant.expires_at) <= Date.now()) {
    return c.json({ error: "binding_grant_expired" }, 410);
  }
  let bindings: Record<string, string>;
  try {
    bindings = await openCapsuleBindings(c.env, grant.encrypted_payload, {
      runId: lease.runId,
      leaseId: lease.id,
      parentRoot: row.session.parentRoot,
    });
  } catch {
    return c.json({ error: "binding_grant_invalid" }, 409);
  }
  try {
    bindings = await platformPorts().secrets.resolveRuntimeBindings(
      c.env,
      runner.id,
      lease.runId,
      bindings,
    );
  } catch {
    return c.json({ error: "managed_secret_binding_unavailable" }, 409);
  }
  return c.json({ bindings });
});

/** One-time runtime-launch Binding delivery. The launch spec carries only
 * grant references; raw values cross this authenticated Runner channel once
 * and are deleted from D1 before decryption. */
runnerLeasesRoutes.post("/:id/runtime-bindings", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [row] = await db
    .select({
      lease: runnerLeases,
      rootContractRef: portableApplicationImports.rootContractRef,
      validatorReportJson: capsuleBundles.validatorReportJson,
    })
    .from(runnerLeases)
    .innerJoin(
      portableApplicationImports,
      eq(portableApplicationImports.runId, runnerLeases.runId),
    )
    .innerJoin(
      capsuleBundles,
      eq(capsuleBundles.id, portableApplicationImports.bundleId),
    )
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  const lease = row?.lease;
  if (
    !row ||
    !lease ||
    lease.runnerId !== runner.id ||
    lease.status === "pending"
  ) {
    return c.json({ error: "not_found" }, 404);
  }
  const parsedGrants = parseRuntimeSecretGrants(lease.commandJson);
  if (!parsedGrants.ok) return c.json({ error: parsedGrants.code }, 409);
  const secretGrants = parsedGrants.value;
  if (secretGrants.length === 0) return c.json({ bindings: {} });

  const report = portableBundleVerificationReportSchema.safeParse(
    JSON.parse(row.validatorReportJson ?? "null"),
  );
  if (!report.success) {
    return c.json({ error: "portable_bundle_report_invalid" }, 409);
  }
  const declared = new Set(
    report.data.required_bindings.map((binding) => binding.environment),
  );
  if (
    new Set(secretGrants.map((grant) => grant.name)).size !==
      secretGrants.length ||
    secretGrants.some(
      (grant) =>
        !declared.has(grant.name) ||
        !grant.grant_ref.startsWith("portable-binding:"),
    )
  ) {
    return c.json({ error: "runtime_binding_grants_invalid" }, 409);
  }

  const inactive = await bindingDeliveryRefusal(
    c.env,
    lease.id,
    lease.runId,
  );
  if (inactive) return c.json({ error: inactive.error }, inactive.status);
  // The liveness guard is part of the consuming DELETE so a stop that lands
  // between the read above and this statement cannot consume the grant.
  const grant = await c.env.DB.prepare(
    `DELETE FROM capsule_hosted_binding_grants
     WHERE run_id = ?1
       AND EXISTS (
         SELECT 1 FROM runner_leases l
          LEFT JOIN runs r ON r.id = l.run_id
          WHERE l.id = ?2 AND l.run_id = ?1
            AND l.stop_requested_at IS NULL AND l.stopped_at IS NULL
            AND l.status NOT IN ('stopped', 'failed', 'cancelled')
            AND COALESCE(r.status, '') NOT IN ('stopping', 'stopped', 'cancelled', 'failed')
            AND (l.expires_at IS NULL OR l.expires_at > ?3)
       )
     RETURNING encrypted_payload, expires_at`,
  )
    .bind(lease.runId, lease.id, new Date().toISOString())
    .first<{ encrypted_payload: string; expires_at: string }>();
  if (!grant) {
    const raced = await bindingDeliveryRefusal(c.env, lease.id, lease.runId);
    if (raced) return c.json({ error: raced.error }, raced.status);
    return c.json({ error: "binding_grant_consumed" }, 410);
  }
  if (Date.parse(grant.expires_at) <= Date.now()) {
    return c.json({ error: "binding_grant_expired" }, 410);
  }
  let bindings: Record<string, string>;
  try {
    bindings = await openCapsuleBindings(c.env, grant.encrypted_payload, {
      runId: lease.runId,
      leaseId: lease.id,
      parentRoot: row.rootContractRef,
    });
  } catch {
    return c.json({ error: "binding_grant_invalid" }, 409);
  }
  const names = Object.keys(bindings).sort();
  const expected = secretGrants.map((grant) => grant.name).sort();
  if (
    names.length !== expected.length ||
    names.some((name, index) => name !== expected[index])
  ) {
    return c.json({ error: "runtime_binding_grant_mismatch" }, 409);
  }
  try {
    bindings = await platformPorts().secrets.resolveRuntimeBindings(
      c.env,
      runner.id,
      lease.runId,
      bindings,
      report.data.required_bindings,
    );
  } catch {
    return c.json({ error: "managed_secret_binding_unavailable" }, 409);
  }
  return c.json({ bindings });
});

const captureProgressSchema = z
  .object({
    status: z.enum(["capturing", "uploading", "failed"]),
    error_code: z
      .string()
      .min(1)
      .max(120)
      .regex(/^[a-z0-9_]+$/)
      .optional(),
    capture_ms: z.number().int().nonnegative().optional(),
    capture_barrier_count: z.literal(1).optional(),
  })
  .strict()
  .superRefine((value, ctx) => {
    if (value.status === "uploading" && value.capture_barrier_count !== 1) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "uploading requires one Capture Barrier",
        path: ["capture_barrier_count"],
      });
    }
    if (value.status === "failed" && !value.error_code) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "failed requires error_code",
        path: ["error_code"],
      });
    }
  });

type CaptureGraphRow = {
  id: string;
  owner_user_id: string;
  tenant_scope: string;
  root_computation_ref: string;
  index_digest: string;
  index_sha256: string;
  index_size: number;
  index_storage_key: string;
  visibility_policy: "private";
  status: "uploading" | "validating" | "ready" | "rejected";
  object_count: number;
  logical_bytes: number;
  objects_uploaded: number;
  objects_stored_new: number;
  unique_stored_bytes: number;
  bundle_id: string | null;
  rejection_code: string | null;
  upload_expires_at: string;
  validated_at: string | null;
};

type CaptureGraphObjectRow = {
  graph_id: string;
  ordinal: number;
  content_ref: string;
  size_bytes: number;
  kind: string;
  references_json: string;
  storage_key: string;
  uploaded_by_session: number;
  stored_new_by_session: number;
};

async function runnerCaptureContext(c: Context<AppEnv>) {
  const token = bearerToken(c.req.header("authorization"));
  if (!token)
    return { ok: false as const, status: 401 as const, error: "auth_required" };
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return {
      ok: false as const,
      status: 401 as const,
      error: "invalid_runner_token",
    };
  }
  const [row] = await db
    .select({
      lease: runnerLeases,
      session: capsuleHostedSessions,
      attempt: capsuleHostedCaptureAttempts,
    })
    .from(runnerLeases)
    .innerJoin(
      capsuleHostedSessions,
      eq(capsuleHostedSessions.leaseId, runnerLeases.id),
    )
    .innerJoin(
      capsuleHostedCaptureAttempts,
      eq(capsuleHostedCaptureAttempts.runId, capsuleHostedSessions.runId),
    )
    .where(
      and(
        eq(runnerLeases.id, requiredRouteParam(c.req.param("id"))),
        eq(
          capsuleHostedCaptureAttempts.id,
          requiredRouteParam(c.req.param("captureId")),
        ),
      ),
    )
    .limit(1);
  if (!row || row.lease.runnerId !== runner.id) {
    return { ok: false as const, status: 404 as const, error: "not_found" };
  }
  const canContinue = await platformPorts().capsuleShares.continuationAccess(
    db,
    {
      postId: row.session.parentPostId,
      viewerUserId: row.session.ownerUserId,
      now: new Date().toISOString(),
    },
  );
  if (
    !canContinue ||
    row.lease.status !== "ready" ||
    row.session.continuationVisibility !== "private"
  ) {
    return {
      ok: false as const,
      status: 409 as const,
      error: "capture_unavailable",
    };
  }
  return { ok: true as const, row };
}

async function captureGraphObjects(
  env: AppEnv["Bindings"],
  graphId: string,
): Promise<CaptureGraphObjectRow[]> {
  return (
    await env.DB.prepare(
      "SELECT * FROM capsule_object_graph_objects WHERE graph_id = ?1 ORDER BY ordinal ASC",
    )
      .bind(graphId)
      .all<CaptureGraphObjectRow>()
  ).results;
}

function captureGraphPublic(row: CaptureGraphRow) {
  return {
    graph_id: row.id,
    root_computation_ref: row.root_computation_ref,
    bundle_index_digest: row.index_digest,
    visibility_policy: row.visibility_policy,
    status: row.status,
    object_count: row.object_count,
    declared_object_count: row.object_count,
    logical_bytes: row.logical_bytes,
    objects_uploaded: row.objects_uploaded,
    objects_stored_new: row.objects_stored_new,
    objects_reused: Math.max(0, row.object_count - row.objects_stored_new),
    unique_stored_bytes: row.unique_stored_bytes,
    bundle_id: row.bundle_id,
    rejection_code: row.rejection_code,
    expires_at: row.upload_expires_at,
    validated_at: row.validated_at,
  };
}

/** Runner progress for one atomically claimed current-point capture. Closing a
 * dialog does not cancel this server-side job. */
runnerLeasesRoutes.post(
  "/:id/captures/:captureId/status",
  zValidator("json", captureProgressSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return c.json({ error: "auth_required" }, 401);
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner || runner.status === "revoked") {
      return c.json({ error: "invalid_runner_token" }, 401);
    }
    const [row] = await db
      .select({
        lease: runnerLeases,
        attempt: capsuleHostedCaptureAttempts,
      })
      .from(runnerLeases)
      .innerJoin(
        capsuleHostedSessions,
        eq(capsuleHostedSessions.leaseId, runnerLeases.id),
      )
      .innerJoin(
        capsuleHostedCaptureAttempts,
        eq(capsuleHostedCaptureAttempts.runId, capsuleHostedSessions.runId),
      )
      .where(
        and(
          eq(runnerLeases.id, c.req.param("id")),
          eq(capsuleHostedCaptureAttempts.id, c.req.param("captureId")),
        ),
      )
      .limit(1);
    if (!row || row.lease.runnerId !== runner.id) {
      return c.json({ error: "not_found" }, 404);
    }
    const body = c.req.valid("json");
    if (body.status === row.attempt.status) {
      return c.json({
        capture_request_id: row.attempt.id,
        status: row.attempt.status,
        updated_at: row.attempt.updatedAt,
      });
    }
    const transitionAllowed =
      (row.attempt.status === "capturing" && body.status === "uploading") ||
      (["capturing", "uploading"].includes(row.attempt.status) &&
        body.status === "failed");
    if (!transitionAllowed) {
      return c.json({ error: "capture_state_conflict" }, 409);
    }
    const now = new Date().toISOString();
    await c.env.DB.prepare(
      `UPDATE capsule_hosted_capture_attempts
          SET status = ?2, error_code = ?3, capture_ms = COALESCE(?4, capture_ms),
              capture_barrier_count = COALESCE(?5, capture_barrier_count),
              point_captured_at = CASE WHEN ?2 = 'uploading' THEN ?6 ELSE point_captured_at END,
              upload_started_at = CASE WHEN ?2 = 'uploading' THEN ?6 ELSE upload_started_at END,
              completed_at = CASE WHEN ?2 = 'failed' THEN ?6 ELSE completed_at END,
              total_ms = CASE WHEN ?2 = 'failed'
                THEN MAX(0, CAST((julianday(?6) - julianday(created_at)) * 86400000 AS INTEGER))
                ELSE total_ms END,
              updated_at = ?6
        WHERE id = ?1 AND status = ?7`,
    )
      .bind(
        row.attempt.id,
        body.status,
        body.error_code ?? null,
        body.capture_ms ?? null,
        body.capture_barrier_count ?? null,
        now,
        row.attempt.status,
      )
      .run();
    return c.json({
      capture_request_id: row.attempt.id,
      status: body.status,
      updated_at: now,
    });
  },
);

runnerLeasesRoutes.post(
  "/:id/captures/:captureId/object-graph/prepare",
  zValidator("json", prepareCapsuleObjectGraphSchema),
  async (c) => {
    const context = await runnerCaptureContext(c);
    if (!context.ok) return c.json({ error: context.error }, context.status);
    const { attempt, session } = context.row;
    if (attempt.status !== "uploading") {
      return c.json({ error: "capture_state_conflict" }, 409);
    }
    const body = c.req.valid("json");
    if (
      body.idempotency_key !== attempt.id ||
      body.index.visibility_policy !== "private" ||
      body.index.root_computation_ref !== session.parentRoot
    ) {
      return c.json({ error: "capture_graph_identity_mismatch" }, 409);
    }
    if (attempt.objectGraphId) {
      const graph = await c.env.DB.prepare(
        "SELECT * FROM capsule_object_graphs WHERE id = ?1",
      )
        .bind(attempt.objectGraphId)
        .first<CaptureGraphRow>();
      if (!graph || graph.index_digest !== body.index_digest) {
        return c.json({ error: "capture_graph_idempotency_conflict" }, 409);
      }
      const objects = await captureGraphObjects(c.env, graph.id);
      return c.json({
        ...captureGraphPublic(graph),
        uploads:
          graph.status === "uploading"
            ? objects.map((object) => ({
                content_ref: object.content_ref,
                size_bytes: object.size_bytes,
                upload_url: `/v1/runner-leases/${context.row.lease.id}/captures/${attempt.id}/object-graph/objects/${encodeURIComponent(object.content_ref)}`,
                upload_direct: false,
                upload_headers: { "content-type": "application/octet-stream" },
              }))
            : [],
      });
    }
    let validated;
    try {
      validated = await validateObjectGraph(body.index, body.index_digest);
    } catch {
      return c.json({ error: "invalid_capture_object_graph" }, 422);
    }
    const graphId = mintCapsuleObjectGraphId();
    const scope = await tenantScope(session.ownerUserId);
    const indexKey = indexStorageKey(graphId, body.index_digest);
    const now = new Date().toISOString();
    const expiresAt = new Date(
      Date.now() + CAPSULE_OBJECT_UPLOAD_TTL_MS,
    ).toISOString();
    try {
      await c.env.DB.prepare(
        `INSERT INTO capsule_object_graphs (
           id, owner_user_id, tenant_scope, idempotency_key,
           root_computation_ref, index_digest, index_sha256, index_size,
           index_storage_key, visibility_policy, status, object_count,
           logical_bytes, materializations_json, exported_ports_json,
           required_bindings_json, upload_expires_at, created_at, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'private',
           'uploading', ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?16)`,
      )
        .bind(
          graphId,
          session.ownerUserId,
          scope,
          `capture:${attempt.id}`,
          session.parentRoot,
          body.index_digest,
          validated.indexSha256,
          validated.indexBytes.byteLength,
          indexKey,
          body.index.objects.length,
          validated.logicalBytes,
          JSON.stringify(body.index.materializations),
          JSON.stringify(body.index.exported_ports),
          JSON.stringify(body.index.required_bindings),
          expiresAt,
          now,
        )
        .run();
      const statements = body.index.objects.map((object, ordinal) =>
        c.env.DB.prepare(
          `INSERT INTO capsule_object_graph_objects (
             graph_id, ordinal, content_ref, size_bytes, kind,
             references_json, storage_key
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
        ).bind(
          graphId,
          ordinal,
          object.content_ref,
          object.size_bytes,
          object.kind,
          JSON.stringify(object.references),
          objectUploadStorageKey(graphId, object.content_ref),
        ),
      );
      for (let offset = 0; offset < statements.length; offset += 100) {
        await c.env.DB.batch(statements.slice(offset, offset + 100));
      }
      await c.env.ARTIFACT_BUCKET.put(indexKey, validated.indexBytes, {
        httpMetadata: {
          contentType: "application/vnd.ato.capsule-object-index+json",
        },
        customMetadata: {
          graph_id: graphId,
          index_digest: body.index_digest,
          tenant_scope: scope,
        },
      });
      await c.env.DB.prepare(
        `UPDATE capsule_hosted_capture_attempts
            SET object_graph_id = ?2, updated_at = ?3
          WHERE id = ?1 AND status = 'uploading' AND object_graph_id IS NULL`,
      )
        .bind(attempt.id, graphId, now)
        .run();
    } catch (error) {
      await c.env.DB.prepare(
        "DELETE FROM capsule_object_graph_objects WHERE graph_id = ?1",
      )
        .bind(graphId)
        .run();
      await c.env.DB.prepare("DELETE FROM capsule_object_graphs WHERE id = ?1")
        .bind(graphId)
        .run();
      await c.env.ARTIFACT_BUCKET.delete(indexKey);
      throw error;
    }
    const graph = await c.env.DB.prepare(
      "SELECT * FROM capsule_object_graphs WHERE id = ?1",
    )
      .bind(graphId)
      .first<CaptureGraphRow>();
    if (!graph) throw new Error("capture object graph insert invariant failed");
    const objects = await captureGraphObjects(c.env, graph.id);
    return c.json(
      {
        ...captureGraphPublic(graph),
        uploads: objects.map((object) => ({
          content_ref: object.content_ref,
          size_bytes: object.size_bytes,
          upload_url: `/v1/runner-leases/${context.row.lease.id}/captures/${attempt.id}/object-graph/objects/${encodeURIComponent(object.content_ref)}`,
          upload_direct: false,
          upload_headers: { "content-type": "application/octet-stream" },
        })),
      },
      201,
    );
  },
);

runnerLeasesRoutes.put(
  "/:id/captures/:captureId/object-graph/objects/:contentRef",
  async (c) => {
    const context = await runnerCaptureContext(c);
    if (!context.ok) return c.json({ error: context.error }, context.status);
    const graphId = context.row.attempt.objectGraphId;
    if (!graphId || context.row.attempt.status !== "uploading") {
      return c.json({ error: "capture_graph_not_prepared" }, 409);
    }
    const row = await c.env.DB.prepare(
      `SELECT * FROM capsule_object_graph_objects
        WHERE graph_id = ?1 AND content_ref = ?2`,
    )
      .bind(graphId, c.req.param("contentRef"))
      .first<CaptureGraphObjectRow>();
    if (!row) return c.json({ error: "undeclared_object" }, 404);
    const bytes = new Uint8Array(await c.req.arrayBuffer());
    if (
      bytes.byteLength !== row.size_bytes ||
      blake3DigestLabel(bytes) !== row.content_ref
    ) {
      return c.json({ error: "object_integrity_mismatch" }, 409);
    }
    const graph = await c.env.DB.prepare(
      "SELECT tenant_scope FROM capsule_object_graphs WHERE id = ?1 AND status = 'uploading'",
    )
      .bind(graphId)
      .first<{ tenant_scope: string }>();
    if (!graph) return c.json({ error: "capture_graph_state_conflict" }, 409);
    await c.env.ARTIFACT_BUCKET.put(row.storage_key, bytes, {
      httpMetadata: { contentType: "application/octet-stream" },
      customMetadata: {
        ato_content_ref: row.content_ref,
        ato_tenant_scope: graph.tenant_scope,
        ato_object_size: String(row.size_bytes),
      },
    });
    await c.env.DB.prepare(
      `UPDATE capsule_object_graph_objects SET uploaded_by_session = 1
        WHERE graph_id = ?1 AND content_ref = ?2`,
    )
      .bind(graphId, row.content_ref)
      .run();
    return c.json({ content_ref: row.content_ref, stored: true });
  },
);

runnerLeasesRoutes.post(
  "/:id/captures/:captureId/object-graph/finalize",
  async (c) => {
    const context = await runnerCaptureContext(c);
    if (!context.ok) return c.json({ error: context.error }, context.status);
    const graphId = context.row.attempt.objectGraphId;
    if (!graphId) return c.json({ error: "capture_graph_not_prepared" }, 409);
    const graph = await c.env.DB.prepare(
      "SELECT * FROM capsule_object_graphs WHERE id = ?1",
    )
      .bind(graphId)
      .first<CaptureGraphRow>();
    if (!graph) return c.json({ error: "capture_graph_not_found" }, 404);
    if (graph.status === "validating" || graph.status === "ready") {
      return c.json({ ...captureGraphPublic(graph), uploads: [] });
    }
    if (
      graph.status !== "uploading" ||
      context.row.attempt.status !== "uploading"
    ) {
      return c.json({ error: "capture_graph_state_conflict" }, 409);
    }
    const objects = await captureGraphObjects(c.env, graph.id);
    if (objects.length !== graph.object_count) {
      return c.json({ error: "object_closure_mismatch" }, 409);
    }
    let storedNew = 0;
    let uniqueBytes = 0;
    for (const row of objects) {
      const object = await c.env.ARTIFACT_BUCKET.get(row.storage_key);
      if (!object) {
        return c.json(
          { error: "uploaded_object_missing", content_ref: row.content_ref },
          409,
        );
      }
      const bytes = new Uint8Array(await object.arrayBuffer());
      if (
        bytes.byteLength !== row.size_bytes ||
        blake3DigestLabel(bytes) !== row.content_ref
      ) {
        return c.json(
          { error: "object_integrity_mismatch", content_ref: row.content_ref },
          409,
        );
      }
      const existing = await c.env.DB.prepare(
        `SELECT size_bytes, storage_key FROM capsule_tenant_cas_objects
          WHERE tenant_scope = ?1 AND content_ref = ?2`,
      )
        .bind(graph.tenant_scope, row.content_ref)
        .first<{ size_bytes: number; storage_key: string }>();
      const stableKey =
        existing?.storage_key ??
        objectStorageKey(graph.tenant_scope, row.content_ref);
      if (existing && existing.size_bytes !== row.size_bytes) {
        return c.json({ error: "tenant_cas_integrity_conflict" }, 409);
      }
      if (!existing) {
        await c.env.ARTIFACT_BUCKET.put(stableKey, bytes, {
          httpMetadata: { contentType: "application/octet-stream" },
          customMetadata: {
            ato_content_ref: row.content_ref,
            ato_tenant_scope: graph.tenant_scope,
            ato_object_size: String(row.size_bytes),
          },
        });
        const storedAt = new Date().toISOString();
        await c.env.DB.prepare(
          `INSERT INTO capsule_tenant_cas_objects
             (tenant_scope, content_ref, size_bytes, storage_key, verified_at, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?5)`,
        )
          .bind(
            graph.tenant_scope,
            row.content_ref,
            row.size_bytes,
            stableKey,
            storedAt,
          )
          .run();
        storedNew += 1;
        uniqueBytes += row.size_bytes;
      }
      if (row.storage_key !== stableKey) {
        await c.env.ARTIFACT_BUCKET.delete(row.storage_key);
      }
      await c.env.DB.prepare(
        `UPDATE capsule_object_graph_objects
            SET storage_key = ?3, stored_new_by_session = ?4
          WHERE graph_id = ?1 AND content_ref = ?2`,
      )
        .bind(graph.id, row.content_ref, stableKey, existing ? 0 : 1)
        .run();
    }
    const now = new Date().toISOString();
    const jobId = mintCapsuleObjectValidationJobId();
    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE capsule_object_graphs
            SET status = 'validating', objects_uploaded = object_count,
                objects_stored_new = ?2, unique_stored_bytes = ?3, updated_at = ?4
          WHERE id = ?1 AND status = 'uploading'`,
      ).bind(graph.id, storedNew, uniqueBytes, now),
      c.env.DB.prepare(
        `INSERT INTO capsule_object_validation_jobs
           (id, graph_id, status, created_at, updated_at)
         VALUES (?1, ?2, 'queued', ?3, ?3)`,
      ).bind(jobId, graph.id, now),
      c.env.DB.prepare(
        `UPDATE capsule_hosted_capture_attempts
            SET status = 'validating', validation_started_at = ?2,
                upload_ms = MAX(0, CAST((julianday(?2) - julianday(upload_started_at)) * 86400000 AS INTEGER)),
                updated_at = ?2
          WHERE id = ?1 AND status = 'uploading' AND object_graph_id = ?3`,
      ).bind(context.row.attempt.id, now, graph.id),
    ]);
    return c.json({
      ...captureGraphPublic({
        ...graph,
        status: "validating",
        objects_uploaded: graph.object_count,
        objects_stored_new: storedNew,
        unique_stored_bytes: uniqueBytes,
      }),
      uploads: [],
    });
  },
);

runnerLeasesRoutes.get("/:id/captures/:captureId/object-graph", async (c) => {
  const context = await runnerCaptureContext(c);
  if (!context.ok) return c.json({ error: context.error }, context.status);
  const graphId = context.row.attempt.objectGraphId;
  if (!graphId) return c.json({ error: "capture_graph_not_prepared" }, 409);
  const graph = await c.env.DB.prepare(
    "SELECT * FROM capsule_object_graphs WHERE id = ?1",
  )
    .bind(graphId)
    .first<CaptureGraphRow>();
  return graph
    ? c.json({ ...captureGraphPublic(graph), uploads: [] })
    : c.json({ error: "capture_graph_not_found" }, 404);
});

/** Current-point capture return path. The assigned runner supplies bytes, not
 * attribution: parent identity is derived from capsule_hosted_sessions and the
 * new bundle goes through the same quarantine + canonical verifier queue. */
runnerLeasesRoutes.put("/:id/captures/:captureId", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) return c.json({ error: "auth_required" }, 401);
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.status === "revoked") {
    return c.json({ error: "invalid_runner_token" }, 401);
  }
  const [row] = await db
    .select({
      lease: runnerLeases,
      session: capsuleHostedSessions,
      attempt: capsuleHostedCaptureAttempts,
    })
    .from(runnerLeases)
    .innerJoin(
      capsuleHostedSessions,
      eq(capsuleHostedSessions.leaseId, runnerLeases.id),
    )
    .innerJoin(
      capsuleHostedCaptureAttempts,
      eq(capsuleHostedCaptureAttempts.runId, capsuleHostedSessions.runId),
    )
    .where(
      and(
        eq(runnerLeases.id, c.req.param("id")),
        eq(capsuleHostedCaptureAttempts.id, c.req.param("captureId")),
      ),
    )
    .limit(1);
  if (!row || row.lease.runnerId !== runner.id) {
    return c.json({ error: "not_found" }, 404);
  }
  const parentContinues =
    await platformPorts().capsuleShares.continuationAccess(db, {
      postId: row.session.parentPostId,
      viewerUserId: row.session.ownerUserId,
      now: new Date().toISOString(),
    });
  if (
    !parentContinues ||
    row.lease.status !== "ready" ||
    row.session.continuationVisibility !== "private" ||
    row.attempt.status !== "capturing"
  ) {
    return c.json({ error: "capture_not_requested" }, 409);
  }
  const declaredSize = Number(c.req.header("content-length") ?? "0");
  if (declaredSize > MAX_CAPSULE_BUNDLE_BYTES) {
    return c.json({ error: "bundle_too_large" }, 413);
  }
  const bytes = await c.req.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_CAPSULE_BUNDLE_BYTES) {
    return c.json({ error: "bundle_size_invalid" }, 413);
  }
  const bundleId = mintCapsuleBundleId();
  const jobId = mintCapsuleValidationJobId();
  const storageKey = `capsule-bundles/quarantine/${bundleId}.capsule`;
  const digest = await sha256Ref(bytes);
  const now = new Date().toISOString();
  await c.env.ARTIFACT_BUCKET.put(storageKey, bytes, {
    httpMetadata: { contentType: "application/vnd.ato.capsule" },
  });
  await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO capsule_bundles (
         id, owner_user_id, transport_digest, size_bytes, storage_key,
         validation_status, claimed_parent_post_id, claimed_parent_root,
         upload_expires_at, created_at, updated_at
       ) VALUES (?1, ?2, ?3, ?4, ?5, 'validating', ?6, ?7, ?8, ?8, ?8)`,
    ).bind(
      bundleId,
      row.session.ownerUserId,
      digest,
      bytes.byteLength,
      storageKey,
      row.session.parentPostId,
      row.session.parentRoot,
      now,
    ),
    c.env.DB.prepare(
      `INSERT INTO capsule_bundle_validation_jobs (
         id, bundle_id, status, created_at, updated_at
       ) VALUES (?1, ?2, 'queued', ?3, ?3)`,
    ).bind(jobId, bundleId, now),
    c.env.DB.prepare(
      `UPDATE capsule_hosted_capture_attempts
       SET status = 'validating', captured_bundle_id = ?2,
           updated_at = ?3
       WHERE id = ?1 AND status = 'capturing'`,
    ).bind(row.attempt.id, bundleId, now),
  ]);
  setPrivateNoStore(c);
  return c.json({ bundle_id: bundleId, validation_status: "validating" }, 202);
});

const MAX_PRESENTATION_ASSET_BYTES = 8 * 1024 * 1024;
const MAX_PRESENTATION_TOTAL_BYTES = 32 * 1024 * 1024;
const MAX_ARCHIVE_KEYFRAMES = 24;

/** Runner-only presentation return path. Bytes are stored privately and are
 * associated with the already-quarantined child Bundle, never its identity. */
runnerLeasesRoutes.put(
  "/:id/captures/:captureId/presentation-assets/:kind/:sequence",
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return c.json({ error: "auth_required" }, 401);
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner || runner.status === "revoked") {
      return c.json({ error: "invalid_runner_token" }, 401);
    }
    const kind = c.req.param("kind");
    if (
      kind !== "final_state" &&
      kind !== "archive_keyframe" &&
      kind !== "terminal_final"
    ) {
      return c.json({ error: "invalid_presentation_kind" }, 400);
    }
    const sequence = Number(c.req.param("sequence"));
    if (
      !Number.isSafeInteger(sequence) ||
      sequence < 0 ||
      sequence > 4_294_967_295
    ) {
      return c.json({ error: "invalid_presentation_sequence" }, 400);
    }
    const contentType = c.req.header("content-type")?.split(";", 1)[0] ?? "";
    const imageAsset = kind !== "terminal_final";
    if (
      (imageAsset &&
        contentType !== "image/png" &&
        contentType !== "image/webp") ||
      (!imageAsset &&
        contentType !== "application/vnd.ato.terminal-screen+json")
    ) {
      return c.json({ error: "invalid_presentation_content_type" }, 415);
    }
    const width = imageAsset
      ? Number(c.req.header("x-ato-viewport-width"))
      : null;
    const height = imageAsset
      ? Number(c.req.header("x-ato-viewport-height"))
      : null;
    if (
      imageAsset &&
      (!Number.isInteger(width) ||
        !Number.isInteger(height) ||
        width! < 1 ||
        width! > 8192 ||
        height! < 1 ||
        height! > 8192)
    ) {
      return c.json({ error: "invalid_presentation_dimensions" }, 400);
    }
    const [row] = await db
      .select({
        lease: runnerLeases,
        session: capsuleHostedSessions,
        attempt: capsuleHostedCaptureAttempts,
      })
      .from(runnerLeases)
      .innerJoin(
        capsuleHostedSessions,
        eq(capsuleHostedSessions.leaseId, runnerLeases.id),
      )
      .innerJoin(
        capsuleHostedCaptureAttempts,
        eq(capsuleHostedCaptureAttempts.runId, capsuleHostedSessions.runId),
      )
      .where(
        and(
          eq(runnerLeases.id, c.req.param("id")),
          eq(capsuleHostedCaptureAttempts.id, c.req.param("captureId")),
        ),
      )
      .limit(1);
    if (
      !row ||
      row.lease.runnerId !== runner.id ||
      !row.attempt.capturedBundleId ||
      !["validating", "ready"].includes(row.attempt.status)
    ) {
      return c.json({ error: "capture_not_ready_for_presentation" }, 409);
    }
    const parentContinues =
      await platformPorts().capsuleShares.continuationAccess(db, {
        postId: row.session.parentPostId,
        viewerUserId: row.session.ownerUserId,
        now: new Date().toISOString(),
      });
    if (!parentContinues) {
      return c.json({ error: "capture_not_ready_for_presentation" }, 409);
    }
    const bytes = await c.req.arrayBuffer();
    if (
      bytes.byteLength === 0 ||
      bytes.byteLength > MAX_PRESENTATION_ASSET_BYTES
    ) {
      return c.json({ error: "presentation_asset_size_invalid" }, 413);
    }
    const digest = await sha256Ref(bytes);
    const [existingFrontier] = await db
      .select()
      .from(capsulePresentationAssets)
      .where(
        and(
          eq(capsulePresentationAssets.bundleId, row.attempt.capturedBundleId),
          eq(capsulePresentationAssets.kind, kind),
          eq(capsulePresentationAssets.sequence, sequence),
        ),
      )
      .limit(1);
    if (existingFrontier) {
      if (existingFrontier.transportDigest !== digest) {
        return c.json({ error: "presentation_frontier_conflict" }, 409);
      }
      setPrivateNoStore(c);
      return c.json({
        asset_id: existingFrontier.id,
        deduplicated: true,
        kind: existingFrontier.kind,
        sequence: existingFrontier.sequence,
      });
    }
    const [sameContent] = await db
      .select({ storageKey: capsulePresentationAssets.storageKey })
      .from(capsulePresentationAssets)
      .where(
        and(
          eq(capsulePresentationAssets.bundleId, row.attempt.capturedBundleId),
          eq(capsulePresentationAssets.transportDigest, digest),
        ),
      )
      .limit(1);
    const usage = await c.env.DB.prepare(
      `SELECT
         (SELECT COUNT(*) FROM capsule_presentation_assets
           WHERE bundle_id = ?1 AND kind = 'archive_keyframe') AS asset_count,
         (SELECT COALESCE(SUM(size_bytes), 0) FROM (
            SELECT transport_digest, MAX(size_bytes) AS size_bytes
              FROM capsule_presentation_assets
             WHERE bundle_id = ?1 AND kind = 'archive_keyframe'
             GROUP BY transport_digest
          )) AS total_bytes`,
    )
      .bind(row.attempt.capturedBundleId)
      .first<{ asset_count: number; total_bytes: number }>();
    if (
      kind === "archive_keyframe" &&
      (Number(usage?.asset_count ?? 0) >= MAX_ARCHIVE_KEYFRAMES ||
        Number(usage?.total_bytes ?? 0) + (sameContent ? 0 : bytes.byteLength) >
          MAX_PRESENTATION_TOTAL_BYTES)
    ) {
      return c.json({ error: "presentation_archive_limit_exceeded" }, 413);
    }
    const assetId = `cpa_${crypto.randomUUID()}`;
    const storageKey =
      sameContent?.storageKey ??
      `capsule-presentations/${row.session.ownerUserId}/${assetId}`;
    if (!sameContent) {
      await c.env.ARTIFACT_BUCKET.put(storageKey, bytes, {
        httpMetadata: { contentType },
      });
    }
    await db.insert(capsulePresentationAssets).values({
      id: assetId,
      ownerUserId: row.session.ownerUserId,
      bundleId: row.attempt.capturedBundleId,
      rootComputationRef: null,
      kind,
      contentType,
      transportDigest: digest,
      storageKey,
      width,
      height,
      sizeBytes: bytes.byteLength,
      sequence,
      createdAt: new Date().toISOString(),
    });
    setPrivateNoStore(c);
    return c.json(
      {
        asset_id: assetId,
        deduplicated: Boolean(sameContent),
        kind,
        sequence,
      },
      201,
    );
  },
);

const LEASE_STATUSES = ["preparing", "running", "ready", "failed"] as const;
type LeaseReportStatus = (typeof LEASE_STATUSES)[number];

/** Forward-only ordering; terminal states accept no further reports.
 *  needs_consent sits between preparing and running: the workload is gated at
 *  E302 and resumes (→running) only after the owner approves. */
const STATUS_ORDER: Record<string, number> = {
  pending: 0,
  claimed: 1,
  preparing: 2,
  needs_consent: 3,
  running: 4,
  ready: 5,
  failed: 5,
};
// Terminal FOR REPORTS: no further status/ready reports are accepted once the
// lease is failure-terminal (failed) or torn down (stopped). A success-terminal
// ready lease has one explicit exception below: its runner may still report a
// post-ready crash as failed. A stale/late ready must never resurrect a stopped
// lease while its VM is already gone.
const TERMINAL: ReadonlySet<string> = new Set(["ready", "failed", "stopped"]);

/** Pending-consent TTL: the run fails consent_timeout if not decided in time. */
const CONSENT_TTL_MS = 10 * 60 * 1000;

/** The canonical consent schema tag (mirrors the runner's CONSENT_REF_SCHEMA). */
const CONSENT_SCHEMA = "execution_plan_consent_v1";

type LeaseActivationRead =
  | {
      ok: true;
      version: typeof SURFACE_ACTIVATION_VERSION | null;
      healthcheckPath: string | null;
    }
  | {
      ok: false;
      error: "invalid_surface_activation" | "unsupported_surface_activation";
    };

/** Read the (additive) Surface Activation contract off a pinned lease command.
 *  Absent → legacy lane. Present but not v2 → fail closed. */
function activationFromLeaseCommand(commandJson: string): LeaseActivationRead {
  let command: unknown;
  try {
    command = JSON.parse(commandJson) as unknown;
  } catch {
    return { ok: false, error: "invalid_surface_activation" };
  }
  if (!command || typeof command !== "object") {
    return { ok: false, error: "invalid_surface_activation" };
  }
  const raw = command as Record<string, unknown>;
  if (!("surface_activation_version" in raw)) {
    return { ok: true, version: null, healthcheckPath: null };
  }
  if (raw.surface_activation_version !== SURFACE_ACTIVATION_VERSION) {
    return { ok: false, error: "unsupported_surface_activation" };
  }
  const healthcheck = raw.healthcheck_url_path;
  if (healthcheck !== undefined && typeof healthcheck !== "string") {
    return { ok: false, error: "invalid_surface_activation" };
  }
  return {
    ok: true,
    version: SURFACE_ACTIVATION_VERSION,
    healthcheckPath: healthcheck?.trim() || "/",
  };
}

/** consent-required is valid ONLY in the pre-run consent window. A late or
 *  stale CONSENT-REQUIRED signal must NOT resurrect a stopped / cancelled /
 *  failed / ready lease back into needs_consent: stop/cancel clears pending
 *  consent and the runner's /control poll is asynchronous, so a lagging child
 *  signal could otherwise re-open a closed lease. Only an actively-preparing
 *  lease (or one already gated, re-reporting a recomputed key) may gate. */
const CONSENT_WINDOW: ReadonlySet<string> = new Set([
  "claimed",
  "preparing",
  "needs_consent",
]);

const RUN_STATUS_FOR: Record<LeaseReportStatus, string> = {
  preparing: "provisioning",
  running: "starting",
  ready: "ready",
  failed: "failed",
};

const statusSchema = z
  .object({
    status: z.enum(LEASE_STATUSES),
    error: z
      .object({
        code: z.string().min(1).max(80),
        message: z.string().min(1).max(2000),
        /** Scrubbed tail of the run's child log — sent ONLY on failure so an
         *  operator can triage remotely without shelling into the runner.
         *  Bounded by the runner; capped again here. */
        log_tail: z.string().max(16384).optional(),
      })
      .optional(),
    /** Execution-receipt id observed by the device. REQUIRED on ready:
     *  a ready with no observed execution identity is an unverifiable
     *  claim and is rejected. */
    execution_id: z.string().min(1).max(200).optional(),
  })
  .refine((v) => v.status !== "ready" || Boolean(v.execution_id), {
    message: "a ready report must carry the observed execution_id",
  });

function matchesPersistedFailure(
  errorJson: string | null,
  error: { code: string; message: string },
): boolean {
  if (!errorJson) return false;
  try {
    const stored = JSON.parse(errorJson) as {
      code?: unknown;
      message?: unknown;
    };
    return stored.code === error.code && stored.message === error.message;
  } catch {
    return false;
  }
}

async function repairTerminalResourceCleanup(
  db: ReturnType<typeof createDb>,
  input: { leaseId: string; runId: string; endedAt: string },
): Promise<boolean> {
  // Terminal evidence is already durable, but a runner retry is the only
  // guaranteed repair signal. Do not acknowledge that retry until BOTH
  // idempotent resource repairs have completed.
  const repaired = await repairTerminalRunResources(db, input);
  if (repaired) await detachRuntimeTcpBindings(db, input.runId);
  return repaired;
}

/**
 * A superseded runner report is still the only guaranteed repair signal the
 * winning transition has. Before returning its 409, re-enter the winner's fresh
 * exact receipt so meter/proxy cleanup is retried; a cleanup failure must
 * surface as a retryable 503 instead of a terminal 409, or nothing ever drives
 * the repair again.
 */
async function repairSupersededTerminal(
  db: ReturnType<typeof createDb>,
  runId: string,
  leaseId: string,
): Promise<"repaired" | "cleanup_pending"> {
  // Only a run that is actually terminal has cleanup owed. A report superseded
  // by a NON-terminal advance (a faster preparing/running/ready) must not be
  // told "retry the same terminal report" — it has no terminal receipt to
  // retry, and mislabelling it can stall the runner's own loop.
  const [current] = await db
    .select({ status: runs.status })
    .from(runs)
    .where(eq(runs.id, runId))
    .limit(1);
  if (
    !current ||
    !(TERMINAL_RUN_STATUSES as readonly string[]).includes(current.status)
  ) {
    return "repaired";
  }
  try {
    await repairExactTerminalStop(db, runId, leaseId);
    return "repaired";
  } catch (error) {
    if (error instanceof TerminalResourceCleanupError) return "cleanup_pending";
    throw error;
  }
}

function terminalCleanupPending(c: Context<AppEnv>, leaseId: string) {
  return c.json(
    {
      error: "terminal_cleanup_pending",
      message:
        "Terminal evidence was stored, but resource cleanup is incomplete. Retry the same terminal report.",
      lease_id: leaseId,
      retryable: true,
    },
    503,
  );
}

runnerLeasesRoutes.post(
  "/:id/status",
  zValidator("json", statusSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner) {
      return c.json(
        { error: "invalid_runner_token", message: "Unknown runner token" },
        401,
      );
    }
    if (runner.status === "revoked") {
      return c.json(
        { error: "runner_revoked", message: "This runner has been revoked" },
        401,
      );
    }

    const leaseRows = await db
      .select()
      .from(runnerLeases)
      .where(eq(runnerLeases.id, c.req.param("id")))
      .limit(1);
    const lease = leaseRows[0];
    if (!lease || lease.runnerId !== runner.id) {
      return c.json({ error: "not_found", message: "Lease not found" }, 404);
    }

    const body = c.req.valid("json");
    let composeLease = false;
    try {
      composeLease =
        (JSON.parse(lease.commandJson) as { kind?: unknown }).kind ===
        "portable_capsule_compose_v1";
    } catch {
      composeLease = false;
    }
    if (body.status === "ready") {
      const activation = activationFromLeaseCommand(lease.commandJson);
      if (!activation.ok) {
        return c.json({ error: activation.error }, 409);
      }
      if (activation.version === SURFACE_ACTIVATION_VERSION) {
        return c.json(
          {
            error: "surface_ready_endpoint_required",
            message:
              "Activation v2 accepts ready only at POST /ready after public reachability validation.",
          },
          409,
        );
      }
    }
    if (lease.status === "pending") {
      return c.json(
        {
          error: "lease_not_claimed",
          message: "Claim the lease via GET /v1/runners/:id/leases/next first.",
        },
        409,
      );
    }
    // A ready workload can still crash after becoming usable. Preserve that
    // terminal evidence by allowing the single forward transition
    // ready -> failed; every other report from a terminal lease remains 409.
    const reportsFailureAfterReady =
      lease.status === "ready" && body.status === "failed";
    const replaysExactFailure =
      lease.status === "failed" &&
      body.status === "failed" &&
      body.error !== undefined &&
      matchesPersistedFailure(lease.errorJson, body.error);
    if (replaysExactFailure) {
      const [persistedRun] = await db
        .select({ status: runs.status, errorJson: runs.errorJson })
        .from(runs)
        .where(eq(runs.id, lease.runId))
        .limit(1);
      if (
        persistedRun?.status !== "failed" ||
        !body.error ||
        !matchesPersistedFailure(persistedRun.errorJson, body.error)
      ) {
        return c.json(
          {
            error: "lease_terminal",
            message:
              "Lease failure evidence does not match the Run terminal outcome.",
          },
          409,
        );
      }
      // The first report may have committed while its HTTP response was lost.
      // Repair post-commit cleanup at the ORIGINAL terminal instant before the
      // 200 replay. Do not duplicate diagnostic/analytics evidence or writes.
      const cleanupComplete = await repairTerminalResourceCleanup(db, {
        leaseId: lease.id,
        runId: lease.runId,
        endedAt: lease.lastStatusAt ?? lease.updatedAt,
      });
      if (!cleanupComplete) return terminalCleanupPending(c, lease.id);
      await scheduleAlwaysOnRestartForRun(db, {
        runId: lease.runId,
        failureCode: body.error.code,
      });
      return c.json({
        ok: true,
        lease_id: lease.id,
        status: "failed",
        run_status: RUN_STATUS_FOR.failed,
      });
    }
    if (TERMINAL.has(lease.status) && !reportsFailureAfterReady) {
      return c.json(
        {
          error: "lease_terminal",
          message: `Lease already ${lease.status}; no further reports accepted.`,
        },
        409,
      );
    }
    if (STATUS_ORDER[body.status] < STATUS_ORDER[lease.status]) {
      return c.json(
        {
          error: "invalid_transition",
          message: `Cannot move from ${lease.status} back to ${body.status}.`,
        },
        409,
      );
    }
    if (body.status === "failed" && !body.error) {
      return c.json(
        {
          error: "error_required",
          message: "A failed report must carry { error: { code, message } }.",
        },
        400,
      );
    }

    const nowIso = new Date().toISOString();
    // Persist ONLY { code, message } to D1. The log tail's single home is the
    // diagnostic report's content-addressed R2 chunk (created below) — keeping
    // it out of runs/runner_leases.error_json avoids storing the same body in
    // three places and keeps the diagnostics boundary clean.
    const persistedError = body.error
      ? JSON.stringify({ code: body.error.code, message: body.error.message })
      : null;
    const readyOwnerUserId =
      body.status === "ready" && !composeLease
        ? (
            await db
              .select({ userId: runs.userId })
              .from(runs)
              .where(eq(runs.id, lease.runId))
              .limit(1)
          )[0]?.userId
        : null;
    // FORWARD-ONLY, ATOMIC (fixes the fire-and-forget-Preparing race, ato#948).
    // The guards above are a snapshot; a CONCURRENT report can land between the
    // read and this write. The classic break: a spawned `preparing` (R3) and a
    // fast `/ready` (~750ms) race — both read `claimed`, `/ready` writes ready,
    // then the late `preparing` write (previously `WHERE id` only) CLOBBERS it
    // back to preparing. A stuck-preparing lease then holds its slot forever
    // (OPEN_LEASE_STATUSES) so every other run stays pending. Constrain the
    // write to strictly-lower prior statuses so it can only ever advance and
    // never overwrite a concurrently-set higher/terminal status.
    // Allowed prior statuses: anything STRICTLY LOWER (so we only advance).
    // Non-terminal preparing/running reports may repeat in place. Terminal
    // ready/failed do NOT: their explicit replay policies live above, so two
    // concurrent terminal reports cannot both overwrite the winning evidence.
    // `ready` and `failed` share order 5; only failed has the intentional
    // ready->failed exception. `stopped` is absent and can never be overwritten.
    const priorStatuses = [
      ...Object.entries(STATUS_ORDER)
        .filter(([, order]) => order < STATUS_ORDER[body.status])
        .map(([name]) => name),
      ...(body.status === "failed" ? ["ready"] : []),
      ...(["preparing", "running"].includes(body.status) ? [body.status] : []),
    ];
    const leaseWrite = db
      .update(runnerLeases)
      .set({
        status: body.status,
        lastStatusAt: nowIso,
        errorJson: persistedError ?? lease.errorJson,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(runnerLeases.id, lease.id),
          inArray(runnerLeases.status, priorStatuses),
          ...(body.status === "failed"
            ? []
            : [isNull(runnerLeases.stopRequestedAt)]),
        ),
      )
      .returning({ id: runnerLeases.id });

    const runUpdate: Record<string, unknown> = {
      status: RUN_STATUS_FOR[body.status],
      updatedAt: nowIso,
    };
    if (persistedError) runUpdate.errorJson = persistedError;
    if (body.execution_id) runUpdate.executionId = body.execution_id;
    // The run mirror is BATCHED with the lease write (one implicit D1
    // transaction, statements sequential) and CONDITIONED on the lease row
    // being at body.status when it runs. Unbatched + unconditional, the mirror
    // from a request whose lease write landed EARLIER can execute AFTER a
    // faster report's batch and clobber the run row it owns — the 3e-4 shape:
    // a ~1.1s restore lets the fire-and-forget Preparing interleave with
    // /ready so the run wedges at `provisioning` while its lease (and urls)
    // say ready. Inside the batch the condition observes the lease write's
    // result, so the mirror applies exactly when THIS report won the advance.
    const leaseAtReported = exists(
      db
        .select({ one: sql`1` })
        .from(runnerLeases)
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.status, body.status),
            ...(body.status === "failed"
              ? []
              : [isNull(runnerLeases.stopRequestedAt)]),
            ...(body.status === "failed" && persistedError
              ? [eq(runnerLeases.errorJson, persistedError)]
              : []),
          ),
        ),
    );
    const runWriteStatement = db
      .update(runs)
      .set(runUpdate)
      .where(
        and(
          eq(runs.id, lease.runId),
          leaseAtReported,
          ...(body.status === "ready"
            ? [
                notInArray(runs.status, [
                  "ready",
                  "failed",
                  "stopped",
                  "cancelled",
                ]),
              ]
            : body.status === "failed"
              ? [notInArray(runs.status, ["failed", "stopped", "cancelled"])]
              : []),
        ),
      );
    // Review round 2 (Blocker 1): fold the run_count ledger insert into THIS
    // SAME batch, gated on the identical leaseAtReported condition as the
    // run mirror above — so the ready transition and the count either both
    // commit or neither does, instead of the count being a separate call
    // that could simply never run (or fail) after the transition already
    // committed.
    let advanced: Array<{ id: string }>;
    if (body.status === "ready") {
      const batchStatements: BatchItem<"sqlite">[] = [
        leaseWrite,
        runWriteStatement,
        runReadyEventInsertViaRunsLookup(db, {
          runId: lease.runId,
          condition: leaseAtReported,
        }),
      ];
      if (readyOwnerUserId) {
        batchStatements.push(
          openLeaseComputeIntervalStatement(
            db,
            {
              leaseId: lease.id,
              runId: lease.runId,
              userId: readyOwnerUserId,
              startedAt: nowIso,
            },
            { onlyIfLeaseReady: true },
          ),
        );
      }
      [advanced] = await db.batch(
        batchStatements as [BatchItem<"sqlite">, ...BatchItem<"sqlite">[]],
      );
    } else {
      [advanced] = await db.batch([leaseWrite, runWriteStatement]);
    }

    if (advanced.length === 0) {
      // Raced: a concurrent report already moved the lease to >= body.status
      // (or terminal). Do NOT mirror onto the run / open a meter — the winning
      // report owns those. Report the current state honestly.
      const [now] = await db
        .select({ status: runnerLeases.status })
        .from(runnerLeases)
        .where(eq(runnerLeases.id, lease.id))
        .limit(1);
      if (
        (await repairSupersededTerminal(db, lease.runId, lease.id)) ===
        "cleanup_pending"
      ) {
        return terminalCleanupPending(c, lease.id);
      }
      return c.json(
        {
          error: "lease_terminal",
          message: `Lease already ${now?.status ?? "advanced"}; this ${body.status} report was superseded.`,
        },
        409,
      );
    }

    // The runner reporting ready IS the run becoming usable, and for a
    // runner-backed run a lease ack is the only place the server learns it.
    // AFTER the race check on purpose: a superseded report returned 409 above
    // and mirrored nothing onto the run, so it must not claim the transition
    // either — the report that won owns the event.
    if (body.status === "ready" || body.status === "failed") {
      await recordRunOutcome(db, c.env, runAnalytics(c), {
        runId: lease.runId,
        outcome: body.status,
        reasonCode: "build_failed",
      });
    }
    if (composeLease && body.status === "failed") {
      await db
        .update(capsuleComposeJobs)
        .set({
          status: "failed",
          errorCode: body.error?.code ?? "compose_failed",
          updatedAt: nowIso,
        })
        .where(eq(capsuleComposeJobs.leaseId, lease.id));
    }

    // The usage interval was opened in the ready CAS batch above. Keeping it
    // there is essential: a failure/stop may land as soon as ready commits and
    // close the interval; no post-terminal continuation of this request may
    // recreate a fresh open interval afterward.
    if (body.status === "ready" && !composeLease) {
      await markRunSessionServing(db, {
        runId: lease.runId,
        leaseId: lease.id,
        startedAt: nowIso,
      });
      await markAlwaysOnRunReady(db, lease.runId, new Date(nowIso));
      await activateRuntimeTcpBindings(db, {
        runId: lease.runId,
        leaseId: lease.id,
      });
    }

    // A failure closes any resources opened by a prior ready transition. The
    // repair is safe for pre-ready failures (there is no interval/binding) and
    // exact retries repeat it above after a post-commit response interruption.
    let terminalCleanupComplete = true;
    if (body.status === "failed") {
      terminalCleanupComplete = await repairTerminalResourceCleanup(db, {
        leaseId: lease.id,
        runId: lease.runId,
        endedAt: nowIso,
      });
    }

    // Derive a diagnostic report from this failure callback (#38). The FULL
    // error (including log_tail) is handed only to createFailureReport, which
    // stores the tail in R2 — it never lands in D1. Best-effort: it never
    // throws into the status path, and an ownerless run simply gets no report.
    if (body.status === "failed" && body.error) {
      await createFailureReport(db, c.env, {
        runId: lease.runId,
        leaseId: lease.id,
        error: body.error,
        executionId: body.execution_id ?? null,
      });
    }

    if (!terminalCleanupComplete) {
      return terminalCleanupPending(c, lease.id);
    }
    if (body.status === "failed") {
      await scheduleAlwaysOnRestartForRun(db, {
        runId: lease.runId,
        failureCode: body.error?.code ?? "runtime_failed",
        now: new Date(nowIso),
      });
    }

    // A lease that reached terminal while a portable verification was still
    // pending ends that attempt — never leaves the import wedged. Best-effort:
    // a reconciliation failure must not eat the runner's terminal report.
    if (body.status === "failed") {
      try {
        await reconcilePortableImportForLease(c.env.DB, lease.id);
      } catch (error) {
        console.warn(
          `[portable-attempt] reconcile after lease failure failed lease_id=${lease.id}:`,
          error instanceof Error ? error.message : String(error),
        );
      }
    }

    return c.json({
      ok: true,
      lease_id: lease.id,
      status: body.status,
      run_status: RUN_STATUS_FOR[body.status],
    });
  },
);

// ─── POST /v1/runner-leases/:id/ready — ready WITH an externally usable URL ───
//
// Core invariant (P3-A): a ready_url is stored ONLY when the runner proved
// the chain end-to-end on its side (observed Ready + execution_id + local
// proxy serving). The API enforces the parts it can see:
//   - execution_id required (same as /status ready)
//   - ready_url, when present: absolute http(s), non-loopback, and UNDER the
//     runner's REGISTERED public_base_url (origin + prefix) — a URL the
//     account did not register for this device is rejected outright.
//   - absent ready_url -> run is ready with run.ready_url = null (honest:
//     "ready on runner; no public URL configured").

const readySchema = z.object({
  surface_controls: surfaceOperationalControlsSchema.optional(),
  execution_id: z.string().min(1).max(200),
  ready_url: z.string().max(2000).optional(),
  /** Observed local workload port; metadata only, never used as a URL. */
  local_port: z.number().int().min(1).max(65535).optional(),
  /** Runner-observed process/container facts. Evidence only; never identity. */
  execution: z
    .object({
      realization: z.enum(["process", "oci", "oci_service_group"]),
      runtime_executable: z.string().min(1).max(2000).optional(),
      runtime_version: z.string().min(1).max(500).optional(),
      pid: z.number().int().min(1).optional(),
      container_id: z.string().min(1).max(200).optional(),
      image: z.string().min(1).max(2000).optional(),
      platform: z.string().min(1).max(160).optional(),
      principal: ociExecutionPrincipalSchema.optional(),
      /** The isolation the Runner actually launched under. */
      isolation: z.literal("host-boundary-v1").optional(),
      /** The seccomp profile installed in that isolation. */
      seccomp: z.literal("host-boundary-seccomp-v1").optional(),
      /** Service-group containers, or the Native Pixel Runner's display helper. */
      services: z
        .array(
          z
            .object({
              name: z.string().min(1).max(63),
              container_id: z.string().min(1).max(200),
              image: z.string().min(1).max(2000),
              principal: ociExecutionPrincipalSchema.optional(),
            })
            .strict(),
        )
        .min(1)
        .max(4)
        .optional(),
    })
    .strict()
    .superRefine((execution, context) => validateOciPrincipalPlacement(execution, context, { allowNativeDisplayForOci: true }))
    .refine(
      (v) => (v.isolation === undefined) === (v.seccomp === undefined),
      { message: "isolation and seccomp are reported together" },
    )
    .optional(),
  /** Runner-observed OCI bridge mapping; diagnostic only, never K or D. */
  port_mapping: z
    .object({
      container_ip: z.string().min(1).max(80),
      guest_port: z.number().int().min(1).max(65535),
      runner_forward_port: z.number().int().min(1).max(65535),
    })
    .strict()
    .optional(),
  /**
   * Runner-reported generic control capability. It is attached only after the
   * lease becomes ready, and callers can never choose this protocol/port.
   */
  control: z
    .object({
      protocol: z.string().min(1).max(200),
      port: z.string().min(1).max(200),
    })
    .strict()
    .optional(),
});

type LeaseSurfaceRead =
  | { ok: true; descriptor: SessionSurfaceDescriptor | null }
  | {
      ok: false;
      error: "invalid_session_surface" | "unsupported_session_surface";
    };

/** The selected descriptor rides the lease command, never an access grant. */
function surfaceDescriptorFromLeaseCommand(
  commandJson: string,
): LeaseSurfaceRead {
  let command: unknown;
  try {
    command = JSON.parse(commandJson) as unknown;
  } catch {
    return { ok: false, error: "invalid_session_surface" };
  }
  if (!command || typeof command !== "object") {
    return { ok: false, error: "invalid_session_surface" };
  }
  const sessionSurface = (command as { session_surface?: unknown })
    .session_surface;
  const contractVersion = (command as { surface_contract_version?: unknown })
    .surface_contract_version;
  if (sessionSurface === undefined && contractVersion === undefined) {
    return { ok: true, descriptor: null };
  }
  if (sessionSurface === undefined) {
    return { ok: false, error: "invalid_session_surface" };
  }
  if (contractVersion !== SESSION_SURFACE_CONTRACT_VERSION) {
    return { ok: false, error: "unsupported_session_surface" };
  }
  const descriptor = sessionSurfaceDescriptorSchema.safeParse(sessionSurface);
  return descriptor.success
    ? { ok: true, descriptor: descriptor.data }
    : { ok: false, error: "invalid_session_surface" };
}

export function readyUrlUnderBase(
  readyUrl: string,
  publicBaseUrl: string,
  maxSlots: number,
): boolean {
  let url: URL;
  let base: URL;
  try {
    url = new URL(readyUrl);
    base = new URL(publicBaseUrl);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  const host = url.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host.startsWith("127.")
  ) {
    return false;
  }
  // Host + protocol must match the registered base; path must be under it.
  if (url.protocol !== base.protocol || host !== base.hostname.toLowerCase()) {
    return false;
  }
  const basePath = base.pathname.endsWith("/")
    ? base.pathname
    : `${base.pathname}/`;
  if (!(url.pathname === base.pathname || url.pathname.startsWith(basePath))) {
    return false;
  }
  // Port: a multi-slot runner (#948 N-slot) exposes each slot on its own proxy
  // port `basePort + slotIndex`, so a ready_url may land on any port in
  // [basePort, basePort + maxSlots - 1]. maxSlots <= 1 ⇒ exactly the base port,
  // i.e. byte-identical to the original single-origin check.
  const defPort = (proto: string) => (proto === "https:" ? 443 : 80);
  const basePort = base.port ? Number(base.port) : defPort(base.protocol);
  const urlPort = url.port ? Number(url.port) : defPort(url.protocol);
  const slots =
    Number.isFinite(maxSlots) && maxSlots > 1 ? Math.floor(maxSlots) : 1;
  return urlPort >= basePort && urlPort <= basePort + slots - 1;
}

/**
 * The free-preview lane marker off a run's source descriptor (ato#1006).
 * Owner-less Public Preview runs carry `sourceJson.preview.lane === "free_preview"`;
 * any absence or parse failure yields null (treated as NOT a preview) so the
 * owner lane stays byte-identical.
 */
export function previewLaneFromSource(
  sourceJson: string | null | undefined,
): string | null {
  if (!sourceJson) return null;
  try {
    const parsed = JSON.parse(sourceJson) as { preview?: { lane?: unknown } };
    const lane = parsed?.preview?.lane;
    return typeof lane === "string" ? lane : null;
  } catch {
    return null;
  }
}

/** The 200 payload POST /:id/ready answers on a successful activation. */
type ReadyAckPayload = {
  ok: true;
  lease_id: string;
  status: "ready";
  run_status: "ready";
  ready_url: string | null;
  app_url: string | null;
  surface_url: string | null;
};

/**
 * Idempotent replay of a surface-activation-v2 ready ack.
 *
 * The activation write batch below is ONE atomic D1 transaction: lease→ready,
 * the guest binding pending→active with upstream_url = this ready_url, and
 * run→ready + execution_id either ALL commit or none do. Therefore a lease
 * that is ALREADY `ready`, whose guest binding is ALREADY `active` on exactly
 * THIS request's ready_url AND bound to THIS lease and THIS runner, and whose
 * run is ALREADY `ready` on exactly THIS request's execution_id, can only be
 * this runner's own prior success — the HTTP response was lost in flight
 * (client timeout / dropped connection) and the runner retried the identical
 * request. The guards below would answer that retry 409 (`lease_terminal`),
 * which breaks the retry contract: a duplicate of your own success is not a
 * conflict.
 *
 * So replay the ORIGINAL 200 instead, reconstructed purely from the already-
 * committed state (the proxy origin comes from the stored binding's OWN host —
 * no mint, no probe, no write), and never re-run the write batch: the
 * `run_count` ledger insert, the usage-interval open and the run-outcome
 * analytics event are one-shot and would double-count.
 *
 * Review round 3 (Blocker 1+3): the lease_id / runner_id equality below is the
 * SAME identity requirement `bindingIdentityMatches` enforces on the activation
 * path — a replay must be the ORIGINAL runner's own retry, never a different
 * runner or lease reading someone else's activated binding as its own success.
 * The read batch already scopes the fetched binding to (live, this lease, this
 * runner); these checks keep the predicate complete and independently testable.
 *
 * ANY mismatch — different ready_url, different execution_id, a binding that is
 * pending/stopped/expired or bound elsewhere, an owner or non-preview run, a v1
 * lease — is a REAL conflict and returns null so the existing 409 behavior is
 * unchanged.
 */
export function surfaceActivationReadyReplay(input: {
  lease: {
    id: string;
    runId: string;
    status: string;
    commandJson: string;
  };
  runner: { id: string };
  run:
    | {
        id: string;
        status: string;
        executionId: string | null;
        userId: string | null;
        sourceJson: string | null;
      }
    | undefined;
  binding:
    | {
        runId: string;
        leaseId: string | null;
        runnerId: string | null;
        accessMode: string;
        state: string;
        upstreamUrl: string | null;
        host: string;
      }
    | undefined;
  body: { execution_id: string; ready_url?: string };
  appProxyBaseHost: string | undefined;
}): ReadyAckPayload | null {
  const { lease, runner, run, binding, body, appProxyBaseHost } = input;
  // Only the lane that can have produced this state: activation v2 + the
  // app proxy configured + an owner-less free-preview run.
  if (!appProxyBaseHost) return null;
  if (lease.status !== "ready") return null;
  const activation = activationFromLeaseCommand(lease.commandJson);
  if (!activation.ok || activation.version !== SURFACE_ACTIVATION_VERSION) {
    return null;
  }
  const surface = surfaceDescriptorFromLeaseCommand(lease.commandJson);
  if (!surface.ok || !surface.descriptor) return null;
  if (!run || run.id !== lease.runId) return null;
  if (run.userId != null) return null;
  if (previewLaneFromSource(run.sourceJson) !== "free_preview") return null;
  // The already-committed run must match THIS request exactly.
  if (run.status !== "ready") return null;
  if (run.executionId !== body.execution_id) return null;
  // …and so must the binding this request would have activated.
  if (!body.ready_url) return null;
  if (!binding || binding.runId !== lease.runId) return null;
  if (binding.accessMode !== APP_PROXY_ACCESS_MODE_GUEST) return null;
  if (binding.leaseId !== lease.id) return null;
  if (binding.runnerId !== runner.id) return null;
  if (binding.state !== "active") return null;
  if (binding.upstreamUrl !== body.ready_url) return null;

  // Same shape the original success returned: the stable proxy origin off the
  // binding's OWN host, split by surface kind exactly as the v2 lane does.
  const proxyUrl = `https://${binding.host}/`;
  const pixelStream = surface.descriptor.kind === "pixel_stream";
  return {
    ok: true,
    lease_id: lease.id,
    status: "ready",
    run_status: "ready",
    ready_url: body.ready_url,
    app_url: pixelStream ? null : proxyUrl,
    surface_url: pixelStream ? proxyUrl : null,
  };
}

function guestIdFromSource(
  sourceJson: string | null | undefined,
): string | null {
  if (!sourceJson) return null;
  try {
    const parsed = JSON.parse(sourceJson) as {
      preview?: { guest_id?: unknown };
      public_participation?: { principal_id?: unknown };
    };
    if (typeof parsed.preview?.guest_id === "string") {
      return parsed.preview.guest_id;
    }
    return typeof parsed.public_participation?.principal_id === "string"
      ? parsed.public_participation.principal_id
      : null;
  } catch {
    return null;
  }
}

runnerLeasesRoutes.post(
  "/:id/ready",
  zValidator("json", readySchema),
  async (c) => {
    // Track R4 (ato#948): this ack sat at p50 ~1.6s because it ran 5–6 D1
    // round-trips SEQUENTIALLY. It is the runner's restore critical path
    // (ready is awaited), so the reads are folded into ONE batch and the
    // writes into another — same statements, same guards, 2 round-trips.
    const ackStart = Date.now();
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const leaseId = c.req.param("id");
    // Hoisted: the binding read below scopes itself to THIS runner, and the
    // runner id is only known after this same batch returns — so the binding
    // filter reuses the token hash as a correlated subquery.
    const tokenHash = token.startsWith(RUNNER_TOKEN_PREFIX)
      ? await sha256Hex(token)
      : null;
    // read batch: runner-by-token-hash + lease + the lease's run (subquery —
    // its run_id is not known client-side before the lease row arrives).
    const [runnerRows, leaseRows, runRows, bindingRows] =
      tokenHash == null
        ? [[], [], [], []]
        : await db.batch([
            db
              .select()
              .from(runnerDevices)
              .where(eq(runnerDevices.tokenHash, tokenHash))
              .limit(1),
            db
              .select()
              .from(runnerLeases)
              .where(eq(runnerLeases.id, leaseId))
              .limit(1),
            db
              .select()
              .from(runs)
              .where(
                eq(
                  runs.id,
                  sql<string>`(select run_id from runner_leases where id = ${leaseId})`,
                ),
              )
              .limit(1),
            // Activation v2 reads the run's guest binding in the SAME batch, so
            // the pending row that /ready activates is fetched without a second
            // round-trip.
            //
            // Review round 3 (Blocker 3): the state filter is what makes the
            // LIMIT 1 deterministic — `idx_app_proxy_bindings_live_guest_per_run`
            // (drizzle/0162) only constrains the LIVE set, so a run may still
            // carry any number of terminal (`stopped`/`expired`) guest siblings.
            // Without this predicate the unordered LIMIT 1 could return one of
            // them. The IN list is byte-identical to the index's partial
            // predicate, so query and index agree on what "live" means.
            //
            // The lease/runner filter is defense in depth for the SAME identity
            // requirement the post-fetch `bindingIdentityMatches` check enforces:
            // a binding belonging to a different lease or runner must not even be
            // fetched here. runner_id is compared through the token-hash subquery
            // because the runner row lands in this very batch.
            db
              .select()
              .from(appProxyBindings)
              .where(
                and(
                  eq(
                    appProxyBindings.runId,
                    sql<string>`(select run_id from runner_leases where id = ${leaseId})`,
                  ),
                  eq(appProxyBindings.accessMode, APP_PROXY_ACCESS_MODE_GUEST),
                  inArray(appProxyBindings.state, ["pending", "active"]),
                  eq(appProxyBindings.leaseId, leaseId),
                  eq(
                    appProxyBindings.runnerId,
                    sql<string>`(select id from runner_devices where token_hash = ${tokenHash})`,
                  ),
                ),
              )
              .limit(1),
          ]);
    const dbReadMs = Date.now() - ackStart;
    const runner = runnerRows[0];
    if (!runner || !runnerTokenAudienceMatches(runner)) {
      return c.json(
        { error: "invalid_runner_token", message: "Unknown runner token" },
        401,
      );
    }
    if (runner.status === "revoked") {
      return c.json(
        { error: "runner_revoked", message: "This runner has been revoked" },
        401,
      );
    }

    const lease = leaseRows[0];
    if (!lease || lease.runnerId !== runner.id) {
      return c.json({ error: "not_found", message: "Lease not found" }, 404);
    }
    if (lease.status === "pending") {
      return c.json(
        {
          error: "lease_not_claimed",
          message: "Claim the lease via GET /v1/runners/:id/leases/next first.",
        },
        409,
      );
    }
    const body = c.req.valid("json");
    const displayEvidence = body.execution && hasNativeDisplayEvidence(body.execution);
    let nativePixel = false;
    if (displayEvidence || body.surface_controls !== undefined) {
      try {
        const command = JSON.parse(lease.commandJson);
        nativePixel = command.session_surface?.kind === "pixel_stream" &&
          command.launch_spec?.realization?.kind === "oci" &&
          command.launch_spec.realization.native_surface?.adapter?.surface?.kind === "pixel_stream";
      } catch { /* An invalid lease cannot authorize a display helper or controls. */ }
    }
    if (displayEvidence && !nativePixel) {
      return c.json({ error: "native_display_execution_mismatch" }, 409);
    }
    if (body.surface_controls !== undefined) {
      const features = parseSupportedLeaseKinds(runner.capabilitiesJson);
      if (
        !runRows[0]?.userId || !nativePixel || !displayEvidence ||
        (body.surface_controls.clipboard_paste &&
          !features.includes("runtime_feature=native_text_paste_v1")) ||
        (body.surface_controls.framebuffer_resize &&
          !features.includes("runtime_feature=native_framebuffer_resize_v1"))
      ) {
        return c.json({ error: "native_surface_controls_unavailable" }, 409);
      }
    }
    // Idempotent replay BEFORE the terminal guard: the first success made this
    // lease `ready` (terminal), so a byte-identical retry of the runner's own
    // prior success would otherwise get 409 lease_terminal. Pure read — it
    // re-runs no write, no probe, and no one-shot side effect. See
    // surfaceActivationReadyReplay().
    const replay = surfaceActivationReadyReplay({
      lease,
      runner,
      run: runRows[0],
      binding: bindingRows[0],
      body,
      appProxyBaseHost: c.env.APP_PROXY_BASE_HOST,
    });
    if (replay) {
      // Self-heal the ONE post-batch effect a replay can still be missing.
      //
      // The activation batch (lease→ready, binding→active, run→ready, ledger)
      // commits BEFORE `markRunSessionServing` runs below. A Worker that is
      // interrupted in between leaves `run_session_horizons.serving_started_at`
      // NULL on an already-ready run — and every retry lands here, so without
      // this call nothing could ever repair it. That value is not telemetry:
      // `projectAppliedSessionExpiry` derives the live binding's `expires_at`
      // from it, so a stranded NULL breaks live-continuation/app-proxy expiry
      // for the whole session.
      //
      // `lease.lastStatusAt` — NOT `Date.now()` — is the timestamp to restore:
      // the batch's lease write sets `lastStatusAt` to the very `nowIso` the
      // success path passes as `startedAt` here, so it IS the original ready
      // instant, not an approximation of it. (`createRunSessionHorizon`
      // recovers the same column for the same reason.)
      //
      // On an ORDINARY replay this is a genuine no-op: `markRunSessionServing`
      // only projects when its own conditional UPDATE changed a row, and on a
      // row that is already serving it changes none.
      await markRunSessionServing(db, {
        runId: lease.runId,
        leaseId: lease.id,
        startedAt: lease.lastStatusAt ?? undefined,
      });
      await markAlwaysOnRunReady(
        db,
        lease.runId,
        lease.lastStatusAt ? new Date(lease.lastStatusAt) : new Date(),
      );
      await activateRuntimeTcpBindings(db, {
        runId: lease.runId,
        leaseId: lease.id,
      });
      // NOT repaired here: `recordRunOutcome`. A replay cannot tell whether the
      // original request recorded `launch_ready`/`live_session_started` before
      // it died, and the telemetry writer has no caller-supplied idempotency
      // key to make a re-record safe — `recordServerEvent` mints its own random
      // `event_id`, and making it derivable from (kind, run_id) would hand any
      // client that knows the run id the ability to squat the id through the
      // public ingest route and suppress the server-authoritative event. So
      // these two funnel events are explicitly AT MOST ONCE: a Worker
      // interruption between the batch commit and the tail below loses them for
      // that run, permanently. Scope is analytics only — no product behavior
      // reads them. See ato-api#480 before "fixing" this by calling
      // recordRunOutcome from here: that double-counts every ordinary replay.
      return c.json(replay);
    }
    if (TERMINAL.has(lease.status)) {
      return c.json(
        {
          error: "lease_terminal",
          message: `Lease already ${lease.status}; no further reports accepted.`,
        },
        409,
      );
    }

    const leaseSurface = surfaceDescriptorFromLeaseCommand(lease.commandJson);
    if (!leaseSurface.ok) {
      return c.json({ error: leaseSurface.error }, 409);
    }
    const surfaceDescriptor = leaseSurface.descriptor;
    const activation = activationFromLeaseCommand(lease.commandJson);
    if (!activation.ok) {
      return c.json({ error: activation.error }, 409);
    }
    const activationV2 = activation.version === SURFACE_ACTIVATION_VERSION;
    if (activationV2 && !surfaceDescriptor) {
      return c.json(
        {
          error: "invalid_surface_activation",
          message:
            "Activation v2 requires an explicit session_surface descriptor.",
        },
        409,
      );
    }

    let readyUrl: string | null = null;
    if (body.ready_url !== undefined) {
      // Dual-path ready_url validation (ato#1006 ingress PR A): a runner with
      // an ACTIVE ato-managed ingress validates against its per-slot public
      // origin ALLOWLIST (Caddy on the box terminates HTTPS for that origin; slot
      // ports are loopback-only, so the legacy port-range model cannot apply).
      // Every other runner keeps the legacy public_base_url + port-range check
      // byte-identical. FAIL-CLOSED: the branch keys on the INGRESS row being
      // active, not on slots existing — an active ingress with zero/all-revoked
      // slot rows rejects every ready_url instead of falling back to legacy.
      const ingress = await getManagedIngressState(db, runner.id);
      if (ingress.active) {
        if (
          !readyUrlAllowedBySlots(
            body.ready_url,
            ingress.slots,
            runner.maxSlots ?? 1,
          )
        ) {
          return c.json(
            {
              error: "invalid_ready_url",
              message:
                "ready_url must use one of this runner's declared managed-ingress HTTPS origins.",
            },
            400,
          );
        }
      } else {
        const registeredBase = runner.publicBaseUrl;
        if (!registeredBase) {
          return c.json(
            {
              error: "public_base_url_not_registered",
              message:
                "This runner has no registered public_base_url; report ready without ready_url.",
            },
            400,
          );
        }
        if (
          !readyUrlUnderBase(
            body.ready_url,
            registeredBase,
            runner.maxSlots ?? 1,
          )
        ) {
          return c.json(
            {
              error: "invalid_ready_url",
              message:
                "ready_url must be an absolute, non-loopback http(s) URL under the runner's registered public_base_url (or, for a multi-slot runner, on one of its slot ports).",
            },
            400,
          );
        }
      }
      readyUrl = body.ready_url;
    }
    if (
      (surfaceDescriptor?.kind === "pixel_stream" ||
        surfaceDescriptor?.kind === "terminal") &&
      !readyUrl
    ) {
      return c.json(
        {
          error:
            surfaceDescriptor.kind === "terminal"
              ? "terminal_ready_url_required"
              : "pixel_stream_ready_url_required",
          message:
            "A Native session must report its authenticated gateway upstream URL.",
        },
        400,
      );
    }
    if (activationV2 && !readyUrl) {
      return c.json(
        {
          error: "surface_ready_url_required",
          message:
            "Activation v2 requires a validated public ready_url for every Web or Pixel surface.",
        },
        400,
      );
    }
    if (activationV2) {
      // A gated Runner ingress refuses this probe like any other request;
      // mint the same proxy-origin assertion the app proxy would carry. A
      // publicly ingressed Runner whose assertion cannot be minted is never
      // probed unsigned - the ready report is refused instead.
      const probeAssertion = await mintRunnerHttpAssertion(c.env, {
        runId: lease.runId,
        leaseId: lease.id,
        runnerId: runner.id,
      });
      const forwarding = await resolveRunnerForwardAssertion(db, {
        runnerId: runner.id,
        assertion: probeAssertion,
      });
      if (!forwarding.ok) {
        return c.json({ error: "surface_assertion_unavailable" }, 503, {
          "Retry-After": "1",
          "Cache-Control": "no-store",
        });
      }
      const probe = await probeSurfaceActivation(
        readyUrl as string,
        activation.healthcheckPath,
        undefined,
        undefined,
        forwarding.assertion
          ? { [RUN_HTTP_ASSERTION_HEADER]: forwarding.assertion }
          : undefined,
      );
      if (!probe.ok) {
        if (probe.error === "surface_probe_invalid_path") {
          return c.json(
            {
              error: probe.error,
              message: "The lease healthcheck_url_path is invalid.",
            },
            409,
          );
        }
        return c.json(
          {
            error: probe.error,
            message:
              "The reported surface is not reachable from the control plane yet.",
            ...(probe.status ? { upstream_status: probe.status } : {}),
          },
          503,
          { "Retry-After": "1", "Cache-Control": "no-store" },
        );
      }
    }

    const nowIso = new Date().toISOString();
    // run was pre-fetched in the read batch (via lease-subquery — same row the
    // old sequential SELECT returned, since lease.runId is immutable).
    const run = runRows[0];
    let urls: Array<{ kind: string; url: string }> = [];
    try {
      urls = JSON.parse(run?.urlsJson ?? "[]") as Array<{
        kind: string;
        url: string;
      }>;
    } catch {
      urls = [];
    }
    urls = urls.filter(
      (u) =>
        u.kind !== "ready" &&
        u.kind !== "public" &&
        u.kind !== "app" &&
        u.kind !== "surface",
    );
    if (readyUrl) {
      // "ready" is the precise kind; "public" feeds the legacy
      // user_visible_url accessor so existing clients can open it too.
      urls.push({ kind: "ready", url: readyUrl });
      urls.push({ kind: "public", url: readyUrl });
    }

    // Mint the app proxy URL for this ready web session. Gated on
    // APP_PROXY_BASE_HOST (only set where the wildcard route exists, i.e.
    // production). Two lanes fork on ownership:
    let appUrl: string | null = null;
    let surfaceUrl: string | null = null;
    let activationBindingId: string | null = null;
    const appProxyBaseHost = c.env.APP_PROXY_BASE_HOST;
    // Every owner-less guest Surface must activate the stable pending proxy
    // binding minted at dispatch. The source discriminator is reference-only.
    const isGuestPublicSurface =
      run != null &&
      run.userId == null &&
      (previewLaneFromSource(run.sourceJson) === "free_preview" ||
        guestIdFromSource(run.sourceJson) != null);

    if (appProxyBaseHost && isGuestPublicSurface) {
      const guestId = guestIdFromSource(run.sourceJson);
      if (!guestId || !surfaceDescriptor) {
        return c.json({ error: "guest_principal_missing" }, 409);
      }
      // Public Preview: POST /v1/preview-runs already minted the stable proxy
      // guest binding and set app_url to the HTTPS proxy origin. That origin
      // MUST remain the run's canonical app_url across ready, and the raw
      // runner http url MUST NOT surface in the (anonymous, public) status
      // payload — GET /v1/runs/:id serves this owner-less run to anyone.
      // Activation v2 keeps that row pending and activates the SAME row inside
      // the ready transaction. Legacy leases keep the idempotent refresh.
      if (activationV2) {
        const binding = bindingRows[0];
        // Identity, not just shape: the pending row must belong to THIS lease
        // and THIS runner. A stale row from an earlier lease/runner for the
        // same run must never be activated by whoever calls /ready now — that
        // would hand a different runner's upstream the run's public host.
        // A binding already `active` on THIS request's ready_url for THIS
        // lease/runner was answered far above as an idempotent replay (200), so
        // reaching here with a non-pending binding is a REAL conflict.
        const bindingIdentityMatches =
          binding != null &&
          binding.leaseId === lease.id &&
          binding.runnerId === runner.id;
        if (
          !binding ||
          !bindingIdentityMatches ||
          binding.state !== "pending" ||
          !readyUrl
        ) {
          return c.json(
            {
              error: "surface_binding_not_pending",
              message:
                "The preview surface binding is missing, stopped, already activated, or bound to a different lease or runner.",
            },
            409,
          );
        }
        activationBindingId = binding.id;
        const proxyUrl = `https://${binding.host}/`;
        urls = urls.filter((u) => u.kind !== "ready" && u.kind !== "public");
        if (surfaceDescriptor.kind === "pixel_stream") {
          surfaceUrl = proxyUrl;
          urls = urls.filter((u) => u.kind !== "app");
          urls.push({ kind: "surface", url: surfaceUrl });
        } else {
          appUrl = proxyUrl;
          urls.push({ kind: "app", url: appUrl });
        }
      } else {
        const registeredBase = runner.publicBaseUrl;
        // Fallback ONLY when the runner reported ready without a ready_url. A
        // preview run always dispatches to an `ato runner serve` runner, which
        // serves the restored app at the runner ROOT `/` — it has no
        // /__ato_app/ route (that is a Fly managed-runner convention). So the
        // fallback is the runner root, matching public_ready_url for slot 0.
        const upstreamUrl =
          readyUrl ??
          (registeredBase ? `${registeredBase.replace(/\/$/, "")}/` : null);
        if (upstreamUrl) {
          const minted = await ensureGuestPreviewAppProxyBinding(db, {
            runId: lease.runId,
            capsuleId: run?.capsuleId ?? null,
            leaseId: lease.id,
            runnerId: runner.id,
            upstreamUrl,
            baseHost: appProxyBaseHost,
            // expiresAt omitted (null) → the idempotent update KEEPS the
            // binding's original preview expiry set at POST /v1/preview-runs.
            expiresAt: null,
            guestId,
            surfaceDescriptor,
          });
          urls = urls.filter((u) => u.kind !== "ready" && u.kind !== "public");
          if (surfaceDescriptor.kind === "pixel_stream") {
            surfaceUrl = minted.appUrl;
            urls = urls.filter((u) => u.kind !== "app");
            urls.push({ kind: "surface", url: surfaceUrl });
          } else {
            appUrl = minted.appUrl;
            urls.push({ kind: "app", url: appUrl });
          }
        }
      }
    } else if (readyUrl && appProxyBaseHost && run?.userId) {
      // Owner lane — UNCHANGED. ADDITIVE: the raw ready_url above stays for
      // back-compat until the PWA adopts app_url. Gated on a known owner; the
      // binding's upstream is the validated ready_url; the edge authenticates +
      // proxies to it.
      const minted = await ensureAppProxyBinding(db, {
        runId: lease.runId,
        leaseId: lease.id,
        runnerId: runner.id,
        workspaceId: null,
        ownerUserId: run.userId,
        upstreamUrl: readyUrl,
        baseHost: appProxyBaseHost,
        surfaceDescriptor,
      });
      if (surfaceDescriptor?.kind === "pixel_stream") {
        surfaceUrl = minted.appUrl;
        // The raw runner gateway origin is private. Browser access is generated
        // from this proxy host on every launch response.
        urls = urls.filter(
          (url) => url.kind !== "ready" && url.kind !== "public",
        );
        urls.push({ kind: "surface", url: surfaceUrl });
      } else {
        appUrl = minted.appUrl;
        urls.push({ kind: "app", url: appUrl });
      }
    } else if (surfaceDescriptor?.kind === "pixel_stream") {
      return c.json(
        {
          error: "surface_proxy_unavailable",
          message:
            "pixel_stream requires an authenticated app-proxy session host.",
        },
        409,
      );
    }
    if (activationV2 && !activationBindingId) {
      // v2 reached ready without a pending guest binding to activate (e.g. the
      // app proxy is unconfigured, or the run is not the free-preview lane).
      // Fail closed rather than publish a raw runner origin.
      return c.json({ error: "surface_binding_not_pending" }, 409);
    }

    // write batch (R4): lease→ready + run→ready + usage interval land in ONE
    // D1 round-trip. Every statement is CONDITIONAL on the lease still being
    // non-terminal / ready — the read guards above are a snapshot, and an
    // owner stop can land between the read and this batch (TOCTOU). The
    // conditions make the writes race-safe regardless of the response check:
    //   - lease→ready only from a non-terminal status (RETURNING tells us
    //     whether it happened);
    //   - run→ready and the usage-interval INSERT only when the lease row IS
    //     ready — i.e. only when statement 1 actually transitioned it.
    // This relies on D1 batch semantics: statements run SEQUENTIALLY inside
    // one implicit transaction, so statement 2/3 observe statement 1's write
    // and the trio commits or rolls back together.
    const dbWriteStart = Date.now();
    const leaseWrite = db
      .update(runnerLeases)
      .set({
        status: "ready",
        lastStatusAt: nowIso,
        updatedAt: nowIso,
        // Persisted, where it used to be accepted and dropped. For a
        // realization with a public ready_url the port is behind ingress and
        // uninteresting; for a process realization it is the ONLY record of
        // where the workload is listening.
        ...(body.local_port === undefined
          ? {}
          : { readyLocalPort: body.local_port }),
        ...(body.execution === undefined
          ? {}
          : {
              executionEvidenceJson: JSON.stringify({
                ...body.execution,
                ...(body.surface_controls === undefined
                  ? {}
                  : { surface_controls: body.surface_controls }),
              }),
            }),
      })
      .where(
        and(
          eq(runnerLeases.id, lease.id),
          notInArray(runnerLeases.status, [...TERMINAL]),
          // Review round 3 (Blocker 2): a GRACEFUL stop does not make the lease
          // terminal and does not revoke the binding — `performRunStop` and the
          // moderation takedown only stamp `stop_requested_at` + run→stopping
          // and then wait for the runner's teardown ack. Without this predicate
          // a `ready` ack racing (or arriving after) that stop request would
          // resurrect the lease→ready, the binding pending→active and the
          // run→ready for a run that was just asked to stop. A stop that landed
          // first now makes this statement a no-op, and every downstream
          // statement in the batch is gated on `leaseIsReady` — i.e. on THIS
          // statement having actually transitioned the lease — so the binding
          // activation, the run→ready mirror, the usage interval and the
          // run_count insert all no-op with it.
          isNull(runnerLeases.stopRequestedAt),
          // Activation v2: the lease may only advance to ready while ITS
          // binding is still pending. A stop landing during the (awaited)
          // public probe revokes the binding, so this condition fails and the
          // whole batch no-ops — the stop wins, without resurrection.
          ...(activationBindingId
            ? [
                exists(
                  db
                    .select({ one: sql`1` })
                    .from(appProxyBindings)
                    .where(
                      and(
                        eq(appProxyBindings.id, activationBindingId),
                        eq(appProxyBindings.state, "pending"),
                      ),
                    ),
                ),
              ]
            : []),
        ),
      )
      .returning({ id: runnerLeases.id });
    const leaseIsReady = exists(
      db
        .select({ one: sql`1` })
        .from(runnerLeases)
        .where(
          and(eq(runnerLeases.id, lease.id), eq(runnerLeases.status, "ready")),
        ),
    );
    // pending → active for the SAME row, in the SAME batch as the lease write.
    const bindingActivationWrite = activationBindingId
      ? db
          .update(appProxyBindings)
          .set({
            upstreamUrl: readyUrl as string,
            state: "active",
            updatedAt: nowIso,
          })
          .where(
            and(
              eq(appProxyBindings.id, activationBindingId),
              eq(appProxyBindings.state, "pending"),
              leaseIsReady,
            ),
          )
      : null;
    // The run only flips to ready if the binding actually activated — the run
    // never advertises a proxy host that is not yet servable.
    const activationBindingIsActive = activationBindingId
      ? exists(
          db
            .select({ one: sql`1` })
            .from(appProxyBindings)
            .where(
              and(
                eq(appProxyBindings.id, activationBindingId),
                eq(appProxyBindings.state, "active"),
                eq(appProxyBindings.upstreamUrl, readyUrl as string),
              ),
            ),
        )
      : undefined;
    const runWrite = db
      .update(runs)
      .set({
        status: "ready",
        executionId: body.execution_id,
        urlsJson: JSON.stringify(urls),
        updatedAt: nowIso,
      })
      .where(
        and(eq(runs.id, lease.runId), leaseIsReady, activationBindingIsActive),
      );
    const controlWrite = body.control
      ? db
          .update(capsuleHostedSessions)
          .set({
            controlProtocolId: body.control.protocol,
            controlPortId: body.control.port,
            updatedAt: nowIso,
          })
          .where(
            and(
              eq(capsuleHostedSessions.runId, lease.runId),
              eq(capsuleHostedSessions.leaseId, lease.id),
              leaseIsReady,
            ),
          )
      : null;
    // Review round 2 (Blocker 1): the run_count ledger insert rides in THIS
    // SAME batch too, gated on leaseIsReady like runWrite/the usage interval
    // above — the ready transition and the count either both commit or
    // neither does. Conditioned on run.capsuleId being present (an
    // un-imported source run has none — nothing to count against), same
    // guard shape as the userId/metering branch.
    const batchStatements: BatchItem<"sqlite">[] = [leaseWrite];
    if (bindingActivationWrite) batchStatements.push(bindingActivationWrite);
    batchStatements.push(runWrite);
    if (controlWrite) batchStatements.push(controlWrite);
    if (run?.userId) {
      batchStatements.push(
        openLeaseComputeIntervalStatement(
          db,
          {
            leaseId: lease.id,
            runId: lease.runId,
            userId: run.userId,
            startedAt: nowIso,
          },
          { onlyIfLeaseReady: true },
        ),
      );
    }
    if (run?.capsuleId) {
      batchStatements.push(
        runReadyEventInsertWithKnownCapsule(db, {
          runId: lease.runId,
          capsuleId: run.capsuleId,
          condition: leaseIsReady,
        }),
      );
    }
    const [leaseWritten] = await db.batch(
      batchStatements as [BatchItem<"sqlite">, ...BatchItem<"sqlite">[]],
    );

    // R4 timing evidence (ids only): grep READY_ACK_PROF.
    console.log(
      `READY_ACK_PROF lease=${lease.id} db_read_ms=${dbReadMs} db_write_ms=${Date.now() - dbWriteStart} total_ms=${Date.now() - ackStart}`,
    );

    if (leaseWritten.length === 0) {
      // Raced between the read guard and the write batch: the lease reached a
      // terminal state, a graceful stop was requested, or its binding was
      // revoked (owner stop / moderation takedown / duplicate ready /
      // failure). The conditional writes were no-ops — nothing was
      // resurrected, nothing metered. Report it honestly under the existing
      // `lease_terminal` code (the runner's retry contract is unchanged: this
      // lease will not accept further ready reports).
      return c.json(
        {
          error: "lease_terminal",
          message:
            "Lease reached a terminal state, or a stop was requested, while this ready report was in flight; nothing was updated.",
        },
        409,
      );
    }

    await markRunSessionServing(db, {
      runId: lease.runId,
      leaseId: lease.id,
      startedAt: nowIso,
    });
    await markAlwaysOnRunReady(db, lease.runId, new Date(nowIso));
    await activateRuntimeTcpBindings(db, {
      runId: lease.runId,
      leaseId: lease.id,
    });

    // P4-A: the Run now holds a listening process, so the address its
    // instance's endpoint has been waiting for is known.
    //
    // Outside the batch on purpose. This is not part of the lease transition,
    // and its failure must not roll one back: a route that fails to become
    // ready leaves the instance reading `starting`, and the next wake installs
    // a newer generation over it. The reverse — a lease rolled back because a
    // routing row would not write — would strand a process nobody can reach
    // and nobody will stop.
    //
    // `markRouteReady` refuses a route that was superseded or detached while
    // this Run was starting, so a straggler cannot take an endpoint that has
    // already moved on.
    //
    // The address recorded is the one the CONTROL PLANE can dial — the
    // ingress-published `ready_url`, not the Runner's loopback port. A route
    // holding an address the edge cannot reach would answer requests with a
    // 502 that looks like the App failing. With no reachable address the route
    // stays `pending`, the instance reads `starting`, and nothing claims to
    // serve what it cannot.
    const pendingRoute = await findPendingRouteForRun(db, lease.runId);
    let routePromoted = false;
    if (pendingRoute) {
      if (typeof readyUrl === "string" && readyUrl.length > 0) {
        routePromoted = (await markRouteReady(db, pendingRoute.id, readyUrl))
          .ok;
      } else {
        console.log(
          `RUNTIME_ROUTE_NO_PUBLIC_ADDRESS run=${lease.runId} route=${pendingRoute.id} local_port=${body.local_port ?? "none"}`,
        );
      }
    }
    if (
      body.port_mapping &&
      (body.execution?.realization === "oci" ||
        body.execution?.realization === "oci_service_group")
    ) {
      let derivationRef: string | null = null;
      try {
        const command = JSON.parse(lease.commandJson) as Record<
          string,
          unknown
        >;
        if (typeof command.portable_derivation_ref === "string") {
          derivationRef = command.portable_derivation_ref;
        }
      } catch {
        // Older lease commands may not carry this diagnostic hint.
      }
      if (!derivationRef) {
        const [portableImport] = await db
          .select({
            derivationRef: portableApplicationImports.selectedDerivationRef,
          })
          .from(portableApplicationImports)
          .where(eq(portableApplicationImports.runId, lease.runId))
          .limit(1);
        derivationRef = portableImport?.derivationRef ?? null;
      }
      console.log(
        `PORTABLE_OCI_SURFACE ${JSON.stringify({
          run_id: lease.runId,
          lease_id: lease.id,
          derivation_ref: derivationRef,
          runner_id: runner.id,
          container_id: body.execution.container_id ?? null,
          container_ip: body.port_mapping.container_ip,
          guest_port: body.port_mapping.guest_port,
          runner_forward_port: body.port_mapping.runner_forward_port,
          runtime_route: pendingRoute?.id ?? null,
          route_promoted: routePromoted,
          public_host: readyUrl ? new URL(readyUrl).host : null,
        })}`,
      );
    }

    // THE production ready transition. A restore_snapshot / restore_snapshot_
    // preview lease acks here, not on /status — and this path recorded nothing,
    // so every free-preview run on ato.run reached ready with no launch_ready
    // to pair against its launch_started. `run` is already in hand from the
    // read batch above, so this costs no extra round-trip on the runner's
    // critical path (R4).
    await recordRunOutcome(db, c.env, runAnalytics(c), {
      runId: lease.runId,
      outcome: "ready",
      capsuleId: run?.capsuleId ?? null,
      userId: run?.userId ?? null,
    });
    const [portableSession] = await db
      .select()
      .from(capsuleHostedSessions)
      .where(eq(capsuleHostedSessions.runId, lease.runId))
      .limit(1);
    if (portableSession) {
      await runInBackground(c, () =>
        platformPorts().events.record(c.env, c.req.raw, {
          kind: "capsule_interactive",
          capsuleRef: portableSession.parentRoot,
          launchId: lease.runId,
          userId: portableSession.ownerUserId,
          payload: { post_id: portableSession.parentPostId },
        }),
      );
    }

    return c.json({
      ok: true,
      lease_id: lease.id,
      status: "ready",
      run_status: "ready",
      ready_url: readyUrl,
      app_url: appUrl,
      surface_url: surfaceUrl,
    });
  },
);

// The API never writes the host-local ledger, but it must not accept obviously
// malformed consent data: hashes are blake3-prefixed, identity fields are
// non-empty, summary is present (may be empty). The optional schema tag, when
// the runner sends it, must be the canonical one.
const blake3Hash = z.string().min(8).max(120).startsWith("blake3:");
const consentRequiredSchema = z.object({
  schema: z.literal(CONSENT_SCHEMA).optional(),
  consent_ref: blake3Hash,
  scoped_id: z.string().min(1).max(200),
  version: z.string().min(1).max(120),
  target_label: z.string().min(1).max(120),
  policy_segment_hash: blake3Hash,
  provisioning_policy_hash: blake3Hash,
  summary: z.string().max(8000),
});

// ─── POST /v1/runner-leases/:id/consent-required — runner reports the E302 gate ─
//
// The dispatched `ato run` hit the ExecutionPlan consent gate. The runner
// reports the exact policy (full 5-tuple + consent_ref + summary); the API parks
// the lease as needs_consent with a 10-min TTL and surfaces it to the owner. The
// API stores the OWNER DECISION only — the host-local ledger stays the runner's
// to write after approval. Runner-token auth, lease-bound.
runnerLeasesRoutes.post(
  "/:id/consent-required",
  zValidator("json", consentRequiredSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner) {
      return c.json(
        { error: "invalid_runner_token", message: "Unknown runner token" },
        401,
      );
    }
    if (runner.status === "revoked") {
      return c.json(
        { error: "runner_revoked", message: "This runner has been revoked" },
        401,
      );
    }
    const leaseRows = await db
      .select()
      .from(runnerLeases)
      .where(eq(runnerLeases.id, c.req.param("id")))
      .limit(1);
    const lease = leaseRows[0];
    if (!lease || lease.runnerId !== runner.id) {
      return c.json({ error: "not_found", message: "Lease not found" }, 404);
    }
    if (!CONSENT_WINDOW.has(lease.status)) {
      // Outside the pre-run consent window (pending/running/ready/stopping/
      // stopped/cancelled/failed): a stale signal must not re-open the lease.
      return c.json(
        {
          error: "lease_not_consentable",
          message: `Lease is ${lease.status}; outside the pre-run consent window.`,
        },
        409,
      );
    }

    const body = c.req.valid("json");
    const nowIso = new Date().toISOString();
    const expiresIso = new Date(Date.now() + CONSENT_TTL_MS).toISOString();
    // Keep the FULL 5-tuple (the decision contract) — consent_ref is only the
    // binding/display hash. A fresh report supersedes any prior pending consent
    // (e.g. the recomputed key changed on retry): new pending, prior decision
    // cleared.
    const payload = {
      schema: body.schema ?? CONSENT_SCHEMA,
      scoped_id: body.scoped_id,
      version: body.version,
      target_label: body.target_label,
      policy_segment_hash: body.policy_segment_hash,
      provisioning_policy_hash: body.provisioning_policy_hash,
      summary: body.summary,
    };
    await db
      .update(runnerLeases)
      .set({
        status: "needs_consent",
        consentStatus: "pending",
        consentRef: body.consent_ref,
        consentPayloadJson: JSON.stringify(payload),
        consentRequestedAt: nowIso,
        consentExpiresAt: expiresIso,
        consentDecidedAt: null,
        consentDecidedBy: null,
        lastStatusAt: nowIso,
        updatedAt: nowIso,
      })
      .where(eq(runnerLeases.id, lease.id));
    await db
      .update(runs)
      .set({ status: "needs_consent", updatedAt: nowIso })
      .where(eq(runs.id, lease.runId));

    return c.json({
      ok: true,
      lease_id: lease.id,
      consent_status: "pending",
      consent_ref: body.consent_ref,
      expires_at: expiresIso,
    });
  },
);

// ─── POST /v1/runner-leases/:id/execution-authorization/renew ───────────────
//
// The renewable grant is the Coordinator's continuing authority for delegated
// or ato-managed execution. A Runner may extend only its own active assignment,
// and refusal is terminal from the Runner's point of view: it must tear the
// workload down.
runnerLeasesRoutes.post("/:id/execution-authorization/renew", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner) {
    return c.json(
      { error: "invalid_runner_token", message: "Unknown runner token" },
      401,
    );
  }
  if (runner.status === "revoked") {
    return c.json(
      { error: "runner_revoked", message: "This runner has been revoked" },
      401,
    );
  }
  const [lease] = await db
    .select({ runnerId: runnerLeases.runnerId })
    .from(runnerLeases)
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  if (!lease || lease.runnerId !== runner.id) {
    return c.json({ error: "not_found", message: "Lease not found" }, 404);
  }
  const renewal = await renewExecutionAuthorization(db, {
    leaseId: c.req.param("id"),
  });
  if (!renewal.ok) {
    return c.json(
      {
        error: renewal.code,
        message: "Execution authorization is no longer renewable.",
        reason: renewal.reason,
        stop_requested: renewal.stop_requested,
        server_time: renewal.server_time,
      },
      409,
    );
  }
  return c.json(renewal);
});

// ─── GET /v1/runner-leases/:id/control — runner observes owner stop + consent ─
//
// The runner polls this for the lease it is actively serving (heartbeat-class
// frequency) to learn whether the owner requested a stop AND the consent
// decision (pending/approved/rejected/expired). Runner-token auth.
runnerLeasesRoutes.get("/:id/control", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner) {
    return c.json(
      { error: "invalid_runner_token", message: "Unknown runner token" },
      401,
    );
  }
  if (runner.status === "revoked") {
    return c.json(
      { error: "runner_revoked", message: "This runner has been revoked" },
      401,
    );
  }
  const leaseRows = await db
    .select()
    .from(runnerLeases)
    .where(eq(runnerLeases.id, c.req.param("id")))
    .limit(1);
  const lease = leaseRows[0];
  if (!lease || lease.runnerId !== runner.id) {
    return c.json({ error: "not_found", message: "Lease not found" }, 404);
  }

  // Visibility firewall backstop: an archived Capsule must not keep serving
  // merely because an earlier best-effort waitUntil was interrupted. Control
  // is already the authoritative runner command poll (and already persists
  // lazy consent expiry), so derive and persist the missing stop request here.
  // This also heals pre-fix orphan leases without broad operator intervention.
  const stopRequestedAt = await ensureArchivedCapsuleStopRequest(c.env.DB, {
    leaseId: lease.id,
    runId: lease.runId,
    existingStopRequestedAt: lease.stopRequestedAt,
  });

  // Lazy TTL: a pending consent past its deadline fails the run closed so the
  // runner does not wait forever (and the single slot is not wedged).
  // No usage-interval close here (#117): consent_timeout always precedes ready,
  // so no lease_compute interval was ever opened — there is nothing to close.
  let leaseStatus = lease.status;
  let consentStatus = lease.consentStatus;
  if (
    consentStatus === "pending" &&
    lease.consentExpiresAt &&
    Date.now() > Date.parse(lease.consentExpiresAt)
  ) {
    const nowIso = new Date().toISOString();
    const err = JSON.stringify({
      code: "consent_timeout",
      message: "Consent was not approved in time.",
    });
    await db
      .update(runnerLeases)
      .set({
        status: "failed",
        consentStatus: "expired",
        errorJson: err,
        lastStatusAt: nowIso,
        updatedAt: nowIso,
      })
      .where(eq(runnerLeases.id, lease.id));
    await db
      .update(runs)
      .set({ status: "failed", errorJson: err, updatedAt: nowIso })
      .where(eq(runs.id, lease.runId));
    leaseStatus = "failed";
    consentStatus = "expired";
  }

  const sessionHorizon =
    leaseStatus === "ready" &&
    !stopRequestedAt &&
    runnerSupportsSessionHorizonExtension(runner.capabilitiesJson)
      ? await getRunnerSessionHorizon(db, lease.id)
      : null;
  const captureClaimedAt = new Date().toISOString();
  await c.env.DB.prepare(
    `UPDATE capsule_hosted_capture_attempts
        SET status = 'capturing', claimed_at = ?2, updated_at = ?2,
            queue_ms = MAX(0, CAST((julianday(?2) - julianday(created_at)) * 86400000 AS INTEGER))
      WHERE id = (
        SELECT attempt.id
          FROM capsule_hosted_capture_attempts attempt
          JOIN capsule_hosted_sessions session ON session.run_id = attempt.run_id
         WHERE session.lease_id = ?1 AND attempt.status = 'requested'
         ORDER BY attempt.created_at ASC LIMIT 1
      ) AND status = 'requested'`,
  )
    .bind(lease.id, captureClaimedAt)
    .run();
  const [portableCapture] = await db
    .select({
      captureRequestId: capsuleHostedCaptureAttempts.id,
      captureStatus: capsuleHostedCaptureAttempts.status,
    })
    .from(capsuleHostedSessions)
    .innerJoin(
      capsuleHostedCaptureAttempts,
      eq(capsuleHostedCaptureAttempts.runId, capsuleHostedSessions.runId),
    )
    .where(
      and(
        eq(capsuleHostedSessions.leaseId, lease.id),
        eq(capsuleHostedCaptureAttempts.status, "capturing"),
      ),
    )
    .orderBy(asc(capsuleHostedCaptureAttempts.createdAt))
    .limit(1);

  // A self-hosted Coordinator may be replacing only the changed services of
  // this Run (zero-downtime updates, 2a). The directive is repeated on every
  // poll until the Runner reports, so a lost poll or a Runner restart loses
  // nothing. A hosted deployment never installs the policy, so its control body
  // is exactly what it was.
  const pendingServiceReplacement =
    portableServiceReplacementEnabled() &&
    !stopRequestedAt &&
    !["stopped", "failed", "cancelled"].includes(leaseStatus)
      ? await readPendingServiceReplacement(db, {
          runId: lease.runId,
          leaseId: lease.id,
        })
      : null;

  return c.json({
    lease_id: lease.id,
    status: leaseStatus,
    stop_requested: Boolean(stopRequestedAt),
    stop_requested_at: stopRequestedAt,
    // Consent decision the runner must verify against its recomputed key before
    // approving locally + retrying. null when no consent gate is in play (or it
    // was cleared by a stop/cancel — consentStatus drops to null even though a
    // stale consent_ref may linger).
    consent:
      lease.consentRef && consentStatus
        ? { status: consentStatus, consent_ref: lease.consentRef }
        : null,
    session_horizon: sessionHorizon,
    capture:
      portableCapture?.captureStatus === "capturing" &&
      portableCapture.captureRequestId
        ? {
            request_id: portableCapture.captureRequestId,
            prepare_url: `/v1/runner-leases/${lease.id}/captures/${portableCapture.captureRequestId}/object-graph/prepare`,
          }
        : null,
    ...(pendingServiceReplacement
      ? { service_replacement: pendingServiceReplacement }
      : {}),
  });
});

// ─── POST /v1/runner-leases/:id/service-replacements/:replacementId ────────
//
// A self-hosted Coordinator asked this Runner to replace only the changed,
// stateless services of the live Run. The Runner reports once it applied the
// replacement (or refused it). Self-host only: a hosted deployment never
// installs the policy, so this route is not found there.
const serviceReplacementReportSchema = z
  .object({
    status: z.enum(["completed", "failed"]),
    services: z
      .array(
        z
          .object({
            name: z.string().min(1).max(128),
            container_id: z.string().min(1).max(256),
          })
          .strict(),
      )
      .max(32),
    error: z
      .object({
        code: z.string().min(1).max(120),
        message: z.string().min(1).max(2000),
      })
      .strict()
      .nullable(),
  })
  .strict();

runnerLeasesRoutes.post(
  "/:id/service-replacements/:replacementId",
  zValidator("json", serviceReplacementReportSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) return c.json({ error: "auth_required" }, 401);
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner) return c.json({ error: "invalid_runner_token" }, 401);
    if (runner.status === "revoked")
      return c.json({ error: "runner_revoked" }, 401);
    if (!portableServiceReplacementEnabled())
      return c.json({ error: "not_found" }, 404);
    const [lease] = await db
      .select({
        id: runnerLeases.id,
        runId: runnerLeases.runId,
        runnerId: runnerLeases.runnerId,
      })
      .from(runnerLeases)
      .where(eq(runnerLeases.id, c.req.param("id")))
      .limit(1);
    if (!lease || lease.runnerId !== runner.id)
      return c.json({ error: "not_found" }, 404);
    const recorded = await recordServiceReplacementReport(db, {
      replacementId: c.req.param("replacementId"),
      leaseId: lease.id,
      runId: lease.runId,
      report: c.req.valid("json"),
    });
    if (!recorded.ok)
      return c.json({ error: recorded.code }, recorded.status);
    return c.json({
      ok: true,
      status: recorded.status,
      idempotent: recorded.idempotent,
    });
  },
);

// ─── POST /v1/runner-leases/:id/horizon-applied — target generation ack ─────

const horizonAppliedSchema = z
  .object({
    generation: z.number().int().nonnegative(),
    max_duration_secs: z
      .number()
      .int()
      .positive()
      .max(SESSION_HORIZON_MAX_DURATION_SECS),
    idle_grace_secs: z
      .number()
      .int()
      .min(0)
      .max(SESSION_HORIZON_MAX_IDLE_GRACE_SECS)
      .optional(),
  })
  .strict();

runnerLeasesRoutes.post(
  "/:id/horizon-applied",
  zValidator("json", horizonAppliedSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner) {
      return c.json(
        { error: "invalid_runner_token", message: "Unknown runner token" },
        401,
      );
    }
    if (runner.status === "revoked") {
      return c.json(
        { error: "runner_revoked", message: "This runner has been revoked" },
        401,
      );
    }
    if (!runnerSupportsSessionHorizonExtension(runner.capabilitiesJson)) {
      return c.json(
        {
          error: "continuation_unsupported",
          message: "This runner did not advertise session horizon extension.",
        },
        409,
      );
    }
    const body = c.req.valid("json");
    try {
      const result = await acknowledgeSessionHorizon(db, {
        leaseId: c.req.param("id"),
        runnerId: runner.id,
        generation: body.generation,
        maxDurationSecs: body.max_duration_secs,
        idleGraceSecs: body.idle_grace_secs,
      });
      return c.json({ ok: true, ...result });
    } catch (error) {
      if (error instanceof SessionContinuationError) {
        return c.json(
          { error: error.code, message: error.message },
          error.status as ContentfulStatusCode,
        );
      }
      throw error;
    }
  },
);

// ─── POST /v1/runner-leases/:id/stopped — runner acks cleanup ───────────────
//
// The API marks the run stopped ONLY here, after the assigned runner confirms
// the workload + proxy + slot were torn down. A clean stopped requires all
// three cleanup flags true; a partial cleanup is recorded as failed (the slot
// is not honestly free), never as a clean stop.
const stoppedSchema = z.object({
  reason: z.string().min(1).max(80).default("user_requested"),
  stopped_at: z.string().min(1).max(40).optional(),
  cleanup: z
    .object({
      process_terminated: z.boolean(),
      proxy_stopped: z.boolean(),
      slot_released: z.boolean(),
    })
    .optional(),
});

const STOP_ACK_PRIOR_LEASE_STATUSES = [
  "claimed",
  "preparing",
  "needs_consent",
  "running",
  "ready",
] as const;
const STOP_ACK_TERMINAL_RUN_STATUSES = [
  "stopped",
  "cancelled",
  "failed",
] as const;

async function readStoppedAckState(
  db: ReturnType<typeof createDb>,
  leaseId: string,
  runId: string,
) {
  const [state] = await db
    .select({
      leaseStatus: runnerLeases.status,
      leaseErrorJson: runnerLeases.errorJson,
      leaseStoppedAt: runnerLeases.stoppedAt,
      leaseLastStatusAt: runnerLeases.lastStatusAt,
      runStatus: runs.status,
      runErrorJson: runs.errorJson,
    })
    .from(runnerLeases)
    .innerJoin(runs, and(eq(runs.id, runId), eq(runnerLeases.runId, runs.id)))
    .where(eq(runnerLeases.id, leaseId))
    .limit(1);
  return state ?? null;
}

runnerLeasesRoutes.post(
  "/:id/stopped",
  zValidator("json", stoppedSchema),
  async (c) => {
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner) {
      return c.json(
        { error: "invalid_runner_token", message: "Unknown runner token" },
        401,
      );
    }
    if (runner.status === "revoked") {
      return c.json(
        { error: "runner_revoked", message: "This runner has been revoked" },
        401,
      );
    }
    const leaseRows = await db
      .select()
      .from(runnerLeases)
      .where(eq(runnerLeases.id, c.req.param("id")))
      .limit(1);
    const lease = leaseRows[0];
    if (!lease || lease.runnerId !== runner.id) {
      return c.json({ error: "not_found", message: "Lease not found" }, 404);
    }
    const body = c.req.valid("json");
    const cleanup = body.cleanup;
    const cleanCleanup =
      cleanup === undefined ||
      (cleanup.process_terminated &&
        cleanup.proxy_stopped &&
        cleanup.slot_released);
    const nowIso = new Date().toISOString();
    const stoppedAt = body.stopped_at ?? nowIso;

    // The authenticated Runner's clean teardown acknowledgement is physical
    // stop evidence. Settle only this lease's Run and the writer fences it was
    // granted; a claim deadline or a generic terminal DB value is never enough.
    if (cleanCleanup) {
      await settleConfirmedRunState(db, {
        leaseId: lease.id,
        runId: lease.runId,
        now: new Date(nowIso),
      });
      await recordConfirmedLeaseTeardown(db, {
        leaseId: lease.id, runId: lease.runId, stoppedAt,
      });
    }

    // A late teardown acknowledgement cannot replace existing terminal
    // evidence, but it is still a guaranteed retry signal. Repair resources
    // from the internally consistent receipt before returning the existing 409.
    if (lease.status === "failed" || lease.status === "cancelled") {
      try {
        await repairExactTerminalStop(db, lease.runId, lease.id);
        await scheduleAlwaysOnRestartForRun(db, {
          runId: lease.runId,
          failureCode:
            lease.status === "cancelled"
              ? "runtime_cancelled"
              : "runtime_failed",
        });
      } catch (error) {
        if (error instanceof TerminalResourceCleanupError) {
          return terminalCleanupPending(c, lease.id);
        }
        throw error;
      }
    }

    if (lease.status === "stopped") {
      const state = await readStoppedAckState(db, lease.id, lease.runId);
      if (state?.runStatus !== "stopped") {
        if (
          (await repairSupersededTerminal(db, lease.runId, lease.id)) ===
          "cleanup_pending"
        ) {
          return terminalCleanupPending(c, lease.id);
        }
        return c.json(
          {
            error: "lease_terminal",
            message: `Lease already stopped while Run is ${state?.runStatus ?? "missing"}; no terminal evidence may be replaced.`,
          },
          409,
        );
      }
      const cleanupComplete = await repairTerminalResourceCleanup(db, {
        leaseId: lease.id,
        runId: lease.runId,
        endedAt:
          state.leaseStoppedAt ?? state.leaseLastStatusAt ?? lease.updatedAt,
      });
      if (!cleanupComplete) return terminalCleanupPending(c, lease.id);
      await scheduleAlwaysOnRestartForRun(db, {
        runId: lease.runId,
        failureCode: body.reason,
        countFailure: false,
      });
      return c.json({ ok: true, lease_id: lease.id, status: "stopped" });
    }

    const runIsAckable = exists(
      db
        .select({ one: sql`1` })
        .from(runs)
        .where(
          and(
            eq(runs.id, lease.runId),
            notInArray(runs.status, [...STOP_ACK_TERMINAL_RUN_STATUSES]),
          ),
        ),
    );

    if (!cleanCleanup) {
      // Partial cleanup: do NOT claim a clean stop — the slot is not honestly
      // free. Record failed with the cleanup detail.
      const leaseErrorJson = JSON.stringify({
        code: "stop_cleanup_incomplete",
        cleanup,
      });
      const runErrorJson = JSON.stringify({
        code: "stop_cleanup_incomplete",
        message: "The runner could not fully tear down the run.",
      });
      const leaseHasFailureEvidence = exists(
        db
          .select({ one: sql`1` })
          .from(runnerLeases)
          .where(
            and(
              eq(runnerLeases.id, lease.id),
              eq(runnerLeases.runId, lease.runId),
              eq(runnerLeases.status, "failed"),
              eq(runnerLeases.errorJson, leaseErrorJson),
            ),
          ),
      );
      await db.batch([
        db
          .update(runnerLeases)
          .set({
            status: "failed",
            lastStatusAt: nowIso,
            errorJson: leaseErrorJson,
            updatedAt: nowIso,
          })
          .where(
            and(
              eq(runnerLeases.id, lease.id),
              eq(runnerLeases.runId, lease.runId),
              inArray(runnerLeases.status, [...STOP_ACK_PRIOR_LEASE_STATUSES]),
              runIsAckable,
            ),
          ),
        db
          .update(runs)
          .set({
            status: "failed",
            errorJson: runErrorJson,
            updatedAt: nowIso,
          })
          .where(
            and(
              eq(runs.id, lease.runId),
              notInArray(runs.status, [...STOP_ACK_TERMINAL_RUN_STATUSES]),
              leaseHasFailureEvidence,
            ),
          ),
      ]);
      const state = await readStoppedAckState(db, lease.id, lease.runId);
      const exactFailure =
        state?.leaseStatus === "failed" &&
        state.leaseErrorJson === leaseErrorJson &&
        state.runStatus === "failed" &&
        state.runErrorJson === runErrorJson;
      if (!exactFailure) {
        if (
          (await repairSupersededTerminal(db, lease.runId, lease.id)) ===
          "cleanup_pending"
        ) {
          return terminalCleanupPending(c, lease.id);
        }
        return c.json(
          {
            error: "lease_terminal",
            message: `Lease already ${state?.leaseStatus ?? "advanced"}; incomplete cleanup evidence was superseded.`,
          },
          409,
        );
      }
      // The lease fails with NO stoppedAt set, so use its persisted terminal
      // instant. Meter close + proxy revoke are both re-entrant; an exact
      // partial-ack replay retries either repair after an interrupted response.
      const cleanupComplete = await repairTerminalResourceCleanup(db, {
        leaseId: lease.id,
        runId: lease.runId,
        endedAt: state.leaseLastStatusAt ?? nowIso,
      });
      if (!cleanupComplete) return terminalCleanupPending(c, lease.id);
      await scheduleAlwaysOnRestartForRun(db, {
        runId: lease.runId,
        failureCode: "stop_cleanup_incomplete",
      });
      return c.json(
        {
          error: "stop_cleanup_incomplete",
          lease_id: lease.id,
          status: "failed",
        },
        409,
      );
    }

    // Drop the live ready/public URLs: after stop the proxy is down, so the
    // ready_url is no longer openable. status=stopped is the truthful signal.
    const runRows = await db
      .select()
      .from(runs)
      .where(eq(runs.id, lease.runId))
      .limit(1);
    let urls: Array<{ kind: string; url: string }> = [];
    try {
      urls = JSON.parse(runRows[0]?.urlsJson ?? "[]");
    } catch {
      urls = [];
    }
    urls = urls.filter((u) => u.kind !== "ready" && u.kind !== "public");
    const leaseHasStoppedEvidence = exists(
      db
        .select({ one: sql`1` })
        .from(runnerLeases)
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.runId, lease.runId),
            eq(runnerLeases.status, "stopped"),
            eq(runnerLeases.stoppedAt, stoppedAt),
          ),
        ),
    );
    await db.batch([
      db
        .update(runnerLeases)
        .set({
          status: "stopped",
          stoppedAt,
          lastStatusAt: nowIso,
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runnerLeases.id, lease.id),
            eq(runnerLeases.runId, lease.runId),
            inArray(runnerLeases.status, [...STOP_ACK_PRIOR_LEASE_STATUSES]),
            runIsAckable,
          ),
        ),
      db
        .update(runs)
        .set({
          status: "stopped",
          urlsJson: JSON.stringify(urls),
          updatedAt: nowIso,
        })
        .where(
          and(
            eq(runs.id, lease.runId),
            notInArray(runs.status, [...STOP_ACK_TERMINAL_RUN_STATUSES]),
            leaseHasStoppedEvidence,
          ),
        ),
    ]);
    const state = await readStoppedAckState(db, lease.id, lease.runId);
    if (state?.leaseStatus !== "stopped" || state.runStatus !== "stopped") {
      if (
        (await repairSupersededTerminal(db, lease.runId, lease.id)) ===
        "cleanup_pending"
      ) {
        return terminalCleanupPending(c, lease.id);
      }
      return c.json(
        {
          error: "lease_terminal",
          message: `Lease already ${state?.leaseStatus ?? "advanced"}; clean stop evidence was superseded.`,
        },
        409,
      );
    }

    // Close metering/revoke proxy after terminal evidence is durable. Exact
    // stopped replays repeat this repair above if the first response was lost.
    const cleanupComplete = await repairTerminalResourceCleanup(db, {
      leaseId: lease.id,
      runId: lease.runId,
      endedAt:
        state.leaseStoppedAt ?? state.leaseLastStatusAt ?? lease.updatedAt,
    });
    if (!cleanupComplete) return terminalCleanupPending(c, lease.id);
    await scheduleAlwaysOnRestartForRun(db, {
      runId: lease.runId,
      failureCode: body.reason,
      countFailure: false,
      now: new Date(nowIso),
    });

    // Same contract as a failure: a stopped lease ends a pending portable
    // verification attempt instead of leaving it pending forever.
    try {
      await reconcilePortableImportForLease(c.env.DB, lease.id);
    } catch (error) {
      console.warn(
        `[portable-attempt] reconcile after lease stop failed lease_id=${lease.id}:`,
        error instanceof Error ? error.message : String(error),
      );
    }

    return c.json({
      ok: true,
      lease_id: lease.id,
      status: "stopped",
      reason: body.reason,
    });
  },
);
