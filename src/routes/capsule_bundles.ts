import { splitRuntimeReadyEvidence } from "../services/capsule_bundle";
import { privatePortableAdmissionForBundle } from "../services/compute_runs/private_portable_admission";
import { resolveLiveRunnerSurfaceScope } from "../services/runner_surface_assertion";
import { nativeDisplayReceiptMatchesReady } from "../services/oci_execution_principal";
import type { AcceptedSessionSurface } from "../services/session_surface";
import { requiredRouteParam } from "../http_route_params";
import { z } from "zod";
import { guestPolicy } from "../services/guest_policy";
import type { Handler } from "hono";
import { zValidator } from "@hono/zod-validator";
import { and, desc, eq, inArray } from "drizzle-orm";
import { Hono, type Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { ulid } from "ulid";
import { APP_PROXY_DEFAULT_BASE_HOST, appProxyBaseHost } from "../core/app_proxy_host";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import {
  capsuleBundles,
  capsuleBundleValidationJobs,
  capsuleStaticWebMaterializations,
  portableApplicationImports,
  runnerLeases,
  runs,
} from "../db/schema";
import { setPrivateNoStore } from "../http_cache";
import { requireAuth } from "../middleware/auth";
import { requireTrustedOriginForRunMutations } from "../middleware/same_origin";
import {
  runtimeImageInsertStatement,
  runtimeImageRowsFromReceipt,
} from "../services/runtime_image_index";
import {
  CAPSULE_BUNDLE_CLAIM_TTL_MS,
  CAPSULE_BUNDLE_UPLOAD_TTL_MS,
  capsuleBundleValidationAckSchema,
  capsuleBundleValidationClaimSchema,
  capsuleUploadPreparationPaused,
  MAX_WORKER_CAPSULE_UPLOAD_BYTES,
  mintCapsuleBundleId,
  mintCapsuleValidationJobId,
  mintValidationClaimId,
  evaluatePortableVerificationAck,
  portableVerificationAckSchema,
  projectRuntimeVerificationEvidence,
  portableApplicationImportSchema,
  portableImportReconcileSchema,
  portablePlacementSchema,
  portableBundleVerificationReportSchema,
  type PortablePlacement,
  prepareCapsuleBundleSchema,
  sha256Ref,
  type CapsuleBundleVerificationReport,
  type PortableBundleVerificationReport,
} from "../services/capsule_bundle";
import {
  createComputeInstance,
  deleteComputeInstance,
} from "../services/compute_instances/instances";
import {
  checkImportedDataContractClaims,
  planImportedDataContract,
  planPortProvisionStatements,
  stageStaticImportDataContract,
  type ImportedDataContract,
} from "../services/data_resources/portable_import";
import type { SchemaDataContractStatement } from "../services/data_resources/schema_contract";
import { stateArtifactR2Key } from "../services/dynamic_state/artifact_store";
import {
  DEFAULT_EXPORT_NAME,
  resolveReadyRoute,
} from "../services/runtime_routes/routes";

import { MIB, readBoundedBody, SizeLimitError } from "../services/instance_limits";
import { surfaceActivationProbeUrl } from "../services/surface_activation";
import {
  evaluatePortableSurface,
  probePortableStartup,
  probePortableSurface,
} from "../services/portable_surface";
import {
  mintRunnerHttpAssertion,
  mintRunnerObservationAssertion,
  RUN_HTTP_ASSERTION_HEADER,
} from "../services/run_control_session";
import { resolveRunnerForwardAssertion } from "../services/runner_ingress_scope";
import { runAnalytics } from "../services/run_rows";
import { launchInstanceRunForWake, launchPortableRoute as launchPortableApplicationRoute } from "../services/portable_application_launch";
import { portableRouteRuntimeGate } from "../services/runtime_policy";
import {
  PORTABLE_ATTEMPT_DEADLINE_MS,
  failPortableAttemptFromAgent,
  reconcilePortableImportAttempt,
  sweepPortableImportAttempts,
} from "../services/portable_attempt_lifecycle";
import { PORTABLE_PROVISION_WINDOW_MS } from "../services/portable_provisioning";
import {
  openPortableBindingConfig,
  sealPortableBindingConfig,
} from "../services/capsule_binding_grant";
import {
  OIDC_ISSUER_PROTOCOL,
  readRunFixedTcpEndpoints,
  TCP_EGRESS_PROTOCOL,
} from "../services/network_authorization";
import {
  loadInstanceManifest,
  prepareInstanceAsset,
  resolveInstanceFile,
} from "../services/compute_instances/delivery";
import {
  artifactDescriptor,
  writeStoredArtifact,
} from "../services/static_web/artifact_contract";
import {
  blobR2Key,
  canonicalJson,
  manifestR2Key,
  parseStaticWebManifest,
} from "../services/static_web/contract";
import { bearerToken } from "../services/runner_tokens";
import { presignS3Url } from "../services/s3_presign";
import { runInBackground } from "../core/background";
import { platformPorts } from "../core/platform_ports";
import {
  PORTABLE_SNAPSHOT_BLOB_SCHEMA,
  portableSnapshotBlobR2Key,
  restorePortableInstanceSnapshot,
} from "../services/portable_instance_snapshot";
import { deletePortableExportCapture } from "../services/portable_instance_export";
import {
  portableOperationEvidenceInputSchema,
  runnerAgentVersion,
  savePortableVerificationEvidence,
} from "../services/portable_verification/portable-verification-evidence";
import { verifyPortableIngressProtection } from "../services/portable_verification/portable-ingress-protection";

export const capsuleBundlesRoutes = new Hono<AppEnv>();
export const ownedBundleRoutes = new Hono<AppEnv>();
export const bundleValidatorRoutes = new Hono<AppEnv>();

capsuleBundlesRoutes.use("*", async (c, next) => {
  setPrivateNoStore(c);
  await next();
});

export type CapsuleBundleRow = typeof capsuleBundles.$inferSelect;
type BundleRow = CapsuleBundleRow;

export function authenticatedUserId(c: Context<AppEnv>): string {
  const id = c.get("publicGuestExecution")
    ? `public-guest:${c.get("publicGuestExecution")!.guestId}`
    : c.get("user")?.id;
  if (!id) throw new Error("Capsule Bundle authentication invariant failed.");
  return id;
}

function validatorAuthorized(c: Context<AppEnv>): boolean {
  const provided = bearerToken(c.req.header("authorization"));
  if (!provided) return false;
  return [
    c.env.CAPSULE_VALIDATOR_AGENT_TOKEN,
    c.env.CAPSULE_VALIDATOR_AGENT_TOKEN_NEXT,
  ].some((configured) => Boolean(configured && provided === configured));
}

export function requireValidator(c: Context<AppEnv>): Response | null {
  if (
    !c.env.CAPSULE_VALIDATOR_AGENT_TOKEN &&
    !c.env.CAPSULE_VALIDATOR_AGENT_TOKEN_NEXT
  ) {
    return c.json({ error: "not_found" }, 404);
  }
  if (!validatorAuthorized(c)) {
    return c.json({ error: "forbidden" }, 403);
  }
  return null;
}

async function ownedBundle(
  c: Context<AppEnv>,
  bundleId = requiredRouteParam(c.req.param("bundleId")),
): Promise<BundleRow | null> {
  const [row] = await createDb(c.env.DB)
    .select()
    .from(capsuleBundles)
    .where(
      and(
        eq(capsuleBundles.id, bundleId),
        eq(capsuleBundles.ownerUserId, authenticatedUserId(c)),
      ),
    )
    .limit(1);
  return row ?? null;
}

async function importablePortableBundle(
  c: Context<AppEnv>,
  derivationRef: string,
): Promise<BundleRow | null> {
  const owned = await ownedBundle(c);
  if (owned || c.env.APP_ENV === "selfhost") return owned;
  return platformPorts().listing.importablePublishedBundle(
    createDb(c.env.DB),
    {
      bundleId: requiredRouteParam(c.req.param("bundleId")),
      derivationRef,
    },
  );
}

export function directUploadConfigured(c: Context<AppEnv>): boolean {
  return Boolean(
    c.env.R2_ACCOUNT_ID &&
    c.env.R2_BUCKET_NAME &&
    c.env.R2_ACCESS_KEY_ID &&
    c.env.R2_SECRET_ACCESS_KEY,
  );
}

function requestIdempotencyKey(c: Context<AppEnv>): string | null | Response {
  const value = c.req.header("idempotency-key")?.trim();
  if (!value) return null;
  if (
    value.length < 16 ||
    value.length > 256 ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    return c.json({ error: "invalid_idempotency_key" }, 400);
  }
  return value;
}

async function preparedBundleResponse(
  c: Context<AppEnv>,
  bundle: BundleRow,
  deduped: boolean,
  allowDirectUpload: boolean,
) {
  const uploadHeaders = { "content-type": "application/vnd.ato.capsule" };
  let uploadUrl: string | null = null;
  let direct = false;
  if (bundle.validationStatus === "uploading") {
    const fallback = new URL(c.req.url);
    fallback.pathname = `/v1/capsule-bundles/${bundle.id}/content`;
    fallback.search = "";
    direct = allowDirectUpload && directUploadConfigured(c);
    uploadUrl = direct
      ? await presignS3Url({
          method: "PUT",
          endpoint: `https://${c.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
          bucket: c.env.R2_BUCKET_NAME!,
          key: bundle.storageKey,
          region: "auto",
          expiresInSeconds: Math.max(
            1,
            Math.floor(
              (Date.parse(bundle.uploadExpiresAt) - Date.now()) / 1000,
            ),
          ),
          accessKeyId: c.env.R2_ACCESS_KEY_ID!,
          secretAccessKey: c.env.R2_SECRET_ACCESS_KEY!,
          requiredHeaders: uploadHeaders,
          now: new Date(),
        })
      : fallback.toString();
  }
  return c.json(
    {
      bundle_id: bundle.id,
      upload_url: uploadUrl,
      upload_direct: direct,
      upload_required: bundle.validationStatus === "uploading",
      upload_headers: uploadHeaders,
      validation_status: bundle.validationStatus,
      expires_at: bundle.uploadExpiresAt,
      deduped,
    },
    deduped ? 200 : 201,
  );
}

async function refreshExpiredUpload(
  c: Context<AppEnv>,
  bundle: BundleRow,
): Promise<BundleRow> {
  if (
    bundle.validationStatus !== "uploading" ||
    Date.parse(bundle.uploadExpiresAt) > Date.now()
  ) {
    return bundle;
  }
  const uploadExpiresAt = new Date(
    Date.now() + CAPSULE_BUNDLE_UPLOAD_TTL_MS,
  ).toISOString();
  await createDb(c.env.DB)
    .update(capsuleBundles)
    .set({ uploadExpiresAt, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(capsuleBundles.id, bundle.id),
        eq(capsuleBundles.validationStatus, "uploading"),
      ),
    );
  return { ...bundle, uploadExpiresAt };
}

function publicBundle(row: BundleRow) {
  let staticDerivationRef: string | null = null;
  let portableRequiredBindings:
    | PortableBundleVerificationReport["required_bindings"]
    | null = null;
  let portableRoutes: Array<{
    derivation_ref: string;
    realization: PortableBundleVerificationReport["routes"][number]["realization"];
    runtimes: Record<string, string>;
    requires_gpu: boolean;
  }> = [];
  if (row.validatorReportJson) {
    try {
      const parsed = portableBundleVerificationReportSchema.safeParse(
        JSON.parse(row.validatorReportJson),
      );
      if (parsed.success) {
        staticDerivationRef = parsed.data.static_derivation_ref ?? null;
        portableRequiredBindings = parsed.data.required_bindings.filter(
          (binding) => binding.required,
        );
        portableRoutes = parsed.data.routes.map((route) => ({
          derivation_ref: route.derivation_ref,
          realization: route.realization,
          runtimes: route.runtimes,
          requires_gpu: Boolean(route.host?.accelerators?.length),
        }));
      }
    } catch {
      // A malformed report is surfaced by the import endpoint. Bundle status
      // reads remain available for diagnostics without trusting its contents.
    }
  }
  return {
    bundle_id: row.id,
    transport_digest: row.transportDigest,
    size_bytes: row.sizeBytes,
    validation_status: row.validationStatus,
    root_computation_ref: row.rootComputationRef,
    profile: row.profile,
    root_contract_ref: row.rootContractRef,
    application_ref: row.applicationRef,
    derivation_refs: row.derivationRefsJson
      ? (JSON.parse(row.derivationRefsJson) as unknown)
      : null,
    static_derivation_ref: staticDerivationRef,
    portable_routes: portableRoutes,
    format_version: row.formatVersion,
    materializations: row.materializationsJson
      ? (JSON.parse(row.materializationsJson) as unknown)
      : null,
    exported_ports: row.exportedPortsJson
      ? (JSON.parse(row.exportedPortsJson) as unknown)
      : null,
    required_bindings:
      portableRequiredBindings ??
      (row.requiredBindingsJson
        ? (JSON.parse(row.requiredBindingsJson) as unknown)
        : null),
    workspace_file_count: row.workspaceFileCount,
    object_count: row.objectCount,
    decoded_size: row.decodedSize,
    rejection_code: row.rejectionCode,
    created_at: row.createdAt,
    validated_at: row.validatedAt,
  };
}

// D1 executes a batch transactionally. Move the live claim to a fresh,
// transaction-local token at admission, then restore it on completion. This
// prevents a lease expiring between statements from partially committing a
// result while still checking expiry against the database clock at admission.
function acquireValidationBatchClaim(
  db: D1Database,
  jobId: string,
  claimId: string,
  batchClaimId: string,
): D1PreparedStatement {
  return db
    .prepare(
      `UPDATE capsule_bundle_validation_jobs SET claim_id = ?3
       WHERE id = ?1 AND status = 'claimed' AND claim_id = ?2
         AND claim_expires_at > strftime('%Y-%m-%dT%H:%M:%fZ', 'now')`,
    )
    .bind(jobId, claimId, batchClaimId);
}

async function markRejected(
  env: AppEnv["Bindings"],
  bundleId: string,
  jobId: string,
  rejectionCode: string,
  claimId: string,
): Promise<boolean> {
  const now = new Date().toISOString();
  const batchClaimId = crypto.randomUUID();
  const portableExport = await env.DB.prepare(
    `SELECT id, capture_manifest_json
       FROM portable_application_export_jobs
      WHERE output_bundle_id = ?1 AND status = 'validating'`,
  )
    .bind(bundleId)
    .first<{ id: string; capture_manifest_json: string | null }>();
  const results = await env.DB.batch([
    acquireValidationBatchClaim(env.DB, jobId, claimId, batchClaimId),
    env.DB.prepare(
      `UPDATE capsule_bundles
       SET validation_status = 'rejected', rejection_code = ?2,
           validated_at = ?3, updated_at = ?3
       WHERE id = ?1 AND validation_status = 'validating'
         AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
           WHERE id = ?4 AND status = 'claimed' AND claim_id = ?5)`,
    ).bind(bundleId, rejectionCode, now, jobId, batchClaimId),
    env.DB.prepare(
      `UPDATE capsule_hosted_capture_attempts
       SET status = 'rejected', updated_at = ?2
       WHERE captured_bundle_id = ?1 AND status = 'validating'
         AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
           WHERE id = ?3 AND status = 'claimed' AND claim_id = ?4)`,
    ).bind(bundleId, now, jobId, batchClaimId),
    env.DB.prepare(
      `UPDATE capsule_compose_jobs
          SET status = 'failed', error_code = ?2, updated_at = ?3
        WHERE output_bundle_id = ?1 AND status = 'validating'
          AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
            WHERE id = ?4 AND status = 'claimed' AND claim_id = ?5)`,
    ).bind(bundleId, rejectionCode, now, jobId, batchClaimId),
    env.DB.prepare(
      `UPDATE portable_application_export_jobs
          SET status = 'failed', failure_code = ?2,
              completed_at = ?3, updated_at = ?3
        WHERE output_bundle_id = ?1 AND status = 'validating'
          AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
            WHERE id = ?4 AND status = 'claimed' AND claim_id = ?5)`,
    ).bind(bundleId, rejectionCode, now, jobId, batchClaimId),
    env.DB.prepare(
      `UPDATE capsule_bundle_validation_jobs
       SET status = 'failed', completed_at = ?2, updated_at = ?2, claim_id = ?4
       WHERE id = ?1 AND status = 'claimed' AND claim_id = ?3`,
    ).bind(jobId, now, batchClaimId, claimId),
  ]);
  if (results[results.length - 1]?.meta.changes !== 1) return false;
  if (portableExport) {
    await deletePortableExportCapture(
      env,
      portableExport.id,
      portableExport.capture_manifest_json,
    ).catch(() => undefined);
  }
  return true;
}

async function verifyTransportIntegrity(
  c: Context<AppEnv>,
  bundle: BundleRow,
  bytes: ArrayBuffer,
): Promise<Response | null> {
  if (bytes.byteLength !== bundle.sizeBytes) {
    await createDb(c.env.DB)
      .update(capsuleBundles)
      .set({
        validationStatus: "rejected",
        rejectionCode: "hash_mismatch",
        validatedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      })
      .where(eq(capsuleBundles.id, bundle.id));
    return c.json({ error: "bundle_integrity_mismatch" }, 409);
  }
  const digest = await sha256Ref(bytes);
  if (digest !== bundle.transportDigest) {
    await createDb(c.env.DB)
      .update(capsuleBundles)
      .set({
        validationStatus: "rejected",
        rejectionCode: "hash_mismatch",
        validatedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      })
      .where(eq(capsuleBundles.id, bundle.id));
    return c.json({ error: "bundle_integrity_mismatch" }, 409);
  }

  return null;
}

export async function queueValidation(
  env: Pick<AppEnv["Bindings"], "DB">,
  bundle: BundleRow,
  additionalStatements: D1PreparedStatement[] = [],
): Promise<void> {
  const now = new Date().toISOString();
  await env.DB.batch([
    env.DB.prepare(
      `UPDATE capsule_bundles
       SET validation_status = 'validating', updated_at = ?2
       WHERE id = ?1 AND validation_status = 'uploading'`,
    ).bind(bundle.id, now),
    env.DB.prepare(
      `INSERT INTO capsule_bundle_validation_jobs
       (id, bundle_id, status, created_at, updated_at)
      VALUES (?1, ?2, 'queued', ?3, ?3)`,
    ).bind(mintCapsuleValidationJobId(), bundle.id, now),
    ...additionalStatements,
  ]);
}

/**
 * Create the upload slot for one owner's content address: the `capsule_bundles`
 * row and values `POST /prepare` leaves behind. The HTTP route and the host CLI
 * both call this, so a `.capsule` stored by either entrance is the same row.
 */
export async function createCapsuleBundleUpload(
  env: Pick<AppEnv["Bindings"], "DB">,
  input: {
    ownerUserId: string;
    transportDigest: string;
    sizeBytes: number;
    formatVersion: 3 | 4 | null;
    profile: "ato.portable-application/1" | "ato.portable-application/2" | null;
    idempotencyKey?: string | null;
    claimedParentPostId?: string | null;
    claimedParentRoot?: string | null;
  },
): Promise<BundleRow> {
  const id = mintCapsuleBundleId();
  const storageKey = `capsule-bundles/quarantine/${id}.capsule`;
  const uploadExpiresAt = new Date(
    Date.now() + CAPSULE_BUNDLE_UPLOAD_TTL_MS,
  ).toISOString();
  await createDb(env.DB)
    .insert(capsuleBundles)
    .values({
      id,
      ownerUserId: input.ownerUserId,
      transportDigest: input.transportDigest,
      sizeBytes: input.sizeBytes,
      storageKey,
      validationStatus: "uploading",
      formatVersion: input.formatVersion,
      profile: input.profile,
      claimedParentPostId: input.claimedParentPostId ?? null,
      claimedParentRoot: input.claimedParentRoot ?? null,
      idempotencyKey: input.idempotencyKey ?? null,
      uploadExpiresAt,
    });
  const [created] = await createDb(env.DB)
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, id))
    .limit(1);
  return created;
}

/**
 * Quarantine one bundle's bytes and queue it for the canonical validator: the
 * storage write and validation hand-off `PUT /:bundleId/content` performs.
 */
export async function storeCapsuleBundleContent(
  env: Pick<AppEnv["Bindings"], "DB" | "ARTIFACT_BUCKET">,
  bundle: BundleRow,
  bytes: ArrayBuffer,
): Promise<void> {
  await env.ARTIFACT_BUCKET.put(bundle.storageKey, bytes, {
    httpMetadata: { contentType: "application/vnd.ato.capsule" },
    customMetadata: {
      bundle_id: bundle.id,
      transport_digest: bundle.transportDigest,
    },
  });
  await queueValidation(env, bundle);
}

ownedBundleRoutes.post(
  "/prepare",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:write"),
  zValidator("json", prepareCapsuleBundleSchema),
  async (c) => {
    if (capsuleUploadPreparationPaused(c.env.CAPSULE_UPLOAD_PREPARATION_PAUSED)) {
      return c.json({ error: "capsule_upload_preparation_paused" }, 503);
    }
    const body = c.req.valid("json");
    if (
      body.size_bytes > MAX_WORKER_CAPSULE_UPLOAD_BYTES &&
      (body.allow_direct_upload === false || !directUploadConfigured(c))
    ) {
      return c.json({ error: "direct_upload_required" }, 413);
    }
    const idempotencyKey = requestIdempotencyKey(c);
    if (idempotencyKey instanceof Response) return idempotencyKey;
    let claimedParentPostId: string | null = null;
    let claimedParentRoot: string | null = null;
    if (body.parent_share_id) {
      const parentShare =
        await platformPorts().capsuleShares.continuationShareByShareId(
          createDb(c.env.DB),
          {
            shareId: body.parent_share_id,
            viewerUserId: authenticatedUserId(c),
            now: new Date().toISOString(),
          },
        );
      if (!parentShare) {
        return c.json({ error: "parent_post_not_found" }, 404);
      }
      claimedParentPostId = parentShare.postId;
      claimedParentRoot = parentShare.rootComputationRef;
    }

    if (idempotencyKey) {
      const [existing] = await createDb(c.env.DB)
        .select()
        .from(capsuleBundles)
        .where(
          and(
            eq(capsuleBundles.ownerUserId, authenticatedUserId(c)),
            eq(capsuleBundles.idempotencyKey, idempotencyKey),
          ),
        )
        .limit(1);
      if (existing) {
        if (
          existing.transportDigest !== body.transport_digest ||
          existing.sizeBytes !== body.size_bytes ||
          existing.formatVersion !== (body.format_version ?? null) ||
          existing.profile !== (body.profile ?? null) ||
          existing.claimedParentPostId !== claimedParentPostId ||
          existing.claimedParentRoot !== claimedParentRoot
        ) {
          return c.json({ error: "idempotency_conflict" }, 409);
        }
        setPrivateNoStore(c);
        return preparedBundleResponse(
          c,
          await refreshExpiredUpload(c, existing),
          true,
          body.allow_direct_upload !== false,
        );
      }
    }

    let created: BundleRow;
    try {
      created = await createCapsuleBundleUpload(c.env, {
        ownerUserId: authenticatedUserId(c),
        transportDigest: body.transport_digest,
        sizeBytes: body.size_bytes,
        formatVersion: body.format_version ?? null,
        profile: body.profile ?? null,
        idempotencyKey,
        claimedParentPostId,
        claimedParentRoot,
      });
    } catch (error) {
      if (!idempotencyKey || !/unique/i.test(String(error))) throw error;
      const [winner] = await createDb(c.env.DB)
        .select()
        .from(capsuleBundles)
        .where(
          and(
            eq(capsuleBundles.ownerUserId, authenticatedUserId(c)),
            eq(capsuleBundles.idempotencyKey, idempotencyKey),
          ),
        )
        .limit(1);
      if (
        !winner ||
        winner.transportDigest !== body.transport_digest ||
        winner.sizeBytes !== body.size_bytes ||
        winner.formatVersion !== (body.format_version ?? null) ||
        winner.profile !== (body.profile ?? null) ||
        winner.claimedParentPostId !== claimedParentPostId ||
        winner.claimedParentRoot !== claimedParentRoot
      ) {
        return c.json({ error: "idempotency_conflict" }, 409);
      }
      return preparedBundleResponse(
        c,
        await refreshExpiredUpload(c, winner),
        true,
        body.allow_direct_upload !== false,
      );
    }
    setPrivateNoStore(c);
    return preparedBundleResponse(
      c,
      created,
      false,
      body.allow_direct_upload !== false,
    );
  },
);

ownedBundleRoutes.put(
  "/:bundleId/content",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:write"),
  async (c) => {
    const bundle = await ownedBundle(c);
    if (!bundle) return c.json({ error: "not_found" }, 404);
    if (bundle.validationStatus !== "uploading") {
      return c.json({ error: "upload_state_conflict" }, 409);
    }
    if (Date.parse(bundle.uploadExpiresAt) <= Date.now()) {
      return c.json({ error: "upload_expired" }, 410);
    }
    const bytes = await c.req.arrayBuffer();
    if (
      bytes.byteLength === 0 ||
      bytes.byteLength > MAX_WORKER_CAPSULE_UPLOAD_BYTES
    ) {
      return c.json({ error: "bundle_size_invalid" }, 413);
    }
    const integrityFailure = await verifyTransportIntegrity(c, bundle, bytes);
    if (integrityFailure) return integrityFailure;
    await storeCapsuleBundleContent(c.env, bundle, bytes);
    setPrivateNoStore(c);
    return c.json({
      bundle_id: bundle.id,
      validation_status: "validating",
    });
  },
);

ownedBundleRoutes.post(
  "/:bundleId/complete",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:write"),
  async (c) => {
    const bundle = await ownedBundle(c);
    if (!bundle) return c.json({ error: "not_found" }, 404);
    if (bundle.validationStatus === "validating") {
      return c.json({ bundle_id: bundle.id, validation_status: "validating" });
    }
    if (bundle.validationStatus !== "uploading") {
      return c.json({ error: "upload_state_conflict" }, 409);
    }
    if (Date.parse(bundle.uploadExpiresAt) <= Date.now()) {
      return c.json({ error: "upload_expired" }, 410);
    }
    const object = await c.env.ARTIFACT_BUCKET.get(bundle.storageKey);
    if (!object) return c.json({ error: "uploaded_bundle_missing" }, 409);
    if (object.size !== bundle.sizeBytes) {
      await createDb(c.env.DB)
        .update(capsuleBundles)
        .set({
          validationStatus: "rejected",
          rejectionCode: "hash_mismatch",
          validatedAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
        })
        .where(eq(capsuleBundles.id, bundle.id));
      return c.json({ error: "bundle_integrity_mismatch" }, 409);
    }
    // R2 direct upload keeps large bytes out of the Worker heap. The Rust
    // validator hashes the entire quarantined file before it can become ready.
    if (object.size <= MAX_WORKER_CAPSULE_UPLOAD_BYTES) {
      const integrityFailure = await verifyTransportIntegrity(
        c,
        bundle,
        await object.arrayBuffer(),
      );
      if (integrityFailure) return integrityFailure;
    }
    await queueValidation(c.env, bundle);
    setPrivateNoStore(c);
    return c.json({
      bundle_id: bundle.id,
      validation_status: "validating",
    });
  },
);

ownedBundleRoutes.get("/:bundleId", requireAuth("apps:read"), async (c) => {
  const bundle = await ownedBundle(c);
  if (!bundle) return c.json({ error: "not_found" }, 404);
  setPrivateNoStore(c);
  return c.json({ bundle: publicBundle(bundle) });
});

type PortableImportRow = typeof portableApplicationImports.$inferSelect;

async function portableSurfaceStatus(
  c: Context<AppEnv>,
  row: PortableImportRow,
) {
  if (!row.runId && !row.leaseId) {
    return evaluatePortableSurface({
      runId: null,
      leaseId: null,
      route: null,
      surfacePath: null,
    });
  }
  if (row.verificationStatus !== "verified") {
    return {
      status: "starting" as const,
      run_id: row.runId,
      lease_id: row.leaseId,
    };
  }
  const db = createDb(c.env.DB);
  const route = await resolveReadyRoute(db, row.instanceId);
  if (!route) {
    return evaluatePortableSurface({
      runId: row.runId,
      leaseId: row.leaseId,
      route: null,
      surfacePath: null,
    });
  }
  const [bundle] = await db
    .select({ validatorReportJson: capsuleBundles.validatorReportJson })
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, row.bundleId))
    .limit(1);
  let report: ReturnType<
    typeof portableBundleVerificationReportSchema.safeParse
  > | null = null;
  try {
    if (bundle?.validatorReportJson) {
      report = portableBundleVerificationReportSchema.safeParse(
        JSON.parse(bundle.validatorReportJson),
      );
    }
  } catch {
    // Corrupt validator evidence is a surface failure, not a 500 while polling.
  }
  const selectedRoute = report?.success
    ? report.data.routes.find(
        (candidate) => candidate.derivation_ref === row.selectedDerivationRef,
      )
    : undefined;
  const surface = {
    runId: row.runId,
    leaseId: row.leaseId,
    route,
    surfacePath: report?.success ? report.data.surface.path : null,
    // The selected D's startup is separate from the user URL in K.
    startup: selectedRoute?.startup ?? null,
  };
  // A route the platform itself operates is probed through the platform; a
  // self-hosted installation never has one and keeps the ordinary path.
  const platformProbe = await platformPorts().platformPlacement.surfaceProbe({
    env: c.env,
    row,
    route,
    realization: selectedRoute?.realization,
  });
  if (platformProbe) {
    if ("rejectedReason" in platformProbe) {
      return {
        status: "failed" as const,
        run_id: row.runId,
        lease_id: row.leaseId,
        reason: platformProbe.rejectedReason,
      };
    }
    const fetchPrivate = platformProbe.fetch;
    return evaluatePortableSurface(
      { ...surface, route: { ...route, localEndpoint: "https://portable.invalid/" } },
      (url, path) => probePortableSurface(url, path, fetchPrivate),
      (url, startup) => probePortableStartup(url, startup, fetchPrivate),
    );
  }
  if (selectedRoute?.realization === "native_oci_container") {
    const identity = { run_id: row.runId, lease_id: row.leaseId };
    if (route.runId !== row.runId || route.leaseId !== row.leaseId)
      return {
        status: "failed" as const,
        ...identity,
        reason: "surface_route_mismatch",
      };
    const scope = await resolveLiveRunnerSurfaceScope(
      db,
      route,
      Math.floor(Date.now() / 1000),
    );
    // A Native Surface has no HTML healthcheck. Ready remains transport evidence;
    // its existing same-attempt accepted Rust receipt gates interactive access.
    return {
      status: scope ? ("ready" as const) : ("starting" as const),
      ...identity,
    };
  }
  const assertion =
    route.runnerId && route.leaseId
      ? await mintRunnerHttpAssertion(c.env, {
          runId: route.runId,
          leaseId: route.leaseId,
          runnerId: route.runnerId,
        })
      : null;

  // A publicly ingressed Runner must be probed with the assertion its ingress
  // gate verifies, or not probed at all. Reporting the Surface as failed is the
  // fail-closed verdict: no unsigned request leaves the control plane.
  const forwarding = await resolveRunnerForwardAssertion(db, {
    runnerId: route.runnerId,
    assertion,
  });
  if (!forwarding.ok) {
    return {
      status: "failed" as const,
      run_id: row.runId,
      lease_id: row.leaseId,
      reason: "surface_assertion_unavailable",
    };
  }
  const assertionHeaders = forwarding.assertion
    ? { [RUN_HTTP_ASSERTION_HEADER]: forwarding.assertion }
    : undefined;

  return evaluatePortableSurface(
    surface,
    (url, path) =>
      probePortableSurface(url, path, undefined, assertionHeaders),
    (url, startup) =>
      probePortableStartup(url, startup, undefined, assertionHeaders),

  );
}

// A pending attempt that can no longer reach a verdict is terminalized by
// the shared lifecycle service; re-read the row so the response reflects it.
async function reconciledPortableImport(
  c: Context<AppEnv>,
  row: PortableImportRow,
): Promise<PortableImportRow> {
  await reconcilePortableImportAttempt(c.env.DB, row.id);
  return (await ownedPortableImportById(c, row.id)) ?? row;
}

export async function portableImportResponse(
  c: Context<AppEnv>,
  pendingRow: PortableImportRow,
  /** A retryable setup state this request just observed. The machine this
   *  import waits for is persisted on its own row (`runner_provisions`), so the
   *  answer is derived from that attempt instead of being copied here. */
  pendingSetupCode?: string,
  advanceSandbox = true,
): Promise<Response> {
  let row = await reconciledPortableImport(c, pendingRow);
  const instanceRow = await c.env.DB.prepare(
    `SELECT i.id AS instance_id, i.compute_id, i.current_schema_id AS schema_id,
            i.host_slug, i.status, i.created_at, i.updated_at,
            i.discover_app_id, i.listing_title, i.listing_icon_url,
            c.display_name, c.origin_kind, c.origin_key
       FROM compute_instances i JOIN computes c ON c.id = i.compute_id
      WHERE i.id = ?1 AND i.owner_user_id = ?2 AND i.status <> 'deleted'`,
  )
    .bind(row.instanceId, authenticatedUserId(c))
    .first<{
      instance_id: string;
      compute_id: string;
      schema_id: string;
      host_slug: string;
      status: string;
      created_at: string;
      updated_at: string;
      discover_app_id: string | null;
      listing_title: string | null;
      listing_icon_url: string | null;
      display_name: string;
      origin_kind: string;
      origin_key: string | null;
    }>();
  const trialView = await platformPorts().anonymousTrial.importView(
    createDb(c.env.DB),
    row,
  );
  const instance = instanceRow
    ? {
        ...instanceRow,
        display_name: instanceRow.listing_title ?? instanceRow.display_name,
        default_display_name: instanceRow.display_name,
        icon_color: null,
        icon_glyph: null,
        icon_image_path: null,
        listing_icon_url: instanceRow.listing_icon_url,
        role: c.get("publicGuestExecution")
          ? ("editor" as const)
          : ("owner" as const),
        ...(c.get("publicGuestExecution")
          ? {
              public_guest_try: {
                bundle_id: row.bundleId,
                derivation_ref: row.selectedDerivationRef,
              },
            }
          : {}),
        discover_app_id: instanceRow.discover_app_id,
        app_url: `https://${instanceRow.host_slug}.${appProxyBaseHost(c.env) ?? APP_PROXY_DEFAULT_BASE_HOST}${trialView?.path ?? "/"}`,
      }
    : null;
  if (!instance) return c.json({ error: "import_instance_missing" }, 409);
  const attempt = await platformPorts().anonymousTrial.advanceImport({
    env: c.env,
    db: createDb(c.env.DB),
    instanceId: row.instanceId,
    row,
    view: trialView,
    advance: advanceSandbox,
    appOrigin: new URL(instance.app_url).origin,
  });
  let surface = await portableSurfaceStatus(c, row);
  // The user-facing clock starts on the server when the app is actually
  // usable. A slow allocation therefore does not consume the Try, while the
  // one-time marker prevents reloads or retries from extending it.
  const clock = await platformPorts().anonymousTrial.startClock({
    c,
    env: c.env,
    db: createDb(c.env.DB),
    instanceId: row.instanceId,
    row,
    view: trialView,
    attempt,
    advance: advanceSandbox,
    surfaceStatus: surface.status,
  });
  row = clock.row as PortableImportRow;
  if (clock.surfaceStatus === "starting")
    surface = { ...surface, status: "starting" };
  let publicAccessAvailable = false;
  const access = await platformPorts().anonymousTrial.publicAccess({
    c,
    env: c.env,
    db: createDb(c.env.DB),
    instanceId: row.instanceId,
    row,
    view: trialView,
    attempt,
    surfaceStatus: surface.status,
  });
  if (access) {
    instance.app_url = access;
    publicAccessAvailable = true;
  }
  const trialFields = await platformPorts().anonymousTrial.importFields(row);
  return c.json({
    import: {
      import_id: row.id,
      ...(c.get("publicGuestExecution")
        ? { public_access_available: publicAccessAvailable }
        : {}),
      bundle_id: row.bundleId,
      bundle_sha256: row.bundleSha256,
      root_contract_ref: row.rootContractRef,
      application_ref: row.applicationRef,
      selected_derivation_ref: row.selectedDerivationRef,
      placement: parsePortablePlacement(row.placementJson),
      run_id: row.runId,
      lease_id: row.leaseId,
      workspace_materialization_ref: row.workspaceMaterializationRef,
      instance_snapshot_ref: row.instanceSnapshotRef,
      snapshot_bindings: row.snapshotBindingsJson
        ? (JSON.parse(row.snapshotBindingsJson) as unknown)
        : null,
      snapshot_restored_at: row.snapshotRestoredAt,
      session_kind: row.sessionKind,
      expires_at: row.expiresAt,
      ...trialFields,
      stopped_at: row.stoppedAt,
      setup_required: pendingSetupCode
        ? { code: pendingSetupCode }
        : row.launchBlockedPolicyReason
          ? { code: row.launchBlockedPolicyReason }
          : row.launchBlockedReason
            ? { code: row.launchBlockedReason }
            : row.verificationStatus === "pending" && !row.runId && !row.leaseId
              ? { code: "owner_start_required" }
              : null,
      verification_status: row.verificationStatus,
      verification_receipt: row.verificationReceiptJson
        ? (JSON.parse(row.verificationReceiptJson) as unknown)
        : null,
      verification_failure_kind: row.verificationFailureKind,
      attempt_deadline_at: row.attemptDeadlineAt,
      last_verified_at: row.lastVerifiedAt,
      last_verified_receipt: row.lastVerifiedReceiptJson
        ? (JSON.parse(row.lastVerifiedReceiptJson) as unknown)
        : null,
      surface,
      instance,
    },
  });
}

export async function ownedPortableImport(
  c: Context<AppEnv>,
  derivationRef?: string,
): Promise<PortableImportRow | null> {
  const [row] = await createDb(c.env.DB)
    .select()
    .from(portableApplicationImports)
    .where(
      and(
        eq(
          portableApplicationImports.bundleId,
          requiredRouteParam(c.req.param("bundleId")),
        ),
        eq(portableApplicationImports.ownerUserId, authenticatedUserId(c)),
        ...(derivationRef
          ? [
              eq(
                portableApplicationImports.selectedDerivationRef,
                derivationRef,
              ),
            ]
          : []),
      ),
    )
    .orderBy(desc(portableApplicationImports.createdAt))
    .limit(1);
  return row ?? null;
}

export async function ownedPortableImportById(
  c: Context<AppEnv>,
  importId: string,
): Promise<PortableImportRow | null> {
  const [row] = await createDb(c.env.DB)
    .select()
    .from(portableApplicationImports)
    .where(
      and(
        eq(portableApplicationImports.id, importId),
        eq(portableApplicationImports.ownerUserId, authenticatedUserId(c)),
        eq(
          portableApplicationImports.bundleId,
          requiredRouteParam(c.req.param("bundleId")),
        ),
      ),
    )
    .limit(1);
  return row ?? null;
}

// Only newly completed, allocation-free failures carry this evidence. Legacy
// failed rows may have lost their Run linkage and cannot imply teardown.
export const UNALLOCATED_IMPORT_PREFIX = "portable_import_unallocated:";

type PortableImportRequestRow = {
  private_formation_job_id: string | null;
  session_request_json: string | null;
  id: string;
  owner_user_id: string;
  idempotency_key: string;
  bundle_id: string;
  selected_derivation_ref: string;
  placement_json: string;
  status: "preparing" | "ready" | "failed";
  import_id: string | null;
  failure_code: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
};

function parsePortablePlacement(value: string): PortablePlacement | null {
  try {
    const parsed = portablePlacementSchema.safeParse(JSON.parse(value));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

function portableImportRequestKey(
  c: Context<AppEnv>,
  derivationRef: string,
): string | Response {
  const provided = requestIdempotencyKey(c);
  if (provided instanceof Response) return provided;
  return (
    provided ??
    `legacy-portable-import:${c.req.param("bundleId")}:${derivationRef}`
  );
}

export async function portableImportRequest(
  c: Context<AppEnv>,
  idempotencyKey: string,
): Promise<PortableImportRequestRow | null> {
  return c.env.DB.prepare(
    `SELECT * FROM portable_application_import_requests
      WHERE owner_user_id = ?1 AND idempotency_key = ?2`,
  )
    .bind(authenticatedUserId(c), idempotencyKey)
    .first<PortableImportRequestRow>();
}

async function reservePortableImportRequest(
  c: Context<AppEnv>,
  input: {
    idempotencyKey: string;
    derivationRef: string;
    placement: PortablePlacement;
    abandon?: boolean;
    sessionRequestJson?: string;
    privateFormationJobId?: string | null;
  },
): Promise<
  | { ok: true; created: boolean; row: PortableImportRequestRow }
  | { ok: false; response: Response }
> {
  const id = `pir_${ulid()}`;
  const now = new Date().toISOString();
  // The trial admission counts are resolved before the statement is built;
  // where no trial exists the predicate admits exactly as before.
  const trialAdmissionPredicate =
    await platformPorts().anonymousTrial.activeRequestPredicate("?9");
  const inserted = await c.env.DB.prepare(
    `INSERT OR IGNORE INTO portable_application_import_requests
       (id, owner_user_id, idempotency_key, bundle_id,
        selected_derivation_ref, placement_json, status, failure_code,
        created_at, updated_at, completed_at, session_request_json, private_formation_job_id)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9, ?10, ?16, ?17
      WHERE ?11 = 0 OR ?7 = 'failed' OR (
        (SELECT count(*) FROM portable_application_import_requests req
         LEFT JOIN portable_application_imports live ON live.id = req.import_id
         WHERE req.owner_user_id GLOB 'public-guest:*' AND ${trialAdmissionPredicate}) < ?12
        AND (SELECT count(*) FROM portable_application_import_requests req
          JOIN guest_principals guest ON req.owner_user_id = 'public-guest:' || guest.id
          WHERE guest.ip_hash = ?13 AND req.status <> 'failed'
            AND julianday(req.created_at) > julianday(?9, '-1 hour')) < ?14
        AND (SELECT count(*) FROM portable_application_import_requests req
          LEFT JOIN portable_application_imports live ON live.id = req.import_id
          WHERE req.owner_user_id = ?2 AND ${trialAdmissionPredicate}) < ?15
      )`,
  )
    .bind(
      id,
      authenticatedUserId(c),
      input.idempotencyKey,
      c.req.param("bundleId"),
      input.derivationRef,
      canonicalJson(input.placement),
      input.abandon ? "failed" : "preparing",
      input.abandon ? `${UNALLOCATED_IMPORT_PREFIX}request_abandoned` : null,
      now,
      input.abandon ? now : null,
      c.get("publicGuestExecution") ? 1 : 0,
      guestPolicy(c.env).globalConcurrency,
      c.get("publicGuestExecution")?.ipHash ?? "",
      guestPolicy(c.env).ipStartsPerHour,
      guestPolicy(c.env).browserConcurrency,
      input.sessionRequestJson ?? null,
      input.privateFormationJobId ?? null,
    )
    .run();
  const row = await portableImportRequest(c, input.idempotencyKey);
  if (!row) {
    const failure = await platformPorts().anonymousTrial.admissionFailure(
      c.env.DB,
      {
        ownerId: authenticatedUserId(c),
        ipHash: c.get("publicGuestExecution")?.ipHash ?? "",
        policy: guestPolicy(c.env),
        now,
      },
    );
    if ("retry_after_seconds" in failure)
      c.header("Retry-After", String(failure.retry_after_seconds));
    return {
      ok: false,
      response: c.json(failure, 429),
    };
  }
  if (
    row.bundle_id !== c.req.param("bundleId") ||
    row.selected_derivation_ref !== input.derivationRef ||
    row.placement_json !== canonicalJson(input.placement) ||
    (input.privateFormationJobId !== undefined && row.private_formation_job_id !== input.privateFormationJobId) ||
    (input.sessionRequestJson !== undefined &&
      row.session_request_json !== null &&
      row.session_request_json !== input.sessionRequestJson)
  ) {
    return {
      ok: false,
      response: c.json({ error: "idempotency_conflict" }, 409),
    };
  }
  return { ok: true, created: inserted.meta.changes === 1, row };
}

async function failPortableImportRequest(
  c: Context<AppEnv>,
  requestId: string,
  failureCode: string,
): Promise<void> {
  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `UPDATE portable_application_import_requests
        SET status = 'failed', failure_code = ?2,
            updated_at = ?3, completed_at = ?3
      WHERE id = ?1 AND status = 'preparing'`,
  )
    .bind(requestId, failureCode.slice(0, 200), now)
    .run();
}

async function portableImportRequestResponse(
  c: Context<AppEnv>,
  row: PortableImportRequestRow,
  bindingValues?: Record<string, string>,
  start = true,
  acceptedSessionSurfaces?: AcceptedSessionSurface[],
  advanceSandbox = true,
): Promise<Response> {
  if (row.status === "preparing") {
    return c.json(
      { import_request: { request_id: row.id, status: row.status } },
      202,
    );
  }
  if (row.status === "failed") {
    const error = row.failure_code?.startsWith(UNALLOCATED_IMPORT_PREFIX)
      ? row.failure_code.slice(UNALLOCATED_IMPORT_PREFIX.length)
      : (row.failure_code ?? "portable_import_failed");
    const resetAt =
      await platformPorts().platformPlacement.startFailureResetAt(error);
    if (resetAt !== undefined)
      return platformPorts().anonymousTrial.startRateLimitResponse({
        c,
        resetAt,
      });
    return c.json(
      {
        error,
        import_request: { request_id: row.id, status: row.status },
      },
      409,
    );
  }
  if (!row.import_id) {
    return c.json({ error: "portable_import_request_invalid" }, 500);
  }
  const imported = await ownedPortableImportById(c, row.import_id);
  if (!imported) return c.json({ error: "import_instance_missing" }, 409);
  const reconciled = await reconciledPortableImport(c, imported);
  if (
    !start ||
    (await platformPorts().anonymousTrial.hasAttempt(c.env.DB, reconciled))
  )
    return portableImportResponse(c, reconciled, undefined, advanceSandbox);
  if (
    (reconciled.verificationStatus === "pending" &&
      (reconciled.launchBlockedReason === "tcp_egress_grant_required" ||
        (!reconciled.runId && !reconciled.leaseId)) &&
      c.req.method === "POST") ||
    reconciled.verificationStatus === "failed" ||
    (reconciled.verificationStatus === "verified" &&
      (await portableImportLeaseNeedsRetry(c, reconciled)))
  ) {
    return retryPortableImport(
      c,
      reconciled,
      bindingValues,
      acceptedSessionSurfaces,
    );
  }
  return portableImportResponse(c, reconciled);
}

/**
 * Runtime-policy launch refusals (CVE-2026-111497, see
 * services/runtime_policy.ts). They are persisted in their own
 * `launch_blocked_policy_reason` column because the 0283 CHECK on
 * `launch_blocked_reason` admits only the network setup gate's code. Both kinds
 * keep an import alive as a retryable setup state instead of failing it.
 */
const PORTABLE_RUNTIME_POLICY_BLOCKED_REASONS: ReadonlySet<string> = new Set([
  "runtime_version_not_patched",
  "runtime_version_unverifiable",
]);

async function launchPortableRoute(
  c: Context<AppEnv>,
  input: {
    route: PortableBundleVerificationReport["routes"][number];
    report: PortableBundleVerificationReport;
    instance: { instance_id: string; compute_id: string; schema_id: string };
    bindingValues?: Record<string, string>;
    placement: PortablePlacement;
    acceptedSessionSurfaces?: AcceptedSessionSurface[];
    trialLaunch?: boolean;
    maxDurationSeconds?: number;
    provisionRequestKey?: string;
    trialEnvironment?: Record<string, string>;
    onRunCreated?: (attempt: {
      runId: string;
      leaseId: string;
    }) => Promise<void>;
  },
): Promise<
  | { ok: true; runId: string; leaseId: string }
  | { ok: false; error: string; detail?: unknown }
> {
  // Existing attempts are resolved before reaching this allocation path.
  // At full cutover, both initial allocation and retry must keep the shared
  // Runner pool out of a managed trial, even when its placement is
  // unavailable. The platform answers that question.
  const trialRefusal = await platformPorts().anonymousTrial.launchPlacementRefusal(
    c.env,
    Boolean(input.trialLaunch),
    input.placement,
  );
  if (trialRefusal) {
    return { ok: false, error: trialRefusal };
  }
  const launched = await launchPortableApplicationRoute(
    createDb(c.env.DB),
    c.env,
    runAnalytics(c),
    {
      ...input,
      ownerUserId: authenticatedUserId(c),
    },
  );
  return launched.ok
    ? { ok: true, runId: launched.run_id, leaseId: launched.lease_id }
    : launched;
}

async function portableImportLeaseNeedsRetry(
  c: Context<AppEnv>,
  row: PortableImportRow,
): Promise<boolean> {
  if (!row.leaseId) return false;
  const lease = await c.env.DB.prepare(
    `SELECT status, expires_at FROM runner_leases WHERE id = ?1`,
  )
    .bind(row.leaseId)
    .first<{ status: string; expires_at: string | null }>();
  if (!lease) return true;
  if (lease.status === "failed" || lease.status === "stopped") return true;
  // A restarted Runner cannot serve the old attempt even when its last ACK
  // left the DB row at `ready`. Once the lease expires, a fresh explicit
  // import must launch and verify a new Run, not reuse its old receipt.
  return lease.expires_at != null && Date.parse(lease.expires_at) <= Date.now();
}

async function retryPortableImport(
  c: Context<AppEnv>,
  row: PortableImportRow,
  bindingValues?: Record<string, string>,
  acceptedSessionSurfaces?: AcceptedSessionSurface[],
): Promise<Response> {
  // A replaced import is history. Its Run was the old program, and the bytes
  // on the Instance's volume now belong to the active import: replaying an
  // old import-app request must not relaunch it.
  const active = await c.env.DB.prepare(
    "SELECT id FROM portable_application_imports WHERE instance_id = ?1 AND active = 1 LIMIT 1",
  )
    .bind(row.instanceId)
    .first<{ id: string }>();
  if (active && active.id !== row.id) {
    return c.json({ error: "portable_import_replaced" }, 409);
  }
  const trialEnded = await platformPorts().anonymousTrial.launchEnded(row);
  if (trialEnded) return c.json({ error: trialEnded.error }, 410);
  // The platform's own placement retry is the platform's; a self-hosted
  // installation answers null and the ordinary import retry below proceeds.
  const platformRetry = await platformPorts().platformPlacement.retryImport({
    c,
    row,
    bindingValues,
    acceptedSessionSurfaces,
  });
  if (platformRetry) return platformRetry;
  const bundle = await importablePortableBundle(c, row.selectedDerivationRef);
  if (
    !bundle ||
    bundle.validationStatus !== "ready" ||
    !bundle.validatorReportJson
  ) {
    return c.json({ error: "portable_bundle_not_ready" }, 409);
  }
  const parsedReport = portableBundleVerificationReportSchema.safeParse(
    JSON.parse(bundle.validatorReportJson),
  );
  if (!parsedReport.success) {
    return c.json({ error: "portable_bundle_report_invalid" }, 409);
  }
  const report = parsedReport.data;
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === row.selectedDerivationRef,
  );
  const realization =
    route?.realization ??
    (row.selectedDerivationRef === report.static_derivation_ref
      ? "static_web"
      : null);
  if (
    !realization ||
    (realization !== "static_web" && (!route || !report.workspace))
  ) {
    return c.json({ error: "portable_derivation_not_hostable" }, 422);
  }
  const instance = await c.env.DB.prepare(
    `SELECT id AS instance_id, compute_id, current_schema_id AS schema_id
       FROM compute_instances
      WHERE id = ?1 AND owner_user_id = ?2 AND status <> 'deleted'`,
  )
    .bind(row.instanceId, authenticatedUserId(c))
    .first<{ instance_id: string; compute_id: string; schema_id: string }>();
  if (!instance) return c.json({ error: "import_instance_missing" }, 409);
  const parsedPlacement = parsePortablePlacement(row.placementJson);
  if (!parsedPlacement) {
    return c.json({ error: "portable_placement_invalid" }, 409);
  }

  // A value supplied for a Runner-realized Binding is refused before it is
  // sealed into the import's saved Binding config, so a later retry cannot
  // inherit a value the launch path will always refuse.
  if (bindingValues) {
    const suppliedRunnerBinding = Object.keys(bindingValues).find((id) =>
      report.required_bindings.some(
        (binding) =>
          binding.id === id && binding.protocol === OIDC_ISSUER_PROTOCOL,
      ),
    );
    if (suppliedRunnerBinding) {
      return c.json(
        {
          error: "oidc_issuer_binding_is_runner_managed",
          binding_id: suppliedRunnerBinding,
        },
        422,
      );
    }
  }
  let durableBindingValues = bindingValues;
  if (
    row.sessionKind === "durable" &&
    bindingValues &&
    Object.keys(bindingValues).length > 0
  ) {
    try {
      const encrypted = await sealPortableBindingConfig(c.env, bindingValues, {
        instanceId: row.instanceId,
        parentRoot: report.root_contract_ref,
      });
      await c.env.DB.prepare(
        `UPDATE portable_application_imports
            SET binding_config_encrypted = ?2, updated_at = ?3
          WHERE id = ?1 AND owner_user_id = ?4`,
      )
        .bind(
          row.id,
          encrypted,
          new Date().toISOString(),
          authenticatedUserId(c),
        )
        .run();
    } catch {
      return c.json({ error: "portable_binding_config_failed" }, 503);
    }
  } else if (row.bindingConfigEncrypted) {
    try {
      durableBindingValues = await openPortableBindingConfig(
        c.env,
        row.bindingConfigEncrypted,
        {
          instanceId: row.instanceId,
          parentRoot: report.root_contract_ref,
        },
      );
    } catch {
      return c.json({ error: "portable_binding_config_invalid" }, 409);
    }
  }

  const launch =
    realization === "static_web"
      ? null
      : await launchPortableRoute(c, {
          route: route!,
          report,
          instance,
          placement: parsedPlacement,
          acceptedSessionSurfaces,
          provisionRequestKey: `import:${row.id}:${row.leaseId ?? "initial"}`,
          bindingValues: durableBindingValues,
          trialLaunch: await platformPorts().anonymousTrial.isTrialRow(row),
          ...(await platformPorts().anonymousTrial.wakeFields(
            createDb(c.env.DB),
            row,
          )),
        });
  if (launch && !launch.ok) {
    if (launch.error === "runner_provisioning") {
      // The machine rented for this import is still coming. Keep the import
      // pending and answer with the retryable state; the same request continues
      // here until the Pod is ready, so nothing is rolled back or re-created.
      const pending = await ownedPortableImportById(c, row.id);
      if (!pending) {
        return c.json({ error: "portable_import_not_persisted" }, 500);
      }
      return portableImportResponse(c, pending, "runner_provisioning");
    }
    const policyBlocked = PORTABLE_RUNTIME_POLICY_BLOCKED_REASONS.has(
      launch.error,
    );
    if (launch.error === "tcp_egress_grant_required" || policyBlocked) {
      const blockedAt = new Date().toISOString();
      await (
        policyBlocked
          ? c.env.DB.prepare(
              `UPDATE portable_application_imports
                SET launch_blocked_policy_reason = ?3,
                    updated_at = ?2
              WHERE id = ?1 AND verification_status = 'pending'
                AND run_id IS NULL AND lease_id IS NULL`,
            ).bind(row.id, blockedAt, launch.error)
          : c.env.DB.prepare(
              `UPDATE portable_application_imports
                SET launch_blocked_reason = 'tcp_egress_grant_required',
                    updated_at = ?2
              WHERE id = ?1 AND verification_status = 'pending'
                AND run_id IS NULL AND lease_id IS NULL`,
            ).bind(row.id, blockedAt)
      ).run();
      const blocked = await ownedPortableImportById(c, row.id);
      if (!blocked) {
        return c.json({ error: "portable_import_not_persisted" }, 500);
      }
      return portableImportResponse(c, blocked);
    }
    return c.json({ error: launch.error, detail: launch.detail }, 409);
  }

  const verificationJobId = `pav_${ulid()}`;
  const now = new Date().toISOString();
  // The attempt deadline starts when this request actually hands the route to
  // a Run. A waiting import is bounded by its own preparation window instead
  // (PORTABLE_PROVISION_WINDOW_MS), which no poll extends.
  const attemptDeadline = new Date(
    Date.parse(now) + PORTABLE_ATTEMPT_DEADLINE_MS,
  ).toISOString();
  try {
    const [importWrite] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE portable_application_imports
            SET run_id = ?2, lease_id = ?3,
                workspace_materialization_ref = ?4,
                launch_blocked_reason = NULL,
                launch_blocked_policy_reason = NULL,
                verification_status = 'pending',
                verification_receipt_json = NULL, verified_at = NULL,
                verification_failure_kind = NULL,
                attempt_deadline_at = ?8,
                updated_at = ?5
          WHERE id = ?1 AND verification_status = ?6
            AND COALESCE(lease_id, '') = COALESCE(?7, '') AND stopped_at IS NULL`,
      ).bind(
        row.id,
        launch?.runId ?? null,
        launch?.leaseId ?? null,
        realization === "static_web"
          ? null
          : (report.workspace?.artifact_digest ?? null),
        now,
        row.verificationStatus,
        row.leaseId,
        attemptDeadline,
      ),
      // The new attempt supersedes any still-active job a previous attempt
      // left queued or claimed: it must never act on the new run.
      c.env.DB.prepare(
        `UPDATE portable_application_verification_jobs
            SET status = 'failed', completed_at = ?2, updated_at = ?2
          WHERE import_id = ?1 AND status IN ('queued', 'claimed')
              AND EXISTS (SELECT 1 FROM portable_application_imports i
                WHERE i.id=?1 AND i.run_id IS ?3 AND i.lease_id IS ?4 AND i.stopped_at IS NULL)`,
      ).bind(row.id, now, launch?.runId ?? null, launch?.leaseId ?? null),
      c.env.DB.prepare(
        `INSERT INTO portable_application_verification_jobs
           (id, import_id, status, run_id, lease_id, deadline_at,
            created_at, updated_at)
         SELECT ?1, ?2, 'queued', ?4, ?5, ?6, ?3, ?3
          WHERE EXISTS (SELECT 1 FROM portable_application_imports i
            WHERE i.id=?2 AND i.run_id IS ?4 AND i.lease_id IS ?5 AND i.stopped_at IS NULL)`,
      ).bind(
        verificationJobId,
        row.id,
        now,
        launch?.runId ?? null,
        launch?.leaseId ?? null,
        attemptDeadline,
      ),
    ]);
    if ((importWrite.meta?.changes ?? 0) === 0) {
      // A concurrent attempt won the CAS after this launch was dispatched.
      // Stop this attempt's lease rather than leak a second workload, then
      // answer with the state the winner left.
      if (launch?.ok) {
        await c.env.DB.prepare(
          `UPDATE runner_leases
              SET stop_requested_at = ?2, updated_at = ?2
            WHERE id = ?1 AND status NOT IN ('failed', 'stopped')`,
        )
          .bind(launch.leaseId, now)
          .run();
      }
      const winner = await ownedPortableImportById(c, row.id);
      if (winner) return portableImportResponse(c, winner);
      return c.json({ error: "portable_wake_commit_failed" }, 409);
    }
  } catch (error) {
    // A concurrent retry can win after this request has allocated a Run. Ask
    // the existing lease path to reclaim only this losing attempt, then return
    // the winner rather than leaking a second workload.
    if (launch?.ok) {
      await c.env.DB.prepare(
        `UPDATE runner_leases
            SET stop_requested_at = ?2, updated_at = ?2
          WHERE id = ?1 AND status NOT IN ('failed', 'stopped')`,
      )
        .bind(launch.leaseId, now)
        .run();
    }
    const winner = await ownedPortableImportById(c, row.id);
    if (winner && winner.verificationStatus === "pending") {
      return portableImportResponse(c, winner);
    }
    throw error;
  }
  const retried = await ownedPortableImportById(c, row.id);
  if (!retried) return c.json({ error: "portable_import_not_persisted" }, 500);
  return portableImportResponse(c, retried);
}

/**
 * Statements planned by the shared data-contract module, as the raw D1 shape
 * the import's commit batch takes. The plan is written with the same drizzle
 * builders Formation's acceptance batch uses; the import commits through
 * `DB.batch` directly, so each statement is rendered once here.
 */
export function rawSchemaDataContractStatements(
  db: D1Database,
  statements: SchemaDataContractStatement[],
): D1PreparedStatement[] {
  return statements.map((statement) => {
    const rendered = (
      statement as unknown as {
        toSQL(): { sql: string; params: unknown[] };
      }
    ).toSQL();
    return db.prepare(rendered.sql).bind(...rendered.params);
  });
}

/**
 * The name an import gives its Instance.
 *
 * A private native admission can carry the name its Formation was started
 * with; every other import names the Instance from the Bundle's own title.
 * The update path reads the same title back to decide whether the Instance's
 * name is still the import's to replace, so the derivation lives here once.
 */
export function portableImportDisplayName(
  report: { title: string },
  formationDisplayName: string | null = null,
): string {
  return formationDisplayName ?? report.title;
}

export const importPortableApplication: Handler<
  AppEnv,
  string,
  { out: { json: z.infer<typeof portableApplicationImportSchema> } }
> = async (c) => {
  const request = c.req.valid("json");
  // A self-hosted installation has no managed fleet, so a bounded Try and a
  // private Formation have no machine to run on. Whether the selected route
  // needs a machine at all is decided below, once the route is known: a Static
  // Web App is served from the artifact the Coordinator already holds.
  if (c.env.APP_ENV === "selfhost" && (request.session || request.formation_job_id)) {
    return c.json({ error: "owned_runner_placement_required" }, 422);
  }
  const requestedDerivationRef = request.derivation_ref;
  const bundle = await importablePortableBundle(c, requestedDerivationRef);
  if (!bundle) return c.json({ error: "not_found" }, 404);
  if (
    bundle.validationStatus !== "ready" ||
    !(
      (bundle.formatVersion === 3 &&
        bundle.profile === "ato.portable-application/1") ||
      (bundle.formatVersion === 4 &&
        bundle.profile === "ato.portable-application/2")
    ) ||
    !bundle.rootContractRef ||
    !bundle.applicationRef ||
    !bundle.derivationRefsJson ||
    !bundle.validatorReportJson
  ) {
    return c.json({ error: "portable_bundle_not_ready" }, 409);
  }
  const parsedReport = portableBundleVerificationReportSchema.safeParse(
    JSON.parse(bundle.validatorReportJson),
  );
  if (!parsedReport.success) {
    return c.json({ error: "portable_bundle_report_invalid" }, 409);
  }
  const report = parsedReport.data;
  const declaredBindings = new Set(
    report.required_bindings.map((binding) => binding.id),
  );
  const unknownBinding = Object.keys(request.bindings).find(
    (id) => !declaredBindings.has(id),
  );
  if (unknownBinding) {
    return c.json(
      { error: "portable_binding_not_declared", binding_id: unknownBinding },
      422,
    );
  }
  const suppliedOperatorBinding = Object.keys(request.bindings).find((id) =>
    report.required_bindings.some(
      (binding) =>
        binding.id === id && binding.protocol === TCP_EGRESS_PROTOCOL,
    ),
  );
  if (suppliedOperatorBinding) {
    return c.json(
      {
        error: "tcp_egress_binding_is_operator_managed",
        binding_id: suppliedOperatorBinding,
      },
      422,
    );
  }
  // The Runner realizes this Binding from the lease; a value typed at import
  // is refused instead of being stored and silently ignored.
  const suppliedRunnerBinding = Object.keys(request.bindings).find((id) =>
    report.required_bindings.some(
      (binding) =>
        binding.id === id && binding.protocol === OIDC_ISSUER_PROTOCOL,
    ),
  );
  if (suppliedRunnerBinding) {
    return c.json(
      {
        error: "oidc_issuer_binding_is_runner_managed",
        binding_id: suppliedRunnerBinding,
      },
      422,
    );
  }
  if (!report.derivation_refs.includes(requestedDerivationRef)) {
    return c.json({ error: "portable_derivation_not_declared" }, 422);
  }
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === requestedDerivationRef,
  );
  // Older, already-validated reports had no route descriptors. They remain
  // importable through their static derivation; dynamic execution always
  // requires the validator-authenticated descriptor and workspace artifact.
  const realization =
    route?.realization ??
    (requestedDerivationRef === report.static_derivation_ref
      ? "static_web"
      : null);
  // A wake reuses the original import request and may omit the Formation job.
  // Resolve its saved grant before admission; never pick a different matching
  // job merely because another Formation produced identical bundle bytes.
  if (request.formation_job_id && !c.req.header("idempotency-key"))
    return c.json({ error: "idempotency_key_required" }, 400);
  const idempotencyKey = portableImportRequestKey(c, requestedDerivationRef);
  if (idempotencyKey instanceof Response) return idempotencyKey;
  const priorRequest = await portableImportRequest(c, idempotencyKey);
  const missingBinding = report.required_bindings.find(binding =>
    binding.protocol !== TCP_EGRESS_PROTOCOL &&
    binding.protocol !== OIDC_ISSUER_PROTOCOL &&
    binding.required &&
    !request.bindings[binding.id]);
  if (missingBinding) {
    // An owner may resume their exact durable import without sending the
    // stored secrets back through the browser. A partial replacement is
    // never merged with saved values. The launch path decrypts and checks
    // the complete set against the validated report at dispatch.
    const placement = canonicalJson(request.placement);
    const existing = request.start && !request.session && request.placement.kind === "user_runner" &&
      Object.keys(request.bindings).length === 0 && c.req.header("idempotency-key") &&
      priorRequest?.status === "ready" && priorRequest.import_id &&
      priorRequest.bundle_id === bundle.id && priorRequest.selected_derivation_ref === requestedDerivationRef &&
      priorRequest.placement_json === placement
      ? await ownedPortableImportById(c, priorRequest.import_id) : null;
    if (!existing?.bindingConfigEncrypted || existing.active !== 1 || existing.sessionKind !== "durable" ||
        existing.placementJson !== placement || existing.selectedDerivationRef !== requestedDerivationRef ||
        existing.rootContractRef !== report.root_contract_ref) {
      return c.json({ error: "portable_binding_required", binding_id: missingBinding.id }, 409);
    }
  }
  const requestedFormationJobId = request.formation_job_id ?? priorRequest?.private_formation_job_id ?? undefined;
  let formationDisplayName: string | null = null;
  let privateFormationJobId: string | null = null;
  if (request.formation_job_id && realization !== "native_oci_container")
    return c.json({ error: "private_native_admission_blocked" }, 409);
  if (realization === "native_oci_container") {
    const admission = await privatePortableAdmissionForBundle(
      createDb(c.env.DB),
      {
        ownerId: authenticatedUserId(c),
        bundleId: bundle.id,
        derivationRef: requestedDerivationRef,
        jobId: requestedFormationJobId,
      },
    );
    if (admission.kind === "blocked")
      return c.json({ error: "private_native_admission_blocked" }, 409);
    if (admission.kind === "admitted" &&
        (!["staging", "preview"].includes(c.env.APP_ENV ?? "") || c.env.PRIVATE_NATIVE_PIXEL_FORMATION_ENABLED !== "true" || request.session ||
         request.placement.kind !== "managed" || Object.keys(request.bindings).length > 0))
      return c.json({ error: "private_native_policy_unsupported" }, 409);
    if (admission.kind === "admitted") {
      privateFormationJobId = admission.jobId;
      const source = await c.env.DB.prepare(`SELECT c.display_name FROM formation_jobs j JOIN computes c ON c.id=j.compute_id
        WHERE j.id=?1 AND j.requested_by_user_id=?2 AND c.owner_user_id=?2`).bind(admission.jobId, authenticatedUserId(c)).first<{ display_name: string }>();
      formationDisplayName = source?.display_name?.trim() || null;
    }
  }
  if (
    !realization ||
    (realization !== "static_web" && (!route || !report.workspace))
  ) {
    return c.json({ error: "portable_derivation_not_hostable" }, 422);
  }
  if (
    (realization === "static_web" && request.placement.kind !== "managed") ||
    (request.placement.kind === "managed" &&
      request.placement.compute_account === "operator" &&
      !route?.host?.accelerators?.length)
  ) {
    return c.json({ error: "portable_placement_not_applicable" }, 422);
  }
  // In the self-hosted build the Coordinator serves a Static Web App itself,
  // so `managed` is the placement that means "the Coordinator serves it" and
  // is accepted only for that realization. Every other realization runs on a
  // Runner the owner connected. The check above already refuses `user_runner`
  // for a static route with its existing code
  // (`portable_placement_not_applicable`), so that answer is unchanged.
  if (
    c.env.APP_ENV === "selfhost" &&
    realization !== "static_web" &&
    request.placement.kind !== "user_runner"
  ) {
    return c.json({ error: "owned_runner_placement_required" }, 422);
  }
  if (
    route?.host?.accelerators?.length &&
    request.placement.kind === "managed" &&
    !request.placement.compute_account
  )
    return c.json({ error: "gpu_account_selection_required" }, 409);
  const discoverListing = await platformPorts().listing.portableListingForBundle(
    createDb(c.env.DB),
    {
      bundleId: bundle.id,
      derivationRef: requestedDerivationRef,
    },
  );
  // A bounded session is planned by the platform: the listing's operator
  // policy, the requested bound and its bootstrap. A self-hosted installation
  // has no trial and never plans one.
  const trialPlan = request.session
    ? await platformPorts().anonymousTrial.importPlan(c.env, {
        listing: discoverListing,
        session: { ttl_seconds: request.session.ttl_seconds },
      })
    : null;
  if (trialPlan && !trialPlan.ok) {
    return c.json(
      { error: trialPlan.error },
      trialPlan.status as ContentfulStatusCode,
    );
  }
  // A reload, retry, or duplicated request must resume the same bounded Try
  // instead of allocating a second Runner workload. The guest/account owner,
  // bundle, and selected Derivation identify the attempt; a stopped or expired
  // attempt is released before a new one is allowed. An existing request for
  // this exact idempotency key keeps its own conflict/gone semantics below.
  const resumedImport = await platformPorts().anonymousTrial.resumeImport({
    c,
    session: request.session,
    idempotencyKey,
    requestedDerivationRef,
    bundleId: bundle.id,
  });
  if (resumedImport) return resumedImport;
  // Before import-operation keys existed, the compatibility path admitted
  // exactly one owner/bundle/Derivation row. Keep that row addressable for
  // old clients while every explicit key creates an independent Instance.
  if (
    request.placement.kind === "managed" &&
    !request.placement.compute_account &&
    !c.req.header("idempotency-key") &&
    !priorRequest
  ) {
    const legacy = await ownedPortableImport(c, requestedDerivationRef);
    if (legacy) return portableImportResponse(c, legacy);
  }
  // A self-hosted Coordinator serves a Static Web App from the bundle's
  // validated workspace, so the Data Ports and operations that workspace
  // declares are staged here and registered with the Instance below. The
  // switch is the Executor wiring's own: without `ATO_DATA_RESOURCES=on` there
  // is no data contract, and an App whose workspace declares Ports is served
  // exactly as a plain Static Web App (no rows of its own). A declaration the
  // hosted staging would refuse refuses the import with the same code.
  let importedDataContract: ImportedDataContract = { kind: "none" };
  if (
    c.env.APP_ENV === "selfhost" &&
    c.env.DATA_RESOURCES_ENABLED === "true" &&
    realization === "static_web"
  ) {
    const staged = await stageStaticImportDataContract(c.env, report);
    if (!staged.ok) return c.json({ error: staged.code }, staged.status);
    importedDataContract = staged.contract;
    // Judge the origin-wide Protocol register before this import creates any
    // Compute, Schema or Instance row: a collision leaves nothing behind.
    const refused = await checkImportedDataContractClaims(
      createDb(c.env.DB),
      {
        contract: importedDataContract,
        publisherUserId: authenticatedUserId(c),
      },
    );
    if (refused)
      return c.json({ error: refused.code, detail: refused.detail }, 422);
  }
  const reserved = await reservePortableImportRequest(c, {
    idempotencyKey,
    derivationRef: requestedDerivationRef,
    placement: request.placement,
    sessionRequestJson: canonicalJson(request.session ?? null),
    privateFormationJobId,
  });
  if (!reserved.ok) return reserved.response;
  if (!reserved.created)
    return portableImportRequestResponse(
      c,
      reserved.row,
      request.bindings,
      request.start,
      request.accepted_session_surfaces,
    );

  const materializationId =
    realization === "static_web"
      ? `portable_${bundle.id}`
      : `portable_runtime_${bundle.id}_${requestedDerivationRef.slice(-16)}`;
  let instance: Awaited<ReturnType<typeof createComputeInstance>> | null = null;
  let launch: { ok: true; runId: string; leaseId: string } | null = null;
  let launchAttempt: { runId: string; leaseId: string } | null = null;
  let launchBlockedReason: string | null = null;
  // CVE-2026-111497 import-time gate: the validator report is the only place a
  // stored route's absolute argv / env values are exposed before a launch, and
  // those can name an affected toolchain even when the runtime maps are silent.
  // Recording the same policy codes on the import keeps the App visibly blocked
  // (retryable setup state) instead of retrying a start the gate will refuse.
  const reportRuntimeGate = portableRouteRuntimeGate(route);
  let launchBlockedPolicyReason: string | null = reportRuntimeGate.ok
    ? null
    : reportRuntimeGate.error;
  // A machine has to be rented before the route can start. That is a bounded
  // preparation state, not a failed import: it keeps the same import, and the
  // longer window only applies to a GPU Pod (a CPU pool slot keeps the older
  // capacity-request lifecycle).
  const gpuRoute = (route?.host?.accelerators?.length ?? 0) > 0;
  let awaitingRunnerProvision = false;
  const placementJson = canonicalJson(request.placement);
  const initialManagedSandbox = !request.session && realization !== "static_web" &&
    (await platformPorts().platformPlacement.newManagedSelected(c.env, {
      bundleSha256: bundle.transportDigest,
      rootContractRef: report.root_contract_ref,
      selectedDerivationRef: requestedDerivationRef,
      placementJson,
    }));
  const preparedOnly = realization !== "static_web" && (!request.start || initialManagedSandbox);
  let importId: string | null = null;
  let failureCode = "portable_import_failed";
  let failureDetail: unknown;
  const instanceSnapshot =
    report.format_version === 4 ? report.instance_snapshot : undefined;
  const discoverPresentation =
    await platformPorts().anonymousTrial.sessionPresentation(
      discoverListing,
      request.session?.kind ?? "durable",
    );
  try {
    instance = await createComputeInstance(createDb(c.env.DB), {
      ownerUserId: authenticatedUserId(c),
      displayName: portableImportDisplayName(report, formationDisplayName),
      originKind: "local_upload",
      originKey: null,
      capsuleRevisionId: `portable:${bundle.id}`,
      staticMaterializationId: materializationId,
      baseHost: appProxyBaseHost(c.env) ?? APP_PROXY_DEFAULT_BASE_HOST,
      ...discoverPresentation,
      resolveSourcePresentation: false,
      // The Schema inherits the write policy its Operation Catalog declares,
      // exactly as Formation acceptance records it.
      ...(importedDataContract.kind === "staged" &&
      importedDataContract.catalog.state_write_policy
        ? {
            browserStateWritePolicy:
              importedDataContract.catalog.state_write_policy,
          }
        : {}),
    });
    // Plan the data contract's registration now that the Schema exists. The
    // statements join the batch that makes this import ready, so the App is
    // never visible with a Schema whose declared Ports and operations are
    // missing. The pre-import check already refused a collision; a concurrent
    // acceptance can still claim the Protocol between the two reads, and then
    // this import has committed nothing yet and is removed whole.
    let dataContractStatements: D1PreparedStatement[] = [];
    // The provisioner each Port declared is this installation's own record, so
    // it is written in the same batch as the Ports it belongs to.
    let dataProvisionStatements: D1PreparedStatement[] = [];
    if (importedDataContract.kind === "staged") {
      const planned = await planImportedDataContract(createDb(c.env.DB), {
        contract: importedDataContract,
        schemaId: instance.schema_id,
        computeId: instance.compute_id,
        publisherUserId: authenticatedUserId(c),
      });
      if (!planned.ok) {
        await deleteComputeInstance(createDb(c.env.DB), {
          instanceId: instance.instance_id,
          ownerUserId: authenticatedUserId(c),
        });
        instance = null;
        return c.json({ error: planned.code, detail: planned.detail }, 422);
      }
      dataContractStatements = rawSchemaDataContractStatements(
        c.env.DB,
        planned.statements,
      );
      dataProvisionStatements = planPortProvisionStatements(c.env.DB, {
        schemaId: instance.schema_id,
        ports: importedDataContract.ports,
      });
    }
    let snapshotBindings: Awaited<
      ReturnType<typeof restorePortableInstanceSnapshot>
    > | null = null;
    if (instanceSnapshot) {
      failureCode = "portable_snapshot_restore_failed";
      snapshotBindings = await restorePortableInstanceSnapshot(c.env, {
        bundleId: bundle.id,
        ownerUserId: authenticatedUserId(c),
        instanceId: instance.instance_id,
        schemaId: instance.schema_id,
        snapshot: instanceSnapshot,
        filesystemState: route?.state,
      });
    }
    importId = `pai_${ulid()}`;
    const preparedAt = new Date().toISOString();
    // Allocation and verification may take a while. This is only the upper
    // bound for holding resources; the user-facing deadline is reset once the
    // app surface is actually usable (the try's started marker). A GPU Pod
    // needs longer to come up than a CPU pool slot, and the trial's remaining
    // clock still caps the Run itself at the trial limit.
    const trialExpiresAt =
      trialPlan && trialPlan.limitSeconds > 0
        ? new Date(
            Date.parse(preparedAt) +
              (trialPlan.limitSeconds + trialPlan.attemptWindowSeconds) * 1_000 +
              (gpuRoute ? PORTABLE_PROVISION_WINDOW_MS : 0),
          ).toISOString()
        : null;
    let bindingConfigEncrypted: string | null = null;
    if (!request.session && Object.keys(request.bindings).length > 0) {
      failureCode = "portable_binding_config_failed";
      bindingConfigEncrypted = await sealPortableBindingConfig(
        c.env,
        request.bindings,
        {
          instanceId: instance.instance_id,
          parentRoot: report.root_contract_ref,
        },
      );
    }
    failureCode = "portable_import_prepare_failed";
    const trialInsert = await platformPorts().anonymousTrial.importInsert(
      trialExpiresAt,
      trialPlan ? trialPlan.limitSeconds : null,
    );
    await c.env.DB.prepare(
      `INSERT INTO portable_application_imports (
             id, owner_user_id, bundle_id, instance_id, materialization_id,
             bundle_sha256, root_contract_ref, application_ref,
             selected_derivation_ref, placement_json, instance_snapshot_ref,
             snapshot_bindings_json, snapshot_restored_at,
             binding_config_encrypted,
             session_kind, ${trialInsert.columns}, verification_status, created_at, updated_at, private_formation_job_id
           ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, ?15, ${trialInsert.placeholders}, 'pending', ?18, ?18, ?19)`,
    )
      .bind(
        importId,
        authenticatedUserId(c),
        bundle.id,
        instance.instance_id,
        materializationId,
        bundle.transportDigest,
        bundle.rootContractRef,
        bundle.applicationRef,
        requestedDerivationRef,
        placementJson,
        instanceSnapshot?.snapshot_ref ?? null,
        snapshotBindings ? canonicalJson(snapshotBindings) : null,
        instanceSnapshot ? preparedAt : null,
        bindingConfigEncrypted,
        request.session?.kind ?? "durable",
        ...trialInsert.values,
        preparedAt,
        privateFormationJobId,
      )
      .run();

    const publicGuest = c.get("publicGuestExecution");
    const dispatched = await platformPorts().anonymousTrial.dispatchImport({
      c,
      env: c.env,
      request,
      importId,
      requestId: reserved.row.id,
      instanceId: instance.instance_id,
      ownerId: authenticatedUserId(c),
      principal: publicGuest
        ? { kind: "guest" as const, id: publicGuest.guestId }
        : { kind: "account" as const, id: authenticatedUserId(c) },
      bundleTransportDigest: bundle.transportDigest,
      report,
      requestedDerivationRef,
      realization,
      limitSeconds: trialPlan?.limitSeconds ?? 0,
      maxLimitSeconds: trialPlan?.maxLimitSeconds ?? 0,
      bootstrap: trialPlan?.bootstrap ?? null,
      launchBlocked: Boolean(launchBlockedPolicyReason),
      setAttempt: (attempt) => {
        launchAttempt = attempt;
      },
      setFailureCode: (code) => {
        failureCode = code;
      },
    });
    if (dispatched) return dispatched;

    if (
      realization !== "static_web" &&
      request.start &&
      !initialManagedSandbox &&
      !launchBlockedPolicyReason
    ) {
      const launched = await launchPortableRoute(c, {
        route: route!,
        report,
        instance,
        placement: request.placement,
        acceptedSessionSurfaces: request.accepted_session_surfaces,
        provisionRequestKey: `import:${importId}:initial`,
        bindingValues: request.bindings,
        trialLaunch: trialPlan !== null,
        maxDurationSeconds: trialPlan
          ? await platformPorts().anonymousTrial.remainingSeconds(
              trialExpiresAt,
              trialPlan.limitSeconds,
            )
          : undefined,
        trialEnvironment: trialPlan?.bootstrap?.environment,
        onRunCreated: request.session
          ? async (attempt) => {
              launchAttempt = attempt;
              await c.env.DB.prepare(
                `UPDATE portable_application_imports
                      SET run_id = ?2, lease_id = ?3
                    WHERE id = ?1`,
              )
                .bind(importId, attempt.runId, attempt.leaseId)
                .run();
            }
          : undefined,
      });
      if (!launched.ok) {
        if (launched.error === "tcp_egress_grant_required") {
          launchBlockedReason = launched.error;
        } else if (launched.error === "runner_provisioning") {
          // The Pod is coming; the import stays pending and this same request
          // continues once it is ready.
          awaitingRunnerProvision = true;
        } else if (
          PORTABLE_RUNTIME_POLICY_BLOCKED_REASONS.has(launched.error)
        ) {
          launchBlockedPolicyReason = launched.error;
        } else {
          failureCode = launched.error;
          failureDetail = launched.detail;
          throw new Error(launched.error);
        }
      } else {
        launch = launched;
      }
    }

    const verificationJobId = `pav_${ulid()}`;
    const committedAt = new Date().toISOString();
    const attemptDeadline = new Date(
      Date.parse(committedAt) +
        (awaitingRunnerProvision && gpuRoute
          ? PORTABLE_PROVISION_WINDOW_MS
          : PORTABLE_ATTEMPT_DEADLINE_MS),
    ).toISOString();
    failureCode = "portable_import_commit_failed";
    const commitStatements = [
      c.env.DB.prepare(
        `UPDATE portable_application_imports
              SET run_id = ?2, lease_id = ?3,
                  workspace_materialization_ref = ?4,
                  launch_blocked_reason = ?5,
                  launch_blocked_policy_reason = ?8,
                  attempt_deadline_at = ?7,
                  updated_at = ?6
            WHERE id = ?1 AND (
              (run_id IS NULL AND lease_id IS NULL)
              OR (run_id = ?2 AND lease_id = ?3)
            )`,
      ).bind(
        importId,
        launch?.runId ?? null,
        launch?.leaseId ?? null,
        realization === "static_web"
          ? null
          : (report.workspace?.artifact_digest ?? null),
        launchBlockedReason,
        committedAt,
        attemptDeadline,
        launchBlockedPolicyReason,
      ),
      ...(!launchBlockedReason &&
      !launchBlockedPolicyReason &&
      !awaitingRunnerProvision &&
      !preparedOnly
        ? [
            c.env.DB.prepare(
              `INSERT INTO portable_application_verification_jobs
                   (id, import_id, status, run_id, lease_id, deadline_at,
                    created_at, updated_at)
                 VALUES (?1, ?2, 'queued', ?4, ?5, ?6, ?3, ?3)`,
            ).bind(
              verificationJobId,
              importId,
              committedAt,
              launch?.runId ?? null,
              launch?.leaseId ?? null,
              attemptDeadline,
            ),
          ]
        : []),
      c.env.DB.prepare(
        `UPDATE portable_application_import_requests
              SET status = 'ready', import_id = ?2,
                  updated_at = ?3, completed_at = ?3
            WHERE id = ?1 AND status = 'preparing'`,
      ).bind(reserved.row.id, importId, committedAt),
      // The Schema's Data Ports and Protocol operations are registered by the
      // same batch that makes the import ready: one transaction, so neither
      // half can be observed without the other.
      ...dataContractStatements,
      ...dataProvisionStatements,
    ];
    await c.env.DB.batch(commitStatements);
  } catch (error) {
    // A lease can have become claimable before dispatch/commit throws. Keep
    // its import and operation handle recoverable until normal Stop confirms
    // teardown; a failed HTTP response must not destroy that evidence.
    const rateLimit =
      await platformPorts().anonymousTrial.startRateLimit(error);
    const attempt = rateLimit ? null : (launch ?? launchAttempt);
    const allocatedLease =
      request.session && attempt
        ? await c.env.DB.prepare(
            `SELECT id FROM runner_leases WHERE id = ?1 AND run_id = ?2${await platformPorts().anonymousTrial.attemptLeaseUnion()}`,
          )
            .bind(attempt.leaseId, attempt.runId)
            .first<{ id: string }>()
        : null;
    if (allocatedLease && attempt && importId && instance) {
      const now = new Date().toISOString();
      await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE portable_application_imports
                SET run_id = ?2, lease_id = ?3, updated_at = ?4
              WHERE id = ?1`,
        ).bind(importId, attempt.runId, attempt.leaseId, now),
        c.env.DB.prepare(
          `UPDATE portable_application_import_requests
                SET status = 'ready', import_id = ?2,
                    updated_at = ?3, completed_at = ?3
              WHERE id = ?1 AND status = 'preparing'`,
        ).bind(reserved.row.id, importId, now),
      ]);
      await platformPorts().anonymousTrial.stopAfterFailure({
        env: c.env,
        db: createDb(c.env.DB),
        instanceId: instance.instance_id,
      });
      return c.json({ error: failureCode }, 409);
    }
    if (request.session && attempt && instance) {
      // Dispatch may fail after recording a Run but before publishing its
      // lease. Cancel that orphan before certifying allocation-free failure.
      await platformPorts().anonymousTrial.stopAfterFailure({
        env: c.env,
        db: createDb(c.env.DB),
        instanceId: instance.instance_id,
      });
    }
    if (launch?.ok) {
      const stoppedAt = new Date().toISOString();
      await c.env.DB.prepare(
        `UPDATE runner_leases
              SET stop_requested_at = ?2, updated_at = ?2
            WHERE id = ?1 AND status NOT IN ('failed', 'stopped')`,
      )
        .bind(launch.leaseId, stoppedAt)
        .run();
    }
    if (importId) {
      await c.env.DB.prepare(
        "DELETE FROM portable_application_imports WHERE id = ?1 AND owner_user_id = ?2",
      )
        .bind(importId, authenticatedUserId(c))
        .run();
    }
    if (instance) {
      await deleteComputeInstance(createDb(c.env.DB), {
        instanceId: instance.instance_id,
        ownerUserId: authenticatedUserId(c),
      });
    }
    await failPortableImportRequest(
      c,
      reserved.row.id,
      request.session
        ? await platformPorts().anonymousTrial.failureCode(
            failureCode,
            rateLimit?.resetAt,
          )
        : failureCode,
    );
    if (rateLimit)
      return platformPorts().anonymousTrial.startRateLimitResponse({
        c,
        resetAt: rateLimit.resetAt,
      });
    return c.json(
      {
        error: failureCode,
        detail:
          failureDetail ?? (error instanceof Error ? error.message : "unknown"),
      },
      409,
    );
  }
  const created = await ownedPortableImportById(c, importId);
  if (!created) return c.json({ error: "portable_import_not_persisted" }, 500);
  if (initialManagedSandbox && request.start && !launchBlockedPolicyReason) {
    return retryPortableImport(c, created, undefined, request.accepted_session_surfaces);
  }
  return portableImportResponse(
    c,
    created,
    awaitingRunnerProvision ? "runner_provisioning" : undefined,
  );
};

ownedBundleRoutes.post(
  "/:bundleId/import-app",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:write"),
  zValidator("json", portableApplicationImportSchema),
  importPortableApplication,
);

export const reconcilePortableApplication: Handler<
  AppEnv,
  string,
  { out: { json: z.infer<typeof portableImportReconcileSchema> } }
> = async (c) => {
  const key = requestIdempotencyKey(c);
  if (key instanceof Response) return key;
  if (!key) return c.json({ error: "idempotency_key_required" }, 400);
  const input = c.req.valid("json");
  if (c.env.APP_ENV === "selfhost" && input.placement.kind !== "user_runner")
    return c.json({ error: "owned_runner_placement_required" }, 422);
  // INSERT OR IGNORE and the owner/key uniqueness boundary fence an absent
  // request atomically. A delayed initial POST cannot allocate after this
  // receipt, while an already reserved request remains preparing.
  const reserved = await reservePortableImportRequest(c, {
    idempotencyKey: key,
    derivationRef: input.derivation_ref,
    placement: input.placement,
    abandon: true,
  });
  if (!reserved.ok) return reserved.response;
  const row = reserved.row;
  if (
    row.status === "failed" &&
    row.failure_code?.startsWith(UNALLOCATED_IMPORT_PREFIX)
  ) {
    const failureCode = row.failure_code.slice(UNALLOCATED_IMPORT_PREFIX.length);
    return c.json({
      import_request: {
        request_id: row.id,
        status: "failed",
        allocation: "none",
        processing_finished: true,
        failure_code:
          (await platformPorts().platformPlacement.startFailureResetAt(
            failureCode,
          )) === undefined
            ? failureCode
            : await platformPorts().platformPlacement.startRateLimitedCode(),
      },
    });
  }
  return portableImportRequestResponse(c, row, undefined, false, undefined, false);
};
ownedBundleRoutes.post(
  "/:bundleId/import-app/reconcile",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:write"),
  zValidator("json", portableImportReconcileSchema),
  reconcilePortableApplication,
);

export const getPortableApplication: Handler<AppEnv> = async (c) => {
  const recoveryOnly = c.req.query("reconcile_only") === "1";
  const idempotencyKey = requestIdempotencyKey(c);
  if (idempotencyKey instanceof Response) return idempotencyKey;
  if (idempotencyKey) {
    const request = await portableImportRequest(c, idempotencyKey);
    if (!request || request.bundle_id !== c.req.param("bundleId")) {
      // A duplicated start can resume an already allocated Try with a new
      // request key. The client marks those reads explicitly so an ordinary
      // stale idempotency key still fails closed.
      const resumed = await platformPorts().anonymousTrial.resumeResponse({
        c,
        recoveryOnly,
      });
      if (resumed) return resumed;
      return c.json({ error: "not_found" }, 404);
    }
    const derivationRef = c.req.query("derivation_ref");
    if (derivationRef && request.selected_derivation_ref !== derivationRef) {
      return c.json({ error: "idempotency_conflict" }, 409);
    }
    // Recovery reads must never retry a failed/expired route and allocate a
    // replacement Run while the previous Try is being reclaimed.
    return portableImportRequestResponse(
      c,
      request,
      undefined,
      !recoveryOnly && !c.get("publicGuestExecution"),
      undefined,
      !recoveryOnly,
    );
  }
  const row = await ownedPortableImport(c, c.req.query("derivation_ref"));
  if (!row) return c.json({ error: "not_found" }, 404);
  return portableImportResponse(c, row, undefined, !recoveryOnly);
};
ownedBundleRoutes.get(
  "/:bundleId/import-app",
  requireAuth("apps:read"),
  getPortableApplication,
);
bundleValidatorRoutes.post(
  "/validation-jobs/claim",
  zValidator("json", capsuleBundleValidationClaimSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const body = c.req.valid("json");
    const now = new Date();
    const claimId = mintValidationClaimId();
    const expiresAt = new Date(
      now.getTime() + CAPSULE_BUNDLE_CLAIM_TTL_MS,
    ).toISOString();
    await c.env.DB.prepare(
      `UPDATE capsule_bundle_validation_jobs
       SET status = 'queued', agent_id = NULL, claim_id = NULL,
           claim_expires_at = NULL, updated_at = ?1
       WHERE status = 'claimed' AND claim_expires_at <= ?1`,
    )
      .bind(now.toISOString())
      .run();
    const claimed = await c.env.DB.prepare(
      `UPDATE capsule_bundle_validation_jobs
       SET status = 'claimed', agent_id = ?1, claim_id = ?2,
           claim_expires_at = ?3, updated_at = ?4
       WHERE id = (
         SELECT j.id FROM capsule_bundle_validation_jobs j
         JOIN capsule_bundles b ON b.id = j.bundle_id
         WHERE j.status = 'queued'
           AND ((?5 = 4 AND b.format_version = 4) OR
                (?5 = 3 AND b.format_version = 3) OR
                (?5 = 2 AND (b.format_version IS NULL OR b.format_version = 2)))
         ORDER BY j.created_at ASC LIMIT 1
       ) AND status = 'queued'
       RETURNING id, bundle_id`,
    )
      .bind(
        body.agent_id,
        claimId,
        expiresAt,
        now.toISOString(),
        body.format_version ?? 2,
      )
      .first<{ id: string; bundle_id: string }>();
    if (!claimed) return c.body(null, 204);
    const bundle = await c.env.DB.prepare(
      `SELECT transport_digest, size_bytes, claimed_parent_root
       FROM capsule_bundles WHERE id = ?1 AND validation_status = 'validating'`,
    )
      .bind(claimed.bundle_id)
      .first<{
        transport_digest: string;
        size_bytes: number;
        claimed_parent_root: string | null;
      }>();
    if (!bundle) {
      await markRejected(
        c.env,
        claimed.bundle_id,
        claimed.id,
        "validator_failed",
        claimId,
      );
      return c.json({ error: "validation_job_invalid" }, 409);
    }
    return c.json({
      job: {
        job_id: claimed.id,
        claim_id: claimId,
        claim_expires_at: expiresAt,
        bundle_id: claimed.bundle_id,
        transport_digest: bundle.transport_digest,
        size_bytes: bundle.size_bytes,
        claimed_parent_root: bundle.claimed_parent_root,
        download_url: `/v1/capsule-bundles/validation-jobs/${claimed.id}/content`,
      },
    });
  },
);

async function claimedValidationJob(c: Context<AppEnv>) {
  const agentId = c.req.header("x-ato-validator-agent-id");
  const claimId = c.req.header("x-ato-validation-claim-id");
  if (!agentId || !claimId) return null;
  return c.env.DB.prepare(
    `SELECT j.id, j.bundle_id, j.claim_id, b.storage_key, b.transport_digest,
            b.claimed_parent_root, b.owner_user_id,
            b.format_version, b.profile
     FROM capsule_bundle_validation_jobs j
     JOIN capsule_bundles b ON b.id = j.bundle_id
     WHERE j.id = ?1 AND j.status = 'claimed' AND j.agent_id = ?2
       AND j.claim_id = ?3 AND j.claim_expires_at > ?4`,
  )
    .bind(c.req.param("jobId"), agentId, claimId, new Date().toISOString())
    .first<{
      id: string;
      bundle_id: string;
      claim_id: string;
      storage_key: string;
      transport_digest: string;
      claimed_parent_root: string | null;
      owner_user_id: string;
      format_version: number | null;
      profile: string | null;
    }>();
}

function nativeVerificationLeaseMatches(
  job: {
    run_id: string | null;
    lease_id: string | null;
    runner_id: string | null;
    lease_run_id: string | null;
    lease_command_json: string | null;
    selected_derivation_ref: string;
  },
  surfaceKind: string | undefined,
): boolean {
  try {
    const command = JSON.parse(job.lease_command_json ?? "null");
    return Boolean(
      job.run_id &&
      job.lease_id &&
      job.runner_id &&
      job.lease_run_id === job.run_id &&
      command?.run_id === job.run_id &&
      command?.launch_spec?.context?.run_id === job.run_id &&
      command?.portable_derivation_ref === job.selected_derivation_ref &&
      command?.session_surface?.kind === surfaceKind &&
      command?.launch_spec?.realization?.kind === "oci" &&
      command?.launch_spec?.realization?.native_surface?.adapter?.surface
        ?.kind === surfaceKind,
    );
  } catch {
    return false;
  }
}

async function claimedPortableVerificationJob(c: Context<AppEnv>) {
  const agentId = c.req.header("x-ato-validator-agent-id");
  const claimId = c.req.header("x-ato-validation-claim-id");
  if (!agentId || !claimId) return null;
  // Both attempt tables belong to the platform's own placements; the joins
  // are resolved before the statement is built.
  const trialJoin = await platformPorts().anonymousTrial.attemptJoin(
    "s",
    "j.run_id",
    "j.lease_id",
  );
  const durableJoin = await platformPorts().platformPlacement.attemptJoin(
    "d",
    "j.run_id",
    "j.lease_id",
  );
  return c.env.DB.prepare(
    `SELECT j.id, j.import_id, i.bundle_id, i.instance_id,
            i.materialization_id, i.bundle_sha256, i.root_contract_ref,
            i.application_ref, i.selected_derivation_ref,
            j.run_id, j.lease_id, j.deadline_at, i.instance_snapshot_ref,
            i.session_kind, i.expires_at, i.stopped_at,
            b.storage_key, b.size_bytes,
            b.validator_report_json, r.execution_id, r.urls_json,
            r.status AS run_status,
            ${trialJoin.columns},
            ${durableJoin.columns},
            l.execution_evidence_json, l.runner_id, l.run_id AS lease_run_id, l.command_json AS lease_command_json
       FROM portable_application_verification_jobs j
       JOIN portable_application_imports i ON i.id = j.import_id
       JOIN capsule_bundles b ON b.id = i.bundle_id
       LEFT JOIN runs r ON r.id = j.run_id
       LEFT JOIN runner_leases l ON l.id = j.lease_id
       ${trialJoin.join}
       ${durableJoin.join}
      WHERE j.id = ?1 AND j.status = 'claimed' AND j.agent_id = ?2
        AND j.claim_id = ?3 AND j.claim_expires_at > ?4
        AND i.verification_status = 'pending'
        AND i.run_id IS j.run_id AND i.lease_id IS j.lease_id`,
  )
    .bind(c.req.param("jobId"), agentId, claimId, new Date().toISOString())
    .first<{
      id: string;
      import_id: string;
      bundle_id: string;
      instance_id: string;
      materialization_id: string;
      bundle_sha256: string;
      root_contract_ref: string;
      application_ref: string;
      selected_derivation_ref: string;
      run_id: string | null;
      lease_id: string | null;
      session_kind: string;
      expires_at: string | null;
      stopped_at: string | null;
      runner_id: string | null;
      sandbox_lease_id: string | null;
      sandbox_stopped_at: string | null;
      durable_lease_id: string | null;
      durable_stopped_at: string | null;
      lease_run_id: string | null;
      lease_command_json: string | null;
      instance_snapshot_ref: string | null;
      storage_key: string;
      size_bytes: number;
      validator_report_json: string;
      execution_id: string | null;
      urls_json: string | null;
      run_status: string | null;
      deadline_at: string | null;
      execution_evidence_json: string | null;
    }>();
}

/**
 * The Compute/Schema/Revision identity to attach to a runtime image index row
 * for a hosted Run. Read from the tables that already own those values; a
 * missing row stays NULL rather than being inferred (PR5 does not invent).
 */
async function runtimeImageInstanceIdentity(
  d1: D1Database,
  instanceId: string | null,
): Promise<{
  computeId: string | null;
  computeSchemaId: string | null;
  capsuleRevisionId: string | null;
}> {
  if (!instanceId)
    return {
      computeId: null,
      computeSchemaId: null,
      capsuleRevisionId: null,
    };
  const row = await d1
    .prepare(
      `SELECT ci.compute_id, ci.current_schema_id, cs.capsule_revision_id
         FROM compute_instances ci
         LEFT JOIN compute_schemas cs ON cs.id = ci.current_schema_id
        WHERE ci.id = ?1`,
    )
    .bind(instanceId)
    .first<{
      compute_id: string;
      current_schema_id: string;
      capsule_revision_id: string | null;
    }>();
  return {
    computeId: row?.compute_id ?? null,
    computeSchemaId: row?.current_schema_id ?? null,
    capsuleRevisionId: row?.capsule_revision_id ?? null,
  };
}

bundleValidatorRoutes.post(
  "/runtime-verification-jobs/claim",
  zValidator("json", capsuleBundleValidationClaimSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    // Only a configured platform placement has starts to advance; a
    // self-hosted installation (and a direct test invocation) skips the
    // ExecutionContext entirely.
    if (await platformPorts().platformPlacement.verificationEnabled(c.env)) {
      c.executionCtx.waitUntil(
        platformPorts()
          .platformPlacement.advanceStarts(c.env)
          .catch(() => undefined),
      );
    }
    const now = new Date();
    await c.env.DB.prepare(
      `UPDATE portable_application_verification_jobs
          SET status = 'queued', agent_id = NULL, claim_id = NULL,
              claim_expires_at = NULL, updated_at = ?1
        WHERE status = 'claimed' AND claim_expires_at <= ?1`,
    )
      .bind(now.toISOString())
      .run();
    const body = c.req.valid("json");
    // Both are resolved before the claim statement is built: the platform
    // placement's verification evidence is SQL the port answers.
    const verificationEnabled =
      await platformPorts().platformPlacement.verificationEnabled(c.env);
    const verificationRoutePredicate =
      await platformPorts().platformPlacement.verificationRoutePredicate(
        "i.instance_id",
        "j.run_id",
        "j.lease_id",
      );
    // The trial placement's own claimable branch and attempt join are SQL the
    // port answers before this statement is built.
    const trialClaim = await platformPorts().anonymousTrial.verificationClaim({
      env: c.env,
      joinAlias: "s",
      runColumn: "j.run_id",
      leaseColumn: "j.lease_id",
    });
    const claimId = mintValidationClaimId();
    const expiresAt = new Date(
      now.getTime() + CAPSULE_BUNDLE_CLAIM_TTL_MS,
    ).toISOString();
    const claimed = await c.env.DB.prepare(
      `UPDATE portable_application_verification_jobs
          SET status = 'claimed', agent_id = ?1, claim_id = ?2,
              claim_expires_at = ?3, updated_at = ?4
        WHERE id = (
          SELECT j.id FROM portable_application_verification_jobs j
          JOIN portable_application_imports i ON i.id = j.import_id
          LEFT JOIN runner_leases l ON l.id = j.lease_id
          ${trialClaim.join}
           WHERE j.status = 'queued'
             AND i.verification_status = 'pending'
             AND i.run_id IS j.run_id AND i.lease_id IS j.lease_id
             AND (
               j.lease_id IS NULL OR l.status = 'ready'
               ${trialClaim.branch}
               OR (l.id IS NULL AND ?7 = 1 AND i.session_kind = 'durable'
                 AND i.stopped_at IS NULL
                 AND EXISTS (${verificationRoutePredicate}))
             )
             -- Ordering, not a retry: a verifier may only claim once the Run it
             -- must observe is actually ready. Claiming a booting Run is what
             -- used to feed the relay a surface that was not there yet.
             AND (
               j.run_id IS NULL
               OR EXISTS (SELECT 1 FROM runs r
                           WHERE r.id = j.run_id AND r.status = 'ready')
             )
             AND (j.deadline_at IS NULL OR j.deadline_at > ?4)
           ORDER BY j.created_at ASC LIMIT 1
        ) AND status = 'queued'
        RETURNING id, import_id`,
    )
      .bind(
        body.agent_id,
        claimId,
        expiresAt,
        now.toISOString(),
        trialClaim.endpoint,
        DEFAULT_EXPORT_NAME,
        verificationEnabled ? 1 : 0,
      )
      .first<{ id: string; import_id: string }>();
    if (!claimed) return c.body(null, 204);
    const job = await c.env.DB.prepare(
      `SELECT i.bundle_id, i.bundle_sha256, i.selected_derivation_ref,
              j.run_id, j.lease_id, i.instance_snapshot_ref, j.deadline_at,
              b.size_bytes, r.execution_id,
              r.urls_json, l.execution_evidence_json, l.runner_id,
              l.run_id AS lease_run_id, l.command_json AS lease_command_json,
              b.validator_report_json
         FROM portable_application_imports i
         JOIN portable_application_verification_jobs j ON j.id = ?2
         JOIN capsule_bundles b ON b.id = i.bundle_id
         LEFT JOIN runs r ON r.id = j.run_id
         LEFT JOIN runner_leases l ON l.id = j.lease_id
        WHERE i.id = ?1 AND i.verification_status = 'pending'`,
    )
      .bind(claimed.import_id, claimed.id)
      .first<{
        bundle_id: string;
        bundle_sha256: string;
        selected_derivation_ref: string;
        run_id: string | null;
        lease_id: string | null;
        instance_snapshot_ref: string | null;
        deadline_at: string | null;
        size_bytes: number;
        execution_id: string | null;
        urls_json: string | null;
        execution_evidence_json: string | null;
        runner_id: string | null;
        lease_run_id: string | null;
        lease_command_json: string | null;
        validator_report_json: string;
      }>();
    if (!job) return c.json({ error: "runtime_verification_job_invalid" }, 409);
    const parsedReport = portableBundleVerificationReportSchema.safeParse(
      JSON.parse(job.validator_report_json),
    );
    const selectedRoute = parsedReport.success
      ? parsedReport.data.routes.find(
          (route) => route.derivation_ref === job.selected_derivation_ref,
        )
      : undefined;
    let endpoint: string | null = null;
    try {
      const urls = JSON.parse(job.urls_json ?? "[]") as Array<{
        kind?: unknown;
        url?: unknown;
      }>;
      endpoint =
        (urls.find(
          (entry) => entry.kind === "ready" && typeof entry.url === "string",
        )?.url as string | undefined) ?? null;
    } catch {
      endpoint = null;
    }
    let executionEvidence = null;
    if (job.execution_evidence_json) {
      const realization = selectedRoute?.realization;
      const native = realization === "native_oci_container";
      if (
        !realization ||
        (native &&
          !nativeVerificationLeaseMatches(
            job,
            selectedRoute.session_surface?.kind,
          ))
      )
        return c.json({ error: "runtime_execution_evidence_invalid" }, 409);
      try {
        executionEvidence = projectRuntimeVerificationEvidence(
          JSON.parse(job.execution_evidence_json),
          realization,
        );
      } catch {
        /* Invalid saved evidence is never sent as a Rust DTO. */
      }
      if (!executionEvidence)
        return c.json({ error: "runtime_execution_evidence_invalid" }, 409);
    }
    // Public fixed-TCP addresses this Run owns, named by logical Port, so the
    // hosted validator can observe TLS (ato.contract.tls@1). Only THIS Run's
    // bindings are named, and an empty list is stated rather than omitted.
    // A listener is named only while THIS Run's current lease owns it.
    const tcpEndpoints =
      job.run_id && job.lease_id
        ? await readRunFixedTcpEndpoints(
            createDb(c.env.DB),
            job.run_id,
            job.lease_id,
          )
        : [];
    return c.json({
      job: {
        job_id: claimed.id,
        claim_id: claimId,
        claim_expires_at: expiresAt,
        bundle_id: job.bundle_id,
        transport_digest: job.bundle_sha256,
        size_bytes: job.size_bytes,
        selected_derivation_ref: job.selected_derivation_ref,
        run_id: job.run_id,
        lease_id: job.lease_id,
        attempt_id: claimed.id,
        execution_id: job.execution_id,
        realization: selectedRoute?.realization ?? "static_web",
        endpoint,
        tcp_endpoints: tcpEndpoints,
        execution_evidence: executionEvidence,
        instance_snapshot_ref: job.instance_snapshot_ref,
        download_url: `/v1/capsule-bundles/runtime-verification-jobs/${claimed.id}/content`,
        observe_url: `/v1/capsule-bundles/runtime-verification-jobs/${claimed.id}/observe`,
        // The verifier needs no clock parsing of its own: the control plane
        // states how long this attempt may still be retried. `null` deadline
        // falls back to a conservative local cap.
        retry_budget_ms: job.deadline_at
          ? Math.max(0, Date.parse(job.deadline_at) - Date.now())
          : null,
      },
    });
  },
);

bundleValidatorRoutes.get(
  "/runtime-verification-jobs/:jobId/content",
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const object = await c.env.ARTIFACT_BUCKET.get(job.storage_key);
    if (!object) return c.json({ error: "bundle_missing" }, 409);
    return new Response(object.body, {
      headers: {
        "content-type": "application/vnd.ato.capsule",
        "cache-control": "private, no-store",
        "x-ato-transport-digest": job.bundle_sha256,
      },
    });
  },
);

function base64Bytes(bytes: Uint8Array): string {
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

type ClaimedPortableJob = NonNullable<Awaited<ReturnType<typeof claimedPortableVerificationJob>>>;

bundleValidatorRoutes.get(
  "/runtime-verification-jobs/:jobId/observe",
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const parsedReport = portableBundleVerificationReportSchema.safeParse(
      JSON.parse(job.validator_report_json),
    );
    if (!parsedReport.success) {
      return c.json({ error: "portable_bundle_report_invalid" }, 409);
    }
    const method = (c.req.query("method") ?? "GET").toUpperCase();
    const port = c.req.query("port") ?? "";
    const path = c.req.query("path") ?? "/";
    const selectedRoute = parsedReport.data.routes.find(
      (route) => route.derivation_ref === job.selected_derivation_ref,
    );
    // Native interaction never turns a PTY/RFB Surface into public HTTP.
    const privateObservation =
      selectedRoute?.realization === "native_oci_container" ||
      port !== parsedReport.data.surface.port;
    const declaredObservation = parsedReport.data.http_observations?.some(
      (observation) =>
        observation.port === port &&
        observation.method === method &&
        observation.path === path,
    );
    if (
      method !== "GET" ||
      (privateObservation && !declaredObservation) ||
      (parsedReport.data.http_observations && !declaredObservation)
    ) {
      return c.json({ error: "observation_out_of_profile" }, 422);
    }
    if (selectedRoute && selectedRoute.realization !== "static_web") {
      const sandboxObservation =
        await platformPorts().platformPlacement.observeSandboxSurface({
          c,
          job,
          observation: { port, method, path },
          realization: selectedRoute.realization,
          privateObservation,
        });
      if (sandboxObservation) return sandboxObservation;
      if (
        privateObservation &&
        !(selectedRoute.realization === "oci_service_group"
          ? selectedRoute.services?.some((service) =>
              service.ports.some(
                (endpoint) =>
                  endpoint.id === port && endpoint.exposure === "internal",
              ),
            )
          : selectedRoute.realization === "native_oci_container" &&
            selectedRoute.native_ports?.some(
              (endpoint) =>
                endpoint.id === port && endpoint.protocol === "ato.http@1",
            ))
      ) {
        return c.json({ error: "observation_out_of_profile" }, 422);
      }
      if (!job.run_id || !job.lease_id || !job.runner_id) {
        return c.json({ error: "runtime_execution_missing" }, 409);
      }
      let readyUrl: string | null = null;
      if (selectedRoute.realization === "native_oci_container") {
        // Native Runs expose a Surface URL, not a Web ready URL. The active
        // proxy binding retains the Runner ingress approved for this exact
        // Run and lease; never send a private probe through the public Surface.
        const binding = await c.env.DB.prepare(
          `SELECT upstream_url FROM app_proxy_bindings
            WHERE run_id = ?1 AND lease_id = ?2 AND runner_id = ?3
              AND state = 'active' AND upstream_kind = 'direct'
              AND (expires_at IS NULL OR expires_at > ?4)
            LIMIT 2`,
        ).bind(job.run_id, job.lease_id, job.runner_id, new Date().toISOString())
          .all<{ upstream_url: string | null }>();
        if (binding.results.length === 1) readyUrl = binding.results[0].upstream_url;
      } else try {
        const urls = JSON.parse(job.urls_json ?? "[]") as Array<{
          kind?: unknown;
          url?: unknown;
        }>;
        readyUrl =
          (urls.find(
            (entry) => entry.kind === "ready" && typeof entry.url === "string",
          )?.url as string | undefined) ?? null;
      } catch {
        readyUrl = null;
      }
      if (!readyUrl) return c.json({ error: "runtime_not_ready" }, 503, { "Retry-After": "1" });
      let target: URL;
      let base: URL;
      try {
        base = new URL(readyUrl);
        target = new URL(path, base);
      } catch {
        return c.json({ error: "observation_out_of_profile" }, 422);
      }
      if (
        !path.startsWith("/") ||
        target.origin !== base.origin ||
        !["http:", "https:"].includes(target.protocol)
      ) {
        return c.json({ error: "observation_out_of_profile" }, 422);
      }
      // The validator is authorized to observe this exact attempt. Carry the
      // same per-Run proof as the app proxy through the Runner's ingress gate.
      const assertion = privateObservation
        ? await mintRunnerObservationAssertion(c.env, {
            runId: job.run_id,
            leaseId: job.lease_id,
            runnerId: job.runner_id,
            port,
            path,
          })
        : await mintRunnerHttpAssertion(c.env, {
            runId: job.run_id,
            leaseId: job.lease_id,
            runnerId: job.runner_id,
          });
      if (privateObservation && !assertion)
        return c.json({ error: "observation_authorization_unavailable" }, 409);
      // The validator is not a bypass: a publicly ingressed Runner is observed
      // only with the freshly minted assertion, never with an unsigned probe.
      const forwarding = await resolveRunnerForwardAssertion(
        createDb(c.env.DB),
        { runnerId: job.runner_id, assertion },
      );
      if (!forwarding.ok) {
        return c.json({ error: "surface_assertion_unavailable" }, 503, {
          "Retry-After": "1",
        });
      }
      // The Run must be the thing the verifier is allowed to observe: ready,
      // not booting and not already stopped. A typed 409 is a verdict the agent
      // can report, where an uncaught 500 used to crash it.
      if (job.run_status !== null && job.run_status !== "ready") {
        return c.json(
          { error: "runtime_not_ready", run_status: job.run_status },
          409,
        );
      }
      // A surface that is briefly unreachable is NOT an app failure and NOT an
      // internal error: it is a retryable condition of the relay. A typed 503
      // keeps the verifier alive and keeps "could not observe" from being
      // recorded as "observed a failure".
      let response: Response;
      try {
        response = await fetch(target, {
          method: "GET",
          redirect: "manual",
          headers: {
            accept: "*/*",
            ...(forwarding.assertion
              ? { [RUN_HTTP_ASSERTION_HEADER]: forwarding.assertion }
              : {}),
          },
          signal: AbortSignal.timeout(5_000),
        });
      } catch {
        return c.json({ error: "surface_not_reachable" }, 503, {
          "Retry-After": "1",
        });
      }
      if ([502, 503, 504].includes(response.status)) {
        return c.json(
          { error: "surface_upstream_error", upstream_status: response.status },
          502,
          { "Retry-After": "1" },
        );
      }
      const responseBytes = new Uint8Array(await response.arrayBuffer());
      if (responseBytes.byteLength > 1024 * 1024) {
        return c.json({ error: "observation_body_too_large" }, 413);
      }
      return c.json({
        port,
        method,
        path,
        status: response.status,
        body_base64: base64Bytes(responseBytes),
        instance_id: job.instance_id,
      });
    }
    if (privateObservation)
      return c.json({ error: "observation_out_of_profile" }, 422);
    const [materialization] = await createDb(c.env.DB)
      .select()
      .from(capsuleStaticWebMaterializations)
      .where(eq(capsuleStaticWebMaterializations.id, job.materialization_id))
      .limit(1);
    if (
      !materialization?.manifestDigest ||
      materialization.status !== "ready"
    ) {
      return c.json({ error: "materialization_not_ready" }, 409);
    }
    const loaded = await loadInstanceManifest(
      c.env.STATIC_ARTIFACTS,
      materialization.manifestDigest,
    );
    if (!loaded.ok) return c.json({ error: loaded.code }, 409);
    const request = new Request(`https://portable.invalid${path}`, {
      method,
      headers: { accept: "*/*" },
    });
    const resolved = resolveInstanceFile(loaded.manifest, request, path);
    if (!resolved) {
      return c.json({ error: "observation_out_of_profile" }, 422);
    }
    let prepared: Awaited<ReturnType<typeof prepareInstanceAsset>>;
    try {
      prepared = await prepareInstanceAsset(
        c.env.STATIC_ARTIFACTS,
        resolved.file,
        loaded.manifest,
        materialization.manifestDigest,
        resolved.path,
      );
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === "static_web_blob_digest_mismatch"
      ) {
        return c.json({ error: error.message }, 409);
      }
      throw error;
    }
    if (!prepared) return c.json({ error: "static_web_blob_missing" }, 409);
    const responseBytes = new Uint8Array(
      await new Response(prepared.body).arrayBuffer(),
    );
    return c.json({
      port,
      method,
      path,
      status: 200,
      body_base64: base64Bytes(responseBytes),
      instance_id: job.instance_id,
    });
  },
);

/**
 * Actively verify that this attempt's slot ingress enforces the app-proxy
 * assertion, and store the structured result against the attempt. Only the
 * verifier holding this attempt's claim may ask for it: the probe mints real
 * assertions for the Run it is observing.
 *
 * The record is written even when the probe fails, and when there is no
 * directly reachable slot URL (`not_applicable`), so the publication gate can
 * never mistake "not probed" for "proven".
 */
bundleValidatorRoutes.post(
  "/runtime-verification-jobs/:jobId/ingress-protection",
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const sandboxIngress =
      await platformPorts().platformPlacement.sandboxIngressResponse({ c, job });
    if (sandboxIngress) return sandboxIngress;
    if (!job.run_id || !job.lease_id || !job.runner_id)
      return c.json({ error: "runtime_execution_missing" }, 409);
    const parsedReport = portableBundleVerificationReportSchema.safeParse(
      JSON.parse(job.validator_report_json),
    );
    if (!parsedReport.success)
      return c.json({ error: "portable_bundle_report_invalid" }, 409);
    const result = await verifyPortableIngressProtection(c.env, {
      runId: job.run_id,
      leaseId: job.lease_id,
      runnerId: job.runner_id,
      urlsJson: job.urls_json,
      surfacePath: parsedReport.data.surface.path,
    });
    const saved = await savePortableVerificationEvidence(c.env.DB, {
      jobId: job.id,
      kind: "ingress_protection",
      status: result.status,
      bundleSha256: job.bundle_sha256,
      runId: job.run_id,
      leaseId: job.lease_id,
      runnerId: job.runner_id,
      runnerBuild: await runnerAgentVersion(c.env.DB, job.runner_id),
      document: result.document,
    });
    return c.json({
      evidence_status: result.status,
      sha256: saved.sha256,
      checks: result.document.checks,
    });
  },
);

/**
 * Receive the real-operation evidence for this attempt from the authenticated
 * verifier. Values, secrets and addresses are not part of the contract: only
 * step ids, outcomes and typed codes are accepted, so there is nothing to
 * redact later. The submission is checked against the attempt's bundle, Run,
 * lease and the Runner's currently deployed agent version before it is stored.
 */
bundleValidatorRoutes.post(
  "/runtime-verification-jobs/:jobId/operation-evidence",
  zValidator("json", portableOperationEvidenceInputSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    if (!job.run_id || !job.lease_id || !job.runner_id)
      return c.json({ error: "runtime_execution_missing" }, 409);
    const body = c.req.valid("json");
    if (body.bundle_sha256 !== job.bundle_sha256)
      return c.json({ error: "evidence_bundle_mismatch" }, 409);
    if (body.run_id !== job.run_id || body.lease_id !== job.lease_id)
      return c.json({ error: "evidence_run_mismatch" }, 409);
    if (body.runner_id !== job.runner_id)
      return c.json({ error: "evidence_runner_mismatch" }, 409);
    const lease = await c.env.DB.prepare(
      "SELECT run_id, runner_id, status FROM runner_leases WHERE id = ?1",
    )
      .bind(job.lease_id)
      .first<{ run_id: string; runner_id: string; status: string }>();
    if (
      !lease ||
      lease.run_id !== job.run_id ||
      lease.runner_id !== job.runner_id
    )
      return c.json({ error: "evidence_run_mismatch" }, 409);
    const build = await runnerAgentVersion(c.env.DB, job.runner_id);
    if (!build) return c.json({ error: "runner_build_unverifiable" }, 409);
    if (build !== body.runner_build)
      return c.json({ error: "runner_build_mismatch" }, 409);
    const outcome = body.steps.every((step) => step.status === "passed")
      ? "passed"
      : "failed";
    const saved = await savePortableVerificationEvidence(c.env.DB, {
      jobId: job.id,
      kind: "operation",
      status: outcome,
      bundleSha256: job.bundle_sha256,
      runId: job.run_id,
      leaseId: job.lease_id,
      runnerId: job.runner_id,
      runnerBuild: build,
      document: {
        schema: "ato.portable-operation-evidence/1",
        bundle_sha256: job.bundle_sha256,
        run_id: job.run_id,
        lease_id: job.lease_id,
        runner_id: job.runner_id,
        runner_build: build,
        steps: body.steps,
        outcome,
      },
    });
    return c.json({ evidence_status: outcome, sha256: saved.sha256 });
  },
);

bundleValidatorRoutes.post(
  "/runtime-verification-jobs/:jobId/fail",
  zValidator(
    "json",
    z
      .object({
        // A short, typed reason a log and a wake can act on. Free text is
        // bounded and never used as a code.
        code: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        message: z.string().trim().max(500).optional(),
      })
      .strict(),
  ),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const body = c.req.valid("json");
    // Terminalize the attempt with the SAME receipt and `interrupted` kind
    // reconciliation writes: the app was never observed, so a wake may start a
    // fresh attempt, and the user is not told its Contract failed.
    const reported = await failPortableAttemptFromAgent(c.env.DB, {
      importId: job.import_id,
      bundleId: job.bundle_id,
      bundleSha256: job.bundle_sha256,
      rootContractRef: job.root_contract_ref,
      selectedDerivationRef: job.selected_derivation_ref,
      runId: job.run_id,
      leaseId: job.lease_id,
      code: body.code,
      message: body.message,
    });
    if (!reported) return c.json({ error: "attempt_not_pending" }, 409);
    return c.json({ reported: true });
  },
);

bundleValidatorRoutes.post(
  "/runtime-verification-jobs/:jobId/ack",
  zValidator("json", portableVerificationAckSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedPortableVerificationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const receipt = c.req.valid("json").receipt;
    const rawReport = JSON.parse(job.validator_report_json) as Record<
      string,
      unknown
    >;
    const parsedReport =
      portableBundleVerificationReportSchema.safeParse(rawReport);
    if (!parsedReport.success) {
      return c.json({ error: "portable_bundle_report_invalid" }, 409);
    }
    const route = parsedReport.data.routes.find(
      (candidate) => candidate.derivation_ref === job.selected_derivation_ref,
    );
    let sandboxRouteId: string | null = null;
    const sandboxGate = (await platformPorts().platformPlacement.sandboxJobGate({
      env: c.env,
      job,
      realization: route?.realization,
    })) as { ok: true; routeId: string; durable: boolean } | { ok: false } | null;
    if (sandboxGate && !sandboxGate.ok) return c.json({ error: "fenced" }, 409);
    const durable = sandboxGate?.ok ? sandboxGate.durable : false;
    if (sandboxGate?.ok) sandboxRouteId = sandboxGate.routeId;
    let readyEvidence: unknown;
    // An absent legacy observation differs from a present, invalid one. The
    // latter must never erase a display requirement when a receipt omits it.
    let readyEvidenceValid = job.execution_evidence_json == null;
    let readyHasDisplay = false;
    let displayLeaseMatches = false;
    try {
      const separated = splitRuntimeReadyEvidence(
        JSON.parse(job.execution_evidence_json ?? "null"),
      );
      readyEvidence = separated?.execution ?? null;
      readyEvidenceValid =
        job.execution_evidence_json == null || separated !== null;
      const services = (readyEvidence as { services?: unknown } | null)
        ?.services;
      readyHasDisplay =
        Array.isArray(services) &&
        services.some((service) => service?.name === "native-display");
      displayLeaseMatches = nativeVerificationLeaseMatches(job, "pixel_stream");
    } catch {
      /* Malformed saved evidence cannot authorize a display receipt. */
    }
    const receiptHasDisplay =
      receipt.execution?.services?.some(
        (service) => service.name === "native-display",
      ) === true;
    const nativeDisplayMatches =
      !(receiptHasDisplay || readyHasDisplay) ||
      (route?.realization === "native_oci_container" &&
        route.session_surface?.kind === "pixel_stream" &&
        displayLeaseMatches &&
        receipt.execution !== undefined &&
        nativeDisplayReceiptMatchesReady(receipt.execution, readyEvidence));
    // origin/stg computed the identity/execution bindings inline here; the
    // shared acceptance decision below performs the same checks
    // (identity_mismatch / execution_mismatch) plus the observation rule, so
    // the merge keeps the single evaluator instead of duplicating them.
    const decision = evaluatePortableVerificationAck({
      receipt,
      report: parsedReport.data,
      job: {
        id: job.id,
        run_id: job.run_id,
        lease_id: job.lease_id,
        bundle_sha256: job.bundle_sha256,
        root_contract_ref: job.root_contract_ref,
        selected_derivation_ref: job.selected_derivation_ref,
      },
      declaresRequirementIds: Object.prototype.hasOwnProperty.call(
        rawReport,
        "requirement_ids",
      ),
    });
    const verified =
      decision.verified && readyEvidenceValid && nativeDisplayMatches;
    const now = new Date().toISOString();
    const canonicalReceipt = canonicalJson(receipt);
    // The catalogue side records for this receipt are resolved before the
    // batch is built, so core can spread them at their fixed position inside
    // it: on the hosted platform the statements still commit atomically and in
    // the same order as before.
    const verificationRecorded =
      await platformPorts().listing.verificationRecorded(
        c.env.DB,
        job.id,
        verified,
        now,
      );
    // Resolved before the batch is built: the platform placement's pending
    // verification route is SQL, and a self-hosted installation selects none.
    const verificationRoutePredicate =
      await platformPorts().platformPlacement.verificationRoutePredicate(
        "portable_application_imports.instance_id",
        "?6",
        "?7",
      );
    // The trial placement's own ack condition is SQL the port answers before
    // the batch is built; an installation without one evaluates false.
    const trialAckCondition =
      await platformPorts().anonymousTrial.verificationAckCondition();
    const platformVerificationStatements = durable
      ? await platformPorts().platformPlacement.verificationStatements(
          c.env.DB,
          { job, sandboxRouteId, verified, now },
        )
      : [];
    const [importWrite] = await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE portable_application_imports
            SET verification_status = ?2, verification_receipt_json = ?3,
                verified_at = ?4,
                verification_failure_kind = ?5,
                attempt_deadline_at = NULL,
                last_verified_receipt_json = CASE WHEN ?2 = 'verified'
                  THEN ?3 ELSE last_verified_receipt_json END,
                last_verified_at = CASE WHEN ?2 = 'verified'
                  THEN ?4 ELSE last_verified_at END,
                last_verified_run_id = CASE WHEN ?2 = 'verified'
                  THEN run_id ELSE last_verified_run_id END,
                last_verified_lease_id = CASE WHEN ?2 = 'verified'
                  THEN lease_id ELSE last_verified_lease_id END,
                updated_at = ?4
          WHERE id = ?1 AND verification_status = 'pending'
            AND run_id IS ?6 AND lease_id IS ?7
            AND (
              ?8 IS NULL OR (?9 = 0 AND (
                ${trialAckCondition}
              )) OR (?9 = 1 AND session_kind = 'durable' AND stopped_at IS NULL
                AND ?8 IN (${verificationRoutePredicate}))
            )
            AND (
              (NOT EXISTS (SELECT 1 FROM formation_portable_candidates c
                JOIN formation_jobs j ON j.id=c.job_id
                WHERE c.bundle_id=portable_application_imports.bundle_id
                  AND c.derivation_ref=portable_application_imports.selected_derivation_ref
                  AND json_extract(j.job_json,'$.policy.private_isolated')=1)
               AND NOT EXISTS (SELECT 1 FROM capsule_bundles b
                 WHERE b.id=portable_application_imports.bundle_id
                   AND b.storage_key LIKE 'capsule-bundles/formation/%'
                   AND NOT EXISTS (SELECT 1 FROM formation_portable_candidates c
                     WHERE c.bundle_id=b.id AND c.derivation_ref=portable_application_imports.selected_derivation_ref)))
              OR EXISTS (SELECT 1 FROM formation_portable_candidates c
                JOIN formation_jobs j ON j.id=c.job_id
                JOIN private_process_admissions p ON p.job_id=j.id AND p.compute_id=j.compute_id
                JOIN runner_leases l ON l.id=portable_application_imports.lease_id
                  AND l.run_id=portable_application_imports.run_id AND l.status='ready' AND l.stop_requested_at IS NULL
                WHERE c.bundle_id=portable_application_imports.bundle_id
                  AND c.derivation_ref=portable_application_imports.selected_derivation_ref
                  AND p.owner_user_id=portable_application_imports.owner_user_id AND p.revoked_at IS NULL
                  AND j.id=COALESCE(portable_application_imports.private_formation_job_id, json_extract(l.command_json, '$.private_admission_job_id'))
                  AND j.requested_by_user_id=p.owner_user_id AND j.status='succeeded'
                  AND json_extract(j.job_json,'$.policy.private_isolated')=1
                  AND json_extract(j.job_json,'$.policy.network')='denied'
                  AND json_extract(j.job_json,'$.source.expected_archive_digest')=p.archive_digest
                  AND json_extract(j.job_json,'$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id))
            )`,
      ).bind(
        job.import_id,
        verified ? "verified" : "failed",
        canonicalReceipt,
        now,
        verified ? null : "unsatisfied",
        job.run_id,
        job.lease_id,
        sandboxRouteId,
        durable ? 1 : 0,
      ),
      c.env.DB.prepare(
        `UPDATE portable_application_verification_jobs
            SET status = ?2, verification_receipt_json = ?3,
                completed_at = ?4, updated_at = ?4
          WHERE id = ?1 AND status = 'claimed'
            AND EXISTS (
              SELECT 1 FROM portable_application_imports i
               WHERE i.id = portable_application_verification_jobs.import_id
                 AND i.run_id IS portable_application_verification_jobs.run_id
                 AND i.lease_id IS portable_application_verification_jobs.lease_id
                 AND i.verification_receipt_json = ?3
                 AND i.verification_status = CASE WHEN ?2='completed' THEN 'verified' ELSE 'failed' END
            )`,
      ).bind(job.id, verified ? "completed" : "failed", canonicalReceipt, now),
      ...verificationRecorded,
      ...platformVerificationStatements,
    ]);
    if ((importWrite.meta?.changes ?? 0) === 0) {
      // The attempt this job was minted for is gone — a newer attempt owns
      // the import. The job's receipt stays as its own audit evidence, but
      // the claim is released so nothing waits on it.
      await c.env.DB.prepare(
        `UPDATE portable_application_verification_jobs
            SET status = 'failed', completed_at = ?2, updated_at = ?2
          WHERE id = ?1 AND status = 'claimed'`,
      )
        .bind(job.id, now)
        .run();
      return c.json({ error: "attempt_superseded" }, 409);
    }
    // PR5: project the execution image(s) this ALREADY-VERIFIED receipt names
    // into the runtime image index. `verified` above is the existing decision;
    // nothing is re-validated here and a failed ack writes no rows. The index
    // is a read model: a failure to write it must not turn a successful
    // verification into a 500, so it is logged and the ack stands (a later
    // backfill can recover the row; no receipt is lost).
    if (verified) {
      try {
        const placement = await runtimeImageInstanceIdentity(
          c.env.DB,
          job.instance_id,
        );
        const imageRows = await runtimeImageRowsFromReceipt({
          receipt,
          origin: {
            originKind: "hosted_run_verification",
            originId: job.import_id,
            attemptId: job.id,
            contractRef: job.root_contract_ref,
            derivationRef: job.selected_derivation_ref,
            fullySatisfied: verified,
            observedAt: now,
            runId: job.run_id,
            leaseId: job.lease_id,
            ...placement,
          },
        });
        const statement = runtimeImageInsertStatement(c.env.DB, imageRows);
        if (statement) await statement.run();
      } catch (error) {
        console.error(
          "RUNTIME_IMAGE_INDEX_WRITE_ERROR",
          JSON.stringify({
            import_id: job.import_id,
            verification_job_id: job.id,
            error: error instanceof Error ? error.message : String(error),
          }),
        );
      }
    }
    return c.json({ verification_status: verified ? "verified" : "failed" });
  },
);

bundleValidatorRoutes.get("/validation-jobs/:jobId/content", async (c) => {
  const authFailure = requireValidator(c);
  if (authFailure) return authFailure;
  const job = await claimedValidationJob(c);
  if (!job) return c.json({ error: "fenced" }, 409);
  const object = await c.env.ARTIFACT_BUCKET.get(job.storage_key);
  if (!object) return c.json({ error: "bundle_missing" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/vnd.ato.capsule",
      "cache-control": "private, no-store",
      "x-ato-transport-digest": job.transport_digest,
    },
  });
});

bundleValidatorRoutes.put("/validation-jobs/:jobId/blobs/:digest", async (c) => {
  const authFailure = requireValidator(c);
  if (authFailure) return authFailure;
  const job = await claimedValidationJob(c);
  if (!job) return c.json({ error: "fenced" }, 409);
  const expected = c.req.param("digest");
  if (!/^sha256:[0-9a-f]{64}$/.test(expected)) {
    return c.json({ error: "invalid_digest" }, 400);
  }
  const bytes = await c.req.arrayBuffer();
  if (bytes.byteLength > 64 * 1024 * 1024) {
    return c.json({ error: "blob_too_large" }, 413);
  }
  if ((await sha256Ref(bytes)) !== expected) {
    return c.json({ error: "blob_digest_mismatch" }, 409);
  }
  const artifact = artifactDescriptor({ kind: "blob", digest: expected });
  // The bytes were just proven to hash to the content address, so an object
  // already at this key may be repaired to the data-plane metadata instead of
  // failing the validation job: pre-contract writers stored the same bytes
  // without `schema`/`sha256`, and a shared license/asset blob can then never
  // validate again. Bytes are never replaced.
  const stored = await writeStoredArtifact(
    c.env.STATIC_ARTIFACTS,
    artifact,
    bytes,
    { repairLegacyMetadata: true },
  );
  if (stored.ok && stored.repaired) {
    console.info(
      "[ato-store] static blob metadata repaired",
      JSON.stringify({ digest: expected, bundle_id: job.bundle_id }),
    );
  }
  if (!stored.ok) {
    return c.json(
      { error: `blob_${stored.reason}` },
      stored.reason === "digest_mismatch" ? 409 : 500,
    );
  }
  const key = artifact.key;
  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `INSERT INTO static_web_blobs (
         digest, r2_key, size_bytes, schema, status, upload_owner_job_id,
         upload_generation, verified_at, created_at, updated_at
       ) VALUES (?1, ?2, ?3, 'ato.static-blob/v1', 'verified', ?4, 1, ?5, ?5, ?5)
       ON CONFLICT(digest) DO UPDATE SET
         status = 'verified', verified_at = excluded.verified_at,
         last_error = NULL, updated_at = excluded.updated_at`,
  )
    .bind(expected, key, bytes.byteLength, job.id, now)
    .run();
  return c.json({ digest: expected, size_bytes: bytes.byteLength });
});

// The workspace artifact is a tar of the validated tree. A portable workspace
// may be larger than the inline Base64 field on the acknowledgement allows, so
// the validator may upload the bytes first and then ack without that field.
// The bytes are content-addressed by their SHA-256 and fenced to the job that
// claimed the bundle; the ack only proves the address it already stored.
bundleValidatorRoutes.put("/validation-jobs/:jobId/workspace", async (c) => {
  const authFailure = requireValidator(c);
  if (authFailure) return authFailure;
  const job = await claimedValidationJob(c);
  if (!job) return c.json({ error: "fenced" }, 409);
  const expected = c.req.header("x-ato-workspace-digest") ?? "";
  if (!/^sha256:[0-9a-f]{64}$/.test(expected)) {
    return c.json({ error: "invalid_digest" }, 400);
  }
  const bytes = await c.req.arrayBuffer();
  if (bytes.byteLength > WORKSPACE_ARTIFACT_MAX_BYTES) {
    return c.json({ error: "workspace_too_large" }, 413);
  }
  if (bytes.byteLength === 0) {
    return c.json({ error: "workspace_empty" }, 400);
  }
  if ((await sha256Ref(bytes)) !== expected) {
    return c.json({ error: "blob_digest_mismatch" }, 409);
  }
  await c.env.ARTIFACT_BUCKET.put(stateArtifactR2Key(expected), bytes, {
    httpMetadata: { contentType: "application/octet-stream" },
    customMetadata: {
      schema: WORKSPACE_ARTIFACT_SCHEMA,
      sha256: expected,
      bundle_id: job.bundle_id,
      job_id: job.id,
      upload_protocol: "claim-marker-v1",
    },
  });
  const markerKey = await workspaceUploadMarkerKey(job, expected);
  await c.env.ARTIFACT_BUCKET.put(markerKey, "", {
    customMetadata: {
      schema: WORKSPACE_UPLOAD_MARKER_SCHEMA,
      sha256: expected,
      bundle_id: job.bundle_id,
      job_id: job.id,
      size_bytes: String(bytes.byteLength),
    },
  });
  return c.json({ digest: expected, size_bytes: bytes.byteLength });
});

bundleValidatorRoutes.put(
  "/validation-jobs/:jobId/snapshot-blobs/:digest",
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedValidationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const expected = c.req.param("digest");
    if (!/^sha256:[0-9a-f]{64}$/.test(expected)) {
      return c.json({ error: "invalid_digest" }, 400);
    }
    const bytes = await c.req.arrayBuffer();
    if (bytes.byteLength > 64 * 1024 * 1024) {
      return c.json({ error: "blob_too_large" }, 413);
    }
    if ((await sha256Ref(bytes)) !== expected) {
      return c.json({ error: "blob_digest_mismatch" }, 409);
    }
    await c.env.STATIC_ARTIFACTS.put(
      portableSnapshotBlobR2Key(job.bundle_id, expected),
      bytes,
      {
        httpMetadata: { contentType: "application/octet-stream" },
        customMetadata: {
          schema: PORTABLE_SNAPSHOT_BLOB_SCHEMA,
          sha256: expected,
          bundle_id: job.bundle_id,
        },
      },
    );
    return c.json({ digest: expected, size_bytes: bytes.byteLength });
  },
);

const WORKSPACE_ARTIFACT_SCHEMA = "ato.workspace-artifact/v1";
const WORKSPACE_UPLOAD_MARKER_SCHEMA = "ato.workspace-upload-marker/v1";

async function workspaceUploadMarkerKey(
  job: { id: string; claim_id: string },
  digest: string,
): Promise<string> {
  const claimBytes = new TextEncoder().encode(job.claim_id);
  const claimDigest = await sha256Ref(claimBytes.buffer as ArrayBuffer);
  return `capsule-bundles/v1/workspace-uploads/${encodeURIComponent(job.id)}/${claimDigest.slice(7)}/${digest.slice(7)}`;
}

/** Mirrors the R2 limits the inline workspace transport already accepted. */
const WORKSPACE_ARTIFACT_MAX_BYTES = 64 * 1024 * 1024;

async function workspaceArtifactStoredByJob(
  env: AppEnv["Bindings"],
  job: { id: string; bundle_id: string; claim_id: string },
  digest: string,
): Promise<boolean> {
  const object = await env.ARTIFACT_BUCKET.head(stateArtifactR2Key(digest));
  if (!object) return false;
  const marker = await env.ARTIFACT_BUCKET.head(
    await workspaceUploadMarkerKey(job, digest),
  );
  if (marker) {
    return (
      marker.customMetadata?.schema === WORKSPACE_UPLOAD_MARKER_SCHEMA &&
      marker.customMetadata?.sha256 === digest &&
      marker.customMetadata?.bundle_id === job.bundle_id &&
      marker.customMetadata?.job_id === job.id &&
      marker.customMetadata?.size_bytes === String(object.size)
    );
  }
  // Preserve in-flight uploads produced before claim-scoped markers existed.
  return (
    object.customMetadata?.upload_protocol !== "claim-marker-v1" &&
    object.customMetadata?.schema === WORKSPACE_ARTIFACT_SCHEMA &&
    object.customMetadata?.sha256 === digest &&
    object.customMetadata?.bundle_id === job.bundle_id &&
    object.customMetadata?.job_id === job.id
  );
}

async function finalizePortableBundle(
  c: Context<AppEnv>,
  job: NonNullable<Awaited<ReturnType<typeof claimedValidationJob>>>,
  report: PortableBundleVerificationReport,
): Promise<Response> {
  if (
    job.format_version !== report.format_version ||
    job.profile !== report.profile
  ) {
    if (
      !(await markRejected(
        c.env,
        job.bundle_id,
        job.id,
        "unsupported_profile",
        job.claim_id,
      ))
    )
      return c.json({ error: "fenced" }, 409);
    return c.json({ validation_status: "rejected" });
  }
  if (job.claimed_parent_root) {
    if (
      !(await markRejected(
        c.env,
        job.bundle_id,
        job.id,
        "unsupported_profile",
        job.claim_id,
      ))
    )
      return c.json({ error: "fenced" }, 409);
    return c.json({ validation_status: "rejected" });
  }
  const uniqueDerivations = new Set(report.derivation_refs);
  const routeRefs = new Set(report.routes.map((route) => route.derivation_ref));
  if (
    uniqueDerivations.size !== report.derivation_refs.length ||
    report.derivation_refs.some(
      (reference, index) =>
        index > 0 && report.derivation_refs[index - 1] >= reference,
    ) ||
    !report.workspace ||
    report.routes.length !== report.derivation_refs.length ||
    routeRefs.size !== report.routes.length ||
    report.routes.some(
      (route) =>
        !uniqueDerivations.has(route.derivation_ref) ||
        route.port !== report.surface.port,
    ) ||
    (report.static_derivation_ref == null) !== (report.artifact == null) ||
    (report.static_derivation_ref != null &&
      (!uniqueDerivations.has(report.static_derivation_ref) ||
        !report.surface.artifact_ref ||
        !report.surface.entry ||
        report.surface.spa_fallback == null ||
        !report.routes.some(
          (route) =>
            route.derivation_ref === report.static_derivation_ref &&
            route.realization === "static_web",
        )))
  ) {
    if (
      !(await markRejected(
        c.env,
        job.bundle_id,
        job.id,
        "invalid_contract",
        job.claim_id,
      ))
    )
      return c.json({ error: "fenced" }, 409);
    return c.json({ validation_status: "rejected" });
  }
  if (report.bundle_sha256 !== job.transport_digest) {
    if (
      !(await markRejected(
        c.env,
        job.bundle_id,
        job.id,
        "hash_mismatch",
        job.claim_id,
      ))
    )
      return c.json({ error: "fenced" }, 409);
    return c.json({ validation_status: "rejected" });
  }
  const instanceSnapshot =
    report.format_version === 4 ? report.instance_snapshot : undefined;
  if (instanceSnapshot) {
    const resourcesSorted = instanceSnapshot.resources.every(
      (resource, index) =>
        index === 0 ||
        instanceSnapshot.resources[index - 1].slot < resource.slot,
    );
    const assetsSorted = instanceSnapshot.assets.every(
      (asset, index) =>
        index === 0 || instanceSnapshot.assets[index - 1].alias < asset.alias,
    );
    if (
      (!instanceSnapshot.resources.length && !instanceSnapshot.assets.length) ||
      !resourcesSorted ||
      !assetsSorted
    ) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "invalid_contract",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    const content = [...instanceSnapshot.resources, ...instanceSnapshot.assets];
    for (const item of content) {
      const object = await c.env.STATIC_ARTIFACTS.head(
        portableSnapshotBlobR2Key(job.bundle_id, item.content_ref),
      );
      if (
        !object ||
        object.size !== item.size ||
        object.customMetadata?.schema !== PORTABLE_SNAPSHOT_BLOB_SCHEMA ||
        object.customMetadata?.sha256 !== item.content_ref ||
        object.customMetadata?.bundle_id !== job.bundle_id
      ) {
        if (
          !(await markRejected(
            c.env,
            job.bundle_id,
            job.id,
            "artifact_mismatch",
            job.claim_id,
          ))
        )
          return c.json({ error: "fenced" }, 409);
        return c.json({ validation_status: "rejected" });
      }
    }
  }
  const workspaceDigest = report.workspace.artifact_digest;
  if (report.workspace.artifact_base64) {
    let workspaceBytes: Uint8Array;
    try {
      const binary = atob(report.workspace.artifact_base64);
      workspaceBytes = Uint8Array.from(binary, (character) =>
        character.charCodeAt(0),
      );
    } catch {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    if (
      (await sha256Ref(workspaceBytes.buffer as ArrayBuffer)) !==
      workspaceDigest
    ) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    await c.env.ARTIFACT_BUCKET.put(
      stateArtifactR2Key(workspaceDigest),
      workspaceBytes,
      {
        httpMetadata: { contentType: "application/octet-stream" },
        customMetadata: {
          schema: WORKSPACE_ARTIFACT_SCHEMA,
          sha256: workspaceDigest,
          bundle_id: job.bundle_id,
          job_id: job.id,
        },
      },
    );
  } else if (
    !(await workspaceArtifactStoredByJob(c.env, job, workspaceDigest))
  ) {
    // A workspace larger than the inline Base64 cap is uploaded as bytes by
    // the validator before the ack. Accept it only when this job stored the
    // exact content address; the bytes are never re-read into memory here.
    if (
      !(await markRejected(
        c.env,
        job.bundle_id,
        job.id,
        "artifact_mismatch",
        job.claim_id,
      ))
    )
      return c.json({ error: "fenced" }, 409);
    return c.json({ validation_status: "rejected" });
  }

  const batchClaimId = crypto.randomUUID();
  const staticStatements: D1PreparedStatement[] = [];
  let materializationId: string | null = null;
  if (report.artifact && report.static_derivation_ref) {
    let manifestText: string;
    try {
      const binary = atob(report.artifact.manifest_base64);
      const bytes = Uint8Array.from(binary, (character) =>
        character.charCodeAt(0),
      );
      manifestText = new TextDecoder("utf-8", {
        fatal: true,
        ignoreBOM: false,
      }).decode(bytes);
    } catch {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    const parsed = await parseStaticWebManifest(
      manifestText,
      report.artifact.manifest_digest,
    );
    if (!parsed.ok) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    const manifest = parsed.manifest;
    if (
      manifest.materialization_id !== `portable_${job.bundle_id}` ||
      manifest.entry_path !== report.surface.entry ||
      manifest.routing.spa_fallback !== report.surface.spa_fallback ||
      report.artifact.file_count !== report.artifact.files.length ||
      report.artifact.total_size !==
        report.artifact.files.reduce((sum, file) => sum + file.size, 0)
    ) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    const reportedFiles = new Map(
      report.artifact.files.map((file) => [file.path, file]),
    );
    if (
      reportedFiles.size !== Object.keys(manifest.files).length ||
      Object.entries(manifest.files).some(([path, file]) => {
        const reported = reportedFiles.get(path);
        return (
          !reported ||
          reported.digest !== file.blob ||
          reported.size !== file.size ||
          reported.media_type !== file.media_type
        );
      })
    ) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          "artifact_mismatch",
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    for (const file of report.artifact.files) {
      const object = await c.env.STATIC_ARTIFACTS.head(blobR2Key(file.digest));
      if (
        !object ||
        object.size !== file.size ||
        object.customMetadata?.schema !== "ato.static-blob/v1" ||
        object.customMetadata?.sha256 !== file.digest
      ) {
        if (
          !(await markRejected(
            c.env,
            job.bundle_id,
            job.id,
            "artifact_mismatch",
            job.claim_id,
          ))
        )
          return c.json({ error: "fenced" }, 409);
        return c.json({ validation_status: "rejected" });
      }
    }
    await c.env.STATIC_ARTIFACTS.put(
      manifestR2Key(report.artifact.manifest_digest),
      manifestText,
      {
        httpMetadata: { contentType: "application/json" },
        customMetadata: {
          schema: "ato.static-web-manifest/v1",
          sha256: report.artifact.manifest_digest,
        },
      },
    );
    materializationId = manifest.materialization_id;
    const now = new Date().toISOString();
    staticStatements.push(
      c.env.DB.prepare(
        `INSERT OR IGNORE INTO capsule_static_web_materializations (
         id, capsule_id, capsule_revision_id, build_config_revision_id,
         build_attempt_id, producer_job_id, producer_generation,
         closure_digest, target_label, profile, plan_digest,
         producer_contract_version, manifest_digest, manifest_r2_key,
         entry_path, file_count, total_size_bytes, status, created_at,
         ready_at, updated_at
       ) SELECT ?1, ?2, ?3, ?4, ?5, ?5, 1, ?6, ?7, ?8, ?9, ?8,
                 ?10, ?11, ?12, ?13, ?14, 'ready', ?15, ?15, ?15
         WHERE EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
           WHERE id = ?5 AND status = 'claimed' AND claim_id = ?16)`,
      ).bind(
        materializationId,
        `portable:${job.bundle_id}`,
        `portable:${job.bundle_id}`,
        report.application_ref,
        job.id,
        report.surface.artifact_ref,
        report.surface.id,
        report.profile,
        report.static_derivation_ref,
        report.artifact.manifest_digest,
        manifestR2Key(report.artifact.manifest_digest),
        manifest.entry_path,
        report.artifact.file_count,
        report.artifact.total_size,
        now,
        batchClaimId,
      ),
    );
    // A static tree can contain several paths with identical bytes (HexGL
    // ships textures/ and textures.full/ copies). The blobs table is keyed by
    // (materialization_id, digest), so insert each distinct digest once;
    // file_count still records the per-path manifest count. OR IGNORE keeps a
    // re-delivered ack idempotent after a lost response.
    const staticBlobs = new Map<string, { digest: string; size: number }>();
    for (const file of report.artifact.files) {
      staticBlobs.set(file.digest, { digest: file.digest, size: file.size });
    }
    staticStatements.push(
      ...[...staticBlobs.values()].map((blob) =>
        c.env.DB.prepare(
          `INSERT OR IGNORE INTO static_web_materialization_blobs
           (materialization_id, digest, size_bytes)
           SELECT ?1, ?2, ?3 WHERE EXISTS (
             SELECT 1 FROM capsule_bundle_validation_jobs
             WHERE id = ?4 AND status = 'claimed' AND claim_id = ?5)`,
        ).bind(materializationId, blob.digest, blob.size, job.id, batchClaimId),
      ),
    );
  }
  const now = new Date().toISOString();
  const persistedReport = {
    ...report,
    workspace: {
      tree_ref: report.workspace.tree_ref,
      artifact_digest: report.workspace.artifact_digest,
      file_count: report.workspace.file_count,
      total_size: report.workspace.total_size,
    },
  };
  const portableExport = await c.env.DB.prepare(
    `SELECT id, capture_manifest_json
       FROM portable_application_export_jobs
      WHERE output_bundle_id = ?1 AND status = 'validating'`,
  )
    .bind(job.bundle_id)
    .first<{ id: string; capture_manifest_json: string | null }>();
  const statements = [
    acquireValidationBatchClaim(c.env.DB, job.id, job.claim_id, batchClaimId),
    ...staticStatements,
    c.env.DB.prepare(
      `UPDATE capsule_bundles SET
         validation_status = 'ready', format_version = ?11, profile = ?2,
         root_computation_ref = NULL, root_contract_ref = ?3,
         application_ref = ?4, derivation_refs_json = ?5,
         validator_report_json = ?6, object_count = ?7, decoded_size = ?8,
         required_bindings_json = ?10,
         rejection_code = NULL, validated_at = ?9, updated_at = ?9
       WHERE id = ?1 AND validation_status = 'validating'
         AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
           WHERE id = ?12 AND status = 'claimed' AND claim_id = ?13)`,
    ).bind(
      job.bundle_id,
      report.profile,
      report.root_contract_ref,
      report.application_ref,
      JSON.stringify(report.derivation_refs),
      canonicalJson(persistedReport),
      report.object_count,
      report.decoded_size,
      now,
      JSON.stringify(
        report.required_bindings
          .filter((binding) => binding.required)
          .map(({ id, protocol }) => ({
            id,
            schema: protocol,
          })),
      ),
      report.format_version,
      job.id,
      batchClaimId,
    ),
    c.env.DB.prepare(
      `UPDATE portable_application_export_jobs
          SET status = 'ready', completed_at = ?2, updated_at = ?2
        WHERE output_bundle_id = ?1 AND status = 'validating'
          AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
            WHERE id = ?3 AND status = 'claimed' AND claim_id = ?4)`,
    ).bind(job.bundle_id, now, job.id, batchClaimId),
    c.env.DB.prepare(
      `UPDATE capsule_bundle_validation_jobs
       SET status = 'completed', completed_at = ?2, updated_at = ?2, claim_id = ?4
       WHERE id = ?1 AND status = 'claimed' AND claim_id = ?3`,
    ).bind(job.id, now, batchClaimId, job.claim_id),
  ];
  const results = await c.env.DB.batch(statements);
  if (results[results.length - 1]?.meta.changes !== 1) {
    return c.json({ error: "fenced" }, 409);
  }
  if (portableExport) {
    await deletePortableExportCapture(
      c.env,
      portableExport.id,
      portableExport.capture_manifest_json,
    ).catch(() => undefined);
  }
  return c.json({
    validation_status: "ready",
    root_contract_ref: report.root_contract_ref,
    derivation_refs: report.derivation_refs,
  });
}

bundleValidatorRoutes.post(
  "/validation-jobs/:jobId/ack",
  zValidator("json", capsuleBundleValidationAckSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedValidationJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const ack = c.req.valid("json");
    if (ack.status === "rejected") {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          ack.rejection_code,
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }

    const report: CapsuleBundleVerificationReport = ack.report;
    if (report.format_version === 3 || report.format_version === 4) {
      if (ack.parent_reachable !== undefined) {
        return c.json({ error: "unexpected_parent_evidence" }, 400);
      }
      const response = await finalizePortableBundle(c, job, report);
      if (response.ok && report.workspace) {
        try {
          await c.env.ARTIFACT_BUCKET.delete(
            await workspaceUploadMarkerKey(
              job,
              report.workspace.artifact_digest,
            ),
          );
        } catch {
          // The validation is already committed; do not make a retry look like
          // an uncommitted acknowledgement. Operators can clean up this marker.
          console.error("workspace upload marker cleanup failed", {
            job_id: job.id,
          });
        }
      }
      return response;
    }
    let rejectionCode: string | null = null;
    if (report.transport_digest !== job.transport_digest) {
      rejectionCode = "hash_mismatch";
    } else if (job.claimed_parent_root) {
      if (ack.parent_reachable !== true) {
        rejectionCode = "parent_not_reachable";
      } else if (report.root_computation_ref === job.claimed_parent_root) {
        rejectionCode = "root_mismatch";
      }
    } else if (ack.parent_reachable !== undefined) {
      return c.json({ error: "unexpected_parent_evidence" }, 400);
    }
    if (rejectionCode) {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          rejectionCode,
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }

    const now = new Date().toISOString();
    const batchClaimId = crypto.randomUUID();
    // A share or compose Bundle carries the platform's post finalization; an
    // ordinary upload has none. The statements are resolved before the batch
    // is built, so on the hosted platform they still commit at their fixed
    // position inside it.
    const shareFinalization =
      await platformPorts().capsuleShares.bundleFinalization({
        context: c,
        db: createDb(c.env.DB),
        bundleId: job.bundle_id,
        rootComputationRef: report.root_computation_ref,
        structure: report.structure,
        jobId: job.id,
        claimId: job.claim_id,
        batchClaimId,
        now,
      });
    if (shareFinalization.kind === "refused") {
      if (
        !(await markRejected(
          c.env,
          job.bundle_id,
          job.id,
          shareFinalization.code,
          job.claim_id,
        ))
      )
        return c.json({ error: "fenced" }, 409);
      return c.json({ validation_status: "rejected" });
    }
    const finalizationStatements = [
      acquireValidationBatchClaim(c.env.DB, job.id, job.claim_id, batchClaimId),
      c.env.DB.prepare(
        `UPDATE capsule_bundles
         SET validation_status = 'ready', root_computation_ref = ?2,
             format_version = ?3, materializations_json = ?4,
             exported_ports_json = ?5, required_bindings_json = ?6,
             structure_json = ?7, workspace_file_count = ?8,
             object_count = ?9, decoded_size = ?10,
             parent_reachable = ?11, rejection_code = NULL,
             validated_at = ?12, updated_at = ?12
         WHERE id = ?1 AND validation_status = 'validating'
           AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
             WHERE id = ?13 AND status = 'claimed' AND claim_id = ?14)`,
      ).bind(
        job.bundle_id,
        report.root_computation_ref,
        report.format_version,
        JSON.stringify(report.materializations),
        JSON.stringify(report.exported_ports),
        JSON.stringify(report.required_bindings),
        report.structure ? JSON.stringify(report.structure) : null,
        report.workspace_file_count,
        report.object_count,
        report.decoded_size,
        job.claimed_parent_root ? 1 : null,
        now,
        job.id,
        batchClaimId,
      ),
      c.env.DB.prepare(
        `UPDATE capsule_presentation_assets
            SET root_computation_ref = ?2
          WHERE bundle_id = ?1 AND root_computation_ref IS NULL
            AND EXISTS (SELECT 1 FROM capsule_bundle_validation_jobs
              WHERE id = ?3 AND status = 'claimed' AND claim_id = ?4)`,
      ).bind(job.bundle_id, report.root_computation_ref, job.id, batchClaimId),
    ];
    if (shareFinalization.kind === "ready")
      finalizationStatements.push(...shareFinalization.statements);
    // A hosted share is one product commit: a ready Bundle must never be
    // observable without its child Post, ForkEdge, and ready capture attempt.
    finalizationStatements.push(
      c.env.DB.prepare(
        `UPDATE capsule_bundle_validation_jobs
         SET status = 'completed', completed_at = ?2, updated_at = ?2, claim_id = ?4
         WHERE id = ?1 AND status = 'claimed' AND claim_id = ?3`,
      ).bind(job.id, now, batchClaimId, job.claim_id),
    );
    const finalizationResults = await c.env.DB.batch(finalizationStatements);
    if (
      finalizationResults[finalizationResults.length - 1]?.meta.changes !== 1
    ) {
      return c.json({ error: "fenced" }, 409);
    }
    await runInBackground(c, () =>
      platformPorts().events.record(c.env, null, {
        kind: "capsule_created",
        capsuleRef: report.root_computation_ref,
        userId: job.owner_user_id,
        payload: { bundle_id: job.bundle_id },
      }),
    );
    if (shareFinalization.kind === "ready")
      await shareFinalization.afterCommit();
    return c.json({
      validation_status: "ready",
      root_computation_ref: report.root_computation_ref,
    });
  },
);

capsuleBundlesRoutes.route("/", ownedBundleRoutes);
capsuleBundlesRoutes.route("/", bundleValidatorRoutes);
