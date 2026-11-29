import { requiredRouteParam } from "../http_route_params";
import { zValidator } from "@hono/zod-validator";
import { and, eq } from "drizzle-orm";
import { Hono, type Context } from "hono";
import { ulid } from "ulid";
import { z } from "zod";

import type { AppEnv } from "../bindings";
import { createDb } from "../db";
import { capsuleBundles, portableApplicationExportJobs } from "../db/schema";
import { setPrivateNoStore } from "../http_cache";
import { requireAuth } from "../middleware/auth";
import { requireTrustedOriginForRunMutations } from "../middleware/same_origin";
import {
  CAPSULE_BUNDLE_CLAIM_TTL_MS,
  CAPSULE_BUNDLE_UPLOAD_TTL_MS,
  capsuleUploadPreparationPaused,
  MAX_CAPSULE_BUNDLE_BYTES,
  MAX_WORKER_CAPSULE_UPLOAD_BYTES,
  mintCapsuleBundleId,
  mintValidationClaimId,
  portableBundleVerificationReportSchema,
  sha256Ref,
  sha256RefSchema,
} from "../services/capsule_bundle";
import {
  capturePortableInstance,
  deletePortableExportCapture,
  PortableInstanceExportError,
  portableExportCaptureKey,
  portableExportOutputKey,
  quiescePortableFilesystemState,
  resolvePortableCaptureFence,
  type PortableInstanceCapture,
} from "../services/portable_instance_export";
import { readInstanceState } from "../services/compute_instances/instances";
import { presignS3Url } from "../services/s3_presign";
import {
  directUploadConfigured,
  queueValidation,
  requireValidator,
} from "./capsule_bundles";

export const portableApplicationExportsRoutes = new Hono<AppEnv>();
export const ownedExportRoutes = new Hono<AppEnv>();
export const exportValidatorRoutes = new Hono<AppEnv>();

portableApplicationExportsRoutes.use("*", async (c, next) => {
  setPrivateNoStore(c);
  await next();
});

const createExportSchema = z
  .object({
    include_saved_data: z.boolean().default(false),
    portability: z.enum(["thin", "cached", "offline"]).default("cached"),
    browser_state_fence: z
      .object({
        revision: z.number().int().min(0),
        generation: z.number().int().min(0),
      })
      .strict()
      .optional(),
  })
  .strict();

const exportClaimSchema = z
  .object({ agent_id: z.string().min(1).max(160) })
  .strict();
const outputPrepareSchema = z
  .object({
    transport_digest: sha256RefSchema,
    size_bytes: z.number().int().min(1).max(MAX_CAPSULE_BUNDLE_BYTES),
  })
  .strict();
const outputAckSchema = z.discriminatedUnion("status", [
  z.object({ status: z.literal("uploaded") }).strict(),
  z
    .object({
      status: z.literal("failed"),
      failure_code: z.string().min(1).max(160),
    })
    .strict(),
]);
const CAPTURE_CLAIM_TTL_MS = 10 * 60 * 1_000;

function authenticatedUserId(c: Context<AppEnv>): string {
  const id = c.get("user")?.id;
  if (!id) throw new Error("Portable export authentication invariant failed.");
  return id;
}

function idempotencyKey(c: Context<AppEnv>): string | Response {
  const value = c.req.header("idempotency-key")?.trim();
  if (
    !value ||
    value.length < 16 ||
    value.length > 256 ||
    /[\u0000-\u001f\u007f]/u.test(value)
  ) {
    return c.json({ error: "invalid_idempotency_key" }, 400);
  }
  return value;
}

type ExportJob = typeof portableApplicationExportJobs.$inferSelect;
type ExportJobDb = {
  id: string;
  owner_user_id: string;
  idempotency_key: string;
  instance_id: string;
  import_id: string;
  source_bundle_id: string;
  include_saved_data: number;
  portability_profile: string;
  expected_state_revision: number | null;
  expected_state_generation: number | null;
  capture_manifest_json: string | null;
  status: string;
  agent_id: string | null;
  claim_id: string | null;
  claim_expires_at: string | null;
  output_bundle_id: string | null;
  failure_code: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
};

function exportJobFromDb(row: ExportJobDb): ExportJob {
  return {
    id: row.id,
    ownerUserId: row.owner_user_id,
    idempotencyKey: row.idempotency_key,
    instanceId: row.instance_id,
    importId: row.import_id,
    sourceBundleId: row.source_bundle_id,
    includeSavedData: row.include_saved_data === 1,
    portabilityProfile: row.portability_profile,
    expectedStateRevision: row.expected_state_revision,
    expectedStateGeneration: row.expected_state_generation,
    captureManifestJson: row.capture_manifest_json,
    status: row.status,
    agentId: row.agent_id,
    claimId: row.claim_id,
    claimExpiresAt: row.claim_expires_at,
    outputBundleId: row.output_bundle_id,
    failureCode: row.failure_code,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    completedAt: row.completed_at,
  };
}

function matchesExportRequest(
  job: ExportJob,
  input: z.infer<typeof createExportSchema>,
  instanceId: string,
): boolean {
  return (
    job.instanceId === instanceId &&
    job.includeSavedData === input.include_saved_data &&
    job.portabilityProfile === input.portability &&
    job.expectedStateRevision ===
      (input.browser_state_fence?.revision ?? null) &&
    job.expectedStateGeneration ===
      (input.browser_state_fence?.generation ?? null)
  );
}

async function ownedExport(
  c: Context<AppEnv>,
  exportId = requiredRouteParam(c.req.param("exportId")),
): Promise<ExportJob | null> {
  const [row] = await createDb(c.env.DB)
    .select()
    .from(portableApplicationExportJobs)
    .where(
      and(
        eq(portableApplicationExportJobs.id, exportId),
        eq(portableApplicationExportJobs.ownerUserId, authenticatedUserId(c)),
      ),
    )
    .limit(1);
  return row ?? null;
}

async function selectedFilesystemState(
  c: Context<AppEnv>,
  exportId: string,
): Promise<
  | {
      stateKey: string;
      protocol: "ato.state.filesystem@1";
    }
  | undefined
> {
  const source = await c.env.DB.prepare(
    `SELECT i.selected_derivation_ref, b.validator_report_json
       FROM portable_application_export_jobs e
       JOIN portable_application_imports i ON i.id = e.import_id
       JOIN capsule_bundles b ON b.id = e.source_bundle_id
      WHERE e.id = ?1 AND e.owner_user_id = ?2
      LIMIT 1`,
  )
    .bind(exportId, authenticatedUserId(c))
    .first<{
      selected_derivation_ref: string;
      validator_report_json: string | null;
    }>();
  if (!source?.validator_report_json) {
    throw new PortableInstanceExportError(
      "portable_export_source_report_invalid",
    );
  }
  const report = portableBundleVerificationReportSchema.safeParse(
    JSON.parse(source.validator_report_json) as unknown,
  );
  if (!report.success) {
    throw new PortableInstanceExportError(
      "portable_export_source_report_invalid",
    );
  }
  const route = report.data.routes.find(
    (candidate) => candidate.derivation_ref === source.selected_derivation_ref,
  );
  return route?.state
    ? {
        stateKey: route.state.state_key,
        protocol: route.state.protocol,
      }
    : undefined;
}

async function exportResponse(c: Context<AppEnv>, job: ExportJob) {
  let output: null | {
    bundle_id: string;
    bundle_sha256: string;
    size_bytes: number;
    contract_ref: string;
    derivation_refs: unknown;
    download_url: string;
  } = null;
  if (job.status === "ready" && job.outputBundleId) {
    const [bundle] = await createDb(c.env.DB)
      .select()
      .from(capsuleBundles)
      .where(
        and(
          eq(capsuleBundles.id, job.outputBundleId),
          eq(capsuleBundles.ownerUserId, job.ownerUserId),
          eq(capsuleBundles.validationStatus, "ready"),
        ),
      )
      .limit(1);
    if (bundle?.rootContractRef && bundle.derivationRefsJson) {
      output = {
        bundle_id: bundle.id,
        bundle_sha256: bundle.transportDigest,
        size_bytes: bundle.sizeBytes,
        contract_ref: bundle.rootContractRef,
        derivation_refs: JSON.parse(bundle.derivationRefsJson) as unknown,
        download_url: `/v1/portable-application-exports/${job.id}/content`,
      };
    }
  }
  return c.json({
    export: {
      export_id: job.id,
      instance_id: job.instanceId,
      include_saved_data: job.includeSavedData,
      portability: job.portabilityProfile,
      status: job.status,
      failure_code: job.failureCode,
      output,
    },
  });
}

ownedExportRoutes.post(
  "/instances/:instanceId",
  requireTrustedOriginForRunMutations(),
  requireAuth("apps:read"),
  zValidator("json", createExportSchema),
  async (c) => {
    const key = idempotencyKey(c);
    if (key instanceof Response) return key;
    const ownerUserId = authenticatedUserId(c);
    const instanceId = c.req.param("instanceId");
    const body = c.req.valid("json");
    const captureClaimId = `pcap_${ulid()}`;
    const captureClaimExpiresAt = new Date(
      Date.now() + CAPTURE_CLAIM_TTL_MS,
    ).toISOString();
    let existing = await c.env.DB.prepare(
      `SELECT * FROM portable_application_export_jobs
        WHERE owner_user_id = ?1 AND idempotency_key = ?2`,
    )
      .bind(ownerUserId, key)
      .first<ExportJobDb>();
    if (existing) {
      const existingJob = exportJobFromDb(existing);
      if (!matchesExportRequest(existingJob, body, instanceId)) {
        return c.json({ error: "idempotency_conflict" }, 409);
      }
      if (existingJob.status !== "capturing") {
        return exportResponse(c, existingJob);
      }
      const reclaimed = await c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET claim_id = ?2, claim_expires_at = ?3, updated_at = ?4
          WHERE id = ?1 AND status = 'capturing'
            AND (claim_id IS NULL OR claim_expires_at <= ?4)
          RETURNING *`,
      )
        .bind(
          existingJob.id,
          captureClaimId,
          captureClaimExpiresAt,
          new Date().toISOString(),
        )
        .first<ExportJobDb>();
      if (!reclaimed) return exportResponse(c, existingJob);
      existing = reclaimed;
    }

    let exportId = existing?.id;
    if (!existing) {
      const provenance = await c.env.DB.prepare(
        `SELECT i.id AS import_id, i.bundle_id
         FROM portable_application_imports i
         JOIN compute_instances ci ON ci.id = i.instance_id
         JOIN capsule_bundles b ON b.id = i.bundle_id
        WHERE i.instance_id = ?1 AND i.owner_user_id = ?2
          AND ci.owner_user_id = ?2 AND ci.status = 'active'
          AND i.verification_status = 'verified'
          AND b.validation_status = 'ready'
        LIMIT 1`,
      )
        .bind(instanceId, ownerUserId)
        .first<{ import_id: string; bundle_id: string }>();
      if (!provenance) {
        return c.json({ error: "portable_export_source_unavailable" }, 409);
      }
      const now = new Date().toISOString();
      const candidateId = `pexp_${ulid()}`;
      const inserted = await c.env.DB.prepare(
        `INSERT INTO portable_application_export_jobs (
         id, owner_user_id, idempotency_key, instance_id, import_id,
         source_bundle_id, include_saved_data, portability_profile,
         expected_state_revision, expected_state_generation, status, claim_id,
         claim_expires_at, created_at, updated_at
       ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'capturing',
                 ?11, ?12, ?13, ?13)
       ON CONFLICT(owner_user_id, idempotency_key) DO NOTHING`,
      )
        .bind(
          candidateId,
          ownerUserId,
          key,
          instanceId,
          provenance.import_id,
          provenance.bundle_id,
          Number(body.include_saved_data),
          body.portability,
          body.browser_state_fence?.revision ?? null,
          body.browser_state_fence?.generation ?? null,
          captureClaimId,
          captureClaimExpiresAt,
          now,
        )
        .run();
      exportId = inserted.meta.changes === 1 ? candidateId : undefined;
      if (!exportId) {
        existing = await c.env.DB.prepare(
          `SELECT * FROM portable_application_export_jobs
            WHERE owner_user_id = ?1 AND idempotency_key = ?2`,
        )
          .bind(ownerUserId, key)
          .first<ExportJobDb>();
        if (!existing)
          return c.json({ error: "portable_export_not_persisted" }, 500);
        const racedJob = exportJobFromDb(existing);
        if (!matchesExportRequest(racedJob, body, instanceId)) {
          return c.json({ error: "idempotency_conflict" }, 409);
        }
        if (racedJob.status !== "capturing") {
          return exportResponse(c, racedJob);
        }
        return exportResponse(c, racedJob);
      }
    }

    try {
      let filesystemState:
        | Awaited<ReturnType<typeof selectedFilesystemState>>
        | undefined;
      let captureFence = body.browser_state_fence;
      if (body.include_saved_data) {
        const currentBrowserState = await readInstanceState(
          createDb(c.env.DB),
          instanceId,
          c.env.ARTIFACT_BUCKET,
        );
        filesystemState = await selectedFilesystemState(c, exportId!);
        captureFence = resolvePortableCaptureFence({
          requested: body.browser_state_fence,
          current: {
            revision: currentBrowserState.revision,
            generation: currentBrowserState.generation,
            localStorageEntries: currentBrowserState.state.local_storage.length,
          },
          filesystemState,
        });
        if (
          currentBrowserState.revision === captureFence.revision &&
          currentBrowserState.generation === captureFence.generation
        ) {
          if (filesystemState) {
            await quiescePortableFilesystemState(c.env, {
              instanceId,
              stateKey: filesystemState.stateKey,
            });
          }
        }
      }
      const capture = body.include_saved_data
        ? await capturePortableInstance(c.env, {
            exportId: exportId!,
            ownerUserId,
            instanceId,
            expectedStateRevision: captureFence!.revision,
            expectedStateGeneration: captureFence!.generation,
            filesystemState,
          })
        : null;
      await c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET capture_manifest_json = ?2, status = 'queued', agent_id = NULL,
                claim_id = NULL, claim_expires_at = NULL, updated_at = ?3
          WHERE id = ?1 AND status = 'capturing' AND claim_id = ?4`,
      )
        .bind(
          exportId!,
          capture ? JSON.stringify(capture) : null,
          new Date().toISOString(),
          captureClaimId,
        )
        .run();
    } catch (error) {
      const failure =
        error instanceof PortableInstanceExportError
          ? error.code
          : "portable_export_capture_failed";
      await c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET status = 'failed', failure_code = ?2,
                agent_id = NULL, claim_id = NULL, claim_expires_at = NULL,
                completed_at = ?3, updated_at = ?3
          WHERE id = ?1 AND status = 'capturing' AND claim_id = ?4`,
      )
        .bind(exportId!, failure, new Date().toISOString(), captureClaimId)
        .run();
    }
    const job = await c.env.DB.prepare(
      "SELECT * FROM portable_application_export_jobs WHERE id = ?1",
    )
      .bind(exportId!)
      .first<ExportJobDb>();
    if (!job) return c.json({ error: "portable_export_not_persisted" }, 500);
    return exportResponse(c, exportJobFromDb(job));
  },
);

ownedExportRoutes.get(
  "/:exportId",
  requireAuth("apps:read"),
  async (c) => {
    const job = await ownedExport(c);
    if (!job) return c.json({ error: "not_found" }, 404);
    return exportResponse(c, job);
  },
);

ownedExportRoutes.get(
  "/:exportId/content",
  requireAuth("apps:read"),
  async (c) => {
    const job = await ownedExport(c);
    if (!job?.outputBundleId || job.status !== "ready") {
      return c.json({ error: "portable_export_not_ready" }, 409);
    }
    const bundle = await c.env.DB.prepare(
      `SELECT storage_key, transport_digest
         FROM capsule_bundles
        WHERE id = ?1 AND owner_user_id = ?2 AND validation_status = 'ready'`,
    )
      .bind(job.outputBundleId, job.ownerUserId)
      .first<{ storage_key: string; transport_digest: string }>();
    if (!bundle) return c.json({ error: "portable_export_not_ready" }, 409);
    const object = await c.env.ARTIFACT_BUCKET.get(bundle.storage_key);
    if (!object)
      return c.json({ error: "portable_export_content_missing" }, 409);
    return new Response(object.body, {
      headers: {
        "content-type": "application/vnd.ato.capsule",
        "content-disposition": `attachment; filename="ato-app-${job.id}.capsule"`,
        "cache-control": "private, no-store",
        "x-ato-transport-digest": bundle.transport_digest,
      },
    });
  },
);

async function claimedExportJob(c: Context<AppEnv>) {
  const agentId = c.req.header("x-ato-validator-agent-id");
  const claimId = c.req.header("x-ato-validation-claim-id");
  if (!agentId || !claimId) return null;
  const row = await c.env.DB.prepare(
    `SELECT * FROM portable_application_export_jobs
      WHERE id = ?1 AND status IN ('claimed', 'uploading')
        AND agent_id = ?2 AND claim_id = ?3 AND claim_expires_at > ?4`,
  )
    .bind(c.req.param("exportId"), agentId, claimId, new Date().toISOString())
    .first<ExportJobDb>();
  return row ? exportJobFromDb(row) : null;
}

exportValidatorRoutes.post(
  "/jobs/claim",
  zValidator("json", exportClaimSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const now = new Date();
    await c.env.DB.prepare(
      `UPDATE portable_application_export_jobs
          SET status = 'queued', agent_id = NULL, claim_id = NULL,
              claim_expires_at = NULL, updated_at = ?1
        WHERE status IN ('claimed', 'uploading') AND claim_expires_at <= ?1`,
    )
      .bind(now.toISOString())
      .run();
    const claimId = mintValidationClaimId();
    const expiresAt = new Date(
      now.getTime() + CAPSULE_BUNDLE_CLAIM_TTL_MS,
    ).toISOString();
    const claimed = await c.env.DB.prepare(
      `UPDATE portable_application_export_jobs
          SET status = 'claimed', agent_id = ?1, claim_id = ?2,
              claim_expires_at = ?3, updated_at = ?4
        WHERE id = (
          SELECT id FROM portable_application_export_jobs
           WHERE status = 'queued' ORDER BY created_at LIMIT 1
        ) AND status = 'queued'
        RETURNING *`,
    )
      .bind(c.req.valid("json").agent_id, claimId, expiresAt, now.toISOString())
      .first<ExportJobDb>();
    if (!claimed) return c.body(null, 204);
    const claimedJob = exportJobFromDb(claimed);
    const source = await c.env.DB.prepare(
      `SELECT b.transport_digest, b.size_bytes
         FROM capsule_bundles b
         JOIN portable_application_imports i ON i.bundle_id = b.id
         JOIN compute_instances ci ON ci.id = i.instance_id
        WHERE b.id = ?1 AND b.validation_status = 'ready'
          AND i.id = ?3 AND i.instance_id = ?4
          AND i.owner_user_id = ?2 AND i.verification_status = 'verified'
          AND i.bundle_sha256 = b.transport_digest
          AND ci.owner_user_id = ?2 AND ci.status = 'active'`,
    )
      .bind(claimedJob.sourceBundleId, claimedJob.ownerUserId, claimedJob.importId, claimedJob.instanceId)
      .first<{ transport_digest: string; size_bytes: number }>();
    if (!source) {
      await c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET status = 'failed', failure_code = 'portable_export_source_unavailable',
                completed_at = ?2, updated_at = ?2
          WHERE id = ?1`,
      )
        .bind(claimedJob.id, new Date().toISOString())
        .run();
      return c.json({ error: "portable_export_source_unavailable" }, 409);
    }
    const capture = claimedJob.captureManifestJson
      ? (JSON.parse(claimedJob.captureManifestJson) as PortableInstanceCapture)
      : null;
    const captureDownloads = Object.fromEntries(
      [...(capture?.resources ?? []), ...(capture?.assets ?? [])].map(
        (item) => [
          item.object_id,
          `/v1/portable-application-exports/jobs/${claimedJob.id}/capture/${item.object_id}`,
        ],
      ),
    );
    return c.json({
      job: {
        job_id: claimedJob.id,
        claim_id: claimId,
        claim_expires_at: expiresAt,
        source_bundle_sha256: source.transport_digest,
        source_size_bytes: source.size_bytes,
        source_download_url: `/v1/portable-application-exports/jobs/${claimedJob.id}/source`,
        include_saved_data: claimedJob.includeSavedData,
        portability: claimedJob.portabilityProfile,
        capture,
        capture_downloads: captureDownloads,
      },
    });
  },
);

exportValidatorRoutes.get("/jobs/:exportId/source", async (c) => {
  const authFailure = requireValidator(c);
  if (authFailure) return authFailure;
  const job = await claimedExportJob(c);
  if (!job) return c.json({ error: "fenced" }, 409);
  const bundle = await c.env.DB.prepare(
    "SELECT storage_key, transport_digest FROM capsule_bundles WHERE id = ?1",
  )
    .bind(job.sourceBundleId)
    .first<{ storage_key: string; transport_digest: string }>();
  if (!bundle)
    return c.json({ error: "portable_export_source_unavailable" }, 409);
  const object = await c.env.ARTIFACT_BUCKET.get(bundle.storage_key);
  if (!object)
    return c.json({ error: "portable_export_source_unavailable" }, 409);
  return new Response(object.body, {
    headers: {
      "content-type": "application/vnd.ato.capsule",
      "cache-control": "private, no-store",
      "x-ato-transport-digest": bundle.transport_digest,
    },
  });
});

exportValidatorRoutes.get(
  "/jobs/:exportId/capture/:objectId",
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedExportJob(c);
    if (!job?.captureManifestJson) return c.json({ error: "fenced" }, 409);
    const capture = JSON.parse(
      job.captureManifestJson,
    ) as PortableInstanceCapture;
    const objectId = c.req.param("objectId");
    if (
      ![...capture.resources, ...capture.assets].some(
        (item) => item.object_id === objectId,
      )
    ) {
      return c.json({ error: "capture_object_not_declared" }, 404);
    }
    const object = await c.env.ARTIFACT_BUCKET.get(
      portableExportCaptureKey(job.id, objectId),
    );
    if (!object) return c.json({ error: "capture_object_missing" }, 409);
    return new Response(object.body, {
      headers: {
        "content-type": "application/octet-stream",
        "cache-control": "private, no-store",
      },
    });
  },
);

exportValidatorRoutes.post(
  "/jobs/:exportId/output/prepare",
  zValidator("json", outputPrepareSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedExportJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    if (capsuleUploadPreparationPaused(c.env.CAPSULE_UPLOAD_PREPARATION_PAUSED)) {
      return c.json({ error: "capsule_upload_preparation_paused" }, 503);
    }
    const body = c.req.valid("json");
    let bundleId: string;
    let storageKey: string;
    const uploadExpiresAt = new Date(
      Date.now() + CAPSULE_BUNDLE_UPLOAD_TTL_MS,
    ).toISOString();
    const now = new Date().toISOString();
    if (job.outputBundleId) {
      const existing = await c.env.DB.prepare(
        `SELECT id, storage_key, transport_digest, size_bytes
           FROM capsule_bundles
          WHERE id = ?1 AND owner_user_id = ?2 AND validation_status = 'uploading'`,
      )
        .bind(job.outputBundleId, job.ownerUserId)
        .first<{
          id: string;
          storage_key: string;
          transport_digest: string;
          size_bytes: number;
        }>();
      if (
        !existing ||
        existing.transport_digest !== body.transport_digest ||
        existing.size_bytes !== body.size_bytes
      ) {
        return c.json({ error: "idempotency_conflict" }, 409);
      }
      bundleId = existing.id;
      storageKey = existing.storage_key;
      await c.env.DB.batch([
        c.env.DB.prepare(
          `UPDATE capsule_bundles SET upload_expires_at = ?2, updated_at = ?3
            WHERE id = ?1 AND validation_status = 'uploading'`,
        ).bind(bundleId, uploadExpiresAt, now),
        c.env.DB.prepare(
          `UPDATE portable_application_export_jobs
              SET status = 'uploading', updated_at = ?2
            WHERE id = ?1 AND status IN ('claimed', 'uploading')`,
        ).bind(job.id, now),
      ]);
    } else if (job.status === "claimed") {
      bundleId = mintCapsuleBundleId();
      storageKey = portableExportOutputKey(job.id);
      await c.env.DB.batch([
        c.env.DB.prepare(
          `INSERT INTO capsule_bundles (
           id, owner_user_id, transport_digest, size_bytes, storage_key,
           validation_status, format_version, profile, idempotency_key,
           upload_expires_at, created_at, updated_at
          ) VALUES (?1, ?2, ?3, ?4, ?5, 'uploading', 4,
                    'ato.portable-application/2', ?6, ?7, ?8, ?8)`,
        ).bind(
          bundleId,
          job.ownerUserId,
          body.transport_digest,
          body.size_bytes,
          storageKey,
          `portable-export:${job.id}`,
          uploadExpiresAt,
          now,
        ),
        c.env.DB.prepare(
          `UPDATE portable_application_export_jobs
            SET status = 'uploading', output_bundle_id = ?2, updated_at = ?3
           WHERE id = ?1 AND status = 'claimed'`,
        ).bind(job.id, bundleId, now),
      ]);
    } else {
      return c.json({ error: "fenced" }, 409);
    }
    const uploadHeaders = {
      "content-type": "application/vnd.ato.capsule",
    };
    const direct = directUploadConfigured(c);
    const uploadUrl = direct
      ? await presignS3Url({
          method: "PUT",
          endpoint: `https://${c.env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
          bucket: c.env.R2_BUCKET_NAME!,
          key: storageKey,
          region: "auto",
          expiresInSeconds: Math.max(
            1,
            Math.floor((Date.parse(uploadExpiresAt) - Date.now()) / 1000),
          ),
          accessKeyId: c.env.R2_ACCESS_KEY_ID!,
          secretAccessKey: c.env.R2_SECRET_ACCESS_KEY!,
          requiredHeaders: uploadHeaders,
          now: new Date(),
        })
      : `/v1/portable-application-exports/jobs/${job.id}/output`;
    return c.json({
      bundle_id: bundleId,
      upload_url: uploadUrl,
      upload_direct: direct,
      upload_headers: uploadHeaders,
    });
  },
);

exportValidatorRoutes.put("/jobs/:exportId/output", async (c) => {
  const authFailure = requireValidator(c);
  if (authFailure) return authFailure;
  const job = await claimedExportJob(c);
  if (!job?.outputBundleId || job.status !== "uploading") {
    return c.json({ error: "fenced" }, 409);
  }
  const [bundle] = await createDb(c.env.DB)
    .select()
    .from(capsuleBundles)
    .where(
      and(
        eq(capsuleBundles.id, job.outputBundleId),
        eq(capsuleBundles.validationStatus, "uploading"),
      ),
    )
    .limit(1);
  if (!bundle || bundle.sizeBytes > MAX_WORKER_CAPSULE_UPLOAD_BYTES) {
    return c.json({ error: "direct_upload_required" }, 413);
  }
  const bytes = await c.req.arrayBuffer();
  if (
    bytes.byteLength !== bundle.sizeBytes ||
    (await sha256Ref(bytes)) !== bundle.transportDigest
  ) {
    return c.json({ error: "bundle_integrity_mismatch" }, 409);
  }
  await c.env.ARTIFACT_BUCKET.put(bundle.storageKey, bytes, {
    httpMetadata: { contentType: "application/vnd.ato.capsule" },
    customMetadata: {
      bundle_id: bundle.id,
      transport_digest: bundle.transportDigest,
    },
  });
  return c.json({ status: "uploaded" });
});

exportValidatorRoutes.post(
  "/jobs/:exportId/ack",
  zValidator("json", outputAckSchema),
  async (c) => {
    const authFailure = requireValidator(c);
    if (authFailure) return authFailure;
    const job = await claimedExportJob(c);
    if (!job) return c.json({ error: "fenced" }, 409);
    const ack = c.req.valid("json");
    if (ack.status === "failed") {
      await c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET status = 'failed', failure_code = ?2,
                completed_at = ?3, updated_at = ?3
          WHERE id = ?1 AND status IN ('claimed', 'uploading')`,
      )
        .bind(job.id, ack.failure_code, new Date().toISOString())
        .run();
      await deletePortableExportCapture(
        c.env,
        job.id,
        job.captureManifestJson,
      ).catch(() => undefined);
      return c.json({ status: "failed" });
    }
    if (!job.outputBundleId || job.status !== "uploading") {
      return c.json({ error: "portable_export_output_missing" }, 409);
    }
    const [bundle] = await createDb(c.env.DB)
      .select()
      .from(capsuleBundles)
      .where(eq(capsuleBundles.id, job.outputBundleId))
      .limit(1);
    if (!bundle)
      return c.json({ error: "portable_export_output_missing" }, 409);
    const object = await c.env.ARTIFACT_BUCKET.get(bundle.storageKey);
    if (!object || object.size !== bundle.sizeBytes) {
      if (object) await object.body.cancel();
      return c.json({ error: "bundle_integrity_mismatch" }, 409);
    }
    if (
      object.size <= MAX_WORKER_CAPSULE_UPLOAD_BYTES &&
      (await sha256Ref(await object.arrayBuffer())) !== bundle.transportDigest
    ) {
      return c.json({ error: "bundle_integrity_mismatch" }, 409);
    }
    const now = new Date().toISOString();
    await queueValidation(c.env, bundle, [
      c.env.DB.prepare(
        `UPDATE portable_application_export_jobs
            SET status = 'validating', updated_at = ?2
          WHERE id = ?1 AND status = 'uploading'`,
      ).bind(job.id, now),
    ]);
    return c.json({ status: "validating", bundle_id: bundle.id });
  },
);

portableApplicationExportsRoutes.route("/", ownedExportRoutes);
portableApplicationExportsRoutes.route("/", exportValidatorRoutes);
