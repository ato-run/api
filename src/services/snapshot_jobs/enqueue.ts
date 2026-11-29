/**
 * Snapshot job enqueue — the ONE enqueue path.
 *
 * PURE EXTRACTION of the body of `POST /v1/capsules/:capsule_id/snapshot-jobs`
 * (`src/routes/snapshot_registry.ts`): the route is now a thin caller and its
 * existing tests pass unchanged. The Submission Wizard's Step-3 build start
 * (`POST /v1/store/wizard/submissions/:id/attempts`) calls the SAME function,
 * so there is exactly one kind allowlist, one per-kind params schema set, one
 * request fingerprint and one idempotency implementation — never a parallel
 * copy that can drift from the trust boundary.
 *
 * TRUST BOUNDARY (unchanged): `source_ref` is never client-supplied; the
 * builder resolves the authoritative source from the approved capsule record.
 *
 * Wizard widening (contract §2.5 D2): a job carrying `submissionAttemptId`
 * accepts an `unlisted` capsule — see `isCapsuleSnapshotBuildEligible`. That
 * is the ONLY behavioural difference, and it is opt-in per call.
 */

import { and, eq, isNull } from "drizzle-orm";
import { ulid } from "ulid";
import { z } from "zod";

import type { Database } from "../../db";
import {
  capsules,
  capsuleSnapshotJobExecutionContracts,
  capsuleSnapshotJobs,
} from "../../db/schema";
import { parseCapsuleTomlForCapabilities } from "../agent_rpc/capsule_toml_capabilities";
import { isCapsuleSnapshotBuildEligible } from "../capsule_visibility";
import { canonicalJson } from "../execution_contract_v1";
import { blake3DigestLabel } from "../hash";
import { resolveSelectedSourceForInitialMaterialization } from "../snapshot_builder/jobs";
import { INTERACTIVE_CAPTURE_JOB_KIND } from "../submission_wizard/wire";

/** CODE allowlist of job kinds (no DB CHECK — agent_rpc_jobs precedent). */
const JOB_KINDS = [
  "recipe",
  "dockerfile_import",
  "oci_image_import",
  "compose_import",
  INTERACTIVE_CAPTURE_JOB_KIND,
] as const;

/** Capsule v1 (ato#1028 PR C / migration 0124): a canonical fingerprint of the COMPLETE
 *  enqueue intent — the same (capsule, Idempotency-Key) replayed with a DIFFERENT request is
 *  a conflict, never an implicit "return whatever we happen to have". `canonicalJson` is
 *  reused here as a general canonical-JSON serializer (RFC 8785 JCS), not only for
 *  ExecutionContractV1 — its normalization (sorted keys, no incidental whitespace) is exactly
 *  what a stable fingerprint needs. */
function snapshotJobRequestFingerprint(input: {
  targetLabel: string;
  profile: string;
  kind: string;
  paramsJson: string | null;
  executionIdentitySchema: string | null;
  executionId: string | null;
}): string {
  const canonical = canonicalJson({
    target_label: input.targetLabel,
    profile: input.profile,
    kind: input.kind,
    params: input.paramsJson ? JSON.parse(input.paramsJson) : null,
    execution_identity_schema: input.executionIdentitySchema,
    execution_id: input.executionId,
  });
  return blake3DigestLabel(new TextEncoder().encode(canonical));
}

/** Historical rows (migration 0124) leave `request_fingerprint` NULL. Reconstruct it lazily
 *  from the job's own authoritative stored columns (+ its v1 contract row, if any) and
 *  backfill on first use — never re-derive it from anything client-supplied at replay time. */
async function effectiveStoredRequestFingerprint(
  db: Database,
  job: typeof capsuleSnapshotJobs.$inferSelect,
): Promise<string> {
  if (job.requestFingerprint) return job.requestFingerprint;

  const [contract] = await db
    .select({
      executionIdentitySchema:
        capsuleSnapshotJobExecutionContracts.executionIdentitySchema,
      executionId: capsuleSnapshotJobExecutionContracts.executionId,
    })
    .from(capsuleSnapshotJobExecutionContracts)
    .where(eq(capsuleSnapshotJobExecutionContracts.jobId, job.id))
    .limit(1);
  const reconstructed = snapshotJobRequestFingerprint({
    targetLabel: job.targetLabel,
    profile: job.profile,
    kind: job.kind,
    paramsJson: job.paramsJson,
    executionIdentitySchema: contract?.executionIdentitySchema ?? null,
    executionId: contract?.executionId ?? null,
  });
  // Migration 0124 intentionally leaves historical rows nullable. Upgrade a row only after
  // reconstructing its original request from authoritative stored columns; concurrent
  // retries compute the same immutable value, so a racing double-write is harmless.
  await db
    .update(capsuleSnapshotJobs)
    .set({ requestFingerprint: reconstructed })
    .where(
      and(
        eq(capsuleSnapshotJobs.id, job.id),
        isNull(capsuleSnapshotJobs.requestFingerprint),
      ),
    );
  return reconstructed;
}

/**
 * `params` for a `dockerfile_import` enqueue — strict-validated here (unknown
 * keys rejected) and stored verbatim as `params_json`. The builder daemon is
 * the consumer; `dockerfile_path` defaults to "Dockerfile" WHEN ABSENT (the
 * default is applied by the builder, not baked into the stored params).
 */
// A relative, traversal-free path (seed-file destination within a mount, or a
// seed-file source within the recipe root) — the same lexical gate as
// `dockerfile_path`; the builder re-validates with full containment (symlink
// resolve) at build time.
const mountRelativePath = z
  .string()
  .min(1)
  .max(200)
  .superRefine((p, ctx) => {
    if (p.startsWith("/")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must be relative (no leading '/')",
      });
    }
    if (p.split("/").some((seg) => seg === "..")) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: "path must not contain a '..' component",
      });
    }
  });

const dockerfileImportParamsSchema = z
  .object({
    dockerfile_path: z
      .string()
      .min(1)
      .max(200)
      .superRefine((p, ctx) => {
        if (p.startsWith("/")) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "dockerfile_path must be relative (no leading '/')",
          });
        }
        if (p.split("/").some((seg) => seg === "..")) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "dockerfile_path must not contain a '..' component",
          });
        }
      })
      .optional(),
    port_override: z.number().int().min(1).max(65535).optional(),
    // Max length 200 EVERYWHERE (matches the builder's limit) — ato#1002 review D1.
    readiness_http_path: z.string().max(200).startsWith("/").optional(),
    // Pixel Stream v1: guest-private RFB port. Presence opts the import into
    // SessionSurface(kind=pixel_stream, ato.pixel-stream.v1) — the builder
    // seals the explicit app_http + pixel_rfb restore endpoints and its ack
    // carries the surface requirement. Shape-only gate (same u16 discipline as
    // port_override); the builder re-validates fail-closed, including the
    // app-port collision it can only see after plan derivation.
    pixel_rfb_port: z.number().int().min(1).max(65535).optional(),
    // ato#1024 + Phase 1 (seeded ephemeral mounts): the legacy literal "tmpfs"
    // (ALL image VOLUMEs → empty uncapped tmpfs) OR the structured object form
    // `{ mode:"tmpfs", size_mib?:N }` (same set, size-capped). Mirrors the
    // builder's fail-closed parse; the builder re-validates + enforces the
    // size caps, so this is a shape-only gate.
    volumes: z
      .union([
        z.literal("tmpfs"),
        z
          .object({
            mode: z.literal("tmpfs"),
            size_mib: z.number().int().min(1).optional(),
          })
          .strict(),
      ])
      .optional(),
    // Explicit, image-independent ephemeral tmpfs mounts with optional copy-up
    // seeding and recipe-owned static seed `files` — THE single public mount
    // param (the temporary `ephemeral_seed_mounts` split was folded in before
    // this schema shipped; `.strict()` rejects it as an unknown key). `path` +
    // `seed` required; the builder re-validates path shape, duplicate/nesting,
    // per-file dest/source containment, and per-mount/total size caps
    // fail-closed. A file's `source_digest` is builder-computed — never
    // accepted here (unknown key on the strict file object).
    ephemeral_mounts: z
      .array(
        z
          .object({
            path: z.string().min(1).max(200).startsWith("/"),
            seed: z.enum(["empty", "copy-up"]),
            size_mib: z.number().int().min(1).optional(),
            files: z
              .array(
                z
                  .object({
                    // Destination RELATIVE to the mountpoint.
                    path: mountRelativePath,
                    // Source RELATIVE to the recipe root.
                    source: mountRelativePath,
                    if_missing: z.boolean().optional(),
                  })
                  .strict(),
              )
              .max(32)
              .optional(),
          })
          .strict(),
      )
      .max(16)
      .optional(),
    // ato#1026: opt in to the localhost→guest-IP relay for an app that binds
    // 127.0.0.1 inside the guest (invisible to the readiness probe + app-proxy,
    // which dial the guest's routable IP). Strict bool (mirrors the builder's
    // parse); absent = unchanged.
    host_bind_relay: z.boolean().optional(),
  })
  .strict();

/**
 * `params` for an `oci_image_import` enqueue (ato#1028 Registry Image Import):
 * pull a PUBLIC registry image and pack it into a Ready-State rootfs — no
 * Dockerfile build. Strict (unknown keys rejected), stored verbatim as
 * `params_json`; the builder re-validates everything fail-closed and pins the
 * tag to a digest before packing. There is NO fallback to `dockerfile_import` —
 * an oci job an old builder cannot handle simply stays unclaimed (kind
 * negotiation via `supported_kinds`).
 */
const ociImageImportParamsSchema = z
  .object({
    // The image reference — a tag or an already-pinned digest. Mirrors the
    // builder's validate_image_ref ([A-Za-z0-9._/:@-] only, no leading '-',
    // <=512 chars) plus an explicit scheme rejection (a URL is charset-legal
    // but never a registry reference). The builder resolves + pins the
    // digest; the tag is provenance only.
    image: z
      .string()
      .min(1)
      .max(512)
      .superRefine((img, ctx) => {
        if (img.trim() !== img) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "image must have no leading/trailing whitespace",
          });
        }
        if (img.startsWith("-")) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "image must not start with '-'",
          });
        }
        // A URL is charset-legal ([A-Za-z0-9._/:@-]) but never a registry
        // reference — reject the scheme form explicitly (P4-A discipline:
        // Store/registry refs only, URL forms rejected).
        if (img.includes("://")) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message:
              "image must be a registry reference (repo[:tag|@digest]), not a URL",
          });
        }
        if (!/^[A-Za-z0-9._/:@-]+$/.test(img)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: "image contains characters outside [A-Za-z0-9._/:@-]",
          });
        }
      }),
    // v1 supports exactly linux/amd64 (the builder rejects anything else);
    // accepting only the literal keeps a typo from enqueueing a job no builder
    // will ever seal.
    platform: z.literal("linux/amd64").optional(),
    port_override: z.number().int().min(1).max(65535).optional(),
    readiness_http_path: z.string().max(200).startsWith("/").optional(),
    host_bind_relay: z.boolean().optional(),
    // The OCI lane's ephemeral_mounts is the ato#1024 VOLUME policy: a list of
    // absolute image-VOLUME paths the job explicitly acknowledges as ephemeral
    // tmpfs (the builder maps them via VolumePolicy::Tmpfs). Path STRINGS here —
    // the structured mounts-with-files shape is the dockerfile_import lane's
    // (an image pull has no recipe root, so no seed files by construction).
    ephemeral_mounts: z
      .array(z.string().min(2).max(200).startsWith("/"))
      .max(64)
      .optional(),
  })
  .strict();

/**
 * `params` for a `compose_import` enqueue (ato#1049 Compose Import): a
 * self-contained Docker Compose file (image-only services) packed into ONE
 * bootable Ready-State rootfs — the guest runs every service under the compose
 * `depends_on` DAG; the single public service is proxied. Strict (unknown keys
 * rejected), stored verbatim; the builder re-parses the compose file into the
 * canonical service graph, pulls + digest-pins each image, and packs via the
 * v1.5 multi-image backend. No fallback — a compose job an old builder cannot
 * handle stays unclaimed (kind negotiation via `supported_kinds`).
 *
 * SECURITY NOTE: the builder treats each service's compose `environment:` as the
 * app's self-contained default config and does NOT run it through the
 * single-image secret-reject gate (a bundled-service secret never leaves the
 * ephemeral guest). The sealed receipt records this verbatim.
 */
const composeImportParamsSchema = z
  .object({
    // The raw Docker Compose YAML. Bounded to 128 KiB (a compose file is small;
    // the builder enforces the same ceiling fail-closed). Image-only services —
    // a `build:` service is rejected at the builder's graph parse.
    compose_yaml: z
      .string()
      .min(1)
      .max(128 * 1024),
    // Optional HTTP readiness path for the PUBLIC service (None = TCP-accept).
    readiness_http_path: z.string().max(200).startsWith("/").optional(),
    // Optional per-job ext4 rootfs size override (MiB). A big image
    // (Stirling-PDF ~2–3 GiB extracted) overflows the builder's multi-service
    // 4096-MiB floor; the builder caps it at 8192 fail-closed and floors when
    // absent.
    rootfs_size_mib: z.number().int().min(1).max(8192).optional(),
    // Optional per-job readiness boot_timeout (seconds). A heavy stack
    // (Java/Spring — Stirling-PDF, big JVM warmup) can take longer than the
    // builder env default to answer HTTP; the builder caps it at 600 fail-closed
    // and inherits the env/default when absent.
    boot_timeout_s: z.number().int().min(1).max(600).optional(),
  })
  .strict();

/**
 * ato#1028 producer routing (PR C): a `kind='recipe'` enqueue whose APPROVED
 * recipe declares a single-image OCI workload (`runtime = "oci"` + `image`, no
 * `build`, no `[services]`) is routed to `oci_image_import` — the registry
 * image IS the workload, so building it through the recipe lane could only
 * fail. Deterministic + conservative:
 *   - Compose / multi-service recipes are DELIBERATELY not routed (single
 *     image only — Compose routing waits for the canonical graph, Step 3).
 *   - Any ambiguity (no matching target, several targets, a `build` step, no
 *     runtime="oci") keeps `kind='recipe'` unchanged — never a guess.
 *   - A recipe that clearly declares OCI but derives INVALID import params
 *     (malformed image ref) is a 400 at enqueue — enqueueing a job every
 *     builder must fail would be a silent break.
 * Derived params carry only what the recipe states: `image` (+ `port_override`
 * from the target's `port`); everything else stays builder defaults.
 */
type OciRoutingDecision =
  | { decision: "recipe" }
  | { decision: "route"; params: Record<string, unknown> }
  | { decision: "reject"; message: string };

function routeRecipeToOciImport(
  recipeToml: string | null,
  targetLabel: string,
): OciRoutingDecision {
  if (!recipeToml) return { decision: "recipe" };
  const parsed = parseCapsuleTomlForCapabilities(recipeToml);
  if (parsed.hasServices) return { decision: "recipe" };
  const labels = Object.keys(parsed.targets);
  const target =
    parsed.targets[targetLabel] ??
    // The route's default label ("web") may not be the recipe's own target
    // name; an UNAMBIGUOUS single-target recipe still routes.
    (labels.length === 1 ? parsed.targets[labels[0]] : undefined);
  if (!target || target.runtime !== "oci") return { decision: "recipe" };
  if (target.build) return { decision: "recipe" };
  const params: Record<string, unknown> = { image: target.image ?? "" };
  if (typeof target.port === "number") params.port_override = target.port;
  const validated = ociImageImportParamsSchema.safeParse(params);
  if (!validated.success) {
    return {
      decision: "reject",
      message: `capsule declares runtime="oci" but the derived import params are invalid: ${validated.error.issues.map((i) => `${i.path.join(".") || "params"}: ${i.message}`).join("; ")}`,
    };
  }
  return { decision: "route", params: validated.data };
}

// ── the enqueue itself ──────────────────────────────────────────────────────

export type EnqueueExecutionIdentity = {
  executionIdentitySchema: string;
  executionId: string;
  /** Already parsed + re-serialized by `parseExecutionContractV1`. */
  executionContractJson: string;
};

export type EnqueueSnapshotJobInput = {
  capsuleId: string;
  targetLabel: string;
  profile: string;
  kind: string;
  /** `undefined` means the request carried no `params` at all. */
  params?: unknown;
  idempotencyKey: string | null;
  requestedBy: string;
  /** Submission Wizard attempt this build belongs to (contract §2.5 D2). */
  submissionAttemptId?: string | null;
  executionIdentity?: EnqueueExecutionIdentity | null;
  /**
   * The pinned source, when this is a v1 build.
   *
   * Recorded on the job so the builder is TOLD what to build rather than asked
   * to resolve it again at claim time — which is where "newest approved recipe"
   * would otherwise substitute a different source than the one enqueued.
   *
   * Both or neither: a revision without its archive names source nothing can
   * fetch, so accepting one alone would record a job that cannot run.
   */
  pinnedSource?: {
    sourceRevisionId: string;
    sourceMaterializationId: string;
  } | null;
};

export type EnqueueSnapshotJobResult =
  | { ok: true; jobId: string; status: string; httpStatus: 200 | 202 }
  | {
      ok: false;
      code: string;
      message: string;
      httpStatus: 400 | 409;
      /** The EXACT response body the route returns (byte-identical to the
       *  pre-extraction handler). */
      body: Record<string, unknown>;
    };

function invalidRequest(message: string): EnqueueSnapshotJobResult {
  return {
    ok: false,
    code: "invalid_request",
    message,
    httpStatus: 400,
    body: { error: "invalid_request", message },
  };
}

const IDEMPOTENCY_CONFLICT_MESSAGE =
  "Idempotency-Key is already bound to a different snapshot request";

function idempotencyConflict(): EnqueueSnapshotJobResult {
  return {
    ok: false,
    code: "idempotency_conflict",
    message: IDEMPOTENCY_CONFLICT_MESSAGE,
    httpStatus: 409,
    body: {
      error: "idempotency_conflict",
      message: IDEMPOTENCY_CONFLICT_MESSAGE,
    },
  };
}

export async function enqueueSnapshotJob(
  db: Database,
  input: EnqueueSnapshotJobInput,
): Promise<EnqueueSnapshotJobResult> {
  const { capsuleId, targetLabel, profile, kind, idempotencyKey } = input;
  const submissionAttemptId = input.submissionAttemptId ?? null;

  // Defensive token validation (labels also name artifacts downstream).
  const LABEL_RE = /^[a-z0-9_.-]{1,128}$/;
  if (!LABEL_RE.test(targetLabel) || !LABEL_RE.test(profile)) {
    return invalidRequest("target_label/profile must match [a-z0-9_.-]{1,128}");
  }
  // ato#1002: job kind (CODE allowlist, default 'recipe') + import params.
  if (!(JOB_KINDS as readonly string[]).includes(kind)) {
    return invalidRequest(`kind must be one of: ${JOB_KINDS.join(", ")}`);
  }
  // Submission Wizard Step 4: `interactive_capture` must stay UNREACHABLE BY
  // ACCIDENT. This enqueue path is shared with the operator route
  // POST /v1/capsules/:id/snapshot-jobs, so the kind alone being on the
  // allowlist is not enough — it is legal ONLY together with a server-minted
  // `submissionAttemptId`, which is set by exactly one caller: the wizard's
  // admin+CSRF route behind SUBMISSION_WIZARD_ENABLED. It is never accepted
  // from a client. (Second, independent gate: `claimSnapshotJobs` hands the kind
  // out only to a builder that advertises it in `supported_kinds`.)
  if (kind === INTERACTIVE_CAPTURE_JOB_KIND && !submissionAttemptId) {
    return invalidRequest(
      `kind='${INTERACTIVE_CAPTURE_JOB_KIND}' is only enqueueable from the submission wizard`,
    );
  }
  // `params` is only legal for import kinds — strict-validated per kind at
  // enqueue (unknown keys rejected) so the builder never sees junk params.
  // An `oci_image_import` REQUIRES params (there is no default registry
  // image); a `recipe` job never carries params.
  let paramsJson: string | null = null;
  if (kind === "oci_image_import" && input.params === undefined) {
    return invalidRequest("kind='oci_image_import' requires params.image");
  }
  // A `compose_import` REQUIRES params (the compose file IS the plan).
  if (kind === "compose_import" && input.params === undefined) {
    return invalidRequest("kind='compose_import' requires params.compose_yaml");
  }
  if (input.params !== undefined) {
    const schema =
      kind === "dockerfile_import"
        ? dockerfileImportParamsSchema
        : kind === "oci_image_import"
          ? ociImageImportParamsSchema
          : kind === "compose_import"
            ? composeImportParamsSchema
            : null;
    if (!schema) {
      return invalidRequest(
        "params is only accepted when kind='dockerfile_import', 'oci_image_import', or 'compose_import'",
      );
    }
    const parsed = schema.safeParse(input.params);
    if (!parsed.success) {
      return invalidRequest(
        `invalid params: ${parsed.error.issues.map((i) => `${i.path.join(".") || "params"}: ${i.message}`).join("; ")}`,
      );
    }
    paramsJson = JSON.stringify(parsed.data);
  }

  // Eligibility (enqueue-time cheap gate; the builder is authoritative).
  const [capsule] = await db
    .select({
      visibility: capsules.visibility,
      moderationStatus: capsules.moderationStatus,
      secretsRequired: capsules.secretsRequired,
    })
    .from(capsules)
    .where(eq(capsules.id, capsuleId))
    .limit(1);
  if (
    !capsule ||
    !isCapsuleSnapshotBuildEligible({
      visibility: capsule.visibility,
      moderationStatus: capsule.moderationStatus,
      submissionAttemptId,
    })
  ) {
    return {
      ok: false,
      code: "CAPSULE_NOT_READY_STATE_ELIGIBLE",
      message: "capsule is not snapshot-build eligible",
      httpStatus: 409,
      body: { error: "CAPSULE_NOT_READY_STATE_ELIGIBLE", blockers: [] },
    };
  }
  // v1.2 PR 3e-2b: secrets-required capsules may enqueue — they build via the
  // SUPERVISOR path. The claim-time eligibility (which sees the actual recipe
  // manifest) remains the authoritative gate for everything else.

  // ato#1028 PR C: route a recipe enqueue to oci_image_import when the approved recipe
  // declares a single-image OCI workload, using the same approved-source record the claim
  // path resolves later. Capsule v1 (migration 0124): this now runs BEFORE the idempotency
  // lookup so the request fingerprint commits to the EFFECTIVE request the builder will
  // actually receive, not the raw pre-routing input.
  let effectiveKind = kind;
  if (kind === "recipe" && !input.pinnedSource) {
    const approved = await resolveSelectedSourceForInitialMaterialization(
      db,
      capsuleId,
    );
    const routing = routeRecipeToOciImport(
      approved?.recipeToml ?? null,
      targetLabel,
    );
    if (routing.decision === "reject") {
      return invalidRequest(routing.message);
    }
    if (routing.decision === "route") {
      effectiveKind = "oci_image_import";
      paramsJson = JSON.stringify(routing.params);
    }
  }
  const requestFingerprint = snapshotJobRequestFingerprint({
    targetLabel,
    profile,
    kind: effectiveKind,
    paramsJson,
    executionIdentitySchema:
      input.executionIdentity?.executionIdentitySchema ?? null,
    executionId: input.executionIdentity?.executionId ?? null,
  });

  // Idempotency: same (capsule, key) replays ONLY the exact same request — a key reused
  // for a materially different request (different target/profile/kind/params/execution
  // identity) is a conflict, never a silent "return whatever we happen to have".
  if (idempotencyKey) {
    const [existing] = await db
      .select()
      .from(capsuleSnapshotJobs)
      .where(
        and(
          eq(capsuleSnapshotJobs.capsuleId, capsuleId),
          eq(capsuleSnapshotJobs.idempotencyKey, idempotencyKey),
        ),
      )
      .limit(1);
    if (existing) {
      const storedFingerprint = await effectiveStoredRequestFingerprint(
        db,
        existing,
      );
      if (storedFingerprint !== requestFingerprint) {
        return idempotencyConflict();
      }
      return {
        ok: true,
        jobId: existing.id,
        status: existing.status,
        httpStatus: 200,
      };
    }
  }

  const jobId = `job_${ulid()}`;
  let insertedJob = false;
  try {
    await db.insert(capsuleSnapshotJobs).values({
      id: jobId,
      capsuleId,
      sourceRef: null, // resolved server-side by the builder (Track C), never client
      targetLabel,
      profile,
      status: "queued",
      requestedBy: input.requestedBy,
      idempotencyKey,
      requestFingerprint,
      kind: effectiveKind,
      paramsJson,
      submissionAttemptId,
      sourceRevisionId: input.pinnedSource?.sourceRevisionId ?? null,
      sourceMaterializationId:
        input.pinnedSource?.sourceMaterializationId ?? null,
    });
    insertedJob = true;
    if (input.executionIdentity) {
      await db.insert(capsuleSnapshotJobExecutionContracts).values({
        jobId,
        executionIdentitySchema:
          input.executionIdentity.executionIdentitySchema,
        executionId: input.executionIdentity.executionId,
        executionContractJson: input.executionIdentity.executionContractJson,
      });
    }
  } catch (error) {
    // The job row and its v1 contract form one logical enqueue, but D1 gives no
    // cross-table transaction here — compensate immediately rather than leaving a
    // claimable v1 job whose contract insert failed (it would silently look legacy).
    if (insertedJob && input.executionIdentity) {
      await db
        .delete(capsuleSnapshotJobs)
        .where(eq(capsuleSnapshotJobs.id, jobId));
    }
    // Concurrent same-key insert lost the unique-index race → return the winner.
    if (idempotencyKey) {
      const [winner] = await db
        .select()
        .from(capsuleSnapshotJobs)
        .where(
          and(
            eq(capsuleSnapshotJobs.capsuleId, capsuleId),
            eq(capsuleSnapshotJobs.idempotencyKey, idempotencyKey),
          ),
        )
        .limit(1);
      if (winner) {
        const storedFingerprint = await effectiveStoredRequestFingerprint(
          db,
          winner,
        );
        if (storedFingerprint !== requestFingerprint) {
          return idempotencyConflict();
        }
        return {
          ok: true,
          jobId: winner.id,
          status: winner.status,
          httpStatus: 200,
        };
      }
    }
    throw error;
  }
  return { ok: true, jobId, status: "queued", httpStatus: 202 };
}
