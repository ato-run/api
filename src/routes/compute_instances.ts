import { listLibraryInstances } from "./library_instances";
import { readOwnedProcessRunReceipt } from "../services/compute_runs/contract_verification";
import { readRuntimeEvidence } from "../services/compute_instances/runtime_evidence";
import { ensureReadyRoute } from "../services/runtime_routes/wake";
import { requiredRouteParam } from "../http_route_params";
import {
  createSourceSchema,
  SourceServiceError,
} from "../services/compute_sources/service";
import { SourceInputError } from "../services/compute_sources/input";
import {
  executePatchRecord,
  readStoredPatchVerdict,
} from "../services/dynamic_state/patch_record_executor";
import {
  handlePatchVerificationRequest,
  type PatchVerificationResponseBody,
} from "../services/dynamic_state/patch_verification_handler";
/**
 * Personal Apps v0 control plane.
 *
 *   POST   /v1/computes/from-authoring     add an App from a finished build
 *   GET    /v1/compute-instances           my Apps
 *   GET    /v1/compute-instances/:id       one App
 *   DELETE /v1/compute-instances/:id       remove it (its URL becomes 410)
 *   POST   /v1/compute-instances/:id/reset-state   clear its data, keep its URL
 *
 * The per-instance state WRITE is deliberately NOT here: it lives on the
 * instance host itself (`app_proxy.ts`, `/__ato/instance-state/...`) so the
 * bridge's write is same-origin with the document that produced it.
 *
 * Personal Apps is always on. The instance host lane is deliberately not part
 * of this control plane: an existing App keeps serving its owner's data here.
 */

import { zValidator } from "@hono/zod-validator";
import { and, eq, inArray , desc } from "drizzle-orm";
import { Hono } from "hono";
import { z } from "zod";

import type { Context } from "hono";

import { dispatchInstanceStateOutbox } from "../services/compute_instances/state_sync";
import type { AppEnv } from "../bindings";
import { APP_PROXY_DEFAULT_BASE_HOST, appProxyBaseHost } from "../core/app_proxy_host";
import { createDb, type Database } from "../db";
import {
  capsuleAuthoringSessions,
  capsuleSubmissions,
  computeInstances,
  computeSchemas,
  instanceDerivationAdoptions,
  computes,
  portableApplicationImports,
} from "../db/schema";
import { requireAuth } from "../middleware/auth";
import { requireSameOriginForAppMutations } from "../middleware/same_origin";
import { widgetsForSchema } from "../services/home_widgets/presentation";
import { preparedImportForOwner } from "../services/process_preparation";
import { platformPorts } from "../core/platform_ports";
import { archiveTransportFromEnv } from "../services/submission_wizard/archive_transport";
import {
  authorizeSourceExport,
  describeCurrentSoftware,
  SOURCE_EXPORT_FORBIDDEN,
  SOURCE_EXPORT_UNAVAILABLE,
} from "../services/compute_sources/export";
import { envFlagOn } from "../services/env_flags";
import { appRoomRosterFor } from "../services/app_room/roster";
import {
  computeOriginKey,
  createComputeInstance,
  instanceOfSchema,
  InstanceCreationError,
  upsertCompute,
  deleteComputeInstance,
  removeAppForOwner,
  listUninstalledComputeInstances,
  reinstallComputeInstance,
  ownedActiveInstanceIds,
  uninstallComputeInstances,
  findReadyStaticMaterialization,
  getComputeInstance,
  listComputeInstances,
  readDataPreview,
  withRuntimeState,
} from "../services/compute_instances/instances";
import {
  accountStorageQuotaBytes,
  measureAccountStorage,
} from "../services/storage_quota";
import {
  updateInstanceSchema,
  stateContractCompatible,
  targetRunnable,
} from "../services/compute_instances/schema_update";
import {
  personalize,
  readPersonalization,
  validatePersonalization,
  type Personalization,
} from "../services/compute_instances/personalization";
import {
  ICON_CACHE_CONTROL,
  MAX_ICON_BYTES,
  clearPersonalAppIcon,
  storePersonalAppIcon,
} from "../services/compute_instances/icon_image";
import {
  resetInstanceState,
  type ComputeOriginKind,
} from "../services/compute_instances/instances";
import { instanceRoleFor, mayUse } from "../services/compute_instances/members";
import { hasPrivateMigratedBoard } from "../services/data_resources/browser_state_migration";
import { planComputeInstanceExecution } from "../services/compute_execution/offer";
import { confirmExecutionPlacement } from "../services/compute_execution/placement";
import { listInstanceOperators } from "../services/compute_instances/operator_actors";
import { stopInstanceRuntime } from "../services/runtime_routes/sleep";
import {
  advanceVolumeOperation,
  instanceHasRetainedVolume,
  readVolumeOperation,
  readVolumeSummary,
  releaseRestoreHold,
  startVolumeOperation,
  type VolumeOperation,
} from "../services/dynamic_state/volume_operations";
import { reserveVolumeRelocation } from "../services/dynamic_state/volume_relocations";
import {
  readRuntimePolicy,
  setRuntimePolicy,
} from "../services/execution_authorization";
import { reconcileAlwaysOnInstances } from "../services/always_on";
import {
  abortDerivationAdoption,
  adoptDerivation,
  advanceDerivationAdoption,
  beginDerivationAdoption,
  listStateSnapshots,
  launchAdoptionProbe,
  readDerivationAdoption,
  recordAdoptionSce,
} from "../services/dynamic_state/state_migration";
import { runAnalytics } from "../services/run_rows";
import { readInstanceNetworkView } from "../services/network_authorization";

/**
 * A submission's stored source is the provenance of record. `git` sources are
 * the same App for everyone and share a Compute through their reuse key; a
 * `local_archive` is one person's bytes and never gets one.
 */
function readSubmissionOrigin(sourceJson: string): {
  originKind: ComputeOriginKind;
  originKey: string | null;
  displayName: string | null;
} | null {
  let source: Record<string, unknown>;
  try {
    source = JSON.parse(sourceJson) as Record<string, unknown>;
  } catch {
    return null;
  }
  if (source.kind === "local_archive") {
    return {
      originKind: "local_upload",
      originKey: null,
      displayName:
        typeof source.display_name === "string" ? source.display_name : null,
    };
  }
  if (source.kind !== "git") return null;
  const repository =
    typeof source.canonical_repository === "string"
      ? source.canonical_repository
      : null;
  const originKey = computeOriginKey("github_public", repository);
  if (!originKey) return null;
  return {
    originKind: "github_public",
    originKey,
    displayName: typeof source.repo === "string" ? source.repo : null,
  };
}

function listingName(listingJson: string): string | null {
  try {
    const listing = JSON.parse(listingJson) as Record<string, unknown>;
    return typeof listing.name === "string" ? listing.name : null;
  } catch {
    return null;
  }
}

const routes = new Hono<AppEnv>();
export const ownedInstanceLifecycleRoutes = new Hono<AppEnv>();
/**
 * The owner's own picture for an App: written, cleared and served.
 *
 * Its own group because an independent Coordinator mounts it directly (the
 * self-hosted shell reads the same `icon_image_path` the hosted PWA does) while
 * the rest of this control plane stays hosted-only for now.
 */
export const ownedAppIconRoutes = new Hono<AppEnv>();

/** `requireAuth()` has already run wherever this is called. */
function userId(c: Context<AppEnv>): string {
  const id = c.get("user")?.id;
  if (!id) throw new Error("Personal Apps authentication invariant failed.");
  return id;
}

function baseHostOf(env: AppEnv["Bindings"]): string {
  return appProxyBaseHost(env) ?? APP_PROXY_DEFAULT_BASE_HOST;
}

/** How many rooms one presence read may fan out to. */
const PRESENCE_FANOUT_LIMIT = 24;

const fromAuthoringSchema = z.object({
  submission_id: z.string().min(1).max(128),
  display_name: z.string().trim().min(1).max(120).optional(),
});

/**
 * Turns a finished authoring submission into an App the person owns.
 *
 * Nothing about the artifact is taken from the client: the capsule revision
 * comes from the submission's authoring session and the materialization from
 * the registry. A client that could name its own materialization could point
 * its instance at somebody else's build.
 */
routes.post(
  "/computes/from-authoring",
  requireAuth(),
  // `allowAppOrigin` is REQUIRED here: the PWA is served from a different
  // origin than this API in every deployment, so a bare same-origin check
  // rejects every real call from it. Verified on staging, where Remove App
  // answered `cross_origin_rejected` without it.
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", fromAuthoringSchema),
  async (c) => {
    const ownerUserId = userId(c);
    const body = c.req.valid("json");
    const db = createDb(c.env.DB);

    const [submission] = await db
      .select()
      .from(capsuleSubmissions)
      .where(eq(capsuleSubmissions.id, body.submission_id))
      .limit(1);
    if (!submission || submission.userId !== ownerUserId) {
      return c.json({ error: "submission_not_found" }, 404);
    }

    const [authoring] = await db
      .select()
      .from(capsuleAuthoringSessions)
      .where(eq(capsuleAuthoringSessions.submissionId, submission.id))
      .limit(1);
    const capsuleRevisionId = authoring?.currentCapsuleRevisionId;
    if (!capsuleRevisionId) {
      return c.json({ error: "authoring_revision_not_ready" }, 409);
    }

    const materialization = await findReadyStaticMaterialization(
      db,
      capsuleRevisionId,
    );
    if (!materialization) {
      // v0 is Static-Web-only by design. A submission that built into a
      // compute lane has no artifact the browser can be the evaluator for.
      return c.json({ error: "static_materialization_not_ready" }, 409);
    }

    // Origin provenance is read from the submission's own stored source, not
    // from anything the caller sent: the reuse key decides which Compute the
    // instance attaches to.
    const origin = readSubmissionOrigin(submission.sourceJson);
    if (!origin) {
      return c.json({ error: "source_provenance_missing" }, 409);
    }
    const displayName =
      body.display_name?.trim() ||
      origin.displayName ||
      listingName(submission.listingJson) ||
      "Untitled App";

    const instance = await createComputeInstance(db, {
      idempotencyKey: c.req.header("Idempotency-Key"),
      ownerUserId,
      displayName,
      originKind: origin.originKind,
      originKey: origin.originKey,
      capsuleRevisionId,
      staticMaterializationId: materialization.id,
      baseHost: baseHostOf(c.env),
    });
    return c.json({ instance }, 201);
  },
);

// ─── Formation: add an App from an uploaded folder or file ──────────────────
//
// The path the authoring pipeline above takes for the same upload builds a
// guest image for it. This one does not: a page of HTML is not something that
// needs an operating system, and Formation forms it into a static artifact in
// seconds, with no Run, no runner slot and no VM.
//
// Three calls, because a build takes time and a browser tab should not hold a
// connection open for it: create, poll, open.

const fromUploadSchema = z.object({
  upload_id: z.string().min(1).max(128),
  display_name: z.string().trim().min(1).max(120).optional(),
});

routes.post(
  "/computes/from-upload",
  requireAuth(),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", fromUploadSchema),
  async (c) => {
    const body = c.req.valid("json");
    try {
      return c.json(
        await createSourceSchema(
          c.env,
          userId(c),
          c.req.header("Idempotency-Key") ?? `upload:${body.upload_id}`,
          { legacy_upload_id: body.upload_id, display_name: body.display_name },
        ),
        202,
      );
    } catch (error) {
      if (error instanceof SourceServiceError)
        return c.json({ error: error.code, ...(error.details ? { details: error.details } : {}) }, error.status);
      if (error instanceof SourceInputError)
        return c.json({ error: error.code }, 400);
      throw error;
    }
  },
);

const openSchemaSchema = z.object({
  compute_schema_id: z.string().min(1).max(128),
});

// Open an App on a schema Formation has already accepted.
routes.post(
  "/computes/:computeId/instances",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", openSchemaSchema),
  async (c) => {
    const ownerUserId = userId(c);
    const db = createDb(c.env.DB);

    const [compute] = await db
      .select()
      .from(computes)
      .where(eq(computes.id, c.req.param("computeId")))
      .limit(1);
    if (!compute || compute.ownerUserId !== ownerUserId) {
      return c.json({ error: "compute_not_found" }, 404);
    }

    // The schema must belong to THIS Compute. Without the check a caller could
    // name any schema id and open an instance of software that is not theirs.
    const [schema] = await db
      .select({ id: computeSchemas.id })
      .from(computeSchemas)
      .where(
        and(
          eq(computeSchemas.id, c.req.valid("json").compute_schema_id),
          eq(computeSchemas.computeId, compute.id),
        ),
      )
      .limit(1);
    if (!schema) return c.json({ error: "compute_schema_not_found" }, 404);

    try {
      const instance = await instanceOfSchema(db, {
        ownerUserId,
        compute,
        schemaId: schema.id,
        baseHost: baseHostOf(c.env),
        idempotencyKey: c.req.header("Idempotency-Key"),
      });
      return c.json({ instance }, 201);
    } catch (error) {
      if (error instanceof InstanceCreationError)
        return c.json({ error: error.code }, error.status);
      throw error;
    }
  },
);

// Remove App: this person is done with this App, on every device.
//
// The plural in the path is the whole point — the DELETE below `/computes/:id`
// takes the App's instances, not the Compute. Deleting the Compute would take
// software that is shared and immutable; see `removeAppForOwner`.
routes.delete(
  "/computes/:computeId/instances",
  requireAuth("apps:delete"),
  // `allowAppOrigin` is REQUIRED here for the same reason as the single-App
  // delete: the PWA is served from a different origin than this API in every
  // deployment, so a bare same-origin check rejects every real call from it.
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const result = await removeAppForOwner(createDb(c.env.DB), {
      computeId: c.req.param("computeId"),
      ownerUserId: userId(c),
    });
    if (!result.ok) {
      return c.json(
        { error: result.error },
        result.error === "state_volume_retained" ? 409 : 404,
      );
    }
    return c.json({
      status: "deleted",
      deleted_instance_ids: result.deletedInstanceIds,
    });
  },
);

const updateFromUploadSchema = z.object({
  upload_id: z.string().min(1).max(128),
  /** The schema this update is FROM — the one the person is looking at. */
  from_schema_id: z.string().min(1).max(128),
});

/**
 * Update App: new software for a Compute somebody already has.
 *
 * Deliberately not `POST /computes/from-upload` with an extra field. That one
 * MAKES a Compute; this one targets one that exists, and the authorization is
 * a different question — not "who are you" but "is this your App, and are you
 * looking at the version you think you are".
 *
 * What it does NOT do is apply anything. Formation mints a new ComputeSchema
 * on this same Compute and stops there: no instance pointer moves, no Run
 * wakes, no URL changes. A schema that no instance points at IS the record of
 * "built, not adopted" — which is why there is no UpdateCandidate table.
 */
routes.post(
  "/computes/:computeId/update-from-upload",
  requireAuth(),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", updateFromUploadSchema),
  async (c) => {
    const body = c.req.valid("json");
    try {
      return c.json(
        await createSourceSchema(
          c.env,
          userId(c),
          c.req.header("Idempotency-Key") ??
            `update:${body.from_schema_id}:${body.upload_id}`,
          { legacy_upload_id: body.upload_id },
          {
            computeId: c.req.param("computeId"),
            fromSchemaId: body.from_schema_id,
          },
        ),
        202,
      );
    } catch (error) {
      if (error instanceof SourceServiceError)
        return c.json({ error: error.code, ...(error.details ? { details: error.details } : {}) }, error.status);
      if (error instanceof SourceInputError)
        return c.json({ error: error.code }, 400);
      throw error;
    }
  },
);

/**
 * Can this candidate carry this App's data across?
 *
 * Asked BEFORE anything is applied, so a person is told "this build cannot
 * keep your data" while the old software is still running, rather than after
 * a half-done switch. Same rule as the apply itself uses — there is one
 * compatibility rule and this reads it, it does not restate it.
 */
routes.get(
  "/compute-instances/:id/schema-compatibility",
  requireAuth(),
  async (c) => {
    const db = createDb(c.env.DB);
    const instance = await getComputeInstance(db, {
      instanceId: c.req.param("id"),
      viewerUserId: userId(c),
      baseHost: baseHostOf(c.env),
    });
    if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);
    if (instance.role !== "owner") {
      return c.json({ error: "compute_instance_not_found" }, 404);
    }

    const toSchemaId = c.req.query("to_schema_id") ?? "";
    if (!toSchemaId) return c.json({ error: "to_schema_id_required" }, 400);

    // A schema belonging to a DIFFERENT Compute is refused as "not found"
    // rather than "incompatible": whether somebody else's schema exists is
    // not this caller's to learn, and it is not a candidate for this App in
    // any case.
    const [target] = await db
      .select({ id: computeSchemas.id })
      .from(computeSchemas)
      .where(
        and(
          eq(computeSchemas.id, toSchemaId),
          eq(computeSchemas.computeId, instance.compute_id),
        ),
      )
      .limit(1);
    if (!target) return c.json({ error: "target_schema_not_found" }, 404);

    const contract = await stateContractCompatible(
      db,
      instance.schema_id,
      toSchemaId,
    );
    // Asked before the person confirms, so "this version is waiting for
    // approval" is shown while the running version is still in place.
    const runnable = await targetRunnable(db, toSchemaId);
    return c.json({
      compatible: contract.compatible,
      from_schema_id: instance.schema_id,
      to_schema_id: toSchemaId,
      reason: contract.compatible ? null : contract.reason,
      runnable: runnable.ok,
      blocked_reason: runnable.ok ? null : runnable.error,
    });
  },
);

// ─── What I call this App, and what its icon looks like to me ──────────────
//
// Authorization is "I may USE an instance of this Compute", NOT "I own this
// Compute". Personalization is user-local ((userId, computeId) scope): Alice
// renaming her view must not change Bob's. Owner-only would lock out editors
// of a shared_instance from naming their own view, while checking Compute
// ownership would let one account personalize for everyone.
async function canPersonalizeCompute(
  db: ReturnType<typeof createDb>,
  computeId: string,
  userId: string,
): Promise<boolean> {
  const instances = await db
    .select({ id: computeInstances.id })
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.computeId, computeId),
        inArray(computeInstances.status, ["active", "deleting"]),
      ),
    )
    .limit(10);
  for (const inst of instances) {
    const role = await instanceRoleFor(db, { instanceId: inst.id, userId });
    if (mayUse(role)) return true;
  }
  return false;
}
const personalizationSchema = z.object({
  display_name: z.string().max(120).nullable().optional(),
  icon_color: z.string().max(32).nullable().optional(),
  icon_glyph: z.string().max(64).nullable().optional(),
});

routes.patch(
  "/computes/:computeId/personalization",
  requireAuth(),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", personalizationSchema),
  async (c) => {
    const ownerUserId = userId(c);
    const computeId = c.req.param("computeId");
    const db = createDb(c.env.DB);

    if (!(await canPersonalizeCompute(db, computeId, ownerUserId))) {
      return c.json({ error: "compute_not_found" }, 404);
    }

    const body = c.req.valid("json");
    const validated = validatePersonalization({
      displayName: body.display_name,
      iconColor: body.icon_color,
      iconGlyph: body.icon_glyph,
    });
    if (!validated.ok) return c.json({ error: validated.code }, 400);

    const saved = await personalize(db, {
      userId: ownerUserId,
      computeId,
      patch: validated.value,
    });
    return c.json({
      compute_id: computeId,
      display_name: saved.displayName,
      icon_color: saved.iconColor,
      icon_glyph: saved.iconGlyph,
    });
  },
);

// ─── An uploaded picture for an App's icon ──────────────────────────────────
//
// Kept out of `PATCH .../personalization` on purpose. That endpoint takes JSON
// and each of its fields is independently settable; an image is bytes, and its
// key, type and digest have to move together or a half-written icon exists.
//
// The bytes go to the EXISTING assets bucket, not the static-artifact store —
// see `icon_image.ts` for why that boundary is worth keeping.

/** Somebody who may USE an instance of this Compute, or a reason they may not. */
async function requireComputeMembership(
  c: Context<AppEnv>,
): Promise<
  | { ok: true; userId: string; computeId: string }
  | { ok: false; response: Response }
> {
  const ownerUserId = userId(c);
  const computeId = requiredRouteParam(c.req.param("computeId"));
  const db = createDb(c.env.DB);
  if (!(await canPersonalizeCompute(db, computeId, ownerUserId))) {
    return { ok: false, response: c.json({ error: "compute_not_found" }, 404) };
  }
  return { ok: true, userId: ownerUserId, computeId };
}

ownedAppIconRoutes.put(
  "/computes/:computeId/icon",
  requireAuth(),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const allowed = await requireComputeMembership(c);
    if (!allowed.ok) return allowed.response;

    // Bounded before buffering: a request that could never be accepted should
    // not be read into memory on its way to being refused.
    const declared = Number(c.req.header("content-length") ?? "0");
    if (Number.isFinite(declared) && declared > MAX_ICON_BYTES) {
      return c.json({ error: "icon_too_large" }, 413);
    }
    const body = await c.req.arrayBuffer();
    // Validation, the bucket write and the personalization row are one
    // service call: the host administrator's CLI asks for the same picture
    // acceptance the PWA does, and must not grow a second copy of it.
    const stored = await storePersonalAppIcon({
      db: createDb(c.env.DB),
      bucket: c.env.ASSETS_BUCKET,
      userId: allowed.userId,
      computeId: allowed.computeId,
      bytes: new Uint8Array(body),
      contentType: c.req.header("content-type") ?? "",
    });
    if (!stored.ok) {
      return c.json(
        stored.message === undefined
          ? { error: stored.code }
          : { error: stored.code, message: stored.message },
        stored.status,
      );
    }
    return c.json({
      compute_id: allowed.computeId,
      icon_image_path: stored.iconImagePath,
    });
  },
);

ownedAppIconRoutes.delete(
  "/computes/:computeId/icon",
  requireAuth(),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const allowed = await requireComputeMembership(c);
    if (!allowed.ok) return allowed.response;
    await clearPersonalAppIcon({
      db: createDb(c.env.DB),
      bucket: c.env.ASSETS_BUCKET,
      userId: allowed.userId,
      computeId: allowed.computeId,
    });
    return c.json({ compute_id: allowed.computeId, icon_image_path: null });
  },
);

// Session-authorized, so an `<img>` needs `crossorigin="use-credentials"`.
// The alternative — a public URL keyed by digest — would make somebody's
// uploaded picture readable by anyone who saw the URL once.
ownedAppIconRoutes.get("/computes/:computeId/icon", requireAuth(), async (c) => {
  const allowed = await requireComputeMembership(c);
  if (!allowed.ok) return allowed.response;
  const db = createDb(c.env.DB);
  return servePersonalAppIcon(c, await readPersonalization(db, {
    userId: allowed.userId,
    computeId: allowed.computeId,
  }), ICON_CACHE_CONTROL);
});

routes.get("/compute-instances/:id/owner-icon", requireAuth("apps:read"), async (c) => {
  const db = createDb(c.env.DB);
  const instanceId = c.req.param("id");
  const [instance] = await db.select({
    ownerUserId: computeInstances.ownerUserId,
    computeId: computeInstances.computeId,
  }).from(computeInstances).where(and(
    eq(computeInstances.id, instanceId),
    inArray(computeInstances.status, ["active", "deleting"]),
  )).limit(1);
  if (!instance || !mayUse(await instanceRoleFor(db, { instanceId, userId: userId(c) }))) {
    return iconNotFound(c);
  }
  return serveInstanceOwnerIcon(c, db, instance);
});

/**
 * A picture this entrance will not serve, for any reason.
 *
 * The hosted owner-icon route and the self-hosted one answer the same JSON:
 * a viewer must not be able to tell "no such Instance" from "not yours", and
 * a stale digest is the same missing picture. Exported so the self-hosted
 * entry (selfhost/instance-icon.ts) gives that answer without restating it.
 */
export function iconNotFound(c: Context<AppEnv>) {
  return c.json({ error: "icon_not_found" }, 404, {
    "Cache-Control": "private, no-store",
  });
}

/**
 * Serve the owner's uploaded picture for one Instance.
 *
 * The hosted route above and the self-hosted one resolve who may see it under
 * different admission rules; once a viewer is admitted, the picture itself is
 * this one call, so the two entrances cannot drift on the digest fence, the
 * response headers or the bytes.
 */
export async function serveInstanceOwnerIcon(
  c: Context<AppEnv>,
  db: Database,
  instance: { ownerUserId: string; computeId: string },
) {
  return servePersonalAppIcon(c, await readPersonalization(db, {
    userId: instance.ownerUserId,
    computeId: instance.computeId,
  }), "private, no-store");
}

async function servePersonalAppIcon(
  c: Context<AppEnv>,
  personal: Personalization,
  versionedCache: string,
) {
  const missing = () => iconNotFound(c);
  if (!personal.iconImageKey || !personal.iconImageType) {
    return missing();
  }
  // Same fence as the schema icon: a URL that names a digest the current
  // picture no longer has must not be answered with the new bytes, or the
  // immutable copy under the old URL could never be replaced. A legacy URL
  // with no digest is served revalidatable (`no-cache`), not immutable.
  const requested = c.req.query("v");
  if (requested && requested !== personal.iconImageDigest) {
    return missing();
  }
  const object = await c.env.ASSETS_BUCKET.get(personal.iconImageKey);
  if (!object) return missing();

  const headers: Record<string, string> = {
    // The stored type, and `nosniff` so the browser does not form a second
    // opinion about bytes somebody uploaded.
    "Content-Type": personal.iconImageType,
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": requested || versionedCache === "private, no-store"
      ? versionedCache
      : "private, no-cache",
    "Content-Security-Policy": "default-src 'none'; sandbox",
  };
  if (personal.iconImageDigest) headers.ETag = `"${personal.iconImageDigest}"`;
  return new Response(object.body, { headers });
}

// How much of this account's saved data Ato is keeping, and the ceiling.
//
// Measured from the rows that exist rather than read off a counter, so the
// number shown to a person is the same arithmetic the write guard applies —
// there is no drift to reconcile because there is nothing kept in step.
routes.get("/account/storage", requireAuth(), async (c) => {
  return c.json(
    await measureAccountStorage(createDb(c.env.DB), {
      userId: userId(c),
      env: c.env,
      quotaBytes: accountStorageQuotaBytes(c.env),
    }),
  );
});

// Kept data of Apps taken out of the Library (Settings › Data & storage).
// Registered before `/compute-instances/:id`.
routes.get(
  "/compute-instances/uninstalled",
  requireAuth("apps:read"),
  async (c) => {
    c.header("Cache-Control", "private, no-store");
    return c.json({
      instances: await listUninstalledComputeInstances(createDb(c.env.DB), {
        ownerUserId: userId(c),
        baseHost: baseHostOf(c.env),
      }),
    });
  },
);

routes.get("/compute-instances", requireAuth("apps:read"), (c) =>
  listLibraryInstances(c, userId(c), baseHostOf(c.env)),
);

/**
 * Who is in each of my Apps right now.
 *
 * My Apps draws the people currently in an App under its tile. The presence
 * plane is ephemeral and lives in one Durable Object per instance, so the
 * honest way to ask is to ask those rooms — NOT to open a presence socket per
 * tile, which would make the home screen a publisher in every room it merely
 * wanted to look at.
 *
 * The rooms are Ato's, not the App's: reading one wakes no Run and costs the
 * owner nothing, unlike a request to the App's own host.
 *
 * Scoped to the caller's own listing, so this can only ever report rooms the
 * viewer is already entitled to see. Participants are the presence plane's
 * pseudonyms — an animal, a colour and a role — never account identity, which
 * is what lets a signed-out guest appear here at all.
 */
routes.get("/compute-instances/presence", requireAuth(), async (c) => {
  if (!c.env.COOP_PRESENCE_ROOM) {
    return c.json({ instances: [] });
  }
  const db = createDb(c.env.DB);
  const instances = await listComputeInstances(db, {
    ownerUserId: userId(c),
    baseHost: baseHostOf(c.env),
  });
  // The App Room plane carries presence for apps adopted onto the realtime
  // lane; it is consulted only when the coop plane reports nobody, so an app
  // running both bridges never double-counts a person.
  const appRoomAvailable =
    envFlagOn(c.env.APP_ROOM_ENABLED) && Boolean(c.env.APP_ROOM);
  // A launcher holds a handful of Apps. Bound it anyway: this fans out, and a
  // pathological account must not turn one page load into unbounded work.
  const rooms = instances.slice(0, PRESENCE_FANOUT_LIMIT);
  const results = await Promise.all(
    rooms.map(async (instance) => {
      try {
        const stub = c.env.COOP_PRESENCE_ROOM.get(
          c.env.COOP_PRESENCE_ROOM.idFromName(instance.instance_id),
        );
        const response = await stub.fetch(
          "https://coop-presence.internal/roster",
          {
            headers: { "x-coop-roster": "1" },
          },
        );
        if (!response.ok) return null;
        const payload = (await response.json()) as {
          online?: number;
          participants?: unknown[];
        };
        if (payload.participants?.length || !appRoomAvailable) {
          return {
            instance_id: instance.instance_id,
            compute_id: instance.compute_id,
            online: payload.online ?? payload.participants?.length ?? 0,
            participants: payload.participants ?? [],
          };
        }
        const roomRoster = await appRoomRosterFor(c.env, instance.instance_id);
        if (!roomRoster) return null;
        return {
          instance_id: instance.instance_id,
          compute_id: instance.compute_id,
          online: roomRoster.online,
          participants: roomRoster.participants,
        };
      } catch {
        // Presence is decoration. A room that cannot be reached means "nobody
        // shown", never a failed home screen.
        return null;
      }
    }),
  );
  return c.json({ instances: results.filter(Boolean) });
});

/**
 * The latest successful operation Actor for each of my Apps. This is a
 * separate projection from the presence route: a socket or MCP connection
 * alone is not evidence that an operation was applied.
 */
routes.get("/compute-instances/operators", requireAuth(), async (c) => {
  return c.json({
    instances: await listInstanceOperators(c.env.DB, {
      ownerUserId: userId(c),
    }),
  });
});

routes.get(
  "/compute-instances/:id/execution-offer",
  requireAuth("apps:read"),
  async (c) => {
    const provider = c.req.query("provider");
    if (
      provider != null &&
      provider !== "personal_runner" &&
      provider !== "managed_cloud"
    ) {
      return c.json({ error: "invalid_execution_provider" }, 400);
    }
    const result = await planComputeInstanceExecution(createDb(c.env.DB), {
      poolEnv: c.env,
      instanceId: c.req.param("id"),
      userId: userId(c),
      provider,
    });
    c.header("Cache-Control", "private, no-store");
    if (!result.ok) {
      return c.json(
        { error: result.error, detail: result.detail },
        result.error === "compute_instance_not_found" ? 404 : 409,
      );
    }
    return c.json({ offer: result.plan.offer });
  },
);

const executionPlacementSchema = z
  .object({
    provider: z.enum(["personal_runner", "managed_cloud"]),
    quote_id: z.string().min(1).max(200),
  })
  .strict();

/**
 * Confirm where this App's process runs (ato-api#632).
 *
 * Only against the quote the owner was shown: it is recomputed here and must
 * match. Every later start reads this decision and re-checks it; nothing else
 * chooses a boundary.
 */
routes.put(
  "/compute-instances/:id/execution-placement",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", executionPlacementSchema),
  async (c) => {
    const body = c.req.valid("json");
    const result = await confirmExecutionPlacement(createDb(c.env.DB), {
      poolEnv: c.env,
      allowFreeManagedCpu: c.env.ACCOUNT_RUN_CONCURRENCY_ENABLED === "true",
      instanceId: c.req.param("id"),
      userId: userId(c),
      provider: body.provider,
      quoteId: body.quote_id,
    });
    c.header("Cache-Control", "private, no-store");
    if (!result.ok) return c.json({ error: result.error }, result.status);
    return c.json({ execution_placement: result.placement });
  },
);

routes.get("/compute-instances/:id", requireAuth("apps:read"), async (c) => {
  const db = createDb(c.env.DB);
  const instance = await getComputeInstance(db, {
    instanceId: c.req.param("id"),
    viewerUserId: userId(c),
    baseHost: baseHostOf(c.env),
  });
  // A non-owner gets the same 404 as a stranger: whether somebody else's
  // instance id exists is not theirs to learn.
  if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);
  // Whether this App is on Discover is answered HERE rather than from a
  // second endpoint: App Detail already makes this call, and its publish
  // action must not render before it knows which of "Publish" and "Published"
  // it is. It is a sibling of `instance`, not a field on it — publication is
  // a decision about the App definition, not a property of one Instance, and
  // it is null for everybody except the publisher.
  //
  // `can_use_private_source` is the existing cloud entitlement, surfaced so the
  // Publish dialog can disable a paid-only choice WITHOUT a second request. It
  // is false for non-owners: publishing is owner-only anyway.
  //
  // `can_manage_source` is deliberately NOT `role === "owner"`. `role` is about
  // THIS Instance; source authority is about the SOURCE's Compute. Adding a
  // Discover App mints a user-owned Instance over somebody else's Compute, so
  // the client must use this flag — never `role` — to decide whether to show
  // the owner source action or fall back to the public source route.
  const [
    state,
    publication,
    entitlement,
    computeOwner,
    widgets,
    portableImport,
  ] = await Promise.all([
    withRuntimeState(db, instance),
    platformPorts().listing.publicationForInstance(db, {
      instanceId: instance.instance_id,
      userId: userId(c),
      baseHost: baseHostOf(c.env),
    }),
    instance.role === "owner"
      ? platformPorts().entitlements.activePlan(db, userId(c))
      : Promise.resolve(null),
    db
      .select({ ownerUserId: computes.ownerUserId })
      .from(computes)
      .where(eq(computes.id, instance.compute_id))
      .limit(1),
    // The Application's Home surfaces, read from the current revision's
    // non-semantic presentation descriptor. An Application without one
    // declares no widgets — App Detail then shows no "Add to Home".
    widgetsForSchema(db, instance.schema_id),
    db
      .select({
        id: portableApplicationImports.id,
        verificationStatus: portableApplicationImports.verificationStatus,
        launchBlockedReason: portableApplicationImports.launchBlockedReason,
        launchBlockedPolicyReason:
          portableApplicationImports.launchBlockedPolicyReason,
      })
      .from(portableApplicationImports)
      .where(
        and(
          eq(portableApplicationImports.instanceId, instance.instance_id),
          eq(portableApplicationImports.ownerUserId, userId(c)),
        ),
      )
      .limit(1),
  ]);
  return c.json({
    instance: {
      ...state,
      runtime_policy: await readRuntimePolicy(db, instance.instance_id),
      network_controls: await readInstanceNetworkView(db, instance.instance_id),
      setup_required: portableImport[0]?.launchBlockedPolicyReason
        ? { code: portableImport[0].launchBlockedPolicyReason }
        : portableImport[0]?.launchBlockedReason
          ? { code: portableImport[0].launchBlockedReason }
          : null,
      portable_export_available:
        portableImport[0]?.verificationStatus === "verified",
      prepared_import: instance.role === "owner"
        ? await preparedImportForOwner(c.env.DB, instance.instance_id, userId(c))
        : null,
    },
    ...(await platformPorts().anonymousTrial.readFields(
      db,
      instance.instance_id,
      instance.role === "owner",
    )),
    publication,
    can_use_private_source: entitlement !== null,
    can_manage_source: computeOwner[0]?.ownerUserId === userId(c),
    widgets,
  });
});

const runtimePolicySchema = z
  .object({
    mode: z.enum(["on_demand", "always_on"]),
    desired_state: z.enum(["running", "stopped"]).optional(),
  })
  .superRefine((value, ctx) => {
    if (value.mode === "on_demand" && value.desired_state === "running") {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["desired_state"],
        message: "on_demand cannot have desired_state=running",
      });
    }
  });

ownedInstanceLifecycleRoutes.patch(
  "/compute-instances/:id/runtime-policy",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  zValidator("json", runtimePolicySchema),
  async (c) => {
    const db = createDb(c.env.DB);
    const instanceId = c.req.param("id");
    const [instance] = await db
      .select({ id: computeInstances.id })
      .from(computeInstances)
      .where(
        and(
          eq(computeInstances.id, instanceId),
          eq(computeInstances.ownerUserId, userId(c)),
          eq(computeInstances.status, "active"),
        ),
      )
      .limit(1);
    if (!instance) {
      return c.json({ error: "compute_instance_not_found" }, 404);
    }
    const body = c.req.valid("json");
    const desiredState =
      body.desired_state ?? (body.mode === "always_on" ? "running" : "stopped");
    // Publish stop intent before revoking continuation authority. A Runner
    // whose control read raced just before this can classify the following
    // renewal refusal as an intentional clean stop.
    await stopInstanceRuntime(db, instanceId, c.env);
    const policy = await setRuntimePolicy(db, {
      instanceId,
      mode: body.mode,
      desiredState,
      updatedBy: userId(c),
    });

    // A Run launched under an on-demand hard deadline cannot be upgraded in
    // place to renewable authority. Drain it first; its clean stopped receipt
    // immediately queues the replacement under the new policy generation.
    const reconciliation =
      policy.mode === "always_on" && policy.desired_state === "running"
        ? await reconcileAlwaysOnInstances(db, c.env, runAnalytics(c), {
            limit: 1,
          })
        : null;
    return c.json({
      runtime_policy: await readRuntimePolicy(db, instanceId),
      reconciliation,
    });
  },
);

ownedInstanceLifecycleRoutes.post(
  "/compute-instances/:id/stop",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    const instanceId = c.req.param("id");
    const [instance] = await db
      .select({ id: computeInstances.id })
      .from(computeInstances)
      .where(
        and(
          eq(computeInstances.id, instanceId),
          eq(computeInstances.ownerUserId, userId(c)),
          inArray(computeInstances.status, ["active", "deleting"]),
        ),
      )
      .limit(1);
    if (!instance) {
      return c.json({ error: "compute_instance_not_found" }, 404);
    }
    const currentPolicy = await readRuntimePolicy(db, instanceId);
    const trialSleep = await platformPorts().anonymousTrial.sleep({
      env: c.env,
      db,
      instanceId,
    });
    const outcome = trialSleep.handled
      ? trialSleep.outcome
      : await stopInstanceRuntime(db, instanceId, c.env);
    const runtimePolicy =
      currentPolicy.mode === "always_on"
        ? await setRuntimePolicy(db, {
            instanceId,
            mode: "always_on",
            desiredState: "stopped",
            updatedBy: userId(c),
          })
        : currentPolicy;
    return c.json({
      status: outcome?.slept ? "stopping" : "sleeping",
      run_id: outcome?.runId ?? null,
      ...trialSleep.fields,
      runtime_policy: runtimePolicy,
    });
  },
);

// ─── GET /compute-instances/:id/data — what have I made with this app ───────
//
// A person told "your data follows your account" reasonably wants to see it.
// Without this the claim is unfalsifiable, and an unfalsifiable claim about
// somebody's data is worth less than no claim at all.
//
// The response describes the DATA, not the storage: which backend holds it is
// one metadata field, and the items look the same whichever one it is. See
// `data_preview.ts` for why it stops where it stops.
ownedInstanceLifecycleRoutes.get("/compute-instances/:id/data", requireAuth(), async (c) => {
  const db = createDb(c.env.DB);
  // Ownership first, through the same read every other instance route uses —
  // a preview that authorized differently from the rest would be the one place
  // somebody's data leaked.
  const instance = await getComputeInstance(db, {
    instanceId: c.req.param("id"),
    viewerUserId: userId(c),
    baseHost: baseHostOf(c.env),
  });
  if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);

  try {
    if (instance.role !== "owner" && await hasPrivateMigratedBoard(db, instance.instance_id))
      return c.json({ error: "compute_instance_not_found" }, 404);
    return c.json({
      data: await readDataPreview(
        db,
        instance.instance_id,
        instance.schema_id,
        c.env.ARTIFACT_BUCKET,
      ),
      // Runner-local volume, when the App's state lives in one. Owner only:
      // checkpoints and operations are the owner's to act on.
      volume:
        instance.role === "owner"
          ? await readVolumeSummary(db, instance.instance_id)
          : null,
    });
  } catch (cause) {
    // A stored-format fault is ours, not the caller's, and it must never read
    // as "you have no data".
    return c.json(
      {
        error: "compute_instance_data_unreadable",
        detail: cause instanceof Error ? cause.message : "unknown",
      },
      500,
    );
  }
});

// ─── GET /compute-instances/:id/software — what code is this App running ────
//
// A DESCRIPTION, not a capability. This is what the Code panel renders, so it
// is fetched on every visit — which is exactly why it must never carry a
// download URL, an object key or an upload id. Minting a bearer credential as
// a side effect of looking at a screen would put one in every cache that saw
// the response.
//
// Answers for an editor too, opaquely: they are using a real App and the panel
// has to render, but whose repository it came from is not theirs.
routes.get("/compute-instances/:id/software", requireAuth(), async (c) => {
  const db = createDb(c.env.DB);
  // Ownership through the same read every other instance route uses, so a
  // stranger gets the same 404 here as everywhere else and learns nothing
  // about whether the id exists.
  const instance = await getComputeInstance(db, {
    instanceId: c.req.param("id"),
    viewerUserId: userId(c),
    baseHost: baseHostOf(c.env),
  });
  if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);

  const described = await describeCurrentSoftware(db, {
    instanceId: instance.instance_id,
    viewerUserId: userId(c),
    schemaId: instance.schema_id,
  });
  if (described.outcome === "unavailable") {
    return c.json({ error: SOURCE_EXPORT_UNAVAILABLE }, 409);
  }
  return c.json(described.software);
});

// ─── POST /compute-instances/:id/source-export — give me the code ───────────
//
// A POST, and origin-guarded, because it MINTS A CREDENTIAL. A short-lived
// presigned GET is a bearer token for one object: a cross-origin page must not
// be able to cause one to be issued and read, and it must not be issuable by
// following a link. That is also why it is not folded into the GET above.
//
// The URL is returned and never persisted — no D1 row, no audit entry, no log
// line, including on the error paths below.
routes.post(
  "/compute-instances/:id/source-export",
  requireAuth(),
  // Same reasoning as every other mutating instance route: the PWA is served
  // from a different origin than this API in every deployment.
  requireSameOriginForAppMutations({ allowAppOrigin: true }),
  async (c) => {
    const db = createDb(c.env.DB);
    const instance = await getComputeInstance(db, {
      instanceId: c.req.param("id"),
      viewerUserId: userId(c),
      baseHost: baseHostOf(c.env),
    });
    if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);

    const authorized = await authorizeSourceExport(
      db,
      archiveTransportFromEnv(c.env),
      {
        instanceId: instance.instance_id,
        viewerUserId: userId(c),
        displayName: instance.display_name,
        now: new Date(),
      },
    );

    // Distinguished from `unavailable` on purpose. This caller can already SEE
    // and USE the App — telling them "not available" would describe a system
    // gap and invite a retry, when the honest answer is that using an App and
    // taking its source are different rights. Nothing is disclosed that they
    // did not already have: they reached this route by holding access to it.
    if (authorized.outcome === "forbidden") {
      return c.json({ error: SOURCE_EXPORT_FORBIDDEN }, 403);
    }
    if (authorized.outcome === "unavailable") {
      return c.json({ error: SOURCE_EXPORT_UNAVAILABLE }, 409);
    }
    return c.json(authorized.export);
  },
);

routes.get(
  "/compute-instances/:id/published-update",
  requireAuth("apps:read"),
  async (c) => {
    const db = createDb(c.env.DB);
    const instance = await getComputeInstance(db, {
      instanceId: c.req.param("id"),
      viewerUserId: userId(c),
      baseHost: baseHostOf(c.env),
    });
    if (!instance || instance.role !== "owner")
      return c.json({ error: "compute_instance_not_found" }, 404);
    c.header("Cache-Control", "private, no-store");
    if (!instance.discover_app_id) return c.json({ update: null });
    const listing = await platformPorts().listing.publishedInstanceListing(
      db,
      {
        listingId: instance.discover_app_id,
        computeId: instance.compute_id,
      },
    );
    if (!listing || listing.computeSchemaId === instance.schema_id)
      return c.json({ update: null });
    const contract = await stateContractCompatible(
      db,
      instance.schema_id,
      listing.computeSchemaId,
    );
    const runnable = await targetRunnable(db, listing.computeSchemaId);
    return c.json({
      update: {
        publication_id: listing.id,
        publication_version: listing.publicationVersion,
        from_schema_id: instance.schema_id,
        to_schema_id: listing.computeSchemaId,
        compatible: contract.compatible,
        reason: contract.reason ?? null,
        runnable: runnable.ok,
      },
    });
  },
);

// ─── POST /compute-instances/:id/schema — P4.5 Schema Update ────────────────
//
// "Update available / [Update]", from the API's side. The new Run is not
// started here: the next request wakes it by the ordinary cold-request path,
// so an update does not get a private way to start a Run.
routes.post(
  "/compute-instances/:id/schema",
  requireAuth("apps:write"),
  // Same guard as every other mutating instance route: the PWA is served from
  // a different origin than this API in every deployment, so a bare
  // same-origin check would reject every real call from it.
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const body = await c.req
      .json<{ to_schema_id?: unknown; expected_from_schema_id?: unknown; publication?: unknown }>()
      .catch(() => null);
    const toSchemaId =
      typeof body?.to_schema_id === "string" ? body.to_schema_id : "";
    if (!toSchemaId) {
      return c.json({ error: "to_schema_id_required" }, 400);
    }

    const publication = body?.publication === undefined ? undefined : z.object({ id:z.string().min(1).max(160),version:z.number().int().positive() }).strict().safeParse(body.publication);
    if(publication&&!publication.success)return c.json({error:"invalid_publication"},400);
    const result = await updateInstanceSchema(createDb(c.env.DB), {
      instanceId: c.req.param("id"),
      ownerUserId: userId(c),
      toSchemaId,
      publication: publication?.success ? publication.data : undefined,
      expectedFromSchemaId:
        typeof body?.expected_from_schema_id === "string"
          ? body.expected_from_schema_id
          : undefined,
    });
    if (!result.ok) {
      // A non-owner gets the same 404 as a stranger: whether somebody else's
      // instance id exists is not theirs to learn.
      const status =
        result.error === "instance_not_found" ||
        result.error === "target_schema_not_found"
          ? 404
          : 409;
      return c.json({ error: result.error, detail: result.detail }, status);
    }
    const { ok: _ok, ...payload } = result;
    return c.json(payload);
  },
);

routes.delete(
  "/compute-instances/:id",
  requireAuth("apps:delete"),
  // `allowAppOrigin` is REQUIRED here: the PWA is served from a different
  // origin than this API in every deployment, so a bare same-origin check
  // rejects every real call from it. Verified on staging, where Remove App
  // answered `cross_origin_rejected` without it.
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    // A Runner-local volume is deleted only by the explicit Delete data.
    if (await instanceHasRetainedVolume(db, c.req.param("id"))) {
      const [owned] = await db
        .select({ id: computeInstances.id })
        .from(computeInstances)
        .where(
          and(
            eq(computeInstances.id, c.req.param("id")),
            eq(computeInstances.ownerUserId, userId(c)),
          ),
        )
        .limit(1);
      if (owned) return c.json({ error: "state_volume_retained" }, 409);
    }
    const removed = await deleteComputeInstance(db, {
      instanceId: c.req.param("id"),
      ownerUserId: userId(c),
    });
    if (!removed) return c.json({ error: "compute_instance_not_found" }, 404);
    return c.json({ status: "deleted" });
  },
);

/**
 * Uninstall keeps the data; only the running work and the Library entry go.
 * The same stop the Stop button performs, so an `always_on` App does not get
 * restarted by its reconciler while it is out of the Library.
 */
async function stopUninstalledRuntime(
  db: ReturnType<typeof createDb>,
  instanceId: string,
  actor: string,
  env: AppEnv["Bindings"],
): Promise<void> {
  const policy = await readRuntimePolicy(db, instanceId);
  if (
    !(await platformPorts().anonymousTrial.stopForUninstall({
      env,
      db,
      instanceId,
    }))
  ) {
    await stopInstanceRuntime(db, instanceId, env);
  }
  if (policy.mode === "always_on") {
    await setRuntimePolicy(db, {
      instanceId,
      mode: "always_on",
      desiredState: "stopped",
      updatedBy: actor,
    });
  }
}

// Uninstall: out of the Library, data KEPT. `DELETE` below is data deletion.
routes.post(
  "/compute-instances/:id/uninstall",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    const target = { instanceId: c.req.param("id"), ownerUserId: userId(c) };
    // Stop first: stopping finds the Run through its live route, which the
    // uninstall then detaches.
    const owned = await ownedActiveInstanceIds(db, target);
    if (owned.length === 0)
      return c.json({ error: "compute_instance_not_found" }, 404);
    for (const id of owned) await stopUninstalledRuntime(db, id, userId(c), c.env);
    const ids = await uninstallComputeInstances(db, target);
    if (!ids) return c.json({ error: "compute_instance_not_found" }, 404);
    return c.json({ status: "uninstalled", uninstalled_instance_ids: ids });
  },
);

// The Library tile is one App (one Compute), so its Uninstall takes every
// Instance of it that the caller owns — data kept, like the single call.
routes.post(
  "/computes/:computeId/uninstall",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    const target = { computeId: c.req.param("computeId"), ownerUserId: userId(c) };
    // Stop first: stopping finds the Run through its live route, which the
    // uninstall then detaches.
    const owned = await ownedActiveInstanceIds(db, target);
    if (owned.length === 0)
      return c.json({ error: "compute_instance_not_found" }, 404);
    for (const id of owned) await stopUninstalledRuntime(db, id, userId(c), c.env);
    const ids = await uninstallComputeInstances(db, target);
    if (!ids) return c.json({ error: "compute_instance_not_found" }, 404);
    return c.json({ status: "uninstalled", uninstalled_instance_ids: ids });
  },
);

routes.post(
  "/compute-instances/:id/reinstall",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    const restored = await reinstallComputeInstance(db, {
      instanceId: c.req.param("id"),
      ownerUserId: userId(c),
    });
    if (!restored) return c.json({ error: "compute_instance_not_found" }, 404);
    const instance = await getComputeInstance(db, {
      instanceId: c.req.param("id"),
      viewerUserId: userId(c),
      baseHost: baseHostOf(c.env),
    });
    return c.json({ status: "installed", instance });
  },
);

routes.post(
  "/compute-instances/:id/reset-state",
  requireAuth(),
  // `allowAppOrigin` is REQUIRED here: the PWA is served from a different
  // origin than this API in every deployment, so a bare same-origin check
  // rejects every real call from it. Verified on staging, where Remove App
  // answered `cross_origin_rejected` without it.
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const db = createDb(c.env.DB);
    const instance = await getComputeInstance(db, {
      instanceId: c.req.param("id"),
      viewerUserId: userId(c),
      baseHost: baseHostOf(c.env),
    });
    if (!instance) return c.json({ error: "compute_instance_not_found" }, 404);

    // A volume-backed App: Delete data is an explicit delete of its volume
    // on its Runner, after the current Run's stop is confirmed.
    if (await instanceHasRetainedVolume(db, instance.instance_id)) {
      if (instance.role !== "owner") {
        return c.json({ error: "compute_instance_not_found" }, 404);
      }
      const started = await startVolumeOperation(db, {
        instanceId: instance.instance_id,
        kind: "delete",
        requestedBy: userId(c),
      });
      if (!started.ok) return c.json({ error: started.code }, 409);
      return c.json(
        { status: "deleting", operation: volumeOperationView(started.value) },
        202,
      );
    }
    const reset = await resetInstanceState(
      db,
      instance.instance_id,
      accountStorageQuotaBytes(c.env),
      c.env.ARTIFACT_BUCKET,
    );
    if (!reset.ok) return c.json({ error: reset.code }, 409);
    c.executionCtx.waitUntil(
      dispatchInstanceStateOutbox(c.env, instance.instance_id),
    );
    return c.json({ status: "reset", revision: reset.revision });
  },
);

// Explicit owner wake uses the same single-flight and placement checks as the app proxy.
routes.post(
  "/compute-instances/:id/start",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({ allowAppOrigin: true, allowVerifiedAccountBearer: true }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const outcome = await ensureReadyRoute(owned.db, c.env, runAnalytics(c), {
      instanceId: owned.instance.instance_id,
      ownerUserId: userId(c),
    });
    c.header("Cache-Control", "private, no-store");
    if (outcome.ok) return c.json({ status: "ready", run_id: outcome.route.runId });
    if (outcome.retryAt !== undefined) {
      const retryAfter =
        await platformPorts().platformPlacement.retryAfterSeconds(
          outcome.retryAt,
        );
      c.header("Retry-After", String(retryAfter));
      return c.json({ error: outcome.failureCode, retry_after_seconds: retryAfter }, 429);
    }
    if (outcome.reason === "wake_timeout") {
      // An in-flight wake may still be creating its route. The latest route can
      // belong to an older Run, so do not guess this wake's identity here.
      return c.json({ status: "starting", run_id: null }, 202);
    }
    return c.json({ error: outcome.failureCode ?? outcome.reason }, 409);
  },
);

// Owner-only observations; no launch or storage authority is minted.
ownedInstanceLifecycleRoutes.get("/compute-instances/:id/runtime-evidence", requireAuth("apps:read"), async (c) => {
  const evidence = await readRuntimeEvidence(c.env.DB, requiredRouteParam(c.req.param("id")), userId(c));
  c.header("Cache-Control", "private, no-store");
  return evidence ? c.json({ evidence }) : c.json({ error: "compute_instance_not_found" }, 404);
});

ownedInstanceLifecycleRoutes.get("/compute-instances/:id/runs/:runId/contract-receipt", requireAuth("apps:read"), async (c) => {
  const receipt = await readOwnedProcessRunReceipt(c.env.DB, {
    instanceId: requiredRouteParam(c.req.param("id")),
    runId: requiredRouteParam(c.req.param("runId")),
    ownerId: userId(c),
  });
  c.header("Cache-Control", "private, no-store");
  return receipt ? c.json(receipt) : c.json({ error: "not_found" }, 404);
});

// ─── Runner-local volume: checkpoint, restore, operation status ─────────────
//
// Owner only. Each operation runs from a confirmed-stopped state: the current
// Run is drained and stopped first, and no Run starts until it ends.
export function volumeOperationView(op: VolumeOperation) {
  return {
    id: op.id,
    kind: op.kind,
    status: op.status,
    result_revision_id: op.resultRevisionId,
    target_revision_id: op.targetRevisionId,
    error: op.error,
    created_at: op.createdAt,
    finished_at: op.finishedAt,
    recovery_hold:
      op.recoveryHoldGeneration && op.recoveryHoldStatus
        ? {
            generation: op.recoveryHoldGeneration,
            status: op.recoveryHoldStatus,
          }
        : null,
  };
}

async function ownedInstance(c: Context<AppEnv>) {
  const db = createDb(c.env.DB);
  const instance = await getComputeInstance(db, {
    instanceId: c.req.param("id") ?? "",
    viewerUserId: userId(c),
    baseHost: baseHostOf(c.env),
  });
  return instance?.role === "owner" ? { db, instance } : null;
}

ownedInstanceLifecycleRoutes.get("/compute-instances/:id/prepared-import", requireAuth("apps:read"), async c => {
  c.header("Cache-Control", "no-store");
  const owned = await ownedInstance(c);
  if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
  return c.json({ prepared_import: await preparedImportForOwner(c.env.DB, owned.instance.instance_id, userId(c)) });
});

routes.get("/compute-instances/:id/runs/:runId/leases/:leaseId/compute-status", requireAuth(), async (c) => {
  c.header("Cache-Control", "no-store");
  const owned = await ownedInstance(c);
  if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
  const status = await platformPorts().placement.instanceRunComputeStatus(
    c.env.DB,
    owned.db,
    {
      instanceId: owned.instance.instance_id,
      runId: c.req.param("runId"),
      leaseId: c.req.param("leaseId"),
      ownerUserId: userId(c),
    },
  );
  return status
    ? c.json({ compute: status })
    : c.json({ error: "compute_run_not_found" }, 404);
});

ownedInstanceLifecycleRoutes.post(
  "/compute-instances/:id/state/checkpoints",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const started = await startVolumeOperation(owned.db, {
      instanceId: owned.instance.instance_id,
      kind: "checkpoint",
      requestedBy: userId(c),
    });
    if (!started.ok) return c.json({ error: started.code }, 409);
    return c.json({ operation: volumeOperationView(started.value) }, 202);
  },
);

const restoreSchema = z.object({ revision_id: z.string().min(1).max(128) });

ownedInstanceLifecycleRoutes.post(
  "/compute-instances/:id/state/restore",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const parsed = restoreSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.json({ error: "revision_id_required" }, 400);
    const started = await startVolumeOperation(owned.db, {
      instanceId: owned.instance.instance_id,
      kind: "restore",
      targetRevisionId: parsed.data.revision_id,
      requestedBy: userId(c),
    });
    if (!started.ok) return c.json({ error: started.code }, 409);
    return c.json({ operation: volumeOperationView(started.value) }, 202);
  },
);

const relocateVolumeSchema = restoreSchema.extend({
  target_runner_id: z.string().min(1).max(200),
}).strict();

routes.post(
  "/compute-instances/:id/state/relocations",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const parsed = relocateVolumeSchema.safeParse(await c.req.json().catch(() => null));
    if (!parsed.success) return c.json({ error: "volume_relocation_invalid" }, 400);
    const reserved = await reserveVolumeRelocation(owned.db, {
      instanceId: owned.instance.instance_id,
      revisionId: parsed.data.revision_id,
      targetRunnerId: parsed.data.target_runner_id,
      ownerId: userId(c),
    });
    if (!reserved.ok) return c.json({ error: reserved.code }, 409);
    const operation = await advanceVolumeOperation(owned.db, reserved.operationId);
    return c.json({ operation: volumeOperationView(operation) }, 202);
  },
);

ownedInstanceLifecycleRoutes.get(
  "/compute-instances/:id/state/operations/:operationId",
  requireAuth(),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const op = await readVolumeOperation(owned.db, {
      instanceId: owned.instance.instance_id,
      operationId: c.req.param("operationId"),
    });
    if (!op) return c.json({ error: "state_volume_operation_not_found" }, 404);
    // Looking at an operation moves it forward: the owner's poll is what
    // drives the handover between the stop and the Runner.
    const current = await advanceVolumeOperation(owned.db, op.id);
    return c.json({ operation: volumeOperationView(current) });
  },
);

const releaseRestoreHoldSchema = z.object({
  generation: z.number().int().positive(),
});

ownedInstanceLifecycleRoutes.post(
  "/compute-instances/:id/state/operations/:operationId/release-restore-hold",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const parsed = releaseRestoreHoldSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.json({ error: "generation_required" }, 400);
    const released = await releaseRestoreHold(owned.db, {
      instanceId: owned.instance.instance_id,
      operationId: c.req.param("operationId"),
      generation: parsed.data.generation,
      releasedBy: userId(c),
    });
    if (!released.ok) return c.json({ error: released.code }, 409);
    const policy = await readRuntimePolicy(
      owned.db,
      owned.instance.instance_id,
    );
    const reconciliation =
      policy.mode === "always_on" && policy.desired_state === "running"
        ? await reconcileAlwaysOnInstances(owned.db, c.env, runAnalytics(c), {
            limit: 1,
          })
        : null;
    return c.json({
      recovery_hold: {
        generation: released.value.generation,
        status: "released" as const,
      },
      reconciliation,
    });
  },
);


// ─── #1572: stateful Derivation update (snapshot / copy-on-migrate / adopt) ──
//
// Owner only. The sequence is driven by the owner's poll: looking at an
// adoption moves it forward, exactly like a volume operation. Every step is
// resumable; nothing here starts a migration on its own.

/** The receipt JSON is stored verbatim; the view parses it for the operator. */
function parseStoredReceipt(raw: string | null): unknown | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

export function derivationAdoptionView(row: NonNullable<Awaited<ReturnType<typeof readDerivationAdoption>>>) {
  return {
    id: row.id,
    status: row.status,
    instance_id: row.computeInstanceId,
    from: {
      import_id: row.fromImportId,
      bundle_id: row.fromBundleId,
      derivation_ref: row.fromDerivationRef,
      schema_id: row.fromSchemaId,
    },
    to: {
      import_id: row.toImportId,
      bundle_id: row.toBundleId,
      derivation_ref: row.toDerivationRef,
      schema_id: row.toSchemaId,
    },
    contract_ref: row.contractRef,
    snapshot_id: row.snapshotId,
    snapshot_operation_id: row.snapshotOperationId,
    candidate_volume_ref: row.candidateVolumeRef,
    drill_run_id: row.drillRunId,
    migration_run_id: row.migrationRunId,
    receipt_ref: row.receiptRef,
    /**
     * #1573: the stored Rust receipt. The view used to expose only its ref, so
     * an operator (or the patch gate's hand-off) had to read the D1 row to get
     * the observations. Exposing it removes that restart trap; it is the same
     * bytes the receipt_ref names.
     */
    receipt: parseStoredReceipt(row.receiptJson),
    patch_verdict_id: row.patchVerdictId,
    patch_candidate_id: row.patchCandidateId,
    /** #1573: a patch adoption requires an allowed verdict at /adopt. */
    patch_adoption: row.patchAdoption === 1,
    effect_decision: row.effectDecision,
    sce_recorded: Boolean(row.sceJson),
    adoption_generation: row.adoptionGeneration,
    failure_code: row.failureCode,
    error: row.error,
    created_at: row.createdAt,
    updated_at: row.updatedAt,
    finished_at: row.finishedAt,
  };
}

const beginAdoptionSchema = z
  .object({
    bundle_id: z.string().min(1).max(128),
    derivation_ref: z.string().min(1).max(160).optional(),
    /**
     * #1573: name the recorded patch verdict that authorized this switch. When
     * present the adoption refuses unless it is allowed and names this exact
     * candidate D under the frozen K; when absent the non-patch flows are
     * unchanged.
     */
    patch_verdict_id: z.string().min(1).max(160).optional(),
    /**
     * #1573: start a PATCH adoption. Such an adoption MUST name an allowed patch
     * verdict when it reaches /adopt (the receipt only exists after the drill,
     * so the verdict is normally recorded between ready and adopt). Non-patch
     * callers leave this unset.
     */
    patch: z.boolean().optional(),
    effect_approval: z
      .object({
        approved_by: z.string().min(1).max(160),
        approved_at: z.string().min(1).max(64),
        scope: z.string().min(1).max(64),
      })
      .strict()
      .optional(),
  })
  .strict();

routes.post(
  "/compute-instances/:id/derivation-adoptions",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const parsed = beginAdoptionSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const begun = await beginDerivationAdoption(owned.db, {
      instanceId: owned.instance.instance_id,
      ownerUserId: userId(c),
      toBundleId: parsed.data.bundle_id,
      toDerivationRef: parsed.data.derivation_ref ?? null,
      requestedBy: userId(c),
      patchVerdictId: parsed.data.patch_verdict_id ?? null,
      patch: parsed.data.patch === true,
      effectApproval: parsed.data.effect_approval
        ? {
            approvedBy: parsed.data.effect_approval.approved_by,
            approvedAt: parsed.data.effect_approval.approved_at,
            scope: parsed.data.effect_approval.scope,
          }
        : null,
    });
    if (!begun.ok) return c.json({ error: begun.code, detail: begun.detail }, 409);
    return c.json(
      { adoption: derivationAdoptionView(begun.value) },
      202,
    );
  },
);

/**
 * #1573 continuous patching: record a candidate and its acceptance verdict.
 *
 * This route only records. It never performs the D/Volume switch: an allowed
 * verdict is handed to #1572's atomic adoption by a separate step, so a
 * rejected patch leaves the old D and the old State untouched.
 */
routes.post(
  "/compute-instances/:id/patch-adoptions/verify",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const handled = await handlePatchVerificationRequest(
      await c.req.json().catch(() => null),
    );
    if (handled.status !== 200 || !handled.record || !handled.body.candidate_id) {
      return c.json(
        { error: handled.body.code ?? "invalid_request", detail: handled.body.detail },
        400,
      );
    }
    // Read first so a retried request can say truthfully that earlier evidence
    // stands, then write. Both statements are idempotent, so a concurrent
    // duplicate is one candidate and one verdict, never a second adoption path.
    const prior = await readStoredPatchVerdict(c.env.DB, handled.body.candidate_id);
    await executePatchRecord(c.env.DB, handled.record);
    const stored =
      prior ?? (await readStoredPatchVerdict(c.env.DB, handled.body.candidate_id));
    const verdict = stored
      ? {
          ...handled.body,
          allowed: stored.allowed,
          code: stored.code as PatchVerificationResponseBody["code"],
          reasons: stored.reasons,
          existing: prior !== null,
        }
      : handled.body;
    return c.json({ verdict }, 200);
  },
);

routes.get(
  "/compute-instances/:id/derivation-adoptions/:adoptionId",
  requireAuth(),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const row = await readDerivationAdoption(owned.db, {
      instanceId: owned.instance.instance_id,
      adoptionId: c.req.param("adoptionId"),
    });
    if (!row) return c.json({ error: "derivation_adoption_not_found" }, 404);
    // Looking at an adoption is what drives it (owner poll / cron).
    const advanced = await advanceDerivationAdoption(
      owned.db,
      c.env,
      runAnalytics(c),
      row.id,
    );
    return c.json({ adoption: derivationAdoptionView(advanced) });
  },
);

const adoptionSceSchema = z.object({ evidence: z.unknown() }).strict();

routes.post(
  "/compute-instances/:id/derivation-adoptions/:adoptionId/sce",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const parsed = adoptionSceSchema.safeParse(
      await c.req.json().catch(() => null),
    );
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const recorded = await recordAdoptionSce(owned.db, {
      instanceId: owned.instance.instance_id,
      adoptionId: c.req.param("adoptionId"),
      evidence: parsed.data.evidence,
    });
    if (!recorded.ok) {
      return c.json({ error: recorded.code, detail: recorded.detail }, 409);
    }
    return c.json({ adoption: derivationAdoptionView(recorded.value) });
  },
);

const adoptAdoptionSchema = z
  .object({
    /**
     * #1573: the recorded patch verdict that authorizes this switch. The
     * receipt is produced by the drill, so the operator records the verdict
     * between "ready" and "adopt" and names it here.
     */
    patch_verdict_id: z.string().min(1).max(160).optional(),
  })
  .strict();

routes.post(
  "/compute-instances/:id/derivation-adoptions/:adoptionId/adopt",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const body = await c.req.json().catch(() => ({}));
    const parsed = adoptAdoptionSchema.safeParse(body ?? {});
    if (!parsed.success) return c.json({ error: "invalid_request" }, 400);
    const adopted = await adoptDerivation(owned.db, {
      instanceId: owned.instance.instance_id,
      adoptionId: c.req.param("adoptionId"),
      ownerUserId: userId(c),
      patchVerdictId: parsed.data.patch_verdict_id ?? null,
    });
    if (!adopted.ok) {
      return c.json({ error: adopted.code, detail: adopted.detail }, 409);
    }
    return c.json({ adoption: derivationAdoptionView(adopted.value) });
  },
);

routes.post(
  "/compute-instances/:id/derivation-adoptions/:adoptionId/abort",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const aborted = await abortDerivationAdoption(owned.db, {
      instanceId: owned.instance.instance_id,
      adoptionId: c.req.param("adoptionId"),
    });
    if (!aborted.ok) return c.json({ error: aborted.code }, 409);
    return c.json({ adoption: derivationAdoptionView(aborted.value) });
  },
);


routes.get(
  "/compute-instances/:id/derivation-adoptions",
  requireAuth(),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const rows = await owned.db
      .select()
      .from(instanceDerivationAdoptions)
      .where(
        eq(
          instanceDerivationAdoptions.computeInstanceId,
          owned.instance.instance_id,
        ),
      )
      .orderBy(desc(instanceDerivationAdoptions.createdAt))
      .limit(10);
    return c.json({ adoptions: rows.map(derivationAdoptionView) });
  },
);

ownedInstanceLifecycleRoutes.get("/compute-instances/:id/state/snapshots", requireAuth(), async (c) => {
  const owned = await ownedInstance(c);
  if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
  const snapshots = await listStateSnapshots(
    owned.db,
    owned.instance.instance_id,
  );
  return c.json({
    snapshots: snapshots.map((snapshot) => ({
      id: snapshot.id,
      state_slot_id: snapshot.stateSlotId,
      source_volume_ref: snapshot.sourceVolumeRef,
      state_generation: snapshot.stateGeneration,
      revision_id: snapshot.revisionId,
      object_ref: snapshot.objectRef,
      content_digest: snapshot.contentDigest,
      byte_size: snapshot.byteSize,
      format: snapshot.format,
      format_version: snapshot.formatVersion,
      status: snapshot.status,
      restore_drill: snapshot.restoreDrillJson
        ? JSON.parse(snapshot.restoreDrillJson)
        : null,
      quiescence: snapshot.quiescenceJson
        ? JSON.parse(snapshot.quiescenceJson)
        : null,
      created_at: snapshot.createdAt,
    })),
  });
});


// The SCE scenario needs the candidate servable again after a stop and after a
// Runner restart, BEFORE adoption. A probe Run is an ordinary launch of the new
// D on the candidate volume; it adds no Contract evidence.
routes.post(
  "/compute-instances/:id/derivation-adoptions/:adoptionId/probe-run",
  requireAuth("apps:write"),
  requireSameOriginForAppMutations({
    allowAppOrigin: true,
    allowVerifiedAccountBearer: true,
  }),
  async (c) => {
    const owned = await ownedInstance(c);
    if (!owned) return c.json({ error: "compute_instance_not_found" }, 404);
    const launched = await launchAdoptionProbe(owned.db, c.env, runAnalytics(c), {
      instanceId: owned.instance.instance_id,
      adoptionId: c.req.param("adoptionId"),
    });
    if (!launched.ok) return c.json({ error: launched.code, detail: launched.detail }, 409);
    return c.json({ run_id: launched.value.runId, lease_id: launched.value.leaseId }, 202);
  },
);

routes.route("/", ownedInstanceLifecycleRoutes);
routes.route("/", ownedAppIconRoutes);

export default routes;
