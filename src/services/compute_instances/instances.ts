import { platformPorts } from "../../core/platform_ports";
import { instanceHasRetainedVolume } from "../dynamic_state/volume_operations";
import {
  schemaExecutionClasses,
  type AppExecutionClass,
} from "../compute_execution/display_class";
/**
 * Personal Apps v0 — Compute / ComputeSchema / ComputeInstance lifecycle.
 *
 * A ComputeInstance is one person's stable, addressable occurrence of a
 * Compute. It is NOT a Run: a static personal App is evaluated by the
 * browser, so creating or opening one never touches `runs` and never consumes
 * a runner slot.
 */

import {
  schemaPresentation,
  schemaPresentations,
  type SchemaPresentation,
} from "../compute_sources/presentation";
import { selectInD1Chunks } from "../../db/batch";
import { deleteHomeWidgetsForInstance } from "../home_widgets/placements";
import { and, desc, eq, inArray, isNotNull, isNull, ne, notExists, or, sql } from "drizzle-orm";
import { alias } from "drizzle-orm/sqlite-core";
import { ulid } from "ulid";

import type { Database } from "../../db";
import { computeInstanceOrganizations } from "../../db/distribution_schema";
import {
  capsuleStaticWebMaterializations,
  computeInstances,
  computeSchemas,
  computes,
  computeInstanceMembers,
  computePersonalizations,
  instanceSharedStorage,
  instanceStates,
  instanceCreationRequests,
  instanceEndpoints,
  member,
  organization,
  runtimeRoutes,
  runnerDevices,
  portableApplicationImports,
} from "../../db/schema";
import { hexToBase32, sha256Digest } from "../static_web/contract";
import {
  readInstanceRuntimeStates,
  DEFAULT_EXPORT_NAME,
  type RuntimeState,
} from "../runtime_routes/routes";
import {
  readProcessRealization,
  readProcessRealizations,
} from "../formation/registry";
import { instanceRoleFor, mayUse, type InstanceRole } from "./members";
import {
  organizationSpacesEnabled,
  type InstanceOrganizationSpace,
} from "./organization_spaces";
import {
  measureAccountStorage,
  recordStorageWriteTelemetry,
  shadowQuotaDecision,
  storageQuotaPolicyForPlan,
  storageQuotaPolicyForUser,
} from "../storage_quota";
import {
  readPersonalization,
  readPersonalizations,
  type Personalization,
} from "./personalization";
import { resolveAppPresentation } from "./presentation";
import {
  emptyPreview,
  itemsFromBrowserState,
  itemsFromSharedStorage,
  laneBytes,
  previewFrom,
  previewFromLanes,
  type DataItem,
  type DataLane,
  type DataPreview,
} from "./data_preview";
import { CLAUDE_STORAGE_PROTOCOL } from "./claude_storage";
import { readExecutionPlacements } from "../compute_execution/placement";
import { assertAllocatableHostSlug } from "../lobby/reserved_host";
import {
  deleteBodyQuietly,
  getBody,
  needsExternalBody,
  putBody,
  stateBodyKey,
  type BodyStore,
} from "./state_body";
import {
  BROWSER_STATE_PROTOCOL,
  applyStateDelta,
  digestBrowserState,
  emptyBrowserState,
  encodeBrowserState,
  parseBrowserState,
  type BrowserStateOperation,
  type BrowserStateV1,
  type ParseResult,
} from "./browser_state";

export const INSTANCE_HOST_PREFIX = "cinst-";
/** How many times a CAS write retries before reporting contention. */
const STATE_WRITE_ATTEMPTS = 3;

/**
 * Where a Compute's code came from. Software lineage, NOT display metadata.
 *
 * `fork` is its own kind on purpose (drizzle/0211): a fork is a separate copy
 * of somebody else's App, and calling it `github_public` would make it
 * eligible for "Update from GitHub" — pulling the upstream repo into a copy
 * that was never that repo. Calling it `local_upload` would claim the person
 * uploaded bytes they never had. It carries no `origin_key`, so it is never
 * deduplicated against another account's Compute.
 */
export type ComputeOriginKind = "github_public" | "local_upload" | "fork";

export interface ComputeInstanceView {
  instance_id: string;
  compute_id: string;
  schema_id: string;
  /** The EFFECTIVE name: the owner's own, or the Compute's if they have none. */
  display_name: string;
  /** The Compute's own name — what clearing a rename gives back. Sent so the
   *  editor can SAY what the default is instead of making somebody clear the
   *  field to find out. */
  default_display_name: string;
  /** A palette key the owner picked, or null for the colour derived from the
   *  compute id. The client owns what the key looks like. */
  icon_color: string | null;
  /** The glyph the owner picked, or null for the name's initials. */
  icon_glyph: string | null;
  /** An uploaded icon, if there is one. A PATH the client turns into a URL,
   *  carrying the digest so replacing the picture changes the URL and a cached
   *  copy can never be the wrong one. */
  icon_image_path: string | null;
  /** The catalogue listing's own icon, as an ABSOLUTE url on the existing
   *  public asset host — the same one the Discover cards already load. Null
   *  for an App that did not come from the catalogue, or whose listing had no
   *  icon; the client then draws the glyph/initials icon as before. */
  listing_icon_url: string | null;
  /** What this viewer may do. `editor` means they were let in by somebody
   *  else and are using that person's App. A current member of the team an App
   *  is shared with is an editor, exactly as a member would be. */
  role: InstanceRole;
  /** The team Space this App is shared with. Present only in a self-hosted
   *  installation that installed the organization Space policy, and only when
   *  the App is shared with an organization; absent otherwise, so a hosted
   *  deployment's response never changes. */
  space?: InstanceOrganizationSpace;
  origin_kind: ComputeOriginKind;
  origin_key: string | null;
  /** The Discover listing this Instance was Added from, when there is one.
   *  Lets the client reach the PUBLIC source route for an App whose source is
   *  not the viewer's to manage. */
  discover_app_id: string | null;
  host_slug: string;
  app_url: string;
  status: string;
  /** When the owner took it out of their Library (data kept); null = in it. */
  uninstalled_at: string | null;
  created_at: string;
  updated_at: string;
}

/**
 * A `github:owner/repository` origin is the same App for everyone, so its
 * Compute is shared. A local upload is one person's bytes and gets a fresh
 * Compute every time — deduplicating those across accounts would hand one
 * person's App to another.
 */
export function computeOriginKey(
  originKind: ComputeOriginKind,
  repository: string | null,
): string | null {
  if (originKind !== "github_public") return null;
  if (!repository) return null;
  const match = repository
    .trim()
    .replace(/^https:\/\/github\.com\//i, "")
    .replace(/\.git$/i, "")
    .replace(/\/+$/, "")
    .match(/^([A-Za-z0-9._-]{1,100})\/([A-Za-z0-9._-]{1,100})$/);
  if (!match) return null;
  return `github:${match[1].toLowerCase()}/${match[2].toLowerCase()}`;
}

/**
 * 80 random bits, base32-encoded. Ownership is enforced by session at the
 * edge, so the slug is not a secret — but a guessable slug would let anyone
 * enumerate which Apps exist, so it is not sequential either.
 */
export function newHostSlug(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  const hex = Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
  // Prefixed + random, so a reserved official label is unreachable here. The
  // assertion is insurance for a future caller that accepts a chosen slug.
  return assertAllocatableHostSlug(
    `${INSTANCE_HOST_PREFIX}${hexToBase32(hex)}`,
  );
}

export function instanceAppUrl(hostSlug: string, baseHost: string): string {
  return `https://${hostSlug}.${baseHost}/`;
}

/**
 * The one place a ready Static Web materialization is looked up by revision.
 * `createStagingDeploymentForRevision` and `createProductionDeployment` run
 * the same query inline; this is the shared form for new callers.
 */
export async function findReadyStaticMaterialization(
  db: Database,
  capsuleRevisionId: string,
): Promise<typeof capsuleStaticWebMaterializations.$inferSelect | null> {
  const [materialization] = await db
    .select()
    .from(capsuleStaticWebMaterializations)
    .where(
      and(
        eq(
          capsuleStaticWebMaterializations.capsuleRevisionId,
          capsuleRevisionId,
        ),
        eq(capsuleStaticWebMaterializations.status, "ready"),
      ),
    )
    .orderBy(desc(capsuleStaticWebMaterializations.createdAt))
    .limit(1);
  return materialization ?? null;
}

export interface CreateInstanceInput {
  ownerUserId: string;
  displayName: string;
  originKind: ComputeOriginKind;
  originKey: string | null;
  capsuleRevisionId: string;
  staticMaterializationId: string;
  baseHost: string;
  /** Optional public-catalogue provenance. Presentation only; never part of
   * the portable Contract or Derivation identity. */
  discoverAppId?: string;
  listing?: { title: string | null; iconUrl: string | null };
  /** False for a direct portable bundle, which has no authoring-source row. */
  resolveSourcePresentation?: boolean;
  /**
   * The declared browser-state write policy this Schema must inherit.
   *
   * Formation acceptance records it from the Operation Catalog it accepts. An
   * import that registers the same Catalog must not silently widen the policy,
   * so the caller that compiled the Catalog hands it over here.
   */
  browserStateWritePolicy?: "operations_only" | null;
  idempotencyKey?: string;
}

/**
 * Creates (or reuses) the Compute and ComputeSchema, then a fresh instance
 * with empty state. Reuse is keyed on `origin_key` + materialization: adding
 * the same public repo twice must not fork the App into two Computes, but it
 * must still produce two independent instances with independent data.
 */
export async function createComputeInstance(
  db: Database,
  input: CreateInstanceInput,
): Promise<ComputeInstanceView> {
  const compute = await upsertCompute(db, input);
  const schema = await upsertSchema(db, {
    computeId: compute.id,
    capsuleRevisionId: input.capsuleRevisionId,
    staticMaterializationId: input.staticMaterializationId,
    browserStateWritePolicy: input.browserStateWritePolicy,
  });
  return instanceOfSchema(db, {
    ownerUserId: input.ownerUserId,
    compute,
    schemaId: schema.id,
    baseHost: input.baseHost,
    discoverAppId: input.discoverAppId,
    listing: input.listing,
    resolveSourcePresentation: input.resolveSourcePresentation,
  });
}

/**
 * An instance of a schema that already exists.
 *
 * The Formation path mints its ComputeSchema when it accepts a result, so by
 * the time an App is being created there is nothing left to upsert — only an
 * instance to open on it. Sharing this with `createComputeInstance` is what
 * keeps "a new App starts with empty state" a single fact rather than two
 * copies of one that could drift apart.
 */
export class InstanceCreationError extends Error {
  constructor(
    readonly code: "idempotency_key_invalid" | "idempotency_conflict",
    readonly status: 400 | 409,
  ) {
    super(code);
  }
}

export async function instanceOfSchema(
  db: Database,
  input: {
    ownerUserId: string;
    compute: typeof computes.$inferSelect;
    schemaId: string;
    baseHost: string;
    discoverAppId?: string;
    idempotencyKey?: string;
    /** What the catalogue called this at Add time. Snapshotted, so My Apps
     *  survives the listing being unpublished or the Compute renamed. */
    listing?: { title: string | null; iconUrl: string | null };
    resolveSourcePresentation?: boolean;
  },
): Promise<ComputeInstanceView> {
  const { compute, schemaId, baseHost } = input;
  const key = input.idempotencyKey;
  if (key !== undefined && !/^[\x21-\x7e]{1,128}$/.test(key))
    throw new InstanceCreationError("idempotency_key_invalid", 400);
  // User + operation + key, not user + Schema: a new key permits a second
  // independent data set using the same app. Do not persist the raw key.
  const requestId =
    key === undefined
      ? null
      : await sha256Digest(
          JSON.stringify([input.ownerUserId, "create_instance", key]),
        );
  const fingerprint = await sha256Digest(
    JSON.stringify([
      compute.id,
      schemaId,
      input.discoverAppId ?? null,
      input.listing?.title ?? null,
      input.listing?.iconUrl ?? null,
    ]),
  );
  const replay = async (): Promise<ComputeInstanceView | null> => {
    if (!requestId) return null;
    const [receipt] = await db
      .select()
      .from(instanceCreationRequests)
      .where(eq(instanceCreationRequests.id, requestId));
    if (!receipt) return null;
    if (receipt.fingerprint !== fingerprint)
      throw new InstanceCreationError("idempotency_conflict", 409);
    return JSON.parse(receipt.responseJson) as ComputeInstanceView;
  };
  const previous = await replay();
  if (previous) return previous;
  const instanceId = `cinst_${ulid()}`;
  const time = new Date().toISOString();
  const instance: typeof computeInstances.$inferSelect = {
    id: instanceId,
    ownerUserId: input.ownerUserId,
    dataAccessEpoch: 0,
    computeId: compute.id,
    currentSchemaId: schemaId,
    discoverAppId: input.discoverAppId ?? null,
    libraryRemovedAt: null,
    listingTitle: input.listing?.title ?? null,
    listingIconUrl: input.listing?.iconUrl ?? null,
    hostSlug: newHostSlug(),
    status: "active",
    createdAt: time,
    updatedAt: time,
  };
  const view = await viewOf(
    db,
    instance,
    compute,
    schemaId,
    baseHost,
    undefined,
    "owner",
    input.resolveSourcePresentation,
  );
  const canonical = encodeBrowserState(emptyBrowserState());
  const insertInstance = db.insert(computeInstances).values(instance);
  const insertState = db.insert(instanceStates).values({
    instanceId,
    protocol: BROWSER_STATE_PROTOCOL,
    revision: 0,
    stateJson: canonical,
    stateDigest: await digestBrowserState(canonical),
    byteSize: new TextEncoder().encode(canonical).length,
  });
  try {
    // D1 batch is one transaction. If another request wins the receipt's PK,
    // our new Instance and state roll back together; return the winner below.
    if (requestId)
      await db.batch([
        insertInstance,
        insertState,
        db.insert(instanceCreationRequests).values({
          id: requestId,
          fingerprint,
          responseJson: JSON.stringify(view),
        }),
      ]);
    else await db.batch([insertInstance, insertState]);
  } catch (error) {
    const winner = await replay();
    if (winner) return winner;
    throw error;
  }
  return view;
}

/**
 * The Compute an origin names, created once.
 *
 * Exported because Formation needs the Compute to exist BEFORE the build —
 * a job names what it forms code for — while the authoring path creates it
 * alongside the schema. Same reuse rule either way: one `origin_key`, one
 * Compute.
 */
export async function upsertCompute(
  db: Database,
  input: CreateInstanceInput,
): Promise<typeof computes.$inferSelect> {
  if (input.originKey) {
    const [existing] = await db
      .select()
      .from(computes)
      .where(eq(computes.originKey, input.originKey))
      .limit(1);
    if (existing) return existing;
  }
  const [created] = await db
    .insert(computes)
    .values({
      id: `cmp_${ulid()}`,
      ownerUserId: input.ownerUserId,
      originKind: input.originKind,
      originKey: input.originKey,
      displayName: input.displayName,
    })
    .returning();
  return created;
}

export async function upsertSchema(
  db: Database,
  input: {
    computeId: string;
    capsuleRevisionId: string;
    staticMaterializationId: string;
    /** Absent means the Schema keeps the empty default. */
    browserStateWritePolicy?: "operations_only" | null;
  },
): Promise<typeof computeSchemas.$inferSelect> {
  const [existing] = await db
    .select()
    .from(computeSchemas)
    .where(
      and(
        eq(computeSchemas.computeId, input.computeId),
        eq(
          computeSchemas.staticMaterializationId,
          input.staticMaterializationId,
        ),
      ),
    )
    .limit(1);
  if (existing) return existing;
  const [created] = await db
    .insert(computeSchemas)
    .values({
      id: `csch_${ulid()}`,
      computeId: input.computeId,
      capsuleRevisionId: input.capsuleRevisionId,
      staticMaterializationId: input.staticMaterializationId,
      stateProtocol: BROWSER_STATE_PROTOCOL,
      ...(input.browserStateWritePolicy
        ? { browserStateWritePolicy: input.browserStateWritePolicy }
        : {}),
    })
    .returning();
  return created;
}

async function viewOf(
  db: Database,
  instance: typeof computeInstances.$inferSelect,
  compute: typeof computes.$inferSelect,
  schemaId: string,
  baseHost: string,
  // A Compute can be shared between accounts, so the name a person sees is
  // theirs and the name stored on the Compute is only the default.
  personal?: Personalization,
  role: InstanceRole = "owner",
  resolveSourcePresentation = true,
): Promise<ComputeInstanceView> {
  // Identity resolution lives in presentation.ts — this maps the resolved
  // value onto the stable wire shape without re-implementing the ordering.
  // The person's own name wins, then the catalogue listing's, then the
  // Compute's. The Compute's name is an internal default that can be a repo
  // leaf or an upload's filename, so a listing that says "2048" should beat it
  // — but never beat a name its owner typed. `default_display_name` follows
  // the same order below it, so clearing a rename gives back what the App is
  // actually called rather than reverting a step further than expected.
  const sourceDisplay = resolveSourcePresentation
    ? await schemaPresentation(db, schemaId)
    : null;
  return projectInstanceView(
    instance,
    compute,
    schemaId,
    baseHost,
    personal,
    role,
    sourceDisplay,
  );
}

function projectInstanceView(
  instance: typeof computeInstances.$inferSelect,
  compute: typeof computes.$inferSelect,
  schemaId: string,
  baseHost: string,
  personal: Personalization | undefined,
  role: InstanceRole,
  sourceDisplay: SchemaPresentation | null,
  sharedIdentity?: Personalization | null,
): ComputeInstanceView {
  if (sourceDisplay) compute = { ...compute, displayName: sourceDisplay.title };
  const listingTitle = instance.listingTitle?.trim() || null;
  const defaultDisplayName = sharedIdentity?.displayName?.trim() || listingTitle || compute.displayName;
  const inheritsIcon = !personal?.iconImageKey && !personal?.iconColor && !personal?.iconGlyph;
  const icon = inheritsIcon ? sharedIdentity : personal;
  const presentation = resolveAppPresentation({
    computeDisplayName: compute.displayName,
    listingTitle: defaultDisplayName,
    personalDisplayName: personal?.displayName ?? null,
    iconColor: icon?.iconColor ?? null,
    iconGlyph: icon?.iconGlyph ?? null,
    iconImageKey: icon?.iconImageKey ?? null,
    iconImageType: icon?.iconImageType ?? null,
    iconImageDigest: icon?.iconImageDigest ?? null,
    seed: compute.id,
    listingIconUrl: instance.listingIconUrl,
  });
  const uploaded =
    presentation.icon.kind === "uploaded" ? presentation.icon : null;
  return {
    instance_id: instance.id,
    compute_id: compute.id,
    schema_id: schemaId,
    display_name: presentation.title,
    default_display_name: defaultDisplayName,
    icon_color: icon?.iconColor ?? null,
    icon_glyph: icon?.iconGlyph ?? null,
    icon_image_path: uploaded
      ? inheritsIcon
        ? `/v1/compute-instances/${instance.id}/owner-icon?v=${uploaded.digest}`
        : `/v1/computes/${compute.id}/icon?v=${uploaded.digest}`
      : sourceDisplay?.iconKey && sourceDisplay.iconDigest
        ? `/v1/compute-schemas/${schemaId}/icon?v=${sourceDisplay.iconDigest}`
        : null,
    listing_icon_url: instance.listingIconUrl?.trim() || null,
    role,
    origin_kind: compute.originKind as ComputeOriginKind,
    origin_key: compute.originKey,
    discover_app_id: instance.discoverAppId,
    host_slug: instance.hostSlug,
    app_url: instanceAppUrl(instance.hostSlug, baseHost),
    status: instance.status,
    uninstalled_at: instance.libraryRemovedAt ?? null,
    created_at: instance.createdAt,
    updated_at: instance.updatedAt,
  };
}

/**
 * A portable Application's confirmed execution boundary, read off the import
 * row. Portable imports never write compute_instance_execution_placements —
 * the boundary is chosen (and re-chosen) on the import's own placement_json
 * — so without this read a Portable App looks unplaced to every surface
 * that asks whether the owner confirmed where it runs.
 */
async function readPortableExecutionPlacements(
  db: Database,
  instanceIds: string[],
): Promise<Map<string, RuntimeComputeInstanceView["execution_placement"]>> {
  const rows = await selectInD1Chunks([...new Set(instanceIds)], (ids) =>
    db
      .select({
        instanceId: portableApplicationImports.instanceId,
        placementJson: portableApplicationImports.placementJson,
        createdAt: portableApplicationImports.createdAt,
      })
      .from(portableApplicationImports)
      .where(inArray(portableApplicationImports.instanceId, ids)),
  );
  const result = new Map<
    string,
    RuntimeComputeInstanceView["execution_placement"]
  >();
  for (const row of rows) {
    let placement: { kind?: string } | null;
    try {
      placement = JSON.parse(row.placementJson) as { kind?: string } | null;
    } catch {
      continue;
    }
    if (placement?.kind === "managed")
      result.set(row.instanceId, {
        provider: "managed_cloud",
        approved_at: row.createdAt,
      });
    if (placement?.kind === "user_runner")
      result.set(row.instanceId, {
        provider: "personal_runner",
        approved_at: row.createdAt,
      });
  }
  return result;
}

async function readRuntimeProviders(db: Database, instanceIds: string[]) {
  // Match the existing point reader: latest route with a known Runner, even
  // after detachment. Provider history is distinct from current readiness.
  const latest = db
    .select({ id: runtimeRoutes.id })
    .from(runtimeRoutes)
    .innerJoin(runnerDevices, eq(runnerDevices.id, runtimeRoutes.runnerId))
    .where(eq(runtimeRoutes.instanceEndpointId, instanceEndpoints.id))
    .orderBy(desc(runtimeRoutes.generation))
    .limit(1);
  const rows = await selectInD1Chunks(
    [...new Set(instanceIds)],
    (ids) =>
      db
        .select({
          instanceId: instanceEndpoints.computeInstanceId,
          kind: runnerDevices.managementKind,
        })
        .from(instanceEndpoints)
        .innerJoin(runtimeRoutes, eq(runtimeRoutes.id, latest))
        .innerJoin(runnerDevices, eq(runnerDevices.id, runtimeRoutes.runnerId))
        .where(
          and(
            inArray(instanceEndpoints.computeInstanceId, ids),
            eq(instanceEndpoints.exportName, DEFAULT_EXPORT_NAME),
          ),
        ),
    { reservedParams: 2 },
  );
  return new Map(
    rows.map((row) => [
      row.instanceId,
      row.kind === "ato_managed"
        ? ("managed_cloud" as const)
        : row.kind === "user_managed"
          ? ("personal_runner" as const)
          : null,
    ]),
  );
}

/**
 * Attach the DERIVED runtime state to a view.
 *
 * Two different questions, deliberately answered by two different fields:
 *
 *   status         what the owner decided — available, deleting, deleted.
 *                  Persisted, because a decision is a fact about intent.
 *   runtime_state  whether a process happens to be up right now. Read from
 *                  the routes every time it is asked.
 *
 * Persisting the second would create a truth that goes stale exactly when it
 * matters: when a Runner died without telling anyone, and the row still says
 * `ready` while nothing answers.
 */
export type RuntimeComputeInstanceView = ComputeInstanceView & {
  runtime_state: RuntimeState;
  execution_class: AppExecutionClass | null;
  execution_provider: "managed_cloud" | "personal_runner" | null;
  /** Owner-confirmed boundary; independent of the latest Run's provider. */
  execution_placement: {
    provider: "managed_cloud" | "personal_runner";
    approved_at: string;
  } | null;
};

export async function withRuntimeState(
  db: Database,
  view: ComputeInstanceView,
): Promise<RuntimeComputeInstanceView> {
  return (await withRuntimeStates(db, [view]))[0];
}

/** Request-scoped reads, bounded by D1's binding limit rather than one query
 * chain per app. These projections grant no permission to start an instance. */
export async function withRuntimeStates(
  db: Database,
  views: ComputeInstanceView[],
): Promise<RuntimeComputeInstanceView[]> {
  const ids = views.map((view) => view.instance_id);
  const schemaIds = [...new Set(views.map((view) => view.schema_id))];
  const [providers, confirmed, states, classes] = await Promise.all([
    readRuntimeProviders(db, ids),
    readExecutionPlacements(db, ids),
    readInstanceRuntimeStates(db, ids),
    schemaExecutionClasses(db, schemaIds),
  ]);
  const [portable, processes] = await Promise.all([
    readPortableExecutionPlacements(
      db,
      ids.filter((id) => !confirmed.has(id)),
    ),
    readProcessRealizations(
      db,
      views
        .filter((view) => !states.has(view.instance_id))
        .map((view) => view.schema_id),
    ),
  ]);
  return views.map((view) => {
    const placement = confirmed.get(view.instance_id);
    return {
      ...view,
      execution_placement: placement
        ? { provider: placement.provider, approved_at: placement.approved_at }
        : (portable.get(view.instance_id) ?? null),
      execution_provider: providers.get(view.instance_id) ?? null,
      execution_class: classes.get(view.schema_id) ?? null,
      // No endpoint is ready for a static app, but sleeping for a process
      // definition that has never run. Preserve retained-result filtering.
      runtime_state:
        states.get(view.instance_id) ??
        (processes.has(view.schema_id) ? "sleeping" : "ready"),
    };
  });
}

export async function listComputeInstances(
  db: Database,
  input: { ownerUserId: string; baseHost: string },
): Promise<ComputeInstanceView[]> {
  // Both branches use their existing owner/member indexes. Do not fetch all
  // active instances and then filter in JavaScript, or expand membership IDs
  // into an unbounded IN parameter list.
  const accessible = db
    .select({ id: computeInstances.id })
    .from(computeInstances)
    .where(eq(computeInstances.ownerUserId, input.ownerUserId))
    .union(
      db
        .select({ id: computeInstanceMembers.instanceId })
        .from(computeInstanceMembers)
        .where(
          and(
            eq(computeInstanceMembers.userId, input.ownerUserId),
            inArray(computeInstanceMembers.role, ["owner", "editor"]),
          ),
        ),
    );
  // A self-hosted installation shares an App with an organization instead of
  // adding every member to it; the policy is installed once at its entry point
  // and stays off on a hosted deployment, so this branch (and the Space read
  // below) does not exist there. Membership is read from `member` on every
  // request, so removing somebody from the organization removes its Apps from
  // their Library on the next one.
  const organizationSharing = organizationSpacesEnabled();
  const organizationShared = organizationSharing
    ? db
        .select({ id: computeInstanceOrganizations.instanceId })
        .from(computeInstanceOrganizations)
        .innerJoin(
          computeInstances,
          eq(computeInstances.id, computeInstanceOrganizations.instanceId),
        )
        .innerJoin(
          member,
          and(
            eq(
              member.organizationId,
              computeInstanceOrganizations.organizationId,
            ),
            eq(member.userId, input.ownerUserId),
          ),
        )
        // A team App is a Library entry only while it is active and has not
        // been taken out of the Library. The outer query applies the same
        // filters (and additionally shows the owner a branch while it is
        // being deleted); repeating them here means a shared App enters the
        // list exactly when its share is live and leaves it on the next
        // request once either state changes.
        .where(
          and(
            eq(computeInstances.status, "active"),
            isNull(computeInstances.libraryRemovedAt),
          ),
        )
    : null;
  // A trial attempt is not a Library entry. The platform answers which rows
  // its own attempt table excludes; an installation without trials excludes
  // none.
  const trialAttempt = await platformPorts().anonymousTrial.attemptExclusion(
    db,
    { ownerUserId: input.ownerUserId, instanceIdExpr: computeInstances.id },
  );
  const ownerIdentity = alias(computePersonalizations, "shared_owner_identity");
  const rows = await db
    .select({
      instance: computeInstances,
      compute: computes,
      role: computeInstanceMembers.role,
      ownerIdentity,
    })
    .from(computeInstances)
    .innerJoin(computes, eq(computes.id, computeInstances.computeId))
    .leftJoin(
      computeInstanceMembers,
      and(
        eq(computeInstanceMembers.instanceId, computeInstances.id),
        eq(computeInstanceMembers.userId, input.ownerUserId),
        inArray(computeInstanceMembers.role, ["owner", "editor"]),
      ),
    )
    .leftJoin(
      ownerIdentity,
      and(
        eq(ownerIdentity.userId, computeInstances.ownerUserId),
        eq(ownerIdentity.computeId, computeInstances.computeId),
        ne(computeInstances.ownerUserId, input.ownerUserId),
      ),
    )
    .where(
      and(
        inArray(computeInstances.status, ["active", "deleting"]),
        // Uninstalled Apps keep their data but are not in the Library.
        isNull(computeInstances.libraryRemovedAt),
        organizationShared
          ? or(
              inArray(computeInstances.id, accessible),
              inArray(computeInstances.id, organizationShared),
            )
          : inArray(computeInstances.id, accessible),
        notExists(trialAttempt),
      ),
    )
    .orderBy(desc(computeInstances.createdAt));
  const [personal, presentations, spaces] = await Promise.all([
    readPersonalizations(db, {
      userId: input.ownerUserId,
      computeIds: rows.map((row) => row.compute.id),
    }),
    schemaPresentations(
      db,
      rows.map((row) => row.instance.currentSchemaId),
    ),
    organizationSharing
      ? readOrganizationSpaces(
          db,
          rows.map((row) => row.instance.id),
        )
      : Promise.resolve(new Map<string, InstanceOrganizationSpace>()),
  ]);
  return rows.map((row) => {
    const view = projectInstanceView(
      row.instance,
      row.compute,
      row.instance.currentSchemaId,
      input.baseHost,
      personal.get(row.compute.id),
      // A row that reaches the viewer only through an organization share has
      // no member row and is not the owner: a current member uses the team's
      // App as an editor, exactly as an editor membership would say.
      (row.role as InstanceRole | null) ??
        (row.instance.ownerUserId === input.ownerUserId ? "owner" : "editor"),
      presentations.get(row.instance.currentSchemaId) ?? null,
      row.ownerIdentity,
    );
    const space = spaces.get(row.instance.id);
    return space ? { ...view, space } : view;
  });
}

/**
 * The organization ("Space") each listed App is shared with.
 *
 * Read as its own bounded list query rather than joined onto the Library query:
 * a hosted deployment must keep that query as it was, and this is only ever
 * asked when the organization Space policy is installed. One organization per
 * Instance is the table's shape, so folding the rows into a Map cannot hide a
 * second Space.
 */
async function readOrganizationSpaces(
  db: Database,
  instanceIds: string[],
): Promise<Map<string, InstanceOrganizationSpace>> {
  const rows = await selectInD1Chunks([...new Set(instanceIds)], (ids) =>
    db
      .select({
        instanceId: computeInstanceOrganizations.instanceId,
        organizationId: organization.id,
        name: organization.name,
        slug: organization.slug,
      })
      .from(computeInstanceOrganizations)
      .innerJoin(
        organization,
        eq(organization.id, computeInstanceOrganizations.organizationId),
      )
      .where(inArray(computeInstanceOrganizations.instanceId, ids)),
  );
  return new Map(
    rows.map((row) => [
      row.instanceId,
      {
        organization_id: row.organizationId,
        name: row.name,
        slug: row.slug,
      },
    ]),
  );
}

/**
 * One App, as somebody with access to it sees it.
 *
 * `viewerUserId`, not `ownerUserId`: an App that has been shared has more than
 * one person who may look at it, and the difference between them is carried in
 * the view's `role` rather than in whether this returns null. The screen uses
 * that to decide what to OFFER — an editor uses somebody else's App, and does
 * not get a Remove button for it.
 */
export async function getComputeInstance(
  db: Database,
  input: { instanceId: string; viewerUserId: string; baseHost: string },
): Promise<ComputeInstanceView | null> {
  const [row] = await db
    .select({ instance: computeInstances, compute: computes })
    .from(computeInstances)
    .innerJoin(computes, eq(computes.id, computeInstances.computeId))
    .where(eq(computeInstances.id, input.instanceId))
    .limit(1);
  if (!row) return null;
  if (row.instance.status === "deleted") return null;
  const role = await instanceRoleFor(db, {
    instanceId: row.instance.id,
    userId: input.viewerUserId,
  });
  if (!mayUse(role)) return null;
  return readInstanceView(
    db,
    row,
    input.viewerUserId,
    // `mayUse` above already refused null, so this is a role.
    role ?? "editor",
    input.baseHost,
  );
}

/** One already-resolved Instance row as one viewer sees it — presentation
 *  only; every caller has already decided that the viewer may use it. */
async function readInstanceView(
  db: Database,
  row: {
    instance: typeof computeInstances.$inferSelect;
    compute: typeof computes.$inferSelect;
  },
  viewerUserId: string,
  role: InstanceRole,
  baseHost: string,
): Promise<ComputeInstanceView> {
  const [personal, ownerIdentity, sourceDisplay] = await Promise.all([
    readPersonalization(db, {
      userId: viewerUserId,
      computeId: row.compute.id,
    }),
    viewerUserId === row.instance.ownerUserId
      ? null
      : readPersonalization(db, {
          userId: row.instance.ownerUserId,
          computeId: row.compute.id,
        }),
    schemaPresentation(db, row.instance.currentSchemaId),
  ]);
  return projectInstanceView(
    row.instance,
    row.compute,
    row.instance.currentSchemaId,
    baseHost,
    personal,
    role,
    sourceDisplay,
    ownerIdentity,
  );
}

/**
 * The name the Library shows for one Instance to one viewer, WITHOUT asking
 * whether the viewer is admitted.
 *
 * Callers that have already decided the viewer may use the Instance — a
 * Runner owner listing the Runs on their own hardware, for example — still
 * need the caller's own name for the App: the personal rename, then the
 * shared owner's identity, then the listing, then the Compute's default.
 * Reading a raw column instead would show a different name in the Run list
 * than in the Library, so this is the same projection `getComputeInstance`
 * uses.
 */
export async function instanceDisplayNameForViewer(
  db: Database,
  input: { instanceId: string; viewerUserId: string },
): Promise<string | null> {
  const [row] = await db
    .select({ instance: computeInstances, compute: computes })
    .from(computeInstances)
    .innerJoin(computes, eq(computes.id, computeInstances.computeId))
    .where(eq(computeInstances.id, input.instanceId))
    .limit(1);
  if (!row || row.instance.status === "deleted") return null;
  const view = await readInstanceView(
    db,
    row,
    input.viewerUserId,
    "editor",
    "",
  );
  return view.display_name;
}

export interface ResolvedInstance {
  instance: typeof computeInstances.$inferSelect;
  schema: typeof computeSchemas.$inferSelect;
}

/**
 * The Instance and current Schema a host label names, without the hosted
 * namespace shortcut.
 *
 * A self-hosted gateway admits host labels from the installation's own
 * database, so it cannot assume `newHostSlug`'s prefix; the hosted proxy can.
 * Both read the same two rows through this one query. The row is returned as
 * stored — lifecycle (`status`, `library_removed_at`) and authorization stay
 * the caller's to apply.
 */
export async function readInstanceWithSchemaByHostSlug(
  db: Database,
  hostSlug: string,
): Promise<ResolvedInstance | null> {
  const [row] = await db
    .select({ instance: computeInstances, schema: computeSchemas })
    .from(computeInstances)
    .innerJoin(
      computeSchemas,
      eq(computeSchemas.id, computeInstances.currentSchemaId),
    )
    .where(eq(computeInstances.hostSlug, hostSlug))
    .limit(1);
  return row ?? null;
}

/**
 * Resolves a stable host label to its instance. Returns a `deleted` instance
 * too: the edge needs to tell "this slug never existed" (404) apart from
 * "this App is gone" (410), and a slug is never reissued.
 *
 * Slugs outside the instance namespace short-circuit without a query. Every
 * instance slug is minted by `newHostSlug`, so the prefix is decisive — and
 * the app proxy calls this on EVERY unmatched host, where a second D1
 * round-trip per 404 would be pure cost.
 */
export async function resolveInstanceByHostSlug(
  db: Database,
  hostSlug: string,
): Promise<ResolvedInstance | null> {
  if (!hostSlug.startsWith(INSTANCE_HOST_PREFIX)) return null;
  return readInstanceWithSchemaByHostSlug(db, hostSlug);
}

export async function deleteComputeInstance(
  db: Database,
  input: { instanceId: string; ownerUserId: string },
): Promise<boolean> {
  const [instance] = await db
    .select()
    .from(computeInstances)
    .where(eq(computeInstances.id, input.instanceId))
    .limit(1);
  if (!instance || instance.ownerUserId !== input.ownerUserId) return false;
  if (instance.status === "deleted") return true;

  await purgeInstanceData(db, input.instanceId);
  await db
    .update(computeInstances)
    .set({ status: "deleted", updatedAt: new Date().toISOString() })
    .where(eq(computeInstances.id, input.instanceId));
  return true;
}

/**
 * Everything a removed Instance leaves behind in the database, besides its
 * own row. Idempotent, so a removal that was interrupted can be repeated.
 */
export async function purgeInstanceData(
  db: Database,
  instanceId: string,
): Promise<void> {
  // P4-E: stop routing before the data goes. A route left `ready` past this
  // point would send requests to a Run whose state has just been deleted — the
  // App would answer, wrongly, from whatever the process still held in memory.
  await detachInstanceRoutes(db, instanceId);

  // The state rows go first: after this returns, the URL is dead and the data
  // behind it must already be unreachable, not merely unrouted.
  //
  // BOTH internal lanes. `window.storage` is a separate namespace, and it was
  // left behind here — so an App removed with "Removing this app permanently
  // deletes its internal app data. This cannot be undone." on screen kept
  // every shared key it had ever written. `resetState` has always cleared
  // both; removal makes the stronger promise and must clear at least as much.
  await db
    .delete(instanceStates)
    .where(eq(instanceStates.instanceId, instanceId));
  await db
    .delete(instanceSharedStorage)
    .where(eq(instanceSharedStorage.computeInstanceId, instanceId));
  // Home placements that looked at this Instance end here. Removing an App
  // removes its Home content, but a placement removal never removes anything
  // else — `remove Widget != remove App != delete Data`, and the data lanes
  // above are cleared by this same call's own contract, not by the Widgets.
  await deleteHomeWidgetsForInstance(db, instanceId);
}

async function detachInstanceRoutes(
  db: Database,
  instanceId: string,
): Promise<void> {
  const [endpoint] = await db
    .select({ id: instanceEndpoints.id })
    .from(instanceEndpoints)
    .where(eq(instanceEndpoints.computeInstanceId, instanceId))
    .limit(1);
  if (endpoint) {
    await db
      .update(runtimeRoutes)
      .set({ status: "detached", updatedAt: new Date().toISOString() })
      .where(
        and(
          eq(runtimeRoutes.instanceEndpointId, endpoint.id),
          inArray(runtimeRoutes.status, ["pending", "ready", "draining"]),
        ),
      );
  }
}

/**
 * Uninstall: take one of my Instances out of my Library, KEEPING its data.
 *
 * The difference from `deleteComputeInstance` is the whole point. State,
 * `window.storage`, assets and Runner volumes stay exactly as they are; only
 * serving stops (routes detached, the host answers 410) and the Library stops
 * listing it. `reinstallComputeInstance` — or adding the same Discover App
 * again — clears the mark, and the person continues from the same data.
 * Deleting the data is still `deleteComputeInstance`, from Settings.
 *
 * Home placements are removed: they are layout, not data, and would otherwise
 * point at an App that is no longer in the Library.
 *
 * Owner only, and idempotent: a second call keeps the first timestamp.
 * Returns the Instance ids that are now uninstalled, or null when the caller
 * owns no such active Instance.
 */
type OwnedInstanceTarget = { ownerUserId: string } & (
  | { instanceId: string }
  | { computeId: string }
);

function ownedActiveInstances(db: Database, input: OwnedInstanceTarget) {
  return db
    .select({
      id: computeInstances.id,
      libraryRemovedAt: computeInstances.libraryRemovedAt,
    })
    .from(computeInstances)
    .where(
      and(
        "instanceId" in input
          ? eq(computeInstances.id, input.instanceId)
          : eq(computeInstances.computeId, input.computeId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
      ),
    );
}

/** The caller's own active Instances an uninstall call would act on. */
export async function ownedActiveInstanceIds(
  db: Database,
  input: OwnedInstanceTarget,
): Promise<string[]> {
  return (await ownedActiveInstances(db, input)).map((row) => row.id);
}

export async function uninstallComputeInstances(
  db: Database,
  input: OwnedInstanceTarget,
): Promise<string[] | null> {
  const rows = await ownedActiveInstances(db, input);
  if (rows.length === 0) return null;
  const now = new Date().toISOString();
  for (const row of rows) {
    if (row.libraryRemovedAt) continue;
    await detachInstanceRoutes(db, row.id);
    await deleteHomeWidgetsForInstance(db, row.id);
    await db
      .update(computeInstances)
      .set({ libraryRemovedAt: now, updatedAt: now })
      .where(
        and(
          eq(computeInstances.id, row.id),
          isNull(computeInstances.libraryRemovedAt),
        ),
      );
  }
  return rows.map((row) => row.id);
}

/** Put an uninstalled Instance back in its owner's Library, data and all. */
export async function reinstallComputeInstance(
  db: Database,
  input: { instanceId: string; ownerUserId: string },
): Promise<boolean> {
  const [row] = await db
    .select({ id: computeInstances.id })
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.id, input.instanceId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
      ),
    )
    .limit(1);
  if (!row) return false;
  await db
    .update(computeInstances)
    .set({ libraryRemovedAt: null, updatedAt: new Date().toISOString() })
    .where(
      and(
        eq(computeInstances.id, row.id),
        isNotNull(computeInstances.libraryRemovedAt),
      ),
    );
  return true;
}

/** My uninstalled Instances whose data is still kept, newest removal first. */
export async function listUninstalledComputeInstances(
  db: Database,
  input: { ownerUserId: string; baseHost: string },
): Promise<ComputeInstanceView[]> {
  const rows = await db
    .select({ instance: computeInstances, compute: computes })
    .from(computeInstances)
    .innerJoin(computes, eq(computes.id, computeInstances.computeId))
    .where(
      and(
        eq(computeInstances.ownerUserId, input.ownerUserId),
        eq(computeInstances.status, "active"),
        isNotNull(computeInstances.libraryRemovedAt),
      ),
    )
    .orderBy(desc(computeInstances.libraryRemovedAt));
  const [personal, presentations] = await Promise.all([
    readPersonalizations(db, {
      userId: input.ownerUserId,
      computeIds: rows.map((row) => row.compute.id),
    }),
    schemaPresentations(
      db,
      rows.map((row) => row.instance.currentSchemaId),
    ),
  ]);
  return rows.map((row) =>
    projectInstanceView(
      row.instance,
      row.compute,
      row.instance.currentSchemaId,
      input.baseHost,
      personal.get(row.compute.id),
      "owner",
      presentations.get(row.instance.currentSchemaId) ?? null,
    ),
  );
}

/**
 * Remove App: every ComputeInstance of one Compute that belongs to one person.
 *
 * ## What this deletes, and what it deliberately does not
 *
 * "Delete data" is one Data set: the state behind one instance. "Remove App"
 * is the App itself — and an App the person has opened more than once is
 * SEVERAL instances of the same Compute, each with its own URL and its own
 * data. Forgetting the tile while those survive would leave live addresses
 * serving data the person believes they deleted, so the unit here is the
 * whole set.
 *
 * What survives is the software: the Compute, its ComputeSchemas and the
 * immutable artifact underneath. They are shared, content-addressed and not
 * this person's to destroy — someone else may be running the same Compute,
 * and a shared artifact must outlive any one reader of it. Removing an App
 * means "I am done with this", never "delete this program".
 *
 * ## Whose instances
 *
 * Only rows this caller OWNS. Two cases this must not touch:
 *
 *   - another account's instance of the same Compute (a `separate_copy` fork
 *     is a different Compute, but a Compute can still be instantiated by more
 *     than one person)
 *   - a `shared_instance` membership — being an editor of somebody's App is
 *     not owning it, and `mayAdminister` already says an editor may not
 *     destroy what they were let into
 *
 * Membership rows are left exactly as they are: this call removes the
 * caller's own Apps, it is not a share-revocation tool.
 *
 * ## Idempotency
 *
 * The reported ids are ALL of the caller's instances of this Compute that are
 * now deleted — not just the ones this particular call transitioned. So the
 * response to a retry is byte-identical to the response to the first call,
 * which is what lets the PWA retry a half-failed Remove without having to
 * reason about which half succeeded.
 */
export async function removeAppForOwner(
  db: Database,
  input: { computeId: string; ownerUserId: string },
): Promise<
  | { ok: true; deletedInstanceIds: string[] }
  | { ok: false; error: "compute_not_found" | "state_volume_retained" }
> {
  const owned = await db
    .select({ id: computeInstances.id, status: computeInstances.status })
    .from(computeInstances)
    .where(
      and(
        eq(computeInstances.computeId, input.computeId),
        eq(computeInstances.ownerUserId, input.ownerUserId),
      ),
    )
    // `createdAt` is second-granularity, so two instances opened in the same
    // second tie — and a tie leaves SQLite free to return them in either
    // order, which would break the byte-identical retry promised below. The
    // id breaks it deterministically.
    .orderBy(computeInstances.createdAt, computeInstances.id);

  // Nothing of the caller's here. A Compute they own no instance of, a
  // Compute that is somebody else's, and a computeId that never existed all
  // answer the same way on purpose: whether an id exists is not a stranger's
  // to learn, and it matches how `deleteComputeInstance` hides a non-owner.
  if (owned.length === 0) return { ok: false, error: "compute_not_found" };

  // Removing an App never deletes a Runner-local volume on its own: that is
  // the explicit Delete data. Refused before ANY instance goes, so the App is
  // never left half-removed.
  for (const row of owned) {
    if (
      row.status !== "deleted" &&
      (await instanceHasRetainedVolume(db, row.id))
    ) {
      return { ok: false, error: "state_volume_retained" };
    }
  }

  // One instance at a time through the SAME delete the single-App path uses,
  // so route detaching and state removal cannot drift between the two. D1 has
  // no multi-statement transaction here, so a mid-way failure leaves earlier
  // instances deleted and later ones untouched — safe in the direction that
  // matters (no half-deleted instance) and repairable by retrying, which the
  // idempotent report above makes trivial.
  for (const row of owned) {
    if (row.status === "deleted") continue;
    const removed = await deleteComputeInstance(db, {
      instanceId: row.id,
      ownerUserId: input.ownerUserId,
    });
    if (!removed) {
      // Ownership was just proven by the query above, so a false here is a
      // row that changed underneath us — report what is actually gone rather
      // than claiming the App was removed.
      return { ok: false, error: "compute_not_found" };
    }
  }

  return { ok: true, deletedInstanceIds: owned.map((row) => row.id) };
}

/** Read only the fence; paging a cached value must not reload its full state body. */
export async function readInstanceStateFence(db: Database, instanceId: string) {
  const [row] = await db
    .select({
      revision: instanceStates.revision,
      generation: instanceStates.generation,
      digest: instanceStates.stateDigest,
    })
    .from(instanceStates)
    .where(eq(instanceStates.instanceId, instanceId))
    .limit(1);
  return row ?? { revision: 0, generation: 0, digest: "" };
}

export async function readInstanceState(
  db: Database,
  instanceId: string,
  bodyStore?: BodyStore,
): Promise<{
  state: BrowserStateV1;
  canonical: string;
  revision: number;
  generation: number;
  byteSize: number;
  bodyKey: string | null;
  /** The stored digest. Callers that key a cache or synthesize a state need
   *  the same value the row CASes on; additive, never a new truth. */
  digest: string;
}> {
  // A concurrent writer may replace and delete the body this row pointed at
  // between the row read and the object read; re-reading the row resolves it.
  for (let attempt = 0; attempt < STATE_WRITE_ATTEMPTS; attempt += 1) {
    const [row] = await db
      .select()
      .from(instanceStates)
      .where(eq(instanceStates.instanceId, instanceId))
      .limit(1);
    if (!row) {
      const empty = emptyBrowserState();
      const canonical = encodeBrowserState(empty);
      return {
        state: empty,
        canonical,
        revision: 0,
        generation: 0,
        byteSize: 0,
        bodyKey: null,
        digest: await digestBrowserState(canonical),
      };
    }
    let canonical = row.stateJson;
    if (row.stateBodyKey) {
      const body = await getBody(bodyStore, row.stateBodyKey);
      if (body === null) continue;
      if ((await digestBrowserState(body)) !== row.stateDigest)
        throw new Error("instance_state_body_digest_mismatch");
      canonical = body;
    }
    const parsed = parseBrowserState(canonical);
    if (!parsed.ok) {
      // A row we cannot parse is a stored-format fault, not a user error.
      // Serving empty state would silently present the App as "no data";
      // failing the read lets the caller say so instead.
      throw new Error(parsed.code);
    }
    return {
      state: parsed.value,
      canonical,
      revision: row.revision,
      generation: row.generation,
      byteSize: row.byteSize,
      bodyKey: row.stateBodyKey ?? null,
      digest: row.stateDigest,
    };
  }
  throw new Error("instance_state_body_unavailable");
}

/**
 * The data preview for one instance, whichever backend holds it.
 *
 * This is the ONE place that knows which storage a given instance uses. The
 * caller above and the screen above that both take `DataPreview` and never
 * branch on the backend — so adding a third one is a case in this switch, not
 * a change to the API shape or to the UI.
 */
export async function readDataPreview(
  db: Database,
  instanceId: string,
  schemaId: string,
  bodyStore?: BodyStore,
): Promise<DataPreview> {
  const lanes: { lane: DataLane; items: DataItem[] }[] = [];

  // ── BrowserState (localStorage) ────────────────────────────────────────────
  const [row] = await db
    .select()
    .from(instanceStates)
    .where(eq(instanceStates.instanceId, instanceId))
    .limit(1);

  const legacy = {
    kind: "browser_local_storage" as const,
    protocol: row?.protocol ?? BROWSER_STATE_PROTOCOL,
  };
  let legacyRevision = 0;
  if (row) {
    legacyRevision = row.revision;
    let items: DataItem[] | null = null;
    let unreadable: string | undefined;
    try {
      items = itemsFromBrowserState(
        row.stateBodyKey
          ? (await readInstanceState(db, instanceId, bodyStore)).canonical
          : row.stateJson,
      );
    } catch {
      // A stored-format fault is NOT emptiness. Reporting zero items here
      // would tell somebody their data is gone when this build simply cannot
      // read it — and they may be reading this panel to decide whether
      // deleting the App loses anything.
      unreadable =
        "Some of this app's saved data could not be read by this version of Ato. It has not been changed.";
    }
    lanes.push({
      lane: {
        ...legacy,
        revision: row.revision,
        updated_at: row.updatedAt,
        item_count: items?.length ?? 0,
        // The stored byte size is the serialized ENVELOPE, which is ~32 bytes
        // for a state holding nothing at all. Reporting it as "Size" tells
        // somebody they have data when they do not; what this panel means by
        // size is the bytes they stored.
        total_bytes: items ? laneBytes(items) : 0,
        ...(unreadable ? { unavailable_reason: unreadable } : {}),
      },
      items: items ?? [],
    });
  }

  // ── window.storage (the Claude Artifact compatibility lane) ────────────────
  //
  // A separate table, a separate revision line, and — until this was fixed —
  // invisible to this preview entirely. An App that kept everything here read
  // as "Nothing saved yet".
  const sharedRows = await db
    .select({
      storageKey: instanceSharedStorage.storageKey,
      value: instanceSharedStorage.value,
      revision: instanceSharedStorage.revision,
      updatedAt: instanceSharedStorage.updatedAt,
    })
    .from(instanceSharedStorage)
    .where(eq(instanceSharedStorage.computeInstanceId, instanceId));

  if (sharedRows.length > 0) {
    const items = itemsFromSharedStorage(sharedRows);
    lanes.push({
      lane: {
        kind: "instance_shared_storage",
        protocol: CLAUDE_STORAGE_PROTOCOL,
        // Per key, so the lane reports the furthest any of its keys has got.
        // Never combined with the BrowserState revision above: the two fences
        // are unrelated and a combined number would describe no real save.
        revision: sharedRows.reduce(
          (highest, shared) => Math.max(highest, shared.revision),
          0,
        ),
        updated_at:
          sharedRows
            .map((shared) => shared.updatedAt)
            .sort()
            .at(-1) ?? null,
        item_count: items.length,
        total_bytes: laneBytes(items),
      },
      items,
    });
  }

  // ── Process filesystem ────────────────────────────────────────────────────
  //
  // Reported as a lane that cannot be previewed rather than as an App with no
  // data — and no longer short-circuits the whole preview, so an App with both
  // a filesystem and saved `window.storage` shows the second.
  if (await readProcessRealization(db, schemaId)) {
    // The CONTENTS stay unreadable, but the size and the last save are not:
    // every filesystem slot's head revision records both — the same rows the
    // account storage meter already counts. Reporting zero here told somebody
    // their data was gone when it was only unpreviewable.
    const filesystem = await readFilesystemHeadSummary(db, instanceId);
    lanes.push({
      lane: {
        kind: "process_filesystem",
        protocol: "ato.state.filesystem@1",
        revision: filesystem.revision,
        updated_at: filesystem.updatedAt,
        item_count: 0,
        total_bytes: filesystem.totalBytes,
        unavailable_reason:
          "This app keeps its data in files. Previewing those is not supported yet.",
      },
      items: [],
    });
  }

  // Nothing at all: no state row, no shared keys, no filesystem. "Nothing
  // saved yet" is true here, and only here.
  if (lanes.length === 0) return emptyPreview(legacy);

  return previewFromLanes({ legacy, legacyRevision, lanes });
}

/**
 * The process filesystem lane's own numbers.
 *
 * Files cannot be listed for a preview, but the lane is not opaque: each
 * slot's CURRENT head revision knows how many bytes the saved filesystem is
 * and when it was committed. The lane's revision line is the deepest commit
 * count of any of its slots — the same "furthest any key has got" rule the
 * `window.storage` lane follows, since the revision ids themselves are
 * content addresses, not a sequence.
 *
 * App Room slots share the table and are NOT this lane: their
 * `lane_protocol` names a different protocol-of-record, so the effective
 * protocol is the COALESCE, never the bare column.
 */
async function readFilesystemHeadSummary(
  db: Database,
  instanceId: string,
): Promise<{ revision: number; updatedAt: string | null; totalBytes: number }> {
  const rows = (await db.all(sql`
    SELECT COALESCE(SUM(hr.byte_size), 0) AS total_bytes,
           MAX(hr.created_at) AS updated_at,
           COALESCE((SELECT MAX(n) FROM (
                       SELECT COUNT(*) AS n
                         FROM instance_state_revisions r
                         JOIN instance_state_slots rs
                           ON rs.id = r.state_slot_id
                        WHERE rs.compute_instance_id = ${instanceId}
                          AND COALESCE(rs.lane_protocol, rs.protocol)
                              = 'ato.state.filesystem@1'
                        GROUP BY r.state_slot_id)), 0) AS revision
      FROM instance_state_slots s
      JOIN instance_state_revisions hr ON hr.id = s.head_revision_id
     WHERE s.compute_instance_id = ${instanceId}
       AND COALESCE(s.lane_protocol, s.protocol) = 'ato.state.filesystem@1'
  `)) as unknown as Array<{
    total_bytes: number | null;
    updated_at: string | null;
    revision: number | null;
  }>;
  return {
    revision: Number(rows[0]?.revision ?? 0),
    updatedAt: rows[0]?.updated_at ?? null,
    totalBytes: Number(rows[0]?.total_bytes ?? 0),
  };
}

export type StateWriteResult =
  | {
      ok: true;
      revision: number;
      generation: number;
      digest: string;
      byte_size: number;
      replay?: boolean;
    }
  | { ok: false; code: string };

/**
 * Applies a delta under compare-and-set on `revision`.
 *
 * D1 has no interactive transaction, so the update is guarded by the revision
 * it was computed from and retried on loss. Because the input is a delta, a
 * lost race re-applies against the winner's state instead of overwriting it —
 * two devices changing different keys both keep their data, and only a
 * genuine same-key conflict resolves last-write-wins.
 */
export async function writeInstanceStateDelta(
  db: Database,
  input: {
    instanceId: string;
    operations: readonly BrowserStateOperation[];
    operationId?: string;
    /** Server-only operation-service capability; never mapped from a request. */
    operationCommitId?: string;
    sourceClientId?: string;
    generation?: number;
    schemaId?: string;
    /** Account-level MCP operation authority must still be live at CAS time. */
    accountPermissionUserId?: string;
    /** Public link authority must still be live in the same revision CAS. */
    publicInviteAuthority?: { inviteId: string; guestId: string };
    reset?: boolean;
    /** Prepared Adapter deltas must never be re-applied to a newer snapshot. */
    expectedRevision?: number;
    /** The account's limit in bytes — passed in rather than read here so the
     *  service stays free of environment lookups and a test can set it. */
    quotaBytes: number;
    /** R2 store for canonical state above the D1 inline bound. */
    bodyStore?: BodyStore;
    telemetryEnv?: import("../../bindings").Bindings;
  },
): Promise<StateWriteResult> {
  // Invocation IDs belong to the common operation service. Browser sync and
  // restore callers cannot impersonate a prepared invocation, even if known.
  if (
    input.operationId?.startsWith("iop_") &&
    input.operationCommitId !== input.operationId
  )
    return { ok: false, code: "instance_state_operations_required" };
  const operationDigest = input.operationId
    ? await digestBrowserState(
        JSON.stringify([
          input.generation,
          input.schemaId,
          input.sourceClientId,
          input.operations,
        ]),
      )
    : null;
  // A D1 without the browser-state migration table cannot hold a cutover row,
  // so the freeze predicate is only added when the table exists.
  const cutoverFreeze = (await hasBrowserStateMigrationTable(db))
    ? sql`NOT EXISTS (SELECT 1 FROM instance_data_migrations WHERE instance_id = ${input.instanceId} AND status = 'cutover')`
    : undefined;
  for (let attempt = 0; attempt < STATE_WRITE_ATTEMPTS; attempt += 1) {
    const current = await readInstanceState(
      db,
      input.instanceId,
      input.bodyStore,
    );
    if (
      input.generation !== undefined &&
      current.generation !== input.generation
    ) {
      return { ok: false, code: "stale_generation" };
    }
    if (input.operationId) {
      const receipt = await db.get<{
        operation_digest: string;
        generation: number;
        revision: number;
        state_digest: string;
        byte_size: number;
      }>(sql`
        SELECT * FROM instance_state_operations
        WHERE instance_id = ${input.instanceId} AND operation_id = ${input.operationId}`);
      if (receipt)
        return receipt.operation_digest !== operationDigest
          ? { ok: false, code: "operation_id_conflict" }
          : {
              ok: true,
              revision: receipt.revision,
              generation: receipt.generation,
              digest: receipt.state_digest,
              byte_size: receipt.byte_size,
              replay: true,
            };
    }
    if (
      input.expectedRevision !== undefined &&
      current.revision !== input.expectedRevision
    ) {
      return { ok: false, code: "instance_state_revision_conflict" };
    }
    const applied: ParseResult<{
      canonical: string;
      digest: string;
      byteSize: number;
    }> = await applyStateDelta(current.state, input.operations);
    if (!applied.ok) return { ok: false, code: applied.code };

    const external = needsExternalBody(applied.value.byteSize);
    if (external && !input.bodyStore)
      return { ok: false, code: "instance_body_store_unavailable" };
    const bodyKey = external ? stateBodyKey(input.instanceId) : null;
    if (bodyKey)
      await putBody(input.bodyStore, bodyKey, applied.value.canonical);

    const nextRevision = current.revision + 1;
    const telemetryOwner = input.telemetryEnv
      ? await ownerOfInstance(db, input.instanceId)
      : null;
    const telemetryPolicy = telemetryOwner
      ? await storageQuotaPolicyForUser(db, telemetryOwner)
      : null;
    const telemetryBefore =
      telemetryOwner && telemetryPolicy
        ? await measureAccountStorage(db, {
            userId: telemetryOwner,
            policy: telemetryPolicy,
          })
        : null;
    // The quota lives in the SAME statement as the compare-and-swap, not in a
    // check before it. A read-then-write guard is only ever approximate: two
    // saves that both read "there is room" both proceed, and the account ends
    // up over by however much arrived in the gap. Folded into the WHERE, the
    // limit is not approximately held, it is held — SQLite evaluates the sum
    // and the revision check together, and exactly one of two racing writers
    // updates a row.
    //
    // The row's own current size is subtracted before the new one is added:
    // a save that REPLACES 900 KB with 901 KB costs 1 KB, not 901 KB.
    // The catalogue predicate is resolved before the statement is built. A
    // distribution without a catalogue answers a fail-closed predicate, so a
    // catalogue-reserved Invite is never valid there.
    const publicInvitePredicate = input.publicInviteAuthority
      ? await platformPorts().listing.publicInvitePredicate("invite")
      : "";
    let updated: { revision: number }[];
    try {
      updated = await db
        .update(instanceStates)
        .set({
          stateJson: bodyKey ? "" : applied.value.canonical,
          stateBodyKey: bodyKey,
          stateDigest: applied.value.digest,
          byteSize: applied.value.byteSize,
          revision: nextRevision,
          generation: current.generation + (input.reset ? 1 : 0),
          operationId: input.operationId ?? null,
          ...(input.operationCommitId
            ? { operationCommitId: input.operationCommitId }
            : {}),
          operationDigest,
          sourceClientId: input.sourceClientId ?? null,
          updatedAt: new Date().toISOString(),
        })
        .where(
          and(
            eq(instanceStates.instanceId, input.instanceId),
            eq(instanceStates.revision, current.revision),
            eq(instanceStates.generation, current.generation),
            input.schemaId
              ? sql`EXISTS (SELECT 1 FROM compute_instances WHERE id = ${input.instanceId} AND current_schema_id = ${input.schemaId} AND status = 'active')`
              : undefined,
            input.accountPermissionUserId
              ? sql`EXISTS (SELECT 1 FROM mcp_instance_permissions WHERE user_id = ${input.accountPermissionUserId} AND instance_id = ${input.instanceId} AND access_level IN ('write', 'full') AND revoked_at IS NULL)`
              : undefined,
            // FAIL CLOSED after a cutover: the legacy payload is frozen as the
            // rollback source, and the Resource document is authoritative. A
            // legacy write that silently succeeded here would fork authority —
            // the App would keep "saving" into a store that reads no longer
            // serve. The zero-row path below reports the specific code.
            cutoverFreeze,
            input.publicInviteAuthority
              ? sql`EXISTS (
                SELECT 1 FROM app_invites invite
                WHERE invite.id = ${input.publicInviteAuthority.inviteId}
                  AND (invite.access_model IN ('public', 'public_link') OR (
                       invite.access_model IS NULL
                       AND invite.mode = 'shared_instance'))
                  AND (
                    (invite.mode = 'shared_instance'
                     AND invite.source_instance_id = ${input.instanceId})
                    OR
                    (invite.access_model IN ('public', 'public_link')
                     AND invite.mode = 'separate_copy'
                     AND EXISTS (
                       SELECT 1 FROM public_invite_instances public_instance
                       WHERE public_instance.invite_id = invite.id
                         AND public_instance.principal_id = ${input.publicInviteAuthority.guestId}
                         AND public_instance.instance_id = ${input.instanceId}
                     ))
                  )
                  AND ${sql.raw(publicInvitePredicate)}
                  AND invite.revoked_at IS NULL
                  AND (invite.expires_at IS NULL OR (
                    julianday(invite.expires_at) IS NOT NULL
                    AND julianday('now') < julianday(invite.expires_at)
                  ))
              )`
              : undefined,
            input.operationId
              ? sql`NOT EXISTS (SELECT 1 FROM instance_state_operations WHERE instance_id = ${input.instanceId} AND operation_id = ${input.operationId})`
              : undefined,
            // v0 is shadow-only: quota never participates in this CAS. The
            // revision/generation/permission/idempotency fences above remain
            // authoritative for write admission.
          ),
        )
        .returning({ revision: instanceStates.revision });
    } catch (error) {
      // A trigger fence aborts the statement; the body it would have published
      // is ours alone.
      await deleteBodyQuietly(input.bodyStore, bodyKey);
      let cause: unknown = error;
      for (let depth = 0; cause && depth < 4; depth++) {
        if (String(cause).includes("instance_state_operations_required"))
          return { ok: false, code: "instance_state_operations_required" };
        cause =
          typeof cause === "object"
            ? (cause as { cause?: unknown }).cause
            : null;
      }
      throw error;
    }
    if (updated.length > 0) {
      if (current.bodyKey && current.bodyKey !== bodyKey)
        await deleteBodyQuietly(input.bodyStore, current.bodyKey);
      if (input.telemetryEnv) {
        const ownerUserId = telemetryOwner ?? "";
        const policy = telemetryPolicy ?? storageQuotaPolicyForPlan("free");
        const before = telemetryBefore?.used_bytes ?? current.byteSize;
        const projected = before - current.byteSize + applied.value.byteSize;
        await recordStorageWriteTelemetry({
          env: input.telemetryEnv,
          userId: ownerUserId,
          plan: policy.plan,
          lane: "browser_state",
          oldLogicalBytes: current.byteSize,
          newLogicalBytes: applied.value.byteSize,
          accountUsedBeforeBytes: before,
          projectedAccountUsedBytes: projected,
          policy,
          decision: shadowQuotaDecision(projected, policy),
          writeResult: "success",
        });
      }
      return {
        ok: true,
        revision: nextRevision,
        generation: current.generation + (input.reset ? 1 : 0),
        digest: applied.value.digest,
        byte_size: applied.value.byteSize,
      };
    }

    await deleteBodyQuietly(input.bodyStore, bodyKey);

    // Zero rows means the WHERE failed, and it has two clauses that can fail.
    // Telling them apart matters: contention is worth retrying and says
    // nothing to the person, being out of space is not and says everything.
    // A failed CAS is contention or another fence in observe-only v0; quota
    // is intentionally not an error condition.
    //
    // One fence is NOT retryable: an active cutover. The row is frozen for the
    // rollback source, so say so instead of reporting contention forever.
    if (
      (await hasBrowserStateMigrationTable(db)) &&
      (await hasActiveBrowserStateCutover(db, input.instanceId))
    )
      return { ok: false, code: "instance_state_cutover_active" };
  }
  return { ok: false, code: "instance_state_write_contention" };
}

const browserStateMigrationTableSupport = new WeakMap<object, boolean>();

/**
 * Whether this database has the browser-state migration table at all.
 *
 * The state read and the legacy write path must keep working on a D1 where the
 * browser-state migration has never been applied — there can be no cutover
 * there, and turning a missing optional table into a hard read/write outage
 * would be worse than the behaviour before the feature existed. Asked once per
 * binding (isolate) and cached.
 */
export async function hasBrowserStateMigrationTable(
  db: Database,
): Promise<boolean> {
  // Drizzle exposes the underlying D1 binding as `$client`; key the cache on
  // it so the answer is asked once per isolate rather than per request.
  const key =
    (db as unknown as { $client?: object }).$client ??
    (db as unknown as object);
  const known = browserStateMigrationTableSupport.get(key);
  if (known !== undefined) return known;
  const row = await db.get<{ name: string }>(sql`
    SELECT name FROM sqlite_master
    WHERE type = 'table' AND name = 'instance_data_migrations' LIMIT 1`);
  const exists = Boolean(row);
  browserStateMigrationTableSupport.set(key, exists);
  return exists;
}

/**
 * True while a completed browser-state cutover makes the DataResource
 * authoritative. Read paths serve the Resource; this is what refuses a legacy
 * write instead of letting it fork the authority silently.
 */
async function hasActiveBrowserStateCutover(
  db: Database,
  instanceId: string,
): Promise<boolean> {
  const row = await db.get<{ id: string }>(sql`
    SELECT id FROM instance_data_migrations
    WHERE instance_id = ${instanceId} AND status = 'cutover' LIMIT 1`);
  return Boolean(row);
}

/** The account an instance belongs to. Empty string when it is gone, which
 *  measures as zero usage rather than throwing on a race with deletion. */
async function ownerOfInstance(
  db: Database,
  instanceId: string,
): Promise<string> {
  const [row] = await db
    .select({ ownerUserId: computeInstances.ownerUserId })
    .from(computeInstances)
    .where(eq(computeInstances.id, instanceId))
    .limit(1);
  return row?.ownerUserId ?? "";
}

/** Resets an instance to empty state without disturbing its URL or schema. */
export async function resetInstanceState(
  db: Database,
  instanceId: string,
  quotaBytes: number,
  bodyStore?: BodyStore,
): Promise<StateWriteResult> {
  // Clearing can only ever shrink an account, so the quota it is given is
  // irrelevant to whether it succeeds — but it flows through the same guarded
  // write rather than a second path that could drift from it.
  const reset = await writeInstanceStateDelta(db, {
    instanceId,
    operations: [{ kind: "clear" }],
    reset: true,
    quotaBytes,
    bodyStore,
  });
  // `window.storage` is a separate namespace, but "clear this instance's data"
  // has to mean all of it — leaving shared keys behind would hand the next
  // person a half-reset app. The rows go entirely: a client still holding a
  // pre-reset revision is refused on its next fenced write, because a base
  // above "never existed" with no row is a conflict, not a create.
  if (reset.ok) {
    await db
      .delete(instanceSharedStorage)
      .where(eq(instanceSharedStorage.computeInstanceId, instanceId));
  }
  return reset;
}
