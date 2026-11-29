/**
 * The extension boundary between the open-source Coordinator and the
 * commercial platform.
 *
 * Core code never imports platform code. Where a core path has a
 * platform-only concern — reading a paid plan, asking a managed fleet for
 * capacity, recording an analytics event — it calls a port defined here. The defaults
 * are what a self-hosted installation runs: they record nothing and report no
 * plan. A hosted entry installs the platform implementations once at startup
 * (`src/platform/register.ts`).
 *
 * Every port method is asynchronous, so an implementation can be loaded on
 * first use.
 *
 * Rules every port follows:
 *   - Authorization for core resources (ownership, Instance grants, Runner
 *     credentials, leases) is decided in core, before and independently of any
 *     port. A port may further restrict an action or record that it happened.
 *     It never grants access to another owner's resources.
 *   - A recording port must not be able to fail the request it observes.
 */
import type { getSessionFromRequest } from "../auth";
import type { AppEnv, Bindings } from "../bindings";
import type { Context } from "hono";
import type { capsuleBundles, computeSchemas } from "../db/schema";
import type { BackgroundWork } from "./background";
import type { Database } from "../db";
import type { CapsuleStructureNode } from "../services/capsule_bundle";
import type { GuestPolicy } from "../services/guest_policy";
import type { GuestInviteAppAuthority } from "../services/guest_app_view";
import type {
  SelectRunnerResult,
  SessionSurfaceSelectionParams,
  selectOperatorManagedRunner,
} from "../services/connected_runner_select";
import type { RunnerRequirement } from "../services/runner_provisioning";
import type { TelemetryEventKind } from "../types/telemetry";
import type {
  AccountStorage,
  StorageQuotaPolicy,
  StorageShadowDecision,
} from "../services/storage_quota";
import { APP_PROXY_HEADER } from "./app_proxy_host";
import type { AppProxyHostMatch } from "./app_proxy_host";
import {
  MANAGED_EMBEDDING_API_KEY_PROTOCOL,
  MANAGED_EMBEDDING_BASE_URL_PROTOCOL,
  MANAGED_EMBEDDING_BINDING_REF,
} from "../services/binding_environment";
import type { ManagedEmbeddingNetworkGrant } from "../services/network_authorization";
import { sql, type SQL, type SQLWrapper } from "drizzle-orm";

/** The route a portable bundle asks to launch, as the embedding relay
 *  authority reads it. */
export interface ManagedEmbeddingRoute {
  realization: string;
  services?: Array<{ name: string; bindings: string[] }>;
}

/** The bundle's declared Bindings, as the embedding relay authority reads
 *  them. */
export interface ManagedEmbeddingReport {
  required_bindings: Array<{
    id: string;
    protocol: string;
    environment: string;
  }>;
}

/** What the embedding relay authority answers for one launch. */
export type ManagedEmbeddingNetworkResult =
  | { ok: true; grants: ManagedEmbeddingNetworkGrant[] }
  | { ok: false; code: string };

/**
 * Operator-managed embedding relay authority: which service of a declared
 * route receives which short-lived broker grant.
 *
 * A self-hosted installation serves no relay (the broker route is
 * platform-only), so its default admits a route that declares no managed
 * embedding Binding and fails a declaring one closed instead of handing the
 * Runner a grant to a broker it does not serve.
 */
export interface ManagedEmbeddingsPort {
  network(
    env: Pick<Bindings, "PUBLIC_API_ORIGIN">,
    route: ManagedEmbeddingRoute,
    report: ManagedEmbeddingReport,
    values: Record<string, string>,
  ): Promise<ManagedEmbeddingNetworkResult>;
}

/** One declaration of a Runtime Binding that a sealed grant delivered. */
export interface RuntimeBindingDeclaration {
  protocol: string;
  environment: string;
}

/**
 * Brokered Runtime Binding values. A sealed one-time grant delivers Binding
 * values to a Runner; a value may instead name a broker capability, which the
 * platform resolves to a short-lived per-Run token.
 *
 * A self-hosted installation serves no broker, so its default answers what an
 * installation without one answers today: values that name no broker
 * capability pass through unchanged, and one that does is refused rather than
 * handed to the Runner as a literal reference.
 */
export interface SecretBindingsPort {
  resolveRuntimeBindings(
    env: Bindings,
    runnerId: string,
    runId: string,
    bindings: Record<string, string>,
    declarations?: readonly RuntimeBindingDeclaration[],
  ): Promise<Record<string, string>>;
}

/** A paid plan currently held by an account. */
export interface ActivePlan {
  source: "entitlement" | "subscription";
  planId: string | null;
  status: string;
  validUntil: string | null;
}

/**
 * Plans and operator account gates. Both answers only narrow what an account
 * may do with its own resources (plan-derived limits, managed compute, a
 * suspended account); neither is consulted to decide who owns a resource.
 */
export interface EntitlementsPort {
  /** The account's active paid plan, or null when it has none. */
  activePlan(db: Database, userId: string): Promise<ActivePlan | null>;
  /** True when the operator has suspended or revoked the account. */
  accountBlocked(env: Bindings, db: Database, userId: string): Promise<boolean>;
}

/** The Better Auth instance that resolves a request's session. */
export interface SessionAuthority {
  handler(request: Request): Promise<Response>;
}

/**
 * Session authority. Core resolves a request's Better Auth session through an
 * instance. A self-hosted installation builds its own Better Auth instance and
 * installs it on the request bindings (`SESSION_AUTHORITY`); the hosted
 * platform builds one per request and provides it here. The default answers
 * null: with neither, there is no authority to resolve a session from.
 */
export interface SessionPort {
  authority(env: Bindings, baseURL: string): Promise<SessionAuthority | null>;
  /**
   * Whether the platform has withdrawn this account's access, asked while a
   * credential (browser session, device credential, OAuth access token) is
   * being resolved. The hosted platform answers with its request-time access
   * grant decision. The default answers false: a self-hosted installation
   * resolves the credential and refuses a suspended account at its own
   * entrances with `account_suspended`, so it does not answer here (its
   * suspension table is `entitlements.accountBlocked`, read by the App
   * gateway).
   */
  accessRevoked(env: Bindings, db: Database, userId: string): Promise<boolean>;
}

/** A product event observed by a core path. */
export interface SideEvent {
  kind: TelemetryEventKind;
  capsuleId?: string | null;
  capsuleRef?: string | null;
  launchId?: string | null;
  userId?: string | null;
  payload?: Record<string, unknown>;
}

/**
 * One storage write the core storage accounting observed. The port input is
 * the accounting fact itself; the hosted implementation derives the analytics
 * bucket and writes the row.
 */
export interface StorageWriteTelemetryEvent {
  env: Bindings;
  userId: string;
  plan: string;
  lane: "browser_state" | "filesystem_state";
  oldLogicalBytes: number;
  newLogicalBytes: number;
  accountUsedBeforeBytes: number;
  projectedAccountUsedBytes: number;
  policy: StorageQuotaPolicy;
  decision: StorageShadowDecision;
  writeResult: string;
}

/** One storage snapshot the core storage accounting observed. */
export interface StorageSnapshotTelemetryEvent {
  env: Bindings;
  userId: string;
  storage: AccountStorage;
}

/** Analytics and other side events. Records only and never throws. */
export interface SideEventsPort {
  /** `request` is null when the fact arrives outside a request. */
  record(env: Bindings, request: Request | null, event: SideEvent): Promise<void>;
  /**
   * A storage write observed by the core storage accounting. Operator
   * analytics: the default records nothing, and a hosted implementation must
   * never throw.
   */
  recordStorageWrite(event: StorageWriteTelemetryEvent): Promise<void>;
  /** A storage snapshot observed by the core storage accounting. */
  recordStorageSnapshot(event: StorageSnapshotTelemetryEvent): Promise<void>;
}

/** The Worker vars that turn on the hosted managed CPU fleet. A self-hosted
 *  installation sets none of them. */
export type ManagedCpuPoolEnv = Pick<
  Bindings,
  | "MANAGED_CPU_POOL_ENABLED"
  | "MANAGED_CPU_OVERFLOW_ENABLED"
  | "PRIVATE_UNTRUSTED_PROCESS_ENABLED"
>;

/** One managed-fleet selection, as the core runner selector takes it. */
export type ManagedRunnerSelection = Parameters<
  typeof selectOperatorManagedRunner
>[1];

/** Where a launch that needs a measured host condition can run: on a machine
 *  rented for its owner, or not at all. */
export type OnDemandPlacementResult =
  | { ok: true; runnerId: string }
  | {
      ok: false;
      error:
        | "compatible_runner_unavailable"
        | "runner_provisioning"
        | "on_demand_machine_unavailable"
        | "provision_capacity_exhausted"
        | "invalid_request"
        | "idempotency_conflict"
        | "compute_connections_unavailable"
        | "compute_connection_required"
        | "compute_connection_disconnecting"
        | "compute_credential_invalid"
        | "compute_credential_unavailable"
        | "compute_permission_denied"
        | "operator_compute_unavailable";
      status: 409;
      detail: Record<string, unknown>;
    };

/** One on-demand placement: the route's host condition and the launch it is
 *  for. */
export interface OnDemandPlacementInput {
  ownerUserId: string;
  computeAccount?: "owner" | "operator";
  leaseKind: string;
  requirement: RunnerRequirement;
  requiredCapabilities?: readonly string[];
  sessionSurface?: SessionSurfaceSelectionParams;
  /** Names the launch in the provision's idempotency key; audit only. */
  launchKey: string;
  /** Stable owner launch intent: polling must not create another paid Pod. */
  provisionRequestKey?: string;
}

/**
 * Compute operated by the platform (a managed fleet). A self-hosted
 * installation has none: every Run is placed on a Runner its owner enrolled.
 */
export interface ManagedPlacementPort {
  /**
   * The SQL predicate a drained managed-fleet Runner's claim path applies to
   * one Run: true only when that Run's owner holds a live operator canary
   * grant for the Runner. It is built into the claim query, so the answer is
   * a SQL fragment, resolved before the query is built. A self-hosted
   * installation holds no operator canary grants, so the default answers a
   * constant-false predicate: the same answer an empty grants table gives.
   */
  canaryGrantCoversRun(
    runnerId: string,
    runId: SQL | string,
    now: Date,
  ): Promise<SQL>;
  /**
   * Whether any live operator canary grant targets this managed-fleet Runner.
   * The default answers false: a self-hosted installation has no operator
   * canary grants, so a drained Runner claims nothing.
   */
  runnerHasActiveCanaryGrant(
    db: Database,
    runnerId: string,
    now?: Date,
  ): Promise<boolean>;
  /**
   * Whether this Runner is a machine the platform rents (an on-demand
   * provision), rather than a host its owner attached. A self-hosted
   * installation rents nothing, so the default answers false.
   */
  isProvisionedRunner(db: Database, runnerId: string): Promise<boolean>;
  /**
   * Ask the managed fleet for capacity after placement found none. True when
   * capacity is being provisioned and the launch should be retried shortly.
   * May refuse by throwing the account's Run limit error.
   */
  requestManagedCapacity(
    env: Bindings,
    ownerUserId: string,
    intentKey: string,
    now: number,
    background: BackgroundWork | { executionCtx: ExecutionContext },
  ): Promise<boolean>;
  /**
   * Whether this installation runs the managed CPU fleet. Core reads this one
   * answer to decide that a host-conditional launch must be placed on a rented
   * machine instead of the fleet, which ignores the condition. False where no
   * managed fleet exists.
   */
  managedCpuPoolEnabled(env: Bindings): boolean;
  /**
   * Ask the managed fleet to select the Runner for one launch. `input` is the
   * selection core would make against an operator-managed pool; the platform
   * applies its pool policy (baseline, then overflow) and the owner's canary
   * grant. The default is the selection the hosted code makes with the pool
   * policy off: the core operator-managed selector, unchanged.
   */
  selectManagedRunner(
    db: Database,
    input: ManagedRunnerSelection,
    poolEnv?: ManagedCpuPoolEnv,
    ownerUserId?: string,
  ): Promise<SelectRunnerResult>;
  /**
   * Place a launch that needs a measured host condition on an on-demand
   * machine rented for its owner. The default answers the refusal an
   * installation with on-demand provisioning switched off already answers,
   * without creating a Run or a provision row.
   */
  placeOnDemand(
    db: Database,
    env: Bindings,
    input: OnDemandPlacementInput,
  ): Promise<OnDemandPlacementResult>;
  /**
   * The status a Run's compute view reports: the Run's lease and output
   * evidence, plus the provision record of the rented machine it runs on. The
   * default answers null: a self-hosted installation rents no machine (every
   * Run is on a Runner its owner enrolled) and does not serve this view.
   */
  instanceRunComputeStatus(
    raw: D1Database,
    db: Database,
    input: {
      instanceId: string;
      runId: string;
      leaseId: string;
      ownerUserId: string;
    },
  ): Promise<unknown | null>;
}

/** A public listing derived from an owner's Instance. */
export interface PublicListing {
  [field: string]: unknown;
}

/** The published listing a Compute's Instance names by id, as core reads it. */
export interface InstancePublishedListing {
  id: string;
  publicationVersion: number;
  computeSchemaId: string;
}

/** The bundle a published portable listing still imports from. */
export type ImportableCapsuleBundle = typeof capsuleBundles.$inferSelect;

/**
 * The published portable listing a bundle is launched from, as core paths read
 * it: the listing identity, the presentation an install records and the
 * bootstrap a bounded public session starts from.
 */
export interface PortableBundleListing {
  id: string;
  title: string;
  iconUrl: string | null;
  publicTryBootstrapJson: string | null;
}

/**
 * What an import still needs from a published listing's bundle. Core uses it
 * only to admit the import and to read the bundle its listing names.
 */
export interface PortableBundleImportTarget {
  bundleId: string;
}

/**
 * Public discovery. Listing is derived from core resources and never the other
 * way round: these hooks read or update the listing after core has authorized
 * the owner's action.
 *
 * A self-hosted installation has no public catalogue, so every default here
 * fails closed: no listing exists, a reserved-prefix invite is never valid and
 * a verification record has no catalogue side effects.
 */
export interface PublicListingPort {
  /** The public listing published from this Instance by this user, if any. */
  publicationForInstance(
    db: Database,
    input: { instanceId: string; userId: string; baseHost: string },
  ): Promise<PublicListing | null>;
  /**
   * The published listing this Compute's Instance names by id, while it is
   * still published for that Compute. Core shows the owner the update it
   * names; a self-hosted installation has no public catalogue, so the default
   * is null and no update is offered.
   */
  publishedInstanceListing(
    db: Database,
    input: { listingId: string; computeId: string },
  ): Promise<InstancePublishedListing | null>;
  /**
   * The SQL predicate that holds only while this publication is still the
   * published listing of the Instance's Compute at the target schema. The
   * schema-update query embeds it, so the answer is a SQL fragment resolved
   * before the query is built. A self-hosted installation has no public
   * catalogue, so the default is a constant-false predicate: the same answer
   * an empty catalogue table gives.
   */
  instancePublicationPredicate(input: {
    publicationId: string;
    version: number;
    computeId: string;
    schemaId: string;
  }): Promise<SQL>;
  /**
   * The bundle a published portable listing still imports from, if any: the
   * listing is published for this bundle and Derivation and the bundle is
   * ready. Core uses the row to admit an import of a bundle the caller does
   * not own; where no catalogue exists the default (null) admits only the
   * caller's own bundles.
   */
  importablePublishedBundle(
    db: Database,
    input: { bundleId: string; derivationRef: string },
  ): Promise<ImportableCapsuleBundle | null>;
  /**
   * The published portable listing for this bundle and Derivation, if any.
   * Core refuses a bounded public session unless one exists, so the default
   * (null) refuses every `session` launch.
   */
  portableListingForBundle(
    db: Database,
    input: { bundleId: string; derivationRef: string },
  ): Promise<PortableBundleListing | null>;
  /**
   * What importing this published listing needs from its bundle, or null when
   * the listing no longer imports (unpublished, unready or not a valid
   * portable definition). The default (null) refuses every such import.
   */
  portableImportTarget(
    db: Database,
    listingId: string,
  ): Promise<PortableBundleImportTarget | null>;
  /**
   * The statements the verification acknowledgement runs in the same D1 batch
   * as core's fenced updates, in this order: a successful public Try run, then
   * a successful Install. The caller awaits this before building the batch, so
   * the statements still commit atomically and in their fixed order. The
   * default records nothing.
   */
  verificationRecorded(
    d1: D1Database,
    jobId: string,
    verified: boolean,
    now: string,
  ): Promise<D1PreparedStatement[]>;
  /**
   * The SQL predicate for one invite alias that a catalogue Public capability
   * adds on top of core's invitation check: it holds only while that
   * capability's own published definition still does. `alias` is a
   * source-code SQL identifier, never request input.
   *
   * The default fails closed without naming a catalogue table: an invite with
   * a catalogue-reserved prefix is never valid where no catalogue exists.
   */
  publicInvitePredicate(alias: "invite" | "app_invites"): Promise<string>;
}

/** The session surface stored with one of the platform's own launches. */
export interface LaunchedRunSurface {
  surfaceJson: string | null;
  surfaceContractVersion: string | null;
  appUrl: string | null;
}

/**
 * The launches the platform itself starts. A self-hosted installation starts
 * none: its Runs are placed on Runners its owner enrolled, so every answer
 * here is "no such launch".
 */
export interface LaunchSurfacePort {
  /**
   * The stored session surface of the platform's launch for this Run, if any.
   * Core reads it only when the proxy binding carries no surface of its own.
   * The default (null) makes a reserved surface route answer "not found".
   */
  surfaceForRun(db: Database, runId: string): Promise<LaunchedRunSurface | null>;
}

/** The Share a continuation starts from, as core records it. */
export interface CapsuleShareReference {
  postId: string;
  rootComputationRef: string;
}

/**
 * What finalizing a Bundle produced by a hosted share or compose needs: the
 * statements that must commit in the same batch as core's finalization, a
 * refusal with the rejection code core records, or nothing when the Bundle is
 * an ordinary upload.
 */
export type BundleShareFinalization =
  | { kind: "none" }
  | {
      kind: "refused";
      code:
        | "compose_inputs_invalid"
        | "compose_access_revoked"
        | "compose_structure_mismatch";
    }
  | {
      kind: "ready";
      statements: D1PreparedStatement[];
      afterCommit: () => Promise<void>;
    };

/** A ready object graph an assigned hosted-session lease names. */
export interface SessionGraphAccess {
  graphId: string;
  indexDigest: string;
  indexStorageKey: string;
  rootComputationRef: string;
  bundleId: string;
  commandJson: string;
  runId: string;
}

/**
 * Capsule Shares: the platform's public posts and the share/compose state a
 * Bundle produced from one carries. A self-hosted installation has no public
 * posts, so every default fails closed: no Share may be continued, no Bundle
 * is the output of a Share, and no hosted-session graph or activity source
 * names one.
 */
export interface CapsuleSharePort {
  /** The Share this id names, when the viewer may continue it. */
  continuationShareByShareId(
    db: Database,
    input: { shareId: string; viewerUserId: string | null; now: string },
  ): Promise<CapsuleShareReference | null>;
  /** Whether the viewer may continue the Share this post id names. */
  continuationAccess(
    db: Database,
    input: { postId: string; viewerUserId: string | null; now: string },
  ): Promise<boolean>;
  /**
   * The statements recording the share/compose a finalized Bundle produces,
   * resolved before core builds its finalization batch and spread at their
   * fixed position inside it. The default records nothing: an ordinary upload
   * produces no Share.
   */
  bundleFinalization(input: {
    context: Context<AppEnv>;
    db: Database;
    bundleId: string;
    rootComputationRef: string;
    structure: CapsuleStructureNode | undefined;
    jobId: string;
    claimId: string;
    batchClaimId: string;
    now: string;
  }): Promise<BundleShareFinalization>;
  /**
   * The ready object graph an assigned hosted-session lease names, if any. The
   * default is null: a self-hosted installation runs no hosted session.
   */
  sessionGraphAccess(
    db: Database,
    input: { leaseId: string; runnerId: string; now: string },
  ): Promise<SessionGraphAccess | null>;
  /**
   * The bundle behind an activity run's source Share, if any. The default is
   * null: an installation without posts has no activity continuation source.
   */
  activitySourceBundle(
    db: Database,
    input: { activityId: string; activityRunId: string; leaseId: string },
  ): Promise<string | null>;
}

/** A per-path lane the app proxy serves only on the hosted platform. */
export type AppProxyLaneKind =
  | "catalog_cards"
  | "coop_presence"
  | "npc_conversation"
  | "app_room";

/**
 * One app-proxy request core has already authorized for an Instance.
 *
 * The coordinator resolved the host, the Instance, the session and the role,
 * and applied every core check for that path before asking the port; a lane
 * only completes the request with platform resources (the public catalogue,
 * Durable Objects, NPC conversations).
 */
export interface AppProxyLaneContext {
  lane: AppProxyLaneKind;
  request: Request;
  env: Bindings;
  db: Database;
  instance: { id: string; currentSchemaId: string };
  /** The already-authorized actor (account, member, or `guest:` principal). */
  actorId: string;
  /** The visitor's own ato account, or null for a guest/Public visitor. */
  sessionUserId: string | null;
  /** The resolved Instance role: owner, editor or viewer. */
  role: string;
  publicAuthority: GuestInviteAppAuthority | null;
}

/**
 * The app proxy's platform lanes. A self-hosted installation serves none of
 * them: its surface refuses every `/__ato/` path before the proxy, so the
 * default answers the same not-found refusal for every lane.
 */
export interface AppProxyLanesPort {
  lane(context: AppProxyLaneContext): Promise<Response>;
}

/** One app-proxy request whose host the platform itself answers. */
export interface AppProxyHostContext {
  request: Request;
  env: Bindings;
  ctx: ExecutionContext;
  match: AppProxyHostMatch;
  /** The session resolver the proxy uses for this request. */
  resolveSession: typeof getSessionFromRequest;
}

/**
 * The official app hosts the hosted platform serves on its own: the embed
 * hosts (`embed` / `emb-*`) and the reserved Playground host. A self-hosted
 * installation has neither binding, so it refuses both hosts before this port:
 * its own surface refuses embed hosts outright and no app-view grant can name
 * the reserved Playground slug.
 */
export interface AppProxyHostsPort {
  embedHost(context: AppProxyHostContext): Promise<Response>;
  playgroundHost(context: AppProxyHostContext): Promise<Response>;
}

/** The refusal a self-hosted installation already answers for these paths. */
function appProxyLaneNotFound(): Response {
  return new Response(JSON.stringify({ error: "not_found" }), {
    status: 404,
    headers: {
      "content-type": "application/json",
      [APP_PROXY_HEADER]: "routed",
    },
  });
}

/** One Instance request that may be a public Try's immutable asset. */
export interface AppProxyPublicTrialContext {
  request: Request;
  env: Bindings;
  ctx: ExecutionContext;
  db: Database;
  instance: { id: string; ownerUserId: string };
  schema: typeof computeSchemas.$inferSelect;
  url: URL;
}

/**
 * The public Try asset lane. A self-hosted installation never mints a Try
 * Instance (`public-invite:` owner), so the default answers null and the
 * request keeps its ordinary path; the hosted entry serves the shared,
 * content-addressed bytes.
 */
export interface AppProxyPublicTryPort {
  asset(context: AppProxyPublicTrialContext): Promise<Response | null>;
}

/** One Run teardown a core workflow is about to perform. */
export interface PlatformRunStopOptions {
  force: boolean;
  leaseId?: string;
  /** The stop's own timestamp, so the platform path records the same instant. */
  now: string;
  env?: Bindings;
}

/**
 * Compute the platform operates itself, rather than on a Runner its owner
 * enrolled. Core never names the platform's placements: it asks here, and a
 * self-hosted installation answers "no platform placement" to every question
 * and treats every operation as a no-op, because it runs only the Runner
 * placement core itself owns.
 */
export interface PlatformPlacementPort {
  /**
   * The SQL expression that decides whether a Run's resources are released.
   * Core supplies the ordinary Runner-release evidence as the fallback; the
   * platform adds the evidence for its own placements. The default answers
   * that fallback unchanged, so a statement that today has no platform row to
   * match still decides exactly the same Runs.
   */
  releasedCase(
    runExpr: string,
    leaseExpr: string,
    runnerEvidence: string,
  ): Promise<string>;
  /** True when this Run placement is one the platform operates. */
  ownsPlacement(placement: string | null | undefined): Promise<boolean>;
  /** True when this runtime-route endpoint addresses a platform placement. */
  ownsEndpoint(endpoint: string | null | undefined): Promise<boolean>;
  /**
   * Stop a Run the platform itself operates, or null when it does not own the
   * placement. The default never owns one, so a core stop keeps its ordinary
   * path.
   */
  stopRun(
    db: Database,
    run: { id: string; status: string; placement?: string },
    options: PlatformRunStopOptions,
  ): Promise<Record<string, unknown> | null>;
  /**
   * Stop the pending platform Run this Instance is still starting, if any.
   * The default answers null: a self-hosted installation never has one.
   */
  stopPendingInstanceRun(
    db: Database,
    env: Bindings | undefined,
    instanceId: string,
  ): Promise<{ routeId: string; runId: string } | null>;
  /**
   * Whether a cold wake should watch the platform's start budget. The default
   * answers false: a self-hosted installation has no such budget.
   */
  wakeTrackingEnabled(env: Bindings): Promise<boolean>;
  /**
   * Whether this Instance is selected for the platform's compute placement.
   * The default answers false.
   */
  computeSandboxSelected(
    env: Bindings | undefined,
    instanceId: string,
  ): Promise<boolean>;
  /**
   * Advance one platform Run that is still starting; false when the Run is not
   * one of the platform's. The default answers false.
   */
  advanceRun(
    db: Database,
    env: Bindings,
    runId: string,
    leaseId: string,
  ): Promise<boolean>;
  /** The failure code a refused platform start stores on a wake record. */
  startFailureCode(resetAt: number): Promise<string>;
  /** The retry instant encoded in a stored platform start refusal. */
  startFailureResetAt(code: string | null | undefined): Promise<number | undefined>;
  /**
   * A stored start refusal: its own failure code and the instant it may be
   * retried. The default answers undefined: a self-hosted installation never
   * stores one.
   */
  startFailure(
    code: string | null | undefined,
  ): Promise<{ code: string; resetAt: number } | undefined>;
  /** Seconds until a refused platform start may be retried. */
  retryAfterSeconds(resetAt: number): Promise<number>;
  /**
   * SQL predicate (over the given alias) that a Run is on the platform's
   * durable placement. The default fails closed.
   */
  durablePlacementPredicate(): Promise<string>;
  /**
   * The SQL fragment that joins the platform placement's stored attempt for
   * one import, resolved before the statement is built: the selected columns
   * and the join. The default selects nulls and joins nothing.
   */
  attemptJoin(
    joinAlias: string,
    runColumn: string,
    leaseColumn: string,
  ): Promise<{ columns: string; join: string }>;
  /** The stored code a start rate limit reports, without its reset instant. */
  startRateLimitedCode(): Promise<string>;
  /**
   * The SQL predicate deciding which of an account's Runs occupy a slot in
   * the platform's own placement, resolved before the count is built. The
   * default is the ordinary Runner placements core itself owns.
   */
  accountPlacementPredicate(userId: string): Promise<string>;
  /**
   * Whether a launch result is the platform placement's own wake: the port
   * already started the Run and its verification, so core keeps the result
   * and skips its own attempt bookkeeping. Default false.
   */
  ownsWakeResult(result: unknown): Promise<boolean>;
  /**
   * SQL predicate: this import row is a prepared platform-placement import.
   * The default is false: a self-hosted installation prepares none.
   */
  preparedImportPredicate(): Promise<string>;
  /**
   * SQL selecting the pending verification route of one platform attempt.
   * The default selects nothing.
   */
  verificationRoutePredicate(
    instanceId: string,
    runId: string,
    leaseId: string,
  ): Promise<string>;
  /** The one pending verification route of a platform attempt, if any. */
  verificationRoute(
    db: Database,
    input: {
      instanceId: string;
      runId: string | null;
      leaseId: string | null;
    },
  ): Promise<string | null>;
  /** Whether this claimed verification job observes a platform placement. */
  isDurableSandboxJob(job: unknown): Promise<boolean>;
  /** Whether this installation verifies platform placements at all. */
  verificationEnabled(env: Bindings): Promise<boolean>;
  /** Whether a platform attempt has a live reserved Run. */
  hasAttempt(
    db: Database,
    runId: string | null,
    leaseId: string | null,
  ): Promise<boolean>;
  /**
   * Whether this Instance is served by the platform's prepared placement
   * rather than by a Runner. The default answers false.
   */
  preparedInstance(
    env: Bindings,
    db: Database,
    instanceId: string,
    ownerUserId: string,
  ): Promise<boolean>;
  /** Whether this Instance is selected for the platform canary placement. */
  canarySelected(env: Bindings, instanceId: string): Promise<boolean>;
  /** Whether this Instance is selected for the platform production placement. */
  productionSelected(env: Bindings, instanceId: string): Promise<boolean>;
  /** Whether this import is selected for the platform's new-managed placement. */
  newManagedSelected(env: Bindings, candidate: unknown): Promise<boolean>;
  /**
   * The hosted-only Surface probe of a platform route: {@link fetch} dials the
   * provider, or a rejected reason refuses the probe. Null when the route is
   * not the platform's.
   */
  surfaceProbe(
    input: unknown,
  ): Promise<{ rejectedReason: string } | { fetch: typeof fetch } | null>;
  /**
   * The upstream an app-proxy dial must use for a route the platform itself
   * operates, or a refusal Response. Null when the route is a Runner's.
   */
  proxyRoute(
    input: unknown,
  ): Promise<
    | { upstream: URL; fetch(request: Request): Promise<Response> }
    | Response
    | null
  >;
  /** Advance the platform's pending starts (bounded sweep). */
  advanceStarts(env: Bindings): Promise<void>;
  /** Advance one reserved platform start. */
  advanceStart(env: Bindings, runId: string, leaseId: string): Promise<boolean>;
  /**
   * Reserve and start the platform's own placement for one launch, or null
   * when the launch is not the platform's. The payload is the core launch
   * input the hosted branch reads.
   */
  launchRun(payload: unknown): Promise<unknown | null>;
  /**
   * The statements a verification acknowledgement commits for a platform
   * attempt (route ready, Run stopping), resolved before the batch and
   * spread at their fixed position. The default records none.
   */
  verificationStatements(
    d1: D1Database,
    payload: unknown,
  ): Promise<D1PreparedStatement[]>;
  /**
   * The platform's retry branch for an import, or null when the import is not
   * the platform's. The default answers null.
   */
  retryImport(payload: unknown): Promise<Response | null>;
  /**
   * Reserve the platform's compute placement for one launch. The default
   * answers the refusal an installation without that placement already
   * answers.
   */
  reserveComputeRun(payload: unknown): Promise<unknown>;
  /** Whether this process realization can run on the platform's compute
   *  placement. The default answers false. */
  supportsComputeRealization(realization: unknown): Promise<boolean>;
  /**
   * The statement that marks an interrupted platform attempt's Run stopping,
   * committed in the same batch as its import writes. The default answers
   * null: a self-hosted installation has no such attempt.
   */
  interruptStatement(
    db: D1Database,
    payload: unknown,
  ): Promise<D1PreparedStatement | null>;
  /**
   * Whether this import is a first prepared platform placement. The default
   * answers false.
   */
  initialSandbox(env: Bindings, portable: unknown): Promise<boolean>;
  /**
   * The wake policy of a platform placement attempt, or null when this is not
   * one. The default answers null.
   */
  wakePolicy(
    env: Bindings,
    portable: unknown,
    priorAttempt: boolean,
  ): Promise<{
    initialAdmission: boolean;
    requireSandbox: boolean;
    requireCheckpoint: boolean;
  } | null>;
  /**
   * Whether a hosted-instance wake must be refused because the Instance has a
   * platform placement (the Instance's own start is required instead). The
   * default answers false.
   */
  instanceStartRequired(
    env: Bindings,
    db: Database,
    instanceId: string,
    hasWake: boolean,
  ): Promise<string | null>;
  /**
   * The verification gate of a claimed sandbox job: its route and whether it
   * may be observed. Null when the job is not an platform placement's;
   * otherwise {@link PlatformSandboxGate}.
   */
  sandboxJobGate(payload: unknown): Promise<unknown | null>;
  /**
   * Observe a sandbox job's Surface, or a refusal. Null when the job is not an
   * platform placement's.
   */
  observeSandboxSurface(payload: unknown): Promise<Response | null>;
  /**
   * The answer for a sandbox job's Runner-ingress probe (no Runner ingress
   * exists), or null when the job is not an platform placement's.
   */
  sandboxIngressResponse(payload: unknown): Promise<Response | null>;
}

/**
 * The session kind an anonymous-trial import request carries on the wire. The
 * hosted route mints it and core's import schema validates the value it
 * receives; an installation without trials never sees one.
 */
export const ANONYMOUS_TRIAL_SESSION_KIND = "public_try";

/** The bootstrap an anonymous trial starts from, as core hands it back. */
export interface AnonymousTrialBootstrap {
  environment?: Record<string, string>;
}

/** The hosted-only planning of one anonymous-trial import request. */
export type AnonymousTrialImportPlan =
  | { ok: false; status: number; error: string }
  | {
      ok: true;
      /** The bound this request stores for the trial. */
      limitSeconds: number;
      /** The widest bound an operator policy may authorise. */
      maxLimitSeconds: number;
      /** Preparation time before the user-facing clock starts. */
      attemptWindowSeconds: number;
      /** The listing's bootstrap, when it declares one. */
      bootstrap: AnonymousTrialBootstrap | null;
    };

/** A refused wake/launch of a trial attempt. */
export interface AnonymousTrialLaunchRefusal {
  error: string;
  status: number;
}

/**
 * The anonymous trial of a public listing: a bounded, disposable run of a
 * published portable application that a visitor without an account starts.
 *
 * A self-hosted installation has no public catalogue, admits no anonymous
 * visitor and mints no trial attempt, so every question here answers that no
 * trial exists and every operation is a no-op. The hosted implementation owns
 * the policy, the clock, the session state of an attempt and its placement.
 */
export interface AnonymousTrialPort {
  /** Whether this invite belongs to a bounded public trial. */
  inviteIsTrial(inviteId: string): Promise<boolean>;
  /** Whether this stored import is a trial attempt. */
  isTrialRow(row: { sessionKind: string }): Promise<boolean>;
  /** Whether this stored import is a trial attempt whose clock still runs. */
  activeTrialRow(row: {
    sessionKind: string;
    expiresAt: string | null;
    trialLimitSeconds: number | null;
    stoppedAt: string | null;
  }): Promise<boolean>;
  /** The seconds an existing attempt has left, or undefined when unlimited. */
  remainingSeconds(
    expiresAt: string | null,
    limitSeconds: number | null,
  ): Promise<number | undefined>;
  /** The default bound of one trial, in seconds. */
  defaultLimitSeconds(): Promise<number>;
  /** Whether a stored limit is the default (an attempt from an older client). */
  isDefaultLimit(limitSeconds: number): Promise<boolean>;
  /**
   * The planning of one import request that carries a session: the effective
   * operator policy, the requested bound and the listing's bootstrap. A
   * refusal is the exact answer the request receives.
   */
  importPlan(
    env: Bindings,
    input: {
      listing: PortableBundleListing | null;
      session: { ttl_seconds: number };
    },
  ): Promise<AnonymousTrialImportPlan>;
  /** The refusal of a wake/launch whose trial attempt already ended. */
  launchEnded(row: {
    sessionKind: string;
    expiresAt: string | null;
    trialLimitSeconds: number | null;
    stoppedAt: string | null;
  }): Promise<AnonymousTrialLaunchRefusal | null>;
  /** The refusal when the platform placement a trial must use is unavailable. */
  launchPlacementRefusal(
    env: Bindings,
    trial: boolean,
    placement: { kind: string },
  ): Promise<string | null>;
  /**
   * The launch fields one trial wake adds: the remaining clock and the
   * listing's setup environment. Empty for a durable import.
   */
  wakeFields(
    db: Database,
    row: {
      sessionKind: string;
      instanceId: string;
      expiresAt: string | null;
      trialLimitSeconds: number | null;
    },
  ): Promise<{
    maxDurationSeconds?: number;
    trialEnvironment?: Record<string, string>;
  }>;
  /**
   * The error code a service-group launch answers when it receives a trial's
   * setup environment: the environment belongs to no single service.
   */
  groupEnvironmentUnsupportedCode(): Promise<string>;
  /**
   * The platform's stored trial attempt for this Instance, or null. The value
   * is opaque to core and handed back to the methods below.
   */
  state(db: Database, instanceId: string, now?: Date): Promise<unknown | null>;
  /**
   * The answer for an app-proxy request whose trial ended: its own 410
   * refusal, after its teardown is scheduled. Null when none ended.
   */
  endedResponse(input: {
    ctx: ExecutionContext;
    env: Bindings;
    db: Database;
    instanceId: string;
    state: unknown;
  }): Promise<Response | null>;
  /**
   * The bootstrap document an app-proxy request asks for, or null when the
   * request is not the trial bootstrap's.
   */
  bootstrapResponse(input: {
    request: Request;
    env: Bindings;
    db: Database;
    instanceId: string;
    state: unknown;
    publicEmbedAuthority: boolean;
  }): Promise<Response | null>;
  /**
   * The application Authorization value a trial forwards to the upstream app,
   * or null when the trial declares none.
   */
  applicationAuthorization(input: {
    db: Database;
    instanceId: string;
    state: unknown;
    headers: Headers;
  }): Promise<string | null>;
  /**
   * The cookie names the platform's proxy must strip beyond the core session
   * cookies. The default is empty: no platform credential exists here.
   */
  credentialCookieNames(env: Bindings): Promise<string[]>;
  /**
   * Put one Instance's trial attempt to sleep, or answer that this Instance
   * has none (handled=false) so core takes its ordinary sleep path. The
   * fields are the hosted-only response members that go with it.
   */
  sleep(input: {
    env: Bindings;
    db: Database;
    instanceId: string;
  }): Promise<{
    handled: boolean;
    outcome: { routeId: string; runId: string; slept: boolean } | null;
    fields: Record<string, unknown>;
  }>;
  /**
   * The hosted-only response fields of one Instance read (owned is the
   * requester's role). The default answers the members an installation
   * without a trial returns.
   */
  readFields(
    db: Database,
    instanceId: string,
    owned: boolean,
  ): Promise<Record<string, unknown>>;
  /**
   * Stop the trial attempt of an Instance being uninstalled; true when the
   * trial was the one to stop it.
   */
  stopForUninstall(input: {
    env: Bindings;
    db: Database;
    instanceId: string;
  }): Promise<boolean>;
  /** Stop one trial attempt's own Run and route, if this Instance has one. */
  stop(input: {
    env: Bindings;
    db: Database;
    instanceId: string;
    now?: Date;
  }): Promise<void>;
  /**
   * Stop the Run this trial attempt reserved, or null when the Run is not the
   * trial's placement. The platform returns its own stop result.
   */
  stopRun(
    db: Database,
    run: { id: string; status: string; placement?: string },
    options: {
      force: boolean;
      leaseId?: string;
      now: string;
      env?: Bindings;
      /** A caller-supplied binding stub (tests and hosted services). */
      platformFetcher?: Fetcher;
    },
  ): Promise<Record<string, unknown> | null>;
  /**
   * The SQL fragment that joins this import's stored trial attempt, resolved
   * before the statement is built: the selected columns and the join. The
   * default selects nulls and joins nothing.
   */
  attemptJoin(
    joinAlias: string,
    runColumn: string,
    leaseColumn: string,
  ): Promise<{ columns: string; join: string }>;
  /** Whether a pending attempt's trial placement is still live. */
  liveAttempt(input: {
    db: D1Database;
    now: number;
    row: {
      instanceId: string;
      sessionKind: string;
      expiresAt: string | null;
      stoppedAt: string | null;
      runId: string | null;
      leaseId: string | null;
      sandboxLeaseId: string | null;
      sandboxStoppedAt: string | null;
      runStatus: string | null;
    };
    /** True when no runner lease row exists for the attempt. */
    leaseMissing: boolean;
  }): Promise<boolean>;
  /**
   * The import response members that belong to a trial attempt: the stored
   * limit. Empty for any other import.
   */
  importFields(row: {
    sessionKind: string;
    trialLimitSeconds: number | null;
  }): Promise<Record<string, unknown>>;
  /**
   * The trial bootstrap an import response starts the app at: the path and
   * the setup environment. Null for any other import.
   */
  importView(
    db: Database,
    row: { sessionKind: string; instanceId: string },
  ): Promise<{ path: string; trialEnvironment?: Record<string, string> } | null>;
  /**
   * Advance a trial attempt that is still starting, returning the stored
   * attempt handle the clock and access steps read. Null for any other import.
   */
  advanceImport(input: {
    env: Bindings;
    db: Database;
    instanceId: string;
    row: {
      id: string;
      sessionKind: string;
      stoppedAt: string | null;
      verificationStatus: string;
      runId: string | null;
      leaseId: string | null;
      trialLimitSeconds: number | null;
      expiresAt: string | null;
      bundleSha256: string;
      rootContractRef: string;
      selectedDerivationRef: string;
    };
    view: unknown;
    advance: boolean;
    appOrigin: string;
  }): Promise<unknown | null>;
  /**
   * Start the user-facing clock of a usable trial surface and answer the row
   * (and surface status) the response reports. A no-op returns the row as is.
   */
  startClock(input: {
    c: Context<AppEnv>;
    env: Bindings;
    db: Database;
    instanceId: string;
    row: unknown;
    view: unknown;
    attempt: unknown;
    advance: boolean;
    surfaceStatus: string;
  }): Promise<{ row: unknown; surfaceStatus?: string }>;
  /**
   * The public access URL of a usable trial surface, or null when access is
   * not available yet.
   */
  publicAccess(input: {
    c: Context<AppEnv>;
    env: Bindings;
    db: Database;
    instanceId: string;
    row: unknown;
    view: unknown;
    attempt: unknown;
    surfaceStatus: string;
  }): Promise<string | null>;
  /**
   * The SQL predicate counting one more active trial start, resolved before
   * the reserving statement is built. The default is false: no trial start
   * can be counted here, so nothing is ever admitted against a trial's cap.
   */
  activeRequestPredicate(nowPlaceholder: string): Promise<string>;
  /** The explanation of a refused trial admission, as the response body. */
  admissionFailure(
    db: D1Database,
    input: {
      ownerId: string;
      ipHash: string;
      policy: GuestPolicy;
      now: string;
    },
  ): Promise<Record<string, unknown>>;
  /** The retryable rate-limit answer of a refused trial start. */
  startRateLimitResponse(input: {
    c: Context<AppEnv>;
    resetAt: number;
  }): Promise<Response>;
  /** The platform's stored start-rate-limit refusal carried by this error. */
  startRateLimit(error: unknown): Promise<{ resetAt: number } | null>;
  /**
   * The additional lease-id lookup of a reserved trial attempt (its lease is
   * not a runner lease). Defaults to no additional lookup.
   */
  attemptLeaseUnion(): Promise<string>;
  /** Stop a trial attempt whose import failed. */
  stopAfterFailure(input: {
    env: Bindings;
    db: Database;
    instanceId: string;
  }): Promise<void>;
  /** The failure code a refused trial import stores on its request row. */
  failureCode(code: string, rateLimitResetAt?: number): Promise<string>;
  /**
   * Reserve and start the platform's own trial placement for this import and
   * answer the import response, or null when this is not the trial's import.
   */
  dispatchImport(input: {
    c: Context<AppEnv>;
    env: Bindings;
    request: unknown;
    importId: string;
    requestId: string;
    instanceId: string;
    ownerId: string;
    principal: { kind: "guest" | "account"; id: string } | null;
    bundleTransportDigest: string;
    report: unknown;
    requestedDerivationRef: string;
    realization: string | null;
    limitSeconds: number;
    maxLimitSeconds: number;
    bootstrap: AnonymousTrialBootstrap | null;
    launchBlocked: boolean;
    setAttempt(attempt: { runId: string; leaseId: string }): void;
    setFailureCode(code: string): void;
  }): Promise<Response | null>;
  /**
   * The columns a trial attempt adds to the import INSERT, resolved before the
   * statement is built. Defaults to the ordinary expires_at column only.
   */
  importInsert(
    expiresAt: string | null,
    limitSeconds: number | null,
  ): Promise<{ columns: string; placeholders: string; values: unknown[] }>;
  /**
   * The SQL subquery that excludes an Instance's trial attempt from the
   * caller's library listing. The default selects nothing: no trial row can
   * hide an App here.
   */
  attemptExclusion(
    db: Database,
    input: { ownerUserId: string; instanceIdExpr: SQLWrapper },
  ): Promise<SQLWrapper>;
  /** Whether this import has a stored trial attempt (and is answered from the
   *  stored state instead of retrying). Default false. */
  hasAttempt(
    db: D1Database,
    row: { sessionKind: string; runId: string | null; leaseId: string | null },
  ): Promise<boolean>;
  /** The duplicate-start resume answer for a trial import, or null. */
  resumeImport(input: {
    c: Context<AppEnv>;
    session: unknown;
    idempotencyKey: string;
    requestedDerivationRef: string;
    bundleId: string;
  }): Promise<Response | null>;
  /** The resume answer of a stale request key, when the client asked for it. */
  resumeResponse(input: {
    c: Context<AppEnv>;
    recoveryOnly: boolean;
  }): Promise<Response | null>;
  /** The discover presentation an import records (discover id + listing). */
  sessionPresentation(
    listing: { id: string; title: string; iconUrl: string | null } | null,
    sessionKind: string,
  ): Promise<{
    discoverAppId: string | undefined;
    listing: { title: string; iconUrl: string | null } | undefined;
  }>;
  /**
   * The trial placement's verification-claim SQL: the attempt join, its own
   * claimable branch (the attempt has no runner lease) and the private
   * endpoint the claim matches. Defaults to no join, a false branch and no
   * endpoint.
   */
  verificationClaim(input: {
    env: Bindings;
    joinAlias: string;
    runColumn: string;
    leaseColumn: string;
  }): Promise<{ join: string; branch: string; endpoint: string | null }>;
  /** The trial placement's verification-ack SQL condition. Default false. */
  verificationAckCondition(): Promise<string>;
}

export interface PlatformPorts {
  secrets: SecretBindingsPort;
  embeddings: ManagedEmbeddingsPort;
  appProxy: AppProxyLanesPort;
  appProxyHosts: AppProxyHostsPort;
  appProxyAssets: AppProxyPublicTryPort;
  entitlements: EntitlementsPort;
  events: SideEventsPort;
  placement: ManagedPlacementPort;
  listing: PublicListingPort;
  session: SessionPort;
  platformPlacement: PlatformPlacementPort;
  anonymousTrial: AnonymousTrialPort;
  launchSurfaces: LaunchSurfacePort;
  capsuleShares: CapsuleSharePort;
}

/** The Playground refusal a self-hosted installation would answer today. */
function appProxyPlaygroundNotFound(): Response {
  return new Response(JSON.stringify({ error: "not_found" }), {
    status: 404,
    headers: {
      "content-type": "application/json",
      "cache-control": "private, no-store",
      [APP_PROXY_HEADER]: "routed",
    },
  });
}

/** What runs without the commercial platform. */
export const CORE_PORTS: PlatformPorts = {
  secrets: {
    resolveRuntimeBindings: async (_env, _runnerId, _runId, bindings) => {
      const namesBroker = Object.values(bindings).some(
        (value) =>
          value === MANAGED_EMBEDDING_BINDING_REF ||
          value.startsWith(`${MANAGED_EMBEDDING_BINDING_REF}:`),
      );
      // No broker serves this installation: a value that names one cannot be
      // delivered, and the lease's binding delivery fails closed either way.
      if (namesBroker) throw new Error("broker_disabled");
      return bindings;
    },
  },
  embeddings: {
    network: async (_env, _route, report) => {
      const declaresRelay = report.required_bindings.some(
        (binding) =>
          binding.protocol === MANAGED_EMBEDDING_API_KEY_PROTOCOL ||
          binding.protocol === MANAGED_EMBEDDING_BASE_URL_PROTOCOL,
      );
      // A bundle that declares no managed embedding Binding asks for nothing.
      if (!declaresRelay) return { ok: true, grants: [] };
      // The relay, and the /v1/managed-secrets broker behind it, is the
      // commercial platform's. A self-hosted installation refuses here rather
      // than mint a grant for a broker route it does not serve.
      return { ok: false, code: "managed_embedding_unavailable" };
    },
  },
  appProxy: {
    lane: async () => appProxyLaneNotFound(),
  },
  appProxyHosts: {
    embedHost: async () => appProxyLaneNotFound(),
    playgroundHost: async () => appProxyPlaygroundNotFound(),
  },
  appProxyAssets: {
    asset: async () => null,
  },
  entitlements: {
    activePlan: async () => null,
    accountBlocked: async () => false,
  },
  events: {
    record: async () => {},
    recordStorageWrite: async () => {},
    recordStorageSnapshot: async () => {},
  },
  placement: {
    // No operator canary grants exist here, so a drained Runner's claim query
    // carries the predicate an empty grants table evaluates to.
    canaryGrantCoversRun: async () => sql`0=1`,
    runnerHasActiveCanaryGrant: async () => false,
    isProvisionedRunner: async () => false,
    managedCpuPoolEnabled: () => false,
    requestManagedCapacity: async () => false,
    // The hosted selection with its pool policy off and no canary grant is
    // the core operator-managed selector, called with the same input.
    // Loaded on use: the selector's module graph reaches this file.
    selectManagedRunner: async (db, input) =>
      (
        await import("../services/connected_runner_select")
      ).selectOperatorManagedRunner(db, input),
    placeOnDemand: async () => ({
      ok: false,
      error: "compatible_runner_unavailable",
      status: 409,
      detail: { reason: "on_demand_provisioning_disabled" },
    }),
    instanceRunComputeStatus: async () => null,
  },
  session: {
    authority: async () => null,
    accessRevoked: async () => false,
  },
  listing: {
    publicationForInstance: async () => null,
    publishedInstanceListing: async () => null,
    instancePublicationPredicate: async () => sql`0`,
    importablePublishedBundle: async () => null,
    portableListingForBundle: async () => null,
    portableImportTarget: async () => null,
    verificationRecorded: async () => [],
    publicInvitePredicate: async (alias) =>
      `(${alias}.id NOT GLOB 'dinv_*' AND ${alias}.id NOT GLOB 'dhin_*')`,
  },
  // The platform's own launches (the managed cloud) leave their session
  // surface with them; an installation that starts none has no surface here.
  launchSurfaces: {
    surfaceForRun: async () => null,
  },
  // A self-hosted installation has no public posts: no Share may be
  // continued, no Bundle is the output of one and no hosted-session graph or
  // activity source names one.
  capsuleShares: {
    continuationShareByShareId: async () => null,
    continuationAccess: async () => false,
    bundleFinalization: async () => ({ kind: "none" }),
    sessionGraphAccess: async () => null,
    activitySourceBundle: async () => null,
  },
  // A self-hosted installation runs only the Runner placement core itself
  // owns: it never places a Run on compute the platform operates, so every
  // question answers "not the platform's" and every operation is a no-op.
  platformPlacement: {
    releasedCase: async (_runExpr, _leaseExpr, runnerEvidence) =>
      runnerEvidence,
    ownsPlacement: async () => false,
    ownsEndpoint: async () => false,
    stopRun: async () => null,
    stopPendingInstanceRun: async () => null,
    wakeTrackingEnabled: async () => false,
    computeSandboxSelected: async () => false,
    advanceRun: async () => false,
    // Unreachable without a platform placement, but round-trips should the
    // question ever be asked: the encoding carries a retry instant only.
    startFailureCode: async (resetAt) => String(resetAt),
    startFailureResetAt: async (code) => {
      const resetAt = Number(code);
      return Number.isSafeInteger(resetAt) && resetAt > 0 ? resetAt : undefined;
    },
    startFailure: async () => undefined,
    retryAfterSeconds: async (resetAt) =>
      Math.max(1, Math.ceil((resetAt - Date.now()) / 1_000)),
    durablePlacementPredicate: async () => "0",
    attemptJoin: async () => ({
      columns: "NULL AS durable_lease_id, NULL AS durable_stopped_at",
      join: "",
    }),
    startRateLimitedCode: async () => "sandbox_start_rate_limited",
    ownsWakeResult: async () => false,
    accountPlacementPredicate: async () =>
      `(ar.placement IN ('cloud', 'external-runner'))`,
    preparedImportPredicate: async () => "0",
    verificationRoutePredicate: async () => "SELECT NULL AS id WHERE 0",
    verificationRoute: async () => null,
    isDurableSandboxJob: async () => false,
    verificationEnabled: async () => false,
    hasAttempt: async () => false,
    preparedInstance: async () => false,
    canarySelected: async () => false,
    productionSelected: async () => false,
    newManagedSelected: async () => false,
    surfaceProbe: async () => null,
    proxyRoute: async () => null,
    advanceStarts: async () => {},
    advanceStart: async () => false,
    launchRun: async () => null,
    verificationStatements: async () => [],
    retryImport: async () => null,
    reserveComputeRun: async () => ({
      ok: false,
      error: "compute_sandbox_reservation_conflict",
      status: 409,
    }),
    supportsComputeRealization: async () => false,
    interruptStatement: async () => null,
    initialSandbox: async () => false,
    wakePolicy: async () => null,
    instanceStartRequired: async () => null,
    sandboxJobGate: async () => null,
    observeSandboxSurface: async () => null,
    sandboxIngressResponse: async () => null,
  },
  // No public catalogue exists here and no anonymous visitor is admitted, so
  // no trial attempt can exist: every answer is the one an installation
  // without a public Try gives today.
  anonymousTrial: {
    inviteIsTrial: async () => false,
    // Irrelevant without a trial (the value is only read for one), kept at
    // the ordinary public invite's default so a query built from it is the
    // same query as before.
    defaultLimitSeconds: async () => 300,
    isDefaultLimit: async () => false,
    isTrialRow: async () => false,
    activeTrialRow: async () => false,
    remainingSeconds: async () => undefined,
    // Unreachable: a self-hosted import that carries a session is refused
    // before planning. The refusal matches the one that precedes it.
    importPlan: async () => ({
      ok: false,
      status: 422,
      error: "owned_runner_placement_required",
    }),
    launchEnded: async () => null,
    launchPlacementRefusal: async () => null,
    wakeFields: async () => ({}),
    // Unreachable: no trial setup environment is ever supplied here.
    groupEnvironmentUnsupportedCode: async () =>
      "portable_public_try_environment_unsupported",
    state: async () => null,
    endedResponse: async () => null,
    bootstrapResponse: async () => null,
    applicationAuthorization: async () => null,
    credentialCookieNames: async () => [],
    sleep: async () => ({
      handled: false,
      outcome: null,
      fields: { public_try: false, public_try_cleanup: null },
    }),
    readFields: async () => ({ public_try_cleanup: null }),
    stopForUninstall: async () => false,
    stop: async () => {},
    stopRun: async () => null,
    attemptJoin: async () => ({
      columns: "NULL AS sandbox_lease_id, NULL AS sandbox_stopped_at",
      join: "",
    }),
    liveAttempt: async () => false,
    importFields: async () => ({ public_trial_limit_seconds: undefined }),
    importView: async () => null,
    advanceImport: async () => null,
    startClock: async (input) => ({ row: input.row }),
    publicAccess: async () => null,
    activeRequestPredicate: async () => "0",
    admissionFailure: async () => ({
      error: "public_try_capacity_or_rate_limit",
      allocation: "none",
    }),
    startRateLimitResponse: async (input) =>
      input.c.json(
        {
          error: "sandbox_start_rate_limited",
          allocation: "none",
          retry_after_seconds: Math.max(
            1,
            Math.ceil((input.resetAt - Date.now()) / 1_000),
          ),
        },
        429,
      ),
    startRateLimit: async () => null,
    attemptLeaseUnion: async () => "",
    stopAfterFailure: async () => {},
    failureCode: async (code) => code,
    attemptExclusion: async () => sql`(SELECT 1 WHERE 0)`,
    dispatchImport: async () => null,
    // The same statement an installation with no trial writes: the trial's
    // column keeps its NULL default.
    importInsert: async () => ({
      columns: "expires_at, public_trial_limit_seconds",
      placeholders: "?16, ?17",
      values: [null, null],
    }),
    hasAttempt: async () => false,
    resumeImport: async () => null,
    resumeResponse: async () => null,
    // An installation without a catalogue records no presentation; the
    // ordinary import already carries none.
    sessionPresentation: async (listing) => ({
      discoverAppId: listing?.id,
      listing: listing
        ? { title: listing.title, iconUrl: listing.iconUrl }
        : undefined,
    }),
    // The claim branch is one arm of an OR chain: the default contributes a
    // false arm without unbalancing the statement.
    verificationClaim: async () => ({ join: "", branch: "OR 0", endpoint: null }),
    verificationAckCondition: async () => "0",
  },
};

let installed: PlatformPorts = CORE_PORTS;

/** The ports in effect. Read at call time, never captured at module load. */
export function platformPorts(): PlatformPorts {
  return installed;
}

/**
 * Install platform implementations. Called once by a hosted entry before it
 * serves a request. Ports left out keep their core default.
 */
export function installPlatformPorts(ports: Partial<PlatformPorts>): void {
  installed = { ...CORE_PORTS, ...ports };
}
