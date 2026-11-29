/**
 * External-runner (Connected Runner) dispatch — the shared run+lease creation for
 * dispatching ONE run to ONE enrolled runner device.
 *
 * Two callers use this:
 *   - POST /v1/runs (placement="external-runner"): inserts its own `runs` row
 *     (it carries extra fields + strict ordering vs the managed/hosted blocks),
 *     then calls `createExternalRunnerLease` to mint the typed lease.
 *   - POST /v1/launches (the /open native-inference → Connected Runner branch):
 *     calls `dispatchExternalRunnerRun`, which inserts a minimal external-runner
 *     `runs` row AND the lease in one step.
 *
 * The lease command is routed by recipe TYPE, never by repo presence (an image or
 * native-inference recipe runs via run_capsule even though its repo has no
 * capsule.toml). Each type is capability-gated against the runner's advertised
 * `supported_lease_kinds` so we never hand a runner a command it would reject
 * on-device. Reference-only command payloads: a source URL / store ref + flags,
 * never secrets or observed runtime facts.
 */
import { eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { Bindings } from "../bindings";
import type { Database } from "../db";
import {
  capsuleSnapshotV1Metadata,
  capsuleSourceRecipes,
  runnerLeases,
  runs,
} from "../db/schema";
import { insertRunRow, type RunAnalytics } from "./run_rows";
import { presignS3Url } from "./s3_presign";
import {
  snapshotCodecCompatible,
  snapshotHardwareCompatible,
} from "./hardware_contract";
import {
  SESSION_SURFACE_CONTRACT_VERSION,
  type AcceptedSessionSurface,
  type SessionSurfaceDescriptor,
} from "./session_surface";
import {
  composeRunnerLeaseCommand,
  runtimeCpuLeaseColumns,
} from "./runner_lease_command";
import type { PerformancePreference } from "./runtime_cpu_policy";

/** Detect a recipe's runtime from its capsule.toml TEXT (the published recipe in
 *  capsule_source_recipes). Mirrors the regexes POST /v1/runs uses so both paths
 *  agree on what is an image / native-inference capsule. */
export function recipeIsOci(toml: string | null | undefined): boolean {
  return toml ? /(^|\n)\s*runtime\s*=\s*["']oci["']/.test(toml) : false;
}
export function recipeIsNativeInference(
  toml: string | null | undefined,
): boolean {
  return toml
    ? /(^|\n)\s*runtime\s*=\s*["']native-inference["']/.test(toml)
    : false;
}

/** Load a capsule's published recipe TOML (or null). The single read both the
 *  run path and the launch path use to type the dispatch. */
export async function loadRecipeToml(
  db: Database,
  capsuleId: string,
): Promise<string | null> {
  const row = (
    await db
      .select({ toml: capsuleSourceRecipes.recipeToml })
      .from(capsuleSourceRecipes)
      .where(eq(capsuleSourceRecipes.capsuleId, capsuleId))
      .limit(1)
  )[0];
  return row?.toml ?? null;
}

/** Typed dispatch failure (the caller maps these onto HTTP status / run.failed).
 *  `code` is the stable error code; `message` is user-facing. */
export type DispatchError = { code: string; message: string };

export interface CreateExternalRunnerLeaseParams {
  /** The run this lease dispatches (runs.id must already exist for FK sanity in
   *  callers that insert the run first). */
  runId: string;
  /** Stable session scope from `runs.session_id`. Required whenever an explicit
   * SessionSurface descriptor is carried by the lease. */
  sessionId?: string;
  /** Target enrolled runner device. */
  runnerId: string;
  /** Server-confirmed owner id (never a client-supplied owner). */
  ownerId: string;
  /** The runner's advertised lease kinds (capability gate). */
  supportedLeaseKinds: string[];
  /** Resolved store ref ("publisher/slug") — the run_capsule execution ref AND
   *  the runner's per-capsule state namespace. Required for image / native. */
  scopedRef: string | null;
  /** Latest published release version, pinned into the run_ref when present. */
  latestVersion: string | null;
  /** Published recipe TOML (types the dispatch + shipped inline for community
   *  image recipes that have no installable release). */
  recipeToml: string | null;
  /** Public source repo for a source recipe (run_source_sandbox). */
  repoUrl: string | null;
  /** Capsule slug, attached to the command for runner-side logging. */
  slug: string;
  /** Timestamp string (`YYYY-MM-DD HH:MM:SS`) for created/updated. */
  now: string;
  /** Negotiated immutable presentation descriptor. Access URLs and credentials
   * are intentionally absent and minted later by the control plane. */
  sessionSurfaceDescriptor?: SessionSurfaceDescriptor;
  /** Validated client acceptance, sent alongside EVERY explicit descriptor so
   * the runner can re-check artifact requirement × client acceptance × local
   * support. The runner fail-closes an explicit session_surface lease that
   * lacks this list (restore_lease.rs), so a caller passing a descriptor must
   * pass the acceptance it negotiated from. */
  acceptedSessionSurfaces?: AcceptedSessionSurface[];
  /** ADR-016: coarse CPU preference (server-resolved; default standard). */
  performancePreference?: PerformancePreference | null;
  /** The target runner's heartbeat capabilities_json — gates whether
   * runtime_cpu_request is embedded (omitted entirely for runners without
   * runtime-cpu-entitlement-v1). */
  runnerCapabilitiesJson: string | null;
}

export type CreateLeaseResult =
  | { ok: true; leaseId: string }
  | { ok: false; error: DispatchError };

/**
 * Defense-in-depth (review #320 minor): the runner independently re-checks
 * artifact requirement × client acceptance × local support, so a mismatch
 * here is never a safety gap — but failing it at the API boundary turns a
 * silent runner-side rejection into an immediate, specific error instead of
 * a generic runner failure discovered later.
 */
function descriptorMatchesAcceptance(
  descriptor: SessionSurfaceDescriptor,
  accepted: AcceptedSessionSurface[],
): boolean {
  return accepted.some(
    (a) =>
      a.kind === descriptor.kind && a.profiles.includes(descriptor.profile),
  );
}

/**
 * Mint the single pending lease for an external-runner run, routed + capability-
 * gated by recipe type. Pure of the run-row insert so POST /v1/runs (which owns
 * its run row) and the launch path (which inserts a minimal one) share the exact
 * same lease semantics. The CALLER marks the run failed on `{ ok:false }`.
 */
export async function createExternalRunnerLease(
  db: Database,
  params: CreateExternalRunnerLeaseParams,
): Promise<CreateLeaseResult> {
  if (
    params.sessionSurfaceDescriptor &&
    (!params.sessionId || params.sessionId.trim() === "")
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_identity_required",
        message:
          "An explicit session surface requires the run's non-empty session identity.",
      },
    };
  }
  if (
    params.sessionSurfaceDescriptor &&
    (!params.acceptedSessionSurfaces ||
      params.acceptedSessionSurfaces.length === 0)
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_acceptance_required",
        message:
          "An explicit session surface requires the negotiated client acceptance list.",
      },
    };
  }
  if (
    params.sessionSurfaceDescriptor &&
    params.acceptedSessionSurfaces &&
    !descriptorMatchesAcceptance(
      params.sessionSurfaceDescriptor,
      params.acceptedSessionSurfaces,
    )
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_acceptance_mismatch",
        message:
          "The negotiated acceptance list does not include the selected session surface's kind/profile.",
      },
    };
  }
  const isImageCapsule = recipeIsOci(params.recipeToml);
  // A native-inference (Dockerless local-LLM) recipe runs a managed engine as a
  // HOST process (e.g. llama.cpp / sglang) — host execution, NOT sandboxed
  // (ato#762). Detected from the recipe TOML, exactly like the oci case.
  const isNativeInference = recipeIsNativeInference(params.recipeToml);

  if (isNativeInference) {
    // Only dispatch to a runner that advertised `native-inference` support,
    // otherwise fail explicitly rather than mint a lease the runner would
    // (correctly) refuse to host — and which an older runner would force into
    // `--sandbox`. `runtime` on the command tells the runner to host-dispatch.
    if (!params.supportedLeaseKinds.includes("native-inference")) {
      return {
        ok: false,
        error: {
          code: "runner_capability_required",
          message:
            "This runner cannot run native-inference (local-LLM) capsules. Enable native-inference on the runner (ato 0.7.x on a host that passes `ato doctor native-inference`).",
        },
      };
    }
    if (!params.scopedRef) {
      return {
        ok: false,
        error: {
          code: "capsule_ref_unresolved",
          message: "Could not resolve a store ref for this capsule.",
        },
      };
    }
    // run_ref is BOTH the execution ref and the per-capsule state namespace. Pin
    // to the published release when one exists; community recipes resolve the
    // single published TOML.
    const runRef = params.latestVersion
      ? `${params.scopedRef}@${params.latestVersion}`
      : params.scopedRef;
    const leaseId = ulid();
    const composed = composeRunnerLeaseCommand({
      baseCommand: {
        kind: "run_capsule",
        run_ref: runRef,
        owner_id: params.ownerId,
        recipe_toml: params.recipeToml ?? undefined,
        // The runner reads `runtime` to select dispatch mode: native-inference
        // → host run (`ato run <run_ref> -y`, no `--sandbox`). Absent/other →
        // existing sandboxed dispatch (ato#762).
        runtime: "native-inference",
        run_id: params.runId,
        session_id: params.sessionSurfaceDescriptor
          ? params.sessionId
          : undefined,
        capsule_slug: params.slug,
        surface_contract_version: params.sessionSurfaceDescriptor
          ? SESSION_SURFACE_CONTRACT_VERSION
          : undefined,
        session_surface: params.sessionSurfaceDescriptor ?? undefined,
        accepted_session_surfaces: params.sessionSurfaceDescriptor
          ? params.acceptedSessionSurfaces
          : undefined,
      },
      performancePreference: params.performancePreference,
      runnerCapabilitiesJson: params.runnerCapabilitiesJson,
    });
    await db.insert(runnerLeases).values({
      id: leaseId,
      runId: params.runId,
      runnerId: params.runnerId,
      status: "pending",
      commandJson: composed.commandJson,
      ...runtimeCpuLeaseColumns(composed.runtimeCpu),
      createdAt: params.now,
      updatedAt: params.now,
    });
    return { ok: true, leaseId };
  }

  if (isImageCapsule) {
    // Image recipe → run_capsule. Capability-gated: only dispatch to a runner
    // that advertised `run_capsule` (run_source_sandbox cannot run an image
    // recipe whose repo has no capsule.toml). See ato#734.
    if (!params.supportedLeaseKinds.includes("run_capsule")) {
      return {
        ok: false,
        error: {
          code: "runner_capability_required",
          message:
            "This runner cannot run image/store capsules. Update the runner to a version that supports run_capsule.",
        },
      };
    }
    if (!params.scopedRef) {
      return {
        ok: false,
        error: {
          code: "capsule_ref_unresolved",
          message: "Could not resolve a store ref for this capsule.",
        },
      };
    }
    const runRef = params.latestVersion
      ? `${params.scopedRef}@${params.latestVersion}`
      : params.scopedRef;
    const leaseId = ulid();
    const composed = composeRunnerLeaseCommand({
      baseCommand: {
        kind: "run_capsule",
        run_ref: runRef,
        owner_id: params.ownerId,
        // Community Store recipes have no installable release — ship the recipe
        // TOML inline so the runner materializes + runs it directly, while still
        // keying persistent state on run_ref (ato#734).
        recipe_toml: params.recipeToml ?? undefined,
        run_id: params.runId,
        session_id: params.sessionSurfaceDescriptor
          ? params.sessionId
          : undefined,
        capsule_slug: params.slug,
        surface_contract_version: params.sessionSurfaceDescriptor
          ? SESSION_SURFACE_CONTRACT_VERSION
          : undefined,
        session_surface: params.sessionSurfaceDescriptor ?? undefined,
        accepted_session_surfaces: params.sessionSurfaceDescriptor
          ? params.acceptedSessionSurfaces
          : undefined,
      },
      performancePreference: params.performancePreference,
      runnerCapabilitiesJson: params.runnerCapabilitiesJson,
    });
    await db.insert(runnerLeases).values({
      id: leaseId,
      runId: params.runId,
      runnerId: params.runnerId,
      status: "pending",
      commandJson: composed.commandJson,
      ...runtimeCpuLeaseColumns(composed.runtimeCpu),
      createdAt: params.now,
      updatedAt: params.now,
    });
    return { ok: true, leaseId };
  }

  if (params.repoUrl) {
    // Source recipe with a repo → run_source_sandbox.
    const leaseId = ulid();
    const composed = composeRunnerLeaseCommand({
      baseCommand: {
        kind: "run_source_sandbox",
        source_url: params.repoUrl,
        capsule_slug: params.slug,
        session_id: params.sessionSurfaceDescriptor
          ? params.sessionId
          : undefined,
        surface_contract_version: params.sessionSurfaceDescriptor
          ? SESSION_SURFACE_CONTRACT_VERSION
          : undefined,
        session_surface: params.sessionSurfaceDescriptor ?? undefined,
        accepted_session_surfaces: params.sessionSurfaceDescriptor
          ? params.acceptedSessionSurfaces
          : undefined,
      },
      performancePreference: params.performancePreference,
      runnerCapabilitiesJson: params.runnerCapabilitiesJson,
    });
    await db.insert(runnerLeases).values({
      id: leaseId,
      runId: params.runId,
      runnerId: params.runnerId,
      status: "pending",
      commandJson: composed.commandJson,
      ...runtimeCpuLeaseColumns(composed.runtimeCpu),
      createdAt: params.now,
      updatedAt: params.now,
    });
    return { ok: true, leaseId };
  }

  return {
    ok: false,
    error: {
      code: "source_repository_required",
      message:
        "external-runner runs a source repository or an image capsule; this capsule is neither.",
    },
  };
}

/** Lease kind for restoring a sealed Ready-State snapshot on a Connected/Managed
 *  runner (Track D/E). Runners must advertise it in supported_lease_kinds. */
export const RESTORE_SNAPSHOT_LEASE_KIND = "restore_snapshot";

/** v1.2 PR 3e-2: lease kind for restoring a SUPERVISOR (binding-required) snapshot.
 *  A separate kind — not an additive field — so dispatch capability-gates on
 *  supported_lease_kinds and an older runner is NEVER handed a binding artifact.
 *  Command payload is identical to restore_snapshot; the runner reads binding names
 *  from the sealed manifest (its own integrity-verified copy), never from a lease. */
export const RESTORE_SNAPSHOT_WITH_BINDINGS_LEASE_KIND =
  "restore_snapshot_with_bindings";

/** ato#1006 (C4): lease kind for the Public Preview lane — restore a public
 *  Snapshot-Ready artifact on the shared free-preview pool for an anonymous,
 *  time-limited run. A SEPARATE kind (capability-gated, advertised only under
 *  `ATO_RUNNER_PREVIEW=1`, C5) so a non-preview runner is never handed one. The
 *  command payload is the restore_snapshot payload PLUS `max_duration_secs` /
 *  `idle_timeout_secs`; those two fields are additive (`#[serde(default)]` on the
 *  runner) so a non-preview restore lease stays byte-identical. */
export const RESTORE_SNAPSHOT_PREVIEW_LEASE_KIND = "restore_snapshot_preview";

/** Default hard wall-clock cap on a preview run (seconds). The runner arms this
 *  as a max-duration deadline; on expiry it tears the overlay down (C6). */
export const PREVIEW_MAX_DURATION_SECS_DEFAULT = 600;
/** Default idle timeout (seconds) carried on a preview lease. In v0 the runner
 *  may treat it as a no-op stub when it has no controllable-activity signal, but
 *  the field is always present so the wire contract is stable (C6). */
export const PREVIEW_IDLE_TIMEOUT_SECS_DEFAULT = 45;

/** Lifetime of the presigned artifact GET minted into a restore lease for an
 *  `r2://` artifact location (ato#1002 contract item 11: short-lived, 900s). */
export const ARTIFACT_FETCH_URL_TTL_SECONDS = 900;

/** Snapshot artifact-transport presign credentials (ato#1002). Built from the
 *  worker's `ARTIFACT_S3_*` secrets (or, absent those, the existing account-
 *  level `R2_*` secrets already used for release-artifact presigning — see
 *  `artifactFetchConfigFromEnv`) — `null` means "not configured", in which
 *  case an `r2://` snapshot FAILS lease creation (fail-closed) instead of
 *  minting a lease the runner cannot serve. */
export type ArtifactFetchConfig = {
  /** S3-compatible endpoint origin, e.g. "https://<account>.r2.cloudflarestorage.com". */
  endpoint: string;
  accessKeyId: string;
  secretAccessKey: string;
  /** SigV4 credential-scope region. R2 uses "auto" (the default). */
  region: string;
};

/**
 * Read the snapshot artifact-transport presign config from worker env.
 *
 * Prefers the dedicated `ARTIFACT_S3_*` secrets (set explicitly for this
 * purpose). Absent those, falls back to the account-level `R2_ACCOUNT_ID` /
 * `R2_ACCESS_KEY_ID` / `R2_SECRET_ACCESS_KEY` already configured for
 * release-artifact presigning (`r2_presign.ts` / `release_resolution.ts`) — a
 * single R2 API token scoped to the account can presign GETs against ANY
 * bucket in that account (the bucket itself comes from the `r2://<bucket>/…`
 * location parsed at lease-mint time, not from this config), so there is no
 * need to mint/store a second, duplicate credential purely for this path.
 *
 * Returns `null` unless a complete credential set resolves AND the endpoint
 * parses as an http(s) URL — a malformed endpoint is treated as unconfigured
 * (fail-closed at lease creation) rather than signing garbage.
 * `ARTIFACT_S3_REGION` is optional and defaults to "auto" (R2).
 */
export function artifactFetchConfigFromEnv(env: {
  ARTIFACT_S3_ENDPOINT?: string;
  ARTIFACT_S3_ACCESS_KEY_ID?: string;
  ARTIFACT_S3_SECRET_ACCESS_KEY?: string;
  ARTIFACT_S3_REGION?: string;
  R2_ACCOUNT_ID?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
}): ArtifactFetchConfig | null {
  // Whole-set resolution (never mix fields from the two sources — a lone
  // ARTIFACT_S3_ENDPOINT pointing at a non-R2 S3 endpoint must not silently
  // pick up an R2-scoped key pair that would be invalid there).
  const dedicated =
    env.ARTIFACT_S3_ENDPOINT?.trim() &&
    env.ARTIFACT_S3_ACCESS_KEY_ID?.trim() &&
    env.ARTIFACT_S3_SECRET_ACCESS_KEY?.trim()
      ? {
          endpoint: env.ARTIFACT_S3_ENDPOINT.trim(),
          accessKeyId: env.ARTIFACT_S3_ACCESS_KEY_ID.trim(),
          secretAccessKey: env.ARTIFACT_S3_SECRET_ACCESS_KEY.trim(),
        }
      : null;
  const accountId = env.R2_ACCOUNT_ID?.trim();
  const viaR2Account =
    !dedicated &&
    accountId &&
    env.R2_ACCESS_KEY_ID?.trim() &&
    env.R2_SECRET_ACCESS_KEY?.trim()
      ? {
          endpoint: `https://${accountId}.r2.cloudflarestorage.com`,
          accessKeyId: env.R2_ACCESS_KEY_ID.trim(),
          secretAccessKey: env.R2_SECRET_ACCESS_KEY.trim(),
        }
      : null;
  const resolved = dedicated ?? viaR2Account;
  if (!resolved) return null;
  try {
    const url = new URL(resolved.endpoint);
    if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  } catch {
    return null;
  }
  return {
    ...resolved,
    region: env.ARTIFACT_S3_REGION?.trim() || "auto",
  };
}

export type ArtifactFetchVerifyResult = {
  verdict: "ok" | "invalid_credentials" | "unreachable" | "unknown";
  bucket: string;
  endpoint: string;
  /** HTTP status R2 returned, or null when the request itself failed
   *  (network/DNS error — reported as "unreachable", never thrown). */
  r2HttpStatus: number | null;
  r2ErrorCode: string | null;
};

type FetchLike = (url: string, init?: RequestInit) => Promise<Response>;

/**
 * Prove `config` actually authenticates against R2 WITHOUT touching any
 * application data: presign a GET for a key that is expected not to exist,
 * then interpret R2's response.
 *
 *   - 404/400 (NoSuchKey/NoSuchBucket) ⇒ the request WAS authenticated —
 *     credentials are valid ("ok").
 *   - 403 (SignatureDoesNotMatch/InvalidAccessKeyId/AccessDenied) ⇒
 *     credentials are wrong ("invalid_credentials").
 *   - a network/DNS failure ⇒ "unreachable" (never throws).
 *   - anything else ⇒ "unknown", reported verbatim for operator triage.
 */
export async function verifyArtifactFetchCredentials(
  config: ArtifactFetchConfig,
  bucket: string,
  opts: { fetchImpl?: FetchLike } = {},
): Promise<ArtifactFetchVerifyResult> {
  const doFetch: FetchLike = opts.fetchImpl ?? ((u, i) => fetch(u, i));
  const probeKey = `__ato_admin_artifact_fetch_verify_probe__/${crypto.randomUUID()}`;
  const url = await presignS3Url({
    method: "GET",
    endpoint: config.endpoint,
    bucket,
    key: probeKey,
    region: config.region,
    expiresInSeconds: 60,
    accessKeyId: config.accessKeyId,
    secretAccessKey: config.secretAccessKey,
    now: new Date(),
  });
  let res: Response;
  try {
    res = await doFetch(url);
  } catch {
    return {
      verdict: "unreachable",
      bucket,
      endpoint: config.endpoint,
      r2HttpStatus: null,
      r2ErrorCode: null,
    };
  }
  const bodyText = await res.text();
  const r2Code = /<Code>([^<]+)<\/Code>/.exec(bodyText)?.[1] ?? null;
  const verdict: ArtifactFetchVerifyResult["verdict"] =
    res.status === 404 || r2Code === "NoSuchKey" || r2Code === "NoSuchBucket"
      ? "ok"
      : res.status === 403 ||
          r2Code === "SignatureDoesNotMatch" ||
          r2Code === "InvalidAccessKeyId" ||
          r2Code === "AccessDenied"
        ? "invalid_credentials"
        : "unknown";
  return {
    verdict,
    bucket,
    endpoint: config.endpoint,
    r2HttpStatus: res.status,
    r2ErrorCode: r2Code,
  };
}

/** Remote artifact location scheme (ato#1002 contract item 9):
 *  `r2://<bucket>/<job_id>/<artifact_manifest_hash>`. */
const R2_ARTIFACT_LOCATION_PREFIX = "r2://";

/**
 * Strictly parse an `r2://<bucket>/<job_id>/<artifact_manifest_hash>` artifact
 * location. Exactly three non-empty `/`-separated segments after the scheme
 * (the hash segment carries a `:` but never a `/`); anything else is `null`.
 * The presigned GET targets the transport object
 * `<job_id>/<artifact_manifest_hash>/artifact.tar.gz` — the object key carries
 * the immutable artifact identity, and lease signing verifies the parsed hash
 * against the snapshot row before minting (contract item 10, ato#1002 D2).
 */
export function parseR2ArtifactLocation(
  location: string,
): { bucket: string; jobId: string; artifactManifestHash: string } | null {
  if (!location.startsWith(R2_ARTIFACT_LOCATION_PREFIX)) return null;
  const segments = location
    .slice(R2_ARTIFACT_LOCATION_PREFIX.length)
    .split("/");
  if (segments.length !== 3 || segments.some((s) => s === "")) return null;
  return {
    bucket: segments[0],
    jobId: segments[1],
    artifactManifestHash: segments[2],
  };
}

export interface CreateRestoreSnapshotLeaseParams {
  /** The run this lease dispatches (the caller owns + has inserted the run row). */
  runId: string;
  /** Stable session scope from `runs.session_id`. Required whenever an explicit
   * SessionSurface descriptor is carried by the lease. */
  sessionId?: string;
  /** Target enrolled runner device. */
  runnerId: string;
  /** Server-confirmed owner id (never a client-supplied owner). */
  ownerId: string;
  /** The runner's advertised lease kinds (capability gate). */
  supportedLeaseKinds: string[];
  /** The ELIGIBLE registry row being dispatched (from getLatestEligibleSnapshot —
   *  already no-binding + public-run-eligible by the read-layer firewall). */
  snapshot: {
    id: string;
    capsuleId: string;
    targetLabel: string;
    profile: string;
    artifactLocation: string;
    artifactManifestHash: string;
    capsuleManifestHash: string;
    executionId: string | null;
    runnerClassId: string;
    snapshotBackend: string;
    healthcheckUrlPath: string | null;
    /** v1.2 PR 3e-2: true ⇒ the artifact requires binding delivery at launch —
     *  the lease is minted with the with-bindings kind and only a runner
     *  advertising THAT kind qualifies. Derive from the registry row
     *  (`no_binding_required === false`); never from client input. */
    requiresBindings?: boolean;
    /** Hardware Binding Layer: named `hwc.*` contract (NULL = host_bound_snapshot,
     *  legacy passthrough). Selection (selectRunnerForLeaseKind/selectPreviewRunner)
     *  already filtered on this — this is a defense-in-depth re-check against the
     *  SPECIFIC runner actually being dispatched to (a caller could pass an
     *  explicit runnerId that bypassed selection entirely). */
    hardwareContractId?: string | null;
    /** Hardware Binding Layer: named `asc.*` codec (REQUIRED on every new/rebuilt
     *  snapshot post-flag-day; NULL only for a pre-migration row). No passthrough
     *  — see snapshotCodecCompatible. */
    snapshotCodecId?: string | null;
  };
  /** Hardware Binding Layer: the target runner's own advertised contracts/codecs,
   *  for the defense-in-depth re-check above. Omitting this does NOT skip
   *  codec verification when the snapshot names one — see the fail-closed
   *  guard in the function body (review: "strongly recommended" fix). It is
   *  still optional in the type (rather than required) so call sites dispatching
   *  a host_bound_snapshot with no codec at all — e.g. the direct unit tests in
   *  restore-lease-artifact-fetch.test.ts — don't need to thread a meaningless
   *  empty advertisement through. */
  runnerAdvertisement?: {
    hardwareContractsAdvertisedJson: string | null;
    snapshotCodecsAdvertisedJson: string | null;
  };
  /** Hardware Binding Layer (review Blocker 2 — RFC-required audit telemetry):
   *  which compatibility mode the CALLER's runner selection already resolved
   *  via (from SelectRunnerResult, or computed directly by an explicit-runnerId
   *  caller). Diagnostic only — NEVER persisted into commandJson (that would
   *  break the byte-identical-lease invariant for host_bound_snapshot/no-codec
   *  leases); only logged, so an operator can audit after the fact why a
   *  restore went to a legacy runner instead of a contract-aware one. */
  hardwareCompatMode?: "contract_match" | "legacy_passthrough";
  codecCompatMode?: "codec_match";
  /** Timestamp string (`YYYY-MM-DD HH:MM:SS`) for created/updated. */
  now: string;
  /** ato#1002: presign credentials for `r2://` artifact locations — pass
   *  `artifactFetchConfigFromEnv(c.env)`. Irrelevant (may be null/absent) for
   *  same-host `cas://` locations, whose leases stay byte-identical. For an
   *  `r2://` location: present ⇒ the command gains a short-lived
   *  `artifact_fetch_url`; absent ⇒ lease creation FAILS (typed error) — never
   *  a lease the runner cannot serve. */
  artifactFetch?: ArtifactFetchConfig | null;
  /** ato#1006 (C4): PRESENT ⇒ mint the PREVIEW lease kind
   *  (`restore_snapshot_preview`) and add the two time-limit fields to the
   *  command; ABSENT ⇒ a normal restore lease (byte-identical to before). The
   *  preview kind is capability-gated separately, and the caller must only pass
   *  this for a snapshot that satisfies the full C2 free-preview-eligible set. */
  preview?: { maxDurationSecs?: number; idleTimeoutSecs?: number };
  /** Negotiated immutable presentation descriptor. No access grant, endpoint,
   * assertion, or token is persisted in the lease command. */
  sessionSurfaceDescriptor?: SessionSurfaceDescriptor;
  acceptedSessionSurfaces?: AcceptedSessionSurface[];
  /** Additive public-readiness activation contract. Omitted for legacy lanes. */
  surfaceActivationVersion?: "2";
  /** ADR-016: coarse CPU preference (server-resolved; default standard). */
  performancePreference?: PerformancePreference | null;
  /** The target runner's heartbeat capabilities_json — gates whether
   * runtime_cpu_request is embedded (omitted entirely for runners without
   * runtime-cpu-entitlement-v1). */
  runnerCapabilitiesJson: string | null;
}

/**
 * Mint the single pending `restore_snapshot` lease for a snapshot-restore run.
 * Same contract as `createExternalRunnerLease` (capability-gated, reference-only
 * command, the CALLER marks the run failed on `{ ok: false }`), but routed by the
 * snapshot registry row instead of a recipe: a restore is not recipe-derived.
 *
 * The command is REFERENCE-ONLY and carries no secrets: `artifact_location` is a
 * HINT, and the identity fields exist so the runner can VERIFY the fetched artifact
 * (`manifest.id() == artifact_manifest_hash`, runner class, execution id, backend)
 * before restoring — a lease with any identity field missing is refused here rather
 * than minted un-verifiable.
 */
export async function createRestoreSnapshotLease(
  db: Database,
  params: CreateRestoreSnapshotLeaseParams,
): Promise<CreateLeaseResult> {
  if (
    params.sessionSurfaceDescriptor &&
    (!params.sessionId || params.sessionId.trim() === "")
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_identity_required",
        message:
          "An explicit session surface requires the run's non-empty session identity.",
      },
    };
  }
  if (
    params.sessionSurfaceDescriptor &&
    (!params.acceptedSessionSurfaces ||
      params.acceptedSessionSurfaces.length === 0)
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_acceptance_required",
        message:
          "An explicit session surface requires the negotiated client acceptance list.",
      },
    };
  }
  if (
    params.sessionSurfaceDescriptor &&
    params.acceptedSessionSurfaces &&
    !descriptorMatchesAcceptance(
      params.sessionSurfaceDescriptor,
      params.acceptedSessionSurfaces,
    )
  ) {
    return {
      ok: false,
      error: {
        code: "session_surface_acceptance_mismatch",
        message:
          "The negotiated acceptance list does not include the selected session surface's kind/profile.",
      },
    };
  }
  // ato#1006 (C4): the PREVIEW lane mints a distinct capability-gated kind. A
  // preview snapshot is always no-binding (C2), so the preview kind takes
  // precedence over the binding derivation below. v1.2 PR 3e-2: a binding-required
  // snapshot dispatches under the with-bindings kind — capability-gated separately
  // so an older (or not-opted-in) runner never receives it. The payload is
  // identical either way; the kind IS the gate.
  const leaseKind = params.preview
    ? RESTORE_SNAPSHOT_PREVIEW_LEASE_KIND
    : params.snapshot.requiresBindings
      ? RESTORE_SNAPSHOT_WITH_BINDINGS_LEASE_KIND
      : RESTORE_SNAPSHOT_LEASE_KIND;
  if (!params.supportedLeaseKinds.includes(leaseKind)) {
    return {
      ok: false,
      error: {
        code: "runner_capability_required",
        message: params.preview
          ? "This runner cannot host free-preview snapshots. It must run a version that supports restore_snapshot_preview and be opted in (ATO_RUNNER_PREVIEW=1)."
          : params.snapshot.requiresBindings
            ? "This runner cannot restore binding-required snapshots. It must run a version that supports restore_snapshot_with_bindings and be opted in (ATO_RUNNER_SUPERVISOR=1)."
            : "This runner cannot restore Ready-State snapshots. Update the runner to a version that supports restore_snapshot.",
      },
    };
  }
  // Hardware Binding Layer: defense-in-depth re-check against the SPECIFIC
  // runner being dispatched to — selectRunnerForLeaseKind/selectPreviewRunner
  // already filtered candidates on this, but a caller passing an explicit
  // runnerId (owner-checked, but not itself compatibility-checked) could bypass
  // that filter entirely. Codec judged first (no passthrough, more fundamental
  // — see hardware_contract.ts), hardware second (legacy passthrough allowed).
  //
  // Review "strongly recommended" fix: making runnerAdvertisement optional must
  // NOT let a codec-bearing snapshot silently skip verification just because a
  // future caller forgets to thread it through. A snapshot with NO codec at all
  // (host_bound_snapshot / pre-migration row) still skips this fail-closed
  // check — there is nothing to verify a runner's decode capability against.
  if (params.snapshot.snapshotCodecId && !params.runnerAdvertisement) {
    return {
      ok: false,
      error: {
        code: "codec_not_supported",
        message:
          "This snapshot declares a codec but no runner advertisement was provided to verify support — refusing to dispatch un-verified.",
      },
    };
  }
  if (params.runnerAdvertisement) {
    const codecCompat = snapshotCodecCompatible(
      { snapshotCodecId: params.snapshot.snapshotCodecId ?? null },
      params.runnerAdvertisement,
    );
    if (!codecCompat.compatible) {
      return {
        ok: false,
        error: {
          code: "codec_not_supported",
          message:
            "This runner has not advertised support for this snapshot's codec.",
        },
      };
    }
    const hardwareCompat = snapshotHardwareCompatible(
      { hardwareContractId: params.snapshot.hardwareContractId ?? null },
      params.runnerAdvertisement,
    );
    if (!hardwareCompat.compatible) {
      return {
        ok: false,
        error: {
          code: "contract_not_supported",
          message:
            "This runner has not advertised support for this snapshot's hardware contract.",
        },
      };
    }
  }
  const snap = params.snapshot;
  const v1Metadata = await loadSnapshotV1Metadata(db, snap.id);
  const identity = [
    snap.executionId,
    snap.artifactManifestHash,
    snap.capsuleManifestHash,
    snap.runnerClassId,
    snap.snapshotBackend,
    snap.artifactLocation,
  ];
  if (identity.some((v) => typeof v !== "string" || v.trim() === "")) {
    return {
      ok: false,
      error: {
        code: "snapshot_not_restorable",
        message:
          "This snapshot is missing identity/location fields required for runner-side verification.",
      },
    };
  }
  // ato#1002 contract item 11: a remote (`r2://`) artifact needs a short-lived
  // presigned GET minted into the command, or the runner cannot fetch the
  // bytes. cas:// (same-host) leases are untouched — byte-identical command.
  let artifactFetchUrl: string | undefined;
  if (snap.artifactLocation.startsWith(R2_ARTIFACT_LOCATION_PREFIX)) {
    const parsed = parseR2ArtifactLocation(snap.artifactLocation);
    if (!parsed) {
      return {
        ok: false,
        error: {
          code: "snapshot_not_restorable",
          message:
            "This snapshot's r2:// artifact location is malformed (expected r2://<bucket>/<job_id>/<artifact_manifest_hash>).",
        },
      };
    }
    // ato#1002 D2: the location's hash segment IS the artifact identity the
    // object key is addressed by — a row whose artifact_manifest_hash disagrees
    // with its own artifact_location is corrupt, and signing a GET for it would
    // hand the runner bytes that can never verify. Fail-closed, same family as
    // the missing-credentials refusal: typed error, no lease row.
    const expectedArtifactRoot =
      v1Metadata?.artifactEnvelopeId ?? snap.artifactManifestHash;
    if (parsed.artifactManifestHash !== expectedArtifactRoot) {
      return {
        ok: false,
        error: {
          code: "artifact_fetch_identity_mismatch",
          message:
            "This snapshot's r2:// artifact location does not match its authenticated artifact root — refusing to sign a fetch URL for an artifact the runner could never verify.",
        },
      };
    }
    if (!params.artifactFetch) {
      // Fail-closed: without presign credentials the runner could never fetch
      // the artifact, so refuse the lease instead of minting a dead one.
      return {
        ok: false,
        error: {
          code: "artifact_fetch_not_configured",
          message:
            "This snapshot's artifact is in remote storage (r2://) but the server's artifact-transport credentials (ARTIFACT_S3_*) are not configured.",
        },
      };
    }
    artifactFetchUrl = await presignS3Url({
      method: "GET",
      endpoint: params.artifactFetch.endpoint,
      bucket: parsed.bucket,
      // The transport object key carries the immutable artifact identity
      // (contract item 10, ato#1002 D2) — verified against the row above.
      key: `${parsed.jobId}/${parsed.artifactManifestHash}/artifact.tar.gz`,
      region: params.artifactFetch.region,
      expiresInSeconds: ARTIFACT_FETCH_URL_TTL_SECONDS,
      accessKeyId: params.artifactFetch.accessKeyId,
      secretAccessKey: params.artifactFetch.secretAccessKey,
      now: new Date(),
    });
  }
  const leaseId = ulid();
  const composed = composeRunnerLeaseCommand({
    baseCommand: {
      kind: leaseKind,
      run_id: params.runId,
      session_id: params.sessionSurfaceDescriptor
        ? params.sessionId
        : undefined,
      owner_id: params.ownerId,
      snapshot_id: snap.id,
      capsule_id: snap.capsuleId,
      target_label: snap.targetLabel,
      profile: snap.profile,
      artifact_location: snap.artifactLocation,
      // Only for r2:// locations (undefined ⇒ omitted by JSON.stringify, so
      // cas:// leases stay byte-identical). Short-lived (900s), GET-only, and
      // scoped to this one job's public snapshot artifact — never a credential.
      artifact_fetch_url: artifactFetchUrl,
      artifact_manifest_hash: snap.artifactManifestHash,
      capsule_manifest_hash: snap.capsuleManifestHash,
      execution_id: snap.executionId,
      execution_identity_schema:
        v1Metadata?.executionIdentitySchema ?? undefined,
      snapshot_manifest_schema: v1Metadata?.snapshotManifestSchema ?? undefined,
      snapshot_manifest_id: v1Metadata?.snapshotManifestId ?? undefined,
      artifact_envelope_schema: v1Metadata?.artifactEnvelopeSchema ?? undefined,
      artifact_envelope_id: v1Metadata?.artifactEnvelopeId ?? undefined,
      runner_class_id: snap.runnerClassId,
      snapshot_backend: snap.snapshotBackend,
      healthcheck_url_path: snap.healthcheckUrlPath ?? undefined,
      // Hardware Binding Layer: undefined ⇒ dropped by JSON.stringify, so a
      // legacy/host_bound_snapshot lease (no named contract) stays byte-identical.
      hardware_contract_id: snap.hardwareContractId ?? undefined,
      snapshot_codec_id: snap.snapshotCodecId ?? undefined,
      // ato#1006 (C4): the preview lane ALWAYS carries a wall-clock cap + idle
      // timeout; both are `undefined` (⇒ dropped by JSON.stringify, so a
      // non-preview restore lease is byte-identical) otherwise.
      max_duration_secs: params.preview
        ? (params.preview.maxDurationSecs ?? PREVIEW_MAX_DURATION_SECS_DEFAULT)
        : undefined,
      idle_timeout_secs: params.preview
        ? (params.preview.idleTimeoutSecs ?? PREVIEW_IDLE_TIMEOUT_SECS_DEFAULT)
        : undefined,
      // ADR-3 live continuation starts at generation zero. Omitted for every
      // non-preview restore so their pinned command payload remains unchanged.
      session_horizon_generation: params.preview ? 0 : undefined,
      surface_contract_version: params.sessionSurfaceDescriptor
        ? SESSION_SURFACE_CONTRACT_VERSION
        : undefined,
      surface_activation_version: params.surfaceActivationVersion,
      session_surface: params.sessionSurfaceDescriptor ?? undefined,
      accepted_session_surfaces: params.sessionSurfaceDescriptor
        ? params.acceptedSessionSurfaces
        : undefined,
    },
    performancePreference: params.performancePreference,
    runnerCapabilitiesJson: params.runnerCapabilitiesJson,
  });
  await db.insert(runnerLeases).values({
    id: leaseId,
    runId: params.runId,
    runnerId: params.runnerId,
    status: "pending",
    commandJson: composed.commandJson,
    ...runtimeCpuLeaseColumns(composed.runtimeCpu),
    createdAt: params.now,
    updatedAt: params.now,
  });
  // Hardware Binding Layer (review Blocker 2 — RFC-required audit telemetry):
  // log which compatibility mode this lease resolved via. Never persisted into
  // commandJson (see the field doc above) — this is the only durable record of
  // "why did this restore go to a legacy runner instead of a contract-aware
  // one", for after-the-fact audit when a named contract exists but a runner
  // hasn't upgraded yet.
  if (params.hardwareCompatMode || params.codecCompatMode) {
    console.info(
      `restore lease ${leaseId} (run ${params.runId}, runner ${params.runnerId}): ` +
        `hardware_compat=${params.hardwareCompatMode ?? "n/a"} codec_compat=${params.codecCompatMode ?? "n/a"}`,
    );
  }
  return { ok: true, leaseId };
}

async function loadSnapshotV1Metadata(db: Database, snapshotId: string) {
  try {
    return (
      (
        await db
          .select()
          .from(capsuleSnapshotV1Metadata)
          .where(eq(capsuleSnapshotV1Metadata.snapshotId, snapshotId))
          .limit(1)
      )[0] ?? null
    );
  } catch (error) {
    // Legacy test/installation databases may predate the additive v1 table.
    // They remain legacy only: a v1 R2 location uses an Envelope root and is
    // rejected by the identity comparison above when metadata is unavailable.
    if (String(error).includes("no such table")) return null;
    throw error;
  }
}

export interface DispatchExternalRunnerRunParams extends Omit<
  CreateExternalRunnerLeaseParams,
  "runId" | "sessionId"
> {
  /** Owner of the run (runs.userId). Same as the lease ownerId. */
  userId: string;
  /** FK → capsules.id for the run row. */
  capsuleId: string;
  /** P3b (approach B): the launch opted into "run with Ato AI". Recorded on the
   *  run (sourceJson.ai_keyless) so the runner's AI SecretResolver can authorize
   *  its per-run key fetch at POST /v1/ai-gateway/grant. No secret ever rides the
   *  lease command. */
  aiKeyless?: boolean;
  /** BYOK (billing v2 S3): the launch opted into "run with MY key". Recorded on
   *  the run (sourceJson.ai_byok); the grant endpoint then returns the OWNER's
   *  stored provider key instead of a metered gateway token. Mutually exclusive
   *  with aiKeyless (byok wins at the call site). */
  aiByok?: boolean;
  /** Worker bindings, for the run-row chokepoint's funnel write. */
  env: Bindings;
  /** The request this dispatch serves. REQUIRED, not optional: a lane that can
   *  omit it is a lane that can silently stop being measured, which is exactly
   *  how this dispatcher shipped uninstrumented. */
  analytics: RunAnalytics;
}

export type DispatchResult =
  | { ok: true; runId: string; leaseId: string }
  | { ok: false; error: DispatchError };

/**
 * Insert a minimal external-runner `runs` row AND its typed lease in one step,
 * for callers that do not own a run row (the launch / open flow). The run is
 * born `queued` (a runner has not yet claimed it); on a lease failure the run is
 * marked `failed` with the typed error so it never lingers as an unclaimable
 * queued run. POST /v1/runs does NOT use this — it inserts its own run row and
 * calls createExternalRunnerLease directly.
 */
export async function dispatchExternalRunnerRun(
  db: Database,
  params: DispatchExternalRunnerRunParams,
): Promise<DispatchResult> {
  const runId = ulid();
  const sessionId = `run:${runId}`;
  await insertRunRow(db, params.env, params.analytics, {
    id: runId,
    capsuleId: params.capsuleId,
    previewId: null,
    userId: params.userId,
    placement: "external-runner",
    status: "queued",
    sessionId,
    appInstanceId: null,
    executionId: null,
    reproducibilityClass: null,
    urlsJson: "[]",
    launchPlanJson: null,
    sourceJson: params.aiByok
      ? JSON.stringify({ ai_byok: true })
      : params.aiKeyless
        ? JSON.stringify({ ai_keyless: true })
        : null,
    errorJson: null,
    createdAt: params.now,
    updatedAt: params.now,
  });

  const lease = await createExternalRunnerLease(db, {
    ...params,
    runId,
    sessionId,
  });
  if (!lease.ok) {
    await db
      .update(runs)
      .set({
        status: "failed",
        errorJson: JSON.stringify(lease.error),
        updatedAt: params.now,
      })
      .where(eq(runs.id, runId));
    return { ok: false, error: lease.error };
  }
  return { ok: true, runId, leaseId: lease.leaseId };
}
