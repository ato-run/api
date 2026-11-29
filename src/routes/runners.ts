import { runnerProvisionScope } from "../services/runner_enrollment_scope";
import {
  readExplicitAssignmentProof,
  explicitAssignmentProofMatches,
} from "../services/explicit_runner_assignment";
import {
  isManagedCpuPool,
  MANAGED_CPU_BASELINE_POOL,
  MANAGED_CPU_OVERFLOW_POOL,
} from "../services/runner_pools";
import { runnerTokenAudienceMatches } from "../services/runner_tokens";
import { isSourceOnlyRunner } from "../services/formation/worker_claim_control";
/**
 * Connected Runner registry — control plane v0.
 *
 * Lets a user enroll execution devices ("runners") under their account and
 * lets those runners report liveness. This is the device list that
 * `PlacementKind "external-runner"` placements will target; run leasing is a
 * later slice and is intentionally NOT implemented here.
 *
 * Enrollment flow (reuses the existing device-code-style login, routes/auth_bridge.ts):
 *   1. `ato runner login` completes the device-code flow → session token.
 *   2. POST /v1/runners (session auth) registers the device and returns a
 *      long-lived runner token — shown exactly once, stored only as a hash.
 *   3. The runner then authenticates heartbeats with `Authorization:
 *      Bearer ato_rnr_…` (NOT a session token).
 *
 * Honesty invariants:
 *   - `online` is derived from last_seen_at at read time, never stored.
 *   - public_base_url must be absolute and non-loopback: a 127.0.0.1 URL is
 *     meaningless on another device, and a later ready_url derived from it
 *     would be a lie. Rejected at the API boundary from day one.
 *
 * @see docs in src/db/schema.ts (runner_devices)
 */

import { Hono } from "hono";
import { createMiddleware } from "hono/factory";
import { HTTPException } from "hono/http-exception";
import { supportsSharedIsolation } from "../services/runner_isolation";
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
  or,
  sql,
} from "drizzle-orm";
import { ulid } from "ulid";

import type { AppEnv } from "../bindings";
import { platformPorts } from "../core/platform_ports";
import { platformFlagOn } from "../services/platform_flags";
import {
  hostResourcesSchema,
  recordHostResources,
} from "../services/runner_host_resources";
import { connectionModeMatchesManagement } from "../services/open_compute_protocol";
import { createDb } from "../db";
import { classifyD1ReadFailure } from "../db/errors";
import {
  runnerDevices,
  runnerEnrollments,
  runnerLeases,
  runs,
  type RunnerDevice,
} from "../db/schema";
import { optionalAuth, requireAuth } from "../middleware/auth";
import {
  isSameOriginRequest,
  requireSameOriginForAppMutations,
  trustedAppOrigins,
} from "../middleware/same_origin";
import {
  negotiateComputeProtocol,
  openComputeProtocol,
  protocolVersionsSchema,
} from "../services/open_compute_protocol";
import { setPrivateNoStore } from "../http_cache";
import {
  RUNNER_TOKEN_PREFIX,
  bearerToken,
  generateRunnerToken,
  sha256Hex,
} from "../services/runner_tokens";
import {
  claimEnrollment,
  isProvisioningEnabled,
  mintAttachedRunnerEnrollment,
} from "../services/runner_enrollment";
import { deriveRunnerControlVerificationKey } from "../services/run_control_keys";
import { runnerHttpAssertionKey } from "../services/run_control_session";
import { hasPublicRunnerIngress } from "../services/runner_ingress_scope";
import { parseHardwareContractsAdvertised } from "../services/hardware_contract";
import {
  parseRunnerSurfaceAdvertisement,
  supportedSessionSurfacesSchema,
} from "../services/session_surface";
import { reconcileAlwaysOnInstances } from "../services/always_on";
import { runAnalytics } from "../services/run_rows";
import {
  RUNNER_DEVICE_KEY_HEADERS,
  buildRunnerRegisterSigningString,
  buildRunnerRotateSigningString,
  consumeRunnerKeyChallenge,
  findRunnerDeviceKeyById,
  getRunnerDeviceKeyState,
  insertRunnerDeviceKey,
  loadUsableRunnerKeyChallenge,
  mintRunnerKeyChallenge,
  parseRunnerDeviceKeyBlock,
  parseRunnerPublicKey,
  revokeRunnerDeviceKey,
  rotateRunnerDeviceKey,
  runnerDeviceKeysEnabled,
  serializeRunnerDeviceKey,
  verifyRunnerDeviceSignature,
  verifyRunnerEnrollDeviceKey,
  verifyRunnerSignedControlRequest,
} from "../services/runner_device_keys";

// Re-exported for runner_leases.ts: runner-token auth spans both route modules.
export { bearerToken };

const runnersRoutes = new Hono<AppEnv>();

runnersRoutes.use("*", async (c, next) => {
  setPrivateNoStore(c);
  await next();
});

// ─────────────────────────────────────────────
// Device-key signed control requests (ISSUE-02 / RFC §11.4)
//
// Mounted BEFORE the handlers so the exact request-body bytes are still
// available for sha256_hex(body). The middleware only acts when the flag is
// on AND the Runner has device-key history; a Runner that never registered a
// key keeps the legacy bearer-only contract unchanged.
// ─────────────────────────────────────────────

/** Capture the raw body before a body validator consumes it (rotate). */
const captureRunnerDeviceRawBody = createMiddleware<AppEnv>(async (c, next) => {
  if (runnerDeviceKeysEnabled(c.env)) {
    c.set(
      "runnerDeviceRawBody",
      new Uint8Array(await c.req.raw.clone().arrayBuffer()),
    );
  }
  await next();
});

export const runnerDeviceSignatureMiddleware = createMiddleware<AppEnv>(
  async (c, next) => {
    if (!runnerDeviceKeysEnabled(c.env)) {
      await next();
      return;
    }
    // No bearer → the handler's own 401 is the correct answer, not a
    // device-key error; do not turn an auth failure into a signature failure.
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      await next();
      return;
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    // NOTE: on /v1/runner-leases/:id/* the path param is a LEASE id, not the
    // Runner id, so this middleware must not compare them. The route handler's
    // own ownership check still bounds every operation to this Runner.
    if (!runner) {
      await next();
      return;
    }
    if (runner.status === "revoked") {
      await next();
      return;
    }
    const url = new URL(c.req.url);
    const failure = await verifyRunnerSignedControlRequest({
      db,
      runnerId: runner.id,
      method: c.req.method,
      pathAndQuery: url.pathname + url.search,
      bodyBytes: new Uint8Array(await c.req.raw.clone().arrayBuffer()),
      headers: c.req.raw.headers,
    });
    if (failure) {
      c.header("Cache-Control", "no-store");
      return c.json(
        { error: failure.error, message: failure.message },
        failure.status,
      );
    }
    await next();
  },
);


/** Flag gate mounted before body validators (§11.7-1: flag off ⇒ 404). */
const runnerDeviceKeysGate = createMiddleware<AppEnv>(async (c, next) => {
  if (!runnerDeviceKeysEnabled(c.env))
    return c.json({ error: "not_found" }, 404);
  await next();
});
runnersRoutes.use("/:id/device-keys/challenge", runnerDeviceKeysGate);
runnersRoutes.use("/:id/device-keys", runnerDeviceKeysGate);
runnersRoutes.use("/:id/device-keys/rotate", runnerDeviceKeysGate);
runnersRoutes.use("/:id/device-keys/:keyId/revoke", runnerDeviceKeysGate);
runnersRoutes.use("/:id/heartbeat", runnerDeviceSignatureMiddleware);
runnersRoutes.use("/:id/leases/open", runnerDeviceSignatureMiddleware);
runnersRoutes.use("/:id/leases/next", runnerDeviceSignatureMiddleware);
runnersRoutes.use("/:id/device-keys/rotate", captureRunnerDeviceRawBody);

// ─────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────

/** A runner is reported online if its last heartbeat is within this window. */
export const ONLINE_WINDOW_SECONDS = 90;
/** Interval runners are told to heartbeat at (seconds). */
const HEARTBEAT_INTERVAL_SECONDS = 30;
/** Interval runners are told to poll for leases at (seconds). */
const LEASE_POLL_INTERVAL_SECONDS = 5;
/** Claim validity horizon; a claimed lease should report well before this. */
const LEASE_CLAIM_TTL_SECONDS = 15 * 60;
/** L2 long-poll (ato#948): a client may pass `?wait_ms=` to hold the request
 *  until a lease is claimable, cutting claim latency from the ~1s idle-poll
 *  floor to sub-second WITHOUT changing the claim CONTRACT — capacity gate,
 *  ownership, idempotency and pending/claimed/terminal handling are unchanged;
 *  this only turns "return null now" into "retry the same claim for a bit".
 *  Clamped to [0, 25s] (Workers request budget); the in-handler retry cadence
 *  is discrete queries with sleeps between — NO D1 transaction is held open. */
const LEASE_LONGPOLL_MAX_MS = 25_000;
const LEASE_LONGPOLL_RETRY_MS = 250;

/** Hard ceiling on a runner's advertised slot count. The runner clamps client
 *  side, but the API must NOT trust the heartbeat payload: a buggy, old, or
 *  hostile runner could send `max_slots: 9999` and cause over-dispatch. */
const RUNNER_MAX_SLOTS_CEILING = 64;

/** Effective, SAFE capacity for a runner: `clamp(floor(raw), 1, 64)`.
 *  NULL / undefined / non-finite → 1 (legacy single-slot). Used BOTH when
 *  persisting a heartbeat value AND when gating a claim, so a value that reached
 *  the DB by any path (heartbeat, migration, direct write) is still bounded. */
export function effectiveMaxSlots(raw: number | null | undefined): number {
  if (raw == null || !Number.isFinite(raw)) return 1;
  return Math.min(RUNNER_MAX_SLOTS_CEILING, Math.max(1, Math.floor(raw)));
}

const RUNNER_KINDS = [
  "desktop_companion",
  "connected_runner",
  "hosted_runner",
] as const;

// ─────────────────────────────────────────────
// Validation
// ─────────────────────────────────────────────

const capabilitiesSchema = z.array(z.string().min(1).max(64)).max(32);
const evaluatorMetadataSchema = z
  .object({
    implementation: z.string().min(1).max(64),
    policy: z.string().min(1).max(64),
  })
  .strict();

/**
 * public_base_url must be an absolute http(s) URL whose host is not a
 * loopback address. Loopback would only ever resolve on the viewer's own
 * machine, so any ready URL built from it cross-device would be false.
 */
function validatePublicBaseUrl(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  const host = url.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "::1" ||
    host === "[::1]" ||
    host === "0.0.0.0" ||
    host.startsWith("127.")
  ) {
    return null;
  }
  return url.toString().replace(/\/$/, "");
}

/** `ato` semver string the runner reports (e.g. "0.7.0", "0.7.0-nightly.…"). */
const agentVersionSchema = z.string().min(1).max(64);

// Hardware Binding Layer (RFCs hardware-contract-registry / snapshot-codec-registry):
// same bounded-array shape as `capabilities`/`supported_lease_kinds` above, but each
// entry is namespace-anchored to its registry.
const supportedHardwareContractsSchema = z
  .array(z.string().regex(/^hwc\.[a-z0-9_.-]{1,124}$/))
  .max(32);
const supportedSnapshotCodecsSchema = z
  .array(z.string().regex(/^asc\.[a-z0-9_.-]{1,124}$/))
  .max(32);

const registerSchema = z.object({
  display_name: z.string().min(1).max(100),
  kind: z.enum(RUNNER_KINDS).default("connected_runner"),
  os: z.string().min(1).max(40).optional(),
  arch: z.string().min(1).max(40).optional(),
  capabilities: capabilitiesSchema.default([]),
  public_base_url: z.string().max(2000).optional(),
  agent_version: agentVersionSchema.optional(),
  supported_hardware_contracts: supportedHardwareContractsSchema.optional(),
  supported_snapshot_codecs: supportedSnapshotCodecsSchema.optional(),
  // Session Surface capability documents are either omitted (legacy Web) or
  // non-empty. `[]` is rejected consistently with the Rust runner contract.
  supported_session_surfaces: supportedSessionSurfacesSchema.optional(),
});

const heartbeatSchema = z.object({
  capabilities: capabilitiesSchema.optional(),
  evaluator: evaluatorMetadataSchema.optional(),
  // Lease command kinds the runner can EXECUTE (#106). Gated on at dispatch so
  // the control plane never sends a kind the runner would reject on-device.
  // Same bounded shape as `capabilities`.
  supported_lease_kinds: capabilitiesSchema.optional(),
  public_base_url: z.string().max(2000).nullable().optional(),
  os: z.string().min(1).max(40).optional(),
  arch: z.string().min(1).max(40).optional(),
  agent_version: agentVersionSchema.optional(),
  // Concurrency advertised by the N-slot runner (#632). `max_slots` is the
  // capacity we persist and gate dispatch on; it is accepted leniently (any
  // number) and CLAMPED server-side via effectiveMaxSlots — a bad value must
  // not reject the whole heartbeat (that would break liveness) nor be trusted
  // verbatim (over-dispatch). `active_slots` is the runner's self-report; we
  // accept but never use it for dispatch — the API counts its own leases.
  max_slots: z.number().optional(),
  active_slots: z.number().optional(),
  // Observability only: whether the runner's slot finished reconciling its
  // previous incarnation. An unrecovered slot claims no work; this flag lets
  // the control plane tell "alive but quarantined" from "alive and ready".
  slot_recovered: z.boolean().optional(),
  // Hardware Binding Layer: OMITTED entirely ⇒ column untouched (existing NULL
  // stays legacy_unreported); an explicit `[]` ⇒ column becomes '[]' (explicit
  // opt-out / "supports none" — see hardware_contract.ts's 3-state parse for why
  // this distinction matters).
  supported_hardware_contracts: supportedHardwareContractsSchema.optional(),
  supported_snapshot_codecs: supportedSnapshotCodecsSchema.optional(),
  supported_session_surfaces: supportedSessionSurfacesSchema.optional(),
  // What the Runner measured about its host. Accepted leniently: a malformed
  // report must not reject the heartbeat (that would break liveness); it is
  // simply not recorded, and an unrecorded quantity satisfies no requirement.
  host_resources: z.unknown().optional(),
});

// Headless hosted-runner enrollment (#40). A managed VM exchanges its single-use
// enrollment token here for a normal runner token — no device-flow login.
const enrollSchema = z.object({
  enrollment_token: z.string().min(1).max(200),
  os: z.string().min(1).max(40).optional(),
  arch: z.string().min(1).max(40).optional(),
  capabilities: capabilitiesSchema.default([]),
  display_name: z.string().min(1).max(100).optional(),
  protocol_versions: protocolVersionsSchema.optional(),
  // ISSUE-02 §11.5: optional Ed25519 proof, validated in the handler (NOT by
  // zod) so that with RUNNER_DEVICE_KEYS_ENABLED off the whole block is ignored
  // even when its shape is wrong. Never contains a challenge: the single-use
  // enrollment token is the nonce (errata #1092).
  device_key: z.unknown().optional(),
});

// ─────────────────────────────────────────────
// Serialization
// ─────────────────────────────────────────────

function parseCapabilities(json: string): string[] {
  try {
    const parsed = JSON.parse(json);
    return Array.isArray(parsed)
      ? parsed.filter((v): v is string => typeof v === "string")
      : [];
  } catch {
    return [];
  }
}

/** Parse a last_seen_at written by this API (ISO 8601 with Z). */
export function isOnline(
  runner: Pick<RunnerDevice, "status" | "lastSeenAt">,
  now: Date,
): boolean {
  if (runner.status !== "active" || !runner.lastSeenAt) return false;
  const seen = Date.parse(runner.lastSeenAt);
  if (Number.isNaN(seen)) return false;
  return now.getTime() - seen <= ONLINE_WINDOW_SECONDS * 1000;
}

/** A stable `x.y.z` (no pre-release / build metadata). The configured minimum
 *  version MUST be stable — comparing arbitrary pre-release/nightly minimums is
 *  out of scope for this tolerant comparator, so we reject them at the edge. */
export function isStableVersion(version: string): boolean {
  return /^\d+\.\d+\.\d+$/.test(version.trim().replace(/^v/, ""));
}

/** Resolve the operator's configured minimum `ato` version (RUNNER_MIN_AGENT_VERSION).
 *  Single source of truth so GET / heartbeat / POST all agree:
 *    - unset/empty            → { minimum: null }            (no updates offered)
 *    - stable x.y.z / vx.y.z  → { minimum: normalized }
 *    - prerelease/build/junk  → { minimum: null, error }     (invalid config)
 *  A null minimum means no runner is ever marked update_available, and POST
 *  /update returns the error so the UI never offers a button that would 400. */
export function configuredRunnerMinAgentVersion(env: AppEnv["Bindings"]): {
  minimum: string | null;
  error?: { code: string; message: string };
} {
  const raw = env.RUNNER_MIN_AGENT_VERSION?.trim();
  if (!raw) return { minimum: null };
  if (!isStableVersion(raw)) {
    return {
      minimum: null,
      error: {
        code: "invalid_target_version",
        message: `RUNNER_MIN_AGENT_VERSION must be a stable x.y.z (got ${raw}).`,
      },
    };
  }
  return { minimum: raw.replace(/^v/, "") };
}

/** Parse a version's numeric core (major, minor, patch) and whether it carries
 *  a pre-release tag. Build metadata (`+…`) is NOT a pre-release. Tolerant:
 *  missing parts are 0; unparseable → null. */
function versionCore(
  version: string,
): { core: [number, number, number]; pre: boolean } | null {
  const trimmed = version.trim().replace(/^v/, "");
  // Strip build metadata first (it never affects precedence), THEN split off a
  // pre-release tag on the first '-'.
  const noBuild = trimmed.split("+", 1)[0];
  const dash = noBuild.indexOf("-");
  const mainPart = dash >= 0 ? noBuild.slice(0, dash) : noBuild;
  const pre = dash >= 0;
  const nums = mainPart.split(".").map((n) => Number(n));
  if (nums.length === 0 || nums.some((n) => !Number.isInteger(n) || n < 0))
    return null;
  return { core: [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0], pre };
}

/** True when `current` is strictly older than the (stable) `minimum`, so a
 *  self-update to latest would help. A pre-release/nightly of the same core as a
 *  stable minimum counts as behind it. Falls back to inequality only when
 *  unparseable. A null current (legacy runner that never reported) is NOT
 *  treated as behind here — callers decide how to surface legacy runners. */
export function isBehind(
  current: string | null,
  minimum: string | null,
): boolean {
  if (!minimum) return false;
  if (!current) return false;
  const c = versionCore(current);
  const t = versionCore(minimum);
  if (!c || !t) return current !== minimum;
  for (let i = 0; i < 3; i++) {
    if (c.core[i] < t.core[i]) return true;
    if (c.core[i] > t.core[i]) return false;
  }
  // Equal core: a pre-release (e.g. 0.7.0-nightly.1) is behind the stable min.
  return c.pre && !t.pre;
}

export function serializeRunner(
  runner: RunnerDevice,
  now: Date,
  minVersion?: string | null,
) {
  const sessionSurfaces = parseRunnerSurfaceAdvertisement(
    runner.supportedSessionSurfacesJson,
  );
  return {
    id: runner.id,
    display_name: runner.displayName,
    kind: runner.kind,
    management_kind: runner.managementKind,
    management_pool_id: runner.managementPoolId,
    os: runner.os,
    arch: runner.arch,
    capabilities: parseCapabilities(runner.capabilitiesJson),
    /** Lease command kinds the runner last advertised (heartbeat). Additive: the
     *  column has always been stored but was never serialized, so a `runner status`
     *  view / the PWA can now confirm what the control plane will dispatch (e.g.
     *  `restore_snapshot` once the host is KVM-ready). */
    supported_lease_kinds: parseCapabilities(runner.supportedLeaseKindsJson),
    /** Effective concurrent run slots (legacy NULL → 1), clamped server-side. */
    max_slots: effectiveMaxSlots(runner.maxSlots),
    public_base_url: runner.publicBaseUrl,
    status: runner.status,
    online: isOnline(runner, now),
    last_seen_at: runner.lastSeenAt,
    created_at: runner.createdAt,
    /** The `ato` version the runner last reported (null until it reports one). */
    agent_version: runner.agentVersion,
    /** An operator-requested self-update is pending (the minimum the runner
     *  should self-update to reach). */
    update_requested_version:
      runner.managementKind === "user_managed"
        ? runner.updateRequestedVersion
        : null,
    /** The runner reported a version older than the operator's configured
     *  minimum (so "Update" is offered). A legacy runner that has never reported
     *  a version (agent_version null) is NOT update_available — it predates this
     *  feature, ignores the directive, and must be updated manually. */
    update_available:
      runner.managementKind === "user_managed" &&
      runner.agentVersion != null &&
      isBehind(runner.agentVersion, minVersion ?? null),
    /** UI-only archive (hide) state; null unless archived. Distinct from
     *  `status: "revoked"` — archiving never restores or invalidates a token. */
    archived_at: runner.archivedAt,
    /** Operator drain (ato-admin): when set, the runner is assigned no new
     *  leases (existing in-flight leases keep running, token stays valid).
     *  Cleared by /undrain. Distinct from `status`/`archived_at`. */
    drained_at: runner.drainedAt,
    /** Hardware Binding Layer: named `hwc.*` contracts this runner has
     *  self-verified it can restore. `[]` when the column is NULL
     *  (legacy_unreported) OR unparseable (invalid_advertisement) — this
     *  serialized view collapses those two internal states to the same
     *  empty-list display, since operator-facing UI only needs "what can this
     *  runner currently do", not the diagnostic distinction the compat
     *  helpers in `services/hardware_contract.ts` care about. */
    supported_hardware_contracts: advertisedContracts(
      runner.hardwareContractsAdvertisedJson,
    ),
    /** Hardware Binding Layer: named `asc.*` codecs this runner can decode. */
    supported_snapshot_codecs: advertisedContracts(
      runner.snapshotCodecsAdvertisedJson,
    ),
    /** Presentation capabilities preserve the omitted/empty/invalid distinction
     * needed by fail-closed surface negotiation. */
    supported_session_surfaces:
      sessionSurfaces.state === "reported" ? sessionSurfaces.surfaces : [],
    supported_session_surfaces_state: sessionSurfaces.state,
  };
}

/** operator-facing view: collapse legacy_unreported/invalid_advertisement to `[]` */
function advertisedContracts(raw: string | null): string[] {
  const advertisement = parseHardwareContractsAdvertised(raw);
  return advertisement.kind === "advertised" ? advertisement.contracts : [];
}

// ─────────────────────────────────────────────
// Runner-token auth (device → API)
// ─────────────────────────────────────────────

export async function findRunnerByToken(
  db: ReturnType<typeof createDb>,
  token: string,
): Promise<RunnerDevice | null> {
  if (!token.startsWith(RUNNER_TOKEN_PREFIX)) return null;
  const hash = await sha256Hex(token);
  const lookup = db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.tokenHash, hash))
    .limit(1);
  let runner: RunnerDevice | undefined;
  for (let attempt = 1; ; attempt++) {
    try {
      [runner] = await lookup;
      break;
    } catch (error) {
      const reason = classifyD1ReadFailure(error);
      const interrupted = reason === "disconnected" || reason === "storage_reset";
      // Retry only this read. A fresh lookup observes revocation even during backoff.
      if (attempt === 1 && interrupted) {
        await new Promise((resolve) => setTimeout(resolve, 250 + Math.random() * 250));
        continue;
      }
      const message = `Runner token lookup failed (${reason})`;
      if (interrupted || reason === "overloaded") {
        throw new HTTPException(503, {
          message,
          res: Response.json({ error: "runner_auth_unavailable" }, {
            status: 503,
            headers: { "Retry-After": "1", "Cache-Control": "no-store" },
          }),
        });
      }
      // The original Drizzle message and stack both contain the token hash.
      throw new Error(message);
    }
  }
  return runner && runnerTokenAudienceMatches(runner) ? runner : null;
}

// ─────────────────────────────────────────────
// Routes — user (session auth)
// ─────────────────────────────────────────────

/** Register a runner device. Returns the runner token exactly once. */
runnersRoutes.post(
  "/",
  requireAuth(),
  zValidator("json", registerSchema),
  async (c) => {
    const user = c.get("user");
    if (!user) {
      return c.json({ error: "auth_required" }, 401);
    }
    const body = c.req.valid("json");

    let publicBaseUrl: string | null = null;
    if (body.public_base_url !== undefined) {
      publicBaseUrl = validatePublicBaseUrl(body.public_base_url);
      if (publicBaseUrl === null) {
        return c.json(
          {
            error: "invalid_public_base_url",
            message:
              "public_base_url must be an absolute http(s) URL with a non-loopback host",
          },
          400,
        );
      }
    }

    const token = generateRunnerToken();
    const tokenHash = await sha256Hex(token);
    const id = ulid();
    const db = createDb(c.env.DB);

    await db.insert(runnerDevices).values({
      id,
      userId: user.id,
      displayName: body.display_name,
      kind: body.kind,
      managementKind: "user_managed",
      tokenAudience: "ato-user-runner",
      os: body.os ?? null,
      arch: body.arch ?? null,
      capabilitiesJson: JSON.stringify(body.capabilities),
      publicBaseUrl,
      tokenHash,
      agentVersion: body.agent_version ?? null,
      // Hardware Binding Layer: omitted ⇒ column left at its NULL default
      // (legacy_unreported); an explicit (possibly empty) array is persisted verbatim.
      ...(body.supported_hardware_contracts !== undefined
        ? {
            hardwareContractsAdvertisedJson: JSON.stringify(
              body.supported_hardware_contracts,
            ),
          }
        : {}),
      ...(body.supported_snapshot_codecs !== undefined
        ? {
            snapshotCodecsAdvertisedJson: JSON.stringify(
              body.supported_snapshot_codecs,
            ),
          }
        : {}),
      // Validation above guarantees this document is non-empty.
      ...(body.supported_session_surfaces !== undefined
        ? {
            supportedSessionSurfacesJson: JSON.stringify(
              body.supported_session_surfaces,
            ),
          }
        : {}),
    });

    const rows = await db
      .select()
      .from(runnerDevices)
      .where(eq(runnerDevices.id, id))
      .limit(1);

    return c.json(
      {
        runner: serializeRunner(
          rows[0],
          new Date(),
          configuredRunnerMinAgentVersion(c.env).minimum,
        ),
        /** Shown once; only a hash is stored. */
        runner_token: token,
        heartbeat: {
          interval_seconds: HEARTBEAT_INTERVAL_SECONDS,
          online_window_seconds: ONLINE_WINDOW_SECONDS,
        },
      },
      201,
    );
  },
);

/** List this account's runner devices with derived online state. */
runnersRoutes.get("/protocol", (c) => c.json(openComputeProtocol));

runnersRoutes.get("/", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const now = new Date();
  // Default hides ONLY archived devices (active + revoked-non-archived are
  // returned); ?include_archived=1 returns archived too. The PWA hides revoked
  // behind a toggle client-side, so it never needs an extra query for them.
  const includeArchived = c.req.query("include_archived") === "1";
  const ownedBy = and(
    eq(runnerDevices.userId, user.id),
    eq(runnerDevices.managementKind, "user_managed"),
  );
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      includeArchived
        ? ownedBy
        : and(ownedBy, isNull(runnerDevices.archivedAt)),
    );
  // An invalid configured minimum resolves to null → no runner is marked
  // update_available, so the UI never offers a button that would 400.
  const minVersion = configuredRunnerMinAgentVersion(c.env).minimum;
  return c.json({
    runners: rows.map((row) => serializeRunner(row, now, minVersion)),
    /** The operator's configured MINIMUM ato version; null when unset/invalid.
     *  Runners whose update_available is true are below it and self-update to
     *  latest. */
    update_min_agent_version: minVersion,
  });
});

/** Fetch one runner device (owner only). */
runnersRoutes.get("/:id", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, c.req.param("id")),
        eq(runnerDevices.userId, user.id),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  if (rows.length === 0) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  return c.json({
    runner: serializeRunner(
      rows[0],
      new Date(),
      configuredRunnerMinAgentVersion(c.env).minimum,
    ),
  });
});

/**
 * Request a self-update for one runner (owner, session auth). The target is the
 * operator's configured `RUNNER_MIN_AGENT_VERSION` ONLY — there is intentionally
 * NO body override: a session user cannot pick an arbitrary version (that would
 * defeat operator control). The runner picks the directive up on its next
 * heartbeat and — when idle — self-updates to latest + re-execs. The request
 * clears automatically once the runner reports a version at/above the minimum.
 */
runnersRoutes.post("/:id/update", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) return c.json({ error: "auth_required" }, 401);

  const configured = configuredRunnerMinAgentVersion(c.env);
  if (configured.error) {
    return c.json(configured.error, 400);
  }
  const minVersion = configured.minimum;
  if (!minVersion) {
    return c.json(
      {
        error: "no_target_version",
        message: "No update minimum configured (set RUNNER_MIN_AGENT_VERSION).",
      },
      400,
    );
  }

  const db = createDb(c.env.DB);
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, c.req.param("id")),
        eq(runnerDevices.userId, user.id),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  const runner = rows[0];
  if (!runner) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  if (runner.status === "revoked") {
    return c.json(
      {
        error: "runner_revoked",
        message: "A revoked runner cannot be updated",
      },
      409,
    );
  }
  // A legacy runner (never reported a version) predates this feature and ignores
  // the directive — refuse rather than pin a request that never clears.
  if (runner.agentVersion == null) {
    return c.json(
      {
        error: "legacy_runner",
        message: "This runner reports no version; update it manually.",
      },
      409,
    );
  }
  // Already at or above the minimum (covers a newer runner too).
  if (!isBehind(runner.agentVersion, minVersion)) {
    return c.json(
      {
        error: "already_on_target",
        message: `Runner already satisfies ${minVersion}`,
      },
      409,
    );
  }

  const nowIso = new Date().toISOString();
  await db
    .update(runnerDevices)
    .set({
      updateRequestedVersion: minVersion,
      updateRequestedAt: nowIso,
      updatedAt: nowIso,
    })
    .where(eq(runnerDevices.id, runner.id));

  return c.json({
    ok: true,
    runner_id: runner.id,
    minimum_version: minVersion,
  });
});

/** Revoke a runner device (owner only). Idempotent; heartbeats then 401. */
runnersRoutes.post("/:id/revoke", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const id = c.req.param("id");
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, id),
        eq(runnerDevices.userId, user.id),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  if (rows.length === 0) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }

  const now = new Date().toISOString();
  if (rows[0].status !== "revoked") {
    await db
      .update(runnerDevices)
      .set({ status: "revoked", revokedAt: now, updatedAt: now })
      .where(eq(runnerDevices.id, id));
  }

  const updated = await db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.id, id))
    .limit(1);
  return c.json({ ok: true, runner: serializeRunner(updated[0], new Date()) });
});

/**
 * Archive (hide) a revoked runner. UI state ONLY: it never reactivates a token
 * or restores heartbeat validity, and it is distinct from the `revoked`
 * security state. Allowed only once the device is revoked, so an active
 * (possibly online) runner cannot be silently hidden. Idempotent.
 */
runnersRoutes.post("/:id/archive", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const id = c.req.param("id");
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, id),
        eq(runnerDevices.userId, user.id),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  if (rows.length === 0) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  if (rows[0].status !== "revoked") {
    return c.json(
      {
        error: "not_revoked",
        message: "Revoke the runner before archiving it.",
      },
      409,
    );
  }
  const now = new Date().toISOString();
  if (!rows[0].archivedAt) {
    await db
      .update(runnerDevices)
      .set({ archivedAt: now, updatedAt: now })
      .where(eq(runnerDevices.id, id));
  }
  const updated = await db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.id, id))
    .limit(1);
  return c.json({ ok: true, runner: serializeRunner(updated[0], new Date()) });
});

/**
 * Unarchive (unhide) a runner. Clears `archived_at` only; does NOT change the
 * revoked status or restore any token/heartbeat validity. Idempotent.
 */
runnersRoutes.post("/:id/unarchive", requireAuth(), async (c) => {
  const user = c.get("user");
  if (!user) {
    return c.json({ error: "auth_required" }, 401);
  }
  const db = createDb(c.env.DB);
  const id = c.req.param("id");
  const rows = await db
    .select()
    .from(runnerDevices)
    .where(
      and(
        eq(runnerDevices.id, id),
        eq(runnerDevices.userId, user.id),
        eq(runnerDevices.managementKind, "user_managed"),
      ),
    )
    .limit(1);
  if (rows.length === 0) {
    return c.json({ error: "not_found", message: "Runner not found" }, 404);
  }
  const now = new Date().toISOString();
  if (rows[0].archivedAt) {
    await db
      .update(runnerDevices)
      .set({ archivedAt: null, updatedAt: now })
      .where(eq(runnerDevices.id, id));
  }
  const updated = await db
    .select()
    .from(runnerDevices)
    .where(eq(runnerDevices.id, id))
    .limit(1);
  return c.json({ ok: true, runner: serializeRunner(updated[0], new Date()) });
});

// ─────────────────────────────────────────────
// Routes — managed-runner enrollment (#40)
//
// Static paths, registered before the runner-token `/:id/*` routes. Both are
// inert (404) unless MANAGED_RUNNER_PROVISIONING_ENABLED is set.
// ─────────────────────────────────────────────

/**
 * Headless enrollment: a managed VM exchanges its single-use enrollment token
 * for a normal `ato_rnr_` runner token, registering as a `hosted_runner` and
 * (when the enrollment carries a command) getting the run's lease created so it
 * can be claimed through the existing loop. Auth IS the enrollment token.
 */
const attachedMutation = requireSameOriginForAppMutations({
  allowAppOrigin: true,
});
runnersRoutes.post(
  "/attach-enrollments",
  requireAuth(),
  attachedMutation,
  zValidator(
    "json",
    z.object({ public_base_url: z.string().max(2000).optional() }).strict(),
  ),
  async (c) => {
    c.header("Cache-Control", "no-store");
    const body = c.req.valid("json");
    const origin =
      body.public_base_url === undefined
        ? null
        : validatePublicBaseUrl(body.public_base_url);
    if (body.public_base_url !== undefined && origin === null)
      return c.json({ error: "invalid_public_base_url" }, 400);
    if (origin !== null) {
      const url = new URL(origin);
      if (url.username || url.password || url.search || url.hash)
        return c.json({ error: "invalid_public_base_url" }, 400);
    }
    const db = createDb(c.env.DB);
    const result = await mintAttachedRunnerEnrollment(db, {
      userId: c.get("user")!.id,
      publicBaseUrl: origin,
    });
    // §11.5: the response additionally carries a single-use device-key challenge
    // while the flag is on. Minting it here never authorizes anything by itself;
    // the enroll path signs the token digest and does not need this challenge.
    const deviceKeyChallenge = runnerDeviceKeysEnabled(c.env)
      ? await mintRunnerKeyChallenge(db, {
          purpose: "register",
          enrollmentId: result.enrollmentId,
        })
      : null;
    // No session/Runner/provider key is returned to the browser. Only a short,
    // single-use enrollment credential, usable for this owner's attached host.
    return c.json(
      {
        enrollment_id: result.enrollmentId,
        enrollment_token: result.token,
        expires_at: result.expiresAt,
        protocol_versions: openComputeProtocol.versions,
        ...(deviceKeyChallenge
          ? { device_key_challenge: deviceKeyChallenge }
          : {}),
      },
      201,
    );
  },
);

runnersRoutes.post(
  "/attach-enrollments/:id/revoke",
  requireAuth(),
  attachedMutation,
  async (c) => {
    c.header("Cache-Control", "no-store");
    const db = createDb(c.env.DB),
      ts = new Date().toISOString();
    const [row] = await db
      .select()
      .from(runnerEnrollments)
      .where(
        and(
          eq(runnerEnrollments.id, c.req.param("id")),
          eq(runnerEnrollments.userId, c.get("user")!.id),
          eq(runnerEnrollments.runnerKind, "connected_runner"),
        ),
      )
      .limit(1);
    if (!row) return c.json({ error: "not_found" }, 404);
    await db
      .update(runnerEnrollments)
      .set({ status: "revoked", revokedAt: ts, updatedAt: ts })
      .where(
        and(
          eq(runnerEnrollments.id, row.id),
          eq(runnerEnrollments.status, "issued"),
        ),
      );
    return c.json({ ok: true });
  },
);

runnersRoutes.post("/enroll", zValidator("json", enrollSchema), async (c) => {
  c.header("Cache-Control", "no-store");
  const db = createDb(c.env.DB);
  // An on-demand provision's Runner enrolls here too. Its switch is the D1
  // flag, not the legacy env var, so either one opens the endpoint. The token
  // is still the only authority: without a valid one nothing is claimed.
  const body = c.req.valid("json");
  const protocol = negotiateComputeProtocol(body.protocol_versions);
  if (!protocol.ok)
    return c.json(
      {
        error: protocol.error,
        protocol_versions: openComputeProtocol.versions,
      },
      409,
    );
  const managedAllowed =
    isProvisioningEnabled(c.env) ||
    (await platformFlagOn(db, "runner_provisioning"));
  if (!managedAllowed) {
    const [attached] = await db
      .select({ id: runnerEnrollments.id })
      .from(runnerEnrollments)
      .where(
        and(
          eq(
            runnerEnrollments.tokenHash,
            await sha256Hex(body.enrollment_token.trim()),
          ),
          eq(runnerEnrollments.runnerKind, "connected_runner"),
        ),
      )
      .limit(1);
    if (!attached) return c.json({ error: "not_found" }, 404);
  }
  // ISSUE-02 §11.5 / errata #1092: the optional device_key is proven against the
  // SINGLE-USE enrollment token (sha256_hex(token) is the nonce), verified BEFORE
  // the token is claimed so an invalid proof consumes nothing. With the flag off
  // the block is ignored entirely.
  let deviceKeyBlock = null;
  if (runnerDeviceKeysEnabled(c.env) && body.device_key !== undefined) {
    deviceKeyBlock = parseRunnerDeviceKeyBlock(body.device_key);
    if (!deviceKeyBlock) {
      return c.json(
        { error: "signature_invalid", message: "device_key is invalid." },
        401,
      );
    }
    const proof = await verifyRunnerEnrollDeviceKey({
      enrollmentToken: body.enrollment_token,
      block: deviceKeyBlock,
    });
    if (proof) {
      return c.json({ error: proof.error, message: proof.message }, proof.status);
    }
  }
  const result = await claimEnrollment(db, {
    token: body.enrollment_token,
    os: body.os ?? null,
    arch: body.arch ?? null,
    capabilities: body.capabilities,
    displayName: body.display_name ?? null,
    attachedOnly: !managedAllowed,
  });
  if (!result.ok) {
    return c.json(
      { error: result.error, message: result.message },
      result.status,
    );
  }
  // The key is stored active next to the device row it was bound to. The insert
  // is immediately after the claim; a conflict is fail-closed (the device keeps
  // the bearer-only contract rather than silently replacing identity).
  let deviceKeyRow = null;
  if (deviceKeyBlock) {
    deviceKeyRow = await insertRunnerDeviceKey(db, {
      runnerId: result.runner.id,
      keyEpoch: deviceKeyBlock.key_epoch,
      publicKey: deviceKeyBlock.public_key,
    });
    if (!deviceKeyRow) {
      return c.json(
        {
          error: "key_epoch_conflict",
          message: "This Runner already has device-key history.",
        },
        409,
      );
    }
  }
  return c.json(
    {
      runner: serializeRunner(result.runner, new Date()),
      /** Shown once; only a hash is stored. */
      runner_token: result.runnerToken,
      lease_id: result.leaseId,
      protocol_version: protocol.selected,
      heartbeat: {
        interval_seconds: HEARTBEAT_INTERVAL_SECONDS,
        online_window_seconds: ONLINE_WINDOW_SECONDS,
      },
      // Additive enrollment receipt (contract): present ONLY when the key was
      // accepted and stored. With the flag off or no device_key the field is
      // omitted, so existing clients are unchanged and a client that sees it
      // must not perform the challenge→register migration path.
      ...(deviceKeyRow
        ? {
            device_key: {
              key_epoch: deviceKeyRow.keyEpoch,
              registered: true,
            },
          }
        : {}),
    },
    201,
  );
});


// ─────────────────────────────────────────────
// Routes — Runner device keys (ISSUE-02 / RFC §11.5)
//
// All four endpoints are 404 unless RUNNER_DEVICE_KEYS_ENABLED === "true".
// Error codes are exactly the §11.7 vocabulary; nothing here logs or returns
// a private key, a bearer token, or an IP address.
// ─────────────────────────────────────────────

const deviceKeyRegisterSchema = z
  .object({
    challenge_id: z.string().min(1).max(64),
    public_key: z.string().min(1).max(200),
    key_epoch: z.number().int().min(1).max(2_147_483_647),
    signature: z.string().min(1).max(500),
  })
  .strict();

const deviceKeyRotateSchema = z
  .object({
    challenge_id: z.string().min(1).max(64),
    next_public_key: z.string().min(1).max(200),
    next_key_epoch: z.number().int().min(1).max(2_147_483_647),
    signature: z.string().min(1).max(500),
  })
  .strict();

/** POST /v1/runners/:id/device-keys/challenge — bearer; purpose inferred. */
runnersRoutes.post("/:id/device-keys/challenge", async (c) => {
  if (!runnerDeviceKeysEnabled(c.env)) return c.json({ error: "not_found" }, 404);
  c.header("Cache-Control", "no-store");
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json({ error: "auth_required", message: "Runner token required" }, 401);
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.id !== c.req.param("id")) {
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
  const state = await getRunnerDeviceKeyState(db, runner.id);
  // Inferred purpose: no active key → first registration; otherwise rotation.
  const challenge = await mintRunnerKeyChallenge(db, {
    runnerId: runner.id,
    purpose: state.active ? "rotate" : "register",
  });
  return c.json(challenge, 201);
});

/** POST /v1/runners/:id/device-keys — bearer + proof by the NEW key. */
runnersRoutes.post(
  "/:id/device-keys",
  zValidator("json", deviceKeyRegisterSchema),
  async (c) => {
    if (!runnerDeviceKeysEnabled(c.env))
      return c.json({ error: "not_found" }, 404);
    c.header("Cache-Control", "no-store");
    const token = bearerToken(c.req.header("authorization"));
    if (!token) {
      return c.json(
        { error: "auth_required", message: "Runner token required" },
        401,
      );
    }
    const db = createDb(c.env.DB);
    const runner = await findRunnerByToken(db, token);
    if (!runner || runner.id !== c.req.param("id")) {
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
    const body = c.req.valid("json");
    const state = await getRunnerDeviceKeyState(db, runner.id);
    // A copied bearer alone can never replace active key identity (Q38).
    if (state.active) {
      return c.json(
        {
          error: "key_already_active",
          message: "This Runner already has an active device key; rotate it.",
        },
        409,
      );
    }
    // The first key starts at epoch 1 (§11.2).
    if (body.key_epoch !== 1) {
      return c.json(
        {
          error: "key_epoch_conflict",
          message: "The first device key must use key_epoch 1.",
        },
        409,
      );
    }
    if (!parseRunnerPublicKey(body.public_key)) {
      return c.json(
        { error: "signature_invalid", message: "The device public key is invalid." },
        401,
      );
    }
    const challenge = await loadUsableRunnerKeyChallenge(db, {
      challengeId: body.challenge_id,
      purpose: "register",
      runnerId: runner.id,
    });
    if (!challenge) {
      return c.json(
        { error: "challenge_invalid", message: "The challenge is expired, used, or bound to another Runner." },
        400,
      );
    }
    const canonical = buildRunnerRegisterSigningString(
      runner.id,
      challenge.nonce,
      body.key_epoch,
    );
    if (
      !verifyRunnerDeviceSignature(canonical, body.signature, body.public_key)
    ) {
      return c.json(
        { error: "signature_invalid", message: "The device key proof is invalid." },
        401,
      );
    }
    const row = await insertRunnerDeviceKey(db, {
      runnerId: runner.id,
      keyEpoch: body.key_epoch,
      publicKey: body.public_key,
    });
    if (!row) {
      return c.json(
        { error: "key_epoch_conflict", message: "This key epoch is already used." },
        409,
      );
    }
    await consumeRunnerKeyChallenge(db, challenge.id);
    return c.json({ key: serializeRunnerDeviceKey(row) }, 201);
  },
);

/** POST /v1/runners/:id/device-keys/rotate — signed by the active key. */
runnersRoutes.post(
  "/:id/device-keys/rotate",
  zValidator("json", deviceKeyRotateSchema),
  async (c) => {
    if (!runnerDeviceKeysEnabled(c.env))
      return c.json({ error: "not_found" }, 404);
    c.header("Cache-Control", "no-store");
    const db = createDb(c.env.DB);
    const id = c.req.param("id");
    const rows = await db
      .select()
      .from(runnerDevices)
      .where(eq(runnerDevices.id, id))
      .limit(1);
    const runner = rows[0];
    if (!runner) return c.json({ error: "not_found" }, 404);
    const body = c.req.valid("json");
    const challenge = await loadUsableRunnerKeyChallenge(db, {
      challengeId: body.challenge_id,
      purpose: "rotate",
      runnerId: runner.id,
    });
    if (!challenge) {
      return c.json(
        { error: "challenge_invalid", message: "The challenge is expired, used, or bound to another Runner." },
        400,
      );
    }
    const state = await getRunnerDeviceKeyState(db, runner.id);
    if (!state.active) {
      return c.json(
        {
          error: state.latest?.status === "revoked" ? "key_revoked" : "key_not_active",
          message: "This Runner has no active device key; re-enroll it.",
        },
        403,
      );
    }
    const nextPublicKey = parseRunnerPublicKey(body.next_public_key);
    if (!nextPublicKey) {
      return c.json(
        { error: "signature_invalid", message: "The next public key is invalid." },
        401,
      );
    }
    if (body.next_key_epoch <= state.active.keyEpoch) {
      return c.json(
        { error: "key_epoch_conflict", message: "next_key_epoch must be greater than the active epoch." },
        409,
      );
    }
    const activeCanonical = await buildRunnerRotateSigningString({
      runnerId: runner.id,
      prevEpoch: state.active.keyEpoch,
      nextEpoch: body.next_key_epoch,
      nextPublicKeyRaw: nextPublicKey,
      challengeNonce: challenge.nonce,
    });
    let signedBy: "active" | "rotated" | "revoked" | null = null;
    if (
      verifyRunnerDeviceSignature(
        activeCanonical,
        body.signature,
        state.active.publicKey,
      )
    ) {
      signedBy = "active";
    } else {
      // Identify a non-active signer so rule §11.7-8 answers key_not_active
      // instead of a generic signature_invalid.
      for (const row of state.rows) {
        if (row.id === state.active.id) continue;
        const canonical = await buildRunnerRotateSigningString({
          runnerId: runner.id,
          prevEpoch: row.keyEpoch,
          nextEpoch: body.next_key_epoch,
          nextPublicKeyRaw: nextPublicKey,
          challengeNonce: challenge.nonce,
        });
        if (
          verifyRunnerDeviceSignature(canonical, body.signature, row.publicKey)
        ) {
          signedBy = row.status === "revoked" ? "revoked" : "rotated";
          break;
        }
      }
    }
    if (signedBy !== "active") {
      if (signedBy === null) {
        return c.json(
          { error: "signature_invalid", message: "The rotate proof is invalid." },
          401,
        );
      }
      return c.json(
        {
          error: signedBy === "revoked" ? "key_revoked" : "key_not_active",
          message: "The rotate proof was not made by the active device key.",
        },
        403,
      );
    }
    // §11.4 headers are optional on rotate (the body proof is required). If any
    // header is present it is verified like every other signed control request.
    const hasSignatureHeaders = Object.values(RUNNER_DEVICE_KEY_HEADERS).some(
      (header) => c.req.header(header) !== undefined,
    );
    if (hasSignatureHeaders) {
      const url = new URL(c.req.url);
      const failure = await verifyRunnerSignedControlRequest({
        db,
        runnerId: runner.id,
        method: c.req.method,
        pathAndQuery: url.pathname + url.search,
        bodyBytes: c.get("runnerDeviceRawBody") ?? new Uint8Array(0),
        headers: c.req.raw.headers,
      });
      if (failure) {
        return c.json(
          { error: failure.error, message: failure.message },
          failure.status,
        );
      }
    }
    const next = await rotateRunnerDeviceKey(db, {
      previousKeyId: state.active.id,
      runnerId: runner.id,
      nextKeyEpoch: body.next_key_epoch,
      nextPublicKey: body.next_public_key,
      challengeId: challenge.id,
    });
    if (!next) {
      return c.json(
        { error: "key_epoch_conflict", message: "The rotation lost an epoch race." },
        409,
      );
    }
    return c.json(
      {
        key: serializeRunnerDeviceKey(next),
        previous_key_epoch: state.active.keyEpoch,
      },
      200,
    );
  },
);

/** POST /v1/runners/:id/device-keys/:keyId/revoke — owner session or signed. */
runnersRoutes.post(
  "/:id/device-keys/:keyId/revoke",
  optionalAuth(),
  async (c) => {
    if (!runnerDeviceKeysEnabled(c.env))
      return c.json({ error: "not_found" }, 404);
    c.header("Cache-Control", "no-store");
    const db = createDb(c.env.DB);
    const id = c.req.param("id");
    const rows = await db
      .select()
      .from(runnerDevices)
      .where(eq(runnerDevices.id, id))
      .limit(1);
    const runner = rows[0];
    if (!runner) return c.json({ error: "not_found" }, 404);
    const user = c.get("user");
    if (user) {
      // Cookie-authenticated owner mutation: reject cross-origin requests the
      // same way the other PWA-called mutation routes do. The signed path has
      // no ambient cookie and is exempt by construction.
      if (
        !isSameOriginRequest(c.req.url, c.req.raw.headers, trustedAppOrigins(c.env))
      ) {
        return c.json({ error: "cross_origin_rejected" }, 403);
      }
      // Owner session: a foreign Runner is indistinguishable from missing.
      if (runner.userId !== user.id)
        return c.json({ error: "not_found" }, 404);
    } else {
      // Signed path: the request itself proves possession of the active key.
      const url = new URL(c.req.url);
      const failure = await verifyRunnerSignedControlRequest({
        db,
        runnerId: runner.id,
        method: c.req.method,
        pathAndQuery: url.pathname + url.search,
        bodyBytes: new Uint8Array(await c.req.raw.clone().arrayBuffer()),
        headers: c.req.raw.headers,
      });
      if (failure) {
        return c.json(
          { error: failure.error, message: failure.message },
          failure.status,
        );
      }
    }
    const keyId = c.req.param("keyId");
    const keyRow = await findRunnerDeviceKeyById(db, runner.id, keyId);
    if (!keyRow) return c.json({ error: "not_found" }, 404);
    const updated =
      keyRow.status === "revoked"
        ? keyRow
        : await revokeRunnerDeviceKey(db, keyRow.id);
    return c.json(
      { ok: true, key: serializeRunnerDeviceKey(updated ?? keyRow) },
      200,
    );
  },
);

// ─────────────────────────────────────────────
// Routes — runner (runner-token auth)
// ─────────────────────────────────────────────

/**
 * Heartbeat: proves liveness and may update mutable runner facts.
 * Auth is the runner token, NOT a user session — a stolen session must not
 * be able to impersonate a device, and a runner token must not grant
 * account access.
 */
/**
 * GET /v1/runners/:id/self — a runner reads its OWN control-plane device view with
 * only its runner token. READ-ONLY: unlike the heartbeat it does not touch
 * `last_seen_at` or trigger any directive, so `ato runner status` can poll it
 * without masquerading as a heartbeat (which would falsely refresh online-ness).
 * Returns the same `serializeRunner` shape as the user endpoints (now including
 * `supported_lease_kinds` + `max_slots`), plus the heartbeat contract so the CLI can
 * show the online window.
 */
runnersRoutes.get("/:id/self", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  // Same fail-closed shape as the heartbeat: unknown/mismatched token → 401 (never
  // leak whether the :id exists), revoked → 401.
  if (!runner || runner.id !== c.req.param("id")) {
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
  const minVersion = configuredRunnerMinAgentVersion(c.env).minimum;
  return c.json({
    runner: serializeRunner(runner, new Date(), minVersion),
    heartbeat: {
      interval_seconds: HEARTBEAT_INTERVAL_SECONDS,
      online_window_seconds: ONLINE_WINDOW_SECONDS,
    },
  });
});

/**
 * Bootstrap the HMAC verification key used by this Runner's local control
 * listener. Auth is the already-enrolled runner token and the key is derived
 * for exactly this runner id; neither an account session nor another Runner's
 * token can retrieve it. The root key never leaves the control plane.
 */
runnersRoutes.post("/:id/run-control-key", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.id !== c.req.param("id")) {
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
  if (isSourceOnlyRunner(runner))
    return c.json({ error: "formation_queue_scope_mismatch" }, 403);
  const rootSecret = c.env.RUN_CONTROL_SESSION_ROOT_SECRET;
  if (!rootSecret || rootSecret.length < 32) {
    return c.json({ error: "run_control_unavailable" }, 503);
  }
  const verificationKey = await deriveRunnerControlVerificationKey(
    rootSecret,
    runner.id,
  );
  return c.json({
    runner_id: runner.id,
    run_control_verification_key: verificationKey,
    algorithm: "hmac-sha256",
  });
});

runnersRoutes.post(
  "/:id/heartbeat",
  zValidator("json", heartbeatSchema),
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
    if (!runner || runner.id !== c.req.param("id")) {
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

    const body = c.req.valid("json");
    const nowIso = new Date().toISOString();
    const update: Partial<typeof runnerDevices.$inferInsert> = {
      lastSeenAt: nowIso,
      updatedAt: nowIso,
    };
    if (body.capabilities !== undefined) {
      update.capabilitiesJson = JSON.stringify(body.capabilities);
    }
    if (body.evaluator !== undefined) {
      update.evaluatorMetadataJson = JSON.stringify(body.evaluator);
    }
    if (body.supported_lease_kinds !== undefined) {
      update.supportedLeaseKindsJson = JSON.stringify(
        body.supported_lease_kinds,
      );
    }
    // Hardware Binding Layer: omitted ⇒ column untouched (NULL stays
    // legacy_unreported); an explicit (possibly empty) array is persisted verbatim
    // (an empty array is a real, meaningful "supports none" report — see
    // hardware_contract.ts's 3-state parse).
    if (body.supported_hardware_contracts !== undefined) {
      update.hardwareContractsAdvertisedJson = JSON.stringify(
        body.supported_hardware_contracts,
      );
    }
    if (body.supported_snapshot_codecs !== undefined) {
      update.snapshotCodecsAdvertisedJson = JSON.stringify(
        body.supported_snapshot_codecs,
      );
    }
    // Validation above rejects explicit `[]`; omission leaves the last report
    // untouched, while stored historical `[]` remains diagnostically distinct.
    if (body.supported_session_surfaces !== undefined) {
      update.supportedSessionSurfacesJson = JSON.stringify(
        body.supported_session_surfaces,
      );
    }
    if (body.host_resources !== undefined) {
      const resources = hostResourcesSchema.safeParse(body.host_resources);
      // A malformed report clears old measurements, while liveness continues.
      // Keeping a previous valid report could admit a GPU that disappeared.
      await recordHostResources(
        db,
        runner.id,
        resources.success &&
          connectionModeMatchesManagement(
            resources.data.connection?.mode,
            runner.managementKind,
          )
          ? resources.data
          : {},
      ).catch(() => {});
    }
    if (body.os !== undefined) update.os = body.os;
    if (body.arch !== undefined) update.arch = body.arch;
    if (body.agent_version !== undefined)
      update.agentVersion = body.agent_version;
    // Persist advertised capacity, CLAMPED to [1,64] — never trust the runner's
    // raw value. The claim gate also clamps (defense-in-depth). (active_slots is
    // accepted above for forward-compat but intentionally not persisted — the
    // API derives the in-use count from its own lease table.)
    if (body.max_slots !== undefined) {
      update.maxSlots = effectiveMaxSlots(body.max_slots);
    }

    // The directive follows the LIVE configured floor, so unsetting / invalidating
    // RUNNER_MIN_AGENT_VERSION is a kill switch: it immediately stops pending
    // directives (re-setting the env resumes them — the per-runner request row is
    // kept). When the env is set, env changes take effect live.
    const liveMin = configuredRunnerMinAgentVersion(c.env).minimum;
    // Self-update lifecycle: clear a pending request once the runner reports a
    // version that is no longer behind the live floor (reached or passed it).
    // Using isBehind (not exact equality) avoids a stuck request when the latest
    // release is newer than the floor. The request is NOT cleared while the floor
    // is absent (kill switch) so it can resume when the env is re-set.
    const reportedVersion = body.agent_version ?? runner.agentVersion ?? null;
    if (
      runner.updateRequestedVersion &&
      liveMin &&
      !isBehind(reportedVersion, liveMin)
    ) {
      update.updateRequestedVersion = null;
      update.updateRequestedAt = null;
    }
    if (body.public_base_url !== undefined) {
      if (body.public_base_url === null) {
        update.publicBaseUrl = null;
      } else {
        const validated = validatePublicBaseUrl(body.public_base_url);
        if (validated === null) {
          return c.json(
            {
              error: "invalid_public_base_url",
              message:
                "public_base_url must be an absolute http(s) URL with a non-loopback host",
            },
            400,
          );
        }
        update.publicBaseUrl = validated;
      }
    }

    let fresh: typeof runner | undefined;
    try {
      await db
        .update(runnerDevices)
        .set(update)
        .where(eq(runnerDevices.id, runner.id));

      const rows = await db
        .select()
        .from(runnerDevices)
        .where(eq(runnerDevices.id, runner.id))
        .limit(1);
      fresh = rows[0];
    } catch (error) {
      // The heartbeat is the Runner's only liveness signal; when persisting it
      // fails the error must carry enough correlation to find the cause from
      // logs alone — runner, request, and what the runner was reporting.
      console.error(
        "RUNNER_HEARTBEAT_ERROR",
        JSON.stringify({
          runner_id: runner.id,
          request_id:
            c.req.header("cf-ray") ?? c.req.header("x-request-id") ?? null,
          agent_version: body.agent_version ?? runner.agentVersion ?? null,
          slot_recovered: body.slot_recovered ?? null,
          error: error instanceof Error ? error.message : String(error),
        }),
      );
      return c.json({ error: "heartbeat_store_failed" }, 500);
    }
    if (!fresh) return c.json({ error: "runner_missing" }, 500);

    // Surface the directive only while: the operator requested this runner
    // (updateRequestedVersion set), the LIVE floor is configured (kill switch —
    // env unset/invalid → liveMin null → no directive), and the runner is still
    // behind that live floor. The runner self-updates to latest (idle-gated) and
    // re-execs; `minimum_version` is the live floor.
    const directive =
      fresh.managementKind === "user_managed" &&
      fresh.updateRequestedVersion &&
      liveMin &&
      isBehind(fresh.agentVersion, liveMin)
        ? { minimum_version: liveMin }
        : null;

    return c.json({
      ok: true,
      server_time: nowIso,
      next_heartbeat_seconds: HEARTBEAT_INTERVAL_SECONDS,
      runner: serializeRunner(
        fresh,
        new Date(),
        configuredRunnerMinAgentVersion(c.env).minimum,
      ),
      ...(directive ? { update: directive } : {}),
    });
  },
);

// Lease statuses a runner process could still be responsible for. `pending`
// is excluded (not yet anyone's), terminal states are excluded.
export const OPEN_LEASE_STATUSES = [
  "claimed",
  "preparing",
  "needs_consent",
  "running",
  "ready",
] as const;

type OpenLeaseRecoveryKind =
  | "oci_labeled"
  | "process_requires_journal"
  | "unknown";

/**
 * Tell a restarted Runner which local evidence is sufficient to reconcile an
 * API-only lease. OCI resources are labelled with runner/slot/lease identity,
 * so a complete scanner can prove that none survive. A process has no such
 * discoverable ownership after its journal is lost; it must be quarantined
 * rather than inferred stopped. Never return the full command (it can contain
 * runtime Binding metadata and is not needed for recovery).
 */
export function openLeaseRecoveryKind(
  commandJson: string,
): OpenLeaseRecoveryKind {
  try {
    const command = JSON.parse(commandJson) as {
      kind?: unknown;
      launch_spec?: { realization?: { kind?: unknown } };
    };
    if (command.kind !== "runtime_launch") return "unknown";
    const kind = command.launch_spec?.realization?.kind;
    if (kind === "oci" || kind === "oci_service_group") return "oci_labeled";
    if (kind === "process") return "process_requires_journal";
    return "unknown";
  } catch {
    return "unknown";
  }
}

/**
 * Every assigned, non-terminal lease consumes capacity. The claim/startup
 * deadline may trigger reconciliation, but even during preparation the Runner
 * may already have created physical resources; timestamp expiry cannot prove
 * that those resources were released.
 */
export function leaseConsumesCapacityAt(_now?: Date) {
  return inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]);
}

/**
 * Startup reconciliation list: every non-terminal lease assigned to this
 * runner. The response exposes only the recovery evidence class, not the
 * command: labelled OCI resources can be exhaustively scanned, while a
 * process without its journal cannot safely be inferred stopped. Runner-token
 * auth only; read-only. The resulting evidence is reported through the common
 * recovery endpoint.
 */
runnersRoutes.get("/:id/leases/open", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.id !== c.req.param("id")) {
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

  // A publicly ingressed Runner may not even be handed its open-lease list
  // while the control plane cannot mint the assertion its ingress gate
  // verifies: every slot it would reconcile is already unservable, and the
  // only alternative to refusing is telling it to accept unsigned traffic.
  // Mirrors /leases/next exactly.
  if (!(await runnerHttpAssertionKey(c.env, runner.id))) {
    const publicIngress =
      hasPublicRunnerIngress({
        publicBaseUrl: runner.publicBaseUrl,
        managementKind: runner.managementKind,
        managementPoolId: runner.managementPoolId,
      }) || (await platformPorts().placement.isProvisionedRunner(db, runner.id));
    if (publicIngress) {
      return c.json({ error: "surface_assertion_unavailable" }, 503);
    }
  }

  const open = await db
    .select()
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runnerId, runner.id),
        inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]),
      ),
    )
    .orderBy(asc(runnerLeases.createdAt))
    .limit(50);

  return c.json({
    leases: open.map((lease) => ({
      id: lease.id,
      run_id: lease.runId,
      status: lease.status,
      stop_requested: Boolean(lease.stopRequestedAt),
      claimed_at: lease.claimedAt,
      recovery_kind: openLeaseRecoveryKind(lease.commandJson),
    })),
  });
});

/**
 * Lease poll + claim: hand the oldest pending lease for this runner to the
 * device, atomically-enough for D1 (single writer): the UPDATE is guarded on
 * `status = 'pending'`, so a lost race simply claims nothing and the caller
 * polls again. Runner-token auth only — a user session cannot claim work.
 */
runnersRoutes.get("/:id/leases/next", async (c) => {
  const token = bearerToken(c.req.header("authorization"));
  if (!token) {
    return c.json(
      { error: "auth_required", message: "Runner token required" },
      401,
    );
  }
  const db = createDb(c.env.DB);
  const runner = await findRunnerByToken(db, token);
  if (!runner || runner.id !== c.req.param("id")) {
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
  if (isSourceOnlyRunner(runner))
    return c.json({ error: "formation_queue_scope_mismatch" }, 403);

  // Operator drain backstop (ato-admin): a drained runner claims NO new leases.
  // The selectors already stop NEW leases being assigned to it; this closes the
  // narrow window of a lease assigned just before the drain. Existing claimed/
  // running leases keep serving on the device — drain never stops in-flight work,
  // so we mirror the ordinary "nothing to claim" body and let the runner back off.
  // A drained managed CPU canary keeps polling only while a live grant exists;
  // the claim below then delivers only granted owners' leases.
  if (
    runner.drainedAt &&
    !(
      runner.managementKind === "ato_managed" &&
      isManagedCpuPool(runner.managementPoolId) &&
      (await platformPorts().placement.runnerHasActiveCanaryGrant(
        db,
        runner.id,
      ))
    )
  ) {
    return c.json({
      lease: null,
      next_poll_seconds: LEASE_POLL_INTERVAL_SECONDS,
    });
  }

  // Recheck at delivery: a lease assigned before a capability downgrade must
  // not hand another owner's workload or Data Grant to a host-boundary Runner.
  if (
    runner.managementKind === "ato_managed" &&
    (runner.managementPoolId === "shared" ||
      isManagedCpuPool(runner.managementPoolId)) &&
    !supportsSharedIsolation(parseCapabilities(runner.capabilitiesJson))
  ) {
    return c.json({ error: "shared_runner_isolation_required" }, 403);
  }

  // Runner polling is the lowest-latency wake signal available without a
  // permanently active control-plane process. The policy-row CAS keeps this
  // safe with concurrent polls and the cron backstop.
  try {
    await reconcileAlwaysOnInstances(db, c.env, runAnalytics(c));
  } catch (error) {
    console.warn(
      "[always-on] runner-poll reconciliation failed",
      error instanceof Error ? error.message : String(error),
    );
  }

  // L2 (ato#948): optional long-poll. `wait_ms` (clamped) holds the request,
  // retrying the SAME single-pass claim below until it succeeds or the budget
  // runs out. Absent/0 ⇒ exactly the historical one-shot behaviour.
  const waitBudgetMs = Math.min(
    LEASE_LONGPOLL_MAX_MS,
    Math.max(0, Number(c.req.query("wait_ms")) || 0),
  );
  const deadline = Date.now() + waitBudgetMs;

  // The runner-side HTTP gate key rides the claim, scoped to this runner by
  // derivation. Present exactly when this control plane mints proxy-origin
  // assertions — so the gate turns on only when the API is actually signing,
  // in either deploy order.
  const proxyAssertionKey = await runnerHttpAssertionKey(c.env, runner.id);
  // P0: any Runner whose Slot Surface is reachable from the internet must be
  // handed a gated lease or none at all - regardless of Runner kind. A
  // non-empty public_base_url (self-host reverse proxy / tunnel), a managed CPU pool
  // slot, and an on-demand provision all publish the Surface outside the API;
  // without the key such a Runner could only serve it ungated. A self-host
  // Runner with NO public ingress keeps claiming without a secret: its slot
  // port is not externally reachable, so there is no gate to satisfy.
  if (!proxyAssertionKey) {
    const publicIngress =
      hasPublicRunnerIngress({
        publicBaseUrl: runner.publicBaseUrl,
        managementKind: runner.managementKind,
        managementPoolId: runner.managementPoolId,
      }) || (await platformPorts().placement.isProvisionedRunner(db, runner.id));
    if (publicIngress) {
      return c.json({ error: "surface_assertion_unavailable" }, 503);
    }
  }

  // Where the host reports a closed connection (the self-hosted server does),
  // a poll whose Runner is gone must not claim: the lease would be committed
  // for a response nobody reads. This only narrows the window; a claim that
  // is lost anyway is released by `reclaimUnreportedClaims`.
  const client = c.req.raw.signal;
  for (;;) {
    if (client.aborted) return c.json({ error: "client_closed_request" }, 408);
    const outcome = await attemptClaimNextLease(db, runner, proxyAssertionKey);
    // A claim, OR a full runner (waiting cannot free a slot — that is a
    // capacity condition, not claim latency), returns immediately.
    if (outcome.kind === "claimed" || outcome.kind === "full") {
      return c.json(outcome.body);
    }
    // No pending lease (or a lost claim race). Long-poll: sleep a short slice
    // and retry until the budget is spent, then return the empty response.
    if (Date.now() + LEASE_LONGPOLL_RETRY_MS > deadline) {
      return c.json(outcome.body);
    }
    await new Promise<void>((wake) => {
      const done = () => {
        clearTimeout(timer);
        client.removeEventListener("abort", done);
        wake();
      };
      const timer = setTimeout(done, LEASE_LONGPOLL_RETRY_MS);
      client.addEventListener("abort", done);
    });
  }
});

/** One claim pass — the historical /leases/next body, unchanged in semantics.
 *  `full` = at capacity, `none` = nothing to claim (or lost the claim race),
 *  `claimed` = a lease was atomically claimed. Every branch carries the exact
 *  response body the endpoint returns. NO D1 transaction is held across calls;
 *  the long-poll loop just calls this repeatedly with sleeps between. */
type ClaimOutcome = {
  kind: "claimed" | "full" | "none";
  body: Record<string, unknown>;
};

export async function attemptClaimNextLease(
  db: ReturnType<typeof createDb>,
  runner: typeof runnerDevices.$inferSelect,
  proxyAssertionKey: string | null,
): Promise<ClaimOutcome> {
  const emptyBody = {
    lease: null,
    next_poll_seconds: LEASE_POLL_INTERVAL_SECONDS,
  };

  if (isSourceOnlyRunner(runner)) return { kind: "none", body: emptyBody };

  const formationOnly=await runnerProvisionScope(db,runner.id);
  if (formationOnly?.formationJobId) return {kind:"none",body:emptyBody};

  // Capacity gate (#59): never hand out more leases than the runner can run.
  // A runner advertises max_slots on its heartbeat (NULL = legacy runner →
  // single-slot). The authoritative "in use" count is THIS API's own active
  // (OPEN_LEASE_STATUSES) lease count for the runner — not its self-reported
  // active_slots, which lags between heartbeats — so a full runner is gated even
  // on a stale report. Over-capacity leases stay `pending` and are claimed when
  // a slot frees (a freed/terminal lease drops out of OPEN_LEASE_STATUSES).
  const activeLeases = await db
    .select({ id: runnerLeases.id })
    .from(runnerLeases)
    .where(
      and(
        eq(runnerLeases.runnerId, runner.id),
        inArray(runnerLeases.status, [...OPEN_LEASE_STATUSES]),
        leaseConsumesCapacityAt(new Date()),
      ),
    );
  // Clamp again here (defense-in-depth): a value could reach the DB by a path
  // that didn't go through the heartbeat clamp (migration, direct write).
  const maxSlots = effectiveMaxSlots(runner.maxSlots);
  if (activeLeases.length >= maxSlots) {
    return { kind: "full", body: emptyBody };
  }

  // Leave secret-bearing portable leases pending until runtime-bindings can
  // resolve this exact attempt. Filter before LIMIT so an unpublished lease
  // cannot occupy the head of another app's queue.
  const portableImportReady = sql`(
    CASE WHEN json_valid(${runnerLeases.commandJson})
      THEN json_extract(${runnerLeases.commandJson}, '$.requires_portable_import_registration')
    END IS NOT 1
    OR EXISTS (SELECT 1 FROM portable_application_imports p
      WHERE p.run_id = ${runnerLeases.runId} AND p.lease_id = ${runnerLeases.id})
  )`;
  const claimNow = new Date();
  const nextPending = async (requireRegistration: boolean) => {
    // Drained: only a canary-granted owner's lease is deliverable. The
    // predicate is resolved before the query is built; a self-hosted
    // installation answers the constant an empty grants table gives.
    const canaryCovers = runner.drainedAt
      ? await platformPorts().placement.canaryGrantCoversRun(
          runner.id,
          sql`${runnerLeases.runId}`,
          claimNow,
        )
      : null;
    return db
      .select()
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.runnerId, runner.id),
          eq(runnerLeases.status, "pending"),
          ...(requireRegistration ? [portableImportReady] : []),
          ...(canaryCovers ? [canaryCovers] : []),
        ),
      )
      .orderBy(asc(runnerLeases.createdAt))
      .limit(1);
  };
  // Most pollers run older or unbound commands. They need no portable tables.
  const needsRegistration = (command: string) =>
    command.includes('"requires_portable_import_registration"');
  let [candidate] = await nextPending(false);
  if (candidate && needsRegistration(candidate.commandJson)) {
    [candidate] = await nextPending(true);
  }
  if (!candidate) {
    return { kind: "none", body: emptyBody };
  }

  // Selection is not the delivery boundary: an older dispatcher may already
  // have assigned this lease, or a Runner may have downgraded its executor.
  // Check the selected command before claiming or returning any bindings.
  if (
    runner.managementKind === "ato_managed" &&
    (runner.managementPoolId === "shared" ||
      isManagedCpuPool(runner.managementPoolId))
  ) {
    let leaseKind: string | undefined;
    try {
      const command = JSON.parse(candidate.commandJson) as { kind?: unknown };
      if (typeof command?.kind === "string") leaseKind = command.kind;
    } catch {
      return {
        kind: "none",
        body: { ...emptyBody, error: "shared_runner_isolation_required" },
      };
    }
    if (
      !leaseKind ||
      !supportsSharedIsolation(
        parseCapabilities(runner.capabilitiesJson),
        leaseKind,
      )
    )
      return {
        kind: "none",
        body: { ...emptyBody, error: "shared_runner_isolation_required" },
      };
  }

  let assignmentCommand: unknown;
  try {
    assignmentCommand = JSON.parse(candidate.commandJson);
  } catch {
    assignmentCommand = null;
  }
  const privateCommand = assignmentCommand && typeof assignmentCommand === "object" && !Array.isArray(assignmentCommand)
    ? assignmentCommand as Record<string, unknown> : null;
  const privateJobId = privateCommand?.requires_private_isolation === true
    ? privateCommand.private_admission_job_id : undefined;
  const privatePixel = privateCommand?.requires_private_isolation === true &&
    typeof privateCommand.session_surface === "object" && privateCommand.session_surface !== null &&
    !Array.isArray(privateCommand.session_surface) &&
    (privateCommand.session_surface as Record<string, unknown>).kind === "pixel_stream";
  if (privateJobId !== undefined &&
      (typeof privateJobId !== "string" || runner.managementKind !== "ato_managed" || runner.managementPoolId !== "private-isolated" || runner.maxSlots !== 1 ||
       privateCommand?.kind !== "runtime_launch" ||
       !Number.isInteger(privateCommand.max_duration_secs) ||
       Number(privateCommand.max_duration_secs) < 1 || Number(privateCommand.max_duration_secs) > 3600 ||
       !parseCapabilities(runner.capabilitiesJson).includes(privatePixel
         ? "runtime_feature=private_isolated_bounded_pixel_v1"
         : "runtime_feature=private_isolated_bounded_process_v1") ||
       !parseCapabilities(runner.capabilitiesJson).includes("isolation:runtime_launch=untrusted-v1")))
    return { kind: "none", body: { ...emptyBody, error: "private_process_isolation_required" } };
  if (privateCommand?.requires_private_isolation === true && typeof privateJobId !== "string")
    return { kind: "none", body: { ...emptyBody, error: "private_process_admission_required" } };
  const assignmentProof = await readExplicitAssignmentProof(db, {
    runnerId: runner.id,
    ownerUserId: runner.userId,
    runId: candidate.runId,
    leaseId: candidate.id,
    capabilitiesJson: runner.capabilitiesJson,
    managementKind: runner.managementKind,
    command: assignmentCommand,
  });
  if (assignmentProof && "error" in assignmentProof)
    return {
      kind: "none",
      body: {
        ...emptyBody,
        ...(!assignmentProof.pending ? { error: assignmentProof.error } : {}),
      },
    };

  const nowIso = new Date().toISOString();
  const expiresAt = new Date(
    Date.now() + LEASE_CLAIM_TTL_SECONDS * 1000,
  ).toISOString();
  // Keep the authorization/capability snapshot true at the atomic claim edge,
  // including long-polls and a drain/reclassification racing this request.
  // The canary predicate is resolved before the query is built (the platform
  // owns the grants; a self-hosted installation answers constant false).
  const canaryCoversCandidate =
    await platformPorts().placement.canaryGrantCoversRun(
      runner.id,
      candidate.runId,
      claimNow,
    );
  const runnerIsClaimable = exists(
    db
      .select({ one: sql`1` })
      .from(runnerDevices)
      .where(
        and(
          eq(runnerDevices.id, runner.id),
          eq(runnerDevices.userId, runner.userId),
          eq(runnerDevices.tokenHash, runner.tokenHash),
          eq(runnerDevices.tokenAudience, runner.tokenAudience),
          eq(runnerDevices.status, "active"),
          or(
            isNull(runnerDevices.drainedAt),
            and(
              eq(runnerDevices.managementKind, "ato_managed"),
              inArray(runnerDevices.managementPoolId, [
                MANAGED_CPU_BASELINE_POOL,
                MANAGED_CPU_OVERFLOW_POOL,
              ]),
              canaryCoversCandidate,
            ),
          ),
          eq(runnerDevices.managementKind, runner.managementKind),
          runner.managementPoolId === null
            ? isNull(runnerDevices.managementPoolId)
            : eq(runnerDevices.managementPoolId, runner.managementPoolId),
          eq(runnerDevices.capabilitiesJson, runner.capabilitiesJson),
          ...(typeof privateJobId === "string" ? [eq(runnerDevices.maxSlots, 1)] : []),
        ),
      ),
  );
  const runIsClaimable = exists(
    db
      .select({ one: sql`1` })
      .from(runs)
      .where(
        and(
          eq(runs.id, candidate.runId),
          notInArray(runs.status, [
            "stopping",
            "stopped",
            "cancelled",
            "failed",
          ]),
        ),
      ),
  );
  const leaseHasClaimEvidence = exists(
    db
      .select({ one: sql`1` })
      .from(runnerLeases)
      .where(
        and(
          eq(runnerLeases.id, candidate.id),
          eq(runnerLeases.runId, candidate.runId),
          eq(runnerLeases.status, "claimed"),
          eq(runnerLeases.claimedAt, nowIso),
        ),
      ),
  );
  const [claimed] = await db.batch([
    db
      .update(runnerLeases)
      .set({
        status: "claimed",
        claimedAt: nowIso,
        expiresAt,
        lastStatusAt: nowIso,
        updatedAt: nowIso,
      })
      .where(
        and(
          eq(runnerLeases.id, candidate.id),
          eq(runnerLeases.runnerId, runner.id),
          eq(runnerLeases.commandJson, candidate.commandJson),
          ...(needsRegistration(candidate.commandJson) ? [portableImportReady] : []),
          ...(assignmentProof
            ? [explicitAssignmentProofMatches(db, assignmentProof)]
            : []),
          eq(runnerLeases.runId, candidate.runId),
          eq(runnerLeases.status, "pending"),
          isNull(runnerLeases.stopRequestedAt),
          typeof privateJobId === "string"
            ? privatePixel
              ? sql`EXISTS (SELECT 1 FROM compute_instance_runs cr
                JOIN compute_instances i ON i.id=cr.compute_instance_id
                JOIN portable_application_imports a ON a.instance_id=i.id AND a.owner_user_id=i.owner_user_id
                JOIN capsule_bundles b ON b.id=a.bundle_id AND b.owner_user_id=i.owner_user_id
                  AND b.transport_digest=a.bundle_sha256 AND b.root_contract_ref=a.root_contract_ref AND b.validation_status='ready'
                JOIN formation_portable_candidates c ON c.bundle_id=b.id AND c.derivation_ref=a.selected_derivation_ref
                JOIN formation_results fr ON fr.attempt_id=c.attempt_id AND fr.job_id=c.job_id
                JOIN formation_attempts fa ON fa.id=fr.attempt_id AND fa.job_id=fr.job_id
                JOIN formation_jobs j ON j.id=fr.job_id
                JOIN private_process_admissions p ON p.job_id=j.id AND p.compute_id=j.compute_id AND p.owner_user_id=i.owner_user_id
                WHERE cr.run_id=${candidate.runId} AND cr.lease_id=${candidate.id} AND i.status='active'
                  AND a.active=1 AND a.selected_derivation_ref=json_extract(${candidate.commandJson},'$.portable_derivation_ref')
                  AND j.id=${privateJobId} AND (a.private_formation_job_id IS NULL OR a.private_formation_job_id=j.id)
                  AND j.status='succeeded' AND fa.status='succeeded'
                  AND fr.attempt_fence=fa.attempt_fence AND fr.attempt_fence=j.current_attempt_fence
                  AND p.revoked_at IS NULL AND j.requested_by_user_id=i.owner_user_id
                  AND json_extract(j.job_json,'$.policy.private_isolated')=1
                  AND json_extract(j.job_json,'$.policy.network')='denied'
                  AND json_extract(j.job_json,'$.source.expected_archive_digest')=p.archive_digest
                  AND json_extract(j.job_json,'$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id))`
              : sql`EXISTS (SELECT 1 FROM compute_instance_runs cr
                JOIN compute_instances i ON i.id=cr.compute_instance_id
                JOIN compute_schemas s ON s.id=cr.compute_schema_id AND s.compute_id=i.compute_id
                JOIN compute_schema_process_realizations pr ON pr.compute_schema_id=s.id
                JOIN formation_results fr ON fr.id=pr.formation_result_id AND fr.compute_schema_id=s.id
                JOIN formation_jobs j ON j.id=fr.job_id AND j.compute_id=s.compute_id
                JOIN private_process_admissions p ON p.job_id=j.id AND p.compute_id=s.compute_id AND p.owner_user_id=i.owner_user_id
                WHERE cr.run_id=${candidate.runId} AND cr.lease_id=${candidate.id} AND i.status='active'
                  AND j.id=${privateJobId} AND j.status='succeeded'
                  AND EXISTS (SELECT 1 FROM compute_run_contract_verifications v
                    WHERE v.run_id=cr.run_id AND v.lease_id=${candidate.id} AND v.runner_id=${runner.id}
                      AND v.formation_result_id=fr.id AND v.compute_schema_id=s.id AND v.status='pending')
                  AND p.revoked_at IS NULL AND j.requested_by_user_id=i.owner_user_id
                  AND json_extract(j.job_json,'$.policy.private_isolated')=1
                  AND json_extract(j.job_json,'$.policy.network')='denied'
                  AND json_extract(j.job_json,'$.source.expected_archive_digest')=p.archive_digest
                  AND json_extract(j.job_json,'$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id))`
            : sql`NOT EXISTS (SELECT 1 FROM compute_instance_runs cr
                JOIN compute_schema_process_realizations pr ON pr.compute_schema_id=cr.compute_schema_id
                JOIN formation_results fr ON fr.id=pr.formation_result_id
                JOIN formation_jobs j ON j.id=fr.job_id
                WHERE cr.run_id=${candidate.runId} AND json_extract(j.job_json,'$.policy.private_isolated')=1)
              AND NOT EXISTS (SELECT 1 FROM compute_instance_runs cr
                JOIN portable_application_imports a ON a.instance_id=cr.compute_instance_id
                JOIN formation_portable_candidates c ON c.bundle_id=a.bundle_id AND c.derivation_ref=a.selected_derivation_ref
                JOIN formation_jobs j ON j.id=c.job_id
                WHERE cr.run_id=${candidate.runId} AND json_extract(j.job_json,'$.policy.private_isolated')=1)
              AND NOT EXISTS (SELECT 1 FROM compute_instance_runs cr
                JOIN portable_application_imports a ON a.instance_id=cr.compute_instance_id
                JOIN capsule_bundles b ON b.id=a.bundle_id
                WHERE cr.run_id=${candidate.runId} AND b.storage_key LIKE 'capsule-bundles/formation/%'
                  AND NOT EXISTS (SELECT 1 FROM formation_portable_candidates c
                    WHERE c.bundle_id=b.id AND c.derivation_ref=a.selected_derivation_ref))`,
          runnerIsClaimable,
          runIsClaimable,
        ),
      )
      .returning(),
    // The Run mirror is in the same D1 transaction and conditioned on THIS
    // claim evidence. A stop that wins first prevents both writes; a claim that
    // wins first is observed and re-stopped by the stop service.
    db
      .update(runs)
      .set({ status: "provisioning", updatedAt: nowIso })
      .where(
        and(
          eq(runs.id, candidate.runId),
          notInArray(runs.status, [
            "stopping",
            "stopped",
            "cancelled",
            "failed",
          ]),
          leaseHasClaimEvidence,
        ),
      ),
  ]);
  if (claimed.length === 0) {
    // Lost a race; nothing claimed this pass.
    return { kind: "none", body: emptyBody };
  }

  let command: unknown = null;
  try {
    command = JSON.parse(candidate.commandJson);
  } catch {
    command = null;
  }
  return {
    kind: "claimed",
    body: {
      lease: {
        id: candidate.id,
        run_id: candidate.runId,
        command,
        claimed_at: nowIso,
        expires_at: expiresAt,
        ...(proxyAssertionKey
          ? { proxy_assertion_key: proxyAssertionKey }
          : {}),
      },
      next_poll_seconds: LEASE_POLL_INTERVAL_SECONDS,
    },
  };
}

export { runnersRoutes, runnersRoutes as ownedRunnerRoutes };
