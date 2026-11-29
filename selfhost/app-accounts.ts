/**
 * The "app accounts" contract, on the Coordinator side.
 *
 * An App that takes its people from Ato can do two things the gateway alone
 * cannot: create a person's account when they first gain access to the App,
 * and hold protocol credentials (IMAP/SMTP app passwords) the person issues
 * for themselves. Both live under a reserved /__ato/ path on the App's own
 * origin, and the app gateway deliberately refuses to forward any client
 * request whose path starts with /__ato/ to a Runner-backed App: only the
 * Coordinator may call these routes.
 *
 * This module is that caller. It dials the App exactly as the gateway does —
 * the ready route's endpoint, a freshly minted per-Run proxy assertion, and
 * the per-Instance identity header when the app-password routes require it —
 * and it never lets the dial's outcome change a membership decision: the
 * provisioning attempt is recorded and retried, while the membership change
 * that caused it has already been committed.
 *
 * Two records are kept:
 *
 * - `selfhost_app_account_provisions` is the per-(Instance, person) result of
 *   the provisioning call (provisioned | pending | failed, the account, the
 *   last operator-readable error). A revocation failure is recorded there too
 *   under the "revoke:" prefix, so the same CLI retries both.
 * - The app passwords themselves are never stored here: the App returns the
 *   secret exactly once, this module hands it to the person and forgets it.
 */
import type { Bindings } from "../src/bindings";
import { createDb } from "../src/db";
import { readBoundedBody } from "../src/services/instance_limits";
import {
  RUN_HTTP_ASSERTION_HEADER,
  mintRunnerHttpAssertion,
} from "../src/services/run_control_session";
import { resolveRunnerForwardAssertion } from "../src/services/runner_ingress_scope";
import { resolveReadyRoute } from "../src/services/runtime_routes/routes";
import {
  readAppIdentityConfig,
  resolveAppAccount,
  type AppAutoAccount,
  type AppIdentityConfig,
} from "./app-identity";
import { PERSON_MAY_USE_INSTANCE_SQL } from "./instance-access";
import { fetchRunnerResponse } from "./runner-fetch";

/** How long one Coordinator-to-App call may take before it is abandoned. */
export const APP_CALL_TIMEOUT_MS = 12_000;
/** A read the person waits for retries stragglers faster than a CLI would. */
export const APP_CALL_READ_TIMEOUT_MS = 4_000;
/** The most one App response may carry; the contract's answers are tiny. */
const MAX_APP_RESPONSE_BYTES = 64 * 1024;
/**
 * How soon an App-open may try a Person again. Opening the App is not a retry
 * command: without this, every request would write the record and dial a dead
 * Runner. The explicit retries (/v1/selfhost/me and the CLI) are not throttled.
 */
const OPEN_RETRY_INTERVAL_MS = 60_000;
/** The prefix that marks "revoking this person's app passwords is outstanding". */
export const REVOKE_ERROR_PREFIX = "revoke:";

/**
 * One App's answer to the provisioning call, as the record keeps it.
 * "pending" is retryable (the App is not serving yet, the dial failed);
 * "failed" is what the App itself refused and an operator must usually fix.
 */
export type AppProvisionStatus = "provisioned" | "pending" | "failed";

export interface AppProvisionRecord {
  instance_id: string;
  user_id: string;
  status: AppProvisionStatus;
  account: string;
  last_error: string | null;
  updated_at: number;
}

export interface AppProvisionRecordView extends AppProvisionRecord {
  email: string | null;
}

/** The final dial of one Coordinator-to-App request. */
export type AppDial =
  | { ok: true; response: Response }
  | { ok: false; error: AppDialFailure };

export type AppDialFailure =
  | "app_not_configured"
  | "app_not_running"
  | "runner_ingress_unconfigured"
  | "surface_assertion_unavailable"
  | "app_unreachable";

export interface AppAccountRuntime {
  /** The Coordinator's bindings: the Run-control root secret is read here. */
  env: Bindings;
  /** Every Runner ingress origin this Coordinator admits. */
  ingressOrigins: ReadonlySet<string>;
  /**
   * The final network dial. Production uses the Runner fetch;
   * tests replace it with a fake App server, exactly as the gateway's own
   * `dialUpstream` seam exists for the same reason.
   */
  fetchApp?: (request: Request) => Promise<Response>;
}

let runtime: AppAccountRuntime | null = null;

/** Install the process-wide App-account runtime once, at the Coordinator. */
export function installAppAccountRuntime(next: AppAccountRuntime): void {
  runtime = next;
}

/** Whether this process can call an App at all (its runtime was installed). */
export function appAccountRuntimeInstalled(): boolean {
  return runtime !== null;
}

/** One refusal of the app-accounts contract, in its HTTP shape. */
export class AppAccountError extends Error {
  constructor(
    readonly code: string,
    readonly status: number,
    message?: string,
  ) {
    super(message ?? code);
    this.name = "AppAccountError";
  }
}

// ── The Coordinator-to-App dial ───────────────────────────────────────────

export interface AppDialInput {
  instanceId: string;
  method: "GET" | "POST" | "PUT" | "DELETE";
  /** The absolute path on the App, with every variable segment encoded. */
  path: string;
  body?: unknown;
  /** The per-Instance identity header an app-password route requires. */
  accountHeader?: { name: string; account: string };
  timeoutMs?: number;
}

/**
 * Send one request to the App behind this Instance, or report why it could not
 * be sent. The request carries the same proof the gateway's forwarded requests
 * carry: the route says where the App is, the assertion says the Coordinator
 * authorized the hop, and the identity header names the account when the
 * contract requires one. Nothing is retried here.
 */
export async function dialApp(
  db: D1Database,
  input: AppDialInput,
): Promise<AppDial> {
  const current = runtime;
  if (!current) return { ok: false, error: "app_not_configured" };
  const route = await resolveReadyRoute(createDb(db), input.instanceId);
  if (!route) return { ok: false, error: "app_not_running" };
  const upstream = new URL(route.localEndpoint);
  upstream.pathname = input.path;
  upstream.search = "";
  // The gateway refuses to dial an origin it does not admit; a server-
  // originated request must not be the hole that lets another one in.
  if (!current.ingressOrigins.has(upstream.origin))
    return { ok: false, error: "runner_ingress_unconfigured" };
  const assertion =
    route.runnerId && route.leaseId
      ? await mintRunnerHttpAssertion(current.env, {
          runId: route.runId,
          leaseId: route.leaseId,
          runnerId: route.runnerId,
        })
      : null;
  const forwarding = await resolveRunnerForwardAssertion(createDb(db), {
    runnerId: route.leaseId ? route.runnerId : null,
    assertion,
  });
  if (!forwarding.ok)
    return { ok: false, error: "surface_assertion_unavailable" };
  const headers = new Headers({ accept: "application/json" });
  if (forwarding.assertion)
    headers.set(RUN_HTTP_ASSERTION_HEADER, forwarding.assertion);
  if (input.accountHeader)
    headers.set(input.accountHeader.name, input.accountHeader.account);
  const body =
    input.body === undefined ? undefined : JSON.stringify(input.body);
  if (body !== undefined) headers.set("content-type", "application/json");
  const request = new Request(upstream.toString(), {
    method: input.method,
    headers,
    ...(body === undefined ? {} : { body }),
    redirect: "manual",
    signal: AbortSignal.timeout(input.timeoutMs ?? APP_CALL_TIMEOUT_MS),
  });
  try {
    return {
      ok: true,
      response: await (current.fetchApp ?? fetchRunnerResponse)(request),
    };
  } catch {
    return { ok: false, error: "app_unreachable" };
  }
}

/** One App response body, bounded; null when it is absent or not JSON. */
async function readAppJson(response: Response): Promise<unknown> {
  try {
    const bytes = await readBoundedBody(
      response.body,
      MAX_APP_RESPONSE_BYTES,
      "app_response_too_large",
      response.headers.get("content-length"),
    );
    if (!bytes.length) return null;
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

/** The app's own error code from its JSON answer, when it named one. */
function appErrorCode(body: unknown): string | null {
  if (body === null || typeof body !== "object" || Array.isArray(body))
    return null;
  const code = (body as { error?: unknown }).error;
  return typeof code === "string" && code.length > 0 && code.length <= 120
    ? code
    : null;
}

// ── Who this person is on this App ────────────────────────────────────────

/**
 * The identity settings actually in force for an Instance.
 *
 * Header delivery is the per-Instance configuration. An Instance that signs
 * people in with OpenID Connect uses its client's automatic policy instead,
 * exactly as the gateway resolves an account for the binding cookie; the
 * provisioning path must not disagree with the account the App will see.
 */
export async function effectiveAppIdentity(
  db: D1Database,
  instanceId: string,
): Promise<AppIdentityConfig> {
  const config = await readAppIdentityConfig(db, instanceId);
  if (config.mode === "headers") return config;
  const oidc = await db
    .prepare("SELECT auto_account FROM selfhost_oidc_clients WHERE instance_id=?")
    .bind(instanceId)
    .first<{ auto_account: string }>();
  if (!oidc) return config;
  const policy: AppAutoAccount =
    oidc.auto_account === "email" || oidc.auto_account === "email_local"
      ? oidc.auto_account
      : "none";
  return { ...config, autoAccount: policy };
}

/**
 * What an administrator is told about how an App derives an account from a
 * person's address.
 *
 * It comes from the same effective identity the provisioning and the gateway
 * resolve, and names only what the administrator can act on: the policy and,
 * when one is set, the address domain automatic mapping is limited to. Header
 * names and OIDC client details are not part of it. Null means no automatic
 * account: an administrator links every person by hand.
 */
export interface AppAccountRuleView {
  policy: "email" | "email_local";
  domain: string | null;
}

export async function readAppAccountRule(
  db: D1Database,
  instanceId: string,
): Promise<AppAccountRuleView | null> {
  const identity = await effectiveAppIdentity(db, instanceId);
  if (identity.autoAccount === "none") return null;
  return { policy: identity.autoAccount, domain: identity.autoDomain };
}

/** May this person open this Instance? The gateway's rule, by user id. */
export async function personMayUseInstance(
  db: D1Database,
  instanceId: string,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare(
      `SELECT 1 AS ok FROM compute_instances i
        WHERE i.id=? AND i.status='active' AND i.library_removed_at IS NULL
          AND ${PERSON_MAY_USE_INSTANCE_SQL}`,
    )
    .bind(instanceId, userId, userId, userId)
    .first<{ ok: number }>();
  return row?.ok === 1;
}

async function personIsSuspended(
  db: D1Database,
  userId: string,
): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS suspended FROM selfhost_user_suspensions WHERE user_id=?")
    .bind(userId)
    .first<{ suspended: number }>();
  return row?.suspended === 1;
}

async function personEmail(
  db: D1Database,
  userId: string,
): Promise<{ email: string; name: string | null } | null> {
  return db
    .prepare("SELECT email, name FROM user WHERE id=?")
    .bind(userId)
    .first<{ email: string; name: string | null }>();
}

/**
 * The app account this person resolves to, or null.
 *
 * An explicit link is authoritative; without one only the Instance's
 * automatic policy (narrowed by its auto domain) derives and stores one.
 */
export async function resolvePersonAppAccount(
  db: D1Database,
  input: { instanceId: string; userId: string; config?: AppIdentityConfig },
): Promise<string | null> {
  const user = await personEmail(db, input.userId);
  if (!user) return null;
  const config = input.config ?? (await effectiveAppIdentity(db, input.instanceId));
  try {
    const resolved = await resolveAppAccount(db, {
      instanceId: input.instanceId,
      userId: input.userId,
      email: user.email,
      config,
    });
    return resolved?.account ?? null;
  } catch {
    // A derived account that cannot be stored is no account; the gateway logs
    // the same failure and keeps the App unusable rather than guessing.
    return null;
  }
}

// ── The provisioning record ───────────────────────────────────────────────

export async function readAppProvision(
  db: D1Database,
  instanceId: string,
  userId: string,
): Promise<AppProvisionRecord | null> {
  return db
    .prepare(
      "SELECT instance_id, user_id, status, account, last_error, updated_at FROM selfhost_app_account_provisions WHERE instance_id=? AND user_id=?",
    )
    .bind(instanceId, userId)
    .first<AppProvisionRecord>();
}

async function writeAppProvision(
  db: D1Database,
  input: {
    instanceId: string;
    userId: string;
    status: AppProvisionStatus;
    account: string;
    lastError: string | null;
  },
): Promise<void> {
  await db
    .prepare(
      `INSERT INTO selfhost_app_account_provisions(instance_id,user_id,status,account,last_error,updated_at)
       VALUES (?,?,?,?,?,?)
       ON CONFLICT(instance_id,user_id) DO UPDATE SET
         status=excluded.status, account=excluded.account,
         last_error=excluded.last_error, updated_at=excluded.updated_at`,
    )
    .bind(
      input.instanceId,
      input.userId,
      input.status,
      input.account,
      input.lastError,
      Date.now(),
    )
    .run();
}

/** Every recorded provisioning result of one Instance, by address. */
export async function listAppProvisionsForInstance(
  db: D1Database,
  instanceId: string,
): Promise<AppProvisionRecordView[]> {
  const rows = await db
    .prepare(
      `SELECT p.instance_id, p.user_id, p.status, p.account, p.last_error, p.updated_at,
              u.email AS email
         FROM selfhost_app_account_provisions p
         LEFT JOIN user u ON u.id=p.user_id
        WHERE p.instance_id=? ORDER BY u.email, p.user_id`,
    )
    .bind(instanceId)
    .all<AppProvisionRecordView>();
  return rows.results ?? [];
}

export interface ProvisionOutcome {
  /** "skipped" means there was nothing to do (no access, no account, no path). */
  status: AppProvisionStatus | "skipped";
  account: string | null;
  error: string | null;
  reason?: string;
}

/**
 * Ask the App to create this person's account, and record what happened.
 *
 * This is the one service every access change and every retry calls. It never
 * throws for an App or configuration failure — the record carries the result —
 * because the membership change that led here has already been committed and
 * must not be undone by an unreachable App.
 */
export async function provisionAppAccountForAccess(
  db: D1Database,
  input: {
    instanceId: string;
    userId: string;
    timeoutMs?: number;
    /** A caller that already resolved the identity avoids a second lookup. */
    resolved?: { config: AppIdentityConfig; account: string };
  },
): Promise<ProvisionOutcome> {
  const { instanceId, userId } = input;
  if (!(await personMayUseInstance(db, instanceId, userId)))
    return { status: "skipped", account: null, error: null, reason: "no_access" };
  if (await personIsSuspended(db, userId))
    return {
      status: "skipped",
      account: null,
      error: null,
      reason: "account_suspended",
    };
  let config = input.resolved?.config;
  let account = input.resolved?.account ?? null;
  if (!config) {
    config = await effectiveAppIdentity(db, instanceId);
    if (!config.provisionPath)
      return {
        status: "skipped",
        account: null,
        error: null,
        reason: "no_provision_path",
      };
    account = await resolvePersonAppAccount(db, { instanceId, userId, config });
  }
  if (!config.provisionPath)
    return {
      status: "skipped",
      account: null,
      error: null,
      reason: "no_provision_path",
    };
  if (!account)
    return {
      status: "skipped",
      account: null,
      error: null,
      reason: "no_app_account",
    };
  const user = await personEmail(db, userId);
  const dial = await dialApp(db, {
    instanceId,
    method: "PUT",
    path: config.provisionPath + "/" + encodeURIComponent(account),
    body: { display_name: user?.name ?? null },
    timeoutMs: input.timeoutMs,
  });
  if (!dial.ok) {
    // The App is not serving (or the hop could not be proven): retryable.
    await writeAppProvision(db, {
      instanceId,
      userId,
      status: "pending",
      account,
      lastError: dial.error,
    });
    return { status: "pending", account, error: dial.error };
  }
  if (dial.response.ok) {
    await writeAppProvision(db, {
      instanceId,
      userId,
      status: "provisioned",
      account,
      lastError: null,
    });
    return { status: "provisioned", account, error: null };
  }
  const body = await readAppJson(dial.response);
  const code = appErrorCode(body);
  const transient = dial.response.status >= 500;
  const error = code ?? "http_" + dial.response.status;
  await writeAppProvision(db, {
    instanceId,
    userId,
    status: transient ? "pending" : "failed",
    account,
    lastError: error,
  });
  return {
    status: transient ? "pending" : "failed",
    account,
    error,
  };
}

/** Provision one Instance for a set of people, never failing the caller. */
export async function provisionAppAccountsForInstanceMembers(
  db: D1Database,
  instanceId: string,
  userIds: Iterable<string>,
): Promise<void> {
  for (const userId of [...new Set(userIds)])
    await provisionAppAccountForAccess(db, { instanceId, userId }).catch(
      () => undefined,
    );
}

/** Provision every current member of a team the Instance was just shared with. */
export async function provisionAppAccountsForOrganizationShare(
  db: D1Database,
  instanceId: string,
  organizationId: string,
): Promise<void> {
  const members = await db
    .prepare("SELECT userId FROM member WHERE organizationId=? ORDER BY userId")
    .bind(organizationId)
    .all<{ userId: string }>();
  await provisionAppAccountsForInstanceMembers(
    db,
    instanceId,
    members.results.map((row) => row.userId),
  );
}

/** Provision one person on every Instance shared with the team they just joined. */
export async function provisionAppAccountsForTeamJoin(
  db: D1Database,
  userId: string,
  organizationId: string,
): Promise<void> {
  const instances = await db
    .prepare(
      "SELECT instance_id FROM compute_instance_organizations WHERE organization_id=? ORDER BY instance_id",
    )
    .bind(organizationId)
    .all<{ instance_id: string }>();
  for (const row of instances.results)
    await provisionAppAccountForAccess(db, {
      instanceId: row.instance_id,
      userId,
    }).catch(() => undefined);
}

/** Provision one person on every current team they belong to (a new account's --org list). */
export async function provisionAppAccountsForPersonTeams(
  db: D1Database,
  userId: string,
): Promise<void> {
  const teams = await db
    .prepare("SELECT organizationId FROM member WHERE userId=? ORDER BY organizationId")
    .bind(userId)
    .all<{ organizationId: string }>();
  for (const team of teams.results)
    await provisionAppAccountsForTeamJoin(db, userId, team.organizationId);
}

/** Provision one person on a set of Instances (a new account's --app list). */
export async function provisionAppAccountsForPersonApps(
  db: D1Database,
  userId: string,
  instanceIds: Iterable<string>,
): Promise<void> {
  for (const instanceId of [...new Set(instanceIds)])
    await provisionAppAccountForAccess(db, { instanceId, userId }).catch(
      () => undefined,
    );
}

/**
 * The retry an App-open performs: only when the App provisions accounts and
 * the person's record is not already provisioned, and no more than once a
 * minute so a dead Runner is not dialled on every request.
 */
export async function retryAppProvisionOnOpen(
  db: D1Database,
  input: { instanceId: string; userId: string },
): Promise<void> {
  if (!runtime) return;
  const record = await readAppProvision(db, input.instanceId, input.userId);
  if (record?.status === "provisioned") return;
  if (record && Date.now() - Number(record.updated_at) < OPEN_RETRY_INTERVAL_MS)
    return;
  await provisionAppAccountForAccess(db, {
    ...input,
    timeoutMs: APP_CALL_READ_TIMEOUT_MS,
  });
}

export interface RetrySummary {
  instance_id: string;
  attempted: number;
  provisioned: number;
  pending: number;
  failed: number;
  results: {
    user_id: string;
    email: string | null;
    outcome: AppProvisionStatus | "skipped";
    account: string | null;
    last_error: string | null;
  }[];
}

/** Retry every outstanding record of one Instance (the host CLI's command). */
export async function retryAppProvisionsForInstance(
  db: D1Database,
  instanceId: string,
): Promise<RetrySummary> {
  const instance = await db
    .prepare("SELECT id FROM compute_instances WHERE id=?")
    .bind(instanceId)
    .first<{ id: string }>();
  if (!instance)
    throw new AppAccountError(
      "instance_not_found",
      404,
      "No Instance " + instanceId,
    );
  const rows = await db
    .prepare(
      `SELECT p.user_id, p.account, p.last_error, u.email AS email
         FROM selfhost_app_account_provisions p
         LEFT JOIN user u ON u.id=p.user_id
        WHERE p.instance_id=? AND p.status<>'provisioned'
        ORDER BY p.user_id`,
    )
    .bind(instanceId)
    .all<{
      user_id: string;
      account: string;
      last_error: string | null;
      email: string | null;
    }>();
  const summary: RetrySummary = {
    instance_id: instanceId,
    attempted: 0,
    provisioned: 0,
    pending: 0,
    failed: 0,
    results: [],
  };
  for (const row of rows.results) {
    summary.attempted += 1;
    // A suspension whose revocation could not reach the App is retried here
    // first: the passwords stay valid until that DELETE succeeds.
    if ((row.last_error ?? "").startsWith(REVOKE_ERROR_PREFIX)) {
      const revoked = await revokePersonAppPasswords(db, {
        instanceId,
        userId: row.user_id,
        account: row.account,
      });
      if (!revoked.ok) {
        summary.failed += 1;
        summary.results.push({
          user_id: row.user_id,
          email: row.email,
          outcome: "failed",
          account: row.account,
          last_error: REVOKE_ERROR_PREFIX + revoked.error,
        });
        continue;
      }
      // The revocation is done. The account itself still exists, so the record
      // converges without re-creating anything when the person is suspended.
      await writeAppProvision(db, {
        instanceId,
        userId: row.user_id,
        status: "provisioned",
        account: row.account,
        lastError: null,
      });
      summary.provisioned += 1;
      summary.results.push({
        user_id: row.user_id,
        email: row.email,
        outcome: "provisioned",
        account: row.account,
        last_error: null,
      });
      continue;
    }
    const outcome = await provisionAppAccountForAccess(db, {
      instanceId,
      userId: row.user_id,
    });
    const status = outcome.status === "skipped" ? "pending" : outcome.status;
    summary[status] += 1;
    summary.results.push({
      user_id: row.user_id,
      email: row.email,
      outcome: outcome.status,
      account: outcome.account ?? row.account,
      last_error: outcome.error,
    });
  }
  return summary;
}

// ── Suspension: revoke every app password ─────────────────────────────────

/** The account a suspended person still holds on one App, or null. */
async function accountForRevocation(
  db: D1Database,
  instanceId: string,
  userId: string,
  config: AppIdentityConfig,
): Promise<string | null> {
  const linked = await db
    .prepare(
      "SELECT account FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
    )
    .bind(instanceId, userId)
    .first<{ account: string }>();
  if (linked) return linked.account;
  // Never derive a new link for somebody who could not open the App anyway.
  if (!(await personMayUseInstance(db, instanceId, userId))) return null;
  return resolvePersonAppAccount(db, { instanceId, userId, config });
}

async function revokePersonAppPasswords(
  db: D1Database,
  input: { instanceId: string; userId: string; account: string },
): Promise<{ ok: true } | { ok: false; error: string }> {
  const config = await readAppIdentityConfig(db, input.instanceId);
  if (!config.provisionPath) return { ok: true };
  const dial = await dialApp(db, {
    instanceId: input.instanceId,
    method: "DELETE",
    path:
      config.provisionPath +
      "/" +
      encodeURIComponent(input.account) +
      "/app-passwords",
    accountHeader: { name: config.accountHeader, account: input.account },
    timeoutMs: APP_CALL_READ_TIMEOUT_MS,
  });
  if (!dial.ok) return { ok: false, error: dial.error };
  if (dial.response.ok) {
    await dial.response.body?.cancel().catch(() => undefined);
    return { ok: true };
  }
  const body = await readAppJson(dial.response);
  return { ok: false, error: appErrorCode(body) ?? "http_" + dial.response.status };
}

/**
 * End one person's app passwords on one App and keep their provisioning record
 * in step. The account itself stays: only the protocol credentials end. An App
 * that cannot be reached is recorded under "revoke:" exactly as a suspension
 * records it, so `provision-app-accounts` retries the same outstanding
 * revocation for both causes.
 */
async function endAppPasswordsOnApp(
  db: D1Database,
  input: { instanceId: string; userId: string; account: string },
): Promise<{ ok: true } | { ok: false; error: string }> {
  const revoked = await revokePersonAppPasswords(db, input);
  if (revoked.ok) {
    // The account itself is intact; only the passwords are gone.
    const existing = await readAppProvision(db, input.instanceId, input.userId);
    if (existing)
      await writeAppProvision(db, {
        instanceId: input.instanceId,
        userId: input.userId,
        status: "provisioned",
        account: input.account,
        lastError: null,
      });
  } else {
    await writeAppProvision(db, {
      instanceId: input.instanceId,
      userId: input.userId,
      status: "failed",
      account: input.account,
      lastError: REVOKE_ERROR_PREFIX + revoked.error,
    });
  }
  return revoked;
}

/**
 * End the protocol credentials a suspended person issued for every App that
 * provisions accounts. Best-effort: a failure is recorded as "revoke:<code>"
 * and retried by `provision-app-accounts`, because a password that outlives
 * the suspension is exactly what this call exists to prevent.
 */
export async function revokeAppPasswordsForSuspendedAccount(
  db: D1Database,
  userId: string,
): Promise<void> {
  if (!runtime) return;
  const instances = await db
    .prepare(
      "SELECT instance_id FROM selfhost_app_identity WHERE provision_path IS NOT NULL ORDER BY instance_id",
    )
    .all<{ instance_id: string }>();
  for (const row of instances.results) {
    try {
      const config = await readAppIdentityConfig(db, row.instance_id);
      if (!config.provisionPath) continue;
      const account = await accountForRevocation(
        db,
        row.instance_id,
        userId,
        config,
      );
      if (!account) continue;
      // The account itself is intact; only the passwords are gone. The record
      // carries the outcome, including the "revoke:" code the retry reads.
      await endAppPasswordsOnApp(db, {
        instanceId: row.instance_id,
        userId,
        account,
      });
    } catch {
      // One broken Instance must not stop the others; the person is already
      // suspended and the remaining Apps still need their passwords revoked.
    }
  }
}

// ── Losing access: end the app passwords it had let them issue ────────────

/** One person whose app passwords an access change ended on one App. */
export interface AppPasswordRevocation {
  instance_id: string;
  user_id: string;
  email: string | null;
  account: string;
}

/** A revocation the App could not answer; the CLI retry still owes it. */
export interface AppPasswordRevocationPending extends AppPasswordRevocation {
  /** The App's own error code, or why it could not be reached. */
  error: string;
  /** The value recorded as the provisioning row's `last_error`. */
  last_error: string;
}

export interface AppPasswordRevocationSummary {
  /** The App answered; these protocol credentials are gone. */
  revoked: AppPasswordRevocation[];
  /** The App could not be asked; `provision-app-accounts` retries these. */
  pending: AppPasswordRevocationPending[];
}

/**
 * The membership or sharing change that may have taken an App away.
 *
 * Each names a route the change could have removed, never the people it did
 * lock out: admission is re-read after the change, so somebody who keeps the
 * Instance by another route (its owner, a direct membership, another share)
 * keeps their passwords.
 */
export type AppAccessChange =
  | { kind: "instance-member-removed"; instanceId: string; userId: string }
  | {
      kind: "organization-member-removed";
      organizationId: string;
      userId: string;
    }
  | {
      kind: "organization-unshared";
      instanceId: string;
      organizationId: string;
    };

/**
 * End the app passwords an access change stranded.
 *
 * Called after the change has committed, never instead of it. For each
 * affected (Instance, person) the admission rule the gateway and the OpenID
 * Provider use (`PERSON_MAY_USE_INSTANCE_SQL`) is asked again: only somebody
 * who may no longer use the Instance loses their protocol credentials, and
 * only an App that provisions accounts is dialled at all. The account itself
 * stays on the App, so a person who regains access starts from new passwords
 * rather than old ones.
 *
 * Best-effort with the suspension's own retry semantics: an unreachable App is
 * recorded as "revoke:<code>" and retried by `provision-app-accounts`, while
 * the membership change that led here has already been committed.
 */
export async function revokeAppPasswordsForAccessChange(
  db: D1Database,
  change: AppAccessChange,
): Promise<AppPasswordRevocationSummary> {
  const summary: AppPasswordRevocationSummary = { revoked: [], pending: [] };
  if (!runtime) return summary;
  const pairs: { instanceId: string; userId: string }[] = [];
  if (change.kind === "instance-member-removed") {
    pairs.push({ instanceId: change.instanceId, userId: change.userId });
  } else if (change.kind === "organization-member-removed") {
    // Every App shared with the organization the person just left may have
    // been their only route into it. Apps that provision nobody are filtered
    // out below, before any dial.
    const shared = await db
      .prepare(
        "SELECT instance_id FROM compute_instance_organizations WHERE organization_id=? ORDER BY instance_id",
      )
      .bind(change.organizationId)
      .all<{ instance_id: string }>();
    for (const row of shared.results)
      pairs.push({ instanceId: row.instance_id, userId: change.userId });
  } else {
    // Unsharing took the organization's route away from its current members;
    // direct members and the owner are filtered out by the re-read below.
    const members = await db
      .prepare("SELECT userId FROM member WHERE organizationId=? ORDER BY userId")
      .bind(change.organizationId)
      .all<{ userId: string }>();
    for (const row of members.results)
      pairs.push({ instanceId: change.instanceId, userId: row.userId });
  }
  for (const pair of pairs) {
    try {
      // Only an App that provisions accounts holds app passwords.
      const config = await readAppIdentityConfig(db, pair.instanceId);
      if (!config.provisionPath) continue;
      // The change is committed: ask the single admission rule again. Somebody
      // who keeps the Instance by another route keeps their passwords.
      if (await personMayUseInstance(db, pair.instanceId, pair.userId))
        continue;
      const linked = await db
        .prepare(
          "SELECT account FROM selfhost_app_accounts WHERE instance_id=? AND user_id=?",
        )
        .bind(pair.instanceId, pair.userId)
        .first<{ account: string }>();
      // No linked account means this App never made one for them, so it never
      // issued them a protocol credential either.
      if (!linked) continue;
      const revoked = await endAppPasswordsOnApp(db, {
        instanceId: pair.instanceId,
        userId: pair.userId,
        account: linked.account,
      });
      const user = await personEmail(db, pair.userId);
      const entry: AppPasswordRevocation = {
        instance_id: pair.instanceId,
        user_id: pair.userId,
        email: user?.email ?? null,
        account: linked.account,
      };
      if (revoked.ok) summary.revoked.push(entry);
      else
        summary.pending.push({
          ...entry,
          error: revoked.error,
          last_error: REVOKE_ERROR_PREFIX + revoked.error,
        });
    } catch {
      // One broken Instance must not stop the others; the membership change is
      // already committed and the remaining Apps still need their credentials
      // ended.
    }
  }
  return summary;
}

// ── The person's own app passwords ────────────────────────────────────────

export interface AppPasswordInput {
  description: string;
  expires_at?: string | null;
}

export interface AppPasswordView {
  id: string;
  description: string;
  created_at: string;
  expires_at: string | null;
}

async function requirePersonApp(
  db: D1Database,
  userId: string,
  instanceId: string,
): Promise<{ config: AppIdentityConfig; account: string }> {
  if (!(await personMayUseInstance(db, instanceId, userId)))
    throw new AppAccountError("app_not_available", 404);
  const config = await effectiveAppIdentity(db, instanceId);
  if (!config.provisionPath)
    throw new AppAccountError("app_passwords_unsupported", 409);
  const account = await resolvePersonAppAccount(db, {
    instanceId,
    userId,
    config,
  });
  if (!account) throw new AppAccountError("app_not_available", 404);
  return { config, account };
}

function appPath(config: AppIdentityConfig, account: string, suffix = ""): string {
  return (
    config.provisionPath +
    "/" +
    encodeURIComponent(account) +
    "/app-passwords" +
    suffix
  );
}

/** The App could not be reached or did not answer the contract. */
function appUnreachable(): AppAccountError {
  return new AppAccountError("app_unreachable", 502);
}

export async function listAppPasswordsForPerson(
  db: D1Database,
  userId: string,
  instanceId: string,
): Promise<{ app_passwords: AppPasswordView[] }> {
  const { config, account } = await requirePersonApp(db, userId, instanceId);
  const dial = await dialApp(db, {
    instanceId,
    method: "GET",
    path: appPath(config, account),
    accountHeader: { name: config.accountHeader, account },
  });
  if (!dial.ok) throw appUnreachable();
  const body = await readAppJson(dial.response);
  if (!dial.response.ok) {
    const code = appErrorCode(body);
    throw new AppAccountError(
      code ?? "app_unreachable",
      code ? dial.response.status : 502,
    );
  }
  if (
    body === null ||
    typeof body !== "object" ||
    !Array.isArray((body as { app_passwords?: unknown }).app_passwords)
  )
    throw new AppAccountError("app_unreachable", 502);
  return body as { app_passwords: AppPasswordView[] };
}

export async function createAppPasswordForPerson(
  db: D1Database,
  userId: string,
  instanceId: string,
  input: AppPasswordInput,
): Promise<unknown> {
  const { config, account } = await requirePersonApp(db, userId, instanceId);
  const expires =
    input.expires_at === undefined || input.expires_at === null
      ? null
      : input.expires_at;
  const dial = await dialApp(db, {
    instanceId,
    method: "POST",
    path: appPath(config, account),
    body: {
      description: input.description,
      ...(expires === null ? {} : { expires_at: expires }),
    },
    accountHeader: { name: config.accountHeader, account },
  });
  if (!dial.ok) throw appUnreachable();
  const body = await readAppJson(dial.response);
  if (!dial.response.ok) {
    const code = appErrorCode(body);
    throw new AppAccountError(
      code ?? "app_unreachable",
      code ? dial.response.status : 502,
    );
  }
  // The only response that carries the secret: it is forwarded to the person
  // and never stored or logged by Ato.
  if (body === null) throw new AppAccountError("app_unreachable", 502);
  return body;
}

export async function deleteAppPasswordForPerson(
  db: D1Database,
  userId: string,
  instanceId: string,
  appPasswordId: string,
): Promise<void> {
  const { config, account } = await requirePersonApp(db, userId, instanceId);
  const dial = await dialApp(db, {
    instanceId,
    method: "DELETE",
    path: appPath(config, account, "/" + encodeURIComponent(appPasswordId)),
    accountHeader: { name: config.accountHeader, account },
  });
  if (!dial.ok) throw appUnreachable();
  if (!dial.response.ok) {
    const body = await readAppJson(dial.response);
    const code = appErrorCode(body);
    throw new AppAccountError(
      code ?? "app_unreachable",
      code ? dial.response.status : 502,
    );
  }
  await dial.response.body?.cancel().catch(() => undefined);
}

// ── Discovery: what /v1/selfhost/me says about each App ──────────────────

export interface ProtocolEndpoint {
  name: string;
  host: string;
  port: number;
}

export interface PersonAppAccess {
  app_account: string | null;
  app_passwords: boolean;
  /** The published fixed TCP ports of the App, when the policy names them. */
  protocol_endpoints: ProtocolEndpoint[];
}

/**
 * The published fixed TCP ports of one Instance.
 *
 * The network policy `configure-network` / `transfer-network` install is
 * readable: `instance_tcp_allocations` names each declared internal Port and
 * its public port, and the Runner that owns it has a public base URL. An
 * allocation whose Runner has no base URL names no reachable endpoint and is
 * left out rather than guessed at.
 */
async function readProtocolEndpoints(
  db: D1Database,
  instanceId: string,
): Promise<ProtocolEndpoint[]> {
  const rows = await db
    .prepare(
      `SELECT a.port_id AS name, a.port AS port, d.public_base_url AS base
         FROM instance_tcp_allocations a
         LEFT JOIN runner_devices d ON d.id=a.runner_id
        WHERE a.compute_instance_id=? AND a.status='allocated'
        ORDER BY a.port_id, a.port`,
    )
    .bind(instanceId)
    .all<{ name: string; port: number; base: string | null }>();
  const endpoints: ProtocolEndpoint[] = [];
  for (const row of rows.results) {
    if (!row.base) continue;
    try {
      const url = new URL(row.base);
      endpoints.push({
        name: row.name,
        host: url.hostname,
        port: Number(row.port),
      });
    } catch {
      // A base URL that does not parse names no endpoint.
    }
  }
  return endpoints;
}

/**
 * The App-related part of each Library entry /v1/selfhost/me returns.
 *
 * Reading /me is also one of the retry paths: an Instance whose provisioning
 * record is not provisioned is attempted here, so a Harness that starts an
 * account (or a person checking their profile) heals a pending mailbox.
 */
export async function readPersonAppAccess(
  db: D1Database,
  userId: string,
  instanceIds: Iterable<string>,
): Promise<Map<string, PersonAppAccess>> {
  const access = new Map<string, PersonAppAccess>();
  for (const instanceId of instanceIds) {
    const config = await effectiveAppIdentity(db, instanceId);
    const protocol_endpoints = await readProtocolEndpoints(db, instanceId);
    const account = await resolvePersonAppAccount(db, {
      instanceId,
      userId,
      config,
    });
    if (config.provisionPath && account) {
      const record = await readAppProvision(db, instanceId, userId);
      if (record?.status !== "provisioned") {
        await provisionAppAccountForAccess(db, {
          instanceId,
          userId,
          timeoutMs: APP_CALL_READ_TIMEOUT_MS,
          resolved: { config, account },
        }).catch(() => undefined);
      }
    }
    access.set(instanceId, {
      app_account: account,
      app_passwords: config.provisionPath !== null && account !== null,
      protocol_endpoints,
    });
  }
  return access;
}
