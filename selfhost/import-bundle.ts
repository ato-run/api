/**
 * The host administrator's `import-bundle`.
 *
 * Installing a validated `.capsule` as somebody's App is one implementation:
 * the handler the owner's own `POST /v1/capsule-bundles/:bundleId/import-app`
 * route serves. The CLI has no HTTP request and no owner session, so it runs
 * that same handler in this process behind a context that names the owner —
 * the same checks, the same rows, the same Runner dispatch. This module only
 * decides the arguments the owner's browser would have chosen (the default
 * Derivation, the Runner, the Bindings) and then waits for the import to reach
 * a terminal state by reading the owned import through the route that reads it.
 *
 * Nothing here ever prints a Binding value.
 */
import { randomUUID } from "node:crypto";

import { zValidator } from "@hono/zod-validator";
import { eq } from "drizzle-orm";
import { Hono } from "hono";

import type { AppEnv, Bindings } from "../src/bindings";
import { createDb } from "../src/db";
import { capsuleBundles } from "../src/db/schema";
import {
  getPortableApplication,
  importPortableApplication,
} from "../src/routes/capsule_bundles";
import {
  portableApplicationImportSchema,
  portableBundleVerificationReportSchema,
  type PortableBundleVerificationReport,
  type PortablePlacement,
} from "../src/services/capsule_bundle";
import { PORTABLE_ATTEMPT_DEADLINE_MS } from "../src/services/portable_attempt_lifecycle";

/** How often the wait re-reads the import. */
const IMPORT_POLL_INTERVAL_MS = 1_000;
/** The wait bound when the import has not recorded its own attempt deadline. */
const IMPORT_WAIT_FALLBACK_MS = PORTABLE_ATTEMPT_DEADLINE_MS;

/** What `import-bundle` prints: the Instance the App lives in, the status the
 *  Library will show, and the URL this installation serves the App on. */
export type ImportedBundle = {
  instance_id: string;
  status: string;
  route: string;
};

/** Everything `import-bundle` knows before it asks the import handler. */
export type HostImportInput = {
  ownerUserId: string;
  ownerEmail: string;
  bundleId: string;
  /** A Derivation the operator chose; the bundle's first route otherwise. */
  derivationRef?: string;
  /** The Runner to run a dynamic route on; the owner's only Runner otherwise. */
  runnerId?: string;
  bindings: Record<string, string>;
};

type ImportInstance = {
  instance_id: string;
  status: string;
  app_url: string;
};

type ImportPayload = {
  error?: string;
  binding_id?: string;
  import_request?: { request_id: string; status: string };
  import?: {
    selected_derivation_ref: string;
    verification_status: string;
    run_id: string | null;
    lease_id: string | null;
    attempt_deadline_at: string | null;
    surface: { status: string; reason?: string } | null;
    instance: ImportInstance | null;
  };
};

type ImportCall = { status: number; payload: ImportPayload };

type WaitOutcome =
  | { kind: "ready"; instance: ImportInstance }
  | { kind: "failed"; reason: string }
  | { kind: "waiting" };

/**
 * The owner's own routes, mounted in the CLI process with a context that says
 * who the caller is. The handlers are the ones the HTTP listener serves; only
 * the session they would have resolved is replaced by the operator naming the
 * owner.
 */
function ownerImportApp(owner: { id: string; email: string }) {
  const app = new Hono<AppEnv>();
  app.use("*", async (c, next) => {
    c.set("user", {
      id: owner.id,
      email: owner.email,
      name: null,
      image: null,
    });
    c.set("session", {
      id: "selfhost-import-bundle",
      userId: owner.id,
      token: "",
      expiresAt: new Date(Date.now() + 60_000),
    });
    c.set("orgMember", null);
    await next();
  });
  app.post(
    "/:bundleId/import-app",
    zValidator("json", portableApplicationImportSchema),
    importPortableApplication,
  );
  app.get("/:bundleId/import-app", getPortableApplication);
  return app;
}

async function payloadOf(response: Response): Promise<ImportPayload> {
  const body: unknown = await response.json().catch(() => null);
  return body && typeof body === "object" ? (body as ImportPayload) : {};
}

async function callImport(
  app: Hono<AppEnv>,
  env: Bindings,
  method: "GET" | "POST",
  path: string,
  idempotencyKey: string,
  body?: unknown,
): Promise<ImportCall> {
  const response = await app.request(
    path,
    {
      method,
      headers: {
        "content-type": "application/json",
        "idempotency-key": idempotencyKey,
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    },
    env,
  );
  return { status: response.status, payload: await payloadOf(response) };
}

/** The import handler's own refusal: its code, never a Binding value. */
function refusalOf(call: ImportCall): string | null {
  if (call.payload.error)
    return call.payload.binding_id
      ? call.payload.error + " (" + call.payload.binding_id + ")"
      : call.payload.error;
  return call.status >= 400 ? "http_status_" + call.status : null;
}

/**
 * Ready, failed or still moving. A Static Web App is served by the
 * Coordinator itself, so it has no Run to observe and its surface is ready as
 * soon as the Instance is active; a dynamic route is ready once the Contract
 * verification has passed.
 */
function outcomeOf(payload: ImportPayload): WaitOutcome {
  const imported = payload.import;
  const instance = imported?.instance;
  if (!imported || !instance) return { kind: "waiting" };
  if (imported.verification_status === "failed")
    return { kind: "failed", reason: "verification failed" };
  if (instance.status === "failed" || instance.status === "deleted")
    return { kind: "failed", reason: "the Instance is " + instance.status };
  if (imported.verification_status === "verified")
    return { kind: "ready", instance };
  if (
    !imported.run_id &&
    !imported.lease_id &&
    imported.surface?.status === "ready"
  )
    return { kind: "ready", instance };
  return { kind: "waiting" };
}

/** The import's own attempt deadline, stamped by the handler, when present. */
function deadlineOf(payload: ImportPayload, fallback: number): number {
  const recorded = payload.import?.attempt_deadline_at;
  const parsed = recorded ? Date.parse(recorded) : Number.NaN;
  return Number.isFinite(parsed) ? parsed : fallback;
}

function sleep(ms: number): Promise<void> {
  return new Promise((done) => setTimeout(done, ms));
}

function reportOf(
  bundleId: string,
  validatorReportJson: string | null,
): PortableBundleVerificationReport {
  if (!validatorReportJson)
    throw new Error("Bundle " + bundleId + " has no validator report");
  let value: unknown;
  try {
    value = JSON.parse(validatorReportJson);
  } catch {
    throw new Error(
      "Bundle " + bundleId + " has an unreadable validator report",
    );
  }
  const parsed = portableBundleVerificationReportSchema.safeParse(value);
  if (!parsed.success)
    throw new Error("Bundle " + bundleId + " has an invalid validator report");
  return parsed.data;
}

/** The first portable route is the default Derivation, as a browser import
 *  selects one; an operator-chosen Derivation must be declared by the bundle. */
function derivationOf(
  bundleId: string,
  report: PortableBundleVerificationReport,
  requested: string | undefined,
): string {
  if (requested) {
    if (!report.derivation_refs.includes(requested))
      throw new Error(
        "Bundle " + bundleId + " does not declare derivation " + requested,
      );
    return requested;
  }
  return report.routes[0]?.derivation_ref ?? report.derivation_refs[0];
}

function realizationOf(
  report: PortableBundleVerificationReport,
  derivationRef: string,
): string | null {
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === derivationRef,
  );
  return (
    route?.realization ??
    (derivationRef === report.static_derivation_ref ? "static_web" : null)
  );
}

/**
 * The placement a browser would have chosen: a Static Web route is served by
 * the Coordinator, every other route runs on one of the owner's Runners. The
 * owner's only Runner is used when the operator does not name one.
 */
async function placementFor(
  env: Bindings,
  input: HostImportInput,
  realization: string,
): Promise<PortablePlacement> {
  if (realization === "static_web") return { kind: "managed" };
  if (input.runnerId) {
    const known = await env.DB.prepare(
      `SELECT id FROM runner_devices
        WHERE id=?1 AND user_id=?2 AND management_kind='user_managed'
          AND status='active' AND archived_at IS NULL AND revoked_at IS NULL`,
    )
      .bind(input.runnerId, input.ownerUserId)
      .first<{ id: string }>();
    if (!known)
      throw new Error(
        "Runner " +
          input.runnerId +
          " is not a connected Runner of " +
          input.ownerEmail,
      );
    return { kind: "user_runner", runner_id: input.runnerId };
  }
  const runners = await env.DB.prepare(
    `SELECT id FROM runner_devices
      WHERE user_id=?1 AND management_kind='user_managed'
        AND status='active' AND archived_at IS NULL AND revoked_at IS NULL
      ORDER BY created_at, id`,
  )
    .bind(input.ownerUserId)
    .all<{ id: string }>();
  if (runners.results.length === 1)
    return { kind: "user_runner", runner_id: runners.results[0].id };
  if (runners.results.length === 0)
    throw new Error(
      "The route runs on a Runner and " +
        input.ownerEmail +
        " has none; pass --runner RUNNER_ID",
    );
  throw new Error(
    input.ownerEmail +
      " has " +
      runners.results.length +
      " Runners; pass --runner RUNNER_ID",
  );
}

/**
 * Install one validated bundle as the owner's App through the same import
 * handler the owner's HTTP route serves, and wait for its terminal state.
 */
export async function importCapsuleBundleForOwner(
  env: Bindings,
  input: HostImportInput,
): Promise<ImportedBundle> {
  const [bundle] = await createDb(env.DB)
    .select()
    .from(capsuleBundles)
    .where(eq(capsuleBundles.id, input.bundleId))
    .limit(1);
  if (!bundle) throw new Error("No bundle " + input.bundleId);
  if (bundle.ownerUserId !== input.ownerUserId)
    throw new Error("Bundle " + input.bundleId + " belongs to another account");
  if (bundle.validationStatus !== "ready")
    throw new Error(
      "Bundle " +
        input.bundleId +
        " is " +
        bundle.validationStatus +
        ", not ready for import",
    );
  const report = reportOf(input.bundleId, bundle.validatorReportJson);
  const derivationRef = derivationOf(
    input.bundleId,
    report,
    input.derivationRef,
  );
  const realization = realizationOf(report, derivationRef);
  if (!realization)
    throw new Error(
      "Derivation " + derivationRef + " has no hostable route in this bundle",
    );
  const placement = await placementFor(env, input, realization);

  // Operators are not retried automatically, and every run is an install of
  // its own: a fresh idempotency key makes each invocation admit one import.
  const idempotencyKey = randomUUID();
  const app = ownerImportApp({
    id: input.ownerUserId,
    email: input.ownerEmail,
  });
  const startedAt = Date.now();
  const fallbackDeadline = startedAt + IMPORT_WAIT_FALLBACK_MS;

  let call = await callImport(
    app,
    env,
    "POST",
    "/" + input.bundleId + "/import-app",
    idempotencyKey,
    {
      derivation_ref: derivationRef,
      placement,
      bindings: input.bindings,
      start: true,
    },
  );
  for (;;) {
    const refused = refusalOf(call);
    if (refused) throw new Error("Import refused: " + refused);
    const outcome = outcomeOf(call.payload);
    if (outcome.kind === "ready")
      return {
        instance_id: outcome.instance.instance_id,
        status: outcome.instance.status,
        route: outcome.instance.app_url,
      };
    if (outcome.kind === "failed")
      throw new Error("Import failed: " + outcome.reason);
    if (Date.now() >= deadlineOf(call.payload, fallbackDeadline))
      throw new Error(
        "Timed out waiting for the import to reach a terminal state",
      );
    await sleep(IMPORT_POLL_INTERVAL_MS);
    // A recovery read: it advances nothing and never retries a failed attempt,
    // exactly the read the owner's browser makes while it waits.
    call = await callImport(
      app,
      env,
      "GET",
      "/" + input.bundleId + "/import-app?reconcile_only=1",
      idempotencyKey,
    );
  }
}
