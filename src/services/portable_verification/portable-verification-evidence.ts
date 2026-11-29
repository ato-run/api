/**
 * Publication evidence for the two conditions the Contract receipt cannot
 * carry: that the Run's slot ingress actually enforces the app-proxy
 * assertion, and that a verifier actually operated the application.
 *
 * Both records hang off the SAME `portable_application_verification_jobs`
 * attempt that produced the accepted receipt, so an attempt's evidence can
 * never be read as another attempt's. Every row stores
 * `sha256(canonical evidence_json)` and is re-hashed on read: a row edited
 * after write is refused instead of trusted.
 *
 * Nothing here invents a second publication pipeline. The gate lives inside
 * `validatePortablePublication`, next to the existing definition checks.
 */

import { z } from "zod";
import { ulid } from "ulid";
import { canonicalJson, sha256Digest } from "../static_web/contract";
import { CurationError } from "./errors";
import type { PortableDefinition } from "../portable_definition";

const sha256Ref = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const boundedId = z.string().min(1).max(128);
const typedCode = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);

/** The steps a verifier must actually perform. Ids only — the evidence never
 * carries an item value, a search term, a credential or an address. */
export const PORTABLE_OPERATION_STEP_IDS = [
  "create",
  "edit",
  "search",
  "reopen",
  "restart_reacquire",
] as const;
export type PortableOperationStepId =
  (typeof PORTABLE_OPERATION_STEP_IDS)[number];

export const PORTABLE_INGRESS_CHECK_IDS = [
  "unasserted_direct",
  "api_assertion",
  "tampered_assertion",
  "expired_assertion",
  "other_lease_assertion",
] as const;
export type PortableIngressCheckId =
  (typeof PORTABLE_INGRESS_CHECK_IDS)[number];

export const PORTABLE_EVIDENCE_KINDS = [
  "ingress_protection",
  "operation",
] as const;
export type PortableEvidenceKind = (typeof PORTABLE_EVIDENCE_KINDS)[number];

export const PORTABLE_EVIDENCE_STATUSES = [
  "passed",
  "failed",
  "not_applicable",
] as const;
export type PortableEvidenceStatus =
  (typeof PORTABLE_EVIDENCE_STATUSES)[number];

const stepResultSchema = z
  .object({
    id: z.enum(PORTABLE_OPERATION_STEP_IDS),
    status: z.enum(["passed", "failed"]),
    code: typedCode.optional(),
  })
  .strict();

/** What an authenticated verification executor submits. */
export const portableOperationEvidenceInputSchema = z
  .object({
    bundle_sha256: sha256Ref,
    run_id: boundedId,
    lease_id: boundedId,
    runner_id: boundedId,
    runner_build: z.string().trim().min(1).max(128),
    steps: z.array(stepResultSchema).max(8),
  })
  .strict()
  .superRefine((value, context) => {
    const seen = new Set<string>();
    for (const step of value.steps) {
      if (seen.has(step.id))
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: `duplicate step ${step.id}`,
        });
      seen.add(step.id);
    }
    if (value.steps.length !== PORTABLE_OPERATION_STEP_IDS.length)
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "every declared step must be reported exactly once",
      });
    for (const id of PORTABLE_OPERATION_STEP_IDS)
      if (!seen.has(id))
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: `missing step ${id}`,
        });
  });
export type PortableOperationEvidenceInput = z.infer<
  typeof portableOperationEvidenceInputSchema
>;

/** Stored form. Step ids, outcomes and typed codes only. */
export const portableOperationEvidenceDocumentSchema = z
  .object({
    schema: z.literal("ato.portable-operation-evidence/1"),
    bundle_sha256: sha256Ref,
    run_id: boundedId,
    lease_id: boundedId,
    runner_id: boundedId,
    runner_build: z.string().min(1).max(128),
    steps: z.array(stepResultSchema).min(1).max(8),
    outcome: z.enum(["passed", "failed"]),
  })
  .strict();
export type PortableOperationEvidenceDocument = z.infer<
  typeof portableOperationEvidenceDocumentSchema
>;

const ingressCheckSchema = z
  .object({
    id: z.enum(PORTABLE_INGRESS_CHECK_IDS),
    outcome: z.enum(["passed", "failed", "not_run"]),
    observed_status: z.number().int().min(100).max(599).nullable(),
    code: typedCode.optional(),
  })
  .strict();

/** Stored form of the active ingress probe. The probed origin is recorded as a
 * digest, never as a hostname or address. */
export const portableIngressEvidenceDocumentSchema = z
  .object({
    schema: z.literal("ato.portable-ingress-protection-evidence/1"),
    run_id: boundedId,
    lease_id: boundedId,
    runner_id: boundedId,
    ingress_sha256: sha256Ref.nullable(),
    surface_class: z.enum(["public_ingress", "proxy_authenticated"]),
    checks: z.array(ingressCheckSchema).max(5),
    outcome: z.enum(["passed", "failed", "not_applicable"]),
  })
  .strict()
  .superRefine((document, context) => {
    const ids = document.checks.map((entry) => entry.id);
    if (document.outcome === "not_applicable") {
      // An explicit "there was nothing to probe", never a skipped probe.
      if (
        document.checks.length !== 0 ||
        document.surface_class !== "proxy_authenticated"
      )
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: "not_applicable states no checks on a proxy surface",
        });
      return;
    }
    if (
      document.surface_class !== "public_ingress" ||
      ids.length !== PORTABLE_INGRESS_CHECK_IDS.length ||
      new Set(ids).size !== ids.length ||
      PORTABLE_INGRESS_CHECK_IDS.some((id) => !ids.includes(id))
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "every ingress check is probed exactly once",
      });
    const allPassed = document.checks.every(
      (entry) => entry.outcome === "passed",
    );
    if (allPassed !== (document.outcome === "passed"))
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "outcome must agree with every recorded check",
      });
  });
export type PortableIngressEvidenceDocument = z.infer<
  typeof portableIngressEvidenceDocumentSchema
>;

export interface PortableVerificationEvidenceRow {
  id: string;
  job_id: string;
  kind: PortableEvidenceKind;
  status: PortableEvidenceStatus;
  bundle_sha256: string;
  run_id: string | null;
  lease_id: string | null;
  runner_id: string | null;
  runner_build: string | null;
  evidence_json: string;
  sha256: string;
  created_at: string;
}

/**
 * How a definition can be reached from the internet this attempt:
 *
 *   public_ingress      the Run publishes a directly reachable slot URL
 *                       (kind `ready`/`public`), so bypassing the authenticated
 *                       app proxy is possible and MUST be proven closed.
 *   proxy_authenticated every reachable URL is an app-proxy URL
 *                       (kind `app`/`surface`); the ingress proof is recorded as
 *                       `not_applicable` and the gate rests on that proxy.
 *   no_external_surface no Run/lease at all (static Web delivery) or no URL:
 *                       the legacy definition conditions stand unchanged.
 */
export type PortableSurfaceClass =
  | "public_ingress"
  | "proxy_authenticated"
  | "no_external_surface";

const RUN_URL_KINDS: Record<string, PortableSurfaceClass> = {
  ready: "public_ingress",
  public: "public_ingress",
  app: "proxy_authenticated",
  surface: "proxy_authenticated",
};

function httpUrl(value: unknown): string | null {
  if (typeof value !== "string") return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    if (url.username || url.password) return null;
    return url.toString();
  } catch {
    return null;
  }
}

/** The Run's published URL entries, classified. Unparseable JSON is empty —
 * a Run that cannot state its surface is not treated as publicly reachable. */
export function classifyRunUrls(urlsJson: string | null | undefined): {
  surface: PortableSurfaceClass;
  publicUrl: string | null;
} {
  let decoded: unknown;
  try {
    decoded = JSON.parse(urlsJson ?? "[]");
  } catch {
    decoded = [];
  }
  const entries: unknown[] = Array.isArray(decoded) ? decoded : [];
  let surface: PortableSurfaceClass = "no_external_surface";
  let publicUrl: string | null = null;
  for (const entry of entries) {
    if (entry === null || typeof entry !== "object" || Array.isArray(entry))
      continue;
    const kind = (entry as { kind?: unknown }).kind;
    const url = httpUrl((entry as { url?: unknown }).url);
    if (typeof kind !== "string" || !url) continue;
    const classified = RUN_URL_KINDS[kind];
    if (!classified) continue;
    if (classified === "public_ingress") {
      surface = "public_ingress";
      publicUrl ??= url;
    } else if (surface === "no_external_surface") {
      surface = "proxy_authenticated";
    }
  }
  return { surface, publicUrl };
}

/** Resolve a definition's surface class from the Run it owns. A definition
 * without both a Run and a lease (static Web) has no external surface. */
export async function portableSurfaceClass(
  db: D1Database,
  definition: Pick<PortableDefinition, "run_id" | "lease_id">,
): Promise<PortableSurfaceClass> {
  if (!definition.run_id || !definition.lease_id) return "no_external_surface";
  const run = await db
    .prepare("SELECT urls_json FROM runs WHERE id = ?1")
    .bind(definition.run_id)
    .first<{ urls_json: string | null }>();
  return classifyRunUrls(run?.urls_json).surface;
}

async function latestEvidenceRow(
  db: D1Database,
  jobId: string,
  kind: PortableEvidenceKind,
): Promise<PortableVerificationEvidenceRow | null> {
  return db
    .prepare(
      `SELECT id, job_id, kind, status, bundle_sha256, run_id, lease_id,
              runner_id, runner_build, evidence_json, sha256, created_at
         FROM portable_application_verification_evidence
        WHERE job_id = ?1 AND kind = ?2
        ORDER BY created_at DESC, id DESC
        LIMIT 1`,
    )
    .bind(jobId, kind)
    .first<PortableVerificationEvidenceRow>();
}

/**
 * Persist one structured record. `sha256` is computed here, over the canonical
 * form of the document, so the caller cannot store a record whose digest does
 * not describe its contents.
 */
export async function savePortableVerificationEvidence(
  db: D1Database,
  draft: {
    jobId: string;
    kind: PortableEvidenceKind;
    status: PortableEvidenceStatus;
    bundleSha256: string;
    runId: string | null;
    leaseId: string | null;
    runnerId: string | null;
    runnerBuild: string | null;
    document: unknown;
  },
): Promise<PortableVerificationEvidenceRow> {
  const evidenceJson = canonicalJson(draft.document);
  const sha256 = await sha256Digest(evidenceJson);
  const id = `pve_${ulid()}`;
  const row = await db
    .prepare(
      `INSERT INTO portable_application_verification_evidence
        (id, job_id, kind, status, bundle_sha256, run_id, lease_id,
         runner_id, runner_build, evidence_json, sha256)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
       RETURNING id, job_id, kind, status, bundle_sha256, run_id, lease_id,
                 runner_id, runner_build, evidence_json, sha256, created_at`,
    )
    .bind(
      id,
      draft.jobId,
      draft.kind,
      draft.status,
      draft.bundleSha256,
      draft.runId,
      draft.leaseId,
      draft.runnerId,
      draft.runnerBuild,
      evidenceJson,
      sha256,
    )
    .first<PortableVerificationEvidenceRow>();
  if (!row) throw new CurationError("curation_evidence_write_failed", 409);
  return row;
}

/**
 * Read the newest record for (attempt, kind) and refuse anything that no longer
 * matches its own digest or its row identity.
 */
export async function readPortableVerificationEvidence(
  db: D1Database,
  jobId: string,
  kind: PortableEvidenceKind,
): Promise<{
  row: PortableVerificationEvidenceRow;
  document: PortableOperationEvidenceDocument | PortableIngressEvidenceDocument;
} | null> {
  const row = await latestEvidenceRow(db, jobId, kind);
  if (!row) return null;
  if ((await sha256Digest(row.evidence_json)) !== row.sha256)
    throw new CurationError("curation_evidence_tampered");
  let raw: unknown;
  try {
    raw = JSON.parse(row.evidence_json);
  } catch {
    throw new CurationError("curation_evidence_invalid");
  }
  const parsed =
    kind === "operation"
      ? portableOperationEvidenceDocumentSchema.safeParse(raw)
      : portableIngressEvidenceDocumentSchema.safeParse(raw);
  if (!parsed.success) throw new CurationError("curation_evidence_invalid");
  const document = parsed.data;
  // The row is a projection of the document; a disagreement means the row (not
  // just the JSON blob) was rewritten after acceptance.
  if (document.outcome !== row.status)
    throw new CurationError("curation_evidence_invalid");
  const agrees =
    document.run_id === row.run_id &&
    document.lease_id === row.lease_id &&
    (kind !== "operation" ||
      (document as PortableOperationEvidenceDocument).runner_id ===
        row.runner_id) &&
    (kind !== "operation" ||
      (document as PortableOperationEvidenceDocument).bundle_sha256 ===
        row.bundle_sha256);
  if (!agrees) throw new CurationError("curation_evidence_invalid");
  return { row, document };
}

/** The Runner agent version currently deployed for `runnerId`, or null when
 * the Runner is unknown or has never reported one. */
export async function runnerAgentVersion(
  db: D1Database,
  runnerId: string | null,
): Promise<string | null> {
  if (!runnerId) return null;
  const runner = await db
    .prepare("SELECT agent_version FROM runner_devices WHERE id = ?1")
    .bind(runnerId)
    .first<{ agent_version: string | null }>();
  return runner?.agent_version ?? null;
}

/** The evidence must name THIS attempt's bundle, Run and lease. */
async function assertEvidenceIdentity(
  db: D1Database,
  definition: Pick<
    PortableDefinition,
    "bundle_sha256" | "run_id" | "lease_id" | "verification_attempt_id"
  >,
  row: PortableVerificationEvidenceRow,
) {
  if (row.job_id !== definition.verification_attempt_id)
    throw new CurationError("curation_evidence_run_mismatch");
  if (row.bundle_sha256 !== definition.bundle_sha256)
    throw new CurationError("curation_evidence_bundle_mismatch");
  if (row.run_id !== definition.run_id || row.lease_id !== definition.lease_id)
    throw new CurationError("curation_evidence_run_mismatch");
  const lease = await db
    .prepare("SELECT runner_id, run_id FROM runner_leases WHERE id = ?1")
    .bind(definition.lease_id)
    .first<{ runner_id: string | null; run_id: string | null }>();
  if (
    !lease ||
    lease.run_id !== definition.run_id ||
    !row.runner_id ||
    lease.runner_id !== row.runner_id
  )
    throw new CurationError("curation_evidence_runner_mismatch");
}

/** A Runner whose reported agent version moved on invalidates every earlier
 * pass: the deployed code that enforced the gate is no longer the code the
 * evidence describes. */
async function assertRunnerBuild(
  db: D1Database,
  row: PortableVerificationEvidenceRow,
) {
  const build = await runnerAgentVersion(db, row.runner_id);
  if (!row.runner_build || !build || build !== row.runner_build)
    throw new CurationError("curation_runner_build_changed");
}

/**
 * The publication condition. A directly reachable slot URL needs a PASSED
 * ingress probe and a PASSED operation record; a proxy-only surface needs the
 * ingress record to state `not_applicable` explicitly plus the operation
 * record; no external surface keeps the legacy definition conditions.
 *
 * Fail closed throughout: a missing record, a record for another bundle/Run/
 * lease/Runner, a Runner whose build changed, or a record whose digest no
 * longer matches all refuse publication.
 */
export async function requirePortablePublicationEvidence(
  db: D1Database,
  definition: Pick<
    PortableDefinition,
    "bundle_sha256" | "run_id" | "lease_id" | "verification_attempt_id"
  >,
  surface: PortableSurfaceClass,
): Promise<void> {
  if (surface === "no_external_surface") return;
  if (!definition.verification_attempt_id)
    throw new CurationError("curation_operation_evidence_required");

  const operation = await readPortableVerificationEvidence(
    db,
    definition.verification_attempt_id,
    "operation",
  );
  if (!operation || operation.row.status !== "passed")
    throw new CurationError("curation_operation_evidence_required");
  await assertEvidenceIdentity(db, definition, operation.row);
  await assertRunnerBuild(db, operation.row);

  const ingress = await readPortableVerificationEvidence(
    db,
    definition.verification_attempt_id,
    "ingress_protection",
  );
  if (!ingress) throw new CurationError("curation_ingress_protection_required");
  await assertEvidenceIdentity(db, definition, ingress.row);
  if (surface === "public_ingress") {
    if (ingress.row.status !== "passed")
      throw new CurationError("curation_ingress_protection_required");
    await assertRunnerBuild(db, ingress.row);
  } else if (ingress.row.status !== "not_applicable") {
    // A proxy-only surface states that there is no slot URL to bypass. A
    // recorded FAILED probe is never read as "not applicable".
    throw new CurationError("curation_ingress_protection_required");
  }
}
