/**
 * Replacing only the changed services of a live Run (design: zero-downtime
 * updates, section 2/2a).
 *
 * A self-hosted OCI service group keeps every container it did not change. The
 * Coordinator therefore hands the Runner a service replacement instead of
 * stopping the Run: `{ replacement_id, launch_spec, services }`. The Runner
 * reports back once it applied (or refused) it, and the Coordinator verifies
 * the candidate Contract against the same live Run before it switches the
 * Instance's import.
 *
 * Only the self-hosted Coordinator stores replacements. The shared Runner
 * control route reads them through this module, whose installation is a
 * deployment policy exactly like `installOrganizationInstanceAccess`: a hosted
 * deployment never installs it, so its control body and routes stay byte for
 * byte what they were. The rows live in the self-hosted SQLite database
 * (`selfhost/sqlite.mjs`); the table is never part of the hosted schema.
 */

import { ulid } from "ulid";

import type { Database } from "../db";

/** Install the self-hosted service-replacement policy. Called once by its entry point. */
export function installPortableServiceReplacement(): void {
  installed = true;
}

/** Whether the self-hosted service-replacement policy is installed. */
export function portableServiceReplacementEnabled(): boolean {
  return installed;
}

let installed = false;

/**
 * The capability a Runner advertises when it can apply a service replacement.
 * A Runner without it is never handed the service path; the update falls back
 * to the full stop/restart path instead.
 */
export const SERVICE_REPLACEMENT_RUNNER_CAPABILITY =
  "run=ato.service-replacement@1";

export type ServiceReplacementDirection = "forward" | "reverse";
export type ServiceReplacementStatus = "pending" | "completed" | "failed";

/** The directive a Runner polls for as part of its lease control. */
export interface ServiceReplacementDirective {
  replacement_id: string;
  launch_spec: unknown;
  services: string[];
}

/** One `selfhost_service_replacements` row. */
export interface ServiceReplacementRow {
  id: string;
  update_id: string;
  direction: ServiceReplacementDirection;
  run_id: string;
  lease_id: string;
  instance_id: string;
  services_json: string;
  launch_spec_json: string;
  status: ServiceReplacementStatus;
  report_services_json: string | null;
  error_json: string | null;
  deadline_at: string;
  created_at: string;
  updated_at: string;
  reported_at: string | null;
}

/** One replaced container as the Runner reports it. */
export interface ServiceReplacementReportedService {
  name: string;
  container_id: string;
}

export interface ServiceReplacementReport {
  status: "completed" | "failed";
  services: ServiceReplacementReportedService[];
  error: { code: string; message: string } | null;
}

export type ServiceReplacementReportResult =
  | { ok: true; status: ServiceReplacementStatus; idempotent: boolean }
  | {
      ok: false;
      code: "not_found" | "replacement_conflict";
      status: 404 | 409;
    };

export function mintServiceReplacementId(): string {
  return "srep_" + ulid();
}

function parseJson<T>(value: string | null): T | null {
  if (!value) return null;
  try {
    return JSON.parse(value) as T;
  } catch {
    return null;
  }
}

/** The directive shape the Runner control response carries. */
export function serviceReplacementDirective(
  row: ServiceReplacementRow,
): ServiceReplacementDirective {
  return {
    replacement_id: row.id,
    launch_spec: parseJson<unknown>(row.launch_spec_json) ?? {},
    services: parseJson<string[]>(row.services_json) ?? [],
  };
}

/** One row by id, or null. */
export async function readServiceReplacement(
  db: Database,
  id: string,
): Promise<ServiceReplacementRow | null> {
  return db.$client
    .prepare("SELECT * FROM selfhost_service_replacements WHERE id = ?1")
    .bind(id)
    .first<ServiceReplacementRow>();
}

/**
 * The directive this lease must deliver, if one is pending.
 *
 * The Coordinator emits it on every control poll until the Runner reports, so
 * a lost poll or a Runner restart loses nothing. Different Runs - and the same
 * Run on a different lease - never see each other's replacement.
 */
export async function readPendingServiceReplacement(
  db: Database,
  input: { runId: string; leaseId: string },
): Promise<ServiceReplacementDirective | null> {
  const row = await db.$client
    .prepare(
      "SELECT * FROM selfhost_service_replacements WHERE run_id = ?1 AND lease_id = ?2 AND status = 'pending' ORDER BY created_at ASC LIMIT 1",
    )
    .bind(input.runId, input.leaseId)
    .first<ServiceReplacementRow>();
  return row ? serviceReplacementDirective(row) : null;
}

/** The latest replacement of one update in one direction, if any. */
export async function readServiceReplacementForUpdate(
  db: Database,
  updateId: string,
  direction: ServiceReplacementDirection,
): Promise<ServiceReplacementRow | null> {
  return db.$client
    .prepare(
      "SELECT * FROM selfhost_service_replacements WHERE update_id = ?1 AND direction = ?2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(updateId, direction)
    .first<ServiceReplacementRow>();
}

/** Record one replacement the Runner must apply. */
export async function insertServiceReplacement(
  db: Database,
  input: {
    id?: string;
    updateId: string;
    direction: ServiceReplacementDirection;
    instanceId: string;
    runId: string;
    leaseId: string;
    services: string[];
    launchSpec: unknown;
    deadlineAt: string;
  },
): Promise<string> {
  const id = input.id ?? mintServiceReplacementId();
  const now = new Date().toISOString();
  await db.$client
    .prepare(
      "INSERT INTO selfhost_service_replacements (id, update_id, direction, run_id, lease_id, instance_id, services_json, launch_spec_json, status, deadline_at, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'pending', ?9, ?10, ?10)",
    )
    .bind(
      id,
      input.updateId,
      input.direction,
      input.runId,
      input.leaseId,
      input.instanceId,
      JSON.stringify(input.services),
      JSON.stringify(input.launchSpec),
      input.deadlineAt,
      now,
    )
    .run();
  return id;
}

function sameReport(
  row: ServiceReplacementRow,
  report: ServiceReplacementReport,
): boolean {
  if (row.status !== report.status) return false;
  const reported =
    parseJson<ServiceReplacementReportedService[]>(row.report_services_json) ??
    [];
  const error = parseJson<{ code: string; message: string }>(row.error_json);
  return (
    JSON.stringify(reported) === JSON.stringify(report.services) &&
    JSON.stringify(error) === JSON.stringify(report.error)
  );
}

/**
 * Accept a Runner's report for one replacement.
 *
 * A report is accepted once: a repeated identical report is acknowledged as an
 * idempotent retry, while a different report for the same replacement is a
 * conflict. A report naming another lease, or an unknown replacement, is not
 * found - the Runner can only report on its own lease.
 */
export async function recordServiceReplacementReport(
  db: Database,
  input: {
    replacementId: string;
    leaseId: string;
    runId: string;
    report: ServiceReplacementReport;
  },
): Promise<ServiceReplacementReportResult> {
  const row = await readServiceReplacement(db, input.replacementId);
  if (!row || row.lease_id !== input.leaseId || row.run_id !== input.runId) {
    return { ok: false, code: "not_found", status: 404 };
  }
  if (row.status !== "pending") {
    return sameReport(row, input.report)
      ? { ok: true, status: row.status, idempotent: true }
      : { ok: false, code: "replacement_conflict", status: 409 };
  }
  const now = new Date().toISOString();
  const updated = await db.$client
    .prepare(
      "UPDATE selfhost_service_replacements SET status = ?2, report_services_json = ?3, error_json = ?4, reported_at = ?5, updated_at = ?5 WHERE id = ?1 AND status = 'pending'",
    )
    .bind(
      input.replacementId,
      input.report.status,
      JSON.stringify(input.report.services),
      input.report.error === null ? null : JSON.stringify(input.report.error),
      now,
    )
    .run();
  if ((updated.meta?.changes ?? 0) === 0) {
    const current = await readServiceReplacement(db, input.replacementId);
    if (current && sameReport(current, input.report)) {
      return { ok: true, status: current.status, idempotent: true };
    }
    return { ok: false, code: "replacement_conflict", status: 409 };
  }
  return { ok: true, status: input.report.status, idempotent: false };
}
