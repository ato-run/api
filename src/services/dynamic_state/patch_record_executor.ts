/**
 * Execute a #1573 patch record in ONE D1 batch.
 *
 * Candidate and verdict are written together, so a crash can never leave a
 * candidate without its verdict (or a verdict without its candidate). Both
 * statements are idempotent (`ON CONFLICT DO NOTHING`), which makes a retried
 * request a no-op instead of a second adoption path.
 *
 * The dependency is structural on purpose: the route passes its D1 binding and
 * this module stays testable without a Worker runtime.
 */
import type { PatchRecordStatements } from "./patch_records";

/**
 * The subset of the D1 binding this module needs. Kept structural so the real
 * `D1Database` binding and a test double are both accepted.
 */
export interface PatchD1Like {
  prepare(sql: string): {
    bind(...values: (string | number | null)[]): unknown;
  };
  batch(statements: unknown[]): Promise<unknown>;
}

/**
 * Run the two idempotent writes as one batch. Returns the batch result so the
 * route can report what D1 actually did.
 */
export async function executePatchRecord(
  db: PatchD1Like,
  record: PatchRecordStatements,
): Promise<unknown> {
  const statements = [record.candidate, record.verdict].map((statement) =>
    db.prepare(statement.sql).bind(...statement.values),
  );
  return db.batch(statements);
}

/** The verdict that is actually stored for a candidate, read back after a write. */
export interface StoredPatchVerdict {
  allowed: boolean;
  code: string | null;
  reasons: string[];
}

/**
 * Read the stored verdict for a candidate.
 *
 * The route returns THIS rather than the verdict it just evaluated: a retried
 * request is a no-op against the same candidate row, so the evidence already on
 * disk is authoritative and a caller must not be told that a different gate
 * result was recorded.
 */
export async function readStoredPatchVerdict(
  db: PatchRecordReadD1Like,
  candidateId: string,
): Promise<StoredPatchVerdict | null> {
  const row = await db
    .prepare(
      "SELECT allowed, code, reasons_json FROM patch_adoption_verdicts WHERE candidate_id = ? LIMIT 1",
    )
    .bind(candidateId)
    .first<{ allowed: number; code: string | null; reasons_json: string }>();
  if (!row) return null;
  let reasons: string[] = [];
  try {
    const parsed = JSON.parse(row.reasons_json);
    if (Array.isArray(parsed)) {
      reasons = parsed.filter((value): value is string => typeof value === "string");
    }
  } catch {
    reasons = [];
  }
  return { allowed: row.allowed === 1, code: row.code, reasons };
}

/** The read side of the D1 binding this module needs (kept structural). */
export interface PatchRecordReadD1Like {
  prepare(sql: string): {
    bind(...values: (string | number | null)[]): {
      first<T>(): Promise<T | null>;
    };
  };
}
