/**
 * D1 error classification.
 *
 * A lost reserve/find-or-create race is a NORMAL outcome under concurrency, not
 * a server fault: the unique index is doing exactly the job it exists for. Every
 * caller that relies on an index to serialize a race needs to tell that outcome
 * apart from a genuine failure so it can answer with a re-read or a clean 409
 * instead of a 500 — hence one shared classifier rather than a per-module copy
 * of the same string sniff.
 *
 * D1 reports the violation as a plain Error whose
 * `D1_ERROR: UNIQUE constraint failed: <table>.<col>` text can sit on the
 * `cause` chain rather than on `message` (src/tests/team-library-schema.test.ts
 * pins exactly that shape), so the WHOLE chain is walked, not just the first
 * link: workerd and drizzle each wrap what they rethrow, so a violation two
 * wrappers down is the same lost race — and reading one level would turn an
 * ordinary double click into the 500 this helper exists to remove.
 *
 * The walk is bounded (`MAX_CAUSE_DEPTH`) and remembers what it has seen, so a
 * pathological or self-referential chain costs a fixed number of tests rather
 * than hanging the request.
 */

const MAX_CAUSE_DEPTH = 8;

/**
 * The text a link carries. A string throw IS its own text; anything else is
 * read through `message` rather than `String(...)`, which renders a non-Error
 * cause as "[object Object]" (matching nothing) and throws outright on a symbol.
 */
function causeText(value: unknown): string {
  if (typeof value === "string") return value;
  const message = (value as { message?: unknown } | null | undefined)?.message;
  return typeof message === "string" ? message : "";
}

function* causeMessages(err: unknown): Generator<string> {
  const seen = new Set<unknown>();
  let link: unknown = err;
  for (let depth = 0; link != null && depth < MAX_CAUSE_DEPTH; depth += 1) {
    if (typeof link === "object") {
      if (seen.has(link)) break;
      seen.add(link);
    }
    yield causeText(link);
    link = (link as { cause?: unknown }).cause;
  }
}

export function isUniqueConstraintError(err: unknown): boolean {
  for (const message of causeMessages(err)) {
    if (/UNIQUE constraint failed/i.test(message)) return true;
  }
  return false;
}

/** Fixed labels are safe to log. Drizzle's wrapper includes all bound values. */
export function classifyD1ReadFailure(err: unknown) {
  for (const message of causeMessages(err)) {
    if (message.startsWith("Failed query:")) continue;
    if (/D1 DB is overloaded/i.test(message)) return "overloaded";
    if (/network connection lost|replica disconnected from primary|cannot resolve D1 DB due to transient issue on remote node/i.test(message)) {
      return "disconnected";
    }
    if (/D1 DB reset because its code was updated|internal error (?:while starting up|in) D1 DB storage caused object to be reset/i.test(message)) {
      return "storage_reset";
    }
    if (/no such (?:column|table)/i.test(message)) return "schema_error";
  }
  return "unclassified";
}
