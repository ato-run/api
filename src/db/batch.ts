/**
 * D1 batching helpers — keeping id-list queries under the platform's bound
 * parameter ceiling.
 *
 * D1 rejects any SINGLE statement carrying more than 100 bound parameters:
 *
 *     D1_ERROR: too many SQL variables at offset <n>: SQLITE_ERROR
 *
 * That is a hard platform limit, not a tunable. It bites every
 * `inArray(column, ids)` whose id list is sized by a caller-supplied page
 * limit or by a previous query's row count, because drizzle emits one `?` per
 * element plus one per other predicate.
 *
 * Issue #186 was exactly this: `GET /v1/capsules?limit=100` produced a 100-id
 * page, `resolveLatestVersionMap()` built
 * `... WHERE capsule_id IN (?×100) AND status = ?` — 101 parameters — and the
 * request 500'd. `limit=99` hit exactly 100 and worked, which is why the
 * boundary looked arbitrary. A clamp on `limit` alone does NOT fix this class
 * of bug: the ceiling is reachable from any caller that batches ids, and the
 * search service's own `MAX_LIMIT` was already 100 (i.e. it clamped *to* the
 * failing value). Split the statement instead.
 */

/** D1's hard ceiling on bound parameters in one statement. */
export const D1_MAX_BOUND_PARAMS = 100;

/**
 * Split `values` into chunks that fit D1's bound-parameter ceiling.
 *
 * `reservedParams` is the number of bound parameters the SAME statement spends
 * on everything other than this list (other `eq()`/`like()` predicates, a
 * parameterized LIMIT, …). Pass it, or the chunk that "fits" will still be one
 * parameter over.
 */
export function chunkForD1<T>(
  values: readonly T[],
  reservedParams = 0,
): T[][] {
  const size = Math.max(1, D1_MAX_BOUND_PARAMS - Math.max(0, reservedParams));
  const chunks: T[][] = [];
  for (let i = 0; i < values.length; i += size) {
    chunks.push(values.slice(i, i + size));
  }
  return chunks;
}

/**
 * Run a `SELECT ... WHERE col IN (<chunk>)` once per chunk and concatenate the
 * rows. Chunks run sequentially: a page-sized id list is 1–2 statements, and
 * serializing keeps D1 subrequest usage predictable for the pathological case.
 *
 * Row ORDER across chunks follows chunk order, so a caller that depends on a
 * global ordering must sort the concatenated result itself (the current callers
 * all fold rows into a Map keyed by id, so they don't).
 */
export async function selectInD1Chunks<T, R>(
  values: readonly T[],
  select: (chunk: T[]) => Promise<R[]>,
  options?: { reservedParams?: number },
): Promise<R[]> {
  if (values.length === 0) return [];
  const chunks = chunkForD1(values, options?.reservedParams ?? 0);
  const out: R[] = [];
  for (const chunk of chunks) {
    out.push(...(await select(chunk)));
  }
  return out;
}
