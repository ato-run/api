/**
 * Where work that must not delay a response continues.
 *
 * `waitUntil: null` means there is no execution context to extend (a reaper,
 * a queue consumer, a test): the caller awaits the work instead.
 */
export interface BackgroundWork {
  waitUntil: ((promise: Promise<unknown>) => void) | null;
}

/** No execution context: the work is awaited inline. */
export const DETACHED_BACKGROUND: BackgroundWork = { waitUntil: null };

/** From a Hono context. `c.executionCtx` THROWS when there is none, so the
 *  read is guarded rather than assumed. */
export function backgroundOf(c: {
  executionCtx: ExecutionContext;
}): BackgroundWork {
  try {
    const ctx = c.executionCtx;
    return { waitUntil: (promise) => ctx.waitUntil(promise) };
  } catch {
    return { waitUntil: null };
  }
}

/**
 * Run without blocking the response where the runtime allows it.
 *
 * Accepts a Hono context directly or an already-resolved background, so
 * service-layer callers that never see a context can pass one down.
 *
 * ALWAYS await this. With an execution context it resolves immediately (the
 * work continues in the background); without one, awaiting is what keeps the
 * work inside the request instead of leaving a floating promise that outlives
 * the test's storage frame ("Isolated storage failed").
 */
export async function runInBackground(
  where: BackgroundWork | { executionCtx: ExecutionContext },
  work: () => Promise<void>,
): Promise<void> {
  const background: BackgroundWork =
    "waitUntil" in where ? where : backgroundOf(where);
  const running = work();
  if (background.waitUntil) {
    background.waitUntil(running);
    return;
  }
  await running;
}
