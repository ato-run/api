/**
 * The capacity-refusal classifier the core launch paths share.
 *
 * A managed-fleet assignment can fail after D1 triggers refuse a Run that no
 * longer fits its Runner. The refusal arrives as a Drizzle error wrapping the
 * trigger message; callers only need to know whether the failure was that
 * capacity refusal or an unknown assignment outcome they must not retry.
 */

/** D1 wraps the trigger error in a Drizzle cause. Never classify other SQL
 * failures as capacity failures or retry an unknown assignment outcome. */
export function isManagedCpuAssignmentConflict(error: unknown): boolean {
  const messages: string[] = [];
  let current = error;
  for (let i = 0; i < 4 && current instanceof Error; i++) {
    messages.push(current.message);
    current = current.cause;
  }
  return messages.some((message) =>
    /managed_cpu_(capacity_exhausted|runner_draining)/.test(message),
  );
}
