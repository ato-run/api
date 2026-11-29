/**
 * The Runner ingress origins the Coordinator dials for an App.
 *
 * A guest may run several single-slot Runners, each with its own public origin.
 * `ATO_RUNNER_INGRESS_ORIGINS` holds those origins as a comma-separated list;
 * `ATO_RUNNER_INGRESS_ORIGIN` is the single value the first distribution set
 * and remains read, so an existing installation keeps working unchanged. An
 * origin named by both is admitted once.
 *
 * Every entry must be a bare HTTPS origin, exactly as the single value has
 * always had to be. A bad entry refuses startup instead of silently narrowing
 * the set: an installation that dropped one origin would answer 503 for an App
 * whose route points at it, which looks like a Runner failure, not a typo.
 */
export function runnerIngressOrigins(
  single: string | undefined,
  list: string | undefined,
): ReadonlySet<string> {
  const origins = new Set<string>();
  const admit = (variable: string, value: string): void => {
    try {
      if (value.startsWith("https://") && new URL(value).origin === value) {
        origins.add(value);
        return;
      }
    } catch {
      // A value that does not parse is refused exactly like one that parses
      // but is not a bare HTTPS origin.
    }
    throw new Error(
      `${variable} requires a bare HTTPS origin, rejected ${JSON.stringify(value)}`,
    );
  };
  if (single) admit("ATO_RUNNER_INGRESS_ORIGIN", single);
  // The list is operator-written, so spaces around its commas are theirs and
  // an empty entry names no origin.
  for (const entry of (list ?? "").split(",")) {
    const origin = entry.trim();
    if (origin) admit("ATO_RUNNER_INGRESS_ORIGINS", origin);
  }
  return origins;
}
