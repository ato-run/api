/**
 * One observation rule for every ato.contract-verification-receipt/1, /2 and
 * /3 path (the /3 hosted schema adds TLS certificate evidence, which is still
 * observation evidence and not a verdict).
 *
 * The receipt is EVIDENCE, not a verdict: a path may add its own identity,
 * execution and expected-set bindings, but it must never accept an observation
 * that is not satisfied, duplicated, empty, or missing observation evidence.
 * The same rule is used by the hosted portable ack route and by the Formation
 * v2 runtime-verification receipt check so the two entrances cannot drift.
 */

export type ContractVerificationObservationLike = {
  id: string;
  outcome: "satisfied" | "deferred" | "failed";
  evidence?: Record<string, unknown> | undefined;
};

const EVIDENCE_KEYS = [
  "method",
  "path",
  "status",
  "body_sha256",
  "input",
  "digest",
  // Schema /3 only: a TLS certificate observation carries no HTTP fields.
  "tls",
] as const;

/** Returns null when every observation is satisfied and evidenced. */
export function receiptObservationProblem(
  observations: readonly ContractVerificationObservationLike[] | undefined,
): string | null {
  if (!Array.isArray(observations) || observations.length === 0)
    return "no observations";
  const ids = observations.map((observation) => observation.id);
  if (new Set(ids).size !== ids.length) return "duplicate observation id";
  for (const observation of observations) {
    if (observation.outcome !== "satisfied")
      return `observation ${JSON.stringify(observation.id)} is not satisfied`;
    const evidence = observation.evidence;
    if (
      !evidence ||
      !EVIDENCE_KEYS.some((key) => evidence[key] !== undefined)
    )
      return `observation ${JSON.stringify(observation.id)} has no evidence`;
  }
  return null;
}
