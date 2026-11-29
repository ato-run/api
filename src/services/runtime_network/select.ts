/**
 * Runtime Network Phase 1 — which D × execution environment may be tried,
 * and in what order.
 *
 *   authorized D[] × available environments[]
 *     → hard filter (every refusal is a typed reason, kept as evidence)
 *     → deterministic rank
 *
 * Nothing here decides success. A candidate that passes every filter and
 * ranks first is still only a candidate: it is executed and its Contract is
 * verified before any route is recorded.
 *
 * The coordinator never parses a Derivation. Requirements arrive as typed
 * facts computed from the Derivation by the requester (the canonical form
 * lives in Rust); this module only matches facts against facts.
 */

/** A requirement a Derivation places on a Runtime. */
export interface Requirement {
  fact: string;
  /** Absent: the fact must merely be present. */
  one_of?: string[];
}

export interface DerivationSpec {
  derivation_ref: string;
  effects: string;
  requirements: Requirement[];
  /** Toolchain facts the route installs itself when a Runtime lacks them. */
  provisions: string[];
}

export interface Availability {
  observedAt: string;
  capacity: number;
  currentSlots: number;
  health: string;
}

export interface EnvironmentView {
  runtimeId: string;
  environmentId: string;
  ownerUserId: string;
  managementKind: string;
  status: string;
  drainedAt: string | null;
  facts: Record<string, string>;
  factsRef: string;
  availability: Availability | null;
}

export type RuntimeConstraint =
  | { kind: "any" }
  | { kind: "exact"; runtime_id: string; environment_id?: string };

export interface SelectionContext {
  requesterUserId: string;
  constraint: RuntimeConstraint;
  /** `denied` or `dependency-resolution`: what a build may reach. */
  network: string;
  allowManaged: boolean;
  /** A browser Contract is part of K: the Runtime must have the verifier. */
  browserContract: boolean;
  bindings: Record<string, string>;
  now: Date;
}

export type FilterReason =
  | { code: "environment_withdrawn" }
  | { code: "runtime_offline"; last_seen: string | null }
  | { code: "runtime_unhealthy"; health: string }
  | { code: "runtime_revoked" }
  | { code: "runtime_drained" }
  | { code: "not_authorized" }
  | { code: "management_policy"; management_kind: string }
  | { code: "exact_runtime_mismatch" }
  | {
      code: "requirement_unmet";
      fact: string;
      expected: string[] | "present";
      actual: string | null;
    }
  | { code: "provision_needs_network"; fact: string }
  | { code: "verifier_unavailable"; verifier: "browser" }
  | { code: "verifier_containment_unavailable"; verifier: "browser" }
  | { code: "binding_unavailable"; binding: string }
  | { code: "effect_policy"; effects: string }
  | { code: "capacity_exhausted"; capacity: number; current_slots: number };

/** A Runtime that has not reported for this long is offline. */
export const AVAILABILITY_TTL_MS = 60_000;

/**
 * Effect classes whose attempts are disposable: running one, failing, and
 * trying the next Runtime leaves nothing behind. Anything else may have an
 * effect outside the attempt, so it is never run unattended.
 */
export const SAFE_EFFECTS = new Set([
  "pure",
  "idempotent",
  "record-substitutable",
]);

export function isOnline(
  availability: Availability | null,
  now: Date,
): boolean {
  if (!availability) return false;
  const observed = Date.parse(availability.observedAt);
  return (
    Number.isFinite(observed) && now.getTime() - observed <= AVAILABILITY_TTL_MS
  );
}

/**
 * Every reason `derivation` may not be tried on `environment`. Empty means
 * admissible. All reasons are collected, not just the first: the evidence
 * says everything that was wrong.
 */
export function hardFilter(
  derivation: DerivationSpec,
  environment: EnvironmentView,
  context: SelectionContext,
): FilterReason[] {
  const reasons: FilterReason[] = [];
  const { constraint } = context;

  // Authorization and management.
  if (environment.status === "revoked")
    reasons.push({ code: "runtime_revoked" });
  if (environment.drainedAt) reasons.push({ code: "runtime_drained" });
  if (environment.managementKind === "ato_managed") {
    if (!context.allowManaged) {
      reasons.push({
        code: "management_policy",
        management_kind: environment.managementKind,
      });
    }
  } else if (environment.ownerUserId !== context.requesterUserId) {
    reasons.push({ code: "not_authorized" });
  }
  if (
    constraint.kind === "exact" &&
    (environment.runtimeId !== constraint.runtime_id ||
      (constraint.environment_id !== undefined &&
        environment.environmentId !== constraint.environment_id))
  ) {
    reasons.push({ code: "exact_runtime_mismatch" });
  }

  // Availability: identity and profile stay; an offline Runtime is simply
  // not a candidate now.
  if (!isOnline(environment.availability, context.now)) {
    reasons.push({
      code: "runtime_offline",
      last_seen: environment.availability?.observedAt ?? null,
    });
  } else if (environment.availability!.health !== "ok") {
    reasons.push({
      code: "runtime_unhealthy",
      health: environment.availability!.health,
    });
  } else if (
    environment.availability!.currentSlots >= environment.availability!.capacity
  ) {
    reasons.push({
      code: "capacity_exhausted",
      capacity: environment.availability!.capacity,
      current_slots: environment.availability!.currentSlots,
    });
  }

  // What the Derivation needs.
  for (const requirement of derivation.requirements) {
    const actual = environment.facts[requirement.fact] ?? null;
    const met =
      requirement.one_of === undefined
        ? actual !== null
        : actual !== null && requirement.one_of.includes(actual);
    if (!met) {
      reasons.push({
        code: "requirement_unmet",
        fact: requirement.fact,
        expected: requirement.one_of ?? "present",
        actual,
      });
    }
  }
  if (context.network !== "dependency-resolution") {
    for (const provision of derivation.provisions) {
      if (environment.facts[provision] === undefined) {
        reasons.push({ code: "provision_needs_network", fact: provision });
      }
    }
  }
  if (context.browserContract) {
    if (environment.facts["runtime.browser"] !== "true") {
      reasons.push({ code: "verifier_unavailable", verifier: "browser" });
    } else if (
      // A browser verifier counts only when it runs in the verifier sandbox.
      // An older or misconfigured worker that says `runtime.browser` without
      // containment is not given a browser Contract.
      environment.facts["verifier.browser.containment"] !== "bwrap"
    ) {
      reasons.push({
        code: "verifier_containment_unavailable",
        verifier: "browser",
      });
    }
  }
  // Phase 1 Runtimes bind no external state.
  for (const binding of Object.keys(context.bindings)) {
    reasons.push({ code: "binding_unavailable", binding });
  }
  if (!SAFE_EFFECTS.has(derivation.effects)) {
    reasons.push({ code: "effect_policy", effects: derivation.effects });
  }
  return reasons;
}

export interface Candidate {
  derivation: DerivationSpec;
  environment: EnvironmentView;
  reasons: FilterReason[];
}

export function candidates(
  derivations: DerivationSpec[],
  environments: EnvironmentView[],
  context: SelectionContext,
): Candidate[] {
  return derivations.flatMap((derivation) =>
    environments.map((environment) => ({
      derivation,
      environment,
      reasons: hardFilter(derivation, environment, context),
    })),
  );
}

/**
 * Deterministic order among admissible candidates. A ranking is a guess about
 * what to try first — never a verdict.
 *
 *   1. the exactly requested Runtime
 *   2. a route already verified for this K
 *   3. fewer toolchains to provision
 *   4. lower expected startup cost (fewer busy slots)
 *   5. stable ids
 */
export function rank(
  admissible: Candidate[],
  context: SelectionContext,
  verified: Set<string>,
): Candidate[] {
  const key = (candidate: Candidate) => {
    const { derivation, environment } = candidate;
    const exact =
      context.constraint.kind === "exact" &&
      environment.runtimeId === context.constraint.runtime_id
        ? 0
        : 1;
    const seen = verified.has(
      routeKey(
        derivation.derivation_ref,
        environment.runtimeId,
        environment.environmentId,
      ),
    )
      ? 0
      : 1;
    const missing = derivation.provisions.filter(
      (p) => environment.facts[p] === undefined,
    ).length;
    const load = environment.availability
      ? environment.availability.currentSlots /
        Math.max(1, environment.availability.capacity)
      : 1;
    return [
      exact,
      seen,
      missing,
      load,
      environment.runtimeId,
      environment.environmentId,
      derivation.derivation_ref,
    ] as const;
  };
  return [...admissible].sort((a, b) => {
    const [ka, kb] = [key(a), key(b)];
    for (let i = 0; i < ka.length; i++) {
      if (ka[i]! < kb[i]!) return -1;
      if (ka[i]! > kb[i]!) return 1;
    }
    return 0;
  });
}

export function routeKey(
  derivationRef: string,
  runtimeId: string,
  environmentId: string,
): string {
  return `${derivationRef}|${runtimeId}|${environmentId}`;
}

// Deterministic fallback/termination authority: Rust formation::search.
