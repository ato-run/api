/**
 * The Formation gateway: which lane forms a source, and whether its result is
 * allowed to mean anything.
 *
 * ## Why a gateway rather than a switch
 *
 * A cutover is not one decision. "Does FormationServiceV1 run at all", "may it
 * publish", and "may it publish for THIS repository" are three questions, and
 * collapsing them into one flag is how a rollout becomes all-or-nothing at the
 * moment it most needs to be partial.
 *
 * ## Shadow mode
 *
 * A shadow result is computed and compared and then thrown away. It registers
 * no ComputeSchema, creates no route, starts no Run and redeems no secret. That
 * is the whole point: a lane that could do any of those in shadow would be
 * primary with extra steps.
 */
import type { FormationResultWire } from "./contract_v1";
import {
  STATIC_WEB_FRAME_ANCESTORS,
  STATIC_WEB_FRAME_ANCESTORS_LEGACY_V1,
} from "../static_web/contract";

/** Which implementation formed a source. */
export type FormationLaneImpl =
  | "existing_static"
  | "legacy_builder"
  | "formation_v1";

/**
 * #1570: `portable` is the capsule/2 portable-application lane. Additive — the
 * v1 `static`/`python` lanes keep their exact meaning and default modes.
 */
export type FormationLane = "static" | "python" | "portable";

/** How much a lane is allowed to do. */
export type LaneMode =
  /** Not used at all. */
  | "off"
  /** Computed and compared; the result is discarded. */
  | "shadow"
  /** The result is registered and used. */
  | "primary";

/**
 * Who `primary` applies to.
 *
 * `allowlist` is the canary shape B1-H shipped: a lane could be flipped to
 * primary while only named repositories or accounts actually got the new
 * implementation. That is a CUTOVER control, not a product entitlement — and
 * leaving it in place after a cutover finishes turns "which users may use this
 * feature" into a list somebody has to remember to append to. The next account
 * to sign up silently falls back to shadow, and their app builds and is thrown
 * away.
 *
 * `all` is what a finished cutover looks like: every signed-in caller gets the
 * lane, and the allowlists stop meaning anything for it.
 */
export type PrimaryScope = "allowlist" | "all";

export interface RolloutPolicy {
  /**
   * Per lane, how far along the cutover it is. ABSENT MEANS `off` — a stored
   * policy written before a lane existed (e.g. #1570 `portable`) cannot widen
   * or break it.
   */
  lanes: Partial<Record<FormationLane, LaneMode>>;
  /**
   * Per lane, who `primary` covers. ABSENT MEANS `allowlist` — a stored policy
   * written before this existed keeps its exact meaning, so deploying this
   * change cannot widen anything on its own.
   */
  primaryScope?: Partial<Record<FormationLane, PrimaryScope>>;
  /** Repositories allowed to use a lane in `primary`, by `owner/repo`. Empty
   *  means none — an allowlist that defaults to "everyone" is not one. */
  repositoryAllowlist: string[];
  /** Accounts allowed regardless of the repository allowlist. */
  accountAllowlist: string[];
  /** When a lane is `primary` and its build fails, may the caller fall back to
   *  the existing path? Off by default: a silent fallback hides exactly the
   *  failures a cutover exists to find. */
  fallbackAllowed: boolean;
}

export const DEFAULT_ROLLOUT: RolloutPolicy = {
  // They all start off. A rollout that ships enabled has not been rolled out.
  // #1570 only adds `portable: "off"`; the v1 lanes are unchanged.
  lanes: { static: "off", python: "off", portable: "off" },
  // And the default scope is the narrow one, for the same reason.
  primaryScope: {
    static: "allowlist",
    python: "allowlist",
    portable: "allowlist",
  },
  repositoryAllowlist: [],
  accountAllowlist: [],
  fallbackAllowed: false,
};

export interface LaneDecision {
  impl: FormationLaneImpl;
  mode: LaneMode;
  /** Why, in a form a log can carry and a person can act on. */
  reason: string;
}

/**
 * Decide which implementation forms this source, and how far its result counts.
 *
 * `primary` requires BOTH the lane to be primary and the caller to be
 * allowlisted. A lane flipped to primary without an allowlist entry degrades to
 * shadow rather than to off: the comparison is the point of the stage, and
 * silently doing nothing would look identical to a lane that was never enabled.
 */
export function decideLane(
  policy: RolloutPolicy,
  input: { lane: FormationLane; repository: string; accountId: string },
): LaneDecision {
  const mode = policy.lanes[input.lane] ?? "off";
  if (mode === "off") {
    return {
      impl: input.lane === "static" ? "existing_static" : "legacy_builder",
      mode: "off",
      reason: `lane ${input.lane} is off`,
    };
  }
  if (mode === "shadow") {
    return {
      impl: "formation_v1",
      mode: "shadow",
      reason: `lane ${input.lane} is in shadow; the result will be compared and discarded`,
    };
  }

  // A graduated lane has no allowlist to consult: every signed-in caller gets
  // it, including the account that signs up tomorrow.
  const scope = policy.primaryScope?.[input.lane] ?? "allowlist";
  if (scope === "all") {
    return {
      impl: "formation_v1",
      mode: "primary",
      reason: `lane ${input.lane} is primary for everyone`,
    };
  }
  const allowed =
    policy.repositoryAllowlist.includes(input.repository) ||
    policy.accountAllowlist.includes(input.accountId);
  if (!allowed) {
    return {
      impl: "formation_v1",
      mode: "shadow",
      reason: `lane ${input.lane} is primary but ${input.repository} is not allowlisted; \
running in shadow so the comparison still happens`,
    };
  }
  return {
    impl: "formation_v1",
    mode: "primary",
    reason: `lane ${input.lane} is primary and ${input.repository} is allowlisted`,
  };
}

/** A shadow result may never be acted on. */
export function mayRegister(decision: LaneDecision): boolean {
  return decision.mode === "primary";
}

// ──────────────────────────────────────────────────────── semantic comparison

/** One field where two implementations disagree. */
export interface Difference {
  field: string;
  existing: string;
  formation: string;
  /** How to read it. Only `unexpected_semantic_drift` fails a cutover. */
  classification: DifferenceClass;
  why: string;
}

/**
 * Why a difference exists, which is the whole point of comparing.
 *
 * A comparator that only says "these differ" makes every rollout a judgement
 * call taken under time pressure. Naming the kind lets a difference be
 * accepted once, in writing, instead of re-argued at each stage.
 */
export type DifferenceClass =
  /** Differs on every run of the same build and means nothing. */
  | "expected_non_semantic"
  /** A deliberate, recorded change of representation between versions. */
  | "expected_versioned_difference"
  /** The two implementations disagree about what the software IS. */
  | "unexpected_semantic_drift";

/** Fields whose disagreement is a recorded, deliberate change. */
export interface VersionedDifference {
  field: string;
  why: string;
}

/**
 * Compare two results for SEMANTIC equality.
 *
 * Deliberately blind to timestamps, temporary paths, attempt ids, log ordering
 * and host ids. Those differ on every run of the same build, and a comparator
 * that reported them would drown the differences that matter in noise nobody
 * would keep reading.
 *
 * What it does compare is everything a Run depends on: what gets executed,
 * where it listens, how readiness is judged, what state it may keep, and which
 * artifact it comes from.
 */
/**
 * A stable string for a value, so that comparing two of them compares CONTENT.
 *
 * `JSON.stringify` preserves key insertion order, which means two objects
 * carrying identical facts serialize differently whenever their producers
 * happened to build them in a different order. A comparator built on that
 * reports drift that does not exist — and worse, reports it intermittently,
 * which is the kind of gate people learn to override.
 *
 * Object keys are sorted at every depth. Array order is PRESERVED, because for
 * some arrays it is the meaning: `["python3","server.py"]` is not
 * `["server.py","python3"]`. Arrays whose order carries nothing are sorted by
 * the caller, through `unordered`.
 */
function canonical(value: unknown): string {
  const walk = (node: unknown): unknown => {
    if (node === null || typeof node !== "object") return node ?? null;
    if (Array.isArray(node)) return node.map(walk);
    return Object.fromEntries(
      Object.keys(node as Record<string, unknown>)
        .sort()
        .map((key) => [key, walk((node as Record<string, unknown>)[key])]),
    );
  };
  return JSON.stringify(walk(value) ?? null);
}

/**
 * The canonical form of a SET-shaped array: the same members in any order are
 * the same set. Sorting by each member's own canonical string keeps the result
 * independent of how either side happened to order it.
 */
function canonicalSet(value: unknown): string {
  if (!Array.isArray(value)) return canonical(value);
  return JSON.stringify(value.map(canonical).sort());
}

export function compareResults(
  existing: FormationResultWire,
  formation: FormationResultWire,
  versioned: VersionedDifference[] = [],
): Difference[] {
  const differences: Difference[] = [];
  const note = (
    field: string,
    a: unknown,
    b: unknown,
    options: { unordered?: boolean } = {},
  ) => {
    const render = options.unordered ? canonicalSet : canonical;
    const left = render(a ?? null);
    const right = render(b ?? null);
    if (left === right) return;
    const known = versioned.find((entry) => entry.field === field);
    differences.push({
      field,
      existing: left,
      formation: right,
      // Anything not recorded in advance is drift. Classifying an unexplained
      // difference as benign is how a cutover ships a behaviour change nobody
      // decided on.
      classification: known
        ? "expected_versioned_difference"
        : "unexpected_semantic_drift",
      why: known?.why ?? "not recorded as a deliberate change",
    });
  };

  note(
    "source_closure_ref",
    existing.source_closure_ref,
    formation.source_closure_ref,
  );
  note(
    "program_intent_ref",
    existing.program_intent_ref,
    formation.program_intent_ref,
  );
  note(
    "effective_build_plan_ref",
    existing.effective_build_plan_ref,
    formation.effective_build_plan_ref,
  );

  const process = (result: FormationResultWire) =>
    result.realization_candidates.find(
      (candidate) => candidate.kind === "process",
    );
  const left = process(existing);
  const right = process(formation);
  note(
    "launch.argv",
    left?.kind === "process" ? left.argv : null,
    right?.kind === "process" ? right.argv : null,
  );
  note(
    "launch.cwd",
    left?.kind === "process" ? left.cwd_relative : null,
    right?.kind === "process" ? right.cwd_relative : null,
  );
  note(
    "launch.public_env",
    left?.kind === "process" ? left.public_env : null,
    right?.kind === "process" ? right.public_env : null,
  );

  note(
    "runtime_requirements",
    existing.runtime_requirements,
    formation.runtime_requirements,
    { unordered: true },
  );
  note("exported_ports", existing.exported_ports, formation.exported_ports, {
    unordered: true,
  });
  note(
    "readiness_contracts",
    existing.readiness_contracts,
    formation.readiness_contracts,
    { unordered: true },
  );
  note(
    "state_slot_declarations",
    existing.state_slot_declarations,
    formation.state_slot_declarations,
    { unordered: true },
  );
  note(
    "binding_requirements",
    existing.binding_requirements,
    formation.binding_requirements,
    { unordered: true },
  );

  // Kind and digest, per materialization. Not size or producer: a producer
  // string is expected to differ between implementations, and reporting it
  // would mark every comparison as a difference.
  const shape = (result: FormationResultWire) =>
    result.materializations
      .map(
        (materialization) =>
          `${materialization.kind}:${materialization.digest}`,
      )
      .sort();
  note("materializations", shape(existing), shape(formation), {
    unordered: true,
  });

  note(
    "provenance.policy_version",
    existing.provenance.policy_version,
    formation.provenance.policy_version,
  );
  note(
    "provenance.network_policy",
    existing.provenance.network_policy,
    formation.provenance.network_policy,
  );
  return differences;
}

/** A Static Web manifest, reduced to what it MEANS to serve. */
export interface StaticManifestShape {
  entry_path?: string;
  routing?: { spa_fallback?: boolean };
  security?: { connect_src?: string[]; frame_ancestors?: string[] };
  files?: Record<string, { blob?: string; media_type?: string }>;
}

/** A manifest published before 2026-11 lists the retired Store origin; the
 *  producer has since dropped it. That is a deliberate contract change, not
 *  drift, so the legacy set compares equal to the current one. */
function currentFrameAncestors(list: string[] | undefined): string[] | undefined {
  if (!list) return list;
  return list.join("\0") === STATIC_WEB_FRAME_ANCESTORS_LEGACY_V1.join("\0")
    ? [...STATIC_WEB_FRAME_ANCESTORS]
    : list;
}

/**
 * Compare two Static Web manifests semantically.
 *
 * Byte equality is the wrong bar: the two producers may serialize differently
 * and still describe the same site. What must agree is the set of paths served,
 * the bytes behind each one, the entry, the fallback and the security policy —
 * because those are what a browser actually experiences.
 */
export function compareStaticManifests(
  existing: StaticManifestShape,
  formation: StaticManifestShape,
  versioned: VersionedDifference[] = [],
): Difference[] {
  const differences: Difference[] = [];
  const note = (
    field: string,
    a: unknown,
    b: unknown,
    options: { unordered?: boolean } = {},
  ) => {
    const render = options.unordered ? canonicalSet : canonical;
    const left = render(a ?? null);
    const right = render(b ?? null);
    if (left === right) return;
    const known = versioned.find((entry) => entry.field === field);
    differences.push({
      field,
      existing: left,
      formation: right,
      classification: known
        ? "expected_versioned_difference"
        : "unexpected_semantic_drift",
      why: known?.why ?? "not recorded as a deliberate change",
    });
  };

  note("entry_path", existing.entry_path, formation.entry_path);
  note(
    "routing.spa_fallback",
    existing.routing?.spa_fallback,
    formation.routing?.spa_fallback,
  );
  note(
    "security.connect_src",
    existing.security?.connect_src,
    formation.security?.connect_src,
    { unordered: true },
  );
  note(
    "security.frame_ancestors",
    currentFrameAncestors(existing.security?.frame_ancestors),
    currentFrameAncestors(formation.security?.frame_ancestors),
    // A CSP source list is a set: two hosts in a different order permit
    // exactly the same framing.
    { unordered: true },
  );

  const left = existing.files ?? {};
  const right = formation.files ?? {};
  const paths = [
    ...new Set([...Object.keys(left), ...Object.keys(right)]),
  ].sort();
  for (const path of paths) {
    if (!(path in right)) {
      note(`files[${path}]`, left[path]?.blob ?? "present", null);
      continue;
    }
    if (!(path in left)) {
      note(`files[${path}]`, null, right[path]?.blob ?? "present");
      continue;
    }
    // The bytes behind a path, not its size or its order.
    note(`files[${path}].blob`, left[path]?.blob, right[path]?.blob);
    note(
      `files[${path}].media_type`,
      left[path]?.media_type,
      right[path]?.media_type,
    );
  }
  return differences;
}

/** Whether a comparison clears a cutover gate. */
export function blocksCutover(differences: Difference[]): boolean {
  return differences.some(
    (difference) => difference.classification === "unexpected_semantic_drift",
  );
}

/** Fields the comparator deliberately ignores, named so the omission is a
 *  decision rather than an oversight. */
export const IGNORED_BY_COMPARATOR = [
  "job_id",
  "attempt_id",
  "attempt_fence",
  "created_at",
  "diagnostics",
  "materializations[].size_bytes",
  "materializations[].producer",
  "provenance.formation_service_version",
  "provenance.builder_catalog_version",
  "provenance.isolation",
] as const;
