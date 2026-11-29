/**
 * #1572 state migration effect policy (`ato.state-migration-effect-policy/1`).
 *
 * A portable-application bundle has no explicit effects field. The wire only
 * carries what the selected Derivation declares: its runtime network
 * requirements (egress destinations, fixed TCP listeners), its secret
 * bindings, its model-set inputs and its host requirements. This module
 * derives the migration's effect class from exactly those declared facts and
 * decides whether the old D's state may be moved onto the new D without a
 * human decision.
 *
 * The vocabulary is NOT redefined here. `SAFE_EFFECTS` in
 * `../runtime_network/select` already owns `pure | idempotent |
 * record-substitutable`, and `ato.runtime-network/0` owns the two unsafe
 * classes `requires-confirmation | non-repeatable`. Those five strings form
 * `MigrationEffect`; the decision below is expressed by asking
 * `SAFE_EFFECTS` whether the derived class is disposable.
 *
 * Derived-fact mapping (fail closed at every step):
 *
 *   no egress, no secret bindings,
 *   no model sets                     -> pure                  accepted
 *   model sets only                   -> record-substitutable   accepted
 *   egress, every entry a recognized
 *   host/port external destination    -> idempotent             accepted only with
 *                                                              an explicit in-scope
 *                                                              approval, else
 *                                                              rejected with
 *                                                              side_effect_policy_violation
 *   fixed TCP listeners               -> non-repeatable         rejected
 *   secret bindings                   -> non-repeatable         rejected
 *   any unrecognized egress entry     -> non-repeatable         rejected
 *   unrecognized host requirement     -> non-repeatable         rejected
 *   unrecognized input shape          -> non-repeatable         rejected
 *   host requirement only             -> pure (placement, not  accepted
 *                                       an effect)
 *
 * Why this mapping:
 * - `pure` is the existing "nothing outside the attempt" class: an app with
 *   no external destination and no credential use cannot mutate the world.
 * - Model-set inputs are digest-pinned immutable content. Reading them again
 *   observes the same bytes, so the attempt's use of them is captured by a
 *   record and needs no new effect: `record-substitutable`.
 * - Egress to a declared host/port is an external call. Whether the remote
 *   service treats it idempotently is not knowable from the declaration, so
 *   the class is `idempotent` at best and the policy requires an explicit
 *   owner approval before it runs unattended.
 * - A fixed TCP listener is external ingress: an outside counterparty can
 *   drive the app and change its state, so repeating the migration is not
 *   equivalent. `non-repeatable`.
 * - A secret binding hands the workload a credential at run time; what it is
 *   used for is outside the migration's knowledge, so it cannot be proven
 *   idempotent. `non-repeatable`.
 * - Host requirements only constrain placement (OS, arch, GPU, memory). They
 *   are not effects: they leave the class as derived from the network and
 *   input facts, and are reported as a reason.
 *
 * `requires-confirmation` stays in the vocabulary for the `ato.runtime-network/0`
 * wire, but this policy never derives it: a fact this module cannot classify
 * is `non-repeatable`, never "ask someone". An approval cannot unlock it.
 */
import { z } from "zod";

import { hostRequirementSchema } from "../host_requirement";
import { SAFE_EFFECTS } from "../runtime_network/select";

/** Wire schema id of the decision artifact. */
export const MIGRATION_EFFECT_POLICY_SCHEMA =
  "ato.state-migration-effect-policy/1" as const;

/**
 * The only approval scope this policy understands. An approval for anything
 * else is not an approval for this migration.
 */
export const MIGRATION_APPROVAL_SCOPE = "state-migration" as const;

/** Bounded arrays: a real bundle cannot declare more, and a loop stays cheap. */
const MAX_EGRESS = 64;
const MAX_FIXED_TCP = 64;
const MAX_SECRET_BINDINGS = 64;
const MAX_MODEL_SETS = 16;

/** An approval issued further in the future than this is not yet valid. */
export const MIGRATION_APPROVAL_CLOCK_SKEW_MS = 5 * 60 * 1000;

const SHA256_REF = /^sha256:[0-9a-f]{64}$/;
/** The bundle transport digest, with or without the `sha256:` spelling. */
const BUNDLE_DIGEST = /^(?:sha256:)?[0-9a-f]{64}$/;
const RFC3339 =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/;
const HOSTNAME =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/i;

/** A single bounded token: no whitespace, no control characters. */
const boundedToken = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine(
      (value) => !/[\s\x00-\x1f\x7f]/.test(value),
      "must be a single token",
    );

/**
 * The only egress declaration this policy recognizes as an idempotent
 * external network destination: one host and one port, optionally scoped to
 * an execution phase. Anything else — a CIDR range, an unknown protocol
 * field, a write operation marker — is not classifiable and is refused.
 */
const recognizedEgressSchema = z.strictObject({
  host: z.string().min(1).max(253).regex(HOSTNAME),
  port: z.number().int().min(1).max(65535),
  phase: z.enum(["dependencies", "build", "runtime"]).optional(),
  protocol: z.enum(["https", "http"]).optional(),
});

const bundleFactsSchema = z.strictObject({
  bundleSha256: z.string().regex(BUNDLE_DIGEST),
  derivationRef: z.string().regex(SHA256_REF),
  network: z
    .strictObject({
      egress: z.array(z.unknown()).max(MAX_EGRESS).optional(),
      fixed_tcp: z.array(z.unknown()).max(MAX_FIXED_TCP).optional(),
    })
    .optional(),
  secretBindingIds: z
    .array(boundedToken(128))
    .max(MAX_SECRET_BINDINGS)
    .optional(),
  modelSetRefs: z.array(boundedToken(128)).max(MAX_MODEL_SETS).optional(),
  host: z.unknown().optional(),
});

const approvalSchema = z.strictObject({
  approvedBy: boundedToken(128),
  approvedAt: z
    .string()
    .regex(RFC3339)
    .refine(
      (value) => Number.isFinite(Date.parse(value)),
      "invalid RFC3339 timestamp",
    ),
  scope: z.string().min(1).max(128),
});

const migrationEffectPolicyInputSchema = z.strictObject({
  from: bundleFactsSchema,
  to: bundleFactsSchema,
  // Classified separately so an invalid approval is reported as such instead
  // of collapsing the whole input into one opaque failure.
  approval: z.unknown().optional(),
});

/** The five existing effect classes, in increasing risk/unknown order. */
export type MigrationEffect =
  | "pure"
  | "idempotent"
  | "record-substitutable"
  | "requires-confirmation"
  | "non-repeatable";

const EFFECT_RANK: Record<MigrationEffect, number> = {
  pure: 0,
  "record-substitutable": 1,
  idempotent: 2,
  "requires-confirmation": 3,
  "non-repeatable": 4,
};

function strongestEffect(
  a: MigrationEffect,
  b: MigrationEffect,
): MigrationEffect {
  return EFFECT_RANK[a] >= EFFECT_RANK[b] ? a : b;
}

export type MigrationEffectPolicyReasonCode =
  | "migration_input_invalid"
  | "no_external_effect"
  | "external_network_idempotent"
  | "model_set_record_substitutable"
  | "host_requirement_declared"
  | "egress_unrecognized"
  | "fixed_tcp_declared"
  | "secret_bindings_declared"
  | "secret_bindings_unrecognized"
  | "model_set_refs_unrecognized"
  | "host_requirement_unrecognized"
  | "approval_invalid"
  | "approval_scope_mismatch"
  | "approval_not_yet_valid"
  | "idempotent_network_approved"
  | "approval_not_required"
  | "approval_not_applicable"
  | "side_effect_policy_violation"
  | "side_effect_not_idempotent";

export interface MigrationEffectPolicyReason {
  code: MigrationEffectPolicyReasonCode;
  detail?: string;
}

/** The declared facts of one side of the migration (one portable D). */
export interface MigrationBundleFacts {
  /** The byte-identical transport SHA-256 of the bundle this D was selected from. */
  bundleSha256: string;
  /** `sha256:` ref of the selected Derivation. */
  derivationRef: string;
  /** Runtime network requirements declared by the bundle's report. */
  network?: {
    egress?: unknown[];
    fixed_tcp?: unknown[];
  };
  /** Secret binding ids, never their values. */
  secretBindingIds?: string[];
  /** Digests/refs of the model-set inputs the route declares. */
  modelSetRefs?: string[];
  /** The route's `requirements.host` projection, opaque here. */
  host?: unknown;
}

/** An explicit, in-scope owner approval of an idempotent external effect. */
export interface MigrationApproval {
  approvedBy: string;
  approvedAt: string;
  scope: string;
}

export interface MigrationEffectPolicyInput {
  from: MigrationBundleFacts;
  to: MigrationBundleFacts;
  approval?: MigrationApproval | null;
}

export interface MigrationEffectPolicyDecision {
  schema: typeof MIGRATION_EFFECT_POLICY_SCHEMA;
  evaluated_at: string;
  effects: MigrationEffect;
  decision: "accepted" | "rejected";
  /**
   * True only when a human can still unlock the migration with an approval.
   * A non-repeatable effect is rejected whether or not one was supplied.
   */
  requires_approval: boolean;
  reasons: MigrationEffectPolicyReason[];
}

const MAX_DETAIL_CHARS = 300;

function detail(text: string): string {
  return text.length <= MAX_DETAIL_CHARS
    ? text
    : `${text.slice(0, MAX_DETAIL_CHARS - 3)}...`;
}

function hasDuplicates(values: readonly string[]): boolean {
  return new Set(values).size !== values.length;
}

interface SideDerivation {
  effect: MigrationEffect;
  reasons: MigrationEffectPolicyReason[];
}

function deriveSideEffects(
  side: z.infer<typeof bundleFactsSchema>,
  label: "from" | "to",
): SideDerivation {
  const reasons: MigrationEffectPolicyReason[] = [];
  let effect: MigrationEffect = "pure";
  const raise = (next: MigrationEffect) => {
    effect = strongestEffect(effect, next);
  };

  const egress = side.network?.egress ?? [];
  const fixedTcp = side.network?.fixed_tcp ?? [];
  const secrets = side.secretBindingIds ?? [];
  const modelSets = side.modelSetRefs ?? [];

  // 1. External egress. Each entry must be a recognized host/port
  //    destination; an unrecognized one is not classifiable.
  if (egress.length > 0) {
    let recognized = 0;
    for (const entry of egress) {
      if (recognizedEgressSchema.safeParse(entry).success) recognized += 1;
    }
    const unrecognized = egress.length - recognized;
    if (unrecognized > 0) {
      raise("non-repeatable");
      reasons.push({
        code: "egress_unrecognized",
        detail: detail(
          `${label}: ${unrecognized} of ${egress.length} egress declaration(s) are not a recognized host/port destination`,
        ),
      });
    }
    if (recognized > 0) {
      raise("idempotent");
      reasons.push({
        code: "external_network_idempotent",
        detail: detail(
          `${label}: ${recognized} declared egress destination(s)`,
        ),
      });
    }
  }

  // 2. Fixed TCP listeners are external ingress: an outside party can drive
  //    the app, so a repeat is not equivalent.
  if (fixedTcp.length > 0) {
    raise("non-repeatable");
    reasons.push({
      code: "fixed_tcp_declared",
      detail: detail(`${label}: ${fixedTcp.length} fixed TCP listener(s)`),
    });
  }

  // 3. Secret bindings. Only ids are facts; the values never reach this
  //    policy.
  if (secrets.length > 0) {
    if (hasDuplicates(secrets)) {
      reasons.push({
        code: "secret_bindings_unrecognized",
        detail: `${label}: duplicate secret binding id`,
      });
    }
    raise("non-repeatable");
    reasons.push({
      code: "secret_bindings_declared",
      detail: detail(
        `${label}: ${secrets.length} secret binding(s); the workload's external effect cannot be proven idempotent`,
      ),
    });
  }

  // 4. Model sets are digest-pinned immutable inputs: replay reads the same
  //    bytes, so their use is record-substitutable rather than an effect.
  if (modelSets.length > 0) {
    if (hasDuplicates(modelSets)) {
      raise("non-repeatable");
      reasons.push({
        code: "model_set_refs_unrecognized",
        detail: `${label}: duplicate model set ref`,
      });
    } else {
      raise("record-substitutable");
      reasons.push({
        code: "model_set_record_substitutable",
        detail: detail(
          `${label}: ${modelSets.length} digest-pinned model set input(s)`,
        ),
      });
    }
  }

  // 5. Host requirements constrain placement only; they are reported but do
  //    not change the class. A host shape the authority would not have
  //    produced is not classifiable.
  if (side.host !== undefined && side.host !== null) {
    if (hostRequirementSchema.safeParse(side.host).success) {
      reasons.push({
        code: "host_requirement_declared",
        detail: `${label}: host condition is a placement constraint, not an effect`,
      });
    } else {
      raise("non-repeatable");
      reasons.push({
        code: "host_requirement_unrecognized",
        detail: `${label}: host condition is not a recognized requirements.host shape`,
      });
    }
  }

  return { effect, reasons };
}

type ApprovalClassification =
  | { status: "absent" }
  | { status: "in_scope"; approval: z.infer<typeof approvalSchema> }
  | { status: "invalid"; reason: MigrationEffectPolicyReason };

function classifyApproval(
  raw: unknown,
  evaluatedAt: Date,
): ApprovalClassification {
  if (raw === undefined || raw === null) return { status: "absent" };
  const parsed = approvalSchema.safeParse(raw);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, 4)
      .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`);
    return {
      status: "invalid",
      reason: {
        code: "approval_invalid",
        detail: detail(issues.join("; ")),
      },
    };
  }
  const approval = parsed.data;
  if (approval.scope !== MIGRATION_APPROVAL_SCOPE) {
    return {
      status: "invalid",
      reason: {
        code: "approval_scope_mismatch",
        detail: detail(
          `scope=${approval.scope} is not ${MIGRATION_APPROVAL_SCOPE}`,
        ),
      },
    };
  }
  if (
    Date.parse(approval.approvedAt) >
    evaluatedAt.getTime() + MIGRATION_APPROVAL_CLOCK_SKEW_MS
  ) {
    return {
      status: "invalid",
      reason: {
        code: "approval_not_yet_valid",
        detail: `approvedAt=${approval.approvedAt} is in the future`,
      },
    };
  }
  return { status: "in_scope", approval };
}

/**
 * Decide whether the state recorded for `from` may be moved onto `to`.
 *
 * Fail closed: an input the schema cannot read, an effect class the policy
 * cannot classify, and an idempotent external network without an explicit
 * in-scope approval all reject. The decision is evidence — the caller still
 * has to persist it (`ato.state-migration-evidence/1`) and enforce it.
 */
export function evaluateMigrationEffectPolicy(
  input: MigrationEffectPolicyInput,
): MigrationEffectPolicyDecision {
  const evaluatedAt = new Date();
  const evaluatedAtIso = evaluatedAt.toISOString();

  const parsed = migrationEffectPolicyInputSchema.safeParse(input);
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, 8)
      .map((issue) => `${issue.path.join(".") || "<root>"}: ${issue.message}`);
    return {
      schema: MIGRATION_EFFECT_POLICY_SCHEMA,
      evaluated_at: evaluatedAtIso,
      effects: "non-repeatable",
      decision: "rejected",
      requires_approval: false,
      reasons: [
        { code: "migration_input_invalid", detail: detail(issues.join("; ")) },
      ],
    };
  }

  const from = deriveSideEffects(parsed.data.from, "from");
  const to = deriveSideEffects(parsed.data.to, "to");
  const effects = strongestEffect(from.effect, to.effect);
  const reasons: MigrationEffectPolicyReason[] = [
    ...from.reasons,
    ...to.reasons,
  ];
  const approval = classifyApproval(parsed.data.approval, evaluatedAt);

  if (effects === "idempotent") {
    if (approval.status === "in_scope") {
      reasons.push({
        code: "idempotent_network_approved",
        detail: detail(
          `approvedBy=${approval.approval.approvedBy} approvedAt=${approval.approval.approvedAt} scope=${approval.approval.scope}`,
        ),
      });
      return {
        schema: MIGRATION_EFFECT_POLICY_SCHEMA,
        evaluated_at: evaluatedAtIso,
        effects,
        decision: "accepted",
        requires_approval: false,
        reasons,
      };
    }
    if (approval.status === "invalid") reasons.push(approval.reason);
    reasons.push({
      code: "side_effect_policy_violation",
      detail: detail(
        "idempotent external network requires an explicit approval with scope=state-migration",
      ),
    });
    return {
      schema: MIGRATION_EFFECT_POLICY_SCHEMA,
      evaluated_at: evaluatedAtIso,
      effects,
      decision: "rejected",
      requires_approval: true,
      reasons,
    };
  }

  if (SAFE_EFFECTS.has(effects)) {
    // pure or record-substitutable: the vocabulary already says an attempt is
    // disposable. Nothing external can be mutated.
    if (reasons.length === 0) {
      reasons.push({
        code: "no_external_effect",
        detail:
          "from and to declare no egress, fixed TCP, secret bindings or model sets",
      });
    }
    if (approval.status === "in_scope") {
      reasons.push({
        code: "approval_not_required",
        detail: `effects=${effects} is decidable without an approval`,
      });
    }
    return {
      schema: MIGRATION_EFFECT_POLICY_SCHEMA,
      evaluated_at: evaluatedAtIso,
      effects,
      decision: "accepted",
      requires_approval: false,
      reasons,
    };
  }

  // requires-confirmation / non-repeatable: an unknown external effect.
  if (approval.status === "in_scope") {
    reasons.push({
      code: "approval_not_applicable",
      detail: `effects=${effects} is not unlockable by an approval`,
    });
  }
  reasons.push({
    code: "side_effect_not_idempotent",
    detail: detail(
      `derived effects=${effects}; an effect the migration cannot prove idempotent is never repeated automatically`,
    ),
  });
  return {
    schema: MIGRATION_EFFECT_POLICY_SCHEMA,
    evaluated_at: evaluatedAtIso,
    effects,
    decision: "rejected",
    requires_approval: false,
    reasons,
  };
}
