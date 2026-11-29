/**
 * `ato.formation-job.v1` / `ato.formation-result.v1` — the TypeScript half.
 *
 * The canonical definition is Rust (`ato` `lib/ipc/src/formation.rs`). This
 * side produces jobs and validates results, and the two are pinned together by
 * golden fixtures: a field that canonicalizes differently here is a digest that
 * disagrees, and a digest that disagrees is a build the control plane and the
 * worker each believe is a different build.
 *
 * ## What Formation must never be handed
 *
 * A Formation payload describes CODE. A ComputeInstance, a Run, a writer fence,
 * a state revision, a host path or port, a lease, a stable URL, a secret or a
 * session all belong to a tenant's execution. They are refused BY NAME, at any
 * depth, before typed validation — a field that is silently dropped is a field
 * somebody keeps sending and eventually depends on.
 */
import { z } from "zod";
import { canonicalJson } from "../execution_contract_v1";
import {
  receiptObservationProblem,
  type ContractVerificationObservationLike,
} from "../contract_verification_receipt";
import { SOURCE_RESOLVER_CONTRACT_VERSION } from "../submission_wizard/source_materialization_job";
import {
  parseSourceMeasurements,
  CURRENT_FORMATION_SOURCE_RESOLVERS as FORMATION_SOURCE_RESOLVERS,
} from "../source_measurements";
export { FORMATION_SOURCE_RESOLVERS };

export const FORMATION_JOB_V1_PROTOCOL = "ato.formation-job.v1";
export const FORMATION_RESULT_V1_PROTOCOL = "ato.formation-result.v1";
export const FORMATION_SOURCE_ARCHIVE_POLICY_V1 = "formation-source-archive-v1";

/** Refused at any depth. Mirrors `FORBIDDEN_FORMATION_FIELDS` in Rust. */
export const FORBIDDEN_FORMATION_FIELDS = [
  "compute_instance_id",
  "run_id",
  "writer_fence",
  "revision_ref",
  "state_revision",
  "host_path",
  "host_port",
  "lease_id",
  "stable_url",
  "secret",
  "secret_value",
  "redeemed_grant",
  "session_id",
  "browser_session",
] as const;

export type FormationErrorCode =
  | "ATO_ERR_FORMATION_UNSUPPORTED_VERSION"
  | "ATO_ERR_FORMATION_FORBIDDEN_FIELD"
  | "ATO_ERR_FORMATION_MALFORMED"
  | "ATO_ERR_FORMATION_JOB_INVALID"
  | "ATO_ERR_FORMATION_SOURCE_INVALID"
  | "ATO_ERR_FORMATION_SOURCE_NOT_PINNED"
  | "ATO_ERR_FORMATION_TARGET_INVALID"
  | "ATO_ERR_FORMATION_POLICY_INVALID"
  | "ATO_ERR_FORMATION_POLICY_UNSAFE"
  | "ATO_ERR_FORMATION_OUTPUT_UNSUPPORTED"
  | "ATO_ERR_FORMATION_UNSUPPORTED_FORMATION_KIND"
  | "ATO_ERR_FORMATION_UNSUPPORTED_SCHEMA_PROFILE"
  | "ATO_ERR_FORMATION_RESULT_INVALID";

export type FormationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: FormationErrorCode; detail: string };

const fail = <T>(
  code: FormationErrorCode,
  detail: string,
): FormationResult<T> => ({
  ok: false,
  code,
  detail,
});

// ─────────────────────────────────────────────────────────────────── the types

export type RequestedOutputV1 =
  | "static_web"
  | "process_workspace"
  | "oci_image"
  | "source_archive"
  /**
   * #1570: a portable-application bundle (wire v3, profile
   * `ato.portable-application/1`). Additive; `oci_image` stays reserved.
   */
  | "portable_application";
export type FormationNetworkPolicyV1 = "denied" | "dependency_resolution";
export type FormationStatusV1 = "succeeded" | "failed" | "cancelled";
export type MaterializationKindV1 =
  | "static_web"
  | "process_workspace"
  | "oci"
  /**
   * #1570: the produced .capsule bundle. `content_ref`/`digest` are the bundle
   * transport sha256; the bundle itself is the portable-application object
   * graph, not a workspace tar.
   */
  | "portable_application";
export type RequirementResolutionV1 =
  | "authored"
  | "detected_from_source"
  | "policy_default";

export interface FormationTargetV1 {
  triple: string;
  /** The guest path the workspace is built at AND restored to — the same
   *  string, or an interpreter shebang written during the build points
   *  somewhere that does not exist at runtime. */
  workspace_guest_root: string;
}

export type FormationSourceV1 =
  | {
      kind: "git_hub";
      owner: string;
      repository: string;
      requested_ref: string;
      /** Full commit id. A branch moves; identity must not. */
      resolved_commit_sha: string;
      subdirectory: string;
    }
  | {
      kind: "uploaded_archive";
      archive_ref: string;
      expected_archive_digest: string;
      expected_source_tree_digest?: string;
      subdirectory: string;
    }
  | { kind: "existing_source_closure"; source_closure_ref: string };

export interface FormationPolicyV1 {
  policy_version: string;
  network: FormationNetworkPolicyV1;
  publish_enabled: boolean;
  /** Server-authored restricted private process lane; never an approval. */
  private_isolated?: boolean;
}

export interface FormationJobV1 {
  protocol: string;
  job_id: string;
  request_idempotency_key: string;
  source: FormationSourceV1;
  requested_outputs: RequestedOutputV1[];
  target: FormationTargetV1;
  policy: FormationPolicyV1;
  authoring?: {
    manifest_toml?: string;
    overrides: Record<string, string>;
    /** #1570 additive: explicit D selection for a multi-Derivation v2 job. */
    derivation_ref?: string;
  };
}

export interface FormationMaterializationV1 {
  kind: MaterializationKindV1;
  content_ref: string;
  media_type: string;
  digest: string;
  size_bytes: number;
  target: FormationTargetV1;
  compatibility: Record<string, string>;
  producer: string;
}

export type RealizationCandidateV1 =
  | {
      kind: "process";
      argv: string[];
      cwd_relative: string;
      public_env: Record<string, string>;
      workspace_materialization_ref: string;
    }
  | {
      kind: "static_browser";
      materialization_ref: string;
      entry_path: string;
      spa_fallback: boolean;
    }
  | {
      /** #1570: the produced portable-application bundle (wire v3). */
      kind: "portable_application";
      derivation_ref: string;
      bundle_artifact_ref: string;
      schema_profile: string;
    };

export type ReadinessContractV1 =
  | { kind: "http"; port_name: string; path: string }
  | { kind: "tcp"; port_name: string }
  | { kind: "process" };

/**
 * What the builder actually verified about the source, before it built.
 *
 * The worker already fetches the archive and checks the archive digest and the
 * tree digest against what was asked for, then derives the Source Closure from
 * the tree digest, the resolver contract and the subdirectory. Until now none of
 * that survived the build: the result kept `source_closure_ref`, from which the
 * tree digest cannot be recovered, so an App could be perfectly traceable and
 * still have no recorded route back to its bytes.
 *
 * Three distinct identities, deliberately not collapsed:
 *   archive_digest  — one encoding of the tree (`.tar.zst` bytes)
 *   tree_digest     — the materialized tree itself
 *   source_closure  — tree_digest + resolver_contract_version + subdirectory
 *
 * Optional because results predating it must keep parsing. A missing block is
 * an App whose source was never recorded, which is a gap to report, not a
 * value to invent.
 */
export interface FormationSourceEvidenceV1 {
  archive_digest: string;
  tree_digest: string;
  resolver_contract_version: string;
  subdirectory: string;
  /** Optional together. Full verified archive, before subdirectory selection. */
  observed_file_count?: number;
  observed_uncompressed_bytes?: number;
}

/** The legacy projection remains a distinct identity; it is never an alias for
 * the current full-tree verifier. Only the current verifier supplies counters. */
export function validateFormationSourceEvidence(
  evidence: FormationSourceEvidenceV1,
): FormationResult<FormationSourceEvidenceV1> {
  if (
    evidence === null ||
    typeof evidence !== "object" ||
    Array.isArray(evidence)
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence must be an object",
    );
  const allowed = new Set([
    "archive_digest",
    "tree_digest",
    "resolver_contract_version",
    "subdirectory",
    "observed_file_count",
    "observed_uncompressed_bytes",
  ]);
  if (Object.keys(evidence).some((key) => !allowed.has(key)))
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence carries an unsupported field",
    );
  for (const value of [evidence.archive_digest, evidence.tree_digest])
    if (!isContentAddress(value))
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "source_evidence digest is not a content address",
      );
  if (evidence.archive_digest === evidence.tree_digest)
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence archive and tree digests must differ",
    );
  const current = (FORMATION_SOURCE_RESOLVERS as readonly string[]).includes(
    evidence.resolver_contract_version,
  );
  if (
    !current &&
    evidence.resolver_contract_version !== SOURCE_RESOLVER_CONTRACT_VERSION
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence resolver contract is unsupported",
    );
  if (
    typeof evidence.subdirectory !== "string" ||
    !isContainedSubdirectory(evidence.subdirectory)
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence subdirectory is invalid",
    );
  try {
    if (parseSourceMeasurements(evidence) && !current)
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "legacy projection evidence cannot supply full-tree measurements",
      );
  } catch {
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence measurements are invalid",
    );
  }
  return { ok: true, value: evidence };
}

/** Bind evidence to the source already declared by this exact Job. */
export function validateFormationSourceEvidenceForSource(
  source: FormationSourceV1 | undefined,
  evidence: FormationSourceEvidenceV1,
): FormationResult<FormationSourceEvidenceV1> {
  const checked = validateFormationSourceEvidence(evidence);
  if (!checked.ok) return checked;
  if (
    !source ||
    (source.kind !== "git_hub" &&
      source.kind !== "uploaded_archive" &&
      source.kind !== "existing_source_closure")
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence has no declared job source",
    );
  if (source.kind === "existing_source_closure")
    return parseSourceMeasurements(evidence)
      ? fail(
          "ATO_ERR_FORMATION_RESULT_INVALID",
          "a reused closure cannot claim a fresh archive measurement",
        )
      : checked;
  if (source.subdirectory !== evidence.subdirectory)
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence subdirectory differs from the job source",
    );
  if (
    source.kind === "uploaded_archive" &&
    (source.expected_archive_digest !== evidence.archive_digest ||
      (source.expected_source_tree_digest !== undefined &&
        source.expected_source_tree_digest !== evidence.tree_digest))
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "source_evidence differs from the pinned upload digests",
    );
  return checked;
}

export interface FormationResultCommon {
  protocol: string;
  job_id: string;
  attempt_id: string;
  /** Monotonic per job. A superseded attempt is refused on this alone. */
  attempt_fence: number;
  status: FormationStatusV1;
  formation_key: string;
  source_revision_ref: string;
  source_closure_ref: string;
  /** Additive. Absent on every result written before this field existed. */
  source_evidence?: FormationSourceEvidenceV1;
  program_intent_ref?: string;
  effective_build_plan_ref?: string;
  root_computation_ref?: string;
  compute_schema_ref: string;
  materializations: FormationMaterializationV1[];
  runtime_requirements: {
    name: string;
    version: string;
    resolution: RequirementResolutionV1;
  }[];
  realization_candidates: RealizationCandidateV1[];
  exported_ports: { name: string; protocol: string; guest_port: number }[];
  readiness_contracts: ReadinessContractV1[];
  state_slot_declarations: {
    state_key: string;
    mount_target: string;
    access: "read_only" | "read_write";
    protocol: string;
  }[];
  binding_requirements: {
    name: string;
    kind: "secret" | "external_service";
    required: boolean;
  }[];
  provenance: {
    formation_service_version: string;
    builder_catalog_version: string;
    policy_version: string;
    network_policy: FormationNetworkPolicyV1;
    isolation: string;
    field_origins: Record<string, RequirementResolutionV1>;
  };
  diagnostics: {
    severity: "info" | "warning" | "error";
    code: string;
    message: string;
  }[];
  deterministic_inputs_digest: string;
}

export interface FormationResultV1 extends FormationResultCommon {
  program_intent_ref: string;
  effective_build_plan_ref: string;
}

export const FORMATION_RESULT_V2_PROTOCOL = "ato.formation-result.v2";
export interface FormationOutcome {
  state: "not_attempted" | "succeeded" | "failed" | "not_applicable";
  reason?: string;
}
/**
 * #1570 Gate A: the portable-application formation result. These fields are
 * additive to every existing v2 result; a result without `formation_kind` keeps
 * the pre-#1570 meaning exactly. The names are proposed to match the Rust
 * worker (`p1570-rust`); the TypeScript side must not invent a second set.
 */
export const PORTABLE_FORMATION_KIND = "portable_v2" as const;
export const PORTABLE_SCHEMA_PROFILE = "ato.portable-application/1" as const;
/** Media type of the produced wire-v3 bundle materialization. */
export const PORTABLE_MATERIALIZATION_MEDIA_TYPE =
  "application/vnd.ato.portable-application.v3" as const;

export interface FormationResultV2 extends FormationResultCommon {
  protocol: typeof FORMATION_RESULT_V2_PROTOCOL;
  contract_ref: string;
  derivation_ref: string;
  /** Opaque, immutable Rust verification input. Its canonical K/D identity is
   * checked by the Rust verifier before a Run uses it; it is not a receipt. */
  frozen_verification_input?: {
    schema: "ato.frozen-verification-input/1";
    contract_ref: string;
    derivation_ref: string;
    contract: Record<string, unknown>;
    derivation: Record<string, unknown>;
  };
  /** `portable_v2` marks the #1570 portable-application result. */
  formation_kind?: string;
  /** Must be `ato.portable-application/1` when formation_kind is portable_v2. */
  schema_profile?: string;
  /** Transport SHA-256 of the .capsule bundle (`sha256:<64hex>`). */
  portable_bundle_sha256?: string;
  /** Gate B source: the capsule_bundles row created from the uploaded artifact. */
  portable_bundle_artifact_ref?: string;
  outcomes: {
    seal: FormationOutcome;
    runtime_verification: FormationOutcome;
    cleanup: FormationOutcome;
    publication: FormationOutcome;
  };
  /** Opaque Rust evidence. No TypeScript K evaluation. */
  verification_receipt: Record<string, unknown> | null;
}
export type FormationResultWire = FormationResultV1 | FormationResultV2;

// ────────────────────────────────────────────────────────────────── validation

const CONTENT_ADDRESS = /^sha256:[0-9a-f]{64}$/;
const FULL_COMMIT = /^([0-9a-f]{40}|[0-9a-f]{64})$/;

export function isContentAddress(value: unknown): value is string {
  return typeof value === "string" && CONTENT_ADDRESS.test(value);
}

/** A repository-relative path that cannot leave its repository. */
export function isContainedSubdirectory(value: string): boolean {
  if (value === "") return true;
  if (value.startsWith("/") || value.startsWith("\\") || value.includes("\0")) {
    return false;
  }
  return value
    .split("/")
    .every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

/**
 * Walk a payload for any forbidden key, at any depth.
 *
 * Run BEFORE typed validation. A typed check catches an unexpected field where
 * a known shape is expected, but a forbidden key inside a free-form map — an
 * override table, a compatibility map — would sail through, and those maps are
 * exactly where somebody would try to hide one.
 */
export function findForbiddenField(value: unknown): string | null {
  if (Array.isArray(value)) {
    for (const item of value) {
      const found = findForbiddenField(item);
      if (found) return found;
    }
    return null;
  }
  if (value && typeof value === "object") {
    for (const [key, nested] of Object.entries(value)) {
      if (
        FORBIDDEN_FORMATION_FIELDS.includes(
          key.toLowerCase() as (typeof FORBIDDEN_FORMATION_FIELDS)[number],
        )
      ) {
        return key;
      }
      const found = findForbiddenField(nested);
      if (found) return found;
    }
  }
  return null;
}

/** Returns a failure, or null when the target is fine. Generic in the caller's
 *  success type so it can be returned directly from either validator. */
function validateTarget<T>(
  target: FormationTargetV1,
): Extract<FormationResult<T>, { ok: false }> | null {
  if (!target || !target.triple?.trim()) {
    return fail<T>(
      "ATO_ERR_FORMATION_TARGET_INVALID",
      "target triple is empty",
    ) as Extract<FormationResult<T>, { ok: false }>;
  }
  const root = target.workspace_guest_root ?? "";
  if (!root.startsWith("/") || root.includes("/../") || root.endsWith("/..")) {
    return fail<T>(
      "ATO_ERR_FORMATION_TARGET_INVALID",
      `workspace_guest_root ${JSON.stringify(root)} must be an absolute, traversal-free guest path`,
    ) as Extract<FormationResult<T>, { ok: false }>;
  }
  return null;
}

/** Source-only is receiver-first: required fields must reach Rust unchanged. */
const sourceOnlyJobSchema = z
  .object({
    protocol: z.literal(FORMATION_JOB_V1_PROTOCOL),
    job_id: z.string().regex(/^fjob_[A-Za-z0-9_-]{1,120}$/),
    request_idempotency_key: z.string().min(8).max(256),
    source: z
      .object({
        kind: z.literal("git_hub"),
        owner: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9-]{0,38}$/),
        repository: z
          .string()
          .regex(/^[A-Za-z0-9_.-]{1,100}$/)
          .refine((value) => value !== "." && value !== ".."),
        requested_ref: z
          .string()
          .min(1)
          .max(256)
          .refine((value) => !/[\x00-\x20\x7f\\]/.test(value)),
        resolved_commit_sha: z.string().regex(FULL_COMMIT),
        subdirectory: z.string().max(512).refine(isContainedSubdirectory),
      })
      .strict(),
    requested_outputs: z.tuple([z.literal("source_archive")]),
    target: z
      .object({
        triple: z.string().min(1).max(128),
        workspace_guest_root: z.string().min(1).max(512),
      })
      .strict(),
    policy: z
      .object({
        policy_version: z.literal(FORMATION_SOURCE_ARCHIVE_POLICY_V1),
        network: z.literal("denied"),
        publish_enabled: z.literal(false),
      })
      .strict(),
  })
  .strict();

export function validateFormationJobV1(
  job: FormationJobV1,
): FormationResult<FormationJobV1> {
  const forbidden = findForbiddenField(job);
  if (forbidden) {
    return fail(
      "ATO_ERR_FORMATION_FORBIDDEN_FIELD",
      `Formation payload carries ${JSON.stringify(forbidden)}, which belongs to an execution and never to a build`,
    );
  }
  if (
    Array.isArray(job?.requested_outputs) &&
    job.requested_outputs.includes("source_archive") &&
    !sourceOnlyJobSchema.safeParse(job).success
  )
    return fail(
      "ATO_ERR_FORMATION_JOB_INVALID",
      "source_archive requires the complete exclusive source-only GitHub profile",
    );
  if (job.protocol !== FORMATION_JOB_V1_PROTOCOL) {
    return fail(
      "ATO_ERR_FORMATION_UNSUPPORTED_VERSION",
      `unsupported Formation protocol ${JSON.stringify(job.protocol)}`,
    );
  }
  if (!job.job_id?.trim()) {
    return fail("ATO_ERR_FORMATION_JOB_INVALID", "job_id is empty");
  }
  if ((job.request_idempotency_key ?? "").length < 8) {
    return fail(
      "ATO_ERR_FORMATION_JOB_INVALID",
      "request_idempotency_key is too short to deduplicate anything",
    );
  }
  if (!Array.isArray(job.requested_outputs) || !job.requested_outputs.length) {
    return fail(
      "ATO_ERR_FORMATION_JOB_INVALID",
      "a job that requests no output has nothing to produce",
    );
  }
  if (
    job.requested_outputs.includes("portable_application") &&
    job.requested_outputs.length !== 1
  ) {
    return fail(
      "ATO_ERR_FORMATION_JOB_INVALID",
      "portable_application is a complete output; it cannot be combined with another requested output",
    );
  }
  if (job.requested_outputs.includes("oci_image")) {
    // Reserved in the vocabulary, refused in this build. Accepting it and
    // producing nothing would be worse than saying so.
    return fail(
      "ATO_ERR_FORMATION_OUTPUT_UNSUPPORTED",
      "oci_image is reserved but not produced by this build (P5)",
    );
  }

  const source = job.source;
  if (source?.kind === "git_hub") {
    if (!source.owner?.trim() || !source.repository?.trim()) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        "GitHub source needs an owner and a repository",
      );
    }
    if (!FULL_COMMIT.test(source.resolved_commit_sha ?? "")) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_NOT_PINNED",
        `resolved_commit_sha ${JSON.stringify(source.resolved_commit_sha)} is not a full commit id`,
      );
    }
    if (!isContainedSubdirectory(source.subdirectory ?? "")) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        `subdirectory ${JSON.stringify(source.subdirectory)} escapes the repository`,
      );
    }
  } else if (source?.kind === "uploaded_archive") {
    if (!isContentAddress(source.expected_archive_digest)) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        "expected_archive_digest is not a content address",
      );
    }
    if (
      source.expected_source_tree_digest !== undefined &&
      !isContentAddress(source.expected_source_tree_digest)
    ) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        "expected_source_tree_digest is not a content address",
      );
    }
    if (!isContainedSubdirectory(source.subdirectory ?? "")) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        `subdirectory ${JSON.stringify(source.subdirectory)} escapes the archive`,
      );
    }
  } else if (source?.kind === "existing_source_closure") {
    if (!isContentAddress(source.source_closure_ref)) {
      return fail(
        "ATO_ERR_FORMATION_SOURCE_INVALID",
        "source_closure_ref is not a content address",
      );
    }
  } else {
    return fail("ATO_ERR_FORMATION_SOURCE_INVALID", "unknown source kind");
  }

  const target = validateTarget<FormationJobV1>(job.target);
  if (target) return target;

  if (!job.policy?.policy_version?.trim()) {
    return fail(
      "ATO_ERR_FORMATION_POLICY_INVALID",
      "policy_version is empty; the rules a build ran under are part of its identity",
    );
  }
  if (
    job.policy.private_isolated !== undefined &&
    (job.policy.private_isolated !== true ||
      job.policy.network !== "denied" ||
      job.policy.publish_enabled !== false ||
      job.requested_outputs.length !== 1 ||
      (job.requested_outputs[0] !== "process_workspace" &&
        !(
          job.requested_outputs[0] === "portable_application" &&
          job.source.kind === "uploaded_archive" &&
          job.source.archive_ref.startsWith("formation-source-archive:") &&
          typeof job.authoring?.manifest_toml === "string" &&
          job.authoring.manifest_toml.length > 0
        )))
  ) {
    return fail(
      "ATO_ERR_FORMATION_POLICY_UNSAFE",
      "private Formation requires denied network, no publication, and an admitted process or authored portable output",
    );
  }
  // ADR-018. This build cannot confine a networked untrusted source, so the two
  // settings together are refused rather than quietly allowed.
  if (
    job.policy.publish_enabled &&
    job.policy.network === "dependency_resolution"
  ) {
    return fail(
      "ATO_ERR_FORMATION_POLICY_UNSAFE",
      "publish_enabled with dependency_resolution network is refused: this build cannot confine a networked untrusted source (ADR-018)",
    );
  }
  return { ok: true, value: job };
}

function validateFormationResultCommon<T extends FormationResultCommon>(
  result: T,
): FormationResult<T> {
  const forbidden = findForbiddenField(result);
  if (forbidden) {
    return fail(
      "ATO_ERR_FORMATION_FORBIDDEN_FIELD",
      `Formation result carries ${JSON.stringify(forbidden)}, which belongs to an execution and never to a build`,
    );
  }
  for (const [label, value] of [
    ["source_closure_ref", result.source_closure_ref],
    ["compute_schema_ref", result.compute_schema_ref],
    ["deterministic_inputs_digest", result.deterministic_inputs_digest],
  ] as const) {
    if (!isContentAddress(value)) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `${label} is not a content address`,
      );
    }
  }
  // Historical producers may omit evidence; a present block must be exact.
  if (result.source_evidence !== undefined) {
    const evidence = validateFormationSourceEvidence(result.source_evidence);
    if (!evidence.ok) return evidence as FormationResult<T>;
  }
  if (result.status === "succeeded" && !result.materializations?.length) {
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "a succeeded Formation produced no materialization",
    );
  }
  for (const materialization of result.materializations ?? []) {
    if (
      !isContentAddress(materialization.content_ref) ||
      !isContentAddress(materialization.digest)
    ) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "materialization is not content-addressed",
      );
    }
    const target = validateTarget<T>(materialization.target);
    if (target) return target;
  }

  // A candidate must name something this result produced, or the control plane
  // would register a schema whose artifact nothing here vouches for.
  const produced = new Set(
    (result.materializations ?? []).map((m) => m.content_ref),
  );
  for (const candidate of result.realization_candidates ?? []) {
    // #1570: the portable candidate names the bundle, which is validated in
    // validateFormationResultV2 against the result's own K/D/bundle fields.
    if (candidate.kind === "portable_application") continue;
    const named =
      candidate.kind === "process"
        ? candidate.workspace_materialization_ref
        : candidate.materialization_ref;
    if (!produced.has(named)) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `realization candidate names ${JSON.stringify(named)}, which this result did not produce`,
      );
    }
  }

  // Readiness must name a port that exists, or a Runner has nothing to probe
  // and the Run hangs until its timeout.
  const ports = new Set((result.exported_ports ?? []).map((p) => p.name));
  for (const readiness of result.readiness_contracts ?? []) {
    if (readiness.kind !== "process" && !ports.has(readiness.port_name)) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `readiness names port ${JSON.stringify(readiness.port_name)}, which is not exported`,
      );
    }
  }

  for (const slot of result.state_slot_declarations ?? []) {
    const mount = slot.mount_target ?? "";
    if (
      !mount.startsWith("/") ||
      mount.includes("/../") ||
      mount.endsWith("/..")
    ) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `state slot ${JSON.stringify(slot.state_key)} has mount target ${JSON.stringify(mount)}, which is not an absolute, traversal-free guest path`,
      );
    }
  }
  return { ok: true, value: result };
}

/** Keep v1 validation and canonical bytes unchanged. */
export function validateFormationResultV1(
  result: FormationResultV1,
): FormationResult<FormationResultV1> {
  if (result.protocol !== FORMATION_RESULT_V1_PROTOCOL)
    return fail(
      "ATO_ERR_FORMATION_UNSUPPORTED_VERSION",
      "unsupported Formation protocol",
    );
  for (const [name, value] of [
    ["formation_key", result.formation_key],
    ["program_intent_ref", result.program_intent_ref],
    ["effective_build_plan_ref", result.effective_build_plan_ref],
  ]) {
    if (!isContentAddress(value))
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `${name} is not a content address`,
      );
  }
  return validateFormationResultCommon(result);
}

export function validateFormationResultV2(
  result: FormationResultV2,
): FormationResult<FormationResultV2> {
  if (result.protocol !== FORMATION_RESULT_V2_PROTOCOL)
    return fail(
      "ATO_ERR_FORMATION_UNSUPPORTED_VERSION",
      "unsupported Formation protocol",
    );
  if (
    typeof result.formation_key !== "string" ||
    !/^v2:sha256:[0-9a-f]{64}$/.test(result.formation_key)
  )
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "v2 formation_key must use its own namespace",
    );
  for (const name of ["contract_ref", "derivation_ref"] as const) {
    if (!isContentAddress(result[name]))
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `${name} is not a content address`,
      );
  }
  const frozen = result.frozen_verification_input;
  if (frozen !== undefined) {
    const object = (value: unknown): value is Record<string, unknown> =>
      value !== null && typeof value === "object" && !Array.isArray(value);
    if (
      !object(frozen) ||
      Object.keys(frozen).sort().join(",") !==
        "contract,contract_ref,derivation,derivation_ref,schema" ||
      frozen.schema !== "ato.frozen-verification-input/1" ||
      frozen.contract_ref !== result.contract_ref ||
      frozen.derivation_ref !== result.derivation_ref ||
      !object(frozen.contract) ||
      !object(frozen.derivation) ||
      frozen.contract.schema !== "ato.contract/1" ||
      frozen.derivation.schema !== "ato.derivation/1" ||
      !result.realization_candidates?.some(
        (candidate) => candidate.kind === "process",
      ) ||
      new TextEncoder().encode(JSON.stringify(frozen)).byteLength > 256 * 1024
    ) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "invalid frozen verification input envelope",
      );
    }
  }
  const formationKind = (result as { formation_kind?: unknown }).formation_kind;
  const schemaProfile = (result as { schema_profile?: unknown }).schema_profile;
  if (formationKind !== undefined) {
    if (formationKind !== PORTABLE_FORMATION_KIND)
      return fail(
        "ATO_ERR_FORMATION_UNSUPPORTED_FORMATION_KIND",
        `unsupported formation_kind ${JSON.stringify(formationKind)}`,
      );
    if (schemaProfile !== PORTABLE_SCHEMA_PROFILE)
      return fail(
        "ATO_ERR_FORMATION_UNSUPPORTED_SCHEMA_PROFILE",
        `portable_v2 requires schema_profile ${JSON.stringify(PORTABLE_SCHEMA_PROFILE)}, got ${JSON.stringify(schemaProfile)}`,
      );
    if (!isContentAddress(result.portable_bundle_sha256))
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "portable_bundle_sha256 is not a content address",
      );
    const portableMaterialization = (result.materializations ?? []).find(
      (materialization) => materialization.kind === "portable_application",
    );
    if (!portableMaterialization)
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "a portable_v2 result must declare a portable_application materialization",
      );
    if (
      portableMaterialization.digest !== result.portable_bundle_sha256 ||
      portableMaterialization.content_ref !== result.portable_bundle_sha256
    )
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "portable_bundle_sha256 must equal the portable_application materialization digest/content_ref",
      );
    if (
      portableMaterialization.media_type !== PORTABLE_MATERIALIZATION_MEDIA_TYPE
    )
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `portable_application materialization media_type must be ${JSON.stringify(PORTABLE_MATERIALIZATION_MEDIA_TYPE)}`,
      );
    const portableCandidate = (result.realization_candidates ?? []).find(
      (candidate) => candidate.kind === "portable_application",
    );
    if (!portableCandidate)
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "a portable_v2 result must declare a portable_application realization candidate",
      );
    if (
      portableCandidate.derivation_ref !== result.derivation_ref ||
      portableCandidate.bundle_artifact_ref !==
        result.portable_bundle_artifact_ref ||
      portableCandidate.schema_profile !== result.schema_profile
    )
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "portable_application candidate does not match the result's D/artifact/profile",
      );
    if (
      typeof result.portable_bundle_artifact_ref !== "string" ||
      !/^bnd_[A-Za-z0-9_-]{1,120}$/.test(result.portable_bundle_artifact_ref)
    )
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "portable_v2 requires portable_bundle_artifact_ref (a capsule bundle id)",
      );
    // The receipt must name the same K/D the bundle claims (existing rules
    // already compare receipt to result; this states the intent for v2).
    if (
      result.status === "succeeded" &&
      result.portable_bundle_sha256 === undefined
    )
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "a succeeded portable_v2 result needs its bundle sha256",
      );
  } else if (schemaProfile !== undefined) {
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "schema_profile requires formation_kind",
    );
  }
  for (const name of [
    "program_intent_ref",
    "effective_build_plan_ref",
  ] as const) {
    if (result[name] !== undefined && !isContentAddress(result[name]))
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `${name} is not a content address`,
      );
  }
  for (const name of [
    "seal",
    "runtime_verification",
    "cleanup",
    "publication",
  ] as const) {
    const outcome = result.outcomes?.[name];
    if (
      !outcome ||
      !["not_attempted", "succeeded", "failed", "not_applicable"].includes(
        outcome.state,
      ) ||
      (outcome.state !== "succeeded" &&
        (typeof outcome.reason !== "string" || !outcome.reason.trim()))
    ) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `invalid ${name} outcome`,
      );
    }
  }
  if (result.outcomes.runtime_verification.state === "succeeded") {
    const receipt = result.verification_receipt;
    const execution = receipt?.execution as Record<string, unknown> | undefined;
    if (
      !receipt ||
      receipt.schema !== "ato.contract-verification-receipt/1" ||
      (receipt.target as Record<string, unknown> | undefined)?.kind !==
        "formation-runtime" ||
      !Array.isArray(receipt.observations) ||
      receipt.fully_satisfied !== true ||
      receipt.contract_ref !== result.contract_ref ||
      receipt.derivation_ref !== result.derivation_ref ||
      execution?.attempt_id !== result.attempt_id ||
      execution?.request_id !== result.job_id
    ) {
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        "runtime verification needs a satisfied receipt for this exact job attempt",
      );
    }
    // Same observation rule as the hosted portable ack: a receipt whose
    // observations are failed/deferred/empty/duplicated/unevidenced is not
    // evidence, even when its `fully_satisfied` flag says otherwise.
    const observationProblem = receiptObservationProblem(
      receipt.observations as ContractVerificationObservationLike[],
    );
    if (observationProblem)
      return fail(
        "ATO_ERR_FORMATION_RESULT_INVALID",
        `runtime verification receipt: ${observationProblem}`,
      );
  }
  if (
    result.status === "succeeded" &&
    ["seal", "runtime_verification", "publication"].some(
      (name) =>
        result.outcomes[name as keyof FormationResultV2["outcomes"]].state !==
        "succeeded",
    )
  ) {
    return fail(
      "ATO_ERR_FORMATION_RESULT_INVALID",
      "successful Hosted result needs seal, runtime verification and publication",
    );
  }
  return validateFormationResultCommon(result);
}

export function validateFormationResult(
  result: FormationResultWire,
): FormationResult<FormationResultWire> {
  return result.protocol === FORMATION_RESULT_V2_PROTOCOL
    ? validateFormationResultV2(result as FormationResultV2)
    : validateFormationResultV1(result as FormationResultV1);
}

export async function formationResultDigest(
  result: FormationResultWire,
): Promise<FormationResult<string>> {
  const valid = validateFormationResult(result);
  if (!valid.ok) return valid;
  const bytes = new TextEncoder().encode(canonicalJson(result));
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return {
    ok: true,
    value: `sha256:${[...new Uint8Array(hash)].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`,
  };
}

/** RFC 8785 canonical bytes, using the same canonicalizer as every other Ato contract. */
export function canonicalFormationJobV1(
  job: FormationJobV1,
): FormationResult<string> {
  const validated = validateFormationJobV1(job);
  if (!validated.ok) return validated;
  return { ok: true, value: canonicalJson(job) };
}

export function canonicalFormationResultV1(
  result: FormationResultV1,
): FormationResult<string> {
  const validated = validateFormationResultV1(result);
  if (!validated.ok) return validated;
  return { ok: true, value: canonicalJson(result) };
}

async function digestOf(canonical: string): Promise<string> {
  const bytes = new TextEncoder().encode(canonical);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(hash, (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

export async function formationJobDigestV1(
  job: FormationJobV1,
): Promise<FormationResult<string>> {
  const canonical = canonicalFormationJobV1(job);
  if (!canonical.ok) return canonical;
  return { ok: true, value: await digestOf(canonical.value) };
}

export async function formationResultDigestV1(
  result: FormationResultV1,
): Promise<FormationResult<string>> {
  const canonical = canonicalFormationResultV1(result);
  if (!canonical.ok) return canonical;
  return { ok: true, value: await digestOf(canonical.value) };
}
