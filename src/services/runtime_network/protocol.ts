/**
 * Runtime Network Phase 1 wire protocol (`ato.runtime-network/0`).
 *
 * Mirrors `ato_formation_worker::runtime_network`. Identities (Contract,
 * effective Contract, Derivation) and Derivation requirements are computed by
 * the requester in Rust; they are carried here, never re-derived.
 */
import { z } from "zod";

export const RUNTIME_NETWORK_PROTOCOL = "ato.runtime-network/0";

/** Runtime-reported timing evidence, never authority for K/D or permission. */
export const ExplorationPhaseTimingReceiptSchema = z.strictObject({
  kind: z.literal("exploration_phase_timings"),
  phases: z
    .array(
      z.strictObject({
        phase: z.enum([
          "source",
          "dependencies",
          "build",
          "launch",
          "verification",
          "backoff",
          "cleanup",
        ]),
        started_at_ms: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
        elapsed_ms: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER),
      }),
    )
    .max(256),
});

const ref = z.string().regex(/^sha256:[0-9a-f]{64}$/);
const factKey = z
  .string()
  .min(1)
  .max(128)
  .regex(/^[a-z0-9_.\-/]+$/);
const factValue = z.string().max(256);

export const RequirementSchema = z.strictObject({
  fact: factKey,
  one_of: z.array(factValue).min(1).max(32).optional(),
});

export const EnvironmentAdvertSchema = z.strictObject({
  environment_id: z
    .string()
    .min(1)
    .max(64)
    .regex(/^[a-z0-9][a-z0-9_-]*$/),
  facts: z
    .record(factKey, factValue)
    .refine((facts) => Object.keys(facts).length <= 128, "too many facts"),
});

export const DescriptorSchema = z.strictObject({
  protocol: z.literal(RUNTIME_NETWORK_PROTOCOL),
  agent_version: z.string().max(64),
  environments: z.array(EnvironmentAdvertSchema).min(1).max(8),
});

export const AvailabilitySchema = z.strictObject({
  capacity: z.number().int().min(0).max(1024),
  current_slots: z.number().int().min(0).max(1024),
  health: z.string().min(1).max(32),
});

export const AuthorizedDerivationSchema = z.strictObject({
  derivation_ref: ref,
  capsule_toml: z
    .string()
    .min(1)
    .max(64 * 1024),
  effects: z.enum([
    "pure",
    "idempotent",
    "record-substitutable",
    "requires-confirmation",
    "non-repeatable",
  ]),
  requirements: z.array(RequirementSchema).max(64),
  provisions: z.array(factKey).max(32),
});

/** Rust `ato_formation::browser::MAX_PROMPT_BYTES`. */
const MAX_PROMPT_BYTES = 4096;
const promptText = z
  .string()
  .min(1)
  .refine(
    (text) => new TextEncoder().encode(text).byteLength <= MAX_PROMPT_BYTES,
    `longer than ${MAX_PROMPT_BYTES} bytes`,
  );

/**
 * `BrowserContractV0` exactly as the Runtime deserializes it
 * (`deny_unknown_fields`). A Contract the Runtime could not read must be
 * refused here, not discovered after a ticket was claimed.
 */
export const BrowserContractV0Schema = z.strictObject({
  schema: z.literal("ato.browser-contract/0"),
  original_prompt: promptText,
  criteria: z
    .array(
      z.strictObject({
        id: z.string().min(1).max(64),
        kind: z.literal("browser.task"),
        instruction: promptText,
        required: z.boolean(),
      }),
    )
    .min(1)
    .max(16),
  normalization: z.literal("v0.identity"),
});

/**
 * What the Runtime's durable attempt record says (Rust
 * `ato_runtime_attempt::journal::AttemptRecordState`):
 *
 *   not_started         refused before the start record: nothing ran
 *   finished            start and finish both durable: the result is known
 *   started_unfinished  started, and the finish is not durable: UNKNOWN,
 *                       whatever the reported outcome says
 */
export const AttemptRecordStateSchema = z.union([
  z.enum([
    "not_started",
    "finished",
    "started_unfinished",
    "history_unavailable",
  ]),
  z.strictObject({
    blocked_by_unknown: z.strictObject({
      attempt_id: z.string().min(1).max(256),
    }),
  }),
]);

/** What the Runtime established about a ticket by itself. */
export const RuntimeAttestationSchema = z
  .strictObject({
    environment_id: z.string().min(1).max(64),
    agent_version: z.string().max(64),
    derivation_ref: ref.nullable(),
    contract_ref: ref.nullable(),
    effects: z.string().max(64).nullable(),
    requirements: z.array(RequirementSchema).max(64),
    provisions: z.array(factKey).max(32),
    /** Kept for compatibility; `attempt_record` is what UNKNOWN is decided from. */
    execution_started: z.boolean(),
    attempt_record: AttemptRecordStateSchema,
    /** Optional on historical v0 reports; termination is separate from finish. */
    candidate_stop: z
      .enum(["confirmed", "scratch_kept", "unconfirmed"])
      .optional(),
  })
  .refine(
    (attested) =>
      attested.execution_started ===
      (attested.attempt_record !== "not_started"),
    {
      path: ["execution_started"],
      message: "execution_started contradicts attempt_record",
    },
  )
  .refine(
    (attested) => !attested.candidate_stop || attested.execution_started,
    {
      path: ["candidate_stop"],
      message: "candidate_stop requires execution_started",
    },
  );

export const RuntimeConstraintSchema = z.discriminatedUnion("kind", [
  z.strictObject({ kind: z.literal("any") }),
  z.strictObject({
    kind: z.literal("exact"),
    runtime_id: z.string().min(1),
    environment_id: z.string().min(1).optional(),
  }),
]);

/** Largest source archive carried inline (decoded bytes). */
export const MAX_SOURCE_BYTES = 32 * 1024 * 1024;

/**
 * The search budget (ADR-031). Owned by the Coordinator, frozen by a search's
 * first request, and spent across all of its requests. Every ceiling is a
 * search-wide cumulative limit — not an HTTP request, artifact or Runtime disk
 * limit. Rust `ato_formation_worker::runtime_network` holds the same values;
 * both repos check them against `search-budget-ceilings.json`.
 */
export const SEARCH_BUDGET_VERSION = "ato.runtime-network.search-budget/0";
export const SEARCH_BUDGET_CEILINGS = {
  max_attempts: 32,
  deadline_seconds: 7 * 24 * 60 * 60,
  max_transfer_bytes: 10 * 1024 * 1024 * 1024,
  max_expanded_bytes: 10 * 1024 * 1024 * 1024,
  max_stored_bytes: 10 * 1024 * 1024 * 1024,
} as const;
/**
 * The most one attempt can expand of its source: the source-expansion
 * ceiling every Runtime enforces (`SourceLimits::default()`). An attempt's
 * expanded cap is never above it, so a cap never reserves bytes no Runtime
 * could use.
 */
export const MAX_ATTEMPT_EXPANDED_BYTES = 512 * 1024 * 1024;
/**
 * The most one attempt keeps: the ceiling of one capsule bundle. UNKNOWN is
 * charged its full caps, so an attempt's share is bounded here rather than
 * by everything the search has left — one UNKNOWN attempt cannot spend a
 * search's whole stored budget.
 */
export const MAX_ATTEMPT_STORED_BYTES = 512 * 1024 * 1024;

const budgetBytes = (ceiling: number) => z.number().int().min(0).max(ceiling);

export const SearchBudgetSchema = z.strictObject({
  max_attempts: z
    .number()
    .int()
    .min(1)
    .max(SEARCH_BUDGET_CEILINGS.max_attempts),
  /** A search objective, not a resource; frozen with the budget. */
  mode: z.enum(["first_pass", "all"]),
  /** From the search's first request; never extended. */
  deadline_seconds: z
    .number()
    .int()
    .min(1)
    .max(SEARCH_BUDGET_CEILINGS.deadline_seconds),
  max_transfer_bytes: budgetBytes(SEARCH_BUDGET_CEILINGS.max_transfer_bytes),
  max_expanded_bytes: budgetBytes(SEARCH_BUDGET_CEILINGS.max_expanded_bytes),
  max_stored_bytes: budgetBytes(SEARCH_BUDGET_CEILINGS.max_stored_bytes),
});

/**
 * An attempt's share of the search budget, fixed when its ticket is issued.
 * The Runtime treats it as a hard limit; it never learns what the search has
 * left.
 */
export const TicketResourceBudgetSchema = z.strictObject({
  transfer_bytes: z.number().int().min(0),
  expanded_bytes: z.number().int().min(0),
  stored_bytes: z.number().int().min(0),
});

/**
 * What the Runtime measured an attempt to have used, in the budget's logical
 * units. Transfer is not reported: it is charged by authorization, at claim.
 */
export const ResourceUsageSchema = z.strictObject({
  expanded_bytes: z.number().int().min(0),
  stored_bytes: z.number().int().min(0),
});

/**
 * An opaque search id: the requests of one Formation search share it and
 * nothing else does. It carries no K, no source and nothing about the
 * requester; the coordinator never reads meaning from it.
 */
export const SearchIdSchema = z
  .string()
  .min(8)
  .max(128)
  .regex(/^[A-Za-z0-9_-]+$/);

/** Stage 5a: frozen with the search; absent means no DecisionProvider. */
export const DecisionPolicySchema = z.strictObject({
  provider: z.literal("requester"),
  max_decisions: z.number().int().min(1).max(64),
  decision_timeout_ms: z.number().int().min(1_000).max(120_000),
});

const GenerationEntrypointIdSchema = z
  .string()
  .min(1)
  .max(32)
  .regex(/^[A-Za-z0-9_]+$/)
  .refine((id) => id !== "none");
export const GenerationPolicySchema = z.strictObject({
  schema: z.literal("ato.formation-generation-policy/1"),
  base_derivation_ref: ref,
  entrypoints: z
    .record(
      GenerationEntrypointIdSchema,
      z
        .string()
        .min(1)
        .max(256)
        .refine(
          (path) =>
            path.endsWith(".py") &&
            path
              .split("/")
              .every(
                (part) =>
                  /^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(part) &&
                  !part.includes(".."),
              ),
          "relative Python path required",
        ),
    )
    .refine(
      (entries) =>
        Object.keys(entries).length >= 1 &&
        Object.keys(entries).length <= 16 &&
        new Set(Object.values(entries)).size === Object.keys(entries).length,
    ),
  max_generations: z.literal(1),
  timeout_ms: z.number().int().min(1).max(30_000),
});
export const GenerationDraftSchema = z.strictObject({
  schema: z.literal("ato.formation-derivation-draft/1"),
  operation: z.literal("python_script"),
  entrypoint_id: GenerationEntrypointIdSchema,
});
export const GenerationProvenanceSchema = z.strictObject({
  provider: z.string().min(1).max(128),
  model: z.string().min(1).max(128),
  prompt_version: z.string().min(1).max(128),
  usage: z.strictObject({
    input_tokens: z.number().int().nonnegative().safe(),
    output_tokens: z.number().int().nonnegative().safe(),
  }),
});
export const GenerationSubmissionSchema = z.union([
  z.strictObject({
    revision: z.number().int().nonnegative().safe(),
    draft: GenerationDraftSchema,
    provenance: GenerationProvenanceSchema,
  }),
  z.strictObject({
    revision: z.number().int().nonnegative().safe(),
    fallback: z.enum(["invalid", "timeout", "provider_error"]),
    provenance: GenerationProvenanceSchema.optional(),
  }),
  z.strictObject({
    revision: z.number().int().nonnegative().safe(),
    fallback: z.literal("declined"),
    provenance: GenerationProvenanceSchema.optional(),
  }),
]);
export const GenerationClaimSchema = z.strictObject({
  revision: z.number().int().nonnegative().safe(),
});

/** A requester's answer to an open decision point. */
export const DecisionSubmissionSchema = z.union([
  z.strictObject({
    seq: z.number().int().min(0),
    choice_id: z.string().regex(/^c[0-9a-f]{16}$/),
    evidence: z.record(z.string(), z.unknown()).optional(),
  }),
  z.strictObject({
    seq: z.number().int().min(0),
    fallback: z.enum(["invalid", "provider_error", "timeout"]),
    evidence: z.record(z.string(), z.unknown()).optional(),
  }),
]);

// Ato Rust validates operation/catalog semantics; TS only bounds the DTO.
export const ExecutionRequirementsSchema = z.strictObject({
  network: z
    .array(
      z.strictObject({
        phase: z.enum(["dependencies", "build", "runtime"]),
        host: z.string().min(1).max(253),
        port: z.number().int().min(1).max(65535),
      }),
    )
    .max(64)
    .optional(),
  authority: z
    .array(
      z.strictObject({
        phase: z.enum(["dependencies", "build", "runtime"]),
        protocol: z.string().min(1).max(96),
        resource: z.string().min(1).max(256),
        operation: z.enum(["read", "write", "create", "execute", "bind"]),
      }),
    )
    .max(64)
    .optional(),
});
export const ExplorationPolicySchema = z.strictObject({
  provider_configuration_ref: ref.optional(),
  decision_provider_configuration_ref: ref.optional(),
  provider_budget_binding_ref: ref.optional(),
  formation: z
    .strictObject({
      max_rounds: z.number().int().min(1).max(4294967295).default(3),
      max_retries: z.number().int().min(0).max(16).optional(),
    })
    .default({ max_rounds: 3 }),
  ceiling: ExecutionRequirementsSchema,
  max_provider_calls: z.number().int().min(1).max(4294967295),
  max_inspections: z.number().int().min(0).max(4294967295),
  reasoning: z
    .strictObject({
      goal: z
        .string()
        .min(1)
        .max(512)
        .refine((g) => !/[\x00-\x1f\x7f]/.test(g), "invalid reasoning goal")
        .optional(),
      round_timeout_ms: z.number().int().min(1).max(900000).default(600000),
      inspection_timeout_ms: z.number().int().min(1).max(900000),
      inspection_source_bytes: z.number().int().min(1).max(65536),
    })
    .refine(
      (r) => r.inspection_timeout_ms <= r.round_timeout_ms,
      "inspection timeout exceeds frozen round",
    )
    .optional(),
  max_provider_cost_usd_micros: z
    .number()
    .int()
    .min(1)
    .max(Number.MAX_SAFE_INTEGER),
  max_provider_input_tokens: z
    .number()
    .int()
    .min(1)
    .max(Number.MAX_SAFE_INTEGER),
  max_provider_output_tokens: z
    .number()
    .int()
    .min(1)
    .max(Number.MAX_SAFE_INTEGER),
  max_network_transfer_bytes: z
    .number()
    .int()
    .min(0)
    .max(Number.MAX_SAFE_INTEGER)
    .optional(),
  max_network_transfer_bytes_per_attempt: z
    .number()
    .int()
    .min(0)
    .max(Number.MAX_SAFE_INTEGER)
    .optional(),
});
export const ProposalAuthorizationSchema = z.strictObject({
  execution_plan: z
    .strictObject({
      runtime_port_operations: z.boolean().optional(),
      private_process_no_build: z.boolean().optional(),
      files: z
        .record(
          z.string().min(1).max(32),
          z.strictObject({
            path: z.string().min(1).max(512),
            digest: ref,
          }),
        )
        .refine(
          (files) => Object.keys(files).length <= 2048,
          "source inventory bounds",
        ),
      toolchains: z
        .record(z.string().min(1).max(32), z.string().min(1).max(64))
        .refine(
          (tools) => Object.keys(tools).length <= 16,
          "toolchain inventory bounds",
        ),
      source_oci: z
        .strictObject({
          schema: z.literal("ato.source-oci-recipe/1"),
          dockerfile: z.literal("Dockerfile"),
          platform: z.enum(["linux/amd64", "linux/arm64"]),
          base_images: z
            .array(
              z.strictObject({
                reference: z.string().min(1).max(512),
                pinned_digest: ref,
              }),
            )
            .max(8),
          build: z.strictObject({
            memory_bytes: z.number().int().positive(),
            cpu_limit_millis: z.number().int().positive(),
            pids_limit: z.number().int().positive(),
          }),
          build_disk_bytes: z.number().int().positive(),
          runtime: z.strictObject({
            memory_bytes: z.number().int().positive(),
            cpu_limit_millis: z.number().int().positive(),
            pids_limit: z.number().int().positive(),
          }),
          build_timeout_seconds: z.number().int().positive(),
          max_archive_bytes: z.number().int().positive(),
        })
        .optional(),
    })
    .optional(),
  modifiable_derivation_refs: z.array(ref).max(64),
  source_domain: z.strictObject({
    entrypoints: z.record(z.string().max(32), z.string().max(256)),
    modules: z.record(z.string().max(32), z.string().max(128)),
  }),
  python_http_process: z
    .strictObject({
      python_version: z.string().max(64),
      http_port: z.string().max(64),
      guest_port: z.number().int().min(1).max(65535),
    })
    .nullable(),
  // Private workspace-ID resolution (node_static_workspace@1). Bounds only:
  // exact versions, path grammar and install-mode pairing are Rust authority.
  node_static_workspace: z
    .strictObject({
      install: z.strictObject({
        node_version: z.string().min(1).max(64),
        package_manager: z.string().min(1).max(16),
        package_manager_version: z.string().min(1).max(64),
        install_mode: z.string().min(1).max(32),
      }),
      workspaces: z
        .record(
          z.string().min(1).max(32),
          z.strictObject({
            cwd: z.string().min(1).max(256),
            output_root: z.string().min(1).max(256),
          }),
        )
        .refine(
          (map) =>
            Object.keys(map).length >= 1 && Object.keys(map).length <= 64,
          "workspace domain bounds",
        ),
    })
    .optional(),
  policy: z
    .strictObject({
      max_proposal_rounds: z.literal(1),
      max_proposals: z.number().int().min(1).max(4),
      timeout_ms: z.number().int().min(1).max(30_000),
      allow_source_text: z.boolean(),
      max_source_bytes: z.number().int().min(0).max(65536),
    })
    .refine(
      (policy) =>
        policy.allow_source_text
          ? policy.max_source_bytes >= 1
          : policy.max_source_bytes === 0,
      "source policy bounds",
    ),
});
export const ProposalClaimSchema = z.strictObject({
  revision: z.number().int().nonnegative(),
  claimant_id: z.string().uuid(),
});
const ProposalCompletionFence = {
  revision: z.number().int().nonnegative(),
  fence: z.string().uuid(),
};
// Operational evidence only: never part of D/K identity, never provider authority.
const ProviderIdentifier = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .regex(/^[A-Za-z0-9][A-Za-z0-9._:/@+\-]*$/);
const UsageCount = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
export const LlmProposalProvenanceSchema = z
  .strictObject({
    schema: z.literal("ato.formation-proposal-provenance/1"),
    kind: z.literal("llm"),
    provider: ProviderIdentifier(32),
    model: ProviderIdentifier(96),
    prompt_version: ProviderIdentifier(64),
    usage: z.strictObject({
      input_tokens: UsageCount.nullable(),
      output_tokens: UsageCount.nullable(),
    }),
    estimated_cost_usd_micros: UsageCount.nullable().optional(),
    latency_ms: UsageCount.nullable().optional(),
  })
  .refine(
    (value) => new TextEncoder().encode(JSON.stringify(value)).length <= 512,
    "provenance exceeds durable byte bound",
  );
export const ProposalProviderErrorClassSchema = z.enum([
  "connect_before_send",
  "provider_unavailable",
  "provider_authentication",
  "provider_configuration",
  "transport_error",
  "provider_refused",
  "timeout",
  "malformed_response",
  "response_too_large",
]);
export const ProposalProviderCallSchema = z
  .strictObject({
    provenance: LlmProposalProvenanceSchema,
    status: z.enum(["success", "provider_error", "timeout"]),
    error_class: ProposalProviderErrorClassSchema.nullable(),
  })
  .refine(
    (value) =>
      value.status === "success"
        ? value.error_class === null &&
          value.provenance.usage.input_tokens !== null &&
          value.provenance.usage.output_tokens !== null
        : value.status === "timeout"
          ? value.error_class === "timeout"
          : value.error_class !== null && value.error_class !== "timeout",
    "provider call status/evidence mismatch",
  );
export const ProposalSubmissionSchema = z.union([
  z.strictObject({
    ...ProposalCompletionFence,
    raw_output_base64: z.string().max(21848),
    provenance: z.union([
      z.strictObject({
        provider: z.literal("fixed"),
        model: z.null().optional(),
      }),
      LlmProposalProvenanceSchema.refine(
        (value) =>
          value.usage.input_tokens !== null &&
          value.usage.output_tokens !== null,
        "successful response requires usage",
      ),
    ]),
  }),
  // Legacy fixed error wire stays byte-for-byte compatible.
  z.strictObject({
    ...ProposalCompletionFence,
    outcome: z.literal("provider_error"),
    pre_dispatch_error: z.literal("call_budget_exhausted"),
  }),
  z.strictObject({
    ...ProposalCompletionFence,
    outcome: z.enum(["provider_error", "timeout"]),
  }),
  z
    .strictObject({
      ...ProposalCompletionFence,
      outcome: z.enum(["provider_error", "timeout"]),
      provenance: LlmProposalProvenanceSchema,
      error_class: ProposalProviderErrorClassSchema,
    })
    .refine(
      (value) =>
        (value.outcome === "timeout") === (value.error_class === "timeout"),
      "provider error classification mismatch",
    ),
]);

export const SourceSatisfyRequestSchema = z
  .strictObject({
    protocol: z.literal(RUNTIME_NETWORK_PROTOCOL),
    search_id: SearchIdSchema,
    contract_ref: ref,
    base_contract_ref: ref,
    /** Opaque canonical K. The common Rust authority owns schema and digest validation. */
    base_contract: z.record(z.unknown()),
    /** Passed to the Runtime verbatim; it recomputes the effective ref. */
    browser_contract: BrowserContractV0Schema.optional(),
    source: z.union([
      z.strictObject({
        archive_base64: z.string().min(1),
        archive_digest: ref,
        closure_ref: z.string().min(1).max(256),
      }),
      z
        .strictObject({
          content_ref: ref,
          archive_digest: ref,
          archive_bytes: z
            .number()
            .int()
            .positive()
            .max(256 * 1024 * 1024),
          closure_ref: z.string().min(1).max(256),
        })
        .refine(
          (source) => source.content_ref === source.archive_digest,
          "content_ref must name archive bytes",
        ),
    ]),
    authorized_derivations: z.array(AuthorizedDerivationSchema).max(16),
    initial_source: z
      .strictObject({ closure_ref: ref, archive_digest: ref })
      .optional(),
    runtime_constraint: RuntimeConstraintSchema,
    bindings: z.record(z.string(), z.string()),
    policy: z.strictObject({
      network: z.enum(["denied", "dependency-resolution"]),
      allow_managed: z.boolean(),
      decision: DecisionPolicySchema.optional(),
      generation: GenerationPolicySchema.optional(),
      proposal: ProposalAuthorizationSchema.optional(),
      exploration: ExplorationPolicySchema.optional(),
    }),
    budget: SearchBudgetSchema,
  })
  .superRefine((request, context) => {
    if (
      request.policy.exploration &&
      (!request.policy.proposal || Object.keys(request.bindings).length)
    ) {
      context.addIssue({
        code: "custom",
        message:
          "exploration requires proposal policy and no production bindings",
      });
    }
    if (
      !request.policy.proposal &&
      (request.initial_source || request.authorized_derivations.length === 0)
    ) {
      context.addIssue({
        code: "custom",
        message:
          "legacy search requires known candidates and no initial_source",
      });
    }
    if (
      request.policy.proposal &&
      (!request.initial_source ||
        request.policy.generation ||
        request.initial_source.closure_ref !== request.source.closure_ref ||
        request.initial_source.archive_digest !== request.source.archive_digest)
    ) {
      context.addIssue({
        code: "custom",
        message: "proposal initial_source must match immutable source",
      });
    }

    if (
      request.policy.generation &&
      !request.authorized_derivations.some(
        (d) =>
          d.derivation_ref === request.policy.generation!.base_derivation_ref,
      )
    ) {
      context.addIssue({
        code: "custom",
        path: ["policy", "generation", "base_derivation_ref"],
        message: "generation requires an authorized base Derivation",
      });
    }
    // One D is one candidate per environment: a repeated route would only
    // spend budget on the same attempt twice.
    const refs = request.authorized_derivations.map((d) => d.derivation_ref);
    if (new Set(refs).size !== refs.length) {
      context.addIssue({
        code: "custom",
        path: ["authorized_derivations"],
        message: "an authorized Derivation is listed more than once",
      });
    }
    // Without a browser Contract, K is the base Contract.
    if (
      request.browser_contract === undefined &&
      request.contract_ref !== request.base_contract_ref
    ) {
      context.addIssue({
        code: "custom",
        path: ["contract_ref"],
        message:
          "without a browser Contract, contract_ref is base_contract_ref",
      });
    }
  });

export const RetainedSatisfyRequestSchema = z.strictObject({
  protocol: z.literal(RUNTIME_NETWORK_PROTOCOL),
  search_id: SearchIdSchema,
  contract_ref: ref,
  base_contract_ref: ref,
  base_contract: z.record(z.unknown()),
  browser_contract: BrowserContractV0Schema.optional(),
  input: z.strictObject({ kind: z.literal("retained"), retained_ref: ref }),
  authorized_derivations: z
    .array(AuthorizedDerivationSchema.omit({ capsule_toml: true }))
    .length(1),
  runtime_constraint: RuntimeConstraintSchema,
  bindings: z.record(z.string(), z.string()),
  policy: z.strictObject({
    network: z.enum(["denied", "dependency-resolution"]),
    allow_managed: z.boolean(),
    decision: DecisionPolicySchema.optional(),
  }),
  budget: SearchBudgetSchema,
});
export const SatisfyRequestSchema = z.union([
  SourceSatisfyRequestSchema,
  RetainedSatisfyRequestSchema,
]);
export type SourceSatisfyRequest = z.infer<typeof SourceSatisfyRequestSchema>;
export type RetainedSatisfyRequest = z.infer<
  typeof RetainedSatisfyRequestSchema
>;

export const AttemptResultSchema = z.strictObject({
  fence: z.number().int().min(1),
  outcome: z.enum(["pass", "fail", "inconclusive"]),
  contract_ref: ref.nullable(),
  derivation_ref: ref.nullable(),
  materialization_ref: z.string().max(256).nullable(),
  retained_ref: ref.optional(),
  build_record_ref: ref.optional(),
  failure: z
    .strictObject({
      code: z.string().max(128),
      stage: z.string().max(64),
      message: z.string().max(2048),
    })
    .nullable(),
  formation_attempt: z.unknown().nullable(),
  verifier_receipts: z.array(z.unknown()).max(8),
  attestation: RuntimeAttestationSchema,
  resource_usage: ResourceUsageSchema,
});

/**
 * The owner's decision about an UNKNOWN attempt. Never a bare retry:
 *
 *   resolve            the owner established what happened —
 *                        no_effect_confirmed  no execution or external effect occurred
 *                        effect_reconciled    it may have (or did) have an
 *                                             effect, which the owner handled
 *                      — and the search continues.
 *   terminate_search   the search stops for good. The attempt stays
 *                      unresolved: stopping is not a finding that nothing ran.
 */
const resolutionNote = z.string().trim().min(1).max(2000);
export const UnknownResolutionSchema = z.discriminatedUnion("action", [
  z.strictObject({
    action: z.literal("resolve"),
    resolution: z.enum(["no_effect_confirmed", "effect_reconciled"]),
    note: resolutionNote,
    execution_stop: z.strictObject({
      kind: z.enum(["runtime_terminated", "execution_disabled"]),
      evidence: resolutionNote,
    }),
  }),
  z.strictObject({
    action: z.literal("terminate_search"),
    note: resolutionNote,
  }),
]);

export type Descriptor = z.infer<typeof DescriptorSchema>;
export type UnknownResolution = z.infer<typeof UnknownResolutionSchema>;
export type AttemptRecordState = z.infer<typeof AttemptRecordStateSchema>;
export type AvailabilityReport = z.infer<typeof AvailabilitySchema>;
export type SatisfyRequest = z.infer<typeof SatisfyRequestSchema>;
export type AttemptResult = z.infer<typeof AttemptResultSchema>;
export type RuntimeAttestation = z.infer<typeof RuntimeAttestationSchema>;
export type Requirement = z.infer<typeof RequirementSchema>;
export type BrowserContractV0 = z.infer<typeof BrowserContractV0Schema>;
export type SearchBudget = z.infer<typeof SearchBudgetSchema>;
export type TicketResourceBudget = z.infer<typeof TicketResourceBudgetSchema>;

/**
 * The fixed attempt a Runtime is handed. Written once; never rewritten.
 * `resource_budget` is the reservation made when the ticket was issued.
 */
export const AttemptTicketSchema = z.strictObject({
  attempt_id: z.string().min(1),
  fence: z.number().int().min(0),
  satisfy_id: z.string().min(1),
  runtime_id: z.string().min(1),
  environment_id: z.string().min(1),
  contract_ref: ref,
  base_contract_ref: ref,
  derivation_ref: ref,
  input: z.discriminatedUnion("kind", [
    z.strictObject({
      kind: z.literal("source"),
      capsule_toml: z.string().min(1),
      archive_digest: ref,
    }),
    z.strictObject({
      kind: z.literal("retained"),
      retained_ref: ref,
      descriptor_json: z
        .string()
        .min(1)
        .max(512 * 1024),
    }),
  ]),
  browser_contract: BrowserContractV0Schema.nullable(),
  bindings: z.record(z.string(), z.string()),
  network: z.string(),
  build_record_retention: z.literal("ato.build-record/1").optional(),
  exploration: z
    .strictObject({
      search_id: z.string().min(1),
      deadline_ms: z.number().int().positive().safe().optional(),
      max_retries: z.number().int().min(0).max(16).optional(),
      ceiling: ExecutionRequirementsSchema,
      network_transfer_bytes: z
        .number()
        .int()
        .min(0)
        .max(Number.MAX_SAFE_INTEGER),
    })
    .optional(),
  verification_state: z
    .strictObject({
      schema: z.literal("ato.functional-verification-state/1"),
      search_id: SearchIdSchema,
      lease_id: z.string().min(1),
      deadline_ms: z.number().int().positive().safe(),
      ceiling: ExecutionRequirementsSchema,
      launch_spec_digest: ref,
      launch_spec: z.record(z.unknown()),
      acceptance: z.record(z.unknown()).optional(),
    })
    .optional(),
  resource_budget: TicketResourceBudgetSchema,
});
export type AttemptTicket = z.infer<typeof AttemptTicketSchema>;

/** Historical v0 source wire only; new tickets use explicit input. */
export const LegacySourceTicketSchema = AttemptTicketSchema.omit({
  input: true,
}).extend({ capsule_toml: z.string().min(1), archive_digest: ref });
