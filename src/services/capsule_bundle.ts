import { ANONYMOUS_TRIAL_SESSION_KIND } from "../core/platform_ports";
import { validBindingEnvironment } from "./binding_environment";
import {
  receiptObservationProblem,
  type ContractVerificationObservationLike,
} from "./contract_verification_receipt";
import {
  acceptedSessionSurfacesSchema,
  sessionSurfaceDescriptorSchema,
  surfaceOperationalControlsSchema,
} from "./session_surface";
import {
  nativeAdapterWireSchema,
  nativePortWireSchema,
} from "./runtime_launch/native_surface";
import { validRouteOciUsers } from "./runtime_launch/oci_user";
import { singleStepOciGroupRoute } from "./runtime_launch/single_step_group";
import { processStartupSchema } from "./process_startup";
import {
  ociExecutionPrincipalSchema,
  hasNativeDisplayEvidence,
  validateReceiptPrincipalPlacement,
  validateOciPrincipalPlacement,
} from "./oci_execution_principal";
import { ulid } from "ulid";
import { z } from "zod";

import { hostRequirementSchema } from "./host_requirement";
import {
  validComponentInputIds,
  componentInputPlacement,
  OCI_SERVICE_GROUP_MAX_PORTS,
  OCI_SERVICE_GROUP_MAX_SERVICES,
  OCI_SERVICE_GROUP_MIN_SERVICES,
} from "./runtime_launch/oci_service_group";

export const MAX_CAPSULE_BUNDLE_BYTES = 256 * 1024 * 1024;
export const MAX_WORKER_CAPSULE_UPLOAD_BYTES = 32 * 1024 * 1024;
export const CAPSULE_BUNDLE_UPLOAD_TTL_MS = 30 * 60 * 1000;
export const CAPSULE_BUNDLE_CLAIM_TTL_MS = 15 * 60 * 1000;

/** A version-local preparation pause; it does not revoke issued URLs. */
export function capsuleUploadPreparationPaused(value: string | undefined): boolean {
  return value === "true";
}

export const sha256RefSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/);
export const computationRefSchema = z.string().regex(/^blake3:[0-9a-f]{64}$/);

const prepareCapsuleBundleBaseSchema = z
  .object({
    transport_digest: sha256RefSchema,
    size_bytes: z.number().int().min(1).max(MAX_CAPSULE_BUNDLE_BYTES),
    allow_direct_upload: z.boolean().optional(),
    parent_share_id: z
      .string()
      .regex(/^cps_[0-9a-f]{64}$/)
      .optional(),
  })
  .strict();

export const prepareCapsuleBundleSchema = z.union([
  prepareCapsuleBundleBaseSchema.extend({
    format_version: z.undefined().optional(),
    profile: z.undefined().optional(),
  }),
  z.discriminatedUnion("format_version", [
    prepareCapsuleBundleBaseSchema.extend({
      format_version: z.literal(3),
      profile: z.literal("ato.portable-application/1"),
    }),
    prepareCapsuleBundleBaseSchema.extend({
      format_version: z.literal(4),
      profile: z.literal("ato.portable-application/2"),
    }),
  ]),
]);

const materializationSchema = z
  .object({
    id: z.string().min(1).max(160),
    restore_capability: z.enum(["supported", "verify_only"]),
  })
  .strict();

const exportedPortSchema = z
  .object({
    port_id: z.string().min(1).max(160),
    protocol: z.string().min(1).max(160),
    role: z.string().min(1).max(80),
  })
  .strict();

const requiredBindingSchema = z
  .object({
    id: z.string().min(1).max(160),
    schema: z.string().min(1).max(320),
  })
  .strict();

export type CapsuleStructureNode = {
  computation_ref: string;
  label: string | null;
  exported_ports: Array<{ protocol: string; role: string }>;
  children: CapsuleStructureNode[];
};

const capsuleStructureNodeSchema: z.ZodType<CapsuleStructureNode> = z.lazy(() =>
  z
    .object({
      computation_ref: computationRefSchema,
      label: z.string().trim().min(1).max(160).nullable(),
      exported_ports: z
        .array(
          z
            .object({
              protocol: z.string().min(1).max(160),
              role: z.string().min(1).max(80),
            })
            .strict(),
        )
        .max(128),
      children: z.array(capsuleStructureNodeSchema).max(128),
    })
    .strict(),
);

const boundedCapsuleStructureSchema = capsuleStructureNodeSchema.superRefine(
  (root, context) => {
    let nodeCount = 0;
    const visit = (node: CapsuleStructureNode, depth: number) => {
      nodeCount += 1;
      if (depth > 16) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: "Capsule Structure exceeds maximum depth",
        });
      }
      if (nodeCount > 512) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          message: "Capsule Structure exceeds maximum node count",
        });
        return;
      }
      for (const child of node.children) visit(child, depth + 1);
    };
    visit(root, 1);
  },
);

const capsuleBundleV2VerificationReportSchema = z
  .object({
    format_version: z.literal(2),
    transport_digest: sha256RefSchema,
    root_computation_ref: computationRefSchema,
    // A canonical source/composition bundle is valid without a saved replay or
    // snapshot. Availability is projected honestly instead of inventing one.
    materializations: z.array(materializationSchema).max(32),
    exported_ports: z.array(exportedPortSchema).max(128),
    required_bindings: z.array(requiredBindingSchema).max(64),
    structure: boundedCapsuleStructureSchema.optional(),
    workspace_file_count: z.number().int().min(0).max(1_000_000),
    object_count: z.number().int().min(1).max(100_000),
    decoded_size: z
      .number()
      .int()
      .min(1)
      .max(1024 * 1024 * 1024),
    validation: z.object({ status: z.literal("valid") }).strict(),
  })
  .strict();

const portableStaticFileSchema = z
  .object({
    path: z.string().min(1).max(1024),
    digest: sha256RefSchema,
    size: z
      .number()
      .int()
      .min(0)
      .max(64 * 1024 * 1024),
    media_type: z.string().min(1).max(160),
  })
  .strict();

const portableSurfaceSchema = z
  .object({
    kind: z.enum(["web", "terminal", "pixel_stream"]).optional(),
    profile: z.string().min(1).max(160).optional(),
    id: z.string().min(1).max(160),
    port: z.string().min(1).max(160),
    path: z.string().min(1).max(4096).optional().default("/"),
    artifact_ref: sha256RefSchema.optional(),
    entry: z.string().min(1).max(1024).optional(),
    spa_fallback: z.boolean().optional(),
  })
  .strict();

const portableBindingSchema = z
  .object({
    id: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
    protocol: z.string().min(1).max(160),
    required: z.boolean(),
    environment: z.string().min(1).max(128),
  })
  .strict()
  .refine(
    (binding) => validBindingEnvironment(binding.protocol, binding.environment),
    "Binding protocol and environment projection disagree",
  );

/**
 * One service of an OCI service group, as the Rust validator reports it. The
 * validator is the authority on the profile; this schema only refuses a
 * report whose shape the launch path could misread.
 */
const portableServiceSchema = z
  .object({
    name: z.string().regex(/^[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/),
    runtimes: z.record(z.string(), z.string().max(2048)),
    argv: z.array(z.string().max(4096)).min(1).max(256),
    cwd: z.string().max(1024),
    env: z.record(z.string(), z.string().max(8192)),
    ports: z
      .array(
        z
          .object({
            id: z.string().min(1).max(160),
            guest_port: z.number().int().min(1).max(65535),
            exposure: z.enum(["surface", "internal"]),
            // How the Runner tells this service who connected to it. A fixed
            // TCP listener terminates the client's connection, so a service
            // whose policy depends on the peer must declare that it expects
            // the address to be carried across that hop. Transport metadata
            // on the Port, not an application protocol.
            client_address_transport: z
              .enum(["none", "proxy_protocol_v2"])
              .optional(),
          })
          .strict(),
      )
      .min(1)
      .max(OCI_SERVICE_GROUP_MAX_PORTS),
    state: z.array(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/)).max(1),
    bindings: z.array(z.string().regex(/^[a-z][a-z0-9_]{0,63}$/)).max(64),
    input_ids: z
      .array(z.string().max(128))
      .max(3)
      .refine(validComponentInputIds)
      .optional(),
  })
  .strict();

export type PortableServiceReport = z.infer<typeof portableServiceSchema>;

export const portableRouteSchema = z
  .object({
    derivation_ref: sha256RefSchema,
    realization: z.enum([
      "static_web",
      "process",
      "oci",
      "oci_service_group",
      "native_oci_container",
    ]),
    native_surface: nativeAdapterWireSchema.optional(),
    native_ports: nativePortWireSchema.optional(),
    /** Rust-authored physical presentation of this selected D. */
    session_surface: sessionSurfaceDescriptorSchema.optional(),
    runtimes: z.record(z.string(), z.string().max(2048)),
    argv: z.array(z.string().max(4096)).max(256),
    cwd: z.string().max(1024),
    env: z.record(z.string(), z.string().max(8192)),
    port: z.string().min(1).max(160),
    guest_port: z.number().int().min(1).max(65535).nullable().optional(),
    state: z
      .object({
        state_key: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        protocol: z.literal("ato.state.filesystem@1"),
        mount_target: z
          .string()
          .min(2)
          .max(1024)
          .regex(/^\/(?!app(?:\/|$))(?!.*(?:^|\/)\.\.?(?:\/|$))[^\\\0]+$/),
        access: z.literal("read_write"),
      })
      .strict()
      .optional(),
    /**
     * Present exactly for `oci_service_group`: the route-level argv/cwd/env are
     * then empty, `port` names the Surface Port and `guest_port` is null.
     */
    services: z
      .array(portableServiceSchema)
      .min(OCI_SERVICE_GROUP_MIN_SERVICES)
      .max(OCI_SERVICE_GROUP_MAX_SERVICES)
      .optional(),
    /**
     * The route's canonical `requirements.host`, projected unchanged by the
     * Rust validator. Absent means the route states no host condition.
     */
    host: hostRequirementSchema.optional(),
    startup: processStartupSchema.optional(),
    /**
     * The route's `ato.model-set@1` inputs, projected by the Rust validator
     * from manifests it verified. What a Run is granted is read from here.
     */
    model_sets: z
      .array(
        z
          .object({
            input_id: z.string().regex(/^[a-z][a-z0-9._-]{0,127}$/),
            content_ref: sha256RefSchema,
            object_count: z.number().int().min(1).max(256),
            total_bytes: z.number().int().positive(),
          })
          .strict(),
      )
      .max(2)
      .optional(),
  })
  .strict()
  .superRefine((route, context) => {
    if (
      (route.realization === "native_oci_container") !==
      (route.native_surface !== undefined)
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "native declaration requires its Native OCI route",
      });
    if (
      route.native_ports !== undefined &&
      route.realization !== "native_oci_container"
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Native ports require their Native OCI route",
      });
    if (
      route.session_surface !== undefined &&
      (route.realization !== "native_oci_container" ||
        route.session_surface.kind === "web")
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "Native presentation requires its Native OCI route",
      });
    if (!validRouteOciUsers(route))
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "OCI user requires numeric nonroot UID:GID per container",
      });
    // A startup requirement is a physical preparation signal on one route's
    // own Port. A service group becomes ready per container, so one condition
    // cannot describe it; the Rust grammar refuses it for the same reason.
    if (
      route.startup &&
      ((route.realization !== "process" && route.realization !== "oci") ||
        route.startup.port !== route.port)
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "startup requires its declared process or single-OCI Port",
      });
    }
    const isGroup = route.realization === "oci_service_group";
    if (isGroup !== Boolean(route.services)) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "services are present exactly for an OCI service group",
      });
      return;
    }
    if (!route.services) return;
    const placement = componentInputPlacement(
      route.services,
      (route.model_sets ?? []).map((input) => input.input_id),
    );
    if (!placement.ok)
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: placement.reason,
      });
    const surfaces = route.services.flatMap((service) =>
      service.ports.filter((port) => port.exposure === "surface"),
    );
    const portIds = route.services.flatMap((service) =>
      service.ports.map((port) => port.id),
    );
    const names = route.services.map((service) => service.name);
    if (
      surfaces.length !== 1 ||
      surfaces[0].id !== route.port ||
      route.guest_port != null ||
      route.argv.length > 0 ||
      Object.keys(route.env).length > 0 ||
      portIds.length > OCI_SERVICE_GROUP_MAX_PORTS ||
      new Set(portIds).size !== portIds.length ||
      new Set(names).size !== names.length
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "OCI service group report is inconsistent",
      });
    }
  });

const portableWorkspaceSchema = z
  .object({
    tree_ref: sha256RefSchema,
    artifact_digest: sha256RefSchema,
    // The Base64 payload is accepted only on the validator acknowledgement.
    // After the bytes are verified and written to R2, the persisted report
    // keeps this field absent so D1 stores a bounded descriptor rather than a
    // second copy of the workspace.
    artifact_base64: z
      .string()
      .min(1)
      .max(24 * 1024 * 1024)
      .optional(),
    file_count: z.number().int().min(1).max(100_000),
    total_size: z
      .number()
      .int()
      .min(1)
      .max(64 * 1024 * 1024),
  })
  .strict();

const portableBundleVerificationReportBaseSchema = z
  .object({
    bundle_sha256: sha256RefSchema,
    root_contract_ref: sha256RefSchema,
    application_ref: sha256RefSchema,
    derivation_refs: z.array(sha256RefSchema).min(1).max(16),
    requirement_ids: z
      .array(z.string().min(1).max(160))
      .max(64)
      .optional()
      .default([]),
    // Rust authority's canonical HTTP K projection; absent on older single-surface reports.
    http_observations: z
      .array(
        z
          .object({
            id: z.string().min(1).max(160),
            verifier: z.literal("ato.contract.http@1"),
            port: z.string().min(1).max(160),
            method: z.literal("GET"),
            path: z
              .string()
              .min(1)
              .max(4096)
              .refine(
                (path) =>
                  path.startsWith("/") &&
                  !path.startsWith("//") &&
                  !/[\x00-\x20\x7f#]/.test(path),
              ),
            status: z.number().int().min(100).max(599).optional(),
            body_digest: sha256RefSchema.optional(),
          })
          .strict(),
      )
      .max(64)
      .optional(),
    required_bindings: z
      .array(portableBindingSchema)
      .max(64)
      .optional()
      .default([]),
    static_derivation_ref: sha256RefSchema.optional(),
    title: z.string().trim().min(1).max(160),
    surface: portableSurfaceSchema,
    artifact: z
      .object({
        manifest_digest: sha256RefSchema,
        manifest_base64: z
          .string()
          .min(1)
          .max(4 * 1024 * 1024),
        files: z.array(portableStaticFileSchema).min(1).max(10_000),
        file_count: z.number().int().min(1).max(10_000),
        total_size: z
          .number()
          .int()
          .min(1)
          .max(1024 * 1024 * 1024),
      })
      .strict()
      .optional(),
    // Defaults keep already-validated static v3 reports readable. New
    // validators always provide route/workspace evidence; dynamic imports
    // explicitly require both before dispatch.
    routes: z.array(portableRouteSchema).max(16).optional().default([]),
    workspace: portableWorkspaceSchema.optional(),
    object_count: z.number().int().min(1).max(10_000),
    decoded_size: z
      .number()
      .int()
      .min(1)
      .max(256 * 1024 * 1024),
    validation: z.object({ status: z.literal("valid") }).strict(),
  })
  .strict();

const portableBundleV3VerificationReportSchema =
  portableBundleVerificationReportBaseSchema.extend({
    format_version: z.literal(3),
    profile: z.literal("ato.portable-application/1"),
  });
const portableInstanceSnapshotSchema = z
  .object({
    snapshot_ref: sha256RefSchema,
    resources: z
      .array(
        z
          .object({
            slot: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/),
            protocol: z.enum([
              "ato.browser-instance-state@1",
              "ato.data.json@1",
              "ato.state.filesystem@1",
            ]),
            content_ref: sha256RefSchema,
            size: z
              .number()
              .int()
              .min(1)
              .max(64 * 1024 * 1024),
          })
          .strict(),
      )
      .max(64),
    assets: z
      .array(
        z
          .object({
            alias: z.string().min(1).max(128),
            content_ref: sha256RefSchema,
            filename: z.string().min(1).max(255),
            content_type: z.string().min(3).max(255),
            size: z
              .number()
              .int()
              .min(0)
              .max(50 * 1024 * 1024),
          })
          .strict(),
      )
      .max(1_000),
    asset_bindings: z
      .array(
        z
          .object({
            alias: z.string().min(1).max(128),
            resource_slot: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_.-]{0,127}$/),
            location: z.discriminatedUnion("kind", [
              z
                .object({
                  kind: z.literal("data_json"),
                  pointer: z.string().max(4096),
                })
                .strict(),
              z
                .object({
                  kind: z.literal("browser_local_storage"),
                  key: z
                    .string()
                    .min(1)
                    .max(16 * 1024),
                  pointer: z.string().max(4096),
                  json_encoded: z.boolean(),
                })
                .strict(),
            ]),
          })
          .strict(),
      )
      .max(10_000)
      .optional()
      .default([]),
  })
  .strict();
const portableBundleV4VerificationReportSchema =
  portableBundleVerificationReportBaseSchema.extend({
    format_version: z.literal(4),
    profile: z.literal("ato.portable-application/2"),
    instance_snapshot: portableInstanceSnapshotSchema.optional(),
  });

export const portableBundleVerificationReportSchema = z.discriminatedUnion(
  "format_version",
  [
    portableBundleV3VerificationReportSchema,
    portableBundleV4VerificationReportSchema,
  ],
);

export type PortableBundleVerificationReport = z.infer<
  typeof portableBundleVerificationReportSchema
>;

export const portablePlacementSchema = z.discriminatedUnion("kind", [
  z
    .object({
      kind: z.literal("managed"),
      compute_account: z.enum(["owner", "operator"]).optional(),
    })
    .strict(),
  z
    .object({
      kind: z.literal("user_runner"),
      runner_id: z.string().min(1).max(120),
    })
    .strict(),
]);

export type PortablePlacement = z.infer<typeof portablePlacementSchema>;

/** Reconcile an import operation without dispatching or retrying a Run. */
export const portableImportReconcileSchema = z
  .object({
    derivation_ref: sha256RefSchema,
    placement: portablePlacementSchema.optional().default({ kind: "managed" }),
  })
  .strict();

export const portableApplicationImportSchema = z
  .object({
    derivation_ref: sha256RefSchema,
    formation_job_id: z.string().min(1).max(128).optional(),
    accepted_session_surfaces: acceptedSessionSurfacesSchema.optional(),
    /** Prepare an owned Instance and its Assets before starting a dynamic Run. */
    start: z.boolean().optional().default(true),
    placement: portablePlacementSchema.optional().default({ kind: "managed" }),
    session: z
      .object({
        kind: z.literal(ANONYMOUS_TRIAL_SESSION_KIND),
        // This is a requested upper bound. Only the operator's policy may
        // authorize a wider window or zero (no trial cap).
        ttl_seconds: z.number().int().min(0).max(86_400),
      })
      .strict()
      .optional(),
    bindings: z
      .record(
        z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        z
          .string()
          .min(1)
          .max(64 * 1024),
      )
      .optional()
      .default({}),
  })
  .strict()
  .refine((input) => !input.session || input.start, {
    message: `${ANONYMOUS_TRIAL_SESSION_KIND} must start immediately`,
    path: ["start"],
  });

export const capsuleBundleVerificationReportSchema = z.discriminatedUnion(
  "format_version",
  [
    capsuleBundleV2VerificationReportSchema,
    portableBundleV3VerificationReportSchema,
    portableBundleV4VerificationReportSchema,
  ],
);

export type CapsuleBundleVerificationReport = z.infer<
  typeof capsuleBundleVerificationReportSchema
>;

export const capsuleBundleRejectionCodeSchema = z.enum([
  "malformed_bundle",
  "hash_mismatch",
  "unreachable_objects",
  "excessive_object_count",
  "excessive_decoded_size",
  "invalid_materialization",
  "root_mismatch",
  "unsupported_version",
  "unsupported_profile",
  "invalid_contract",
  "artifact_mismatch",
  "path_injection",
  "signature_failure",
  "parent_not_reachable",
  "validator_failed",
]);

export const capsuleBundleValidationAckSchema = z.discriminatedUnion("status", [
  z
    .object({
      status: z.literal("verified"),
      report: capsuleBundleVerificationReportSchema,
      parent_reachable: z.boolean().optional(),
    })
    .strict(),
  z
    .object({
      status: z.literal("rejected"),
      rejection_code: capsuleBundleRejectionCodeSchema,
    })
    .strict(),
]);

export const capsuleBundleValidationClaimSchema = z
  .object({
    agent_id: z.string().min(1).max(120),
    format_version: z.union([z.literal(3), z.literal(4)]).optional(),
  })
  .strict();

const verificationEvidenceSchema = z
  .object({
    method: z.string().optional(),
    path: z.string().optional(),
    status: z.number().int().min(100).max(599).optional(),
    body_sha256: sha256RefSchema.optional(),
    input: z.string().optional(),
    digest: sha256RefSchema.optional(),
  })
  .strict();

const verificationExecutionEvidenceSchema = z
  .object({
    realization: z.string().min(1).max(80),
    runtime_executable: z.string().max(2000).optional(),
    runtime_version: z.string().max(500).optional(),
    pid: z.number().int().min(1).optional(),
    container_id: z.string().max(200).optional(),
    image: z.string().max(2000).optional(),
    platform: z.string().max(160).optional(),
    principal: ociExecutionPrincipalSchema.optional(),
    /** The isolation the Runner actually launched under. */
    isolation: z.literal("host-boundary-v1").optional(),
    /** The seccomp profile installed in that isolation. */
    seccomp: z.literal("host-boundary-seccomp-v1").optional(),
    endpoint: z.string().max(2000).optional(),
    run_id: z.string().max(200).optional(),
    lease_id: z.string().max(200).optional(),
    attempt_id: z.string().max(200).optional(),
    /**
     * How this Run reached its logical Ports (/4). Evidence, never identity:
     * a direct Run keeps the receipt it had before /4 existed.
     */
    connector: z.enum(["direct", "relay"]).optional(),
    relay_image_digest: sha256RefSchema.optional(),
    relay_container_id: z
      .string()
      .regex(/^[0-9a-f]{12,64}$/)
      .optional(),
    platform_emulated: z.boolean().optional(),
    /** Service-group containers, or the Native Pixel Runner's display helper. */
    services: z
      .array(
        z
          .object({
            name: z.string().min(1).max(63),
            container_id: z.string().min(1).max(200),
            image: z.string().min(1).max(2000),
            principal: ociExecutionPrincipalSchema.optional(),
          })
          .strict(),
      )
      .min(1)
      .max(OCI_SERVICE_GROUP_MAX_SERVICES)
      .optional(),
  })
  .strict();

/** Saved physical Ready evidence may include controls, never a Receipt field. */
export const runtimeReadyExecutionEvidenceSchema =
  verificationExecutionEvidenceSchema
    .omit({
      connector: true,
      relay_image_digest: true,
      relay_container_id: true,
      platform_emulated: true,
    })
    .extend({ surface_controls: surfaceOperationalControlsSchema.optional() })
    .strict()
    .superRefine((execution, context) => {
      validateOciPrincipalPlacement(execution, context, {
        allowNativeDisplayForOci: true,
      });
      if (
        execution.surface_controls !== undefined &&
        (execution.realization !== "oci" ||
          !hasNativeDisplayEvidence(execution))
      ) {
        context.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["surface_controls"],
          message:
            "Operational controls require physical Native display evidence",
        });
      }
    });

/** Validate the complete saved object before separating only the known extension.
 * Keep the original saved bytes for CAS; this is a projection, never a rewrite. */
export function splitRuntimeReadyEvidence(value: unknown) {
  const parsed = runtimeReadyExecutionEvidenceSchema.safeParse(value);
  if (!parsed.success) return null;
  const { surface_controls: controls, ...execution } = parsed.data;
  return { execution, controls };
}

/** Existing Rust VerificationExecutionEvidence transport; Ready observations stay in the lease. */
export const rustVerificationExecutionEvidenceSchema =
  verificationExecutionEvidenceSchema
    .omit({ principal: true, services: true })
    .extend({
      pid: z.number().int().min(1).max(4_294_967_295).optional(),
      services: z
        .array(
          z
            .object({
              name: z.string().min(1).max(63),
              container_id: z.string().min(1).max(200),
              image: z.string().min(1).max(2000),
            })
            .strict(),
        )
        .min(1)
        .max(OCI_SERVICE_GROUP_MAX_SERVICES)
        .optional(),
    })
    .strict();

/** Project physical Ready evidence into the existing smaller Rust receipt DTO. */
export function projectRuntimeVerificationEvidence(
  ready: unknown,
  realization: string,
) {
  const separated = splitRuntimeReadyEvidence(ready);
  if (
    !separated ||
    (realization === "native_oci_container" &&
      separated.execution.realization !== "oci")
  )
    return null;
  const execution = separated.execution;
  if (
    realization !== "native_oci_container" &&
    execution.realization !== "oci_service_group" &&
    execution.services?.some((service) => service.name === "native-display")
  )
    return null;
  const { principal: _principal, services, ...receiptExecution } = execution;
  const projected = rustVerificationExecutionEvidenceSchema.safeParse({
    ...receiptExecution,
    realization:
      realization === "native_oci_container"
        ? realization
        : execution.realization,
    ...(services
      ? {
          services: services.map(
            ({ principal: _servicePrincipal, ...service }) => service,
          ),
        }
      : {}),
  });
  return projected.success ? projected.data : null;
}

const CONTRACT_VERIFICATION_RECEIPT_SCHEMAS = [
  "ato.contract-verification-receipt/1",
  "ato.contract-verification-receipt/2",
  "ato.contract-verification-receipt/3",
  "ato.contract-verification-receipt/4",
] as const;

export type ContractVerificationReceiptSchema =
  (typeof CONTRACT_VERIFICATION_RECEIPT_SCHEMAS)[number];

/**
 * Certificate evidence a hosted validator observed on a logical TCP Port
 * (`ato.contract.tls@1`). Only schema /3 carries it; the object is strict and
 * every list/string/number is bounded so a receipt cannot smuggle unbounded
 * data into D1.
 */
const hostedTlsObservationEvidenceSchema = z
  .object({
    server_name: z.string().min(1).max(253),
    start: z.enum(["implicit", "smtp-starttls"]),
    presented_serial: z
      .string()
      .regex(/^[0-9a-f]+$/)
      .max(1024),
    san: z.array(z.string().min(1).max(253)).max(32),
    not_before: z.string().datetime({ offset: true }),
    not_after: z.string().datetime({ offset: true }),
    days_remaining: z.number().int().min(0).max(36_500),
    chain_length: z.number().int().min(0).max(64),
    trust_anchor: z.string().min(1).max(1024),
    /** A presented certificate whose handshake never completed is no proof. */
    handshake_completed: z.boolean(),
  })
  .strict();

const hostedVerificationEvidenceSchema = verificationEvidenceSchema.extend({
  tls: hostedTlsObservationEvidenceSchema.optional(),
});

/**
 * The receipt object shape before the schema-version gate. Receipt flavours
 * that extend this shape (the process Run receipt) apply the same gate.
 */
export const hostedContractVerificationReceiptObjectSchema = z
  .object({
    schema: z.enum(CONTRACT_VERIFICATION_RECEIPT_SCHEMAS),
    bundle_sha256: sha256RefSchema,
    contract_ref: sha256RefSchema,
    derivation_ref: sha256RefSchema,
    target: z.object({ kind: z.literal("ato-run-hosted") }).strict(),
    observations: z
      .array(
        z
          .object({
            id: z.string().min(1).max(160),
            outcome: z.enum(["satisfied", "deferred", "failed"]),
            evidence: hostedVerificationEvidenceSchema.optional(),
            deferred_by: z.string().optional(),
            failure: z.string().optional(),
          })
          .strict(),
      )
      .min(1)
      .max(64),
    fully_satisfied: z.boolean(),
    execution: verificationExecutionEvidenceSchema
      .superRefine(validateReceiptPrincipalPlacement)
      .refine(
        (v) => (v.isolation === undefined) === (v.seccomp === undefined),
        { message: "isolation and seccomp are reported together" },
      )
      .optional(),
  })
  .strict();

/**
 * A receipt says what it carries, and its version must agree.
 *
 * Certificate evidence needs /3 or /4; /1 and /2 keep their historical
 * strictness. Connector evidence (the relay materialization) is exactly what
 * /4 exists for, so an older version that carries it is rejected rather than
 * read with fields it never defined.
 */
export function enforceHostedReceiptSchemaVersion(
  receipt: {
    schema: ContractVerificationReceiptSchema;
    observations: ReadonlyArray<{
      evidence?: { tls?: unknown } | undefined;
    }>;
    execution?: {
      connector?: string | undefined;
      relay_image_digest?: string | undefined;
      relay_container_id?: string | undefined;
      platform_emulated?: boolean | undefined;
    } | undefined;
  },
  context: z.RefinementCtx,
): void {
  const carriesTls = receipt.schema === "ato.contract-verification-receipt/3" ||
    receipt.schema === "ato.contract-verification-receipt/4";
  if (!carriesTls) {
    receipt.observations.forEach((observation, index) => {
      if (observation.evidence?.tls === undefined) return;
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["observations", index, "evidence", "tls"],
        message:
          "TLS evidence requires ato.contract-verification-receipt/3 or /4",
      });
    });
  }
  const execution = receipt.execution;
  if (receipt.schema !== "ato.contract-verification-receipt/4") {
    const connectorFields = [
      "connector",
      "relay_image_digest",
      "relay_container_id",
      "platform_emulated",
    ] as const;
    connectorFields.forEach((field) => {
      if (execution?.[field] === undefined) return;
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["execution", field],
        message:
          "connector evidence requires ato.contract-verification-receipt/4",
      });
    });
  }
}

export const hostedContractVerificationReceiptSchema =
  hostedContractVerificationReceiptObjectSchema.superRefine(
    enforceHostedReceiptSchemaVersion,
  );

export const portableVerificationAckSchema = z
  .object({ receipt: hostedContractVerificationReceiptSchema })
  .strict();


export type HostedContractVerificationReceipt = z.infer<
  typeof hostedContractVerificationReceiptSchema
>;

export type PortableVerificationAckJob = {
  id: string;
  run_id: string | null;
  lease_id: string | null;
  bundle_sha256: string;
  root_contract_ref: string;
  selected_derivation_ref: string;
};

export type PortableVerificationAckDecision = {
  verified: boolean;
  reason:
    | "identity_mismatch"
    | "observation_set_mismatch"
    | "execution_mismatch"
    | "observation_not_satisfied"
    | "observation_evidence_missing"
    | "fully_satisfied_inconsistent"
    | null;
};

/** A satisfied observation is only evidence if it carries an observation. */
function hasObservationEvidence(
  evidence: HostedContractVerificationReceipt["observations"][number]["evidence"],
): boolean {
  return Boolean(
    evidence &&
      (evidence.method !== undefined ||
        evidence.path !== undefined ||
        evidence.status !== undefined ||
        evidence.body_sha256 !== undefined ||
        evidence.input !== undefined ||
        evidence.digest !== undefined ||
        evidence.tls !== undefined),
  );
}

/**
 * The single acceptance decision for the hosted receipt schemas /1, /2 and /3.
 *
 * The receipt is evidence, not a verdict: `fully_satisfied` is DERIVED from the
 * observations and must agree with the claim. Every observation must be
 * satisfied AND carry observation evidence; unknown/extra/duplicate observation
 * ids, a missing observation set and an empty requirement set all fail closed.
 * The same decision is used by the ack route (and therefore by #1572's
 * migration receipt path).
 */
export function evaluatePortableVerificationAck(input: {
  receipt: HostedContractVerificationReceipt;
  report: PortableBundleVerificationReport;
  job: PortableVerificationAckJob;
  /**
   * Whether the validator report DECLARES a requirement set. A legacy report
   * without the field keeps the historical behavior; an explicit (possibly
   * empty) requirement set is enforced exactly and fails closed.
   */
  declaresRequirementIds?: boolean;
}): PortableVerificationAckDecision {
  const { receipt, report, job } = input;
  const route = report.routes.find(
    (candidate) => candidate.derivation_ref === job.selected_derivation_ref,
  );
  const expected = [...report.requirement_ids].sort();
  const observed = receipt.observations.map((observation) => observation.id).sort();
  const observationSetMatches =
    input.declaresRequirementIds === false ||
    (new Set(observed).size === observed.length &&
      JSON.stringify(observed) === JSON.stringify(expected));
  // A single-step OCI route that declares a network Binding is launched as a
  // one-service group (runtime_launch/single_step_group), so its Run reports
  // `oci_service_group`; any other route reports its own realization.
  const launchedRealization =
    route &&
    Array.isArray(report.required_bindings) &&
    singleStepOciGroupRoute(route, report)
      ? "oci_service_group"
      : route?.realization;
  const executionMatches = job.run_id
    ? receipt.execution?.run_id === job.run_id &&
      receipt.execution?.lease_id === job.lease_id &&
      receipt.execution?.attempt_id === job.id &&
      receipt.execution?.realization === launchedRealization
    : true;
  const identityMatches =
    receipt.bundle_sha256 === job.bundle_sha256 &&
    receipt.contract_ref === job.root_contract_ref &&
    receipt.derivation_ref === job.selected_derivation_ref;
  // The ONE observation rule shared with the Formation v2 receipt path: no
  // empty/duplicate/unsatisfied/unevidenced observation is evidence.
  const observationProblem = receiptObservationProblem(
    receipt.observations as ContractVerificationObservationLike[],
  );
  const derivedFullySatisfied = observationProblem === null;
  if (!identityMatches) return { verified: false, reason: "identity_mismatch" };
  if (!observationSetMatches)
    return { verified: false, reason: "observation_set_mismatch" };
  if (!executionMatches)
    return { verified: false, reason: "execution_mismatch" };
  if (observationProblem !== null) {
    if (observationProblem.includes("no evidence"))
      return { verified: false, reason: "observation_evidence_missing" };
    if (observationProblem.includes("not satisfied"))
      return { verified: false, reason: "observation_not_satisfied" };
    return { verified: false, reason: "observation_set_mismatch" };
  }
  if (receipt.fully_satisfied !== derivedFullySatisfied)
    return { verified: false, reason: "fully_satisfied_inconsistent" };
  return { verified: true, reason: null };
}

export async function sha256Ref(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return `sha256:${Array.from(new Uint8Array(digest), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("")}`;
}

export function mintCapsuleBundleId(): string {
  return `bnd_${ulid()}`;
}

export function mintCapsuleValidationJobId(): string {
  return `bvj_${ulid()}`;
}

export function mintCapsulePostId(): string {
  return `cpost_${ulid()}`;
}

export function mintCapsuleShareId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return `cps_${Array.from(bytes, (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("")}`;
}

export function mintValidationClaimId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
