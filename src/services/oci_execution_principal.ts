import { z } from "zod";

/** Physical Runner evidence only. Root is representable as an observed fact;
 * this validator neither grants execution nor decides Contract satisfaction. */
export const ociExecutionPrincipalSchema = z.object({
  source: z.literal("linux_proc_status"),
  observed_stage: z.literal("container_start"),
  uid_namespace: z.literal("runner_host_identity_mapping"),
  uids: z.array(z.number().int().min(0).max(4_294_967_294)).length(4),
  gids: z.array(z.number().int().min(0).max(4_294_967_294)).length(4),
  supplementary_groups: z.array(z.number().int().min(0).max(4_294_967_294)).max(64),
}).strict();

type PhysicalExecution = {
  realization: string;
  container_id?: string;
  principal?: unknown;
  services?: { name?: string; container_id?: string; image?: string; principal?: unknown }[];
};

/** One Runner-owned display helper is physical evidence, not an app component. */
function hasNativeDisplayContainers(execution: PhysicalExecution): boolean {
  const helper = execution.services?.[0];
  return (
    execution.services?.length === 1 &&
    helper?.name === "native-display" &&
    /^[0-9a-f]{64}$/.test(execution.container_id ?? "") &&
    /^[0-9a-f]{64}$/.test(helper.container_id ?? "") &&
    helper.container_id !== execution.container_id &&
    /@sha256:[0-9a-f]{64}$/.test(helper.image ?? "")
  );
}

/** Ready reports retain the Runner's observed principals. */
export function hasNativeDisplayEvidence(
  execution: PhysicalExecution,
): boolean {
  return (
    hasNativeDisplayContainers(execution) &&
    execution.principal !== undefined &&
    execution.services?.[0]?.principal !== undefined
  );
}

/** Rust's verification receipt projects container identity, without principals. */
export function hasNativeDisplayReceiptEvidence(
  execution: PhysicalExecution,
): boolean {
  return (
    hasNativeDisplayContainers(execution) &&
    execution.principal === undefined &&
    execution.services?.[0]?.principal === undefined
  );
}

export function validateReceiptPrincipalPlacement(
  execution: PhysicalExecution,
  context: z.RefinementCtx,
) {
  if (execution.realization !== "native_oci_container") {
    validateOciPrincipalPlacement(execution, context);
    if (
      execution.services?.length &&
      execution.realization !== "oci_service_group"
    )
      context.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["services"],
        message:
          "Receipt services require service-group or Native display execution",
      });
    return;
  }
  if (
    execution.principal !== undefined ||
    execution.services?.some((service) => service.principal !== undefined)
  )
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "Native Rust receipts do not carry process principals",
    });
  if (execution.services?.length && !hasNativeDisplayReceiptEvidence(execution))
    context.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["services"],
      message: "Native receipt requires one distinct pinned display helper",
    });
}

const displayReadySchema = z
  .object({
    realization: z.literal("oci"),
    container_id: z.string(),
    image: z.string(),
    platform: z.string(),
    principal: ociExecutionPrincipalSchema,
    services: z
      .array(
        z
          .object({
            name: z.string(),
            container_id: z.string(),
            image: z.string(),
            principal: ociExecutionPrincipalSchema,
          })
          .strict(),
      )
      .length(1),
  })
  .passthrough();

export function nativeDisplayReceiptMatchesReady(
  receipt: PhysicalExecution & { image?: string; platform?: string },
  ready: unknown,
): boolean {
  const parsed = displayReadySchema.safeParse(ready);
  if (
    !parsed.success ||
    !hasNativeDisplayEvidence(parsed.data) ||
    !hasNativeDisplayReceiptEvidence(receipt)
  )
    return false;
  const saved = parsed.data;
  const helper = receipt.services![0];
  return (
    receipt.realization === "native_oci_container" &&
    receipt.container_id === saved.container_id &&
    receipt.image === saved.image &&
    receipt.platform === saved.platform &&
    helper.name === saved.services[0].name &&
    helper.container_id === saved.services[0].container_id &&
    helper.image === saved.services[0].image
  );
}

export function validateOciPrincipalPlacement(
  execution: PhysicalExecution,
  context: z.RefinementCtx,
  options?: { allowNativeDisplayForOci?: boolean },
) {
  if (execution.principal !== undefined && !["oci", "native_oci_container"].includes(execution.realization))
    context.addIssue({ code: z.ZodIssueCode.custom, path: ["principal"], message: "A single-container principal requires OCI execution" });
  const native = execution.realization === "native_oci_container" ||
    (options?.allowNativeDisplayForOci === true && execution.realization === "oci");
  const display = native && hasNativeDisplayEvidence(execution);
  if (native && execution.services?.some(service => service.name === "native-display") && !display)
    context.addIssue({ code: z.ZodIssueCode.custom, path: ["services"], message: "Native display evidence requires distinct main/helper containers and their observed principals" });
  if (execution.services?.some(service => service.principal !== undefined) && execution.realization !== "oci_service_group" && !display)
    context.addIssue({ code: z.ZodIssueCode.custom, path: ["services"], message: "Service principals require OCI service-group execution" });
}
