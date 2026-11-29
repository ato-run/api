/** Shared wire validators; no registry, dispatch or Coordinator dependencies. */
import { z } from "zod";

const ref = z.string().regex(/^sha256:[a-f0-9]{64}$/);
export const RetainedRegistrationSchema = z.strictObject({
  request_id: z.string().regex(/^[\x21-\x7e]{1,128}$/),
  retained_ref: ref,
  source_instance_id: z.string().min(1).max(128).optional(),
  source_result_ref: ref.optional(),
  target_triple: z.enum([
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
  ]),
  permission: z.literal("functional_verification"),
});
export const ProjectionSchema = z.strictObject({
  workspace_materialization_ref: ref,
  workspace_guest_root: z.literal("/app"),
  argv: z.array(z.string().max(8192)).min(1).max(64),
  cwd_relative: z.string().max(512),
  public_env: z.record(z.string(), z.string()),
  runtime_requirements: z
    .array(
      z.strictObject({
        name: z.string(),
        version: z.string(),
        resolution: z.literal("authored"),
      }),
    )
    .max(8),
  exported_ports: z
    .array(
      z.strictObject({
        name: z.literal("http"),
        protocol: z.literal("http"),
        guest_port: z.number().int().min(1).max(65535),
      }),
    )
    .length(1),
  readiness: z
    .array(
      z.strictObject({
        kind: z.literal("http"),
        port_name: z.literal("http"),
        path: z.string().startsWith("/").max(4096),
      }),
    )
    .length(1),
  state_slots: z
    .array(
      z.strictObject({
        state_key: z.string().regex(/^[a-z][a-z0-9_]{0,63}$/),
        mount_target: z.string(),
        access: z.literal("read_write"),
        protocol: z.literal("ato.state.filesystem@1"),
      }),
    )
    .length(1),
});
