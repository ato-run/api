import { z } from "zod";
import { parse, stringify } from "smol-toml";
import { sql } from "drizzle-orm";
import type { Database } from "../../db";
import type { Bindings } from "../../bindings";
import type { SourceFile } from "../compute_sources/input";
import { canonicalJson } from "../static_web/contract";
import {
  DataResourceError,
  operationName,
  protocolRef,
  slotName,
} from "./contract";

/** How a user-scope Port's Resource is provided to the person using the App. */
export const portProvision = z.enum(["personal", "organization"]);
export type PortProvision = z.infer<typeof portProvision>;

/**
 * A provisioner is a per-person decision, so only a user-scope Port may declare
 * one. The refusal is an ordinary declaration error: the hosted staging and the
 * self-hosted import both answer a malformed declaration with the same code,
 * and the message names the rule that was broken.
 */
function userScopeOnlyProvision(
  port: { scope: "user" | "instance"; provision?: PortProvision },
  context: z.RefinementCtx,
) {
  if (port.provision !== undefined && port.scope !== "user")
    context.addIssue({
      code: z.ZodIssueCode.custom,
      message: "data_port_provision_requires_user_scope",
      path: ["provision"],
    });
}

/** ato.data-ports/1 Port: the consumer may read (or read and replace) the whole document. */
export const dataDocumentPort = z
  .object({
    name: slotName,
    protocol: protocolRef,
    scope: z.enum(["user", "instance"]),
    access: z.enum(["read", "read_write"]),
    required: z.boolean().default(false),
  })
  .strict();

/** ato.data-ports/2 document Port: adds the optional per-person provisioner. */
const dataDocumentPortV2 = z
  .object({
    name: slotName,
    protocol: protocolRef,
    scope: z.enum(["user", "instance"]),
    access: z.enum(["read", "read_write"]),
    required: z.boolean().default(false),
    provision: portProvision.optional(),
  })
  .strict()
  .superRefine(userScopeOnlyProvision);

/**
 * ato.data-ports/2 Port: the consumer may only invoke the listed operations.
 * It never gets whole-document read or replace, and the origin still requires
 * a grant that lists the same operation (intersection, fail closed).
 */
export const dataOperationPort = z
  .object({
    name: slotName,
    protocol: protocolRef,
    scope: z.enum(["user", "instance"]),
    access: z.literal("operations"),
    operations: z
      .array(operationName)
      .min(1)
      .max(32)
      .superRefine((operations, ctx) => {
        if (new Set(operations).size !== operations.length)
          ctx.addIssue({ code: "custom", message: "duplicate_data_port_operation" });
      }),
    required: z.boolean().default(false),
    provision: portProvision.optional(),
  })
  .strict()
  .superRefine(userScopeOnlyProvision);

/** Both authored forms, as stored and compared by the runtime. */
export const dataPort = z.union([dataDocumentPortV2, dataOperationPort]);
export const dataPortsV1 = z
  .array(dataDocumentPort)
  .max(32)
  .superRefine((ports, ctx) => {
    if (new Set(ports.map((p) => p.name)).size !== ports.length)
      ctx.addIssue({ code: "custom", message: "duplicate_data_port" });
  });
export const dataPorts = z
  .array(dataPort)
  .max(32)
  .superRefine((ports, ctx) => {
    if (new Set(ports.map((p) => p.name)).size !== ports.length)
      ctx.addIssue({ code: "custom", message: "duplicate_data_port" });
  });
export type DataPort = z.infer<typeof dataPort>;

/** Whether this Port may only use operations (no document read/replace). */
export const isOperationPort = (port: DataPort) => port.access === "operations";

/** Preset and TOML authoring converge here; no runtime IDs are permitted. */
export function canonicalDataPorts(value: unknown): DataPort[] {
  return dataPorts
    .parse(value)
    .map((port) =>
      port.access === "operations"
        ? { ...port, operations: [...port.operations].sort() }
        : port,
    )
    .sort((a, b) => a.name.localeCompare(b.name, "en"));
}

export function compileDataPorts(
  files: SourceFile[],
  preset?: DataPort[],
): DataPort[] {
  const decode = (file: SourceFile) =>
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      file.bytes,
    );
  // An authored capsule route is never replaced by inferred defaults on syntax failure.
  const capsule = files.find((f) => f.path === "capsule.toml");
  if (capsule) parse(decode(capsule));
  const declaration = files.find((f) => f.path === "ato.data.toml");
  if (!declaration) return canonicalDataPorts(preset ?? []);
  const authored = parse(decode(declaration));
  const lookup = (schema: string) =>
    z.object({ schema: z.literal(schema) }).strict().passthrough().parse(authored);
  // Version dispatch: /1 keeps document Ports only; /2 adds operation-only
  // Ports. A /1 declaration is never re-read as if it could carry operations.
  const doc = z
    .union([
      z.object({ schema: z.literal("ato.data-ports/1"), port: dataPortsV1 }),
      z.object({ schema: z.literal("ato.data-ports/2"), port: dataPorts }),
    ])
    .parse(authored);
  const canonical = canonicalDataPorts(doc.port);
  if (
    preset &&
    canonicalJson(canonical) !== canonicalJson(canonicalDataPorts(preset))
  )
    throw new DataResourceError("data_port_authoring_conflict", 409);
  return canonical;
}
export async function stageDataPorts(
  env: Bindings,
  requestId: string,
  files: SourceFile[],
  preset?: DataPort[],
) {
  if (env.DATA_RESOURCES_ENABLED !== "true")
    return files.some((f) => f.path === "ato.data.toml") || preset?.length
      ? "data_resources_disabled"
      : null;
  let ports: DataPort[] = [],
    error: string | null = null;
  try {
    ports = compileDataPorts(files, preset);
  } catch {
    error = "invalid_data_port_authoring";
  }
  const json = canonicalJson(ports);
  await env.DB.prepare(
    "INSERT INTO data_source_ports(request_id,ports_json,error) VALUES (?,?,?) ON CONFLICT(request_id) DO NOTHING",
  )
    .bind(requestId, json, error)
    .run();
  const stored = await env.DB.prepare(
    "SELECT ports_json,error FROM data_source_ports WHERE request_id=?",
  )
    .bind(requestId)
    .first<{ ports_json: string; error: string | null }>();
  if (stored?.ports_json !== json || stored.error !== error)
    throw new DataResourceError("data_port_authoring_conflict", 409);
  return error;
}
export async function dataPortsForSchema(
  db: Database,
  requestId: string,
  jobId: string,
) {
  const row = await db.get<{ ports_json: string; error: string | null }>(
    sql`SELECT p.* FROM data_source_ports p JOIN compute_source_requests r ON r.id=p.request_id WHERE p.request_id=${requestId} AND r.job_id=${jobId}`,
  );
  if (row?.error) throw new DataResourceError(row.error, 422);
  return canonicalDataPorts(row ? JSON.parse(row.ports_json) : []);
}

export function materializePresetPorts(
  files: SourceFile[],
  preset: DataPort[],
): SourceFile[] {
  const ports = compileDataPorts(files, preset);
  if (files.some((f) => f.path === "ato.data.toml")) return files;
  // A provisioner only exists in /2, so a document Port that declares one is
  // materialized as /2 too: writing it into a /1 file would make the sample
  // workspace disagree with the preset it was materialized from.
  const schema =
    ports.some((port) => isOperationPort(port) || port.provision !== undefined)
      ? "ato.data-ports/2"
      : "ato.data-ports/1";
  return [
    ...files,
    {
      path: "ato.data.toml",
      bytes: new TextEncoder().encode(stringify({ schema, port: ports })),
    },
  ];
}
