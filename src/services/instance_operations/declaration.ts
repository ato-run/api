import { z } from "zod";
import { parseAllDocuments, isAlias, isMap, isScalar, isSeq } from "yaml";
import { canonicalJson, sha256Digest } from "../static_web/contract";
import { protocolRef, slotName } from "../data_resources/contract";
import {
  INSTANCE_STATE_MAX_BYTES,
  OPERATION_BRIDGE_ENVELOPE_BYTES,
  OPERATION_BRIDGE_MAX_BYTES,
} from "../instance_limits";
export const OP_LIMITS = {
  declarationBytes: 65536,
  depth: 20,
  operations: 64,
  modules: 64,
  bundleBytes: 524288,
  /** Operation arguments (canonical JSON). */
  inputBytes: OPERATION_BRIDGE_MAX_BYTES,
  /** Operation result and state transform output. */
  outputBytes: OPERATION_BRIDGE_MAX_BYTES,
  /** Browser state handed to and persisted from a transform. */
  stateBytes: INSTANCE_STATE_MAX_BYTES,
} as const;
/** `<header JSON>\n<input JSON>` framing between the API and the Executor. */
export const EXECUTOR_INVOCATION_CONTENT_TYPE =
  "application/x-ato-operation-invocation";
/** `<header JSON>\n<result JSON>\n<operations JSON>` Executor output framing. */
export const EXECUTOR_OUTPUT_CONTENT_TYPE =
  "application/x-ato-operation-output";
export type ExecutorOutputHeader = {
  shape_ok: boolean;
  has_result: boolean;
  result_bytes: number;
  operations_bytes: number;
};
/** The executor request carries one arguments payload and one state payload. */
export const EXECUTOR_INPUT_MAX_BYTES =
  OP_LIMITS.inputBytes + OP_LIMITS.stateBytes + OPERATION_BRIDGE_ENVELOPE_BYTES;
/** The executor output carries one result and one state transform delta. */
export const EXECUTOR_OUTPUT_MAX_BYTES =
  OP_LIMITS.outputBytes +
  OP_LIMITS.stateBytes +
  OPERATION_BRIDGE_ENVELOPE_BYTES;
export class OperationError extends Error {
  constructor(
    readonly code: string,
    readonly status: 400 | 403 | 404 | 409 | 413 | 422 | 503 = 400,
    readonly details?: Record<string, unknown>,
  ) {
    super(code);
  }
}
const jsonValue: z.ZodType<unknown> = z.lazy(() =>
  z.union([
    z.null(),
    z.boolean(),
    z.number().finite(),
    z.string(),
    z.array(jsonValue),
    z.record(jsonValue),
  ]),
);
export type ValueSchema = {
  type:
    | "object"
    | "array"
    | "string"
    | "number"
    | "integer"
    | "boolean"
    | "null";
  properties?: Record<string, ValueSchema>;
  required?: string[];
  additionalProperties?: boolean;
  items?: ValueSchema;
  enum?: unknown[];
  const?: unknown;
  minimum?: number;
  maximum?: number;
  exclusiveMinimum?: number;
  exclusiveMaximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
};
export const valueSchema: z.ZodType<ValueSchema> = z.lazy(() =>
  z
    .object({
      type: z.enum([
        "object",
        "array",
        "string",
        "number",
        "integer",
        "boolean",
        "null",
      ]),
      properties: z.record(valueSchema).optional(),
      required: z.array(z.string()).optional(),
      additionalProperties: z.boolean().optional(),
      items: valueSchema.optional(),
      enum: z.array(jsonValue).min(1).optional(),
      const: jsonValue.optional(),
      minimum: z.number().finite().optional(),
      maximum: z.number().finite().optional(),
      exclusiveMinimum: z.number().finite().optional(),
      exclusiveMaximum: z.number().finite().optional(),
      minLength: z.number().int().nonnegative().optional(),
      maxLength: z.number().int().nonnegative().optional(),
      minItems: z.number().int().nonnegative().optional(),
      maxItems: z.number().int().nonnegative().optional(),
    })
    .strict(),
);
export const operationDeclaration = z
  .object({
    id: z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),
    title: z.string().min(1).max(200),
    description: z.string().max(2000),
    input: z.intersection(
      valueSchema,
      z.object({ type: z.literal("object") }).passthrough(),
    ),
    output: valueSchema.optional(),
    execution: z
      .object({
        kind: z.literal("state_transform"),
        use: z.literal("ato.javascript@1"),
        module: z.string().min(1).max(512),
        export: z.string().regex(/^[A-Za-z_$][A-Za-z0-9_$]*$/),
      })
      .strict(),
    state: z
      .object({
        protocol: z.literal("ato.browser-instance-state@1"),
        access: z.enum(["read", "read_write"]),
      })
      .strict(),
    effects: z.object({ external: z.literal("none") }).strict(),
    expose: z.object({ mcp: z.boolean(), webmcp: z.literal(false) }).strict(),
  })
  .strict();
export const declarationSchema = z
  .object({
    schema: z.literal("ato.operations/v1"),
    state_write_policy: z.literal("operations_only").optional(),
    operations: z.array(operationDeclaration).max(OP_LIMITS.operations),
  })
  .strict();
/**
 * ato.operations/v2: an operation whose state lives in a DataResource Port
 * instead of Browser Instance State. The Protocol operation name and its
 * Evolution/Observation classification are declared per operation; the origin
 * still owns authorization, CAS and the commit.
 */
export const dataPortState = z
  .object({
    kind: z.literal("data_port"),
    port: slotName,
    protocol: protocolRef,
    access: z.enum(["read", "read_write"]),
  })
  .strict();
export const operationDeclarationV2 = operationDeclaration
  .omit({ state: true })
  .extend({
    semantics: z.enum(["evolution", "observation"]),
    state: dataPortState,
  });
export const declarationSchemaV2 = z
  .object({
    schema: z.literal("ato.operations/v2"),
    state_write_policy: z.literal("operations_only").optional(),
    operations: z.array(operationDeclarationV2).max(OP_LIMITS.operations),
  })
  .strict();
export type OperationDefinition =
  | z.infer<typeof operationDeclaration>
  | z.infer<typeof operationDeclarationV2>;
export type OperationDefinitionV2 = z.infer<typeof operationDeclarationV2>;
/** Narrowing helper: v1 operations have no `state.kind`. */
export const isDataPortOperation = (
  op: OperationDefinition,
): op is OperationDefinitionV2 =>
  (op.state as { kind?: string }).kind === "data_port";
/** JSON-only YAML AST walk, before toJS: no executable tags or alias expansion. */
export function parseDeclaration(
  text: string,
):
  | z.infer<typeof declarationSchema>
  | z.infer<typeof declarationSchemaV2> {
  if (new TextEncoder().encode(text).length > OP_LIMITS.declarationBytes)
    throw new OperationError("operations_declaration_too_large", 413);
  const documents = parseAllDocuments(text, {
    version: "1.2",
    uniqueKeys: true,
    strict: true,
  });
  if (documents.length !== 1 || documents[0].errors.length)
    throw new OperationError("operations_invalid_yaml");
  let nodes = 0;
  function visit(node: unknown, depth: number): unknown {
    if (depth > OP_LIMITS.depth || ++nodes > 10000)
      throw new OperationError("operations_yaml_limit");
    if (node === null) return null;
    const n = node as { anchor?: string; tag?: string };
    if (n.anchor || n.tag || isAlias(node))
      throw new OperationError("operations_yaml_extensions_forbidden");
    if (isMap(node)) {
      const result: Record<string, unknown> = Object.create(null);
      for (const pair of node.items) {
        if (
          !isScalar(pair.key) ||
          typeof pair.key.value !== "string" ||
          ["<<", "__proto__", "constructor", "prototype"].includes(
            pair.key.value,
          )
        )
          throw new OperationError("operations_yaml_key");
        if (Object.hasOwn(result, pair.key.value))
          throw new OperationError("operations_yaml_duplicate_key");
        result[pair.key.value] = visit(pair.value, depth + 1);
      }
      return result;
    }
    if (isSeq(node)) return node.items.map((item) => visit(item, depth + 1));
    if (isScalar(node)) {
      const value = node.value;
      if (
        value === null ||
        typeof value === "string" ||
        typeof value === "boolean" ||
        (typeof value === "number" && Number.isFinite(value))
      )
        return value;
    }
    throw new OperationError("operations_yaml_non_json");
  }
  const parsed = z
    .union([declarationSchema, declarationSchemaV2])
    .safeParse(visit(documents[0].contents, 0));
  if (!parsed.success)
    throw new OperationError("operations_invalid_declaration");
  const ids = new Set<string>();
  for (const op of parsed.data.operations) {
    if (ids.has(op.id)) throw new OperationError("operations_duplicate_id");
    ids.add(op.id);
    if (op.input.type !== "object")
      throw new OperationError("operations_input_must_be_object");
    checkSchema(op.input);
    if (op.output) checkSchema(op.output);
    if (isDataPortOperation(op)) {
      // An Evolution writes the document; an Observation may not ask for write
      // access, so a read-only declaration cannot commit by accident.
      if (op.semantics === "evolution" && op.state.access !== "read_write")
        throw new OperationError("operations_evolution_requires_write_access");
      if (op.semantics === "observation" && op.state.access !== "read")
        throw new OperationError("operations_observation_requires_read_access");
    }
  }
  return parsed.data;
}
export function checkSchema(s: ValueSchema, depth = 0): void {
  if (depth > 12) throw new OperationError("operations_schema_depth");
  const categories: Record<string, string[]> = {
    object: ["properties", "required", "additionalProperties"],
    array: ["items", "minItems", "maxItems"],
    string: ["minLength", "maxLength"],
    number: ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"],
    integer: ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"],
    boolean: [],
    null: [],
  };
  for (const key of Object.keys(s))
    if (!["type", "enum", "const", ...categories[s.type]].includes(key))
      throw new OperationError("operations_schema_keyword_type");
  if (
    s.required &&
    (new Set(s.required).size !== s.required.length ||
      s.required.some((key) => !Object.hasOwn(s.properties ?? {}, key)))
  )
    throw new OperationError("operations_schema_required");
  for (const [min, max] of [
    [s.minimum, s.maximum],
    [s.minLength, s.maxLength],
    [s.minItems, s.maxItems],
  ])
    if (min !== undefined && max !== undefined && min > max)
      throw new OperationError("operations_schema_bounds");
  for (const child of Object.values(s.properties ?? {}))
    checkSchema(child, depth + 1);
  if (s.items) checkSchema(s.items, depth + 1);
}
/** Code point count without materializing `[...value]` for a 50 MiB string. */
function codePoints(value: string): number {
  let count = value.length;
  for (let i = 0; i < value.length - 1; i += 1) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        count -= 1;
        i += 1;
      }
    }
  }
  return count;
}
export function validateValue(s: ValueSchema, v: unknown, depth = 0): boolean {
  if (depth > 20) return false;
  if (
    s.enum &&
    !s.enum.some((item) => canonicalJson(item) === canonicalJson(v))
  )
    return false;
  if (Object.hasOwn(s, "const") && canonicalJson(s.const) !== canonicalJson(v))
    return false;
  switch (s.type) {
    case "null":
      return v === null;
    case "boolean":
      return typeof v === "boolean";
    case "number":
    case "integer":
      return (
        typeof v === "number" &&
        Number.isFinite(v) &&
        (s.type !== "integer" || Number.isSafeInteger(v)) &&
        (s.minimum === undefined || v >= s.minimum) &&
        (s.maximum === undefined || v <= s.maximum) &&
        (s.exclusiveMinimum === undefined || v > s.exclusiveMinimum) &&
        (s.exclusiveMaximum === undefined || v < s.exclusiveMaximum)
      );
    case "string":
      return (
        typeof v === "string" &&
        (s.minLength === undefined || codePoints(v) >= s.minLength) &&
        (s.maxLength === undefined || codePoints(v) <= s.maxLength)
      );
    case "array":
      return (
        Array.isArray(v) &&
        (s.minItems === undefined || v.length >= s.minItems) &&
        (s.maxItems === undefined || v.length <= s.maxItems) &&
        v.every((item) => !s.items || validateValue(s.items, item, depth + 1))
      );
    case "object":
      return (
        typeof v === "object" &&
        v !== null &&
        !Array.isArray(v) &&
        (s.required ?? []).every((key) => Object.hasOwn(v, key)) &&
        Object.entries(v).every(([key, value]) =>
          Object.hasOwn(s.properties ?? {}, key)
            ? validateValue(s.properties![key], value, depth + 1)
            : s.additionalProperties !== false,
        )
      );
  }
}
export const operationDigest = (v: unknown) => sha256Digest(canonicalJson(v));
