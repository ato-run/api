import { canonicalJson, sha256Digest } from "../static_web/contract";
import {
  EXECUTOR_INVOCATION_CONTENT_TYPE,
  EXECUTOR_OUTPUT_CONTENT_TYPE,
  EXECUTOR_OUTPUT_MAX_BYTES,
  operationDigest,
  OperationError,
  validateValue,
  type OperationDefinitionV2,
} from "../instance_operations/declaration";
import type {
  CatalogOperation,
  ExecutionBundle,
} from "../instance_operations/catalog";
import { bundleKey } from "../instance_operations/registration";
import type { Bindings } from "../../bindings";
import { utf8Bytes } from "../instance_limits";
import { OP_LIMITS } from "../instance_operations/declaration";
import { authorizeResourceOperation, fenceOf } from "./authorize";
import { portContext } from "./bindings";
import {
  actorFence,
  DataResourceError,
  encodeDocument,
  RESOURCE_RECEIPT_DAYS,
  type ResourceContext,
  type ResourceMutation,
  type ResourceSnapshot,
} from "./contract";
import { prepareResourceMutation } from "./operations";

/**
 * Runs one ato.operations/v2 data_port operation against a DataResource.
 *
 * The caller (invokeOperation) has already resolved the immutable catalog
 * operation, so this module only does what the contract requires in order:
 * authorize the Port + operation, read the document, run the trusted handler in
 * the isolated Executor, validate output, and commit an Evolution through the
 * same CAS/receipt path as any other Resource mutation. Observations never
 * commit and must not return state operations.
 */
// Platform-owned extensions may amend the next document after the pinned
// operation has run. The extension is part of the idempotency fingerprint.
export type DataPortEvolution = {
  fingerprintContext: unknown;
  amend(input: { resourceId: string; document: unknown; result: unknown }): Promise<unknown>;
};

export type DataPortExecutor = (input: {
  bundle: ExecutionBundle;
  arguments: unknown;
  state: { document: unknown };
}) => Promise<{ operations: unknown[]; result: unknown }>;

type Head = { revision: number; generation: number; document_json: string };

async function readHead(
  db: D1Database,
  resourceId: string,
): Promise<Head | null> {
  return db
    .prepare(
      "SELECT d.revision,d.generation,d.document_json FROM data_document_heads h JOIN data_document_revisions d ON d.id=h.head_revision_id AND d.resource_id=h.resource_id WHERE h.resource_id=?",
    )
    .bind(resourceId)
    .first<Head>();
}

/** Executor client for the data_port path (same Executor, one call site). */
export const serviceBindingExecutor =
  (env: Bindings): DataPortExecutor =>
  async ({ bundle, arguments: args, state }) => {
    if (!env.INSTANCE_OPERATION_EXECUTOR)
      throw new OperationError("operation_executor_unavailable", 503);
    const body =
      JSON.stringify({ bundle }) +
      "\n{\"arguments\":" +
      canonicalJson(args) +
      ",\"state\":" +
      JSON.stringify(state) +
      "}";
    let response: Response;
    try {
      response = await env.INSTANCE_OPERATION_EXECUTOR.fetch(
        "https://operation-executor/invoke",
        {
          method: "POST",
          headers: { "content-type": EXECUTOR_INVOCATION_CONTENT_TYPE },
          body,
        },
      );
    } catch {
      throw new OperationError("operation_executor_resource_limit", 422);
    }
    const text = await response.text();
    if (!response.ok)
      throw new OperationError("operation_executor_resource_limit", 422);
    if (utf8Bytes(text) > EXECUTOR_OUTPUT_MAX_BYTES)
      throw new OperationError("operation_output_limit", 413);
    if (
      response.headers
        .get("content-type")
        ?.startsWith(EXECUTOR_OUTPUT_CONTENT_TYPE)
    ) {
      const headerEnd = text.indexOf("\n");
      if (headerEnd < 0)
        throw new OperationError("operation_executor_resource_limit", 422);
      const header = JSON.parse(text.slice(0, headerEnd)) as {
        shape_ok: boolean;
        has_result: boolean;
      };
      if (!header.shape_ok)
        throw new OperationError("operation_invalid_output", 422);
      const rest = text.slice(headerEnd + 1);
      const outcomeEnd = rest.indexOf("\n");
      if (outcomeEnd < 0)
        throw new OperationError("operation_executor_resource_limit", 422);
      const operations = JSON.parse(rest.slice(outcomeEnd + 1)) as unknown;
      if (!Array.isArray(operations))
        throw new OperationError("operation_invalid_output", 422);
      return {
        operations,
        result: header.has_result ? JSON.parse(rest.slice(0, outcomeEnd)) : undefined,
      };
    }
    const parsed = JSON.parse(text) as {
      output?: { operations?: unknown[]; result?: unknown };
      error?: string;
    };
    if (!parsed.output || !Array.isArray(parsed.output.operations))
      throw new OperationError("operation_invalid_output", 422);
    return { operations: parsed.output.operations, result: parsed.output.result };
  };

export async function invokeDataPortOperation(
  env: Bindings,
  principal: { userId: string; connectionId?: string },
  instanceId: string,
  schemaId: string,
  op: OperationDefinitionV2 & Pick<CatalogOperation, "implementation_digest">,
  input: { arguments: unknown; idempotency_key: string; expected_binding_id?: string },
  execute: DataPortExecutor = serviceBindingExecutor(env),
  evolution?: DataPortEvolution,
) {
  if (!/^[\x21-\x7e]{1,128}$/.test(input.idempotency_key))
    throw new OperationError("idempotency_key_required");
  const canonicalArguments = canonicalJson(input.arguments);
  if (utf8Bytes(canonicalArguments) > OP_LIMITS.inputBytes)
    throw new OperationError("operation_input_limit", 413);
  if (!validateValue(op.input, input.arguments))
    throw new OperationError("operation_invalid_arguments");
  const db = env.DB;
  const context: ResourceContext = await portContext(
    db,
    { userId: principal.userId, connectionId: principal.connectionId },
    instanceId,
    schemaId,
    op.state.port,
  );
  if (input.expected_binding_id !== undefined && context.bindingId !== input.expected_binding_id)
    throw new DataResourceError("data_binding_conflict", 409);
  const access = op.state.access === "read_write" ? "write" : "read";
  const authorized = await authorizeResourceOperation(
    db,
    context,
    op.id,
    access,
  );
  if (authorized.protocol_ref !== op.state.protocol)
    throw new DataResourceError("data_resource_unavailable", 404);
  // The Resource pins the trusted Protocol definition it was created under. A
  // handler digest that no longer matches fails closed instead of running a
  // different implementation.
  const pinRow = await db
    .prepare(
      "SELECT protocol_operations_json FROM data_resources WHERE id=? AND status='active'",
    )
    .bind(authorized.id)
    .first<{ protocol_operations_json: string | null }>();
  const pinned = pinRow?.protocol_operations_json
    ? (JSON.parse(pinRow.protocol_operations_json) as Record<string, string>)
    : null;
  if (pinned) {
    if (!Object.hasOwn(pinned, op.id))
      throw new OperationError("protocol_operation_not_pinned", 409);
    if (pinned[op.id] !== op.implementation_digest)
      throw new OperationError("protocol_definition_changed", 409);
  }
  // A retried Evolution returns the result that committed, without running the
  // handler again. The fingerprint is over (resource, actor, operation,
  // arguments) so the same key with a different payload conflicts instead of
  // silently replaying another call's result.
  const fingerprint = await sha256Digest(
    canonicalJson({
      resource: authorized.id,
      actor: principal.userId,
      operation: op.id,
      arguments: canonicalJson(input.arguments),
      ...(evolution ? { platform: evolution.fingerprintContext } : {}),
    }),
  );
  if (op.semantics === "evolution") {
    const prior = await db
      .prepare(
        "SELECT fingerprint,result_json,revision,expires_at FROM data_resource_operation_results WHERE resource_id=? AND actor_user_id=? AND request_id=?",
      )
      .bind(authorized.id, principal.userId, input.idempotency_key)
      .first<{
        fingerprint: string;
        result_json: string;
        revision: number;
        expires_at: string;
      }>();
    if (prior) {
      if (prior.fingerprint !== fingerprint)
        throw new OperationError("operation_id_conflict", 409);
      if (prior.expires_at <= new Date().toISOString())
        throw new OperationError("operation_expired", 409);
      return {
        status: "succeeded" as const,
        effect: "evolution" as const,
        persisted: true,
        result: JSON.parse(prior.result_json),
        revision: prior.revision,
        replayed: true,
      };
    }
  }
  const head = await readHead(db, authorized.id);
  if (!head) throw new DataResourceError("document_head_unavailable", 503);
  const document = JSON.parse(head.document_json);
  const object = await env.ASSETS_BUCKET.get(
    bundleKey(op.implementation_digest),
  );
  if (!object) throw new OperationError("operation_bundle_unavailable", 503);
  const bundle = JSON.parse(await object.text()) as ExecutionBundle;
  if ((await operationDigest(bundle)) !== op.implementation_digest)
    throw new OperationError("operation_bundle_digest_mismatch", 409);
  const executed = await execute({
    bundle,
    arguments: input.arguments,
    state: { document },
  });
  if (op.output && executed.result !== undefined && !validateValue(op.output, executed.result))
    throw new OperationError("operation_invalid_result", 422);
  if (op.semantics === "observation") {
    // An Observation may not carry state operations; anything else would be a
    // silent Evolution through a read-only grant.
    if (executed.operations.length)
      throw new OperationError("operation_invalid_output", 422);
    return {
      status: "succeeded" as const,
      effect: "observation" as const,
      persisted: false,
      result: executed.result,
      revision: head.revision,
    };
  }
  if (executed.operations.length !== 1)
    throw new OperationError("operation_invalid_output", 422);
  const change = executed.operations[0] as { kind?: string; value?: unknown };
  if (!change || change.kind !== "replace" || change.value === undefined)
    throw new OperationError("operation_invalid_output", 422);
  const snapshot: ResourceSnapshot = {
    resource_id: authorized.id,
    protocol: authorized.protocol_ref,
    display_name: authorized.display_name,
    revision_id: "",
    revision: head.revision,
    generation: head.generation,
    content_digest: "",
    byte_size: 0,
    document,
    actor_fence: await actorFence(context),
    access: fenceOf(authorized),
  };
  const nextDocument = evolution
    ? await evolution.amend({ resourceId: authorized.id, document: change.value, result: executed.result })
    : change.value;
  await encodeDocument(nextDocument);
  const mutation: ResourceMutation = {
    operation_id: input.idempotency_key,
    actor_fence: snapshot.actor_fence,
    expected_revision: snapshot.revision,
    expected_generation: snapshot.generation,
    access: snapshot.access,
    changes: { kind: "replace", value: nextDocument },
  };
  // The commit and its Protocol result are one D1 batch: a retry after a crash
  // between them either sees both rows or executes the handler again from the
  // unchanged head revision.
  const receipt = await (
    await prepareResourceMutation(
      db,
      context,
      mutation,
      { operation: op.id },
      {
        fingerprint,
        resultJson: canonicalJson(executed.result ?? null),
      },
    )
  )();
  return {
    status: "succeeded" as const,
    effect: "evolution" as const,
    persisted: true,
    result: executed.result,
    revision: receipt.revision,
    receipt_ref: receipt.revision_id,
    replayed: false,
  };
}

/** Digest helper kept here so callers cannot invent a different key shape. */
export const dataPortCallKey = async (
  resourceId: string,
  operation: string,
  argumentsJson: string,
) =>
  sha256Digest(
    canonicalJson({ resource: resourceId, operation, arguments: argumentsJson }),
  );
