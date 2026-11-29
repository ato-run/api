import type { Bindings } from "../../bindings";
import type {
  OperationDefinitionV2,
} from "../instance_operations/declaration";
import { operationName as operationNameSchema } from "./contract";
import { DataResourceError, slotName } from "./contract";
import { OperationError } from "../instance_operations/declaration";
import {
  assertOperationAuthority,
  instanceCatalog,
} from "../instance_operations/service";
import { invokeDataPortOperation, type DataPortExecutor, type DataPortEvolution } from "./data_port";

type Registered = {
  protocol_ref: string;
  operation: string;
  semantics: "evolution" | "observation";
  access: "read" | "read_write";
  definition_json: string;
  implementation_digest: string;
  publisher: string;
};

/**
 * Resolves an app-owned Protocol operation from the origin registry. The
 * handler digest comes from the publisher, never from the calling app, so a
 * consumer cannot substitute its own implementation for a shared operation.
 */
export async function resolveProtocolOperation(
  db: D1Database,
  protocolRef: string,
  operation: string,
): Promise<Registered | null> {
  return db
    .prepare(
      "SELECT protocol_ref,operation,semantics,access,definition_json,implementation_digest,publisher FROM data_protocol_operations WHERE protocol_ref=? AND operation=?",
    )
    .bind(protocolRef, operation)
    .first<Registered>();
}

/**
 * Invokes a Protocol operation through an operation-only Port. The caller names
 * its Port and the operation; the origin resolves the publisher-registered
 * handler, so the consumer never selects an implementation.
 */
export async function invokeConsumerProtocolOperation(
  env: Bindings,
  principal: { userId: string; connectionId?: string },
  instanceId: string,
  input: {
    port: string;
    operation: string;
    arguments?: unknown;
    idempotency_key: string;
    expected_binding_id?: string;
  },
  execute?: DataPortExecutor,
  evolution?: DataPortEvolution,
) {
  slotName.parse(input.port);
  operationNameSchema.parse(input.operation);
  if (input.arguments === undefined)
    throw new OperationError("operation_invalid_arguments");
  const instance = await instanceCatalog(env, principal.userId, instanceId);
  const port = await env.DB.prepare(
    "SELECT p.protocol_ref,p.max_access,COALESCE(s.scope_mode,'document') AS scope_mode FROM compute_schema_data_ports p LEFT JOIN compute_schema_data_port_scopes s ON s.schema_id=p.schema_id AND s.port_name=p.port_name WHERE p.schema_id=? AND p.port_name=?",
  )
    .bind(instance.schema_id, input.port)
    .first<{
      protocol_ref: string;
      max_access: "read" | "read_write";
      scope_mode: "document" | "operations";
    }>();
  if (!port || port.scope_mode !== "operations")
    throw new DataResourceError("data_resource_unavailable", 404);
  const listed = await env.DB.prepare(
    "SELECT 1 FROM compute_schema_data_port_operations WHERE schema_id=? AND port_name=? AND operation=?",
  )
    .bind(instance.schema_id, input.port, input.operation)
    .first();
  if (!listed) throw new DataResourceError("data_resource_unavailable", 404);
  const registered = await resolveProtocolOperation(
    env.DB,
    port.protocol_ref,
    input.operation,
  );
  if (!registered) throw new OperationError("operation_unknown", 404);
  const definition = JSON.parse(registered.definition_json) as Omit<
    OperationDefinitionV2,
    "id" | "semantics" | "state"
  > & { state: { port: string } };
  const op: OperationDefinitionV2 & { implementation_digest: string } = {
    ...definition,
    id: registered.operation,
    semantics: registered.semantics,
    state: {
      kind: "data_port",
      port: input.port,
      protocol: registered.protocol_ref,
      access: registered.access,
    },
    implementation_digest: registered.implementation_digest,
  };
  // Same consent gate as the producer path and as v1 operations: the account
  // MCP level, the connection permission and expose.mcp apply before any
  // Resource authorization.
  await assertOperationAuthority(env, principal, instanceId, op);
  return invokeDataPortOperation(
    env,
    principal,
    instanceId,
    instance.schema_id,
    op,
    {
      arguments: input.arguments,
      idempotency_key: input.idempotency_key,
      expected_binding_id: input.expected_binding_id,
    },
    execute,
    evolution,
  );
}
