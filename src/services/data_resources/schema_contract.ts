import { eq } from "drizzle-orm";

import type { Database } from "../../db";
import {
  computeSchemaDataPortOperations,
  computeSchemaDataPortScopes,
  computeSchemaDataPorts,
  dataProtocolOperations,
} from "../../db/data_resource_schema";
import { computeOperationCatalogs } from "../../db/operation_schema";
import type { Catalog, CatalogOperation } from "../instance_operations/catalog";
import {
  isDataPortOperation,
  type OperationDefinitionV2,
} from "../instance_operations/declaration";
import { canonicalJson } from "../static_web/contract";
import type { DataPort } from "./ports";

/**
 * The Schema's data Port and Protocol-operation registration, in one place.
 *
 * A ComputeSchema that declares Data Ports owns five sets of rows: the Ports
 * themselves, the operations-only scope, the per-Port operation allowlist, the
 * Operation Catalog, and the origin-wide register of app-owned Protocol
 * operations. Formation acceptance used to write them inline at the end of its
 * batch; the self-hosted import needs exactly the same rows for a Static Web App
 * installed from a validated bundle. Writing them twice would be two detectors
 * for one document, which is how the two paths start to disagree about a
 * Protocol's implementation or its publisher.
 *
 * What is shared is the decision and the statements, not the batch: each caller
 * adds the returned statements to the transaction that commits ITS write set
 * (Formation's acceptance batch, the import's commit batch).
 */
export type SchemaDataContractStatement = Parameters<Database["batch"]>[0][number];

/** A Protocol operation is already registered to a different identity. */
export const PROTOCOL_OPERATION_COLLISION = "data_protocol_operation_collision";

export type SchemaDataContractRefusal = {
  ok: false;
  code: typeof PROTOCOL_OPERATION_COLLISION;
  detail: string;
};

/**
 * How an existing registration is judged.
 *
 * - `reclaim`: Formation. The publisher identity is the account AND the app
 *   (Compute) that own this acceptance, so a row from another account or
 *   another Compute is a collision. Every row is inserted with DO NOTHING and
 *   the DB trigger catches a concurrent claim.
 * - `dedupe`: a second import of the same app by the same account. The
 *   Protocol identity already belongs to that account's earlier copy, so an
 *   identical row is left exactly where it is instead of re-claiming it for a
 *   different Compute (the DB trigger permits one Compute per account and
 *   Protocol, and a re-import must not fail merely for re-declaring the same
 *   implementation). A different account, a different implementation, or a
 *   new operation under a Protocol that another Compute already claimed is
 *   still a collision.
 */
export type SchemaDataContractExisting = "reclaim" | "dedupe";

export type SchemaDataContractInput = {
  schemaId: string;
  computeId: string;
  publisherUserId: string;
  ports: DataPort[];
  catalog: Catalog;
  catalogRef: string;
  existing: SchemaDataContractExisting;
};

type DataPortOperation = CatalogOperation & OperationDefinitionV2;

/** What a claim decision needs: who publishes, what, and how to judge existing rows. */
export type SchemaDataContractClaim = Pick<
  SchemaDataContractInput,
  "publisherUserId" | "computeId" | "catalog" | "existing"
>;

type ClaimAssessment =
  | SchemaDataContractRefusal
  | {
      ok: true;
      /** The Port operations this catalog registers, in catalog order. */
      operations: DataPortOperation[];
      /** `protocol\0operation` keys that already have a row. */
      registered: Set<string>;
    };

const registrationKey = (protocol: string, operation: string) =>
  protocol + "\u0000" + operation;

/**
 * Read the Protocol registry and decide whether this catalog may be written.
 *
 * The publisher is resolved from the registry, never from the caller: a
 * consumer cannot substitute its own implementation for a shared operation,
 * and two apps cannot both answer for one (protocol, operation) pair.
 */
async function assessProtocolOperationClaims(
  db: Database,
  input: SchemaDataContractClaim,
): Promise<ClaimAssessment> {
  const operations = input.catalog.operations.filter(
    (op): op is DataPortOperation => isDataPortOperation(op),
  );
  if (!operations.length) return { ok: true, operations, registered: new Set() };
  const registered = await db
    .select({
      protocolRef: dataProtocolOperations.protocolRef,
      operation: dataProtocolOperations.operation,
      implementationDigest: dataProtocolOperations.implementationDigest,
    })
    .from(dataProtocolOperations);
  const byKey = new Map(
    registered.map((row) => [
      registrationKey(row.protocolRef, row.operation),
      row.implementationDigest,
    ]),
  );
  for (const op of operations) {
    const key = registrationKey(op.state.protocol, op.id);
    const digest = byKey.get(key);
    if (digest && digest !== op.implementation_digest)
      return { ok: false, code: PROTOCOL_OPERATION_COLLISION, detail: key };
    const claimed = await db
      .select({
        publisherUserId: dataProtocolOperations.publisherUserId,
        publisherComputeId: dataProtocolOperations.publisherComputeId,
      })
      .from(dataProtocolOperations)
      .where(eq(dataProtocolOperations.protocolRef, op.state.protocol))
      .limit(1);
    const owner = claimed[0];
    if (
      owner &&
      (owner.publisherUserId !== input.publisherUserId ||
        (input.existing === "reclaim" &&
          owner.publisherComputeId !== input.computeId))
    )
      return {
        ok: false,
        code: PROTOCOL_OPERATION_COLLISION,
        detail: "publisher:" + key,
      };
    // An import may leave an identical row alone, but it may not add a new
    // operation to a Protocol another Compute already claimed: the publisher
    // guard trigger would refuse the insert, and silently dropping the
    // operation would register a catalog that can never answer for it.
    if (input.existing === "dedupe" && !digest && owner)
      return {
        ok: false,
        code: PROTOCOL_OPERATION_COLLISION,
        detail: "publisher:" + key,
      };
  }
  return { ok: true, operations, registered: new Set(byKey.keys()) };
}

/**
 * Decide a data contract without writing anything.
 *
 * An import calls this before it creates the Instance, so a collision refuses
 * the import before any Compute, Schema or Instance row exists.
 */
export async function checkSchemaDataContract(
  db: Database,
  input: SchemaDataContractClaim,
): Promise<SchemaDataContractRefusal | null> {
  const assessment = await assessProtocolOperationClaims(db, input);
  return assessment.ok ? null : assessment;
}

/**
 * Plan the rows that register a Schema's Data Ports and Protocol operations.
 *
 * Reads the registry first: a refusal is returned instead of a partial write
 * set. On success the statements are in commit order — Ports, scopes,
 * operation allowlist, catalog, Protocol register — and belong to whichever
 * batch the caller is committing.
 */
export async function planSchemaDataContract(
  db: Database,
  input: SchemaDataContractInput,
): Promise<
  { ok: true; statements: SchemaDataContractStatement[] } | SchemaDataContractRefusal
> {
  const assessment = await assessProtocolOperationClaims(db, input);
  if (!assessment.ok) return assessment;
  const operationPorts = input.ports.filter((port) => port.access === "operations");
  const statements: SchemaDataContractStatement[] = [];
  if (input.ports.length)
    statements.push(
      db.insert(computeSchemaDataPorts).values(
        input.ports.map((port) => ({
          schemaId: input.schemaId,
          portName: port.name,
          protocolRef: port.protocol,
          scope: port.scope,
          // The DB keeps the two document capabilities; an operation-only Port
          // stores the widest capability any listed operation needs and is
          // narrowed by its scope row plus its operation rows.
          maxAccess: port.access === "operations" ? "read_write" : port.access,
          required: port.required,
        })),
      ),
    );
  // A missing scope row means document Port; only operation-only Ports get one.
  if (operationPorts.length)
    statements.push(
      db.insert(computeSchemaDataPortScopes).values(
        operationPorts.map((port) => ({
          schemaId: input.schemaId,
          portName: port.name,
          scopeMode: "operations" as const,
        })),
      ),
    );
  if (operationPorts.length) {
    const operationRows = operationPorts.flatMap((port) =>
      (port.operations ?? []).map((operation) => ({
        schemaId: input.schemaId,
        portName: port.name,
        operation,
      })),
    );
    // Three columns per row: chunk under D1's 100-parameter limit even when
    // several operation-only Ports are declared (3 Ports x 13 operations = 39).
    for (let index = 0; index < operationRows.length; index += 30)
      statements.push(
        db
          .insert(computeSchemaDataPortOperations)
          .values(operationRows.slice(index, index + 30)),
      );
  }
  statements.push(
    db.insert(computeOperationCatalogs).values({
      schemaId: input.schemaId,
      catalogRef: input.catalogRef,
      catalogJson: JSON.stringify(input.catalog),
    }),
  );
  if (assessment.operations.length) {
    const rows = assessment.operations
      // An import of the same app leaves an identical registration in place:
      // re-claiming it for its new Compute is not a new registration.
      .filter(
        (op) =>
          input.existing !== "dedupe" ||
          !assessment.registered.has(registrationKey(op.state.protocol, op.id)),
      )
      .map((op) => ({
        protocolRef: op.state.protocol,
        operation: op.id,
        semantics: op.semantics,
        access: op.state.access,
        definitionJson: canonicalJson({
          id: op.id,
          title: op.title,
          description: op.description,
          input: op.input,
          output: op.output ?? null,
          execution: op.execution,
          semantics: op.semantics,
          state: op.state,
          effects: op.effects,
          expose: op.expose,
        }),
        implementationDigest: op.implementation_digest,
        publisher: op.state.protocol.split(".")[0],
        publisherUserId: input.publisherUserId,
        publisherComputeId: input.computeId,
      }));
    // Nine columns per row: chunk so a single statement stays under D1's
    // 100-parameter limit even for a 64-operation declaration.
    for (let index = 0; index < rows.length; index += 9)
      statements.push(
        db
          .insert(dataProtocolOperations)
          .values(rows.slice(index, index + 9))
          .onConflictDoNothing(),
      );
  }
  return { ok: true, statements };
}