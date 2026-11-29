import type { Bindings } from "../../bindings";
import type { Database } from "../../db";
import type { PortableBundleVerificationReport } from "../capsule_bundle";
import {
  readValidatedWorkspaceDeclarationFiles,
  WorkspaceArtifactError,
} from "../capsule_bundle_workspace";
import type { Catalog } from "../instance_operations/catalog";
import { OperationError } from "../instance_operations/declaration";
import {
  bindCatalogToSchema,
  compileAndStageOperationBundles,
} from "../instance_operations/registration";
import { compileDataPorts, type DataPort } from "./ports";
import {
  checkSchemaDataContract,
  planSchemaDataContract,
  PROTOCOL_OPERATION_COLLISION,
  type SchemaDataContractClaim,
  type SchemaDataContractRefusal,
  type SchemaDataContractStatement,
} from "./schema_contract";

/**
 * The Data Ports and operations a Static Web App declares, staged from the
 * validated workspace of the bundle it is installed from.
 *
 * A hosted source upload stages these while the source is authored (the Port
 * declaration at upload, the Operation Catalog next to it), and Formation
 * acceptance then registers the Schema's copy. A self-hosted import has no
 * source request and no Formation job: the bundle is the source, its workspace
 * is the validated tree, and the same two compilers run against that tree here.
 * Nothing is registered without `ATO_DATA_RESOURCES=on`; without the switch the
 * import is a plain Static Web App and a workspace that declares Ports is
 * served exactly as before, with no rows of its own.
 */
const DECLARATION_PATHS = new Set(["ato.data.toml", "ato.operations.yaml"]);

export type ImportedDataContract =
  | { kind: "none" }
  | { kind: "staged"; ports: DataPort[]; catalog: Catalog };

export type ImportDataContractStage =
  | { ok: true; contract: ImportedDataContract }
  | { ok: false; code: string; status: OperationError["status"] };

/**
 * Read and compile the workspace declarations.
 *
 * Refusals carry the code the hosted staging gives for the same input
 * (`invalid_data_port_authoring`, or the Operation declaration error), so an
 * import and a source upload disagree about a declaration in the same words.
 * A workspace with no declarations, or a bundle whose report names no
 * workspace, is `none`: it imports as it did before this path existed.
 */
export async function stageStaticImportDataContract(
  env: Bindings,
  report: PortableBundleVerificationReport,
): Promise<ImportDataContractStage> {
  if (!report.workspace) return { ok: true, contract: { kind: "none" } };
  let files;
  try {
    files = await readValidatedWorkspaceDeclarationFiles(env, report.workspace);
  } catch (error) {
    if (error instanceof WorkspaceArtifactError)
      return {
        ok: false,
        code: "portable_bundle_workspace_unreadable",
        status: 409,
      };
    throw error;
  }
  if (!files.some((file) => DECLARATION_PATHS.has(file.path)))
    return { ok: true, contract: { kind: "none" } };
  let ports: DataPort[];
  try {
    ports = compileDataPorts(files);
  } catch {
    // The hosted staging records every Port declaration failure under this one
    // code; an import must answer with the same word for the same file.
    return { ok: false, code: "invalid_data_port_authoring", status: 422 };
  }
  let catalog: Catalog;
  try {
    catalog = await compileAndStageOperationBundles(env, files);
  } catch (error) {
    if (error instanceof OperationError)
      return { ok: false, code: error.code, status: error.status };
    throw error;
  }
  return { ok: true, contract: { kind: "staged", ports, catalog } };
}

/**
 * Judge an existing registration before any Instance row is created.
 *
 * The import re-declares the same Protocol when the owner installs a second
 * copy of their own app, so identical rows are deduped rather than re-claimed;
 * `computeId` is unused by that rule and the real one is only needed to write
 * the rows.
 */
export async function checkImportedDataContractClaims(
  db: Database,
  input: { contract: ImportedDataContract; publisherUserId: string },
): Promise<SchemaDataContractRefusal | null> {
  if (input.contract.kind !== "staged") return null;
  const claim: SchemaDataContractClaim = {
    publisherUserId: input.publisherUserId,
    computeId: "",
    catalog: input.contract.catalog,
    existing: "dedupe",
  };
  return checkSchemaDataContract(db, claim);
}

/**
 * Plan the registration rows for the committing import.
 *
 * The returned statements join the batch that makes the import ready, so the
 * App is never visible with a Schema whose declared Ports and operations are
 * still missing.
 */
export async function planImportedDataContract(
  db: Database,
  input: {
    contract: ImportedDataContract;
    schemaId: string;
    computeId: string;
    publisherUserId: string;
  },
): Promise<
  { ok: true; statements: SchemaDataContractStatement[] } | SchemaDataContractRefusal
> {
  if (input.contract.kind !== "staged") return { ok: true, statements: [] };
  // An operation reference names its Schema; the catalog compiled from the
  // workspace is bound to the Schema this import just minted.
  const bound = await bindCatalogToSchema(input.contract.catalog, input.schemaId);
  return planSchemaDataContract(db, {
    schemaId: input.schemaId,
    computeId: input.computeId,
    publisherUserId: input.publisherUserId,
    ports: input.contract.ports,
    catalog: bound.catalog,
    catalogRef: bound.catalogRef,
    existing: "dedupe",
  });
}

/**
 * The self-host-only record of the provisioner each Port declared.
 *
 * A hosted Schema carries the declaration no further than the Port it compiled
 * from (the provisioner is this runtime's concern, and a hosted deployment
 * ignores it), so the self-hosted import stores it next to the Port rows it
 * registers. The statements join the same commit batch, which is what makes the
 * App never visible with its Ports registered but their provisioner missing.
 *
 * The upsert makes a duplicate commit harmless; a Schema is minted per import,
 * so in practice every row is new.
 */
export function planPortProvisionStatements(
  db: D1Database,
  input: { schemaId: string; ports: DataPort[] },
): D1PreparedStatement[] {
  return input.ports
    .filter((port) => port.provision !== undefined)
    .map((port) =>
      db
        .prepare(
          "INSERT INTO selfhost_port_provisions(schema_id,port_name,provision) VALUES (?,?,?) ON CONFLICT(schema_id,port_name) DO UPDATE SET provision=excluded.provision",
        )
        .bind(input.schemaId, port.name, port.provision),
    );
}

export { PROTOCOL_OPERATION_COLLISION };

/**
 * The Ports a Schema currently registers, in the form two versions can be
 * compared by.
 *
 * The rows are the authority: a Binding is approved against a Schema's Port
 * rows, so a new version that would remove one - or change the protocol it
 * names - would silently take a person's or an organization's data access
 * away. The comparison therefore reads what the old Schema actually
 * registered, not what an older bundle's report said it declared.
 */
type RegisteredPort = {
  port_name: string;
  protocol_ref: string;
  scope: "user" | "instance";
  max_access: "read" | "read_write";
  scope_mode: "document" | "operations";
  operations: string[];
  provision: string | null;
};

async function registeredPorts(
  db: Database,
  schemaId: string,
): Promise<RegisteredPort[]> {
  const ports = await db.$client
    .prepare(
      "SELECT port_name, protocol_ref, scope, max_access FROM compute_schema_data_ports WHERE schema_id = ?1 ORDER BY port_name",
    )
    .bind(schemaId)
    .all<{
      port_name: string;
      protocol_ref: string;
      scope: "user" | "instance";
      max_access: "read" | "read_write";
    }>();
  const scopes = await db.$client
    .prepare(
      "SELECT port_name FROM compute_schema_data_port_scopes WHERE schema_id = ?1 AND scope_mode = 'operations'",
    )
    .bind(schemaId)
    .all<{ port_name: string }>();
  const operationRows = await db.$client
    .prepare(
      "SELECT port_name, operation FROM compute_schema_data_port_operations WHERE schema_id = ?1 ORDER BY port_name, operation",
    )
    .bind(schemaId)
    .all<{ port_name: string; operation: string }>();
  const provisions = await db.$client
    .prepare(
      "SELECT port_name, provision FROM selfhost_port_provisions WHERE schema_id = ?1",
    )
    .bind(schemaId)
    .all<{ port_name: string; provision: string }>();
  const operationOnly = new Set(scopes.results.map((row) => row.port_name));
  const operationsByPort = new Map<string, string[]>();
  for (const row of operationRows.results) {
    const list = operationsByPort.get(row.port_name) ?? [];
    list.push(row.operation);
    operationsByPort.set(row.port_name, list);
  }
  const provisionByPort = new Map(
    provisions.results.map((row) => [row.port_name, row.provision]),
  );
  return ports.results.map((port) => ({
    ...port,
    scope_mode: operationOnly.has(port.port_name) ? "operations" : "document",
    operations: operationsByPort.get(port.port_name) ?? [],
    provision: provisionByPort.get(port.port_name) ?? null,
  }));
}

/**
 * A Port the update would change in a way that is not a pure addition.
 *
 * Only a Bundle that keeps every Port it already had, with the same protocol
 * and the same declared capability, may be switched under existing Bindings:
 * the prior approval covers that identical declaration and nothing else.
 */
export type PortContinuityRefusal = {
  code:
    | "data_port_removed"
    | "data_port_protocol_changed"
    | "data_port_declaration_changed";
  detail: { port: string; field?: string };
};

/**
 * Judge whether a new Bundle's Port declaration continues the current
 * Schema's, before anything is switched.
 *
 * A Port the current Schema registers but the new workspace no longer declares
 * is refused, as is one whose protocol or declared capability (scope, access,
 * operation list, provisioner) changed. A Port the new workspace adds is not a
 * continuation question: no Binding was approved for it yet.
 */
export async function checkPortContinuity(
  db: Database,
  input: { schemaId: string; contract: ImportedDataContract },
): Promise<PortContinuityRefusal | null> {
  const current = await registeredPorts(db, input.schemaId);
  if (!current.length) return null;
  const next = new Map(
    (input.contract.kind === "staged" ? input.contract.ports : []).map(
      (port) => [port.name, port],
    ),
  );
  for (const registered of current) {
    const port = next.get(registered.port_name);
    if (!port)
      return { code: "data_port_removed", detail: { port: registered.port_name } };
    if (port.protocol !== registered.protocol_ref)
      return {
        code: "data_port_protocol_changed",
        detail: { port: registered.port_name },
      };
    if (port.scope !== registered.scope)
      return {
        code: "data_port_declaration_changed",
        detail: { port: registered.port_name, field: "scope" },
      };
    const declaresOperations = port.access === "operations";
    if (
      (declaresOperations ? "operations" : "document") !==
      registered.scope_mode
    )
      return {
        code: "data_port_declaration_changed",
        detail: { port: registered.port_name, field: "access" },
      };
    if (
      (declaresOperations ? "read_write" : port.access) !==
      registered.max_access
    )
      return {
        code: "data_port_declaration_changed",
        detail: { port: registered.port_name, field: "access" },
      };
    if (declaresOperations) {
      const declared = [...(port.operations ?? [])].sort();
      if (declared.join("|") !== registered.operations.join("|"))
        return {
          code: "data_port_declaration_changed",
          detail: { port: registered.port_name, field: "operations" },
        };
    }
    if ((port.provision ?? null) !== registered.provision)
      return {
        code: "data_port_declaration_changed",
        detail: { port: registered.port_name, field: "provision" },
      };
  }
  return null;
}
