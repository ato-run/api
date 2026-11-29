import { parseAllDocuments, isMap, isScalar } from "yaml";
import { envFlagOn } from "../env_flags";
import type { Bindings } from "../../bindings";
import type { Database } from "../../db";
import { computeOperationCatalogs } from "../../db/operation_schema";
import { sql, eq } from "drizzle-orm";
import { compileCatalog, type Catalog } from "./catalog";
import {
  operationDigest,
  OP_LIMITS,
  OperationError,
  parseDeclaration,
} from "./declaration";
import type { SourceFile } from "../compute_sources/input";
export const bundleKey = (digest: string) =>
  `instance-operation-bundles/${digest.replace(":", "/")}.json`;
/**
 * Compile the Operation Catalog from source files, validate every execution
 * bundle with the Executor, and store each bundle where an invocation reads it.
 *
 * This is the whole "what does this workspace declare" half of `stageCatalog`.
 * A hosted source upload stages the result for Formation acceptance; a
 * self-hosted import runs it directly, because there is no source-request row
 * to stage a catalog under and no Formation job to read it back.
 */
export async function compileAndStageOperationBundles(
  env: Bindings,
  files: SourceFile[],
): Promise<Catalog> {
  const compiled = await compileCatalog(files);
  const catalog = compiled.catalog;
  const explicit = files.some((f) => f.path === "ato.operations.yaml");
  for (const [digest, bundle] of compiled.bundles) {
    try {
      if (!env.INSTANCE_OPERATION_EXECUTOR)
        throw new OperationError("operation_executor_unavailable", 503);
      const checked = await env.INSTANCE_OPERATION_EXECUTOR.fetch(
        "https://operation-executor/validate",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ bundle, input: {}, validate_only: true }),
        },
      );
      const body = await checked.json<{ output?: { validated?: boolean } }>();
      if (!checked.ok || body.output?.validated !== true)
        throw new OperationError("operation_implementation_invalid", 422);
      await env.ASSETS_BUCKET.put(bundleKey(digest), JSON.stringify(bundle));
    } catch (e) {
      if (explicit || !(e instanceof OperationError)) throw e;
      catalog.operations = catalog.operations.filter(
        (op) => op.implementation_digest !== digest,
      );
      catalog.diagnostics.push({ path: bundle.module, reason: e.code });
    }
  }
  return catalog;
}

export async function stageCatalog(
  env: Bindings,
  requestId: string,
  files: SourceFile[],
  attemptId?: string,
  diagnostic?: string,
) {
  if (!envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED)) {
    const explicit = files.find((file) => file.path === "ato.operations.yaml");
    if (explicit) {
      // Preserve the disabled gate's legacy behavior for files with no policy.
      // Decode YAML keys (including escaped keys) before deciding whether the
      // author requested protection. Policy-bearing invalid input fails closed.
      if (explicit.bytes.length > OP_LIMITS.declarationBytes)
        return "operations_declaration_too_large";
      const text = new TextDecoder().decode(explicit.bytes);
      const requested = parseAllDocuments(text).some(
        (doc) =>
          isMap(doc.contents) &&
          doc.contents.items.some(
            (pair) =>
              isScalar(pair.key) && pair.key.value === "state_write_policy",
          ),
      );
      if (requested) {
        try {
          parseDeclaration(text);
          return "operation_state_policy_unavailable";
        } catch (error) {
          if (error instanceof OperationError) return error.code;
          throw error;
        }
      }
    }
    return null;
  }
  let error: string | null = null,
    catalog: Catalog | null = null;
  try {
    catalog = await compileAndStageOperationBundles(env, files);
    if (diagnostic) catalog.diagnostics.push({ path: "", reason: diagnostic });
  } catch (e) {
    if (!(e instanceof OperationError)) throw e;
    error = e.code;
  }

  const json = catalog ? JSON.stringify(catalog) : null;
  if (attemptId) {
    const inserted = await env.DB.prepare(
      `INSERT INTO operation_source_catalogs(request_id,catalog_json,error)
 SELECT ?,?,? FROM formation_attempts a JOIN formation_jobs j ON j.id=a.job_id
 WHERE a.id=? AND a.attempt_fence=j.current_attempt_fence AND j.status='running'
 ON CONFLICT(request_id) DO NOTHING`,
    )
      .bind(requestId, json, error, attemptId)
      .run();
    if (!inserted.meta.changes) {
      const old = await env.DB.prepare(
        "SELECT catalog_json,error FROM operation_source_catalogs WHERE request_id=?",
      )
        .bind(requestId)
        .first<{ catalog_json: string | null; error: string | null }>();
      if (!old || old.catalog_json !== json || old.error !== error)
        throw new OperationError("operation_catalog_attempt_conflict", 409);
    }
  } else
    await env.DB.prepare(
      "INSERT INTO operation_source_catalogs(request_id,catalog_json,error) VALUES (?,?,?) ON CONFLICT(request_id) DO NOTHING",
    )
      .bind(requestId, json, error)
      .run();
  return error;
}
export async function catalogForSchema(
  db: Database,
  requestId: string,
  schemaId: string,
  jobId: string,
  attemptId: string,
) {
  const row = await db.get<{
    catalog_json: string | null;
    error: string | null;
  }>(
    sql`SELECT c.* FROM operation_source_catalogs c WHERE c.request_id=${"attempt:" + attemptId} OR (c.request_id=${requestId} AND EXISTS(SELECT 1 FROM compute_source_requests r WHERE r.id=c.request_id AND r.job_id=${jobId})) ORDER BY c.request_id=${"attempt:" + attemptId} DESC LIMIT 1`,
  );
  if (
    !row &&
    (await db.get(
      sql`SELECT job_id FROM operation_catalog_requirements WHERE job_id=${jobId}`,
    ))
  )
    throw new OperationError("operation_source_catalog_required");
  if (row?.error) throw new OperationError(row.error);
  const catalog: Catalog = row?.catalog_json
    ? JSON.parse(row.catalog_json)
    : {
        protocol: "ato.operation-catalog@1",
        operations: [],
        diagnostics: [
          {
            path: "",
            reason: "source_catalog_not_available_for_legacy_formation",
          },
        ],
      };
  return bindCatalogToSchema(catalog, schemaId);
}

/**
 * Bind a compiled catalog to the Schema that will own it.
 *
 * An operation reference names its Schema, so the same catalog compiled for one
 * Schema is not the same catalog for another; the reference — and therefore the
 * catalog ref — is recomputed here rather than carried across.
 */
export async function bindCatalogToSchema(catalog: Catalog, schemaId: string) {
  for (const op of catalog.operations)
    op.operation_ref = await operationDigest({
      schema_id: schemaId,
      operation: op.operation_ref,
    });
  const identity = {
    protocol: catalog.protocol,
    ...(catalog.state_write_policy
      ? { state_write_policy: catalog.state_write_policy }
      : {}),
    operations: catalog.operations.map(({ provenance, ...op }) => op),
  };
  return { catalog, catalogRef: await operationDigest(identity) };
}

/** Claim capability is outside the canonical Formation job and does not change its identity. */
export async function requireSourceCatalog(
  env: Bindings,
  jobId: string,
): Promise<boolean> {
  if (!envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED)) return false;
  const job = await env.DB.prepare(
    "SELECT job_json FROM formation_jobs WHERE id=?",
  )
    .bind(jobId)
    .first<{ job_json: string }>();
  if (
    !job ||
    !JSON.parse(job.job_json).requested_outputs?.includes("static_web")
  )
    return false;
  await env.DB.prepare(
    "INSERT OR IGNORE INTO operation_catalog_requirements(job_id) VALUES (?)",
  )
    .bind(jobId)
    .run();
  return !(await env.DB.prepare(
    "SELECT c.request_id FROM operation_source_catalogs c JOIN compute_source_requests r ON r.id=c.request_id WHERE r.job_id=?",
  )
    .bind(jobId)
    .first());
}

/** A fork retains the source contract, with references bound to its new Schema. */
export async function forkSchemaCatalog(catalog: Catalog, schemaId: string) {
  const copy: Catalog = JSON.parse(JSON.stringify(catalog));
  for (const op of copy.operations) {
    const {
      implementation_digest,
      operation_ref: _oldRef,
      provenance: _provenance,
      validation: _validation,
      ...definition
    } = op;
    const original = await operationDigest({
      definition,
      implementation_digest,
    });
    op.operation_ref = await operationDigest({
      schema_id: schemaId,
      operation: original,
    });
  }
  const identity = {
    protocol: copy.protocol,
    ...(copy.state_write_policy
      ? { state_write_policy: copy.state_write_policy }
      : {}),
    operations: copy.operations.map(({ provenance, ...op }) => op),
  };
  return { catalog: copy, catalogRef: await operationDigest(identity) };
}

export async function catalogForFork(
  db: Database,
  sourceSchemaId: string,
  schemaId: string,
  required: boolean,
) {
  const [source] = await db
    .select()
    .from(computeOperationCatalogs)
    .where(eq(computeOperationCatalogs.schemaId, sourceSchemaId))
    .limit(1);
  if (!source) {
    if (required)
      throw new OperationError("operation_source_catalog_required", 409);
    return null;
  }
  return forkSchemaCatalog(JSON.parse(source.catalogJson) as Catalog, schemaId);
}
