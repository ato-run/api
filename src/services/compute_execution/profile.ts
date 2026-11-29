import { and, eq, inArray } from "drizzle-orm";

import type { Database } from "../../db";
import { selectInD1Chunks } from "../../db/batch";
import {
  capsuleStaticWebMaterializations,
  computeSchemaKinds,
  computeSchemas,
} from "../../db/schema";
import {
  readProcessRealizations,
  type ProcessRealization,
} from "../formation/registry";

export type ExecutionRequirement = {
  evaluator: "browser" | "runner";
  accelerator: "none" | "gpu";
};

export type ComputeExecutionProfile = {
  computeSchemaId: string;
  kind: "static_web" | "process";
  requirement: ExecutionRequirement;
  processRealization: ProcessRealization | null;
};

export type ComputeExecutionProfileResult =
  | { ok: true; profile: ComputeExecutionProfile }
  | {
      ok: false;
      error:
        | "source_result_functional_only"
        | "compute_schema_not_found"
        | "compute_schema_kind_missing"
        | "compute_schema_kind_unsupported"
        | "static_materialization_not_ready"
        | "compute_schema_has_no_process_realization";
    };

/**
 * Resolve evaluator requirements from the accepted Formation projection only.
 *
 * File extensions, source contents, package names, and Capsule presentation
 * metadata are deliberately absent from this boundary. Placement, pricing,
 * and provider choice are Derivation concerns and therefore also absent.
 */
export async function resolveComputeExecutionProfile(
  db: Database,
  computeSchemaId: string,
): Promise<ComputeExecutionProfileResult> {
  return (await resolveComputeExecutionProfiles(db, [computeSchemaId])).get(
    computeSchemaId,
  )!;
}

export async function resolveComputeExecutionProfiles(
  db: Database,
  computeSchemaIds: string[],
): Promise<Map<string, ComputeExecutionProfileResult>> {
  const ids = [...new Set(computeSchemaIds)];
  const rows = await selectInD1Chunks(
    ids,
    (batch) =>
      db
        .select({
          schema: computeSchemas,
          kind: computeSchemaKinds.kind,
          materializationId: capsuleStaticWebMaterializations.id,
        })
        .from(computeSchemas)
        .leftJoin(
          computeSchemaKinds,
          eq(computeSchemaKinds.computeSchemaId, computeSchemas.id),
        )
        .leftJoin(
          capsuleStaticWebMaterializations,
          and(
            eq(
              capsuleStaticWebMaterializations.id,
              computeSchemas.staticMaterializationId,
            ),
            eq(capsuleStaticWebMaterializations.status, "ready"),
          ),
        )
        .where(inArray(computeSchemas.id, batch)),
    { reservedParams: 1 },
  );
  const processes = await readProcessRealizations(
    db,
    rows
      .filter((row) => row.kind === "process" && !row.schema.sourceResultRef)
      .map((row) => row.schema.id),
  );
  const results = new Map<string, ComputeExecutionProfileResult>(
    ids.map((id) => [id, { ok: false, error: "compute_schema_not_found" }]),
  );
  for (const row of rows) {
    const id = row.schema.id;
    if (row.schema.sourceResultRef) {
      results.set(id, { ok: false, error: "source_result_functional_only" });
    } else if (!row.kind) {
      results.set(id, { ok: false, error: "compute_schema_kind_missing" });
    } else if (row.kind === "static_web") {
      results.set(
        id,
        row.materializationId
          ? {
              ok: true,
              profile: {
                computeSchemaId: id,
                kind: "static_web",
                requirement: { evaluator: "browser", accelerator: "none" },
                processRealization: null,
              },
            }
          : { ok: false, error: "static_materialization_not_ready" },
      );
    } else if (row.kind === "process") {
      const processRealization = processes.get(id);
      results.set(
        id,
        processRealization
          ? {
              ok: true,
              profile: {
                computeSchemaId: id,
                kind: "process",
                requirement: {
                  evaluator: "runner",
                  accelerator: processRealization.runtimeRequirements.some(
                    (r) => r.name === "gpu",
                  )
                    ? "gpu"
                    : "none",
                },
                processRealization,
              },
            }
          : { ok: false, error: "compute_schema_has_no_process_realization" },
      );
    } else {
      results.set(id, { ok: false, error: "compute_schema_kind_unsupported" });
    }
  }
  return results;
}
