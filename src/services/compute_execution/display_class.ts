import type { Database } from "../../db";
import { selectInD1Chunks } from "../../db/batch";
import { inArray } from "drizzle-orm";
import { computeSchemas } from "../../db/schema";
import {
  resolveComputeExecutionProfiles,
  type ComputeExecutionProfile,
} from "./profile";

export type AppExecutionClass =
  | "Browser"
  | "Hosted"
  | "GPU"
  | "Windows"
  | "macOS";

export function executionClass(
  profile: ComputeExecutionProfile,
): AppExecutionClass {
  if (profile.requirement.evaluator === "browser") return "Browser";
  const target = profile.processRealization?.targetTriple.toLowerCase() ?? "";
  if (target.includes("windows")) return "Windows";
  if (target.includes("darwin")) return "macOS";
  return profile.requirement.accelerator === "gpu" ? "GPU" : "Hosted";
}

/**
 * Portable application schemas carry no compute_schema_kinds row — their
 * execution truth is the verified Derivation captured at import, not the
 * normal Compute profile. The materialization id encodes the realization
 * the import selected: `portable_runtime_*` is a runner workload
 * (process/OCI Derivation → Hosted), while a bare `portable_*`
 * materialization is the static-web realization served to the browser.
 */
export async function schemaExecutionClass(
  db: Database,
  schemaId: string,
): Promise<AppExecutionClass | null> {
  return (await schemaExecutionClasses(db, [schemaId])).get(schemaId) ?? null;
}

export async function schemaExecutionClasses(
  db: Database,
  schemaIds: string[],
): Promise<Map<string, AppExecutionClass | null>> {
  const profiles = await resolveComputeExecutionProfiles(db, schemaIds);
  const result = new Map<string, AppExecutionClass | null>();
  const unresolved: string[] = [];
  for (const [id, resolved] of profiles) {
    result.set(id, resolved.ok ? executionClass(resolved.profile) : null);
    if (!resolved.ok) unresolved.push(id);
  }
  const portable = await selectInD1Chunks(unresolved, (ids) =>
    db
      .select({
        id: computeSchemas.id,
        capsuleRevisionId: computeSchemas.capsuleRevisionId,
        staticMaterializationId: computeSchemas.staticMaterializationId,
      })
      .from(computeSchemas)
      .where(inArray(computeSchemas.id, ids)),
  );
  for (const schema of portable) {
    if (schema.capsuleRevisionId?.startsWith("portable:")) {
      result.set(
        schema.id,
        schema.staticMaterializationId.startsWith("portable_runtime_")
          ? "Hosted"
          : "Browser",
      );
    }
  }
  return result;
}
