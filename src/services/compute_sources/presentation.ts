import { eq, inArray } from "drizzle-orm";
import { createDb } from "../../db";
import { selectInD1Chunks } from "../../db/batch";
import {
  computes,
  computeSchemas,
  computeDisplayDefaults,
  computeSourceRequests as requests,
  formationResults,
} from "../../db/schema";

export type SchemaPresentation = {
  computeId: string;
  title: string;
  iconKey: string | null;
  iconType: string | null;
  iconDigest: string | null;
};

export async function schemaPresentation(
  db: ReturnType<typeof createDb>,
  schemaId: string,
  includeOverrides = true,
): Promise<SchemaPresentation | null> {
  return (
    (await schemaPresentations(db, [schemaId], includeOverrides)).get(
      schemaId,
    ) ?? null
  );
}

/** Same display precedence for one schema or a complete caller-scoped page. */
export async function schemaPresentations(
  db: ReturnType<typeof createDb>,
  schemaIds: string[],
  includeOverrides = true,
): Promise<Map<string, SchemaPresentation>> {
  const ids = [...new Set(schemaIds)];
  const result = new Map<string, SchemaPresentation>();
  const formed = await selectInD1Chunks(ids, (batch) =>
    db
      .select({
        schemaId: formationResults.computeSchemaId,
        computeId: requests.computeId,
        title: requests.title,
        iconKey: requests.iconKey,
        iconType: requests.iconType,
        iconDigest: requests.iconDigest,
      })
      .from(formationResults)
      .innerJoin(requests, eq(requests.jobId, formationResults.jobId))
      .where(inArray(formationResults.computeSchemaId, batch)),
  );
  for (const { schemaId, ...row } of formed) {
    if (schemaId && !result.has(schemaId)) result.set(schemaId, row);
  }
  const legacy = await selectInD1Chunks(
    ids.filter((id) => !result.has(id)),
    (batch) =>
      db
        .select({
          schemaId: computeSchemas.id,
          computeId: computes.id,
          title: computes.displayName,
        })
        .from(computeSchemas)
        .innerJoin(computes, eq(computes.id, computeSchemas.computeId))
        .where(inArray(computeSchemas.id, batch)),
  );
  for (const { schemaId, ...row } of legacy) {
    result.set(schemaId, {
      ...row,
      iconKey: null,
      iconType: null,
      iconDigest: null,
    });
  }
  if (!includeOverrides) return result;
  const overrides = await selectInD1Chunks(
    [...new Set([...result.values()].map((row) => row.computeId))],
    (batch) =>
      db
        .select()
        .from(computeDisplayDefaults)
        .where(inArray(computeDisplayDefaults.computeId, batch)),
  );
  const byCompute = new Map(overrides.map((row) => [row.computeId, row]));
  for (const [id, row] of result) {
    const override = byCompute.get(row.computeId);
    result.set(id, {
      ...row,
      title: override?.title ?? row.title,
      ...(override?.hasIcon
        ? {
            iconKey: override.iconKey,
            iconType: override.iconType,
            iconDigest: override.iconDigest,
          }
        : {}),
    });
  }
  return result;
}
