/** Explicit owner source transfer, then a typed K request. Physical evidence never supplies K. */
import { and, eq, sql, type SQL } from "drizzle-orm";
import { z } from "zod";
import type { Database } from "../../db";
import { formationJobs, satisfyRequests } from "../../db/schema";
import type { FormationSourceV1 } from "../formation/contract_v1";
import {
  ownedSourceArchive,
  SourceArchiveError,
  type SourceArchiveResult,
} from "../formation/source_archive";
import { expectedObjectKey } from "../submission_wizard/materialization_intake";
import { RuntimeNetworkError, createSatisfy } from "./coordinator";
import {
  reserveSource,
  uploadSource,
  finalizeSource,
  readySource,
} from "./source_objects";
import { verifyContentStream } from "./content_stream";
import type { SatisfyRequest } from "./protocol";

export const FormationSourcePointerSchema = z.strictObject({
  source_archive_job_id: z.string().regex(/^fjob_[A-Za-z0-9_-]{1,120}$/),
  binding_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
});
type Pointer = z.infer<typeof FormationSourcePointerSchema>;
export type SourceArchiveOrigin = {
  result: SourceArchiveResult;
  source_selection: Extract<FormationSourceV1, { kind: "git_hub" }>;
};
const fail = (
  code: string,
  status: 400 | 404 | 409 | 413 | 503 = 409,
): never => {
  throw new RuntimeNetworkError(
    code,
    status,
    "source archive intake refused under the saved owner authorization",
  );
};
export async function formationSourceOrigin(
  db: Database,
  owner: string,
  pointer: Pointer,
): Promise<SourceArchiveOrigin> {
  try {
    const result = await ownedSourceArchive(
      db,
      owner,
      pointer.source_archive_job_id,
    );
    if (result.binding_digest !== pointer.binding_digest)
      return fail("source_archive_binding_mismatch");
    if (result.archive_descriptor.subdirectory !== "")
      return fail("source_archive_subdirectory_unsupported");
    const [job] = await db
      .select()
      .from(formationJobs)
      .where(eq(formationJobs.id, result.job_id));
    const source = (JSON.parse(job.jobJson) as { source: FormationSourceV1 })
      .source;
    if (source.kind !== "git_hub") return fail("source_archive_job_invalid");
    return { result, source_selection: source };
  } catch (error) {
    if (error instanceof SourceArchiveError)
      return fail(error.code, error.status === 401 ? 404 : error.status);
    throw error;
  }
}
/** SQL guard at the same atomic boundary as existing search budget/request admission.
 * JSON below is operational provenance, never canonical Contract/search bytes. */
export function sourceOriginPredicate(
  owner: string,
  searchId: string,
  origin: SourceArchiveOrigin | undefined,
) {
  const json = origin ? JSON.stringify(origin) : null;
  const same = sql`NOT EXISTS (SELECT 1 FROM satisfy_requests r WHERE r.requested_by_user_id=${owner} AND r.search_id=${searchId} AND json_extract(r.request_json,'$.source_archive_origin') IS NOT ${json})`;
  if (!origin) return same;
  const r = origin.result;
  return sql`${same} AND EXISTS (SELECT 1 FROM formation_jobs j JOIN formation_attempts a ON a.job_id=j.id AND a.attempt_fence=j.current_attempt_fence
    WHERE j.id=${r.job_id} AND j.requested_by_user_id=${owner} AND j.status='succeeded' AND j.current_attempt_fence=${r.attempt_fence} AND j.job_digest=${r.job_digest}
      AND a.id=${r.attempt_id} AND a.status='succeeded' AND json_extract(a.output_json,'$.state')='accepted'
      AND json_extract(a.output_json,'$.binding_digest')=${r.binding_digest}
      AND NOT EXISTS (SELECT 1 FROM formation_job_unknowns u WHERE u.job_id=j.id))`;
}
export async function assertSatisfySourceOrigin(
  db: Database,
  owner: string,
  searchId: string,
  origin: SourceArchiveOrigin | undefined,
) {
  const rows = await db
    .select({ json: satisfyRequests.requestJson })
    .from(satisfyRequests)
    .where(
      and(
        eq(satisfyRequests.requestedByUserId, owner),
        eq(satisfyRequests.searchId, searchId),
      ),
    );
  const expected = origin ? JSON.stringify(origin) : null;
  if (
    rows.some(
      (row) =>
        JSON.stringify(JSON.parse(row.json).source_archive_origin ?? null) !==
        (expected ?? "null"),
    )
  )
    return fail("source_archive_search_origin_mismatch");
  if (origin) {
    const current = await formationSourceOrigin(db, owner, {
      source_archive_job_id: origin.result.job_id,
      binding_digest: origin.result.binding_digest,
    });
    if (JSON.stringify(current) !== expected)
      return fail("source_archive_binding_mismatch");
  }
}
async function verifyStored(
  bucket: R2Bucket,
  key: string,
  digest: string,
  size: number,
) {
  const object = await bucket.get(key);
  if (!object || object.size !== size) {
    await object?.body.cancel();
    return fail("source_archive_storage_unavailable");
  }
  if (!(await verifyContentStream(object.body, digest, size)))
    return fail("source_archive_digest_mismatch");
}
/** A separate explicit bounded operation; no search/Contract is constructed here. */
export async function transferFormationSource(
  db: Database,
  sourceBucket: R2Bucket | undefined,
  store: R2Bucket,
  owner: string,
  pointer: Pointer,
  now = new Date(),
) {
  if (!sourceBucket) return fail("source_archive_transport_unconfigured", 503);
  const origin = await formationSourceOrigin(db, owner, pointer),
    d = origin.result.archive_descriptor;
  const key = expectedObjectKey(d.source_archive_digest);
  // Missing/corrupted physical bytes must not reserve a source object.
  await verifyStored(sourceBucket, key, d.source_archive_digest, d.size_bytes);
  const pending = await reserveSource(
    db,
    owner,
    d.source_archive_digest,
    d.size_bytes,
    now,
  );
  const bytes = await sourceBucket.get(key);
  if (!bytes || bytes.size !== d.size_bytes) {
    await bytes?.body.cancel();
    return fail("source_archive_storage_unavailable");
  }
  await uploadSource(
    db,
    store,
    owner,
    pending.id,
    bytes.body,
    now,
    d.archive_format_version === "ato.source-archive.raw-tar-gzip/1"
      ? "application/gzip"
      : d.archive_format_version === "ato.source-archive.raw-tar-zstd/1"
        ? "application/zstd"
        : "application/x-tar",
  );
  const ready = await finalizeSource(db, store, owner, pending.id, now);
  await verifyStored(
    store,
    ready.objectKey,
    d.source_archive_digest,
    d.size_bytes,
  );
  // A cancellation/UNKNOWN/fence change during IO never authorizes continuation.
  await formationSourceOrigin(db, owner, pointer);
  return {
    source: {
      content_ref: ready.contentRef,
      archive_digest: ready.contentRef,
      archive_bytes: ready.verifiedBytes!,
      closure_ref: d.source_closure_ref,
    },
    source_origin: origin,
    formation_started: false as const,
  };
}
/** Consumption only: /satisfy does not implicitly copy bytes before its CAS. */
export async function satisfyFromFormationSource(
  db: Database,
  sourceBucket: R2Bucket | undefined,
  store: R2Bucket,
  owner: string,
  pointer: Pointer,
  request: SatisfyRequest,
  now = new Date(),
  admissionGuard?: SQL,
) {
  const origin = await formationSourceOrigin(db, owner, pointer),
    d = origin.result.archive_descriptor;
  await assertSatisfySourceOrigin(db, owner, request.search_id, origin);
  if (!sourceBucket) return fail("source_archive_transport_unconfigured", 503);
  if (!("source" in request) || !("content_ref" in request.source))
    return fail("source_archive_reference_required", 400);
  if (
    request.source.archive_digest !== d.source_archive_digest ||
    request.source.content_ref !== d.source_archive_digest ||
    request.source.archive_bytes !== d.size_bytes ||
    request.source.closure_ref !== d.source_closure_ref
  )
    return fail("source_archive_request_mismatch");
  const ready = await readySource(
    db,
    owner,
    d.source_archive_digest,
    d.size_bytes,
  );
  await verifyStored(
    sourceBucket,
    expectedObjectKey(d.source_archive_digest),
    d.source_archive_digest,
    d.size_bytes,
  );
  await verifyStored(
    store,
    ready.objectKey,
    d.source_archive_digest,
    d.size_bytes,
  );
  return createSatisfy(db, store, owner, request, now, origin, admissionGuard);
}
