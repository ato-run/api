/**
 * What the API does when a builder reports a completed source materialization.
 *
 * Every step is a refusal point, and the order is load-bearing:
 *
 * ```text
 * strict schema validation        unknown fields refused, not ignored
 *   → canonical JSON
 *   → size ceiling                on the canonical bytes, which is what is stored
 *   → digest recomputed HERE
 *   → compared to the builder's claim
 *   → the SAME for the identity receipt
 *   → source identity cross-checked between the two receipts
 *   → archive verified            key shape, key↔digest, existence, length
 *   ── nothing above this line writes ──
 *   → source_revision find-or-create
 *   → attempt CAS attach
 * ```
 *
 * # Nothing the builder says is taken on its word
 *
 * The builder reports a digest; this recomputes it. The builder reports an
 * object key; this re-derives it from the archive digest and requires the two to
 * agree. A report whose parts disagree is refused as a whole rather than
 * partially believed — if the bytes and the claim about them differ, neither is
 * evidence.
 *
 * # Why every check precedes the first write
 *
 * `source_revisions` rows are immutable and undeletable by trigger. A row
 * written for a report that is about to be refused is therefore permanent
 * evidence of something that was never accepted. So the two receipts are fully
 * verified — including against each other — before `findOrCreateSourceRevision`
 * is called at all. The identity receipt is parsed twice as a result (once here,
 * once inside find-or-create); that is the same code path both times, so the two
 * cannot disagree, and the cost is a small parse against a permanent bad row.
 *
 * # The attach is separate from the revision
 *
 * A revision row may legitimately be created for a materialization whose attempt
 * has since moved on. That is not a failure: the row is history, and another
 * attempt on the same source converges on it. What must NOT happen is the stale
 * materialization becoming the attempt's *current* revision — so the attach is a
 * CAS whose refusal is returned, distinctly, rather than thrown.
 */
import {
  DIGEST_LABEL,
  type SourceReceiptV1,
  type SourceRevision,
  SourceRevisionError,
  canonicalJson,
  computeReceiptDigest,
  findOrCreateSourceRevision,
  parseSourceReceipt,
} from "./source_revision";
import { attachSourceRevision, type AttachOutcome } from "./source_selection";
import {
  findOrCreateSourceMaterialization,
  type SourceMaterialization,
} from "./source_materialization";
import { blake3DigestLabel } from "../hash";
import {
  parseSourceMeasurements,
  CURRENT_FORMATION_SOURCE_RESOLVERS,
} from "../source_measurements";
import type { createDb } from "../../db";

type Db = ReturnType<typeof createDb>;

export const SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1 =
  "ato.source-materialization-receipt/v1" as const;

/** Same ceiling as the identity receipt: a receipt names things, it is not a log. */
export const MAX_MATERIALIZATION_RECEIPT_BYTES = 64 * 1024;

/** Historical archive receipt wire. Current full-tree measurements are
 * additive evidence; omitted values remain absent in canonical bytes. */
export type SourceMaterializationReceiptV1 = {
  archive_format_version: string;
  object_key: string;
  schema: typeof SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1;
  size_bytes: number;
  source_archive_digest: string;
  source_tree_digest: string;
  observed_file_count?: number;
  observed_uncompressed_bytes?: number;
};

export type MaterializationFailureCode =
  | "MATERIALIZATION_RECEIPT_INVALID"
  | "MATERIALIZATION_RECEIPT_TOO_LARGE"
  | "MATERIALIZATION_RECEIPT_DIGEST_MISMATCH"
  | "MATERIALIZATION_RECEIPT_TREE_MISMATCH"
  | "SOURCE_ARCHIVE_KEY_INVALID"
  | "SOURCE_ARCHIVE_MISSING"
  | "SOURCE_ARCHIVE_LENGTH_MISMATCH";

export class MaterializationIntakeError extends Error {
  readonly code: MaterializationFailureCode;
  constructor(code: MaterializationFailureCode, message: string) {
    super(message);
    this.name = "MaterializationIntakeError";
    this.code = code;
  }
}

/**
 * Validate the materialization receipt, failing closed on anything unrecognised.
 *
 * Unknown fields are refused for the same reason the identity receipt refuses
 * them: a receipt from a newer producer may describe a storage arrangement this
 * reader cannot reason about, and silently dropping the field it disagreed about
 * is precisely the failure receipts exist to prevent.
 */
export function parseMaterializationReceipt(
  raw: unknown,
): SourceMaterializationReceiptV1 {
  const reject = (why: string): never => {
    throw new MaterializationIntakeError(
      "MATERIALIZATION_RECEIPT_INVALID",
      why,
    );
  };
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return reject("materialization receipt must be a JSON object");
  }
  const allowed = new Set([
    "archive_format_version",
    "object_key",
    "schema",
    "size_bytes",
    "source_archive_digest",
    "source_tree_digest",
    "observed_file_count",
    "observed_uncompressed_bytes",
  ]);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key))
      return reject(`receipt carries unknown field ${key}`);
  }
  const r = raw as Record<string, unknown>;
  const str = (k: string): string => {
    const v = r[k];
    if (typeof v !== "string" || v.length === 0) {
      return reject(`receipt field ${k} must be a non-empty string`);
    }
    return v;
  };

  if (str("schema") !== SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1) {
    return reject(
      "receipt schema is not ato.source-materialization-receipt/v1",
    );
  }
  // A float or a numeric string would both change the canonical bytes, so this
  // is a digest-stability check as much as a shape one.
  const size = r.size_bytes;
  if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0) {
    return reject("receipt size_bytes must be a non-negative safe integer");
  }
  const archiveDigest = str("source_archive_digest");
  if (!DIGEST_LABEL.test(archiveDigest)) {
    return reject("receipt source_archive_digest must be <algo>:<hex>");
  }
  const treeDigest = str("source_tree_digest");
  if (!DIGEST_LABEL.test(treeDigest)) {
    return reject("receipt source_tree_digest must be <algo>:<hex>");
  }

  let measurements;
  try {
    measurements = parseSourceMeasurements(r);
  } catch {
    return reject("receipt expanded source measurements are invalid");
  }
  return {
    archive_format_version: str("archive_format_version"),
    object_key: str("object_key"),
    schema: SOURCE_MATERIALIZATION_RECEIPT_SCHEMA_V1,
    size_bytes: size,
    source_archive_digest: archiveDigest,
    source_tree_digest: treeDigest,
    ...(measurements ?? {}),
  };
}

/**
 * The key an archive digest must be stored under.
 *
 * Re-derived rather than trusted: a builder that reported a key pointing
 * elsewhere would otherwise have the API record a locator for bytes nobody
 * verified. Mirrors `object_key_for_archive` on the Rust side.
 */
export function expectedObjectKey(archiveDigest: string): string {
  const [algorithm, hex] = archiveDigest.split(":");
  if (!algorithm || !hex) {
    throw new MaterializationIntakeError(
      "SOURCE_ARCHIVE_KEY_INVALID",
      "archive digest is not <algorithm>:<hex>",
    );
  }
  return `source-archives/${algorithm}/${hex}`;
}

/** What the object store can tell us about a stored archive. */
export type StoredArchive = {
  size: number;
  /** Set only by a trusted adapter that knows the actual stored encoding.
   * A raw codeload digest or uploader-supplied metadata is not this proof. */
  archiveFormatVersion?: string;
} | null;

export type MaterializationReport = {
  attemptId: string;
  /** The selection version the materialization started under. */
  expectedSelectionVersion: number;
  /** The commit the materialization started from. */
  expectedCommitSha: string;
  /** The identity receipt, exactly as the builder sent it. */
  receipt: unknown;
  reportedReceiptDigest: string;
  /** The materialization receipt, exactly as the builder sent it. */
  materializationReceipt: unknown;
  reportedMaterializationDigest: string;
  /** Mints the revision row id; injected so tests are deterministic. */
  newId: () => string;
  /** Mints the materialization row id. */
  newMaterializationId: () => string;
  /** Reads the object store. Returns null when the key holds nothing. */
  headArchive: (objectKey: string) => Promise<StoredArchive>;
};

export type MaterializationOutcome = {
  revision: SourceRevision;
  revisionCreated: boolean;
  attach: AttachOutcome;
  receipt: SourceMaterializationReceiptV1;
  /** The recorded archive — what an archive-only build fetches. */
  materialization: SourceMaterialization;
  materializationCreated: boolean;
};

/**
 * Verify both receipts and their agreement, without touching the database.
 *
 * Separated so the ordering guarantee — every refusal precedes every write — is
 * a property of the code's shape rather than of remembering to keep the checks
 * above the inserts.
 */
function verifyReceipts(report: MaterializationReport): {
  identity: SourceReceiptV1;
  materialization: SourceMaterializationReceiptV1;
} {
  const materialization = parseMaterializationReceipt(
    report.materializationReceipt,
  );

  const canonical = canonicalJson(materialization);
  const canonicalBytes = new TextEncoder().encode(canonical);
  if (canonicalBytes.length > MAX_MATERIALIZATION_RECEIPT_BYTES) {
    throw new MaterializationIntakeError(
      "MATERIALIZATION_RECEIPT_TOO_LARGE",
      `materialization receipt exceeds ${MAX_MATERIALIZATION_RECEIPT_BYTES} bytes`,
    );
  }

  const digest = blake3DigestLabel(canonicalBytes);
  if (digest !== report.reportedMaterializationDigest) {
    throw new MaterializationIntakeError(
      "MATERIALIZATION_RECEIPT_DIGEST_MISMATCH",
      `builder reported ${report.reportedMaterializationDigest}, recomputed ${digest}`,
    );
  }

  // The identity receipt goes through the same treatment. Calling the shared
  // parser and digest routine rather than repeating their rules is what keeps
  // this check and the one inside find-or-create from ever diverging.
  const identity = parseSourceReceipt(report.receipt);
  if (
    parseSourceMeasurements(materialization) &&
    !(CURRENT_FORMATION_SOURCE_RESOLVERS as readonly string[]).includes(
      identity.resolver_contract_version,
    )
  ) {
    throw new MaterializationIntakeError(
      "MATERIALIZATION_RECEIPT_INVALID",
      "Full-archive measurements require the current source verifier.",
    );
  }
  const identityDigest = computeReceiptDigest(identity).digest;
  if (identityDigest !== report.reportedReceiptDigest) {
    throw new SourceRevisionError(
      "SOURCE_RECEIPT_DIGEST_MISMATCH",
      `builder reported ${report.reportedReceiptDigest}, recomputed ${identityDigest}`,
    );
  }

  // The cross-check. Each receipt verifies on its own; only this catches an
  // identity receipt paired with an archive of a different tree.
  if (identity.source_tree_digest !== materialization.source_tree_digest) {
    throw new MaterializationIntakeError(
      "MATERIALIZATION_RECEIPT_TREE_MISMATCH",
      `the identity receipt names tree ${identity.source_tree_digest}, ` +
        `the archive receipt names ${materialization.source_tree_digest}`,
    );
  }

  return { identity, materialization };
}

/** Key shape, key↔digest agreement, existence, and length. */
async function verifyArchive(
  materialization: SourceMaterializationReceiptV1,
  headArchive: MaterializationReport["headArchive"],
): Promise<void> {
  const expectedKey = expectedObjectKey(materialization.source_archive_digest);
  if (materialization.object_key !== expectedKey) {
    throw new MaterializationIntakeError(
      "SOURCE_ARCHIVE_KEY_INVALID",
      `object key ${materialization.object_key} is not the content-addressed ` +
        `key for ${materialization.source_archive_digest}`,
    );
  }

  const stored = await headArchive(expectedKey);
  if (stored === null) {
    // A receipt naming bytes nobody can fetch is not evidence of storage.
    throw new MaterializationIntakeError(
      "SOURCE_ARCHIVE_MISSING",
      `no object at ${expectedKey}`,
    );
  }
  if (stored.size !== materialization.size_bytes) {
    throw new MaterializationIntakeError(
      "SOURCE_ARCHIVE_LENGTH_MISMATCH",
      `object at ${expectedKey} is ${stored.size} bytes, ` +
        `receipt claims ${materialization.size_bytes}`,
    );
  }
}

/**
 * Accept a builder's materialization report, or refuse it.
 *
 * Throws {@link MaterializationIntakeError} or {@link SourceRevisionError} — in
 * every such case nothing has been written. The attach outcome is RETURNED
 * rather than thrown: a stale attempt is not a bad report, the revision is still
 * true, it is simply no longer current. The caller marks the materialization job
 * successful iff this returns.
 */
export async function acceptMaterializationReport(
  db: Db,
  report: MaterializationReport,
): Promise<MaterializationOutcome> {
  const { materialization: receipt } = verifyReceipts(report);
  await verifyArchive(receipt, report.headArchive);

  // Everything below writes. Nothing above did.
  const { revision, created } = await findOrCreateSourceRevision(db, {
    receipt: report.receipt,
    reportedReceiptDigest: report.reportedReceiptDigest,
    newId: report.newId,
  });

  // The archive is recorded BEFORE the attach. A revision whose bytes are not
  // locatable is of no use to a build, so making it current first would open a
  // window in which the attempt points at source nothing can fetch.
  const { materialization, created: materializationCreated } =
    await findOrCreateSourceMaterialization(db, {
      sourceRevisionId: revision.id,
      receipt,
      newId: report.newMaterializationId,
    });

  const attach = await attachSourceRevision(db, {
    attemptId: report.attemptId,
    expectedSelectionVersion: report.expectedSelectionVersion,
    expectedCommitSha: report.expectedCommitSha,
    sourceRevisionId: revision.id,
  });

  return {
    revision,
    revisionCreated: created,
    attach,
    receipt,
    materialization,
    materializationCreated,
  };
}

export { SourceRevisionError };
