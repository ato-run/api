/**
 * Recording where a Source Revision's frozen bytes are.
 *
 * F1B-3 verified the materialization receipt and then discarded it, which left
 * the build lane with a revision it could identify and no archive it could
 * fetch. This is the missing half: the verified receipt becomes a row, and the
 * row is what an archive-only build reads its four pinned inputs from.
 *
 * # Convergence and contradiction
 *
 * Archiving is deterministic, so two materializations of one revision under one
 * archive format must produce the same bytes. Reporting the same one twice is
 * therefore a retry and converges. Reporting a DIFFERENT one is not a duplicate:
 * it is evidence that archiving is not deterministic after all, or that one of
 * the two reports is wrong. Neither may silently win, so it is refused — the
 * same ruling, for the same reason, as `SOURCE_REVISION_EVIDENCE_CONFLICT`.
 *
 * The insert is attempted before the comparison so two concurrent reports cannot
 * both observe "absent" and both insert. The unique index picks the winner; the
 * loser reads back what actually landed and compares against that.
 */
import { and, eq } from "drizzle-orm";

import { sourceMaterializations } from "../../db/schema";
import type { SourceMaterializationRow } from "../../db/schema";
import type { SourceMaterializationReceiptV1 } from "./materialization_intake";
import { canonicalJson } from "./source_revision";
import { blake3DigestLabel } from "../hash";
import type { createDb } from "../../db";

type Db = ReturnType<typeof createDb>;

export type SourceMaterialization = {
  id: string;
  sourceRevisionId: string;
  archiveFormatVersion: string;
  sourceArchiveDigest: string;
  sourceArchiveObjectKey: string;
  sizeBytes: number;
  sourceTreeDigest: string;
};

export class SourceMaterializationEvidenceConflict extends Error {
  readonly code = "SOURCE_MATERIALIZATION_EVIDENCE_CONFLICT" as const;
  readonly stored: string;
  readonly reported: string;
  constructor(stored: string, reported: string) {
    super(
      "a different archive is already recorded for this revision and archive " +
        "format; archiving is deterministic, so this is contradictory evidence " +
        "rather than a duplicate",
    );
    this.name = "SourceMaterializationEvidenceConflict";
    this.stored = stored;
    this.reported = reported;
  }
}

export function toSourceMaterialization(
  row: SourceMaterializationRow,
): SourceMaterialization {
  return {
    id: row.id,
    sourceRevisionId: row.sourceRevisionId,
    archiveFormatVersion: row.archiveFormatVersion,
    sourceArchiveDigest: row.sourceArchiveDigest,
    sourceArchiveObjectKey: row.sourceArchiveObjectKey,
    sizeBytes: row.sizeBytes,
    sourceTreeDigest: row.sourceTreeDigest,
  };
}

/**
 * Record a verified materialization, or converge on the one already recorded.
 *
 * The receipt must already have been verified — digest recomputed, archive
 * confirmed present at its content-addressed key, tree cross-checked against the
 * identity receipt. This function records; it does not vouch.
 */
export async function findOrCreateSourceMaterialization(
  db: Db,
  input: {
    sourceRevisionId: string;
    receipt: SourceMaterializationReceiptV1;
    newId: () => string;
  },
): Promise<{ materialization: SourceMaterialization; created: boolean }> {
  const canonical = canonicalJson(input.receipt);
  const digest = blake3DigestLabel(new TextEncoder().encode(canonical));

  const values = {
    id: input.newId(),
    sourceRevisionId: input.sourceRevisionId,
    archiveFormatVersion: input.receipt.archive_format_version,
    sourceArchiveDigest: input.receipt.source_archive_digest,
    sourceArchiveObjectKey: input.receipt.object_key,
    sizeBytes: input.receipt.size_bytes,
    sourceTreeDigest: input.receipt.source_tree_digest,
    materializationReceiptDigest: digest,
    materializationReceiptJson: canonical,
  };

  // `DO NOTHING` on the identity index only. A CHECK violation still throws,
  // which is the point: the object-key CHECK is a writer-independent guarantee
  // and must not be swallowed by a conflict clause.
  const inserted = await db
    .insert(sourceMaterializations)
    .values(values)
    .onConflictDoNothing({
      target: [
        sourceMaterializations.sourceRevisionId,
        sourceMaterializations.archiveFormatVersion,
      ],
    })
    .returning();

  const row = inserted[0];
  if (row) {
    return { materialization: toSourceMaterialization(row), created: true };
  }

  // Lost the race, or it was already there. Compare against what actually
  // landed rather than against what we expected to land.
  const existing = (
    await db
      .select()
      .from(sourceMaterializations)
      .where(
        and(
          eq(sourceMaterializations.sourceRevisionId, input.sourceRevisionId),
          eq(
            sourceMaterializations.archiveFormatVersion,
            input.receipt.archive_format_version,
          ),
        ),
      )
      .limit(1)
  )[0];

  if (!existing) {
    // The insert did not land and nothing is there. Reporting a converged row
    // would be a lie about durable state.
    throw new Error(
      "source materialization insert did not land and no row is present",
    );
  }

  if (existing.materializationReceiptDigest !== digest) {
    throw new SourceMaterializationEvidenceConflict(
      existing.materializationReceiptDigest,
      digest,
    );
  }

  return { materialization: toSourceMaterialization(existing), created: false };
}

/**
 * The archive an archive-only build should fetch for this revision.
 *
 * Takes the format explicitly rather than defaulting to "newest": a build must
 * fetch the encoding it was enqueued against, and picking the latest here would
 * reintroduce the substitution the pinned lane exists to prevent.
 */
export async function findSourceMaterialization(
  db: Db,
  input: { sourceRevisionId: string; archiveFormatVersion: string },
): Promise<SourceMaterialization | null> {
  const row = (
    await db
      .select()
      .from(sourceMaterializations)
      .where(
        and(
          eq(sourceMaterializations.sourceRevisionId, input.sourceRevisionId),
          eq(
            sourceMaterializations.archiveFormatVersion,
            input.archiveFormatVersion,
          ),
        ),
      )
      .limit(1)
  )[0];
  return row ? toSourceMaterialization(row) : null;
}
