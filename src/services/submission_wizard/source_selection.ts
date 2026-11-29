/**
 * Source SELECTION versioning, and the attach that binds a build's Source
 * Revision to the attempt it belongs to.
 *
 * The selection is what the submitter asked for — a repository and a possibly
 * moving ref. It is mutable, so it is versioned. A build carries the version it
 * started under, and the attach at build completion is conditional on that
 * version still being current.
 *
 * # Why the CAS is narrower than "same version, same commit"
 *
 * Version and commit are not enough. Two builds can start under ONE selection
 * version, on ONE commit, and still resolve different closures — different
 * submodule pins, a moved LFS object, a source dependency that floated. Both
 * would then satisfy `version = ? AND commit = ?`, and the later one would
 * overwrite the earlier one's revision. That is last-writer-wins over
 * contradictory evidence, which is exactly what F1 exists to prevent.
 *
 * So the current revision is part of the condition too, and the write is
 * first-writer-wins by construction: NULL accepts, an equal value is
 * idempotent, and a DIFFERENT value is a conflict rather than an overwrite.
 *
 * # Why not `drafts.ts`
 *
 * `routes/drafts.ts` has the right WIRE shape — `last_known_revision`, a 409
 * echoing full server state — but its enforcement is a JS comparison against a
 * value read in a previous statement, followed by an `UPDATE ... WHERE eq(id)`
 * with no guard in the WHERE. Two racing writers both pass the comparison. The
 * mechanism here is `recordAcceptance`'s instead: one UPDATE whose WHERE
 * carries the observed state, with the outcome decided by `.returning()`.
 */
import { and, eq, isNull, sql } from "drizzle-orm";

import {
  capsuleSubmissionAttempts,
  capsuleSubmissions,
} from "../../db/schema";
import type { createDb } from "../../db";

type Db = ReturnType<typeof createDb>;

/** The four distinguishable outcomes of an attach. */
export type AttachOutcome =
  | { status: "attached"; sourceRevisionId: string }
  /** The same revision was already attached. Safe to repeat. */
  | { status: "idempotent"; sourceRevisionId: string }
  /**
   * A DIFFERENT revision is attached under the same selection. Two builds
   * resolved different source from one selection — resolver non-determinism or
   * the upstream moving underneath a ref — and neither may silently win.
   */
  | {
      status: "revision_conflict";
      code: "SOURCE_REVISION_CONFLICT";
      attachedSourceRevisionId: string;
      attemptedSourceRevisionId: string;
    }
  /** The selection moved while the build ran. This build is stale. */
  | {
      status: "selection_changed";
      code: "SOURCE_SELECTION_CHANGED";
      server: {
        sourceSelectionVersion: number | null;
        resolvedCommitSha: string | null;
        currentSourceRevisionId: string | null;
      };
    };

export type AttachInput = {
  attemptId: string;
  /** The version the build started under. */
  expectedSelectionVersion: number;
  /** The commit the build started from. */
  expectedCommitSha: string;
  /** The revision this build produced. */
  sourceRevisionId: string;
};

/**
 * Attach a Source Revision to an attempt, or refuse.
 *
 * The UPDATE writes only when the slot is empty, and re-asserts the selection
 * the build started under. `RETURNING` decides the outcome: zero rows means the
 * condition did not hold, and a follow-up read distinguishes "the selection
 * moved" from "a different revision is already attached" — two causes with two
 * different remedies, which a single generic 409 would conflate.
 */
export async function attachSourceRevision(
  db: Db,
  input: AttachInput,
): Promise<AttachOutcome> {
  // The write claims an EMPTY slot only. The sketch for this used
  // `IS NULL OR = ?` plus a CASE, which is equivalent in effect but cannot
  // distinguish a fresh attach from a repeat: both match the WHERE, so
  // `RETURNING` reports one row either way. Claiming only NULL makes the
  // outcome unambiguous — one row means THIS call attached it — and the
  // read-back below separates the three ways zero rows can happen.
  const updated = await db
    .update(capsuleSubmissionAttempts)
    .set({
      sourceRevisionId: input.sourceRevisionId,
      updatedAt: sql`(strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))`,
    })
    .where(
      and(
        eq(capsuleSubmissionAttempts.id, input.attemptId),
        eq(
          capsuleSubmissionAttempts.sourceSelectionVersion,
          input.expectedSelectionVersion,
        ),
        eq(capsuleSubmissionAttempts.sourceCommit, input.expectedCommitSha),
        isNull(capsuleSubmissionAttempts.sourceRevisionId),
      ),
    )
    .returning({ id: capsuleSubmissionAttempts.id });

  if (updated.length === 1) {
    return { status: "attached", sourceRevisionId: input.sourceRevisionId };
  }

  // Zero rows. Read the server state back to say WHY — the caller's next step
  // differs completely between "rebuild, your source moved" and "two builds
  // disagree about what this source is".
  const current = (
    await db
      .select({
        sourceSelectionVersion:
          capsuleSubmissionAttempts.sourceSelectionVersion,
        sourceCommit: capsuleSubmissionAttempts.sourceCommit,
        sourceRevisionId: capsuleSubmissionAttempts.sourceRevisionId,
      })
      .from(capsuleSubmissionAttempts)
      .where(eq(capsuleSubmissionAttempts.id, input.attemptId))
      .limit(1)
  )[0];

  const selectionStillMatches =
    current != null &&
    current.sourceSelectionVersion === input.expectedSelectionVersion &&
    current.sourceCommit === input.expectedCommitSha;

  if (selectionStillMatches && current.sourceRevisionId != null) {
    // The selection is unchanged and the slot is taken. Whose revision is it?
    return current.sourceRevisionId === input.sourceRevisionId
      ? { status: "idempotent", sourceRevisionId: current.sourceRevisionId }
      : {
          status: "revision_conflict",
          code: "SOURCE_REVISION_CONFLICT",
          attachedSourceRevisionId: current.sourceRevisionId,
          attemptedSourceRevisionId: input.sourceRevisionId,
        };
  }

  return {
    status: "selection_changed",
    code: "SOURCE_SELECTION_CHANGED",
    server: {
      sourceSelectionVersion: current?.sourceSelectionVersion ?? null,
      resolvedCommitSha: current?.sourceCommit ?? null,
      currentSourceRevisionId: current?.sourceRevisionId ?? null,
    },
  };
}

/**
 * Bump the selection version, atomically, on a real change.
 *
 * Called from ONE place so repository / ref / commit can never be updated by
 * three separate routes that each forget the counter. The CAS carries the
 * version the caller observed, so a concurrent edit is a conflict rather than a
 * lost update.
 */
export async function bumpSourceSelectionVersion(
  db: Db,
  input: { submissionId: string; lastKnownVersion: number },
): Promise<
  | { ok: true; sourceSelectionVersion: number }
  | { ok: false; code: "SOURCE_SELECTION_CHANGED"; server: { sourceSelectionVersion: number | null } }
> {
  const updated = await db
    .update(capsuleSubmissions)
    .set({
      sourceSelectionVersion: sql`${capsuleSubmissions.sourceSelectionVersion} + 1`,
    })
    .where(
      and(
        eq(capsuleSubmissions.id, input.submissionId),
        eq(
          capsuleSubmissions.sourceSelectionVersion,
          input.lastKnownVersion,
        ),
      ),
    )
    .returning({
      sourceSelectionVersion: capsuleSubmissions.sourceSelectionVersion,
    });

  const row = updated[0];
  if (row) return { ok: true, sourceSelectionVersion: row.sourceSelectionVersion };

  const current = (
    await db
      .select({
        sourceSelectionVersion: capsuleSubmissions.sourceSelectionVersion,
      })
      .from(capsuleSubmissions)
      .where(eq(capsuleSubmissions.id, input.submissionId))
      .limit(1)
  )[0];
  return {
    ok: false,
    code: "SOURCE_SELECTION_CHANGED",
    server: { sourceSelectionVersion: current?.sourceSelectionVersion ?? null },
  };
}
