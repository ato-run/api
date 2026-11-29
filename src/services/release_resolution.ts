import { and, desc, eq, inArray, notLike } from "drizzle-orm";

import type { Bindings } from "../bindings";
import type { Database } from "../db";
import { selectInD1Chunks } from "../db/batch";
import { capsules, releaseArtifacts, releases } from "../db/schema";

// Reserved for the v3 capsule-export job (capsule_export_v3, B2a in
// CAPSULE_BUNDLE_IMPORT_API.md), which mints synthetic release versions as
// `${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}<revision_no>.<revision id
// suffix>` (see deriveCapsuleExportVersion below — the revision id suffix
// is required, not optional: capsule_revisions.revisionNo is assigned via a
// read-then-write `MAX(revision_no)+1` with no DB uniqueness constraint of
// its own, so two revisions can race to the same number, and the version
// namespace must not let that race become a version collision). A human or
// CI-published version starting with this prefix would collide with — or be
// indistinguishable from — a synthetic export release under the existing
// UNIQUE(capsule_id, version) constraint, so every route that writes a
// user-controlled release version rejects it up front — see
// assertUserReleaseVersionAllowed, the single place that rule lives so a
// new release-writing route can't forget to call it independently.
export const RESERVED_CAPSULE_EXPORT_VERSION_PREFIX = "0.0.0-capsule.";

// SQLite's default LIKE is ASCII case-insensitive, so the exclusion clauses
// below (`NOT LIKE '0.0.0-capsule.%'`) already treat "0.0.0-CAPSULE.…" as
// reserved on the read side. Checking with a case-SENSITIVE startsWith() on
// the write side would let a user publish exactly that version, which the
// read side would then silently make unreachable from generic resolution —
// not a namespace collision with a real export, but a real, distinct
// availability bug (a published version nobody's "latest" lookup can ever
// find). Both sides use the same case-insensitive definition of "reserved"
// so what write-side rejects and what read-side excludes are the same set.
export function isReservedCapsuleExportVersion(version: string): boolean {
  return version
    .toLowerCase()
    .startsWith(RESERVED_CAPSULE_EXPORT_VERSION_PREFIX);
}

export class UserReleaseVersionReservedError extends Error {
  constructor(version: string) {
    super(
      `version must not start with the reserved prefix "${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}" (got "${version}")`,
    );
    this.name = "UserReleaseVersionReservedError";
  }
}

/**
 * Every route that writes a release version supplied by something other
 * than the capsule_export_v3 job itself (CI publish, manual release
 * creation, dock ingest, the local registry's PUT-by-version endpoint, and
 * any future one) MUST call this before the write. Centralized rather than
 * duplicated per-route specifically because a per-route inline check is
 * exactly the shape of guard that's easy to add to the routes that exist
 * today and forget to add to the next one.
 */
export function assertUserReleaseVersionAllowed(version: string): void {
  if (isReservedCapsuleExportVersion(version)) {
    throw new UserReleaseVersionReservedError(version);
  }
}

/**
 * `<prefix><revision_no>.<revision id>` — see the constant doc above for why
 * the suffix isn't optional. `revisionId` (capsule_revisions.id, a ULID) is
 * used IN FULL, lowercased — not truncated. An 8-character truncation was
 * tried first and rejected: two different revision ids can share the same
 * last 8 characters (ULIDs are only guaranteed unique in full, not in any
 * substring), which would silently reintroduce the exact same-revision_no
 * collision this suffix exists to rule out, just made less likely instead
 * of impossible. Using the full id costs a longer version string in
 * exchange for a real uniqueness guarantee — capsule_revisions.id is
 * already the row's own primary key — rather than a probabilistic one.
 * Deterministic, so a retried export job always derives the same value for
 * the same revision.
 */
export function deriveCapsuleExportVersion(
  revisionNo: number,
  revisionId: string,
): string {
  const suffix = revisionId.toLowerCase();
  return `${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}${revisionNo}.${suffix}`;
}

export type DistributionCandidate = {
  releaseId: string;
  releaseVersion: string;
  artifactUrl: string;
  mirrorMode: "direct" | "mirrored";
  sha256: string | null;
  blake3: string | null;
  ownerStatus: string;
  signatureStatus: string;
  attestationStatus: string;
  provenanceStatus: string;
  sourceCommit: string | null;
  builderIdentity: string | null;
  publisherVerified: boolean;
  platformOs: string;
  platformArch: string;
  fileName: string;
  sizeBytes: number;
};

type ReleaseRow = typeof releases.$inferSelect;
type ReleaseArtifactRow = typeof releaseArtifacts.$inferSelect;

const TRUE_LIKE = new Set(["1", "true", "yes", "on"]);

function isTrueLike(value: string | undefined | null): boolean {
  return TRUE_LIKE.has((value || "").trim().toLowerCase());
}

export function canAllowUnverified(env: Bindings, requested: boolean): boolean {
  if (!requested) return false;
  const appEnv = (env.APP_ENV || "").trim().toLowerCase();
  const override = isTrueLike(env.ALLOW_UNVERIFIED_OVERRIDE);
  return appEnv !== "production" && override;
}

function rankArtifact(
  artifact: ReleaseArtifactRow,
  os: string,
  arch: string,
): number {
  const normalizedOs = os.toLowerCase();
  const normalizedArch = arch.toLowerCase();
  const osScore =
    artifact.platformOs === normalizedOs
      ? 3
      : artifact.platformOs === "any"
        ? 1
        : 0;
  const archScore =
    artifact.platformArch === normalizedArch
      ? 3
      : artifact.platformArch === "any"
        ? 1
        : 0;
  return osScore + archScore;
}

async function resolveArtifactUrl(params: {
  env: Bindings;
  release: ReleaseRow;
  artifact: ReleaseArtifactRow;
}): Promise<string | null> {
  const { env, release, artifact } = params;

  let artifactUrl = artifact.upstreamUrl || "";
  if (artifact.mirrorMode === "mirrored" && artifact.mirrorKey) {
    const object = await env.ARTIFACT_BUCKET.head(artifact.mirrorKey);
    if (!object) return null;
    const preferUpstreamInStaging =
      (env.APP_ENV || "").toLowerCase() === "staging" &&
      Boolean(artifact.upstreamUrl);
    if (preferUpstreamInStaging) {
      artifactUrl = artifact.upstreamUrl || "";
    } else {
      const { createPresignedUrl } = await import("./r2_presign");
      try {
        const presigned = await createPresignedUrl({
          method: "GET",
          key: artifact.mirrorKey,
          expiresIn: 300,
          accountId: env.R2_ACCOUNT_ID,
          bucketName: env.R2_BUCKET_NAME,
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        });
        if (presigned) artifactUrl = presigned;
      } catch {
        // fall back to upstream URL
      }
    }
  }

  if (artifactUrl) return artifactUrl;

  const object = await env.ARTIFACT_BUCKET.head(release.artifactKey);
  if (!object) return null;
  const { createPresignedUrl } = await import("./r2_presign");
  return await createPresignedUrl({
    method: "GET",
    key: release.artifactKey,
    expiresIn: 300,
    accountId: env.R2_ACCOUNT_ID,
    bucketName: env.R2_BUCKET_NAME,
    accessKeyId: env.R2_ACCESS_KEY_ID,
    secretAccessKey: env.R2_SECRET_ACCESS_KEY,
  });
}

function createLegacyFileName(
  release: ReleaseRow,
  slug: string,
  version: string,
): string {
  const fallbackExt = release.artifactKey.toLowerCase().endsWith(".capsule")
    ? "capsule"
    : release.artifactKey.toLowerCase().endsWith(".sync")
      ? "sync"
      : "bin";
  return `${slug}-${version}.${fallbackExt}`;
}

function hasVerifiedArtifact(artifacts: ReleaseArtifactRow[]): boolean {
  return artifacts.some((artifact) => artifact.signatureStatus === "verified");
}

async function fetchArtifactsForReleases(
  db: Database,
  releaseIds: string[],
): Promise<ReleaseArtifactRow[]> {
  if (releaseIds.length === 0) return [];
  try {
    // `releaseIds` is unbounded (every published release of every capsule on
    // the page), so this must be chunked under D1's 100-bound-parameter
    // ceiling. It used to be one statement whose failure was swallowed by the
    // catch below, which silently dropped ALL artifact rows for a big page and
    // therefore mis-resolved `latest_version` — a wrong answer rather than an
    // error. See db/batch.ts and issue #186.
    return await selectInD1Chunks(releaseIds, (chunk) =>
      db
        .select()
        .from(releaseArtifacts)
        .where(inArray(releaseArtifacts.releaseId, chunk)),
    );
  } catch {
    // Some lightweight test schemas do not include release_artifacts.
    return [];
  }
}

function isReleaseDistributable(params: {
  release: ReleaseRow;
  artifacts: ReleaseArtifactRow[];
  allowUnverified: boolean;
}): boolean {
  const { release, artifacts, allowUnverified } = params;
  if (artifacts.length === 0) {
    if (allowUnverified) return true;
    return (release.signatureStatus || "").toLowerCase() === "verified";
  }
  if (allowUnverified) return true;
  return hasVerifiedArtifact(artifacts);
}

export async function resolveLatestVersion(params: {
  db: Database;
  capsuleId: string;
  allowUnverified?: boolean;
}): Promise<string | null> {
  const { db, capsuleId, allowUnverified = false } = params;
  const rows = await db
    .select()
    .from(releases)
    .where(
      and(
        eq(releases.capsuleId, capsuleId),
        eq(releases.status, "published"),
        // A capsule_export_v3 (B2a) synthetic release must never win generic
        // "latest" resolution — only B2b's exact-revision lookup, which
        // requests it by its literal version, may ever see one.
        notLike(releases.version, `${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}%`),
      ),
    )
    .orderBy(desc(releases.createdAt));

  if (rows.length === 0) return null;

  const artifacts = await fetchArtifactsForReleases(
    db,
    rows.map((r) => r.id),
  );
  const byRelease = new Map<string, ReleaseArtifactRow[]>();
  for (const artifact of artifacts) {
    const current = byRelease.get(artifact.releaseId) || [];
    current.push(artifact);
    byRelease.set(artifact.releaseId, current);
  }

  for (const row of rows) {
    const releaseRows = byRelease.get(row.id) || [];
    if (
      isReleaseDistributable({
        release: row,
        artifacts: releaseRows,
        allowUnverified,
      })
    ) {
      return row.version;
    }
    if (
      !allowUnverified &&
      releaseRows.length > 0 &&
      !hasVerifiedArtifact(releaseRows)
    ) {
      console.warn(
        `[ato-store][metric] blocked_unverified_latest_total capsule_id=${capsuleId} release_id=${row.id}`,
      );
    }
  }
  return null;
}

export async function resolveLatestVersionMap(params: {
  db: Database;
  capsuleIds: string[];
  allowUnverified?: boolean;
}): Promise<Map<string, string>> {
  const { db, capsuleIds, allowUnverified = false } = params;
  const result = new Map<string, string>();
  if (capsuleIds.length === 0) return result;

  // `capsuleIds` is one page of a list endpoint, so it can be as large as that
  // endpoint's max limit. Chunked because this statement spends further bound
  // parameters on `status` and the reserved-version exclusion below, so a
  // 100-id page would otherwise be 102 — over D1's ceiling, which is
  // precisely how issue #186 turned `GET /v1/capsules?limit=100` into a 500.
  const rows = await selectInD1Chunks(
    capsuleIds,
    (chunk) =>
      db
        .select()
        .from(releases)
        .where(
          and(
            inArray(releases.capsuleId, chunk),
            eq(releases.status, "published"),
            // See resolveLatestVersion above — same reason.
            notLike(
              releases.version,
              `${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}%`,
            ),
          ),
        )
        .orderBy(desc(releases.createdAt)),
    { reservedParams: 2 },
  );

  if (rows.length === 0) return result;

  // Restore the newest-first ordering the single-statement version produced.
  // Chunks are partitioned BY capsule id, so every release of a given capsule
  // still lands in one chunk and the "first row per capsule wins" loop below
  // would pick the same winner without this — but the local `rows` list is
  // documented as newest-first, and leaving it chunk-ordered would silently
  // break the next reader who relies on that. Stable sort, so equal
  // `created_at` values keep the SQL order (the SQL had no tiebreaker either).
  rows.sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)));

  const artifacts = await fetchArtifactsForReleases(
    db,
    rows.map((r) => r.id),
  );
  const byRelease = new Map<string, ReleaseArtifactRow[]>();
  for (const artifact of artifacts) {
    const current = byRelease.get(artifact.releaseId) || [];
    current.push(artifact);
    byRelease.set(artifact.releaseId, current);
  }

  for (const row of rows) {
    if (result.has(row.capsuleId)) continue;
    const releaseRows = byRelease.get(row.id) || [];
    if (
      isReleaseDistributable({
        release: row,
        artifacts: releaseRows,
        allowUnverified,
      })
    ) {
      result.set(row.capsuleId, row.version);
    } else if (
      !allowUnverified &&
      releaseRows.length > 0 &&
      !hasVerifiedArtifact(releaseRows)
    ) {
      console.warn(
        `[ato-store][metric] blocked_unverified_latest_total capsule_id=${row.capsuleId} release_id=${row.id}`,
      );
    }
  }

  return result;
}

export async function resolveDistributionCandidate(params: {
  db: Database;
  env: Bindings;
  capsuleId: string;
  os: string;
  arch: string;
  version?: string;
  allowUnverified?: boolean;
  /**
   * Default false. An EXPLICIT `version` matching the capsule_export_v3
   * reserved namespace is refused unless the caller sets this — an earlier
   * version of this exclusion only guarded the unversioned/"latest" branch,
   * which left every route that forwards an arbitrary user-supplied
   * `?version=` (the public `/distributions` route, `/download`, `pages.ts`)
   * able to fetch a synthetic bundle just by naming it exactly, once its
   * version string leaked anywhere the caller could read it (e.g. the
   * capsule detail endpoint's `releases` array — see the exclusion added
   * there too). Only the B2b Store Install session may set this true; every
   * other caller must accept the default.
   */
  allowCapsuleExportVersion?: boolean;
}): Promise<DistributionCandidate | null> {
  const {
    db,
    env,
    capsuleId,
    os,
    arch,
    version,
    allowUnverified = false,
    allowCapsuleExportVersion = false,
  } = params;

  if (
    version &&
    isReservedCapsuleExportVersion(version) &&
    !allowCapsuleExportVersion
  ) {
    return null;
  }

  const capsuleRows = await db
    .select()
    .from(capsules)
    .where(eq(capsules.id, capsuleId))
    .limit(1);
  if (capsuleRows.length === 0) return null;
  const capsule = capsuleRows[0];
  if (
    capsule.visibility === "blocked" ||
    capsule.moderationStatus !== "active"
  ) {
    return null;
  }

  const releaseRows = await db
    .select()
    .from(releases)
    .where(
      version
        ? and(
            eq(releases.capsuleId, capsuleId),
            eq(releases.status, "published"),
            eq(releases.version, version),
          )
        : and(
            eq(releases.capsuleId, capsuleId),
            eq(releases.status, "published"),
            // Only an EXPLICIT version request (B2b's exact-revision lookup)
            // may ever resolve a capsule_export_v3 synthetic release. Generic
            // "pick something for this capsule" resolution must not.
            notLike(
              releases.version,
              `${RESERVED_CAPSULE_EXPORT_VERSION_PREFIX}%`,
            ),
          ),
    )
    .orderBy(desc(releases.createdAt));
  if (releaseRows.length === 0) return null;

  const artifacts = await fetchArtifactsForReleases(
    db,
    releaseRows.map((r) => r.id),
  );
  const byRelease = new Map<string, ReleaseArtifactRow[]>();
  for (const artifact of artifacts) {
    const current = byRelease.get(artifact.releaseId) || [];
    current.push(artifact);
    byRelease.set(artifact.releaseId, current);
  }

  const normalizedOs = os.toLowerCase();
  const normalizedArch = arch.toLowerCase();

  for (const release of releaseRows) {
    const artifactsForRelease = byRelease.get(release.id) || [];
    const candidates = artifactsForRelease.filter(
      (artifact) =>
        allowUnverified ||
        (artifact.signatureStatus || "").toLowerCase() === "verified",
    );

    if (
      !allowUnverified &&
      artifactsForRelease.length > 0 &&
      candidates.length === 0
    ) {
      console.warn(
        `[ato-store][metric] blocked_unverified_distribution_total capsule_id=${capsuleId} release_id=${release.id}`,
      );
    }

    const ranked = candidates
      .map((artifact) => ({
        artifact,
        score: rankArtifact(artifact, normalizedOs, normalizedArch),
      }))
      .filter((item) => item.score > 0)
      .sort((a, b) => b.score - a.score);

    let best = ranked[0]?.artifact;
    if (
      !best &&
      normalizedOs === "any" &&
      normalizedArch === "any" &&
      candidates.length > 0
    ) {
      const fallback = candidates
        .map((artifact) => ({
          artifact,
          specificity:
            (artifact.platformOs === "any" ? 0 : 1) +
            (artifact.platformArch === "any" ? 0 : 1),
        }))
        .sort((a, b) => {
          if (b.specificity !== a.specificity)
            return b.specificity - a.specificity;
          return a.artifact.fileName.localeCompare(b.artifact.fileName);
        });
      best = fallback[0]?.artifact;
    }

    if (best) {
      const artifactUrl = await resolveArtifactUrl({
        env,
        release,
        artifact: best,
      });
      if (!artifactUrl) continue;
      return {
        releaseId: release.id,
        releaseVersion: release.version,
        artifactUrl,
        mirrorMode: best.mirrorMode as "direct" | "mirrored",
        sha256: best.sha256,
        blake3: best.blake3,
        ownerStatus: best.ownerStatus,
        signatureStatus: best.signatureStatus,
        attestationStatus: best.attestationStatus,
        provenanceStatus: best.provenanceStatus,
        sourceCommit: best.sourceCommit,
        builderIdentity: best.builderIdentity,
        publisherVerified: capsule.trustBadge !== "none",
        platformOs: best.platformOs,
        platformArch: best.platformArch,
        fileName: best.fileName,
        sizeBytes: best.sizeBytes,
      };
    }

    if (
      artifactsForRelease.length === 0 &&
      (allowUnverified ||
        (release.signatureStatus || "").toLowerCase() === "verified")
    ) {
      const object = await env.ARTIFACT_BUCKET.head(release.artifactKey);
      if (!object) continue;
      const { createPresignedUrl } = await import("./r2_presign");
      const artifactUrl = await createPresignedUrl({
        method: "GET",
        key: release.artifactKey,
        expiresIn: 300,
        accountId: env.R2_ACCOUNT_ID,
        bucketName: env.R2_BUCKET_NAME,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretAccessKey: env.R2_SECRET_ACCESS_KEY,
      });
      return {
        releaseId: release.id,
        releaseVersion: release.version,
        artifactUrl,
        mirrorMode: "mirrored",
        sha256: null,
        blake3: release.contentHash.startsWith("blake3:")
          ? release.contentHash
          : null,
        ownerStatus: capsule.trustBadge !== "none" ? "verified" : "unknown",
        signatureStatus: release.signatureStatus || "unknown",
        attestationStatus: "unknown",
        provenanceStatus: "none",
        sourceCommit: release.sourceCommit,
        builderIdentity: release.builderIdentity || "legacy",
        publisherVerified: capsule.trustBadge !== "none",
        platformOs: "any",
        platformArch: "any",
        fileName: createLegacyFileName(release, capsule.slug, release.version),
        sizeBytes: release.sizeBytes,
      };
    }
  }

  return null;
}
