import { validatePublicCapsuleIcon } from "./public_icon";
/**
 * GitHub source registration and sync service.
 *
 * URL 登録だけで `.capsule` 配布を成立させるための最小実装。
 */

import { and, desc, eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { Bindings } from "../bindings";
import type { Database } from "../db";
import {
  capsules,
  githubSources,
  githubSyncRuns,
  publishEvents,
  publishers,
  releaseArtifacts,
  releases,
} from "../db/schema";
import { blake3DigestLabel } from "./hash";
import {
  isReservedCapsuleExportVersion,
  resolveDistributionCandidate,
  type DistributionCandidate,
} from "./release_resolution";
import {
  observeGitHubApiResponse,
  resolveGitHubApiAuth,
} from "./github_api_auth";

const GITHUB_API_BASE = "https://api.github.com";
const GITHUB_RAW_BASE = "https://raw.githubusercontent.com";
const USER_AGENT = "ato-store-github-sync";
const SYNC_TIMEOUT_MS = 30 * 60 * 1000;
const SYNC_MAX_ATTEMPTS = 3;

type GitHubRepo = {
  id: number;
  private: boolean;
  html_url: string;
  default_branch: string;
  owner: {
    id: number;
    login: string;
    type: string;
  };
};

type GitHubReleaseAsset = {
  id: number;
  name: string;
  size: number;
  digest?: string;
  browser_download_url: string;
};

type GitHubRelease = {
  id: number;
  tag_name: string;
  name?: string;
  body?: string;
  draft: boolean;
  prerelease: boolean;
  target_commitish?: string;
  assets: GitHubReleaseAsset[];
  published_at?: string;
};

type CapsuleTomlMetadata = {
  schemaVersion?: string;
  name?: string;
  description?: string;
  type?: string;
  runtime?: string;
  build?: string;
  run?: string;
  port?: number;
  requiredEnv?: string[];
  defaultTarget?: string;
  targets?: Record<
    string,
    { runtime?: string; entrypoint?: string; public: string[] }
  >;
  storeDescriptionPath?: string;
  storeIcon?: string;
  storeCoverImage?: string;
  linksHomepage?: string;
  linksRepository?: string;
  linksBugTracker?: string;
};

type CapsuleTomlResolveResult = {
  metadata: CapsuleTomlMetadata;
  refKind: "tag" | "branch";
  refName: string;
  fallbackUsed: boolean;
};

type SyncAuditCursor = {
  metadata_ref_kind: "tag" | "branch";
  metadata_ref: string;
  metadata_fallback_used: boolean;
  new_deployment_detected: boolean;
  metadata_mismatch_detected: boolean;
  overwritten_by_github: boolean;
};

export type NormalizedGitHubRepo = {
  owner: string;
  repo: string;
  normalizedUrl: string;
};

export type SyncGithubSourceResult = {
  syncRunId: string;
  sourceId: string;
  syncedReleases: number;
  syncedArtifacts: number;
  visibility: "unlisted" | "limited" | "public" | "blocked";
  verificationLevel: "none" | "verified";
  status: SyncRunStatus;
  targetCommitSha: string | null;
  failureReason: string | null;
  signatureFailureReason: string | null;
  attemptCount: number;
};

export type SyncRunStatus =
  | "queued"
  | "running"
  | "awaiting_signature"
  | "completed"
  | "failed";

export function normalizeGitHubRepoUrl(input: string): NormalizedGitHubRepo {
  const trimmed = input.trim();
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(trimmed)) {
    const [owner, repoRaw] = trimmed.split("/");
    const repo = repoRaw.replace(/\.git$/i, "");
    return {
      owner: owner.toLowerCase(),
      repo: repo.toLowerCase(),
      normalizedUrl: `https://github.com/${owner.toLowerCase()}/${repo.toLowerCase()}`,
    };
  }

  const asUrl = trimmed.includes("://") ? trimmed : `https://${trimmed}`;
  let url: URL;
  try {
    url = new URL(asUrl);
  } catch {
    throw new Error("Invalid GitHub repository URL");
  }

  if (!["github.com", "www.github.com"].includes(url.hostname.toLowerCase())) {
    throw new Error("Only github.com public repositories are supported");
  }

  const parts = url.pathname
    .replace(/^\/+|\/+$/g, "")
    .split("/")
    .filter(Boolean);
  if (parts.length < 2) {
    throw new Error("Repository URL must include owner and repository name");
  }

  const owner = parts[0].toLowerCase();
  const repo = parts[1].replace(/\.git$/i, "").toLowerCase();
  if (!owner || !repo) {
    throw new Error("Repository owner/repo is invalid");
  }

  return {
    owner,
    repo,
    normalizedUrl: `https://github.com/${owner}/${repo}`,
  };
}

async function fetchGitHubRepo(
  owner: string,
  repo: string,
  env: Bindings,
  tokenOverride?: string,
): Promise<GitHubRepo> {
  const auth = await resolveGitHubApiAuth({
    env,
    repoOwner: owner,
    repoName: repo,
    visibilityIntent: tokenOverride ? "repo_access" : "public_only",
    githubInstallationToken: tokenOverride,
    userAgent: USER_AGENT,
  });
  const response = await fetch(`${GITHUB_API_BASE}/repos/${owner}/${repo}`, {
    headers: auth.headers,
  });
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.get",
    repoOwner: owner,
    response,
  });
  if (!response.ok) {
    throw new Error(`GitHub repository lookup failed (${response.status})`);
  }
  return (await response.json()) as GitHubRepo;
}

async function fetchGitHubReleases(
  owner: string,
  repo: string,
  env: Bindings,
  tokenOverride?: string,
): Promise<GitHubRelease[]> {
  const auth = await resolveGitHubApiAuth({
    env,
    repoOwner: owner,
    repoName: repo,
    visibilityIntent: tokenOverride ? "repo_access" : "public_only",
    githubInstallationToken: tokenOverride,
    userAgent: USER_AGENT,
  });
  const response = await fetch(
    `${GITHUB_API_BASE}/repos/${owner}/${repo}/releases?per_page=20`,
    {
      headers: auth.headers,
    },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.releases.list",
    repoOwner: owner,
    response,
  });
  if (!response.ok) {
    throw new Error(`GitHub releases lookup failed (${response.status})`);
  }
  return (await response.json()) as GitHubRelease[];
}

async function fetchCapsuleTomlMetadataAtRef(
  owner: string,
  repo: string,
  ref: string,
): Promise<CapsuleTomlMetadata | null> {
  try {
    const response = await fetch(
      `${GITHUB_RAW_BASE}/${owner}/${repo}/${encodeURIComponent(ref)}/capsule.toml`,
    );
    if (response.status === 404) return null;
    if (!response.ok) return null;
    const content = await response.text();
    return parseCapsuleTomlMetadata(content);
  } catch {
    return null;
  }
}

async function resolveCapsuleTomlMetadata(params: {
  owner: string;
  repo: string;
  defaultBranch: string;
  preferredTag?: string;
}): Promise<CapsuleTomlResolveResult> {
  if (params.preferredTag) {
    const taggedMetadata = await fetchCapsuleTomlMetadataAtRef(
      params.owner,
      params.repo,
      params.preferredTag,
    );
    if (taggedMetadata) {
      return {
        metadata: taggedMetadata,
        refKind: "tag",
        refName: params.preferredTag,
        fallbackUsed: false,
      };
    }
  }

  const branchMetadata = await fetchCapsuleTomlMetadataAtRef(
    params.owner,
    params.repo,
    params.defaultBranch,
  );
  if (!branchMetadata) {
    throw new Error(
      `Missing capsule.toml at repository root. Add /capsule.toml to ${params.owner}/${params.repo} on branch ${params.defaultBranch}.`,
    );
  }

  return {
    metadata: branchMetadata,
    refKind: "branch",
    refName: params.defaultBranch,
    fallbackUsed: Boolean(params.preferredTag),
  };
}

function parseTomlQuotedValue(line: string): string | null {
  const match = line.match(
    /^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']\s*(?:#.*)?$/,
  );
  if (!match) return null;
  return match[2];
}

function parseTomlStringArray(line: string): string[] | null {
  const match = line.match(/^\s*([A-Za-z0-9_.-]+)\s*=\s*\[(.*)\]\s*(?:#.*)?$/);
  if (!match) return null;
  const values: string[] = [];
  const body = match[2];
  const re = /"([^"]+)"|'([^']+)'/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(body)) !== null) {
    values.push((m[1] || m[2] || "").trim());
  }
  return values;
}

function sanitizeDescriptionPath(value?: string): string | undefined {
  if (!value) return undefined;
  const trimmed = value.trim().replace(/^\.?\//, "");
  if (!trimmed) return undefined;
  if (trimmed.includes("..")) return undefined;
  if (!(trimmed.endsWith(".md") || trimmed.endsWith(".mdx"))) return undefined;
  return trimmed;
}

type ParsedCapsuleTomlTarget = {
  runtime?: string;
  entrypoint?: string;
  public: string[];
};

function deriveLegacyTargetsFromV03(params: {
  runtime?: string;
  run?: string;
}): Record<string, ParsedCapsuleTomlTarget> | undefined {
  const runtime = params.runtime?.trim().toLowerCase();
  const run = params.run?.trim();
  if (!runtime || !run) return undefined;

  return {
    app: {
      runtime: runtime === "web/static" ? "web" : "source",
      entrypoint: run,
      public: [],
    },
  };
}

function parseCapsuleTomlMetadata(content: string): CapsuleTomlMetadata {
  let schemaVersion: string | undefined;
  let name: string | undefined;
  let description: string | undefined;
  let type: string | undefined;
  let runtime: string | undefined;
  let build: string | undefined;
  let run: string | undefined;
  let port: number | undefined;
  let requiredEnv: string[] | undefined;
  let defaultTarget: string | undefined;
  const targets: Record<string, ParsedCapsuleTomlTarget> = {};
  let storeDescriptionPath: string | undefined;
  let storeIcon: string | undefined;
  let storeCoverImage: string | undefined;
  let linksHomepage: string | undefined;
  let linksRepository: string | undefined;
  let linksBugTracker: string | undefined;

  let section = "";
  const lines = content.split(/\r?\n/);
  for (const line of lines) {
    const sectionMatch = line.match(/^\s*\[([^\]]+)\]\s*$/);
    if (sectionMatch) {
      section = sectionMatch[1].trim().toLowerCase();
      continue;
    }

    if (section.startsWith("targets.")) {
      const label = section.slice("targets.".length).trim();
      if (label) {
        const current = (targets[label] ??= { public: [] });
        const publicValues = parseTomlStringArray(line);
        const publicKeyMatch = line.match(/^\s*([A-Za-z0-9_.-]+)\s*=/);
        if (
          publicValues &&
          publicKeyMatch?.[1].toLowerCase() === "public" &&
          publicValues.length > 0
        ) {
          current.public = publicValues;
          continue;
        }
      }
    }

    const kvMatch = line.match(
      /^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']\s*(?:#.*)?$/,
    );
    if (!kvMatch) continue;
    const key = kvMatch[1];
    const value = parseTomlQuotedValue(line);
    if (!value) continue;

    if (!section) {
      if (key === "schema_version") schemaVersion = value;
      if (key === "name") name = value;
      if (key === "description") description = value;
      if (key === "type") type = value;
      if (key === "runtime") runtime = value;
      if (key === "build") build = value;
      if (key === "run") run = value;
      if (key === "default_target") defaultTarget = value;
      continue;
    }

    if (section === "metadata" && key === "store_description") {
      storeDescriptionPath = sanitizeDescriptionPath(value);
      continue;
    }

    if (section === "metadata" && key === "store_icon") {
      storeIcon = value;
      continue;
    }

    if (section === "metadata" && key === "store_cover_image") {
      storeCoverImage = value;
      continue;
    }

    if (section === "links" && key === "homepage") {
      linksHomepage = value;
      continue;
    }

    if (section === "links" && key === "repository") {
      linksRepository = value;
      continue;
    }

    if (section === "links" && key === "bug_tracker") {
      linksBugTracker = value;
    }

    if (section.startsWith("targets.")) {
      const label = section.slice("targets.".length).trim();
      if (!label) continue;
      const current = (targets[label] ??= { public: [] });
      if (key === "runtime") {
        current.runtime = value.toLowerCase();
        continue;
      }
      if (key === "entrypoint") {
        current.entrypoint = value;
        continue;
      }
      if (key === "public") {
        const values = parseTomlStringArray(line);
        if (values) current.public = values;
      }
    }

    if (!section) {
      const intMatch = line.match(
        /^\s*([A-Za-z0-9_.-]+)\s*=\s*([0-9]+)\s*(?:#.*)?$/,
      );
      if (intMatch?.[1] === "port") {
        port = Number.parseInt(intMatch[2], 10);
      }

      const arrayKeyMatch = line.match(/^\s*([A-Za-z0-9_.-]+)\s*=/);
      const arrayValues = parseTomlStringArray(line);
      if (arrayValues && arrayKeyMatch?.[1] === "required_env") {
        requiredEnv = arrayValues;
      }
    }
  }

  const inferredTargets: Record<string, ParsedCapsuleTomlTarget> | undefined =
    Object.keys(targets).length > 0
      ? targets
      : deriveLegacyTargetsFromV03({ runtime, run });
  if (!defaultTarget && inferredTargets?.app) {
    defaultTarget = "app";
  }

  return {
    schemaVersion,
    name,
    description,
    type,
    runtime,
    build,
    run,
    port,
    requiredEnv,
    defaultTarget,
    targets: inferredTargets,
    storeDescriptionPath,
    storeIcon,
    storeCoverImage,
    linksHomepage,
    linksRepository,
    linksBugTracker,
  };
}

/** Trust-level ordering for monotonic (never-downgrade) updates. */
const TRUST_RANK: Record<string, number> = {
  none: 0,
  unknown: 1,
  unverified: 2,
  partial: 3,
  verified: 4,
  full: 5,
};

function higherTrust(current: string, incoming: string): string {
  return (TRUST_RANK[current] ?? 0) >= (TRUST_RANK[incoming] ?? 0)
    ? current
    : incoming;
}

const VISIBILITY_RANK: Record<string, number> = {
  blocked: 0,
  unlisted: 1,
  limited: 2,
  public: 3,
};

function higherVisibility(
  current: string,
  incoming: string,
): "unlisted" | "limited" | "public" | "blocked" {
  const result =
    (VISIBILITY_RANK[current] ?? 0) >= (VISIBILITY_RANK[incoming] ?? 0)
      ? current
      : incoming;
  return result as "unlisted" | "limited" | "public" | "blocked";
}

function hasMetadataMismatch(
  current: {
    name: string;
    description: string;
    type: string;
  },
  incoming: CapsuleTomlMetadata,
) {
  if (incoming.name && incoming.name !== current.name) return true;
  if (incoming.description && incoming.description !== current.description) {
    return true;
  }
  if (incoming.type && incoming.type !== current.type) return true;
  return false;
}

async function fetchRepositoryTextFile(params: {
  owner: string;
  repo: string;
  branch: string;
  filePath: string;
}): Promise<string | null> {
  const segments = params.filePath
    .split("/")
    .filter(Boolean)
    .map((segment) => encodeURIComponent(segment));
  if (segments.length === 0) return null;
  const encodedPath = segments.join("/");
  const url = `${GITHUB_RAW_BASE}/${params.owner}/${params.repo}/${encodeURIComponent(params.branch)}/${encodedPath}`;

  const response = await fetch(url);
  if (response.status === 404) return null;
  if (!response.ok) return null;
  return await response.text();
}

async function resolveMarkdownDescription(params: {
  owner: string;
  repo: string;
  branch: string;
  storeDescriptionPath?: string;
}): Promise<{ markdown: string | null; source: string }> {
  const candidates: Array<{ path: string; source: string }> = [];
  const seen = new Set<string>();

  if (params.storeDescriptionPath) {
    const normalized = sanitizeDescriptionPath(params.storeDescriptionPath);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      candidates.push({
        path: normalized,
        source: `metadata.store_description:${normalized}`,
      });
    }
  }

  for (const fallback of ["README.md", "README.mdx"]) {
    if (seen.has(fallback)) continue;
    seen.add(fallback);
    candidates.push({ path: fallback, source: fallback });
  }

  for (const candidate of candidates) {
    const markdown = await fetchRepositoryTextFile({
      owner: params.owner,
      repo: params.repo,
      branch: params.branch,
      filePath: candidate.path,
    });
    if (markdown && markdown.trim().length > 0) {
      return { markdown, source: candidate.source };
    }
  }

  return { markdown: null, source: "description_fallback" };
}

function normalizeVersion(tag: string): string {
  return tag.replace(/^v/i, "") || tag;
}

function sanitizeSlug(value: string): string {
  const normalized = value
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .replace(/--+/g, "-");
  return normalized || "capsule";
}

export function inferPlatformFromFilename(name: string): {
  os: string;
  arch: string;
} {
  const lower = name.toLowerCase();
  const os =
    lower.includes("windows") || lower.includes("win")
      ? "windows"
      : lower.includes("darwin") ||
          lower.includes("macos") ||
          lower.includes("osx")
        ? "macos"
        : lower.includes("linux")
          ? "linux"
          : "any";

  const arch =
    lower.includes("x86_64") || lower.includes("amd64")
      ? "x86_64"
      : lower.includes("aarch64") || lower.includes("arm64")
        ? "aarch64"
        : lower.includes("armv7")
          ? "armv7"
          : "any";

  return { os, arch };
}

export function extractSha256Digest(digest?: string): string | null {
  if (!digest) return null;
  if (!digest.startsWith("sha256:")) return null;
  const value = digest.slice("sha256:".length).trim().toLowerCase();
  return value.length === 64 ? value : null;
}

async function maybeMirrorArtifact(params: {
  env: Bindings;
  sourceId: string;
  version: string;
  fileName: string;
  upstreamUrl: string;
  verified: boolean;
  downloads: number;
  sha256: string | null;
  githubToken?: string;
}): Promise<{
  mirrorMode: "direct" | "mirrored";
  mirrorKey: string | null;
  blake3: string | null;
}> {
  const threshold = Number.parseInt(
    params.env.MIRROR_PROMOTION_DOWNLOADS || "100",
    10,
  );
  const enforceImmediateMirror =
    (params.env.APP_ENV || "").toLowerCase() === "staging";
  const shouldPromote =
    params.verified &&
    Boolean(params.sha256) &&
    (enforceImmediateMirror || params.downloads >= threshold);
  if (!shouldPromote) {
    return { mirrorMode: "direct", mirrorKey: null, blake3: null };
  }

  const headers: Record<string, string> = {};
  if (params.githubToken) {
    headers.Authorization = `Bearer ${params.githubToken}`;
    headers["User-Agent"] = USER_AGENT;
  }

  const response = await fetch(params.upstreamUrl, {
    headers,
  });
  if (!response.ok) {
    return { mirrorMode: "direct", mirrorKey: null, blake3: null };
  }

  const bytes = new Uint8Array(await response.arrayBuffer());
  const mirrorKey = `github/${params.sourceId}/${params.version}/${params.fileName}`;
  await params.env.ARTIFACT_BUCKET.put(mirrorKey, bytes, {
    httpMetadata: { contentType: "application/octet-stream" },
  });

  return {
    mirrorMode: "mirrored",
    mirrorKey,
    blake3: blake3DigestLabel(bytes),
  };
}

function isCapsuleAssetName(name: string): boolean {
  return name.toLowerCase().endsWith(".capsule");
}

function findSignatureAssetForCapsule(
  capsuleAssetName: string,
  allAssets: GitHubReleaseAsset[],
): GitHubReleaseAsset | null {
  const lowerCapsuleName = capsuleAssetName.toLowerCase();
  const exactSidecar = `${lowerCapsuleName}.sig`;
  const baseName = lowerCapsuleName.replace(/\.capsule$/i, "");
  const baseSidecar = `${baseName}.sig`;

  return (
    allAssets.find((asset) => {
      const assetName = asset.name.toLowerCase();
      if (!assetName.endsWith(".sig")) return false;
      return assetName === exactSidecar || assetName === baseSidecar;
    }) || null
  );
}

function resolveAssetSignatureStatus(
  capsuleAssetName: string,
  allAssets: GitHubReleaseAsset[],
  publisherBoundToRepoOwner: boolean,
): "verified" | "unverified" {
  if (!publisherBoundToRepoOwner) {
    return "unverified";
  }
  const sidecar = findSignatureAssetForCapsule(capsuleAssetName, allAssets);
  return sidecar ? "verified" : "unverified";
}

function resolveReleaseSignatureStatus(
  capsuleAssets: GitHubReleaseAsset[],
  allAssets: GitHubReleaseAsset[],
  publisherBoundToRepoOwner: boolean,
): "verified" | "unverified" {
  if (!publisherBoundToRepoOwner) {
    return "unverified";
  }
  const hasVerifiedAsset = capsuleAssets.some(
    (asset) =>
      resolveAssetSignatureStatus(
        asset.name,
        allAssets,
        publisherBoundToRepoOwner,
      ) === "verified",
  );
  return hasVerifiedAsset ? "verified" : "unverified";
}

export async function syncGitHubSource(params: {
  db: Database;
  env: Bindings;
  sourceId: string;
  trigger: "manual" | "webhook" | "cron" | "rebuild";
  githubToken?: string;
  syncRunId?: string;
  targetCommitSha?: string | null;
}): Promise<SyncGithubSourceResult> {
  const { db, env, sourceId, trigger, githubToken } = params;

  const sourceRows = await db
    .select()
    .from(githubSources)
    .where(eq(githubSources.id, sourceId))
    .limit(1);
  if (sourceRows.length === 0) {
    throw new Error("Source not found");
  }
  const source = sourceRows[0];

  const publisherRows = await db
    .select()
    .from(publishers)
    .where(eq(publishers.id, source.publisherId))
    .limit(1);
  if (publisherRows.length === 0) {
    throw new Error("Publisher not found");
  }
  const publisher = publisherRows[0];

  const syncRunId = params.syncRunId ?? ulid();
  let attemptCount = 1;
  if (params.syncRunId) {
    const existingRun = await db
      .select()
      .from(githubSyncRuns)
      .where(eq(githubSyncRuns.id, params.syncRunId))
      .limit(1);
    attemptCount = (existingRun[0]?.attemptCount ?? 0) + 1;
    await db
      .update(githubSyncRuns)
      .set({
        status: "running",
        attemptCount,
        lastAttemptAt: new Date().toISOString(),
      })
      .where(eq(githubSyncRuns.id, params.syncRunId));
  } else {
    await db.insert(githubSyncRuns).values({
      id: syncRunId,
      sourceId: source.id,
      trigger,
      status: "running",
      targetCommitSha: params.targetCommitSha ?? null,
      attemptCount,
      lastAttemptAt: new Date().toISOString(),
    });
  }

  let syncAudit: SyncAuditCursor | null = null;

  try {
    const repo = await fetchGitHubRepo(
      source.repoOwner,
      source.repoName,
      env,
      githubToken,
    );
    if (repo.private) {
      throw new Error("Private repositories are not supported");
    }

    const releasesFromGitHub = await fetchGitHubReleases(
      source.repoOwner,
      source.repoName,
      env,
      githubToken,
    );

    const eligibleReleases = releasesFromGitHub.filter((r) => {
      if (r.draft) return false;
      if (source.channel === "stable" && r.prerelease) return false;
      return true;
    });

    const eligibleReleasesWithCapsules = eligibleReleases
      .filter((release) =>
        release.assets.some((asset) =>
          asset.name.toLowerCase().endsWith(".capsule"),
        ),
      )
      .filter((release) => {
        // A GitHub tag normalizing into the capsule_export_v3 (B2a) reserved
        // namespace (`0.0.0-capsule.*`) must not reach ANY use below —
        // not the releases write loop, and not `preferredTag` a few lines
        // down, which would fetch capsule.toml from that ref. Excluded here,
        // at construction, rather than only guarded at the write site: this
        // is the same "ineligible release" filtering pattern already used
        // for draft/prerelease/no-capsule-asset above, so a reserved-tag
        // release is treated as not-eligible-for-sync, not as an error that
        // aborts syncing every OTHER release of this repo.
        if (isReservedCapsuleExportVersion(normalizeVersion(release.tag_name))) {
          console.warn(
            `[ato-store][metric] github_sync_skipped_reserved_version_total repo=${source.repoOwner}/${source.repoName} tag=${release.tag_name}`,
          );
          return false;
        }
        return true;
      });

    const resolvedToml = await resolveCapsuleTomlMetadata({
      owner: source.repoOwner,
      repo: source.repoName,
      defaultBranch: repo.default_branch,
      preferredTag: eligibleReleasesWithCapsules[0]?.tag_name,
    });

    const metadata = resolvedToml.metadata;
    const markdownDescription = await resolveMarkdownDescription({
      owner: source.repoOwner,
      repo: source.repoName,
      branch: resolvedToml.refName,
      storeDescriptionPath: metadata.storeDescriptionPath,
    });
    const slug = sanitizeSlug(metadata.name || source.repoName);

    const existingCapsuleRows = await db
      .select()
      .from(capsules)
      .where(
        and(
          eq(capsules.slug, slug),
          eq(capsules.publisherId, source.publisherId),
        ),
      )
      .limit(1);

    let capsuleId: string;
    let metadataMismatch = false;
    let newDeploymentDetected = false;
    let overwrittenByGitHub = false;

    if (existingCapsuleRows.length > 0) {
      capsuleId = existingCapsuleRows[0].id;
      if (eligibleReleasesWithCapsules.length > 0)
        await validatePublicCapsuleIcon(db, env, capsuleId);
      const existingVersionsRows = await db
        .select({ version: releases.version })
        .from(releases)
        .where(eq(releases.capsuleId, capsuleId));
      const existingVersionSet = new Set(
        existingVersionsRows.map((row) => row.version),
      );
      newDeploymentDetected = eligibleReleasesWithCapsules.some((release) => {
        const normalized = normalizeVersion(release.tag_name);
        return !existingVersionSet.has(normalized);
      });

      metadataMismatch = hasMetadataMismatch(existingCapsuleRows[0], metadata);
      const shouldOverwrite = newDeploymentDetected && metadataMismatch;

      if (shouldOverwrite) {
        await db
          .update(capsules)
          .set({
            name: metadata.name || existingCapsuleRows[0].name,
            description:
              metadata.description || existingCapsuleRows[0].description || "",
            descriptionMarkdown: markdownDescription.markdown,
            descriptionMarkdownSource: markdownDescription.source,
            descriptionMarkdownUpdatedAt: new Date().toISOString(),
            type: metadata.type || existingCapsuleRows[0].type,
            homepage: metadata.linksHomepage || existingCapsuleRows[0].homepage,
            repository: source.repoUrlNormalized,
            bugTracker:
              metadata.linksBugTracker || existingCapsuleRows[0].bugTracker,
            origin: "github",
            updatedAt: new Date().toISOString(),
          })
          .where(eq(capsules.id, capsuleId));
        overwrittenByGitHub = true;
      }
    } else {
      capsuleId = ulid();
      newDeploymentDetected = eligibleReleasesWithCapsules.length > 0;
      metadataMismatch = true;
      overwrittenByGitHub = true;
      await db.insert(capsules).values({
        id: capsuleId,
        publisherId: source.publisherId,
        slug,
        name: metadata.name || slug,
        description: metadata.description || "",
        descriptionMarkdown: markdownDescription.markdown,
        descriptionMarkdownSource: markdownDescription.source,
        descriptionMarkdownUpdatedAt: new Date().toISOString(),
        category: "tools",
        type:
          metadata.type === "cli" || metadata.type === "library"
            ? metadata.type
            : "app",
        homepage: metadata.linksHomepage || null,
        repository: source.repoUrlNormalized,
        bugTracker: metadata.linksBugTracker || null,
        price: 0,
        currency: "usd",
        downloads: 0,
        vouchesCount: 0,
        origin: "github",
        visibility: "unlisted",
        trustBadge: "none",
      });
    }

    const capsuleRows = await db
      .select()
      .from(capsules)
      .where(eq(capsules.id, capsuleId))
      .limit(1);
    const capsule = capsuleRows[0];

    let syncedReleases = 0;
    let syncedArtifacts = 0;
    const publisherBoundToRepoOwner = repo.owner.id === publisher.githubId;
    let targetCommitSha =
      params.targetCommitSha ?? eligibleReleasesWithCapsules[0]?.target_commitish ?? null;
    let targetCommitSeen = false;
    let targetCommitHasVerified = false;
    let targetCommitHasUnverified = false;

    for (const ghRelease of eligibleReleasesWithCapsules) {
      const version = normalizeVersion(ghRelease.tag_name);
      const capsuleAssets = ghRelease.assets.filter((a) =>
        isCapsuleAssetName(a.name),
      );
      const releaseSignatureStatus = resolveReleaseSignatureStatus(
        capsuleAssets,
        ghRelease.assets,
        publisherBoundToRepoOwner,
      );
      const releaseCommit = ghRelease.target_commitish || null;
      if (!targetCommitSha && releaseCommit) {
        targetCommitSha = releaseCommit;
      }
      if (targetCommitSha && releaseCommit === targetCommitSha) {
        targetCommitSeen = true;
        if (releaseSignatureStatus === "verified") {
          targetCommitHasVerified = true;
        } else {
          targetCommitHasUnverified = true;
        }
      }

      let releaseId: string;
      let releaseArtifactKey: string;
      const existingReleaseRows = await db
        .select()
        .from(releases)
        .where(
          and(eq(releases.capsuleId, capsuleId), eq(releases.version, version)),
        )
        .limit(1);

      if (existingReleaseRows.length > 0) {
        releaseId = existingReleaseRows[0].id;
        releaseArtifactKey = existingReleaseRows[0].artifactKey;
        const existingSignatureStatus =
          existingReleaseRows[0].signatureStatus ?? "unverified";
        await db
          .update(releases)
          .set({
            releaseNotes: ghRelease.body ?? "",
            signatureStatus: higherTrust(
              existingSignatureStatus,
              releaseSignatureStatus,
            ),
          })
          .where(eq(releases.id, releaseId));
      } else {
        releaseId = ulid();
        const firstAsset = capsuleAssets[0];
        releaseArtifactKey = `github/${source.repoOwner}/${source.repoName}/${firstAsset.id}`;
        const sha256 = extractSha256Digest(firstAsset.digest);
        await db.insert(releases).values({
          id: releaseId,
          capsuleId,
          version,
          artifactKey: releaseArtifactKey,
          contentHash: sha256 ? `sha256:${sha256}` : "sha256:unknown",
          sizeBytes: firstAsset.size,
          releaseNotes: ghRelease.body ?? "",
          manifest: JSON.stringify({
            schema_version: metadata.schemaVersion || "0.3",
            runtime: metadata.runtime || null,
            build: metadata.build || null,
            run: metadata.run || null,
            port: metadata.port ?? null,
            required_env: metadata.requiredEnv || [],
            default_target: metadata.defaultTarget || null,
            targets: metadata.targets || {},
            source: "github",
            repo: repo.html_url,
            tag: ghRelease.tag_name,
            release_id: ghRelease.id,
          }),
          capabilities: "[]",
          signature: JSON.stringify({
            source: "github",
            status: releaseSignatureStatus,
          }),
          signatureStatus: releaseSignatureStatus,
          status: "published",
        });
        syncedReleases += 1;
      }

      const publishEventId = ulid();
      await db.insert(publishEvents).values({
        id: publishEventId,
        capsuleId,
        releaseId,
        trigger: "github_sync",
        sourceRepo: source.repoUrlNormalized,
        sourceCommit: ghRelease.target_commitish || null,
        status: "rejected",
        rejectionReason: "rejected:attestation_status_unverified",
        idempotencyKey: `github-sync:${source.id}:${ghRelease.id}:${syncRunId}`,
      });

      for (const asset of capsuleAssets) {
        const incomingSignatureStatus = resolveAssetSignatureStatus(
          asset.name,
          ghRelease.assets,
          publisherBoundToRepoOwner,
        );
        const fallbackReleaseArtifactKey = `github/${source.repoOwner}/${source.repoName}/${asset.id}`;
        const existingArtifactRows = await db
          .select()
          .from(releaseArtifacts)
          .where(
            and(
              eq(releaseArtifacts.releaseId, releaseId),
              eq(releaseArtifacts.fileName, asset.name),
            ),
          )
          .limit(1);
        if (existingArtifactRows.length > 0) {
          const existing = existingArtifactRows[0];
          const incomingOwner = publisherBoundToRepoOwner
            ? "verified"
            : "unverified";
          const resolvedSha256 =
            existing.sha256 ?? extractSha256Digest(asset.digest);
          let mirrored = {
            mirrorMode: (existing.mirrorMode ?? "direct") as
              | "direct"
              | "mirrored",
            mirrorKey: existing.mirrorKey ?? null,
            blake3: existing.blake3 ?? null,
          };
          if (mirrored.mirrorMode !== "mirrored") {
            mirrored = await maybeMirrorArtifact({
              env,
              sourceId: source.id,
              version,
              fileName: asset.name,
              upstreamUrl: asset.browser_download_url,
              verified: publisherBoundToRepoOwner,
              downloads: capsule.downloads,
              sha256: resolvedSha256,
              githubToken,
            });
          }
          releaseArtifactKey =
            mirrored.mirrorMode === "mirrored" && mirrored.mirrorKey
              ? mirrored.mirrorKey
              : releaseArtifactKey || fallbackReleaseArtifactKey;
          await db
            .update(releaseArtifacts)
            .set({
              mirrorMode: mirrored.mirrorMode,
              mirrorKey: mirrored.mirrorKey,
              blake3: mirrored.blake3,
              sha256: resolvedSha256,
              ownerStatus: higherTrust(
                existing.ownerStatus ?? "unverified",
                incomingOwner,
              ),
              signatureStatus: higherTrust(
                existing.signatureStatus ?? "unverified",
                incomingSignatureStatus,
              ),
              attestationStatus: higherTrust(
                existing.attestationStatus ?? "unknown",
                "unknown",
              ),
              provenanceStatus: higherTrust(
                existing.provenanceStatus ?? "none",
                "none",
              ),
              sourceCommit:
                ghRelease.target_commitish || existing.sourceCommit || null,
              publishEventId,
            })
            .where(eq(releaseArtifacts.id, existing.id));
          continue;
        }

        const sha256 = extractSha256Digest(asset.digest);
        const platform = inferPlatformFromFilename(asset.name);
        const mirrored = await maybeMirrorArtifact({
          env,
          sourceId: source.id,
          version,
          fileName: asset.name,
          upstreamUrl: asset.browser_download_url,
          verified: publisherBoundToRepoOwner,
          downloads: capsule.downloads,
          sha256,
          githubToken,
        });

        await db.insert(releaseArtifacts).values({
          id: ulid(),
          releaseId,
          sourceType: "github",
          platformOs: platform.os,
          platformArch: platform.arch,
          fileName: asset.name,
          fileExt: "capsule",
          upstreamAssetId: String(asset.id),
          upstreamUrl: asset.browser_download_url,
          mirrorMode: mirrored.mirrorMode,
          mirrorKey: mirrored.mirrorKey,
          sha256,
          blake3: mirrored.blake3,
          sizeBytes: asset.size,
          ownerStatus: publisherBoundToRepoOwner ? "verified" : "unverified",
          signatureStatus: incomingSignatureStatus,
          attestationStatus: "unknown",
          provenanceStatus: "none",
          sourceCommit: ghRelease.target_commitish || null,
          builderIdentity: null,
          publishEventId,
        });
        releaseArtifactKey =
          mirrored.mirrorMode === "mirrored" && mirrored.mirrorKey
            ? mirrored.mirrorKey
            : releaseArtifactKey || fallbackReleaseArtifactKey;
        syncedArtifacts += 1;
      }

      if (releaseArtifactKey.trim()) {
        await db
          .update(releases)
          .set({ artifactKey: releaseArtifactKey })
          .where(eq(releases.id, releaseId));
      }
    }

    const verificationLevel = publisherBoundToRepoOwner ? "verified" : "none";
    const syncBaseline: "unlisted" = "unlisted";
    const existingSourceVisibility = source.visibility ?? "unlisted";
    const existingCapsuleVisibility = capsule.visibility ?? "unlisted";
    const nextSourceVisibility =
      existingSourceVisibility === "blocked"
        ? "blocked"
        : higherVisibility(existingSourceVisibility, syncBaseline);
    const nextCapsuleVisibility =
      existingCapsuleVisibility === "blocked"
        ? "blocked"
        : higherVisibility(existingCapsuleVisibility, syncBaseline);
    const existingTrustBadge = capsule.trustBadge ?? "none";
    const nextTrustBadge =
      verificationLevel === "verified" ? "verified" : existingTrustBadge;

    await db
      .update(githubSources)
      .set({
        defaultBranch: repo.default_branch,
        verificationLevel: higherTrust(
          source.verificationLevel ?? "none",
          verificationLevel,
        ),
        visibility: nextSourceVisibility,
        status: "active",
        lastSyncedAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      })
      .where(eq(githubSources.id, source.id));

    await db
      .update(capsules)
      .set({
        origin: "github",
        visibility: nextCapsuleVisibility,
        trustBadge: nextTrustBadge,
        repository: source.repoUrlNormalized,
        updatedAt: new Date().toISOString(),
      })
      .where(eq(capsules.id, capsuleId));

    const status: SyncRunStatus = targetCommitSha
      ? targetCommitHasVerified
        ? "completed"
        : targetCommitSeen && targetCommitHasUnverified
          ? "awaiting_signature"
          : "running"
      : "completed";
    const signatureFailureReason =
      status === "awaiting_signature" ? "target_commit_unverified" : null;
    await db
      .update(githubSyncRuns)
      .set({
        status,
        completedAt: status === "completed" ? new Date().toISOString() : null,
        targetCommitSha,
        failureReason: null,
        signatureFailureReason,
        etagCursor: JSON.stringify({
          metadata_ref_kind: resolvedToml.refKind,
          metadata_ref: resolvedToml.refName,
          metadata_fallback_used: resolvedToml.fallbackUsed,
          new_deployment_detected: newDeploymentDetected,
          metadata_mismatch_detected: metadataMismatch,
          overwritten_by_github: overwrittenByGitHub,
        } satisfies SyncAuditCursor),
      })
      .where(eq(githubSyncRuns.id, syncRunId));

    syncAudit = {
      metadata_ref_kind: resolvedToml.refKind,
      metadata_ref: resolvedToml.refName,
      metadata_fallback_used: resolvedToml.fallbackUsed,
      new_deployment_detected: newDeploymentDetected,
      metadata_mismatch_detected: metadataMismatch,
      overwritten_by_github: overwrittenByGitHub,
    };

    return {
      syncRunId,
      sourceId: source.id,
      syncedReleases,
      syncedArtifacts,
      visibility: nextCapsuleVisibility as
        | "unlisted"
        | "limited"
        | "public"
        | "blocked",
      verificationLevel: verificationLevel as "none" | "verified",
      status,
      targetCommitSha,
      failureReason: null,
      signatureFailureReason,
      attemptCount,
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const failureReason = message.includes("GitHub API request failed")
      ? "dispatch_failed"
      : "sync_exception";
    const shouldQueueRetry =
      attemptCount < SYNC_MAX_ATTEMPTS && isRetryableSyncError(error);
    if (shouldQueueRetry) {
      await db
        .update(githubSyncRuns)
        .set({
          status: "queued",
          errorMessage: message,
          failureReason: "dispatch_failed",
          signatureFailureReason: null,
          completedAt: null,
          lastAttemptAt: new Date().toISOString(),
          etagCursor: syncAudit ? JSON.stringify(syncAudit) : null,
        })
        .where(eq(githubSyncRuns.id, syncRunId));
      return {
        syncRunId,
        sourceId: source.id,
        syncedReleases: 0,
        syncedArtifacts: 0,
        visibility: (source.visibility ?? "unlisted") as
          | "unlisted"
          | "limited"
          | "public"
          | "blocked",
        verificationLevel: (source.verificationLevel ?? "none") as
          | "none"
          | "verified",
        status: "queued",
        targetCommitSha: params.targetCommitSha ?? null,
        failureReason: "dispatch_failed",
        signatureFailureReason: null,
        attemptCount,
      };
    }
    await db
      .update(githubSyncRuns)
      .set({
        status: "failed",
        errorMessage: message,
        failureReason,
        completedAt: new Date().toISOString(),
        etagCursor: syncAudit ? JSON.stringify(syncAudit) : null,
      })
      .where(eq(githubSyncRuns.id, syncRunId));
    throw error;
  }
}

export async function resolveDistribution(params: {
  db: Database;
  env: Bindings;
  capsuleId: string;
  os: string;
  arch: string;
  version?: string;
  allowUnverified?: boolean;
}): Promise<DistributionCandidate | null> {
  return resolveDistributionCandidate({
    ...params,
    allowUnverified: params.allowUnverified ?? false,
  });
}

function isRetryableSyncError(error: unknown): boolean {
  const message = error instanceof Error ? error.message : String(error);
  return (
    message.includes("(429)") ||
    message.includes("(500)") ||
    message.includes("(502)") ||
    message.includes("(503)") ||
    message.includes("(504)")
  );
}

export async function syncActiveGitHubSources(params: {
  db: Database;
  env: Bindings;
  maxSources?: number;
  maxRetries?: number;
}): Promise<{
  total: number;
  succeeded: number;
  failed: number;
  skipped: number;
}> {
  const { db, env, maxSources = 50, maxRetries = 2 } = params;
  const RUN_STALE_MS = SYNC_TIMEOUT_MS;
  const MAX_ATTEMPTS = SYNC_MAX_ATTEMPTS;

  const sourceRows = await db
    .select({
      id: githubSources.id,
    })
    .from(githubSources)
    .where(eq(githubSources.status, "active"))
    .orderBy(desc(githubSources.updatedAt))
    .limit(maxSources);

  let succeeded = 0;
  let failed = 0;
  let skipped = 0;

  for (const source of sourceRows) {
    const runRows = await db
      .select({
        id: githubSyncRuns.id,
        status: githubSyncRuns.status,
        startedAt: githubSyncRuns.startedAt,
        lastAttemptAt: githubSyncRuns.lastAttemptAt,
        attemptCount: githubSyncRuns.attemptCount,
        targetCommitSha: githubSyncRuns.targetCommitSha,
      })
      .from(githubSyncRuns)
      .where(eq(githubSyncRuns.sourceId, source.id))
      .orderBy(desc(githubSyncRuns.startedAt))
      .limit(1);

    const latestRun = runRows[0];
    if (
      latestRun &&
      (latestRun.status === "running" ||
        latestRun.status === "awaiting_signature")
    ) {
      const heartbeat = latestRun.lastAttemptAt ?? latestRun.startedAt;
      const startedAtMs = Date.parse(heartbeat);
      const isStale =
        Number.isFinite(startedAtMs) && Date.now() - startedAtMs >= RUN_STALE_MS;
      if (!isStale) {
        skipped += 1;
        continue;
      }
      if ((latestRun.attemptCount ?? 0) >= MAX_ATTEMPTS) {
        await db
          .update(githubSyncRuns)
          .set({
            status: "failed",
            failureReason: "timeout_after_retries",
            completedAt: new Date().toISOString(),
          })
          .where(eq(githubSyncRuns.id, latestRun.id));
        failed += 1;
        continue;
      }
      await db
        .update(githubSyncRuns)
        .set({
          status: "queued",
          completedAt: null,
          failureReason: null,
          lastAttemptAt: new Date().toISOString(),
        })
        .where(eq(githubSyncRuns.id, latestRun.id));
      skipped += 1;
      continue;
    }

    if (latestRun?.status === "queued") {
      try {
        const result = await syncGitHubSource({
          db,
          env,
          sourceId: source.id,
          trigger: "cron",
          syncRunId: latestRun.id,
          targetCommitSha: latestRun.targetCommitSha,
        });
        if (result.status === "completed") {
          succeeded += 1;
        } else {
          skipped += 1;
        }
      } catch {
        failed += 1;
      }
      continue;
    }

    let attempt = 0;
    let completed = false;
    while (attempt <= maxRetries && !completed) {
      try {
        await syncGitHubSource({
          db,
          env,
          sourceId: source.id,
          trigger: "cron",
        });
        succeeded += 1;
        completed = true;
      } catch (error) {
        attempt += 1;
        if (attempt > maxRetries || !isRetryableSyncError(error)) {
          failed += 1;
          completed = true;
        }
      }
    }
  }

  return {
    total: sourceRows.length,
    succeeded,
    failed,
    skipped,
  };
}
