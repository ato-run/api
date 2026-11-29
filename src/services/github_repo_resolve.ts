/**
 * GitHub repository resolution — shared service.
 *
 * PURE LIFT (no behavior change) of the GitHub resolvers that were
 * module-private inside `src/routes/github_public.ts`
 * (`fetchGitHubRepo`, `fetchDefaultBranchHead`, `fetchRepoBranches`,
 * `probeCapsuleToml`, `resolveRepoRouteModel` + their auth/URL helpers).
 * `github_public.ts` imports them back, so its routes and tests are
 * unchanged; the Submission Wizard (`src/routes/submission_wizard.ts`,
 * Step 1 `POST /v1/store/wizard/source/resolve`) now resolves GitHub
 * SERVER-SIDE through the very same code instead of the PWA calling
 * `/v1/github/...` — one resolver, one rate-limit/auth story.
 *
 * NEW here (nothing existing covered it — checked `github_capsule_hint.ts`,
 * which has zero Docker/Compose awareness, and its private
 * `fetchRepoFileText`, which truncates at 6000 chars and so cannot digest a
 * file):
 *  - {@link fetchRepoFileAtCommit} — untruncated file bytes at a PINNED commit,
 *    size-capped by the caller (over cap ⇒ an explicit result, never a
 *    truncated digest).
 *  - {@link detectExecutionDefinition} — what execution definition the repo
 *    already declares (capsule.toml / Compose / Dockerfile), composed from
 *    {@link probeCapsuleToml} + `fetchRootContents` (already exported by
 *    `github_capsule_hint.ts`). It only OBSERVES the repo — the wizard never
 *    edits or generates an execution definition.
 */

import type { Bindings } from "../bindings";
import {
  observeGitHubApiResponse,
  resolveGitHubApiAuth,
  type ResolvedGitHubApiAuth,
} from "./github_api_auth";
import {
  fetchRootContents,
  type GitHubCapsuleTomlProbeModel,
  type GitHubPublicRepoModel,
} from "./github_capsule_hint";
import { blake3DigestLabel } from "./hash";
import { readBoundedBody } from "./instance_limits";

/** Existing public resolvers may be used by source creation without following
 * redirects or accepting an unbounded control-plane metadata response. */
type RepositoryLookupOptions = { boundedPublicSource?: boolean };
async function repositoryPayload(
  response: Response,
  options?: RepositoryLookupOptions,
): Promise<unknown> {
  if (!options?.boundedPublicSource) return response.json();
  const bytes = await readBoundedBody(
    response.body,
    128 * 1024,
    "github_metadata_too_large",
    response.headers.get("content-length"),
  );
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes),
  );
}

/** Read a commit SHA from the `application/vnd.github.sha` response. A JSON
 * commit object (older callers, test doubles) is accepted for its `sha`. */
async function commitShaPayload(response: Response): Promise<string | undefined> {
  const bytes = await readBoundedBody(
    response.body,
    64 * 1024,
    "github_metadata_too_large",
    response.headers.get("content-length"),
  );
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false })
    .decode(bytes)
    .trim();
  if (!text.startsWith("{")) return text || undefined;
  return (JSON.parse(text) as GitHubCommitApiResponse).sha?.trim() || undefined;
}

export const GITHUB_API_BASE_URL = "https://api.github.com";
export const ATO_USER_AGENT = "ato-store";

export type GitHubRepoApiResponse = {
  full_name?: string;
  description?: string | null;
  html_url?: string;
  homepage?: string | null;
  default_branch?: string;
  language?: string | null;
  topics?: string[];
  stargazers_count?: number;
  forks_count?: number;
  open_issues_count?: number;
  visibility?: string;
  private?: boolean;
  archived?: boolean;
  disabled?: boolean;
  pushed_at?: string | null;
  updated_at?: string | null;
  license?: {
    spdx_id?: string | null;
  } | null;
};

export type GitHubContentsApiResponse = {
  html_url?: string | null;
  download_url?: string | null;
  sha?: string | null;
  size?: number | null;
};

export type GitHubCommitApiResponse = {
  sha?: string | null;
  html_url?: string | null;
};

export type GitHubPublicRouteError = {
  error: string;
  message: string;
  status: 400 | 401 | 403 | 404 | 502 | 503;
};

export type GitHubRepoRouteModel = {
  repo: GitHubPublicRepoModel;
  capsuleToml: GitHubCapsuleTomlProbeModel;
  repoRef: string;
  proposedRunCommand: string;
  proposedInstallCommand: string;
  resolvedRef: {
    ref: string;
    sha: string;
    htmlUrl: string | null;
  };
};

export async function resolveRouteGitHubAuth(
  env: Bindings,
  owner: string,
  repo: string,
  tokenOverride?: string,
): Promise<ResolvedGitHubApiAuth> {
  return resolveGitHubApiAuth({
    env,
    repoOwner: owner,
    repoName: repo,
    visibilityIntent: tokenOverride ? "repo_access" : "public_only",
    githubInstallationToken: tokenOverride,
    userAgent: ATO_USER_AGENT,
  });
}

export function buildRepoRef(owner: string, repo: string) {
  return `${owner}/${repo}`;
}

export function buildPlannedRunCommand(owner: string, repo: string) {
  return `ato run github.com/${buildRepoRef(owner, repo)}`;
}

export function buildPlannedInstallCommand(owner: string, repo: string) {
  return `ato install --from-gh-repo github.com/${buildRepoRef(owner, repo)}`;
}

export async function fetchGitHubRepo(
  owner: string,
  repo: string,
  env: Bindings,
  tokenOverride?: string,
  options?: RepositoryLookupOptions,
) {
  const auth = await resolveRouteGitHubAuth(env, owner, repo, tokenOverride);
  const response = await fetch(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
    {
      headers: auth.headers,
      ...(options?.boundedPublicSource
        ? { redirect: "manual" as const, signal: AbortSignal.timeout(10_000) }
        : {}),
    },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.get",
    repoOwner: owner,
    response,
  });

  if (response.status === 404) {
    return {
      ok: false as const,
      response: {
        error: "repo_not_found",
        message: "The requested GitHub repository could not be found.",
        status: 404,
      },
    };
  }

  if (!response.ok) {
    const rateLimitRemaining = response.headers.get("x-ratelimit-remaining");
    if (response.status === 403 && rateLimitRemaining === "0") {
      return {
        ok: false as const,
        response: {
          error: "github_rate_limited",
          message: "GitHub API rate limit reached. Please try again shortly.",
          status: 503,
        },
      };
    }

    return {
      ok: false as const,
      response: {
        error: "github_repo_failed",
        message: `GitHub API request failed (${response.status}).`,
        status: 502,
      },
    };
  }

  return {
    ok: true as const,
    payload: (await repositoryPayload(
      response,
      options,
    )) as GitHubRepoApiResponse,
  };
}

export async function fetchDefaultBranchHead(
  owner: string,
  repo: string,
  defaultBranch: string,
  env: Bindings,
  tokenOverride?: string,
  options?: RepositoryLookupOptions,
) {
  const auth = await resolveRouteGitHubAuth(env, owner, repo, tokenOverride);
  // Ask only for the SHA. The default commit media type embeds every file
  // patch, so a commit with large diffs exceeds the bounded metadata read.
  const headers = new Headers(auth.headers);
  headers.set("Accept", "application/vnd.github.sha");
  const response = await fetch(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(defaultBranch)}`,
    {
      headers,
      ...(options?.boundedPublicSource
        ? { redirect: "manual" as const, signal: AbortSignal.timeout(10_000) }
        : {}),
    },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.commits.get",
    repoOwner: owner,
    response,
  });

  if (!response.ok) {
    const rateLimitRemaining = response.headers.get("x-ratelimit-remaining");
    if (response.status === 403 && rateLimitRemaining === "0") {
      return {
        ok: false as const,
        response: {
          error: "github_rate_limited",
          message: "GitHub API rate limit reached. Please try again shortly.",
          status: 503,
        },
      };
    }

    return {
      ok: false as const,
      response: {
        error: "github_commit_failed",
        message: `GitHub default branch commit lookup failed (${response.status}).`,
        status: 502,
      },
    };
  }

  const sha = await commitShaPayload(response);
  if (!sha) {
    return {
      ok: false as const,
      response: {
        error: "github_commit_failed",
        message: "GitHub default branch commit lookup returned no SHA.",
        status: 502,
      },
    };
  }

  return {
    ok: true as const,
    payload: {
      sha,
      htmlUrl: `https://github.com/${owner}/${repo}/commit/${sha}`,
    },
  };
}

/** List branch names for a repo (first 100). Used by the apply branch picker. */
export async function fetchRepoBranches(
  owner: string,
  repo: string,
  env: Bindings,
  tokenOverride?: string,
): Promise<
  | { ok: true; names: string[] }
  | { ok: false; response: GitHubPublicRouteError }
> {
  const auth = await resolveRouteGitHubAuth(env, owner, repo, tokenOverride);
  const response = await fetch(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/branches?per_page=100`,
    { headers: auth.headers },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.branches.list",
    repoOwner: owner,
    response,
  });

  if (!response.ok) {
    const rateLimitRemaining = response.headers.get("x-ratelimit-remaining");
    if (response.status === 403 && rateLimitRemaining === "0") {
      return {
        ok: false as const,
        response: {
          error: "github_rate_limited",
          message: "GitHub API rate limit reached. Please try again shortly.",
          status: 503,
        },
      };
    }
    return {
      ok: false as const,
      response: {
        error: "github_branches_failed",
        message: `GitHub branch listing failed (${response.status}).`,
        status: 502,
      },
    };
  }

  const payload = (await response.json()) as Array<{ name?: string }>;
  const names = Array.isArray(payload)
    ? payload.map((b) => b.name?.trim()).filter((n): n is string => Boolean(n))
    : [];
  return { ok: true as const, names };
}

export async function probeCapsuleToml(
  owner: string,
  repo: string,
  defaultBranch: string,
  env: Bindings,
  tokenOverride?: string,
) {
  const auth = await resolveRouteGitHubAuth(env, owner, repo, tokenOverride);
  const response = await fetch(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/capsule.toml?ref=${encodeURIComponent(defaultBranch)}`,
    {
      headers: auth.headers,
    },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.contents.get",
    repoOwner: owner,
    response,
  });

  if (response.status === 404) {
    return {
      ok: true as const,
      payload: {
        exists: false,
        htmlUrl: null,
        downloadUrl: null,
        sha: null,
        size: null,
      },
    };
  }

  if (!response.ok) {
    const rateLimitRemaining = response.headers.get("x-ratelimit-remaining");
    if (response.status === 403 && rateLimitRemaining === "0") {
      return {
        ok: false as const,
        response: {
          error: "github_rate_limited",
          message: "GitHub API rate limit reached. Please try again shortly.",
          status: 503,
        },
      };
    }

    return {
      ok: false as const,
      response: {
        error: "github_capsule_probe_failed",
        message: `GitHub capsule.toml probe failed (${response.status}).`,
        status: 502,
      },
    };
  }

  const payload = (await response.json()) as GitHubContentsApiResponse;
  return {
    ok: true as const,
    payload: {
      exists: true,
      htmlUrl: payload.html_url?.trim() || null,
      downloadUrl: payload.download_url?.trim() || null,
      sha: payload.sha?.trim() || null,
      size: Number.isFinite(payload.size) ? Number(payload.size) : null,
    },
  };
}

export async function resolveRepoRouteModel(
  owner: string,
  repo: string,
  env: Bindings,
  tokenOverride?: string,
): Promise<
  | { ok: true; data: GitHubRepoRouteModel }
  | { ok: false; response: GitHubPublicRouteError }
> {
  const repoResult = await fetchGitHubRepo(owner, repo, env, tokenOverride);
  if (!repoResult.ok) {
    return {
      ok: false,
      response: repoResult.response as GitHubPublicRouteError,
    };
  }

  const repoPayload = repoResult.payload;
  const defaultBranch = repoPayload.default_branch?.trim() || "main";
  const capsuleTomlResult = await probeCapsuleToml(
    owner,
    repo,
    defaultBranch,
    env,
    tokenOverride,
  );
  if (!capsuleTomlResult.ok) {
    return {
      ok: false,
      response: capsuleTomlResult.response as GitHubPublicRouteError,
    };
  }

  return {
    ok: true,
    data: {
      repo: {
        owner,
        repo,
        fullName: repoPayload.full_name?.trim() || `${owner}/${repo}`,
        description: repoPayload.description?.trim() || null,
        htmlUrl:
          repoPayload.html_url?.trim() || `https://github.com/${owner}/${repo}`,
        homepage: repoPayload.homepage?.trim() || null,
        defaultBranch,
        language: repoPayload.language?.trim() || null,
        topics: Array.isArray(repoPayload.topics)
          ? repoPayload.topics.filter(
              (topic): topic is string => typeof topic === "string",
            )
          : [],
        stargazersCount: Number.isFinite(repoPayload.stargazers_count)
          ? Number(repoPayload.stargazers_count)
          : 0,
        forksCount: Number.isFinite(repoPayload.forks_count)
          ? Number(repoPayload.forks_count)
          : 0,
        openIssuesCount: Number.isFinite(repoPayload.open_issues_count)
          ? Number(repoPayload.open_issues_count)
          : 0,
        visibility:
          repoPayload.visibility?.trim() ||
          (repoPayload.private ? "private" : "public"),
        archived: Boolean(repoPayload.archived),
        disabled: Boolean(repoPayload.disabled),
        pushedAt: repoPayload.pushed_at?.trim() || null,
        updatedAt: repoPayload.updated_at?.trim() || null,
        defaultBranchSha: null,
        licenseSpdxId:
          repoPayload.license?.spdx_id &&
          repoPayload.license.spdx_id !== "NOASSERTION"
            ? repoPayload.license.spdx_id
            : null,
      },
      capsuleToml: capsuleTomlResult.payload,
      repoRef: buildRepoRef(owner, repo),
      proposedRunCommand: buildPlannedRunCommand(owner, repo),
      proposedInstallCommand: buildPlannedInstallCommand(owner, repo),
      resolvedRef: {
        ref: defaultBranch,
        sha: defaultBranch,
        htmlUrl: null,
      },
    },
  };
}

// ── NEW (Submission Wizard Step 1 / Step 3) ─────────────────────────────────

/** Byte caps mirroring the schemas that will consume these bytes downstream:
 *  `sourceSchema.capsule_toml_content` (max 65536) and
 *  `composeImportParamsSchema.compose_yaml` (max 128 KiB). A file over its cap
 *  is reported as OVER CAP — never digested from truncated bytes. */
export const CAPSULE_TOML_MAX_BYTES = 64 * 1024;
export const COMPOSE_MAX_BYTES = 128 * 1024;

export type RepoFileAtCommit =
  | { ok: true; kind: "file"; text: string; bytes: number; digest: string }
  | { ok: true; kind: "absent" }
  | { ok: true; kind: "too_large"; bytes: number }
  | { ok: false; response: GitHubPublicRouteError };

/**
 * Fetch ONE repository file's full bytes at a PINNED commit.
 *
 * Deliberately not `github_capsule_hint.ts`'s private `fetchRepoFileText`: that
 * one truncates at 6000 chars, so any digest computed over its output would
 * name bytes that are not the file. Here an over-cap file returns
 * `kind: "too_large"` and the caller turns that into an explicit blocker.
 */
export async function fetchRepoFileAtCommit(
  owner: string,
  repo: string,
  commitSha: string,
  path: string,
  env: Bindings,
  maxBytes: number,
): Promise<RepoFileAtCommit> {
  const auth = await resolveRouteGitHubAuth(env, owner, repo);
  // The `raw` media type returns the file bytes directly (no base64 envelope,
  // no 1 MiB JSON-API content ceiling). The resolved auth headers already carry
  // `Accept: application/vnd.github+json`, and a plain object spread would leave
  // BOTH entries in place (the Headers constructor appends same-name values),
  // so drop any existing Accept before setting the raw one — a combined Accept
  // could get us the JSON envelope back and silently digest the wrong bytes.
  const headers: Record<string, string> = {};
  for (const [key, value] of Object.entries(auth.headers)) {
    if (key.toLowerCase() === "accept") continue;
    headers[key] = value;
  }
  headers.Accept = "application/vnd.github.raw";
  const response = await fetch(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${path
      .split("/")
      .map((segment) => encodeURIComponent(segment))
      .join("/")}?ref=${encodeURIComponent(commitSha)}`,
    { headers },
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.contents.raw",
    repoOwner: owner,
    response,
  });

  if (response.status === 404) return { ok: true, kind: "absent" };
  if (!response.ok) {
    const rateLimitRemaining = response.headers.get("x-ratelimit-remaining");
    if (response.status === 403 && rateLimitRemaining === "0") {
      return {
        ok: false,
        response: {
          error: "github_rate_limited",
          message: "GitHub API rate limit reached. Please try again shortly.",
          status: 503,
        },
      };
    }
    return {
      ok: false,
      response: {
        error: "github_file_failed",
        message: `GitHub file read failed (${response.status}).`,
        status: 502,
      },
    };
  }

  const raw = new Uint8Array(await response.arrayBuffer());
  if (raw.byteLength > maxBytes) {
    return { ok: true, kind: "too_large", bytes: raw.byteLength };
  }
  return {
    ok: true,
    kind: "file",
    text: new TextDecoder().decode(raw),
    bytes: raw.byteLength,
    digest: blake3DigestLabel(raw),
  };
}

/**
 * The execution definition a repository ALREADY declares. `config_type` is the
 * wizard's Step-1 verdict and selects the Step-3 builder lane (§2.1 of the
 * Step 1–3 runtime contract):
 *   capsule_toml | capsule_toml_and_compose ⇒ `recipe`
 *   compose                                 ⇒ `compose_import`
 *   dockerfile | none                       ⇒ not buildable in this slice
 */
export type ExecutionConfigType =
  | "capsule_toml"
  | "compose"
  | "capsule_toml_and_compose"
  | "dockerfile"
  | "none";

export type ExecutionDefinitionFile = {
  present: boolean;
  path: string | null;
  digest: string | null;
  size: number | null;
  /** Full bytes — SERVER-SIDE ONLY (never projected onto the wire). */
  content?: string;
};

export type ExecutionDefinition = {
  config_type: ExecutionConfigType;
  capsule_toml: ExecutionDefinitionFile;
  compose: ExecutionDefinitionFile;
  dockerfile: { present: boolean; path: string | null };
  /** `execution_definition_too_large` when a declared file exceeds its cap. */
  oversized: boolean;
};

const ABSENT_FILE: ExecutionDefinitionFile = {
  present: false,
  path: null,
  digest: null,
  size: null,
};

/** Compose filenames, in the order the first match wins. */
export const COMPOSE_FILENAMES = [
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml",
] as const;

export async function detectExecutionDefinition(
  owner: string,
  repo: string,
  commitSha: string,
  env: Bindings,
): Promise<
  | { ok: true; definition: ExecutionDefinition }
  | { ok: false; response: GitHubPublicRouteError }
> {
  // capsule.toml presence via the SAME probe the repo routes use (it takes an
  // arbitrary ref despite its parameter name — `/ref` already relies on that).
  const probe = await probeCapsuleToml(owner, repo, commitSha, env);
  if (!probe.ok) {
    return { ok: false, response: probe.response as GitHubPublicRouteError };
  }

  let rootEntries: Awaited<ReturnType<typeof fetchRootContents>>;
  try {
    const auth = await resolveRouteGitHubAuth(env, owner, repo);
    rootEntries = await fetchRootContents(owner, repo, commitSha, auth);
  } catch {
    return {
      ok: false,
      response: {
        error: "github_contents_failed",
        message: "GitHub repository listing failed.",
        status: 502,
      },
    };
  }

  const files = new Map(
    rootEntries
      .filter((entry) => entry.type === "file")
      .map((entry) => [entry.name, entry] as const),
  );
  const composeName = COMPOSE_FILENAMES.find((name) => files.has(name)) ?? null;
  const dockerfilePresent = files.has("Dockerfile");

  let oversized = false;
  let capsuleToml: ExecutionDefinitionFile = ABSENT_FILE;
  if (probe.payload.exists) {
    const file = await fetchRepoFileAtCommit(
      owner,
      repo,
      commitSha,
      "capsule.toml",
      env,
      CAPSULE_TOML_MAX_BYTES,
    );
    if (!file.ok) return { ok: false, response: file.response };
    if (file.kind === "too_large") {
      oversized = true;
      capsuleToml = { present: true, path: "capsule.toml", digest: null, size: file.bytes };
    } else if (file.kind === "file") {
      capsuleToml = {
        present: true,
        path: "capsule.toml",
        digest: file.digest,
        size: file.bytes,
        content: file.text,
      };
    }
  }

  let compose: ExecutionDefinitionFile = ABSENT_FILE;
  if (composeName) {
    const file = await fetchRepoFileAtCommit(
      owner,
      repo,
      commitSha,
      composeName,
      env,
      COMPOSE_MAX_BYTES,
    );
    if (!file.ok) return { ok: false, response: file.response };
    if (file.kind === "too_large") {
      oversized = true;
      compose = { present: true, path: composeName, digest: null, size: file.bytes };
    } else if (file.kind === "file") {
      compose = {
        present: true,
        path: composeName,
        digest: file.digest,
        size: file.bytes,
        content: file.text,
      };
    }
  }

  const config_type: ExecutionConfigType = capsuleToml.present
    ? compose.present
      ? "capsule_toml_and_compose"
      : "capsule_toml"
    : compose.present
      ? "compose"
      : dockerfilePresent
        ? "dockerfile"
        : "none";

  return {
    ok: true,
    definition: {
      config_type,
      capsule_toml: capsuleToml,
      compose,
      dockerfile: {
        present: dockerfilePresent,
        path: dockerfilePresent ? "Dockerfile" : null,
      },
      oversized,
    },
  };
}

/** The builder job kind a `config_type` maps to — `null` when this slice
 *  cannot build it (contract §2.1, normative). */
export function buildLaneForConfigType(configType: ExecutionConfigType): {
  supported: boolean;
  job_kind: "recipe" | "compose_import" | null;
  reason: string | null;
} {
  switch (configType) {
    case "capsule_toml":
    case "capsule_toml_and_compose":
      // capsule.toml is the authoritative execution definition; the recipe lane
      // owns the compose topology when both are present.
      return { supported: true, job_kind: "recipe", reason: null };
    case "compose":
      return { supported: true, job_kind: "compose_import", reason: null };
    case "dockerfile":
      // The dockerfile_import lane additionally requires a
      // capsule_snapshot_metadata `dockerfile_import_candidate` row, only ever
      // written by an offline script — deferred by design.
      return { supported: false, job_kind: null, reason: "dockerfile_only_not_supported" };
    case "none":
      return { supported: false, job_kind: null, reason: "no_execution_definition" };
  }
}
