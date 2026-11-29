import { z } from "zod";

import type { Bindings } from "../bindings";
import {
  getGitHubPublicReadAuth,
  observeGitHubApiResponse,
  type ResolvedGitHubApiAuth,
} from "./github_api_auth";

const ATO_USER_AGENT = "ato-store/1.0";
const GITHUB_API_BASE_URL = "https://api.github.com";
const GITHUB_RAW_BASE_URL = "https://raw.githubusercontent.com";
const DEFAULT_UITHUB_BASE_URL = "https://uithub.com";
const REPO_CONTEXT_CACHE_VERSION = "v1";
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_FILE_SIZE_KB = 50;
const DEFAULT_TOTAL_BYTES_LIMIT = 200_000;
const DEFAULT_MIN_VALID_BYTES = 256;
const DEFAULT_MAX_FILE_COUNT = 80;
const DEFAULT_CACHE_TTL_SECONDS = 60 * 60 * 24 * 7;
const RAW_FETCH_CONCURRENCY = 6;

export const DEFAULT_REPO_CONTEXT_EXTENSIONS = [
  "ts",
  "js",
  "py",
  "rs",
  "go",
  "toml",
  "json",
  "md",
  "yaml",
  "yml",
] as const;

const githubRepoMetadataSchema = z.object({
  default_branch: z.string(),
  private: z.boolean().optional().default(false),
});

const githubCommitSchema = z.object({
  sha: z.string(),
});

const githubTreeSchema = z.object({
  tree: z.array(
    z.object({
      path: z.string(),
      type: z.string(),
      size: z.number().nullable().optional(),
    }),
  ),
  truncated: z.boolean().optional().default(false),
});

type NormalizedOptions = {
  extensions: string[];
  maxFileSizeKb: number;
  timeoutMs: number;
  totalBytesLimit: number;
  minValidBytes: number;
  maxFileCount: number;
  uithubBaseUrl: string;
};

type RepoRef = {
  defaultBranch: string;
  commitSha: string;
};

type RepoContextCachePayload = {
  text: string;
  provider: RepoContextProvider;
  sha: string | null;
  truncated: boolean;
};

type ResolveRepoContextParams = {
  owner: string;
  repo: string;
  options?: FetchRepoContextOptions;
  env?: Pick<
    Bindings,
    | "DB"
    | "PLAYGROUND_KV"
    | "GITHUB_APP_ID"
    | "GITHUB_APP_SLUG"
    | "GITHUB_APP_PRIVATE_KEY"
    | "GITHUB_CLIENT_ID"
    | "GITHUB_CLIENT_SECRET"
    | "GITHUB_OAUTH_CLIENT_ID"
    | "GITHUB_OAUTH_CLIENT_SECRET"
    | "GITHUB_SYNC_TOKEN"
    | "UITHUB_BASE_URL"
    | "UITHUB_AUTH_TOKEN"
    | "REPO_CONTEXT_CACHE_TTL_SECONDS"
    | "REPO_CONTEXT_TOTAL_BYTES_LIMIT"
    | "REPO_CONTEXT_MIN_VALID_BYTES"
  >;
  defaultBranch?: string | null;
  commitSha?: string | null;
  githubToken?: string;
  allowRepomix?: boolean;
};

type ProviderFailureDetail = {
  reason: string;
  status?: number;
};

type GitHubTreeEntry = z.infer<typeof githubTreeSchema>["tree"][number];

export interface FetchRepoContextOptions {
  extensions?: string[];
  maxFileSizeKb?: number;
  timeoutMs?: number;
}

export type RepoContextProvider = "uithub" | "repomix" | "github_raw";

export type RepoContextFetchResult = {
  text: string;
  provider: RepoContextProvider;
  sha: string | null;
  truncated: boolean;
};

class ProviderError extends Error {
  provider: RepoContextProvider;
  detail: ProviderFailureDetail;

  constructor(
    provider: RepoContextProvider,
    message: string,
    detail: ProviderFailureDetail,
  ) {
    super(message);
    this.name = "ProviderError";
    this.provider = provider;
    this.detail = detail;
  }
}

function normalizeExtensions(extensions?: string[]) {
  const source = extensions?.length
    ? extensions
    : [...DEFAULT_REPO_CONTEXT_EXTENSIONS];

  const normalized = Array.from(
    new Set(
      source
        .map((value) => value.trim().toLowerCase().replace(/^\./, ""))
        .filter((value) => value.length > 0),
    ),
  );

  return normalized.length > 0
    ? normalized
    : [...DEFAULT_REPO_CONTEXT_EXTENSIONS];
}

function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  minimum = 1,
) {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed >= minimum ? parsed : fallback;
}

function normalizeOptions(
  options?: FetchRepoContextOptions,
  env?: ResolveRepoContextParams["env"],
): NormalizedOptions {
  return {
    extensions: normalizeExtensions(options?.extensions),
    maxFileSizeKb:
      options?.maxFileSizeKb && options.maxFileSizeKb > 0
        ? Math.floor(options.maxFileSizeKb)
        : DEFAULT_MAX_FILE_SIZE_KB,
    timeoutMs:
      options?.timeoutMs && options.timeoutMs > 0
        ? Math.floor(options.timeoutMs)
        : DEFAULT_TIMEOUT_MS,
    totalBytesLimit: parsePositiveInt(
      env?.REPO_CONTEXT_TOTAL_BYTES_LIMIT,
      DEFAULT_TOTAL_BYTES_LIMIT,
    ),
    minValidBytes: parsePositiveInt(
      env?.REPO_CONTEXT_MIN_VALID_BYTES,
      DEFAULT_MIN_VALID_BYTES,
    ),
    maxFileCount: DEFAULT_MAX_FILE_COUNT,
    uithubBaseUrl: (env?.UITHUB_BASE_URL || DEFAULT_UITHUB_BASE_URL).trim(),
  };
}

async function fetchWithTimeout(
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  timeoutMs: number,
  provider: RepoContextProvider | "github",
) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(input, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") {
      if (provider === "uithub" || provider === "repomix") {
        throw new ProviderError(provider, "Repository context fetch timed out.", {
          reason: "timeout",
        });
      }
      throw new Error("GitHub repository context fetch timed out.");
    }
    throw error;
  } finally {
    clearTimeout(timeout);
  }
}

function utf8Length(value: string) {
  return new TextEncoder().encode(value).byteLength;
}

function truncateUtf8(value: string, maxBytes: number) {
  if (maxBytes <= 0) return "";
  const bytes = new TextEncoder().encode(value);
  if (bytes.byteLength <= maxBytes) return value;
  return new TextDecoder().decode(bytes.slice(0, maxBytes));
}

function isValidRepoContextText(text: string, minValidBytes: number) {
  return text.trim().length > 0 && utf8Length(text.trim()) >= minValidBytes;
}

function createRepoContextCacheKey(
  owner: string,
  repo: string,
  sha: string,
  options: NormalizedOptions,
) {
  return [
    "github",
    "repo-context",
    REPO_CONTEXT_CACHE_VERSION,
    owner,
    repo,
    sha,
    options.extensions.join(","),
    String(options.maxFileSizeKb),
  ].join(":");
}

async function getCachedRepoContext(
  env: ResolveRepoContextParams["env"],
  cacheKey: string,
): Promise<RepoContextFetchResult | null> {
  if (!env?.PLAYGROUND_KV) return null;

  const cached = await env.PLAYGROUND_KV.get(cacheKey, "json");
  if (!cached) return null;

  const parsed = z
    .object({
      text: z.string(),
      provider: z.enum(["uithub", "repomix", "github_raw"]),
      sha: z.string().nullable(),
      truncated: z.boolean(),
    })
    .safeParse(cached);

  return parsed.success ? (parsed.data as RepoContextFetchResult) : null;
}

async function putCachedRepoContext(
  env: ResolveRepoContextParams["env"],
  cacheKey: string,
  payload: RepoContextCachePayload,
) {
  if (!env?.PLAYGROUND_KV) return;

  const ttlSeconds = parsePositiveInt(
    env.REPO_CONTEXT_CACHE_TTL_SECONDS,
    DEFAULT_CACHE_TTL_SECONDS,
  );
  await env.PLAYGROUND_KV.put(cacheKey, JSON.stringify(payload), {
    expirationTtl: ttlSeconds,
  });
}

function buildExtensionGlob(extensions: string[]) {
  if (extensions.length === 1) {
    return `**/*.${extensions[0]}`;
  }
  return `**/*.{${extensions.join(",")}}`;
}

function isLikelyWorkerRuntime() {
  return "WebSocketPair" in globalThis;
}

async function tryDynamicImport(specifier: string) {
  const importer = new Function(
    "target",
    "return import(target);",
  ) as (target: string) => Promise<unknown>;
  return importer(specifier);
}

async function fetchViaUithub(
  owner: string,
  repo: string,
  options: NormalizedOptions,
  authToken?: string,
): Promise<RepoContextFetchResult> {
  const url = new URL(
    `${options.uithubBaseUrl.replace(/\/+$/, "")}/github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
  );
  url.searchParams.set("ext", options.extensions.join(","));
  url.searchParams.set(
    "maxFileSize",
    String(options.maxFileSizeKb * 1000),
  );

  let response: Response;
  try {
    response = await fetchWithTimeout(
      url,
      {
        headers: {
          Accept: "text/plain",
          "User-Agent": ATO_USER_AGENT,
          ...(authToken ? { Authorization: `Bearer ${authToken}` } : {}),
        },
      },
      options.timeoutMs,
      "uithub",
    );
  } catch (error) {
    if (error instanceof ProviderError) {
      throw error;
    }
    throw new ProviderError(
      "uithub",
      "uithub request failed.",
      { reason: "network_error" },
    );
  }

  if (!response.ok) {
    throw new ProviderError("uithub", "uithub request failed.", {
      reason: "bad_status",
      status: response.status,
    });
  }

  const text = await response.text();
  if (!isValidRepoContextText(text, options.minValidBytes)) {
    throw new ProviderError("uithub", "uithub returned too little context.", {
      reason: "empty_or_short",
    });
  }

  return {
    text,
    provider: "uithub",
    sha: null,
    truncated: false,
  };
}

async function resolveRepoRef(
  owner: string,
  repo: string,
  options: NormalizedOptions,
  auth: ResolvedGitHubApiAuth,
  preset?: Partial<RepoRef>,
) {
  if (preset?.defaultBranch && preset.commitSha) {
    return {
      defaultBranch: preset.defaultBranch,
      commitSha: preset.commitSha,
    } satisfies RepoRef;
  }

  let defaultBranch = preset?.defaultBranch ?? null;
  if (!defaultBranch) {
    const response = await fetchWithTimeout(
      `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}`,
      {
        headers: auth.headers,
      },
      options.timeoutMs,
      "github",
    );
    observeGitHubApiResponse({
      auth,
      endpointFamily: "repos.get",
      repoOwner: owner,
      response,
    });
    if (!response.ok) {
      throw new Error(
        `GitHub repository metadata request failed (${response.status}).`,
      );
    }

    const parsed = githubRepoMetadataSchema.parse(await response.json());
    if (parsed.private) {
      throw new Error("Private repositories are not supported.");
    }
    defaultBranch = parsed.default_branch;
  }

  if (preset?.commitSha) {
    return {
      defaultBranch,
      commitSha: preset.commitSha,
    } satisfies RepoRef;
  }

  const commitResponse = await fetchWithTimeout(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/commits/${encodeURIComponent(defaultBranch)}`,
    {
      headers: auth.headers,
    },
    options.timeoutMs,
    "github",
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.commits.get",
    repoOwner: owner,
    response: commitResponse,
  });
  if (!commitResponse.ok) {
    throw new Error(`GitHub commit request failed (${commitResponse.status}).`);
  }

  const commit = githubCommitSchema.parse(await commitResponse.json());
  return {
    defaultBranch,
    commitSha: commit.sha,
  } satisfies RepoRef;
}

function getPathPriority(path: string) {
  const normalized = path.toLowerCase();

  if (/^readme(\.[a-z0-9]+)?$/.test(normalized)) return 0;
  if (
    [
      "package.json",
      "pyproject.toml",
      "requirements.txt",
      "cargo.toml",
      "go.mod",
      "deno.json",
      "deno.jsonc",
      "capsule.toml",
    ].includes(normalized)
  ) {
    return 1;
  }
  if (
    [
      "src/",
      "app/",
      "pages/",
      "cmd/",
      "server/",
      "config/",
      "routes/",
    ].some((prefix) => normalized.startsWith(prefix))
  ) {
    return 2;
  }
  if (
    [
      "vite.config.",
      "next.config.",
      "astro.config.",
      "tsconfig.",
      "wrangler.",
      "dockerfile",
    ].some((prefix) => normalized.startsWith(prefix))
  ) {
    return 3;
  }

  return 4;
}

function compareTreeEntries(a: GitHubTreeEntry, b: GitHubTreeEntry) {
  const priorityDelta = getPathPriority(a.path) - getPathPriority(b.path);
  if (priorityDelta !== 0) return priorityDelta;
  return a.path.localeCompare(b.path);
}

function selectCandidateFiles(
  entries: GitHubTreeEntry[],
  options: NormalizedOptions,
) {
  const maxFileSizeBytes = options.maxFileSizeKb * 1024;
  const extensionSet = new Set(options.extensions);
  const selected: GitHubTreeEntry[] = [];
  let estimatedBytes = 0;
  let omittedByBudget = 0;
  let omittedBySize = 0;
  let omittedByType = 0;

  const filtered = entries
    .filter((entry) => {
      if (entry.type !== "blob") {
        omittedByType += 1;
        return false;
      }

      const extension = entry.path.split(".").pop()?.toLowerCase() ?? "";
      if (!extensionSet.has(extension)) {
        omittedByType += 1;
        return false;
      }

      const size = entry.size ?? 0;
      if (size > maxFileSizeBytes) {
        omittedBySize += 1;
        return false;
      }

      return true;
    })
    .sort(compareTreeEntries);

  for (const entry of filtered) {
    if (selected.length >= options.maxFileCount) {
      omittedByBudget += 1;
      continue;
    }

    const estimatedSize = Math.max(entry.size ?? 0, 512);
    if (estimatedBytes + estimatedSize > options.totalBytesLimit) {
      omittedByBudget += 1;
      continue;
    }

    estimatedBytes += estimatedSize;
    selected.push(entry);
  }

  return {
    selected,
    filteredCount: filtered.length,
    omittedByBudget,
    omittedBySize,
    omittedByType,
  };
}

async function fetchGitHubTree(
  owner: string,
  repo: string,
  commitSha: string,
  options: NormalizedOptions,
  auth: ResolvedGitHubApiAuth,
) {
  const response = await fetchWithTimeout(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/git/trees/${encodeURIComponent(commitSha)}?recursive=1`,
    {
      headers: auth.headers,
    },
    options.timeoutMs,
    "github",
  );
  observeGitHubApiResponse({
    auth,
    endpointFamily: "repos.git.trees.get",
    repoOwner: owner,
    response,
  });

  if (!response.ok) {
    throw new Error(`GitHub tree request failed (${response.status}).`);
  }

  return githubTreeSchema.parse(await response.json());
}

function looksBinary(text: string) {
  return text.includes("\u0000");
}

async function fetchRawFile(
  owner: string,
  repo: string,
  commitSha: string,
  path: string,
  options: NormalizedOptions,
  auth: ResolvedGitHubApiAuth,
) {
  const encodedPath = path
    .split("/")
    .map((segment) => encodeURIComponent(segment))
    .join("/");

  try {
    const response = await fetchWithTimeout(
      `${GITHUB_RAW_BASE_URL}/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(commitSha)}/${encodedPath}`,
      {
        headers: {
          "User-Agent": ATO_USER_AGENT,
          ...((auth.kind === "installation" || auth.kind === "legacy_sync_token") &&
          auth.token
            ? { Authorization: `Bearer ${auth.token}` }
            : {}),
        },
      },
      options.timeoutMs,
      "github",
    );
    if (!response.ok) {
      return null;
    }

    const text = await response.text();
    if (!text.trim() || looksBinary(text)) {
      return null;
    }

    return text;
  } catch {
    return null;
  }
}

async function mapWithConcurrency<T, R>(
  items: T[],
  concurrency: number,
  iteratee: (item: T, index: number) => Promise<R>,
) {
  const results = new Array<R>(items.length);
  let cursor = 0;

  async function worker() {
    while (cursor < items.length) {
      const index = cursor++;
      results[index] = await iteratee(items[index], index);
    }
  }

  const workers = Array.from(
    { length: Math.min(concurrency, items.length) },
    () => worker(),
  );
  await Promise.all(workers);
  return results;
}

function formatRepoContextText(params: {
  owner: string;
  repo: string;
  ref: RepoRef;
  provider: RepoContextProvider;
  options: NormalizedOptions;
  filePaths: string[];
  files: Array<{ path: string; content: string }>;
  omittedByBudget: number;
  omittedBySize: number;
  omittedByType: number;
  fallbackReason?: string;
  treeTruncated: boolean;
  contentTruncated: boolean;
}) {
  const lines = [
    `Repository: github.com/${params.owner}/${params.repo}`,
    `Default branch: ${params.ref.defaultBranch}`,
    `Commit SHA: ${params.ref.commitSha}`,
    `Provider: ${params.provider}`,
    `Filters: ext=${params.options.extensions.join(",")} maxFileSizeKb=${params.options.maxFileSizeKb}`,
    "",
    "## File Tree",
    ...params.filePaths.map((path) => `- ${path}`),
    "",
  ];

  for (const file of params.files) {
    lines.push(`## File: ${file.path}`);
    lines.push(file.content);
    lines.push("");
  }

  lines.push("## Summary");
  lines.push(`Included files: ${params.files.length}`);
  lines.push(
    `Omitted files: budget=${params.omittedByBudget} size=${params.omittedBySize} filtered=${params.omittedByType}`,
  );
  lines.push(`Tree truncated by GitHub: ${params.treeTruncated ? "yes" : "no"}`);
  lines.push(
    `Content truncated by byte budget: ${params.contentTruncated ? "yes" : "no"}`,
  );
  if (params.fallbackReason) {
    lines.push(`Fallback reason: ${params.fallbackReason}`);
  }

  return lines.join("\n").trim();
}

async function fetchViaGitHubFallback(params: {
  owner: string;
  repo: string;
  ref: RepoRef;
  options: NormalizedOptions;
  auth: ResolvedGitHubApiAuth;
  fallbackReason?: string;
}): Promise<RepoContextFetchResult> {
  const tree = await fetchGitHubTree(
    params.owner,
    params.repo,
    params.ref.commitSha,
    params.options,
    params.auth,
  );
  const selected = selectCandidateFiles(tree.tree, params.options);
  const rawFiles = await mapWithConcurrency(
    selected.selected,
    RAW_FETCH_CONCURRENCY,
    async (entry) => ({
      path: entry.path,
      content: await fetchRawFile(
        params.owner,
        params.repo,
        params.ref.commitSha,
        entry.path,
        params.options,
        params.auth,
      ),
    }),
  );

  const files: Array<{ path: string; content: string }> = [];
  let usedBytes = 0;
  let contentTruncated = false;

  for (const file of rawFiles) {
    if (!file.content) continue;

    const remaining = params.options.totalBytesLimit - usedBytes;
    if (remaining <= 0) {
      contentTruncated = true;
      break;
    }

    const bounded = truncateUtf8(file.content, remaining);
    if (!bounded.trim()) continue;

    const bytes = utf8Length(bounded);
    usedBytes += bytes;
    files.push({
      path: file.path,
      content: bounded,
    });

    if (bounded !== file.content) {
      contentTruncated = true;
      break;
    }
  }

  const text = formatRepoContextText({
    owner: params.owner,
    repo: params.repo,
    ref: params.ref,
    provider: "github_raw",
    options: params.options,
    filePaths: selected.selected.map((entry) => entry.path),
    files,
    omittedByBudget: selected.omittedByBudget,
    omittedBySize: selected.omittedBySize,
    omittedByType: selected.omittedByType,
    fallbackReason: params.fallbackReason,
    treeTruncated: tree.truncated,
    contentTruncated,
  });

  if (!isValidRepoContextText(text, params.options.minValidBytes)) {
    throw new Error("GitHub fallback returned too little repository context.");
  }

  return {
    text,
    provider: "github_raw",
    sha: params.ref.commitSha,
    truncated: tree.truncated || contentTruncated || selected.omittedByBudget > 0,
  };
}

async function fetchViaRepomix(params: {
  owner: string;
  repo: string;
  options: NormalizedOptions;
}): Promise<RepoContextFetchResult> {
  if (isLikelyWorkerRuntime()) {
    throw new ProviderError(
      "repomix",
      "repomix is unavailable in Worker runtime.",
      { reason: "worker_runtime" },
    );
  }

  try {
    const childProcessModule = (await tryDynamicImport(
      "node:child_process",
    )) as {
      execFile: (
        file: string,
        args: string[],
        options: {
          maxBuffer: number;
          timeout: number;
        },
        callback: (
          error: Error | null,
          stdout: string,
          stderr: string,
        ) => void,
      ) => void;
    };
    const utilModule = (await tryDynamicImport("node:util")) as {
      promisify: <T>(value: T) => T;
    };
    const execFile = utilModule.promisify(childProcessModule.execFile) as (
      file: string,
      args: string[],
      options: {
        maxBuffer: number;
        timeout: number;
      },
    ) => Promise<{ stdout: string; stderr: string }>;

    const include = buildExtensionGlob(params.options.extensions);
    const { stdout } = await execFile(
      "npx",
      [
        "--yes",
        "repomix",
        "--remote",
        `github.com/${params.owner}/${params.repo}`,
        "--include",
        include,
      ],
      {
        maxBuffer: params.options.totalBytesLimit * 4,
        timeout: params.options.timeoutMs,
      },
    );

    if (!isValidRepoContextText(stdout, params.options.minValidBytes)) {
      throw new Error("repomix returned too little repository context.");
    }

    return {
      text: stdout.trim(),
      provider: "repomix",
      sha: null,
      truncated: false,
    };
  } catch (error) {
    throw new ProviderError(
      "repomix",
      error instanceof Error ? error.message : "repomix request failed.",
      { reason: "exec_failed" },
    );
  }
}

export async function resolveRepoContext(
  params: ResolveRepoContextParams,
): Promise<RepoContextFetchResult> {
  const options = normalizeOptions(params.options, params.env);
  const repoLabel = `github.com/${params.owner}/${params.repo}`;
  const useRepomix =
    params.allowRepomix !== undefined
      ? params.allowRepomix
      : !isLikelyWorkerRuntime();

  let cacheKey: string | null = null;
  if (params.env?.PLAYGROUND_KV && params.commitSha) {
    cacheKey = createRepoContextCacheKey(
      params.owner,
      params.repo,
      params.commitSha,
      options,
    );
    const cached = await getCachedRepoContext(params.env, cacheKey);
    if (cached) {
      return cached;
    }
  }

  let repoRef: RepoRef | null = null;
  let uithubFailure: string | undefined;
  const githubAuth = await getGitHubPublicReadAuth({
    env: (params.env || {}) as any,
    repoOwner: params.owner,
    repoName: params.repo,
    githubInstallationToken: params.githubToken,
    userAgent: ATO_USER_AGENT,
  });

  try {
    const result = await fetchViaUithub(
      params.owner,
      params.repo,
      options,
      params.env?.UITHUB_AUTH_TOKEN,
    );
    if (cacheKey && params.env) {
      await putCachedRepoContext(params.env, cacheKey, result);
    }
    return result;
  } catch (error) {
    const detail =
      error instanceof ProviderError
        ? `${error.detail.reason}${error.detail.status ? `:${error.detail.status}` : ""}`
        : error instanceof Error
          ? error.message
          : "unknown_error";
    uithubFailure = detail;
    const missingAuth =
      error instanceof ProviderError &&
      error.detail.reason === "bad_status" &&
      error.detail.status === 401 &&
      !params.env?.UITHUB_AUTH_TOKEN;
    const message = missingAuth
      ? `[repo-context] uithub unauthorized for ${repoLabel}; falling back to secondary provider. Configure UITHUB_AUTH_TOKEN to restore the primary fetch path.`
      : `[repo-context] uithub fallback for ${repoLabel}: ${detail}`;
    if (missingAuth) {
      console.info(message);
    } else {
      console.warn(message);
    }
  }

  if (useRepomix) {
    try {
      const result = await fetchViaRepomix({
        owner: params.owner,
        repo: params.repo,
        options,
      });
      if (cacheKey && params.env) {
        await putCachedRepoContext(params.env, cacheKey, result);
      }
      return result;
    } catch (error) {
      const detail =
        error instanceof ProviderError
          ? `${error.detail.reason}${error.detail.status ? `:${error.detail.status}` : ""}`
          : error instanceof Error
            ? error.message
            : "unknown_error";
      console.warn(
        `[repo-context] repomix fallback for ${repoLabel}: ${detail}`,
      );
    }
  }

  repoRef = await resolveRepoRef(
    params.owner,
    params.repo,
    options,
    githubAuth,
    {
      defaultBranch: params.defaultBranch ?? undefined,
      commitSha: params.commitSha ?? undefined,
    },
  );

  if (!cacheKey && params.env?.PLAYGROUND_KV) {
    cacheKey = createRepoContextCacheKey(
      params.owner,
      params.repo,
      repoRef.commitSha,
      options,
    );
    const cached = await getCachedRepoContext(params.env, cacheKey);
    if (cached) {
      return cached;
    }
  }

  const result = await fetchViaGitHubFallback({
    owner: params.owner,
    repo: params.repo,
    ref: repoRef,
    options,
    auth: githubAuth,
    fallbackReason: uithubFailure,
  });

  if (cacheKey && params.env) {
    await putCachedRepoContext(params.env, cacheKey, result);
  }

  return result;
}

export async function fetchRepoContext(
  owner: string,
  repo: string,
  options?: FetchRepoContextOptions,
): Promise<string> {
  const result = await resolveRepoContext({
    owner,
    repo,
    options,
  });
  return result.text;
}
