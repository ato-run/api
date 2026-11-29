import { z } from "zod";

import type { Bindings } from "../bindings";
import {
  getGitHubPublicReadAuth,
  observeGitHubApiResponse,
  type ResolvedGitHubApiAuth,
} from "./github_api_auth";
import { resolveRepoContext } from "./repo_context";
import type { GitProvider } from "./git_hosts";

const GITHUB_API_BASE_URL = "https://api.github.com";
const ATO_USER_AGENT = "ato-store";
const HINT_CACHE_VERSION = "v7-rules-only";
const HINT_CACHE_TTL_SECONDS = 60 * 60 * 24;
const README_FETCH_LIMIT = 6000;
const MAX_DIRECTORY_INSPECTION_DEPTH = 2;

const githubContentSchema = z.object({
  name: z.string(),
  path: z.string(),
  type: z.enum(["file", "dir", "symlink", "submodule"]),
  download_url: z.string().nullable().optional(),
  html_url: z.string().nullable().optional(),
  size: z.number().nullable().optional(),
});

const githubRepoSchema = z.object({
  owner: z.string(),
  repo: z.string(),
  fullName: z.string(),
  description: z.string().nullable(),
  htmlUrl: z.string(),
  homepage: z.string().nullable(),
  defaultBranch: z.string(),
  language: z.string().nullable(),
  topics: z.array(z.string()),
  stargazersCount: z.number(),
  forksCount: z.number(),
  openIssuesCount: z.number(),
  visibility: z.string(),
  archived: z.boolean(),
  disabled: z.boolean(),
  pushedAt: z.string().nullable(),
  updatedAt: z.string().nullable(),
  licenseSpdxId: z.string().nullable(),
  defaultBranchSha: z.string().nullable().optional(),
});

const capsuleTomlProbeSchema = z.object({
  exists: z.boolean(),
  htmlUrl: z.string().nullable(),
  downloadUrl: z.string().nullable(),
  sha: z.string().nullable(),
  size: z.number().nullable(),
});

const capsuleHintTargetSchema = z.object({
  label: z.string(),
  runtime: z.enum(["web", "source"]),
  driver: z.string().optional(),
  entrypoint: z.string(),
  runtimeVersion: z.string().optional(),
  port: z.number().optional(),
  public: z.array(z.string()).optional(),
  cmd: z.array(z.string()).optional(),
  framework: z.string().nullable().optional(),
  smoke: z
    .object({
      startupTimeoutMs: z.number().int().positive().optional(),
      checkCommands: z.array(z.string()).optional(),
    })
    .optional(),
});

const capsuleHintSchema = z.object({
  schemaVersion: z.enum(["0.2", "0.3"]),
  name: z.string(),
  version: z.string(),
  type: z.literal("app"),
  defaultTarget: z.string(),
  targets: z.array(capsuleHintTargetSchema),
  packInclude: z.array(z.string()),
  packExclude: z.array(z.string()),
  networkEgressAllow: z.array(z.string()).optional(),
  isolationAllowEnv: z.array(z.string()).optional(),
  requiredEnv: z.array(z.string()),
  warnings: z.array(z.string()),
  rationale: z.array(z.string()),
  evidence: z.array(z.string()),
  source: z.literal("rules"),
  confidence: z.enum(["low", "medium", "high"]),
  launchability: z.enum(["runnable", "manual_review"]).optional(),
});

export type GitHubContentEntry = z.infer<typeof githubContentSchema>;
export type GitHubPublicRepoModel = z.infer<typeof githubRepoSchema>;
export type GitHubCapsuleTomlProbeModel = z.infer<
  typeof capsuleTomlProbeSchema
>;
export type CapsuleHint = z.infer<typeof capsuleHintSchema>;
export type CapsuleHintPartial = Partial<CapsuleHint> & {
  targets?: Array<Partial<CapsuleHint["targets"][number]>>;
};

export type GitHubRepoHintContext = {
  repo: GitHubPublicRepoModel;
  capsuleToml: GitHubCapsuleTomlProbeModel;
  languages: GitHubRepoLanguages;
  rootContents: GitHubContentEntry[];
  inspectedContents: GitHubContentEntry[];
  readmeText: string | null;
  packageJsonText: string | null;
  pyprojectTomlText: string | null;
  requirementsText: string | null;
  uvLockText: string | null;
  pythonVersionText: string | null;
  runtimeTxtText: string | null;
  denoJsonText: string | null;
};

export type GitHubRepoLanguages = Record<string, number>;

export interface ExtractedFacts {
  runtime?:
    | "source/deno"
    | "source/node"
    | "source/python"
    | "source/native"
    | "source/go"
    | "web/static";
  driver?: string;
  entrypoint?: string;
  port?: number;
  evidence: string[];
}

type PackageJsonManifest = {
  scripts: Record<string, string>;
  dependencies: Set<string>;
  devDependencies: Set<string>;
  nodeEngine: string | null;
  packageManager: string | null;
};

type DetectionResult = {
  target: CapsuleHint["targets"][number];
  warnings: string[];
  rationale: string[];
  evidence: string[];
  confidence: CapsuleHint["confidence"];
};

type RetryContext = {
  previousToml: string;
  smokeErrorClass: string;
  smokeErrorExcerpt: string;
  retryOrdinal: number;
};

const DEFAULT_NODE_RUNTIME_VERSION = "20.12.0";
const DEFAULT_PYTHON_RUNTIME_VERSION = "3.11.10";
const DEFAULT_STATIC_WEB_PORT = 8000;

export function slugifyRepoName(repo: string) {
  return (
    repo
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 63) || "repo-app"
  );
}

function uniqueStrings(values: string[]) {
  return Array.from(new Set(values.filter((value) => value.trim().length > 0)));
}

const ROOT_STATIC_ASSET_FILES = [
  "favicon.ico",
  "robots.txt",
  "manifest.webmanifest",
] as const;

const ROOT_STATIC_ASSET_DIRECTORIES = ["public", "assets"] as const;

function hasFile(entries: GitHubContentEntry[], filename: string) {
  return entries.some(
    (entry) =>
      entry.type === "file" &&
      entry.name.toLowerCase() === filename.toLowerCase(),
  );
}

function hasDirectory(entries: GitHubContentEntry[], directoryPath: string) {
  return entries.some(
    (entry) =>
      entry.type === "dir" &&
      entry.path.toLowerCase() === directoryPath.toLowerCase(),
  );
}

function hasPath(entries: GitHubContentEntry[], path: string) {
  return entries.some(
    (entry) =>
      entry.type === "file" && entry.path.toLowerCase() === path.toLowerCase(),
  );
}

function pickFirstExistingPath(
  entries: GitHubContentEntry[],
  candidates: string[],
) {
  const lowered = new Map(
    entries
      .filter((entry) => entry.type === "file")
      .map((entry) => [entry.path.toLowerCase(), entry.path]),
  );

  for (const candidate of candidates) {
    const match = lowered.get(candidate.toLowerCase());
    if (match) return match;
  }

  return null;
}

function collectStaticAssetPackInclude(context: GitHubRepoHintContext) {
  return uniqueStrings([
    ...ROOT_STATIC_ASSET_FILES.filter((filename) =>
      hasFile(context.rootContents, filename),
    ),
    ...ROOT_STATIC_ASSET_DIRECTORIES.filter((directory) =>
      hasDirectory(context.rootContents, directory),
    ).map((directory) => `${directory}/**`),
  ]);
}

function collectStaticAssetEvidence(context: GitHubRepoHintContext) {
  return uniqueStrings([
    ...ROOT_STATIC_ASSET_FILES.filter((filename) =>
      hasFile(context.rootContents, filename),
    ),
    ...ROOT_STATIC_ASSET_DIRECTORIES.filter((directory) =>
      hasDirectory(context.rootContents, directory),
    ).map((directory) => `${directory}/`),
  ]);
}

function extractEnvNames(input: string | null): string[] {
  if (!input) return [];

  const blocked = new Set([
    "README",
    "LICENSE",
    "CHANGELOG",
    "TRADEMARKS",
    "AGENTS",
    "HTTP",
    "HTTPS",
    "JSON",
    "HTML",
    "TOML",
    "API",
    "CLI",
    "URL",
    "MIT",
    "BSD",
    "ISC",
    "GNU",
    "NEXT",
    "ASTRO",
    "VITE",
    "CARGO",
  ]);
  const likelyConfigName =
    /(?:_KEY|_TOKEN|_SECRET|_URL|_URI|_HOST|_PORT|_DB|_DATABASE|_DSN|_USER|_USERNAME|_PASSWORD|_PASS|_COOKIE|_ISSUER|_AUDIENCE|_ENV$|^NODE_ENV$|^PORT$|^HOST$)/;
  const patterns = [
    /(?:process\.env\.|import\.meta\.env\.|Deno\.env\.get\(\s*["'`]|os\.getenv\(\s*["'`])([A-Z][A-Z0-9_]{2,})/g,
    /(?:^|[\s`"'])(([A-Z][A-Z0-9_]*_[A-Z0-9_]+))(?=[\s`"'.,:;)!?]|$)/gm,
    /(?:^|\s)([A-Z][A-Z0-9_]{2,})=/gm,
  ];

  const matches: string[] = [];
  for (const pattern of patterns) {
    for (const match of input.matchAll(pattern)) {
      const candidate = match[1];
      if (candidate) {
        matches.push(candidate);
      }
    }
  }

  return uniqueStrings(
    matches.filter((match) => {
      return (
        likelyConfigName.test(match) &&
        !blocked.has(match) &&
        !/^README(?:_[A-Z0-9]+)?$/.test(match)
      );
    }),
  ).slice(0, 12);
}

function parsePackageJsonText(
  packageJsonText: string | null,
): PackageJsonManifest | null {
  if (!packageJsonText) return null;

  try {
    const parsed = JSON.parse(packageJsonText) as {
      scripts?: Record<string, unknown>;
      dependencies?: Record<string, unknown>;
      devDependencies?: Record<string, unknown>;
      engines?: {
        node?: unknown;
      };
      packageManager?: unknown;
    };

    return {
      scripts: Object.fromEntries(
        Object.entries(parsed.scripts ?? {}).filter(
          (entry): entry is [string, string] => {
            return typeof entry[1] === "string";
          },
        ),
      ),
      dependencies: new Set(Object.keys(parsed.dependencies ?? {})),
      devDependencies: new Set(Object.keys(parsed.devDependencies ?? {})),
      nodeEngine:
        typeof parsed.engines?.node === "string" ? parsed.engines.node : null,
      packageManager:
        typeof parsed.packageManager === "string"
          ? parsed.packageManager
          : null,
    };
  } catch {
    return null;
  }
}

function usesBunPackageManager(
  context: GitHubRepoHintContext,
  packageJson: PackageJsonManifest | null,
) {
  if (detectPackageManager(context.rootContents) === "bun") {
    return true;
  }

  return packageJson?.packageManager?.trim().startsWith("bun@") ?? false;
}

function hasDependency(
  manifest: PackageJsonManifest | null,
  dependency: string,
) {
  if (!manifest) return false;
  return (
    manifest.dependencies.has(dependency) ||
    manifest.devDependencies.has(dependency)
  );
}

function hasDependencyPrefix(
  manifest: PackageJsonManifest | null,
  prefix: string,
) {
  if (!manifest) return false;
  return [...manifest.dependencies, ...manifest.devDependencies].some(
    (dependency) => dependency.startsWith(prefix),
  );
}

function detectPackageManager(rootContents: GitHubContentEntry[]) {
  if (hasFile(rootContents, "pnpm-lock.yaml")) return "pnpm";
  if (hasFile(rootContents, "yarn.lock")) return "yarn";
  if (hasFile(rootContents, "bun.lockb") || hasFile(rootContents, "bun.lock"))
    return "bun";
  return "npm";
}

function tokenizeCommand(script: string) {
  const tokens = script.match(/"[^"]*"|'[^']*'|[^\s]+/g) ?? [];
  return tokens.map((token) => {
    if (
      (token.startsWith('"') && token.endsWith('"')) ||
      (token.startsWith("'") && token.endsWith("'"))
    ) {
      return token.slice(1, -1);
    }
    return token;
  });
}

function looksLikeRepoFilePath(token: string) {
  if (!token || token.startsWith("-")) return false;
  if (token.includes("://")) return false;
  if (token.startsWith("$")) return false;
  return (
    token.includes("/") ||
    /\.(?:cjs|cts|js|json|jsx|md|mjs|mts|py|ts|tsx|txt|yaml|yml)$/.test(token)
  );
}

function inferNodeRuntimeVersion(packageJson: PackageJsonManifest | null) {
  const raw = packageJson?.nodeEngine?.trim();
  if (!raw) return DEFAULT_NODE_RUNTIME_VERSION;
  const match = raw.match(/(\d{2}|\d{1})/);
  if (!match) return DEFAULT_NODE_RUNTIME_VERSION;
  const major = Number.parseInt(match[1], 10);
  if (!Number.isFinite(major) || major <= 0) {
    return DEFAULT_NODE_RUNTIME_VERSION;
  }
  if (major >= 22) return `${major}.0.0`;
  if (major >= 20) return `${major}.12.0`;
  if (major >= 18) return `${major}.20.0`;
  return `${major}.0.0`;
}

function normalizeRuntimeVersionCandidate(raw: string | null | undefined) {
  const trimmed = (raw || "").trim();
  if (!trimmed) return null;
  const match = trimmed.match(/(\d+)(?:\.(\d+))?(?:\.(\d+))?/);
  if (!match) return null;
  const major = Number.parseInt(match[1], 10);
  const minor = Number.parseInt(match[2] || "0", 10);
  const patch = Number.parseInt(match[3] || "0", 10);
  if (
    !Number.isFinite(major) ||
    !Number.isFinite(minor) ||
    !Number.isFinite(patch)
  ) {
    return null;
  }
  return `${major}.${minor}.${patch}`;
}

function extractPyprojectRequiresPython(pyprojectTomlText: string | null) {
  if (!pyprojectTomlText) return null;
  const projectBlock = pyprojectTomlText.match(
    /(?:^|\n)\[project\]\s*([\s\S]*?)(?=\n\[|$)/,
  )?.[1];
  const match = (projectBlock ?? pyprojectTomlText).match(
    /(?:^|\n)requires-python\s*=\s*["']([^"'\n]+)["']/,
  );
  return match?.[1]?.trim() ?? null;
}

function extractUvLockRequiresPython(uvLockText: string | null) {
  if (!uvLockText) return null;
  const optionsBlock = uvLockText.match(
    /(?:^|\n)\[options\]\s*([\s\S]*?)(?=\n\[|$)/,
  )?.[1];
  const match = (optionsBlock ?? uvLockText).match(
    /(?:^|\n)requires-python\s*=\s*["']([^"'\n]+)["']/,
  );
  return match?.[1]?.trim() ?? null;
}

function normalizePythonRuntimeVersion(raw: string | null | undefined) {
  if (!raw) return null;
  const normalized = normalizeRuntimeVersionCandidate(raw);
  if (!normalized) return null;
  const [major, minor, patch] = normalized.split(".").map(Number);
  if (
    !Number.isFinite(major) ||
    !Number.isFinite(minor) ||
    !Number.isFinite(patch) ||
    major < 3
  ) {
    return null;
  }
  return `${major}.${minor}.${patch}`;
}

function inferPythonRuntimeVersion(context: GitHubRepoHintContext) {
  for (const candidate of [
    extractPyprojectRequiresPython(context.pyprojectTomlText),
    extractUvLockRequiresPython(context.uvLockText),
    context.pythonVersionText,
    context.runtimeTxtText,
  ]) {
    const normalized = normalizePythonRuntimeVersion(candidate);
    if (normalized) return normalized;
  }
  return DEFAULT_PYTHON_RUNTIME_VERSION;
}

function inferPortFromText(input: string | null | undefined) {
  if (!input) return undefined;
  const patterns = [
    /localhost:(\d{2,5})/i,
    /127\.0\.0\.1:(\d{2,5})/i,
    /\bport(?:\s+is|\s*=|\s+)?\s*(\d{2,5})\b/i,
  ];
  for (const pattern of patterns) {
    const match = input.match(pattern);
    if (!match) continue;
    const value = Number.parseInt(match[1], 10);
    if (Number.isFinite(value) && value >= 1 && value <= 65535) {
      return value;
    }
  }
  return undefined;
}

function parseDenoImportMapPath(denoJsonText: string | null) {
  if (!denoJsonText) return null;
  const match = denoJsonText.match(/"importMap"\s*:\s*"([^"]+)"/);
  return match?.[1] ?? null;
}

function resolveExistingFilePath(
  context: GitHubRepoHintContext,
  token: string,
): string | null {
  const normalized = token.replace(/^\.\//, "").trim();
  if (!looksLikeRepoFilePath(normalized)) return null;
  if (hasPath(context.inspectedContents, normalized)) return normalized;
  if (hasPath(context.rootContents, normalized)) return normalized;
  const topLevelDir = normalized.split("/")[0];
  if (
    normalized.includes("/") &&
    hasDirectory(context.rootContents, topLevelDir)
  ) {
    return normalized;
  }
  return null;
}

function normalizeNodeScript(
  script: string | null | undefined,
  context: GitHubRepoHintContext,
) {
  if (!script) return null;
  const tokens = tokenizeCommand(script);
  if (tokens.length === 0 || tokens[0] !== "node") {
    return null;
  }

  const removableFlags = new Set([
    "--watch",
    "--experimental-strip-types",
    "--no-warnings",
  ]);
  const passthroughFlags = new Set(["--enable-source-maps"]);

  const runtimeArgs: string[] = [];
  let entrypoint: string | null = null;
  let index = 1;
  while (index < tokens.length) {
    const token = tokens[index];
    if (token.startsWith("-") && !entrypoint) {
      if (removableFlags.has(token)) {
        index += 1;
        continue;
      }
      if (
        token.startsWith("--watch=") ||
        token.startsWith("--watch-path=") ||
        token === "--watch-path"
      ) {
        index += token === "--watch-path" ? 2 : 1;
        continue;
      }
      if (passthroughFlags.has(token)) {
        runtimeArgs.push(token);
        index += 1;
        continue;
      }
      return null;
    }

    if (!entrypoint) {
      entrypoint = resolveExistingFilePath(context, token);
      if (!entrypoint) {
        return null;
      }
      index += 1;
      continue;
    }

    runtimeArgs.push(token);
    index += 1;
  }

  if (!entrypoint) return null;
  return {
    entrypoint,
    args: runtimeArgs,
  };
}

function packageJsonContainsDenoScript(
  packageJson: PackageJsonManifest | null,
) {
  const scripts = packageJson?.scripts;
  if (!scripts) return false;
  return Object.values(scripts).some(
    (script) => typeof script === "string" && /(^|\s)deno(\s|$)/i.test(script),
  );
}

function repoContextLooksLikeDenoProject(repoContextText: string) {
  if (!repoContextText.trim()) return false;
  return [
    /\bDeno\.(?:serve|serveHttp|listen|listenTls|upgradeWebSocket)\b/,
    /(^|[^A-Za-z0-9_])deno\s+(?:run|task|serve)\b/i,
    /from\s+["']jsr:/,
    /from\s+["']https:\/\/deno\.land\//,
  ].some((pattern) => pattern.test(repoContextText));
}

function readmeLooksLikeDenoProject(readmeText: string | null) {
  if (!readmeText?.trim()) return false;
  return repoContextLooksLikeDenoProject(readmeText);
}

function shouldPreferDenoFacts(params: {
  context: GitHubRepoHintContext;
  packageJson: PackageJsonManifest | null;
  repoContextText: string;
}) {
  return (
    hasFile(params.context.rootContents, "deno.json") ||
    hasFile(params.context.rootContents, "deno.lock") ||
    packageJsonContainsDenoScript(params.packageJson) ||
    readmeLooksLikeDenoProject(params.context.readmeText) ||
    repoContextLooksLikeDenoProject(params.repoContextText)
  );
}

function shouldFetchRepoContextForRuleBasedFacts(params: {
  context: GitHubRepoHintContext;
  quickHint: CapsuleHint;
}) {
  const target = params.quickHint.targets[0];
  if (!target || target.driver === "deno" || target.runtime === "web") {
    return false;
  }

  const packageJson = parsePackageJsonText(params.context.packageJsonText);
  if (
    hasFile(params.context.rootContents, "deno.json") ||
    hasFile(params.context.rootContents, "deno.lock") ||
    packageJsonContainsDenoScript(packageJson) ||
    readmeLooksLikeDenoProject(params.context.readmeText)
  ) {
    return false;
  }

  const topLanguage = normalizeLanguageLabel(
    getTopLanguage(params.context.languages),
  );
  const hasLikelyDenoEntrypoint = Boolean(
    pickFirstExistingPath(params.context.inspectedContents, [
      "main.ts",
      "mod.ts",
      "server.ts",
      "src/main.ts",
      "dev.ts",
    ]),
  );
  const isLikelySourceOnlyTypeScriptRepo =
    topLanguage === "typescript" ||
    topLanguage === "javascript" ||
    hasLikelyDenoEntrypoint;
  const lacksCommittedNodeLockfile = !hasNodeLockfile(
    params.context.rootContents,
  );

  return isLikelySourceOnlyTypeScriptRepo && lacksCommittedNodeLockfile;
}

function inferNodePort(params: {
  framework: string | null;
  entrypoint: string;
  context: GitHubRepoHintContext;
}) {
  if (params.framework === "vite") return 5173;
  if (params.framework === "nextjs") return 3000;
  if (
    params.entrypoint === "src/bin.ts" &&
    params.context.repo.repo === "json-server"
  ) {
    return 3000;
  }
  if (params.entrypoint === "bin/http-server") {
    return 8080;
  }
  return inferPortFromText(params.context.readmeText);
}

function additionalEntrypointIncludes(
  context: GitHubRepoHintContext,
  entrypoint: string,
  args: string[] | undefined,
) {
  const include: string[] = [];
  const topLevelDir = entrypoint.includes("/")
    ? entrypoint.split("/")[0]
    : null;
  if (topLevelDir && hasDirectory(context.rootContents, topLevelDir)) {
    include.push(`${topLevelDir}/**`);
  }
  for (const arg of args ?? []) {
    const filePath = resolveExistingFilePath(context, arg);
    if (filePath) {
      include.push(filePath);
    }
  }
  const importMapPath = parseDenoImportMapPath(context.denoJsonText);
  if (importMapPath && resolveExistingFilePath(context, importMapPath)) {
    include.push(importMapPath);
  }
  return uniqueStrings(include);
}

function isPackPathValue(context: GitHubRepoHintContext, value: string) {
  const normalized = value.trim();
  if (!normalized || normalized.includes("#")) return false;
  if (normalized.endsWith("/**")) {
    return hasDirectory(context.rootContents, normalized.slice(0, -3));
  }
  if (
    hasPath(context.inspectedContents, normalized) ||
    hasPath(context.rootContents, normalized)
  ) {
    return true;
  }
  const topLevelDir = normalized.split("/")[0];
  return (
    normalized.includes("/") && hasDirectory(context.rootContents, topLevelDir)
  );
}

function normalizePackInclude(
  context: GitHubRepoHintContext,
  values: string[],
) {
  return uniqueStrings(values).filter((value) =>
    isPackPathValue(context, value),
  );
}

function inferLaunchability(hint: CapsuleHint) {
  if (
    hint.warnings.some((warning) =>
      /(manual review|review it|requires a lockfile|temporarily unavailable)/i.test(
        warning,
      ),
    )
  ) {
    return "manual_review" as const;
  }
  return "runnable" as const;
}

function hasNodeLockfile(rootContents: GitHubContentEntry[]) {
  return [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
  ].some((filename) => hasFile(rootContents, filename));
}

function normalizeLanguageLabel(label: string | null | undefined) {
  return (label || "").trim().toLowerCase();
}

function getTopLanguage(languages: GitHubRepoLanguages) {
  let topLanguage: string | null = null;
  let topBytes = -1;

  for (const [language, bytes] of Object.entries(languages)) {
    if (typeof bytes !== "number" || !Number.isFinite(bytes)) continue;
    if (bytes > topBytes) {
      topBytes = bytes;
      topLanguage = language;
    }
  }

  return topLanguage;
}

function extractScriptEntrypoint(script: string | null | undefined) {
  if (!script) return undefined;

  const match = script.match(
    /(?:^|\s)([A-Za-z0-9_./-]+\.(?:mjs|cjs|js|jsx|ts|tsx|py))(?:\s|$)/,
  );
  return match?.[1];
}

function containsRepoContextSignal(repoContextText: string, pattern: RegExp) {
  return pattern.test(repoContextText);
}

function detectPythonDriver(_context: GitHubRepoHintContext) {
  return "python";
}

function inferFactConfidence(
  base: CapsuleHint["confidence"],
  facts: ExtractedFacts,
): CapsuleHint["confidence"] {
  if (facts.runtime === "web/static" && facts.entrypoint) return "high";
  if (
    (facts.runtime === "source/native" ||
      facts.runtime === "source/go" ||
      facts.runtime === "source/deno") &&
    facts.entrypoint
  ) {
    return base === "high" ? base : "medium";
  }
  if (facts.runtime && facts.entrypoint) {
    return base === "low" ? "medium" : base;
  }
  return base;
}

function formatFactEvidence(label: string, detail: string) {
  return `${label}: ${detail}`;
}

function hasFrontendToolingSignals(
  rootContents: GitHubContentEntry[],
  inspectedContents: GitHubContentEntry[],
  packageJson: PackageJsonManifest | null,
) {
  return (
    Boolean(packageJson) ||
    hasDirectory(rootContents, "src") ||
    hasDirectory(rootContents, "app") ||
    hasDirectory(rootContents, "pages") ||
    hasFile(rootContents, "vite.config.ts") ||
    hasFile(rootContents, "vite.config.js") ||
    hasFile(rootContents, "astro.config.mjs") ||
    hasFile(rootContents, "astro.config.ts") ||
    hasFile(rootContents, "next.config.ts") ||
    hasFile(rootContents, "next.config.js") ||
    hasFile(rootContents, "svelte.config.js") ||
    hasFile(rootContents, "nuxt.config.ts") ||
    hasFile(rootContents, "nuxt.config.js") ||
    hasPath(inspectedContents, "src/main.ts") ||
    hasPath(inspectedContents, "src/main.tsx") ||
    hasPath(inspectedContents, "src/main.js") ||
    hasPath(inspectedContents, "src/main.jsx")
  );
}

function describeFramework(framework: string | null | undefined) {
  switch (framework) {
    case "nextjs":
      return "Next.js";
    case "astro":
      return "Astro";
    case "vite":
      return "Vite";
    case "sveltekit":
      return "SvelteKit";
    case "nuxt":
      return "Nuxt";
    case "remix":
      return "Remix";
    case "nest":
      return "NestJS";
    case "express":
      return "Express";
    case "streamlit":
      return "Streamlit";
    case "gradio":
      return "Gradio";
    case "fastapi":
      return "FastAPI";
    case "flask":
      return "Flask";
    case "django":
      return "Django";
    case "deno":
      return "Deno";
    case "fresh":
      return "Deno Fresh";
    case "rust":
      return "Rust/Cargo";
    default:
      return framework || "source";
  }
}

function detectWebTarget(
  context: GitHubRepoHintContext,
): DetectionResult | null {
  const packageJson = parsePackageJsonText(context.packageJsonText);
  const builtEntrypoint = pickFirstExistingPath(context.inspectedContents, [
    "dist/index.html",
    "out/index.html",
    "build/index.html",
  ]);

  if (builtEntrypoint) {
    const buildRoot = builtEntrypoint.split("/")[0] || "dist";
    return {
      target: {
        label: "static",
        runtime: "web",
        entrypoint: builtEntrypoint,
        port: DEFAULT_STATIC_WEB_PORT,
        public: uniqueStrings([`${buildRoot}/**`]),
      },
      warnings: [],
      rationale: [
        `Detected built static assets under ${buildRoot}/, so a web runtime was inferred.`,
      ],
      evidence: [builtEntrypoint],
      confidence: "high",
    };
  }

  if (hasPath(context.rootContents, "index.html")) {
    if (
      hasFrontendToolingSignals(
        context.rootContents,
        context.inspectedContents,
        packageJson,
      )
    ) {
      return null;
    }

    const publicEntries = [
      "index.html",
      ...collectStaticAssetPackInclude(context),
    ];

    return {
      target: {
        label: "static",
        runtime: "web",
        entrypoint: "index.html",
        port: DEFAULT_STATIC_WEB_PORT,
        public: uniqueStrings(publicEntries),
      },
      warnings: [],
      rationale: [
        "Detected a plain static site rooted at index.html without source build tooling.",
      ],
      evidence: ["index.html", ...collectStaticAssetEvidence(context)],
      confidence: "high",
    };
  }

  return null;
}

function detectNodeFramework(
  context: GitHubRepoHintContext,
  packageJson: PackageJsonManifest | null,
) {
  const evidence: string[] = [];

  if (
    hasDependency(packageJson, "next") ||
    hasFile(context.rootContents, "next.config.ts") ||
    hasFile(context.rootContents, "next.config.js")
  ) {
    if (hasDependency(packageJson, "next")) evidence.push("package.json#next");
    if (hasFile(context.rootContents, "next.config.ts"))
      evidence.push("next.config.ts");
    if (hasFile(context.rootContents, "next.config.js"))
      evidence.push("next.config.js");
    return { framework: "nextjs", evidence };
  }

  if (
    hasDependency(packageJson, "astro") ||
    hasFile(context.rootContents, "astro.config.mjs") ||
    hasFile(context.rootContents, "astro.config.ts")
  ) {
    if (hasDependency(packageJson, "astro"))
      evidence.push("package.json#astro");
    if (hasFile(context.rootContents, "astro.config.mjs"))
      evidence.push("astro.config.mjs");
    if (hasFile(context.rootContents, "astro.config.ts"))
      evidence.push("astro.config.ts");
    return { framework: "astro", evidence };
  }

  if (
    hasDependency(packageJson, "@sveltejs/kit") ||
    hasFile(context.rootContents, "svelte.config.js")
  ) {
    if (hasDependency(packageJson, "@sveltejs/kit"))
      evidence.push("package.json#@sveltejs/kit");
    if (hasFile(context.rootContents, "svelte.config.js"))
      evidence.push("svelte.config.js");
    return { framework: "sveltekit", evidence };
  }

  if (
    hasDependency(packageJson, "nuxt") ||
    hasFile(context.rootContents, "nuxt.config.ts") ||
    hasFile(context.rootContents, "nuxt.config.js")
  ) {
    if (hasDependency(packageJson, "nuxt")) evidence.push("package.json#nuxt");
    if (hasFile(context.rootContents, "nuxt.config.ts"))
      evidence.push("nuxt.config.ts");
    if (hasFile(context.rootContents, "nuxt.config.js"))
      evidence.push("nuxt.config.js");
    return { framework: "nuxt", evidence };
  }

  if (hasDependencyPrefix(packageJson, "@remix-run/")) {
    evidence.push("package.json#@remix-run/*");
    return { framework: "remix", evidence };
  }

  if (
    hasDependency(packageJson, "vite") ||
    hasFile(context.rootContents, "vite.config.ts") ||
    hasFile(context.rootContents, "vite.config.js")
  ) {
    if (hasDependency(packageJson, "vite")) evidence.push("package.json#vite");
    if (hasFile(context.rootContents, "vite.config.ts"))
      evidence.push("vite.config.ts");
    if (hasFile(context.rootContents, "vite.config.js"))
      evidence.push("vite.config.js");
    return { framework: "vite", evidence };
  }

  if (hasDependency(packageJson, "@nestjs/core")) {
    evidence.push("package.json#@nestjs/core");
    return { framework: "nest", evidence };
  }

  if (hasDependency(packageJson, "express")) {
    evidence.push("package.json#express");
    return { framework: "express", evidence };
  }

  return { framework: null, evidence };
}

function pickNodeEntrypoint(
  framework: string | null,
  context: GitHubRepoHintContext,
) {
  const candidatesByFramework: Record<string, string[]> = {
    nextjs: [
      "src/app/page.tsx",
      "src/app/page.ts",
      "app/page.tsx",
      "app/page.ts",
      "src/pages/index.tsx",
      "src/pages/index.ts",
      "pages/index.tsx",
      "pages/index.ts",
      "package.json",
    ],
    astro: [
      "src/pages/index.astro",
      "src/pages/index.mdx",
      "src/pages/index.md",
      "package.json",
    ],
    vite: [
      "src/main.tsx",
      "src/main.ts",
      "src/main.jsx",
      "src/main.js",
      "index.html",
      "package.json",
    ],
    sveltekit: [
      "src/routes/+page.svelte",
      "src/routes/+layout.svelte",
      "package.json",
    ],
    nuxt: ["app.vue", "pages/index.vue", "package.json"],
    remix: ["app/root.tsx", "app/routes/_index.tsx", "package.json"],
    nest: ["src/main.ts", "main.ts", "package.json"],
    express: [
      "server/server.js",
      "server/index.js",
      "src/server.ts",
      "server.ts",
      "src/index.ts",
      "index.ts",
      "server.js",
      "index.js",
    ],
  };

  const genericCandidates = [
    "server/server.js",
    "server/index.js",
    "src/server.ts",
    "server.ts",
    "src/index.ts",
    "index.ts",
    "src/main.ts",
    "main.ts",
    "server.js",
    "index.js",
    "main.js",
    "package.json",
  ];

  return (
    pickFirstExistingPath(
      context.inspectedContents,
      candidatesByFramework[framework || ""] ?? genericCandidates,
    ) ||
    genericCandidates.find((candidate) =>
      hasPath(context.inspectedContents, candidate),
    ) ||
    "package.json"
  );
}

function detectNodeSourceTarget(
  context: GitHubRepoHintContext,
): DetectionResult {
  const packageJson = parsePackageJsonText(context.packageJsonText);
  const frameworkResult = detectNodeFramework(context, packageJson);
  const framework = frameworkResult.framework;
  const scriptPreference =
    framework &&
    ["nextjs", "astro", "vite", "sveltekit", "nuxt", "remix"].includes(
      framework,
    )
      ? ["start", "dev", "preview"]
      : ["start", "dev", "serve"];
  const selectedScript =
    scriptPreference.find((scriptName) =>
      Boolean(packageJson?.scripts[scriptName]),
    ) || null;
  const selectedScriptBody = selectedScript
    ? packageJson?.scripts[selectedScript] || null
    : null;
  const normalizedScript = normalizeNodeScript(selectedScriptBody, context);
  const entrypoint =
    normalizedScript?.entrypoint || pickNodeEntrypoint(framework, context);
  const cmd = normalizedScript?.args;
  const warnings: string[] = [];
  const rationale: string[] = [];
  const evidence = uniqueStrings([
    ...frameworkResult.evidence,
    entrypoint,
    "package.json",
  ]);

  if (!hasNodeLockfile(context.rootContents)) {
    warnings.push(
      "source/node requires a lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lockb) for reproducible execution.",
    );
  }

  if (usesBunPackageManager(context, packageJson)) {
    warnings.push(
      "Manual review required: Bun projects can fail `bun install --frozen-lockfile` when bun.lock is stale. Refresh bun.lock before using the inferred draft.",
    );
  }

  if (selectedScript === "dev" && !normalizedScript) {
    warnings.push(
      "A development server command was inferred from package.json. Review it before using the draft locally.",
    );
  }

  if (selectedScript && !normalizedScript) {
    warnings.push(
      "The selected package.json script could not be normalized to a direct Node entrypoint and may require manual review.",
    );
  }

  if (
    hasPath(context.rootContents, "index.html") &&
    hasFrontendToolingSignals(
      context.rootContents,
      context.inspectedContents,
      packageJson,
    )
  ) {
    rationale.push(
      "A root index.html exists, but source build tooling was detected, so static web inference was skipped.",
    );
  }

  if (framework) {
    rationale.push(
      `Detected a ${describeFramework(framework)} project from repository files and package metadata.`,
    );
  } else {
    rationale.push(
      "Detected a Node source project from package.json and repository files.",
    );
  }

  if (selectedScript) {
    rationale.push(
      `Selected package.json script '${selectedScript}' as the most plausible launch command.`,
    );
  }

  if (normalizedScript) {
    rationale.push(
      `Normalized package.json script '${selectedScript}' to a direct Node entrypoint for one-command execution.`,
    );
  }

  return {
    target: {
      label: "app",
      runtime: "source",
      ...(normalizedScript
        ? {
            driver: "node",
            runtimeVersion: inferNodeRuntimeVersion(packageJson),
          }
        : {}),
      entrypoint,
      ...(cmd && cmd.length > 0 ? { cmd } : {}),
      ...(normalizedScript
        ? {
            port: inferNodePort({
              framework,
              entrypoint,
              context,
            }),
          }
        : {}),
      framework,
    },
    warnings,
    rationale,
    evidence,
    confidence: normalizedScript ? "medium" : framework ? "medium" : "low",
  };
}

function detectPythonFramework(context: GitHubRepoHintContext) {
  const combined = [
    context.pyprojectTomlText,
    context.requirementsText,
    context.uvLockText,
    context.readmeText,
  ]
    .filter(Boolean)
    .join("\n\n")
    .toLowerCase();
  const evidence: string[] = [];

  if (combined.includes("streamlit")) {
    evidence.push(
      hasFile(context.rootContents, "pyproject.toml")
        ? "pyproject.toml#streamlit"
        : "README#streamlit",
    );
    return { framework: "streamlit", evidence };
  }

  if (combined.includes("gradio")) {
    evidence.push(
      hasFile(context.rootContents, "pyproject.toml")
        ? "pyproject.toml#gradio"
        : "README#gradio",
    );
    return { framework: "gradio", evidence };
  }

  if (combined.includes("fastapi")) {
    evidence.push(
      hasFile(context.rootContents, "pyproject.toml")
        ? "pyproject.toml#fastapi"
        : "README#fastapi",
    );
    return { framework: "fastapi", evidence };
  }

  if (combined.includes("flask")) {
    evidence.push(
      hasFile(context.rootContents, "pyproject.toml")
        ? "pyproject.toml#flask"
        : "README#flask",
    );
    return { framework: "flask", evidence };
  }

  if (combined.includes("django")) {
    evidence.push(
      hasFile(context.rootContents, "pyproject.toml")
        ? "pyproject.toml#django"
        : "README#django",
    );
    return { framework: "django", evidence };
  }

  return { framework: null, evidence };
}

function inferFastApiModuleSpec(context: GitHubRepoHintContext) {
  const candidates = [context.readmeText, context.pyprojectTomlText];
  for (const candidate of candidates) {
    if (!candidate) continue;
    const match = candidate.match(
      /\buvicorn\s+([A-Za-z_][A-Za-z0-9_./]*:[A-Za-z_][A-Za-z0-9_]*)\b/i,
    );
    if (match?.[1]) {
      return match[1].replace(/\//g, ".");
    }
  }
  return null;
}

function pythonModuleSpecToFilePath(moduleSpec: string) {
  const [modulePath] = moduleSpec.split(":");
  return `${modulePath.replace(/\./g, "/")}.py`;
}

function pickPythonEntrypoint(
  framework: string | null,
  context: GitHubRepoHintContext,
) {
  const candidatesByFramework: Record<string, string[]> = {
    streamlit: ["app.py", "main.py", "streamlit_app.py", "src/app.py"],
    gradio: ["app.py", "main.py", "demo.py", "src/app.py"],
    fastapi: ["main.py", "app.py", "server.py", "src/main.py", "src/app.py"],
    flask: ["app.py", "main.py", "server.py", "src/app.py"],
    django: ["manage.py"],
  };

  const genericCandidates = [
    "main.py",
    "app.py",
    "server.py",
    "manage.py",
    "src/main.py",
    "src/app.py",
  ];

  return (
    pickFirstExistingPath(
      context.inspectedContents,
      candidatesByFramework[framework || ""] ?? genericCandidates,
    ) ||
    genericCandidates.find((candidate) =>
      hasPath(context.inspectedContents, candidate),
    ) ||
    "main.py"
  );
}

function inferSmokeConfig(target: CapsuleHint["targets"][number]) {
  if (target.runtime !== "source" || typeof target.port !== "number") {
    return undefined;
  }

  if (target.framework === "streamlit") {
    return { startupTimeoutMs: 15000 };
  }
  if (target.driver === "python" || target.framework === "fastapi") {
    return { startupTimeoutMs: 10000 };
  }
  if (target.driver === "node") {
    return { startupTimeoutMs: 10000 };
  }

  return undefined;
}

function detectPythonSourceTarget(
  context: GitHubRepoHintContext,
): DetectionResult {
  const frameworkResult = detectPythonFramework(context);
  const framework = frameworkResult.framework;
  const fastApiModuleSpec =
    framework === "fastapi" ? inferFastApiModuleSpec(context) : null;
  const moduleEntrypoint = fastApiModuleSpec
    ? pythonModuleSpecToFilePath(fastApiModuleSpec)
    : null;
  const entrypoint =
    (moduleEntrypoint && resolveExistingFilePath(context, moduleEntrypoint)) ||
    pickPythonEntrypoint(framework, context);
  const warnings: string[] = [];
  const rationale: string[] = [];
  const evidence = uniqueStrings([
    ...frameworkResult.evidence,
    fastApiModuleSpec ? `uvicorn ${fastApiModuleSpec}` : "",
    entrypoint,
  ]);

  if (!hasFile(context.rootContents, "uv.lock")) {
    warnings.push(
      "Manual review required: source/python requires uv.lock for fail-closed provisioning. Add uv.lock before using the inferred draft.",
    );
  }

  let cmd: string[] | undefined;
  let port: number | undefined;
  if (framework === "streamlit") {
    cmd = hasFile(context.rootContents, "uv.lock")
      ? [
          "uv",
          "run",
          "streamlit",
          "run",
          entrypoint,
          "--server.address",
          "0.0.0.0",
          "--server.port",
          "8501",
        ]
      : [
          "streamlit",
          "run",
          entrypoint,
          "--server.address",
          "0.0.0.0",
          "--server.port",
          "8501",
        ];
    port = 8501;
    rationale.push(
      "Detected Streamlit-specific signals, so a Streamlit launch command was inferred.",
    );
  } else if (framework === "fastapi") {
    port = 8000;
    if (fastApiModuleSpec) {
      cmd = hasFile(context.rootContents, "uv.lock")
        ? [
            "uv",
            "run",
            "uvicorn",
            fastApiModuleSpec,
            "--host",
            "0.0.0.0",
            "--port",
            "8000",
          ]
        : ["uvicorn", fastApiModuleSpec, "--host", "0.0.0.0", "--port", "8000"];
      rationale.push(
        "Detected an explicit uvicorn module path, so the FastAPI launch command uses that module spec.",
      );
    } else {
      cmd = hasFile(context.rootContents, "uv.lock")
        ? [
            "uv",
            "run",
            "fastapi",
            "dev",
            entrypoint,
            "--host",
            "0.0.0.0",
            "--port",
            "8000",
          ]
        : undefined;
      rationale.push(
        "Detected FastAPI-specific signals from project metadata.",
      );
    }
  } else if (framework) {
    rationale.push(
      `Detected a ${describeFramework(framework)} project from project metadata.`,
    );
  } else {
    rationale.push("Detected a Python source project from repository files.");
  }

  const target: CapsuleHint["targets"][number] = {
    label: "app",
    runtime: "source",
    driver: "python",
    runtimeVersion: inferPythonRuntimeVersion(context),
    entrypoint,
    ...(cmd ? { cmd } : {}),
    ...(typeof port === "number" ? { port } : {}),
    framework,
  };

  return {
    target: {
      ...target,
      ...(inferSmokeConfig(target) ? { smoke: inferSmokeConfig(target) } : {}),
    },
    warnings,
    rationale,
    evidence,
    confidence: framework ? "medium" : "low",
  };
}

function detectRustSourceTarget(
  context: GitHubRepoHintContext,
): DetectionResult {
  const entrypoint =
    pickFirstExistingPath(context.inspectedContents, [
      "src/main.rs",
      "main.rs",
      "src/lib.rs",
      "Cargo.toml",
    ]) || "Cargo.toml";
  const warnings: string[] = [];

  if (!hasFile(context.rootContents, "Cargo.lock")) {
    warnings.push("source/rust expects Cargo.lock for reproducible execution.");
  }

  warnings.push(
    "Rust/Cargo projects are inferred conservatively. Review build and run commands before using the draft locally.",
  );

  return {
    target: {
      label: "app",
      runtime: "source",
      entrypoint,
      cmd: ["cargo", "run"],
      framework: "rust",
    },
    warnings,
    rationale: [
      "Detected a Rust/Cargo project from Cargo.toml and repository files.",
    ],
    evidence: uniqueStrings([
      "Cargo.toml",
      hasFile(context.rootContents, "Cargo.lock") ? "Cargo.lock" : "",
      entrypoint,
    ]),
    confidence: "medium",
  };
}

function pickGoEntrypoint(context: GitHubRepoHintContext) {
  const explicit =
    pickFirstExistingPath(context.inspectedContents, [
      "main.go",
      "src/main.go",
      "cmd/server/main.go",
      "cmd/app/main.go",
      "server/main.go",
    ]) ||
    context.inspectedContents.find((entry) => entry.path.endsWith("/main.go"))
      ?.path;

  return explicit || "main.go";
}

function detectGoSourceTarget(context: GitHubRepoHintContext): DetectionResult {
  const entrypoint = pickGoEntrypoint(context);

  return {
    target: {
      label: "app",
      runtime: "source",
      entrypoint,
      cmd: ["go", "run", entrypoint],
      framework: "go",
    },
    warnings: [
      "Go projects are inferred conservatively. Review the inferred entrypoint before using the draft locally.",
    ],
    rationale: [
      "Detected a Go project from go.mod or repository language signals.",
    ],
    evidence: uniqueStrings([
      hasFile(context.rootContents, "go.mod") ? "go.mod" : "",
      entrypoint,
    ]),
    confidence: "medium",
  };
}

function detectDenoTaskCommand(context: GitHubRepoHintContext) {
  if (!context.denoJsonText) return undefined;

  try {
    const parsed = JSON.parse(context.denoJsonText) as {
      tasks?: Record<string, string>;
    };
    const tasks = parsed.tasks ?? {};
    if (typeof tasks.preview === "string") return ["deno", "task", "preview"];
    if (typeof tasks.start === "string") return ["deno", "task", "start"];
    if (typeof tasks.dev === "string") return ["deno", "task", "dev"];
  } catch {
    return undefined;
  }

  return undefined;
}

function detectDenoFramework(context: GitHubRepoHintContext) {
  if (
    hasPath(context.inspectedContents, "fresh.gen.ts") ||
    (hasDirectory(context.rootContents, "routes") &&
      hasDirectory(context.rootContents, "islands"))
  ) {
    return "fresh";
  }

  return "deno";
}

function detectDenoSourceTarget(
  context: GitHubRepoHintContext,
): DetectionResult {
  const entrypoint =
    pickFirstExistingPath(context.inspectedContents, [
      "main.ts",
      "mod.ts",
      "server.ts",
      "src/main.ts",
      "dev.ts",
    ]) || "main.ts";
  const framework = detectDenoFramework(context);
  const cmd =
    framework === "fresh"
      ? ["deno", "run", "-A", "--no-lock", "--unstable-kv", entrypoint]
      : detectDenoTaskCommand(context);

  const warnings: string[] = [];
  if (
    !hasFile(context.rootContents, "deno.lock") &&
    !hasNodeLockfile(context.rootContents)
  ) {
    warnings.push(
      "source/deno works best with a committed deno.lock. If the app uses npm: dependencies, commit the corresponding package-manager lockfile too.",
    );
  }
  if (framework === "fresh" && hasFile(context.rootContents, "deno.lock")) {
    warnings.push(
      "Fresh projects run with --no-lock in the inferred draft to avoid stale lockfile failures during smoke startup.",
    );
  }

  return {
    target: {
      label: "app",
      runtime: "source",
      driver: "deno",
      entrypoint,
      runtimeVersion: "2.6.8",
      port: 8000,
      ...(cmd ? { cmd } : {}),
      framework,
    },
    warnings,
    rationale: [
      framework === "fresh"
        ? "Detected a Deno Fresh project from deno.json and repository files."
        : "Detected a Deno source project from deno.json or deno.lock.",
    ],
    evidence: uniqueStrings([
      "deno.json",
      hasFile(context.rootContents, "deno.lock") ? "deno.lock" : "",
      hasPath(context.inspectedContents, "fresh.gen.ts") ? "fresh.gen.ts" : "",
      entrypoint,
    ]),
    confidence: "medium",
  };
}

function detectSourceTarget(context: GitHubRepoHintContext): DetectionResult {
  if (
    hasFile(context.rootContents, "deno.json") ||
    hasFile(context.rootContents, "deno.lock")
  ) {
    return detectDenoSourceTarget(context);
  }

  if (hasFile(context.rootContents, "package.json")) {
    return detectNodeSourceTarget(context);
  }

  if (
    hasFile(context.rootContents, "pyproject.toml") ||
    hasFile(context.rootContents, "requirements.txt") ||
    hasFile(context.rootContents, "uv.lock")
  ) {
    return detectPythonSourceTarget(context);
  }

  if (hasFile(context.rootContents, "Cargo.toml")) {
    return detectRustSourceTarget(context);
  }

  if (hasFile(context.rootContents, "go.mod")) {
    return detectGoSourceTarget(context);
  }

  const entrypoint =
    pickFirstExistingPath(context.inspectedContents, [
      "main.py",
      "main.ts",
      "index.js",
      "index.html",
    ]) || "main.py";

  return {
    target: {
      label: "app",
      runtime: "source",
      entrypoint,
    },
    warnings: [],
    rationale: [
      "No root capsule.toml was found, so a conservative source runtime was inferred from repository files.",
    ],
    evidence: [entrypoint],
    confidence: "low",
  };
}

export function extractFacts(
  context: GitHubRepoHintContext,
  repoContextText: string,
): ExtractedFacts {
  const topLanguage = normalizeLanguageLabel(getTopLanguage(context.languages));
  const packageJson = parsePackageJsonText(context.packageJsonText);
  const nodeFramework = detectNodeFramework(context, packageJson).framework;
  const pythonFramework = detectPythonFramework(context).framework;
  const evidence: string[] = [];
  const normalizedStartNodeScript = normalizeNodeScript(
    packageJson?.scripts.start,
    context,
  );
  const normalizedDevNodeScript = normalizeNodeScript(
    packageJson?.scripts.dev,
    context,
  );
  const packageStartEntrypoint =
    normalizedStartNodeScript?.entrypoint ||
    extractScriptEntrypoint(packageJson?.scripts.start);
  const packageDevEntrypoint =
    normalizedDevNodeScript?.entrypoint ||
    extractScriptEntrypoint(packageJson?.scripts.dev);
  const nodeEntrypoint =
    packageStartEntrypoint ||
    packageDevEntrypoint ||
    pickNodeEntrypoint(nodeFramework, context);

  if (
    hasPath(context.rootContents, "index.html") &&
    !hasFile(context.rootContents, "package.json") &&
    !hasFile(context.rootContents, "pyproject.toml") &&
    !hasFile(context.rootContents, "requirements.txt") &&
    !hasFile(context.rootContents, "Cargo.toml") &&
    !hasFile(context.rootContents, "deno.json") &&
    !hasFrontendToolingSignals(
      context.rootContents,
      context.inspectedContents,
      packageJson,
    )
  ) {
    evidence.push(formatFactEvidence("file", "index.html"));
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    return {
      runtime: "web/static",
      entrypoint: "index.html",
      port: DEFAULT_STATIC_WEB_PORT,
      evidence: uniqueStrings(evidence),
    };
  }

  if (
    shouldPreferDenoFacts({
      context,
      packageJson,
      repoContextText,
    }) &&
    (topLanguage === "typescript" ||
      topLanguage === "javascript" ||
      hasFile(context.rootContents, "package.json") ||
      readmeLooksLikeDenoProject(context.readmeText) ||
      repoContextLooksLikeDenoProject(repoContextText))
  ) {
    const denoTarget = detectDenoSourceTarget(context).target;
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    if (hasFile(context.rootContents, "package.json")) {
      evidence.push(formatFactEvidence("file", "package.json"));
    }
    if (hasFile(context.rootContents, "deno.json")) {
      evidence.push(formatFactEvidence("file", "deno.json"));
    }
    if (
      !hasFile(context.rootContents, "deno.json") &&
      readmeLooksLikeDenoProject(context.readmeText)
    ) {
      evidence.push(formatFactEvidence("signal", "readme:deno"));
    }
    if (
      !hasFile(context.rootContents, "deno.json") &&
      repoContextLooksLikeDenoProject(repoContextText)
    ) {
      evidence.push(formatFactEvidence("signal", "repo_context:deno_api"));
    }
    return {
      runtime: "source/deno",
      driver: "deno",
      entrypoint: denoTarget.entrypoint,
      port: denoTarget.port,
      evidence: uniqueStrings(evidence),
    };
  }

  if (
    topLanguage === "typescript" ||
    topLanguage === "javascript" ||
    hasFile(context.rootContents, "package.json")
  ) {
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    if (hasFile(context.rootContents, "package.json")) {
      evidence.push(formatFactEvidence("file", "package.json"));
    }
    if (hasFile(context.rootContents, "deno.json")) {
      const denoTarget = detectDenoSourceTarget(context).target;
      evidence.push(formatFactEvidence("file", "deno.json"));
      return {
        runtime: "source/deno",
        driver: "deno",
        entrypoint: denoTarget.entrypoint,
        port: denoTarget.port,
        evidence: uniqueStrings(evidence),
      };
    }

    if (hasFile(context.rootContents, "package-lock.json")) {
      evidence.push(formatFactEvidence("file", "package-lock.json"));
    } else if (hasNodeLockfile(context.rootContents)) {
      evidence.push(
        formatFactEvidence(
          "lockfile",
          detectPackageManager(context.rootContents),
        ),
      );
    }

    return {
      runtime: "source/node",
      driver: "node",
      entrypoint: nodeEntrypoint,
      port: inferNodePort({
        framework: nodeFramework,
        entrypoint: nodeEntrypoint,
        context,
      }),
      evidence: uniqueStrings(evidence),
    };
  }

  if (
    topLanguage === "python" ||
    hasFile(context.rootContents, "requirements.txt") ||
    hasFile(context.rootContents, "pyproject.toml")
  ) {
    const inferredPythonEntrypoint =
      pythonFramework === "fastapi"
        ? (() => {
            const moduleSpec = inferFastApiModuleSpec(context);
            if (!moduleSpec) return null;
            return resolveExistingFilePath(
              context,
              pythonModuleSpecToFilePath(moduleSpec),
            );
          })()
        : null;
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    if (hasFile(context.rootContents, "pyproject.toml")) {
      evidence.push(formatFactEvidence("file", "pyproject.toml"));
    }
    if (hasFile(context.rootContents, "requirements.txt")) {
      evidence.push(formatFactEvidence("file", "requirements.txt"));
    }
    if (pythonFramework) {
      evidence.push(formatFactEvidence("framework", pythonFramework));
    }

    return {
      runtime: "source/python",
      driver: detectPythonDriver(context),
      entrypoint:
        inferredPythonEntrypoint ||
        pickPythonEntrypoint(pythonFramework, context) ||
        undefined,
      port:
        pythonFramework === "streamlit"
          ? 8501
          : pythonFramework === "fastapi" ||
              containsRepoContextSignal(
                repoContextText,
                /\bfastapi\b|\buvicorn\b/i,
              )
            ? 8000
            : undefined,
      evidence: uniqueStrings(evidence),
    };
  }

  if (topLanguage === "rust" || hasFile(context.rootContents, "Cargo.toml")) {
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    evidence.push(formatFactEvidence("file", "Cargo.toml"));
    return {
      runtime: "source/native",
      driver: "native",
      entrypoint: "cargo run --release",
      evidence: uniqueStrings(evidence),
    };
  }

  if (topLanguage === "go" || hasFile(context.rootContents, "go.mod")) {
    if (topLanguage) {
      evidence.push(formatFactEvidence("language", topLanguage));
    }
    if (hasFile(context.rootContents, "go.mod")) {
      evidence.push(formatFactEvidence("file", "go.mod"));
    }

    return {
      runtime: "source/go",
      driver: "native",
      entrypoint: pickGoEntrypoint(context),
      evidence: uniqueStrings(evidence),
    };
  }

  return { evidence: [] };
}

export function applyExtractedFactsToHint(
  baseHint: CapsuleHint,
  facts: ExtractedFacts,
): CapsuleHint {
  if (
    !facts.runtime &&
    !facts.entrypoint &&
    typeof facts.port !== "number" &&
    facts.evidence.length === 0
  ) {
    return baseHint;
  }

  const target = { ...baseHint.targets[0] };

  if (facts.runtime === "web/static") {
    target.label = "static";
    target.runtime = "web";
    target.entrypoint = facts.entrypoint || target.entrypoint;
    target.port = facts.port ?? target.port ?? DEFAULT_STATIC_WEB_PORT;
    target.public = uniqueStrings([
      ...(target.public ?? []),
      facts.entrypoint || target.entrypoint,
    ]);
    delete target.cmd;
    delete target.runtimeVersion;
  } else if (facts.runtime) {
    target.label = "app";
    target.runtime = "source";
    target.entrypoint = facts.entrypoint || target.entrypoint;
    if (facts.driver && target.driver !== facts.driver) {
      target.driver = facts.driver;
    }
    if (facts.runtime === "source/native") {
      target.framework = "rust";
      target.cmd = ["cargo", "run", "--release"];
    } else if (facts.runtime === "source/go") {
      target.framework = "go";
      target.cmd = ["go", "run", facts.entrypoint || target.entrypoint];
    }
  } else if (facts.entrypoint) {
    target.entrypoint = facts.entrypoint;
  }

  if (typeof facts.port === "number") {
    target.port = facts.port;
  }
  const smoke = inferSmokeConfig(target);
  if (smoke) {
    target.smoke = smoke;
  } else {
    delete target.smoke;
  }

  return {
    ...baseHint,
    defaultTarget: target.label,
    targets: [target],
    evidence: uniqueStrings([...baseHint.evidence, ...facts.evidence]).slice(
      0,
      8,
    ),
    rationale: uniqueStrings([
      ...baseHint.rationale,
      facts.runtime
        ? `Rule-based extractor confirmed ${facts.runtime} launch signals.`
        : "",
    ]),
    confidence: inferFactConfidence(baseHint.confidence, facts),
    launchability: baseHint.launchability ?? inferLaunchability(baseHint),
  };
}

function additionalSourcePackInclude(
  context: GitHubRepoHintContext,
  target: CapsuleHint["targets"][number],
) {
  if (target.runtime !== "source") {
    return [] as string[];
  }

  const sharedCandidates = [
    "src/**",
    "app/**",
    "pages/**",
    "routes/**",
    "islands/**",
    "components/**",
    "services/**",
    "shared/**",
    "lib/**",
    "utils/**",
    "static/**",
    "public/**",
    "fresh.gen.ts",
    "twind.config.ts",
    "dev.ts",
  ];
  const staticAssetCandidates =
    target.driver === "deno" || target.driver === "node"
      ? collectStaticAssetPackInclude(context)
      : [];

  return uniqueStrings([
    ...sharedCandidates.filter((candidate) => {
      if (candidate.endsWith("/**")) {
        return hasDirectory(context.rootContents, candidate.slice(0, -3));
      }
      return hasPath(context.inspectedContents, candidate);
    }),
    ...staticAssetCandidates,
    ...additionalEntrypointIncludes(context, target.entrypoint, target.cmd),
  ]);
}

export function buildQuickCapsuleHint(
  context: GitHubRepoHintContext,
): CapsuleHint {
  const detection = detectWebTarget(context) ?? detectSourceTarget(context);
  const target = detection.target;
  const readmePath = pickFirstExistingPath(context.inspectedContents, [
    "README.md",
    "README.mdx",
    "README.txt",
  ]);
  const nodeLockfile = pickFirstExistingPath(context.inspectedContents, [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
  ]);

  const packInclude = normalizePackInclude(context, [
    target.entrypoint,
    ...(target.runtime === "web" ? (target.public ?? []) : []),
    ...additionalSourcePackInclude(context, target),
    hasFile(context.rootContents, "package.json") ? "package.json" : "",
    nodeLockfile || "",
    hasFile(context.rootContents, "deno.json") ? "deno.json" : "",
    hasFile(context.rootContents, "deno.lock") ? "deno.lock" : "",
    hasFile(context.rootContents, "pyproject.toml") ? "pyproject.toml" : "",
    hasFile(context.rootContents, "uv.lock") ? "uv.lock" : "",
    hasFile(context.rootContents, "requirements.txt") ? "requirements.txt" : "",
    readmePath || "",
    parseDenoImportMapPath(context.denoJsonText) || "",
  ]);

  const packExclude = uniqueStrings([
    "node_modules/**",
    ".venv/**",
    "**/__pycache__/**",
    ".git/**",
    ".next/**",
    ".astro/**",
    ".svelte-kit/**",
    ".nuxt/**",
    "dist/**",
    "build/**",
    "coverage/**",
  ]);

  const warnings = [...detection.warnings];
  if (!context.readmeText) {
    warnings.push(
      "README was not detected, so required environment variables may be incomplete.",
    );
  }

  const requiredEnv = extractEnvNames(
    [
      context.readmeText,
      context.packageJsonText,
      context.pyprojectTomlText,
      context.requirementsText,
    ]
      .filter(Boolean)
      .join("\n\n"),
  );

  const baseHint: CapsuleHint = {
    schemaVersion: "0.3",
    name: slugifyRepoName(context.repo.repo),
    version: "0.1.0",
    type: "app",
    defaultTarget: target.label,
    targets: [target],
    packInclude,
    packExclude,
    networkEgressAllow:
      target.runtime === "source" && target.framework === "fresh"
        ? ["registry.npmjs.org"]
        : undefined,
    isolationAllowEnv:
      target.runtime === "source" && target.framework === "fresh"
        ? [
            "DENO_DEPLOYMENT_ID",
            "GITHUB_SHA",
            "__FRSH_LEGACY_DEV",
            "PORT",
            "FRESH_ESBUILD_LOADER",
            "ESBUILD_BINARY_PATH",
            "HOME",
            "NPM_CONFIG_REGISTRY",
          ]
        : undefined,
    requiredEnv,
    warnings: uniqueStrings(warnings),
    rationale: uniqueStrings(detection.rationale),
    evidence: uniqueStrings(detection.evidence).slice(0, 8),
    source: "rules",
    confidence: detection.confidence,
    launchability: undefined,
  };

  const enrichedHint = applyExtractedFactsToHint(
    baseHint,
    extractFacts(context, ""),
  );
  return {
    ...enrichedHint,
    packInclude: normalizePackInclude(context, enrichedHint.packInclude),
    launchability:
      enrichedHint.launchability ?? inferLaunchability(enrichedHint),
  };
}

function renderTomlArray(values: string[]) {
  return `[${values.map((value) => JSON.stringify(value)).join(", ")}]`;
}

function effectiveHintTargetPort(target: CapsuleHint["targets"][number]) {
  if (typeof target.port === "number") {
    return target.port;
  }

  if (target.runtime === "web") {
    return DEFAULT_STATIC_WEB_PORT;
  }

  return undefined;
}

function renderShellCommand(parts: string[]) {
  return parts
    .map((part) => {
      if (/^[A-Za-z0-9_./:@=-]+$/.test(part)) return part;
      return JSON.stringify(part);
    })
    .join(" ");
}

function runtimeSelectorForHintTarget(target: CapsuleHint["targets"][number]) {
  const runtime = target.runtime.trim().toLowerCase();
  const driver = target.driver?.trim().toLowerCase();
  if (runtime === "web" && driver === "static") return "web/static";
  if (driver === "node") return "source/node";
  if (driver === "deno") return "source/deno";
  if (driver === "python") return "source/python";
  if (driver === "native") return "source/native";
  return runtime === "web" ? "web/static" : "source";
}

function runCommandForHintTarget(target: CapsuleHint["targets"][number]) {
  const runtime = target.runtime.trim().toLowerCase();
  const driver = target.driver?.trim().toLowerCase();
  const extraArgs = target.cmd ?? [];

  if (runtime === "web" && driver === "static") {
    return target.entrypoint;
  }

  if (driver === "node") {
    return renderShellCommand(["node", target.entrypoint, ...extraArgs]);
  }

  if (driver === "python") {
    return renderShellCommand(["python", target.entrypoint, ...extraArgs]);
  }

  if (driver === "deno") {
    if (extraArgs.length > 0 && extraArgs[0] === "deno") {
      return renderShellCommand(extraArgs);
    }
    return renderShellCommand([
      "deno",
      "run",
      "-A",
      target.entrypoint,
      ...extraArgs,
    ]);
  }

  if (extraArgs.length > 0) {
    return renderShellCommand(extraArgs);
  }

  return target.entrypoint;
}

export function renderCapsuleHintToml(hint: CapsuleHint) {
  const target =
    hint.targets.find((candidate) => candidate.label === hint.defaultTarget) ||
    hint.targets[0];
  if (!target) {
    return [
      'schema_version = "0.3"',
      `name = ${JSON.stringify(hint.name)}`,
      `version = ${JSON.stringify(hint.version)}`,
      `type = ${JSON.stringify(hint.type)}`,
    ].join("\n");
  }

  const lines = [
    'schema_version = "0.3"',
    `name = ${JSON.stringify(hint.name)}`,
    `version = ${JSON.stringify(hint.version)}`,
    `type = ${JSON.stringify(hint.type)}`,
    `runtime = ${JSON.stringify(runtimeSelectorForHintTarget(target))}`,
    `run = ${JSON.stringify(runCommandForHintTarget(target))}`,
  ];

  if (target.runtimeVersion) {
    lines.push(`runtime_version = ${JSON.stringify(target.runtimeVersion)}`);
  }
  const targetPort = effectiveHintTargetPort(target);
  if (typeof targetPort === "number") {
    lines.push(`port = ${targetPort}`);
  }
  if (hint.requiredEnv.length > 0) {
    lines.push(`required_env = ${renderTomlArray(hint.requiredEnv)}`);
  }

  lines.push("");

  lines.push("[pack]");
  lines.push(`include = ${renderTomlArray(hint.packInclude)}`);
  lines.push(`exclude = ${renderTomlArray(hint.packExclude)}`);

  if (hint.networkEgressAllow && hint.networkEgressAllow.length > 0) {
    lines.push("");
    lines.push("[network]");
    lines.push(`egress_allow = ${renderTomlArray(hint.networkEgressAllow)}`);
  }

  if (hint.isolationAllowEnv && hint.isolationAllowEnv.length > 0) {
    lines.push("");
    lines.push("[isolation]");
    lines.push(`allow_env = ${renderTomlArray(hint.isolationAllowEnv)}`);
  }

  return lines.join("\n").trim();
}

async function fetchGitHubJson<T>(
  url: string,
  auth: ResolvedGitHubApiAuth,
  repoOwner: string,
  endpointFamily: string,
): Promise<T> {
  const response = await fetch(url, {
    headers: auth.headers,
  });
  observeGitHubApiResponse({
    auth,
    endpointFamily,
    repoOwner,
    response,
  });
  if (!response.ok) {
    throw new Error(`GitHub API request failed (${response.status})`);
  }

  return (await response.json()) as T;
}

async function fetchRepoLanguages(
  owner: string,
  repo: string,
  auth: ResolvedGitHubApiAuth,
): Promise<GitHubRepoLanguages> {
  try {
    const payload = await fetchGitHubJson<Record<string, unknown>>(
      `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/languages`,
      auth,
      owner,
      "repos.languages.get",
    );

    return Object.fromEntries(
      Object.entries(payload).filter(
        (entry): entry is [string, number] => typeof entry[1] === "number",
      ),
    );
  } catch {
    return {};
  }
}

function decodeBase64Utf8(value: string) {
  const normalized = value.replace(/\n/g, "");
  const binary = atob(normalized);
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

async function fetchRepoFileText(
  owner: string,
  repo: string,
  defaultBranch: string,
  filePath: string | null | undefined,
  auth: ResolvedGitHubApiAuth,
) {
  if (!filePath) return null;

  try {
    const payload = await fetchGitHubJson<{
      content?: string | null;
      encoding?: string | null;
      download_url?: string | null;
    }>(
      `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(filePath)}?ref=${encodeURIComponent(defaultBranch)}`,
      auth,
      owner,
      "repos.contents.get",
    );

    if (payload.encoding === "base64" && payload.content) {
      return decodeBase64Utf8(payload.content).slice(0, README_FETCH_LIMIT);
    }

    if (payload.download_url) {
      const response = await fetch(payload.download_url, {
        headers: auth.headers,
      });
      observeGitHubApiResponse({
        auth,
        endpointFamily: "raw.download",
        repoOwner: owner,
        response,
      });
      if (!response.ok) return null;
      return (await response.text()).slice(0, README_FETCH_LIMIT);
    }
  } catch {
    return null;
  }

  return null;
}

export async function fetchRootContents(
  owner: string,
  repo: string,
  defaultBranch: string,
  auth: ResolvedGitHubApiAuth,
) {
  const payload = await fetchGitHubJson<unknown>(
    `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents?ref=${encodeURIComponent(defaultBranch)}`,
    auth,
    owner,
    "repos.contents.root",
  );

  return z.array(githubContentSchema).parse(payload);
}

async function fetchDirectoryContents(
  owner: string,
  repo: string,
  defaultBranch: string,
  directoryPath: string,
  auth: ResolvedGitHubApiAuth,
) {
  try {
    const payload = await fetchGitHubJson<unknown>(
      `${GITHUB_API_BASE_URL}/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/contents/${encodeURIComponent(directoryPath)}?ref=${encodeURIComponent(defaultBranch)}`,
      auth,
      owner,
      "repos.contents.directory",
    );
    const parsed = z.array(githubContentSchema).safeParse(payload);
    return parsed.success ? parsed.data : [];
  } catch {
    return [];
  }
}

function shouldInspectDirectory(path: string, depth: number) {
  const normalized = path.toLowerCase();
  if (depth === 1) {
    return [
      "src",
      "app",
      "pages",
      "public",
      "dist",
      "build",
      "out",
      "server",
      "config",
      "routes",
      "islands",
    ].includes(normalized);
  }

  return [
    "src/app",
    "src/pages",
    "src/routes",
    "dist",
    "build",
    "out",
    "server",
    "config",
  ].includes(normalized);
}

/**
 * The host-specific I/O boundary `collectRepoHintContext` crawls through.
 * GitHub's default (built by `buildGitHubRepoHintFetchers`) resolves its own
 * auth internally; a Codeberg (or any future host's) caller supplies its own
 * bundle of unauthenticated fetchers instead — the BFS traversal, the
 * depth/directory bounds (`shouldInspectDirectory`), and the file-size
 * truncation (`README_FETCH_LIMIT`) live in `collectRepoHintContext` itself
 * and apply identically regardless of which fetchers are plugged in.
 */
export type RepoHintFetchers = {
  fetchRootContents: (
    owner: string,
    repo: string,
    defaultBranch: string,
  ) => Promise<GitHubContentEntry[]>;
  fetchDirectoryContents: (
    owner: string,
    repo: string,
    defaultBranch: string,
    directoryPath: string,
  ) => Promise<GitHubContentEntry[]>;
  fetchRepoFileText: (
    owner: string,
    repo: string,
    defaultBranch: string,
    filePath: string | null | undefined,
  ) => Promise<string | null>;
  fetchRepoLanguages: (
    owner: string,
    repo: string,
  ) => Promise<GitHubRepoLanguages>;
};

async function buildGitHubRepoHintFetchers(params: {
  env: Bindings;
  owner: string;
  repo: string;
  githubToken?: string;
}): Promise<RepoHintFetchers> {
  const githubAuth = await getGitHubPublicReadAuth({
    env: params.env,
    repoOwner: params.owner,
    repoName: params.repo,
    githubInstallationToken: params.githubToken,
    userAgent: ATO_USER_AGENT,
  });
  return {
    fetchRootContents: (owner, repo, defaultBranch) =>
      fetchRootContents(owner, repo, defaultBranch, githubAuth),
    fetchDirectoryContents: (owner, repo, defaultBranch, directoryPath) =>
      fetchDirectoryContents(
        owner,
        repo,
        defaultBranch,
        directoryPath,
        githubAuth,
      ),
    fetchRepoFileText: (owner, repo, defaultBranch, filePath) =>
      fetchRepoFileText(owner, repo, defaultBranch, filePath, githubAuth),
    fetchRepoLanguages: (owner, repo) =>
      fetchRepoLanguages(owner, repo, githubAuth),
  };
}

export async function collectRepoHintContext(params: {
  env: Bindings;
  owner: string;
  repo: string;
  repoData: GitHubPublicRepoModel;
  capsuleToml: GitHubCapsuleTomlProbeModel;
  githubToken?: string;
  /** Defaults to GitHub's own auth-resolving fetchers when omitted. */
  fetchers?: RepoHintFetchers;
}) {
  const fetchers =
    params.fetchers ??
    (await buildGitHubRepoHintFetchers({
      env: params.env,
      owner: params.owner,
      repo: params.repo,
      githubToken: params.githubToken,
    }));
  const rootContents = await fetchers.fetchRootContents(
    params.owner,
    params.repo,
    params.repoData.defaultBranch,
  );

  const inspectedEntries = new Map(
    rootContents.map((entry) => [entry.path, entry]),
  );
  const queue = rootContents
    .filter((entry) => entry.type === "dir")
    .map((entry) => ({ path: entry.path, depth: 1 }))
    .filter((entry) => shouldInspectDirectory(entry.path, entry.depth));
  const seenDirectories = new Set(queue.map((entry) => entry.path));

  while (queue.length > 0) {
    const nextDirectory = queue.shift();
    if (!nextDirectory) break;

    const contents = await fetchers.fetchDirectoryContents(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      nextDirectory.path,
    );

    for (const entry of contents) {
      inspectedEntries.set(entry.path, entry);
      if (
        entry.type === "dir" &&
        nextDirectory.depth < MAX_DIRECTORY_INSPECTION_DEPTH &&
        shouldInspectDirectory(entry.path, nextDirectory.depth + 1) &&
        !seenDirectories.has(entry.path)
      ) {
        seenDirectories.add(entry.path);
        queue.push({ path: entry.path, depth: nextDirectory.depth + 1 });
      }
    }
  }

  const inspectedContents = Array.from(inspectedEntries.values());
  const readme =
    rootContents.find(
      (entry) =>
        entry.type === "file" && /^README\.(md|mdx|txt)$/i.test(entry.name),
    ) ?? null;
  const packageJson =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "package.json",
    ) ?? null;
  const pyprojectToml =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "pyproject.toml",
    ) ?? null;
  const requirementsTxt =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "requirements.txt",
    ) ?? null;
  const uvLock =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "uv.lock",
    ) ?? null;
  const pythonVersionFile =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === ".python-version",
    ) ?? null;
  const runtimeTxt =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "runtime.txt",
    ) ?? null;
  const denoJson =
    rootContents.find(
      (entry) => entry.type === "file" && entry.name === "deno.json",
    ) ?? null;

  const [
    languages,
    readmeText,
    packageJsonText,
    pyprojectTomlText,
    requirementsText,
    uvLockText,
    pythonVersionText,
    runtimeTxtText,
    denoJsonText,
  ] = await Promise.all([
    fetchers.fetchRepoLanguages(params.owner, params.repo),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      readme?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      packageJson?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      pyprojectToml?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      requirementsTxt?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      uvLock?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      pythonVersionFile?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      runtimeTxt?.path,
    ),
    fetchers.fetchRepoFileText(
      params.owner,
      params.repo,
      params.repoData.defaultBranch,
      denoJson?.path,
    ),
  ]);

  return {
    repo: params.repoData,
    capsuleToml: params.capsuleToml,
    languages,
    rootContents,
    inspectedContents,
    readmeText,
    packageJsonText,
    pyprojectTomlText,
    requirementsText,
    uvLockText,
    pythonVersionText,
    runtimeTxtText,
    denoJsonText,
  } satisfies GitHubRepoHintContext;
}

export function createHintCacheKey(
  context: GitHubRepoHintContext,
  _env?: Bindings,
  /**
   * Must be included in the key: without it, a Codeberg repo and a
   * same-named GitHub repo would silently share (and serve each other) a
   * cached hint.
   */
  provider: GitProvider = "github",
) {
  const revision =
    context.repo.defaultBranchSha ||
    context.capsuleToml.sha ||
    context.repo.updatedAt ||
    context.repo.defaultBranch ||
    "head";
  return `${provider}:capsule-hint:${HINT_CACHE_VERSION}:rules:${context.repo.owner}:${context.repo.repo}:${revision}`;
}

export async function getCachedCapsuleHint(env: Bindings, cacheKey: string) {
  const cached = await env.PLAYGROUND_KV.get(cacheKey, "json");
  if (!cached) return null;
  const parsed = capsuleHintSchema.safeParse(cached);
  return parsed.success ? parsed.data : null;
}

export async function putCachedCapsuleHint(
  env: Bindings,
  cacheKey: string,
  hint: CapsuleHint,
) {
  await env.PLAYGROUND_KV.put(cacheKey, JSON.stringify(hint), {
    expirationTtl: HINT_CACHE_TTL_SECONDS,
  });
}

export function deepMergeHint(
  base: CapsuleHint,
  partial: CapsuleHintPartial,
): CapsuleHint {
  const targets = Array.isArray(partial.targets)
    ? partial.targets.map((target, index) => ({
        ...base.targets[index],
        ...target,
      }))
    : base.targets;

  return {
    ...base,
    ...partial,
    targets,
    packInclude: partial.packInclude ?? base.packInclude,
    packExclude: partial.packExclude ?? base.packExclude,
    requiredEnv: partial.requiredEnv ?? base.requiredEnv,
    warnings: partial.warnings ?? base.warnings,
    rationale: partial.rationale ?? base.rationale,
    evidence: partial.evidence ?? base.evidence,
    launchability: partial.launchability ?? base.launchability,
  };
}

export function shouldUseCachedHint(cachedHint: CapsuleHintPartial | null) {
  return cachedHint?.source === "rules";
}

type GenerateCapsuleHintResult = {
  hintContext: GitHubRepoHintContext;
  quickHint: CapsuleHint;
  finalHint: CapsuleHint;
  inferenceMode: "rules";
  repoContextProvider: string | null;
  evaluatedDraft: null;
  cacheKey: string;
  cached: boolean;
};

/** Build deterministic rule-extraction context without invoking a model. */
function buildSynthesizedRepoContext(context: GitHubRepoHintContext): {
  text: string;
  provider: string;
} {
  const sections: string[] = [];
  const treeLines = context.inspectedContents
    .map((entry) => `${entry.type === "dir" ? "d" : "f"} ${entry.path}`)
    .slice(0, 500);
  if (treeLines.length > 0) {
    sections.push(`# Repository file tree\n${treeLines.join("\n")}`);
  }
  const namedFiles: Array<[string, string | null]> = [
    ["README", context.readmeText],
    ["package.json", context.packageJsonText],
    ["pyproject.toml", context.pyprojectTomlText],
    ["requirements.txt", context.requirementsText],
    ["uv.lock", context.uvLockText],
    [".python-version", context.pythonVersionText],
    ["runtime.txt", context.runtimeTxtText],
    ["deno.json", context.denoJsonText],
  ];
  for (const [label, text] of namedFiles) {
    if (text) sections.push(`# ${label}\n${text}`);
  }
  return { text: sections.join("\n\n"), provider: "collected-context" };
}

async function resolveHintRepoContext(params: {
  env: Bindings;
  owner: string;
  repo: string;
  repoData: GitHubPublicRepoModel;
  githubToken?: string;
  provider: GitProvider;
  hintContext: GitHubRepoHintContext;
}): Promise<{ text: string; provider: string }> {
  if (params.provider !== "github") {
    return buildSynthesizedRepoContext(params.hintContext);
  }
  return resolveRepoContext({
    env: params.env,
    owner: params.owner,
    repo: params.repo,
    defaultBranch: params.repoData.defaultBranch,
    commitSha: params.repoData.defaultBranchSha ?? null,
    githubToken: params.githubToken,
    allowRepomix: false,
  });
}

export async function generateCapsuleHint(params: {
  env: Bindings;
  owner: string;
  repo: string;
  repoData: GitHubPublicRepoModel;
  capsuleToml: GitHubCapsuleTomlProbeModel;
  githubToken?: string;
  /** Defaults to "github"; pass "codeberg" (etc.) for a non-GitHub source. */
  provider?: GitProvider;
  /** Defaults to GitHub's own auth-resolving fetchers when omitted. */
  fetchers?: RepoHintFetchers;
}): Promise<GenerateCapsuleHintResult> {
  const provider = params.provider ?? "github";
  const hintContext = await collectRepoHintContext({
    env: params.env,
    owner: params.owner,
    repo: params.repo,
    repoData: params.repoData,
    capsuleToml: params.capsuleToml,
    githubToken: params.githubToken,
    fetchers: params.fetchers,
  });
  const baseQuickHint = buildQuickCapsuleHint(hintContext);
  const cacheKey = createHintCacheKey(hintContext, params.env, provider);

  let repoContextText = "";
  let repoContextProvider: string | null = null;
  const shouldFetchRuleBasedRepoContext =
    shouldFetchRepoContextForRuleBasedFacts({
      context: hintContext,
      quickHint: baseQuickHint,
    });
  if (shouldFetchRuleBasedRepoContext) {
    try {
      const repoContext = await resolveHintRepoContext({
        env: params.env,
        owner: params.owner,
        repo: params.repo,
        repoData: params.repoData,
        githubToken: params.githubToken,
        provider,
        hintContext,
      });
      repoContextText = repoContext.text;
      repoContextProvider = repoContext.provider;
    } catch (error) {
      console.warn("[github-hint] repo context fallback failed", error);
    }
  }

  const facts = extractFacts(hintContext, repoContextText);
  const quickHint = applyExtractedFactsToHint(baseQuickHint, facts);
  const cachedHint = await getCachedCapsuleHint(params.env, cacheKey);
  const reusableCachedHint = shouldUseCachedHint(cachedHint)
    ? cachedHint
    : null;
  if (reusableCachedHint) {
    return {
      hintContext,
      quickHint,
      finalHint: deepMergeHint(quickHint, reusableCachedHint),
      inferenceMode: "rules",
      repoContextProvider,
      evaluatedDraft: null,
      cacheKey,
      cached: true,
    };
  }

  return {
    hintContext,
    quickHint,
    finalHint: quickHint,
    inferenceMode: "rules",
    repoContextProvider,
    evaluatedDraft: null,
    cacheKey,
    cached: false,
  };
}

export async function generateCapsuleHintRetry(params: {
  env: Bindings;
  owner: string;
  repo: string;
  repoData: GitHubPublicRepoModel;
  capsuleToml: GitHubCapsuleTomlProbeModel;
  githubToken?: string;
  retryContext: RetryContext;
  provider?: GitProvider;
  fetchers?: RepoHintFetchers;
}) {
  const provider = params.provider ?? "github";
  const hintContext = await collectRepoHintContext({
    env: params.env,
    owner: params.owner,
    repo: params.repo,
    repoData: params.repoData,
    capsuleToml: params.capsuleToml,
    githubToken: params.githubToken,
    fetchers: params.fetchers,
  });
  const baseQuickHint = buildQuickCapsuleHint(hintContext);

  let repoContextText = "";
  let repoContextProvider: string | null = null;
  try {
    const repoContext = await resolveHintRepoContext({
      env: params.env,
      owner: params.owner,
      repo: params.repo,
      repoData: params.repoData,
      githubToken: params.githubToken,
      provider,
      hintContext,
    });
    repoContextText = repoContext.text;
    repoContextProvider = repoContext.provider;
  } catch (error) {
    console.warn("[github-hint] retry repo context fallback failed", error);
  }

  const facts = extractFacts(hintContext, repoContextText);
  const mergedHint = applyExtractedFactsToHint(baseQuickHint, facts);
  const quickHint = mergedHint;
  const finalHint: CapsuleHint = {
    ...mergedHint,
    packInclude: normalizePackInclude(hintContext, mergedHint.packInclude),
    requiredEnv: uniqueStrings(mergedHint.requiredEnv),
    warnings: uniqueStrings(mergedHint.warnings),
    rationale: uniqueStrings(mergedHint.rationale),
    evidence: uniqueStrings(mergedHint.evidence).slice(0, 8),
    launchability: mergedHint.launchability ?? inferLaunchability(mergedHint),
  };

  return {
    hintContext,
    quickHint,
    finalHint,
    inferenceMode: "rules" as const,
    repoContextProvider,
    retryable:
      finalHint.launchability !== "manual_review" &&
      renderCapsuleHintToml(finalHint).trim() !==
        params.retryContext.previousToml.trim(),
  };
}

export async function* streamCapsuleHintEnrichment(params: {
  env: Bindings;
  context: GitHubRepoHintContext;
  quickHint: CapsuleHint;
  provider?: GitProvider;
}): AsyncGenerator<CapsuleHint, CapsuleHint, void> {
  const provider = params.provider ?? "github";
  try {
    const repoContext = await resolveHintRepoContext({
      env: params.env,
      owner: params.context.repo.owner,
      repo: params.context.repo.repo,
      repoData: params.context.repo,
      provider,
      hintContext: params.context,
    });
    const facts = extractFacts(params.context, repoContext.text);
    const finalHint = applyExtractedFactsToHint(params.quickHint, facts);
    if (JSON.stringify(finalHint) !== JSON.stringify(params.quickHint)) {
      yield finalHint;
    }
    return finalHint;
  } catch (error) {
    console.warn("[github-hint] rule enrichment failed", error);
    return params.quickHint;
  }
}
