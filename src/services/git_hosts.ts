import { z } from "zod";

/**
 * Small shared allowlist for the public repo-intake surfaces
 * (`/v1/github/*`, `/v1/codeberg/*`, `ato.run/<host>/:owner/:repo`).
 *
 * This is deliberately NOT a generic multi-provider plugin system — it's a
 * lookup table plus one hardened validator, reused by both hosts so the two
 * routers don't drift. Capability flags exist so generalized call sites can
 * check `config.supportsX` instead of silently calling an endpoint the host
 * doesn't have.
 */
export type GitProvider = "github" | "codeberg";

export type GitHostConfig = {
  provider: GitProvider;
  host: string;
  apiBase: string;
  webUrl(owner: string, repo: string): string;
  cloneUrl(owner: string, repo: string): string;
  /** GitHub App-installation-gated private repo access. */
  supportsAuthenticatedRepo: boolean;
  /** `capsule://<host>/owner/repo` desktop deep link (CLI-side parser support). */
  supportsDesktopDeepLink: boolean;
  /** Branch-picker endpoint (`/repos/:owner/:repo/ref`), only consumed by store_apply today. */
  supportsBranchSelection: boolean;
};

export const GIT_HOST_ALLOWLIST: Record<string, GitHostConfig> = {
  "github.com": {
    provider: "github",
    host: "github.com",
    apiBase: "https://api.github.com",
    webUrl: (owner, repo) => `https://github.com/${owner}/${repo}`,
    cloneUrl: (owner, repo) => `https://github.com/${owner}/${repo}.git`,
    supportsAuthenticatedRepo: true,
    supportsDesktopDeepLink: true,
    supportsBranchSelection: true,
  },
  "codeberg.org": {
    provider: "codeberg",
    host: "codeberg.org",
    apiBase: "https://codeberg.org/api/v1",
    webUrl: (owner, repo) => `https://codeberg.org/${owner}/${repo}`,
    cloneUrl: (owner, repo) => `https://codeberg.org/${owner}/${repo}.git`,
    supportsAuthenticatedRepo: false,
    supportsDesktopDeepLink: false,
    supportsBranchSelection: false,
  },
};

export function getGitHostConfig(host: string): GitHostConfig | null {
  return GIT_HOST_ALLOWLIST[host.toLowerCase()] ?? null;
}

export function getGitHostConfigByProvider(provider: GitProvider): GitHostConfig {
  const config = Object.values(GIT_HOST_ALLOWLIST).find(
    (entry) => entry.provider === provider,
  );
  if (!config) throw new Error(`Unknown git provider: ${provider}`);
  return config;
}

/**
 * Owner/repo path-segment schema shared by every host's `/repos/:owner/:repo`
 * route. The charset alone does NOT reject a literal `.` or `..` segment
 * (every character in `..` is individually allowed by the class), so a
 * `..` path-traversal-shaped segment is rejected via an explicit refinement
 * rather than relying on the regex alone.
 */
const ownerRepoSegment = (label: string) =>
  z
    .string()
    .min(1)
    .max(100)
    .regex(/^[A-Za-z0-9_.-]+$/, `Invalid ${label}`)
    .refine((value) => value !== "." && value !== "..", `Invalid ${label}`);

export const ownerRepoSchema = z.object({
  owner: ownerRepoSegment("owner"),
  repo: ownerRepoSegment("repository name"),
});
