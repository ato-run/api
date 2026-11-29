import type { Bindings } from "../../bindings";
import type { FormationSourceV1 } from "../formation/contract_v1";
import { githubUrlSchema } from "../github_repository_input";
import {
  fetchGitHubRepo,
  fetchDefaultBranchHead,
} from "../github_repo_resolve";
import { checkRepoInspectionRateLimit } from "../rate_limit";
import { SourceServiceError } from "./errors";

/** Same bounded public-only resolver for creation and physical intake. */
export async function resolvePublicGithubSource(
  env: Bindings,
  userId: string,
  github: { url: string; ref?: string; subdirectory: string },
): Promise<Extract<FormationSourceV1, { kind: "git_hub" }>> {
  const quota = await checkRepoInspectionRateLimit(
    env.DB,
    "github-source",
    `user:${userId}`,
    Date.now(),
  );
  if (!quota.allowed)
    throw new SourceServiceError("rate_limited", 429, {
      reset_at: quota.resetAt,
    });
  const repo = githubUrlSchema.parse(github.url);
  let metadata: Awaited<ReturnType<typeof fetchGitHubRepo>>;
  let head: Awaited<ReturnType<typeof fetchDefaultBranchHead>>;
  try {
    metadata = await fetchGitHubRepo(repo.owner, repo.repo, env, undefined, {
      boundedPublicSource: true,
    });
    if (!metadata.ok)
      throw new SourceServiceError(
        metadata.response.error,
        metadata.response.status === 404 ? 404 : 503,
      );
    if (
      metadata.payload.private !== false ||
      (metadata.payload.visibility !== undefined &&
        metadata.payload.visibility !== "public") ||
      metadata.payload.disabled ||
      metadata.payload.archived
    )
      throw new SourceServiceError("github_source_not_eligible", 409);
    const requestedRef = github.ref ?? metadata.payload.default_branch?.trim();
    if (
      !requestedRef ||
      requestedRef.length > 256 ||
      /[\x00-\x20\x7f\\]/.test(requestedRef)
    )
      throw new SourceServiceError("github_ref_invalid");
    head = await fetchDefaultBranchHead(
      repo.owner,
      repo.repo,
      requestedRef,
      env,
      undefined,
      { boundedPublicSource: true },
    );
    if (!head.ok)
      throw new SourceServiceError(
        head.response.error,
        head.response.status === 404 ? 404 : 503,
      );
    if (!/^[0-9a-f]{40}$/i.test(head.payload.sha))
      throw new SourceServiceError("github_commit_unresolved", 409);
    if (
      github.ref &&
      /^[0-9a-f]{40}$/i.test(github.ref) &&
      github.ref.toLowerCase() !== head.payload.sha.toLowerCase()
    )
      throw new SourceServiceError("github_commit_mismatch", 409);
    return {
      kind: "git_hub",
      owner: repo.owner.toLowerCase(),
      repository: repo.repo.toLowerCase(),
      requested_ref: requestedRef,
      resolved_commit_sha: head.payload.sha.toLowerCase(),
      subdirectory: github.subdirectory,
    };
  } catch (error) {
    if (error instanceof SourceServiceError) throw error;
    throw new SourceServiceError("github_source_unavailable", 503);
  }
}
