export const RUNNER_ARTIFACT_PLATFORMS = ["linux-x86_64"] as const;

/** The object key a Runner build lives under: content-addressed, never reused. */
export function runnerArtifactKey(platform: string, sha256: string): string {
  return `infra/runner-artifacts/${platform}/${sha256}/runner`;
}
