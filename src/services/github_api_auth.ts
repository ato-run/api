import { and, desc, eq } from "drizzle-orm";

import type { Bindings } from "../bindings";
import { createDb } from "../db";
import { githubAppInstallations } from "../db/schema";
import { createGitHubInstallationToken } from "./github_app";

const GITHUB_ACCEPT = "application/vnd.github+json";
const GITHUB_API_VERSION = "2022-11-28";
const INSTALLATION_TOKEN_TTL_MS = 50 * 60 * 1000;

export type GitHubApiAuthKind =
  | "installation"
  | "oauth_app"
  | "anonymous"
  | "legacy_sync_token";

export type GitHubApiCapability = {
  canReadPrivate: boolean;
  canReadUninstalledPublic: boolean;
  canWriteContents: boolean;
};

export type ResolvedGitHubApiAuth = {
  kind: GitHubApiAuthKind;
  token?: string;
  headers: Record<string, string>;
  rateLimitBucketKey: string;
  capabilities: GitHubApiCapability;
};

type VisibilityIntent = "public_only" | "repo_access";

type ResolveGitHubApiAuthParams = {
  env: Pick<
    Bindings,
    | "DB"
    | "GITHUB_APP_ID"
    | "GITHUB_APP_SLUG"
    | "GITHUB_APP_PRIVATE_KEY"
    | "GITHUB_CLIENT_ID"
    | "GITHUB_CLIENT_SECRET"
    | "GITHUB_OAUTH_CLIENT_ID"
    | "GITHUB_OAUTH_CLIENT_SECRET"
    | "GITHUB_SYNC_TOKEN"
  >;
  repoOwner: string;
  repoName?: string;
  visibilityIntent: VisibilityIntent;
  publisherId?: string;
  githubInstallationToken?: string;
  userAgent: string;
};

type InstallationTokenCacheEntry = {
  token: string;
  expiresAt: number;
};

const installationTokenCache = new Map<number, InstallationTokenCacheEntry>();

function buildBaseHeaders(userAgent: string) {
  return {
    Accept: GITHUB_ACCEPT,
    "User-Agent": userAgent,
    "X-GitHub-Api-Version": GITHUB_API_VERSION,
  };
}

function buildBearerHeaders(userAgent: string, token: string) {
  return {
    ...buildBaseHeaders(userAgent),
    Authorization: `Bearer ${token}`,
  };
}

function buildBasicHeaders(userAgent: string, clientId: string, clientSecret: string) {
  return {
    ...buildBaseHeaders(userAgent),
    Authorization: `Basic ${btoa(`${clientId}:${clientSecret}`)}`,
  };
}

function resolveOAuthAppCredentials(
  env: ResolveGitHubApiAuthParams["env"],
): { clientId: string; clientSecret: string } | null {
  if (env.GITHUB_CLIENT_ID && env.GITHUB_CLIENT_SECRET) {
    return {
      clientId: env.GITHUB_CLIENT_ID,
      clientSecret: env.GITHUB_CLIENT_SECRET,
    };
  }

  if (env.GITHUB_OAUTH_CLIENT_ID && env.GITHUB_OAUTH_CLIENT_SECRET) {
    return {
      clientId: env.GITHUB_OAUTH_CLIENT_ID,
      clientSecret: env.GITHUB_OAUTH_CLIENT_SECRET,
    };
  }

  return null;
}

async function findInstallationForOwner(params: {
  env: ResolveGitHubApiAuthParams["env"];
  repoOwner: string;
  publisherId?: string;
}) {
  if (!("DB" in params.env) || !params.env.DB) {
    return null;
  }
  const db = createDb(params.env.DB);
  const owner = params.repoOwner.trim().toLowerCase();

  const whereClause = params.publisherId
    ? and(
        eq(githubAppInstallations.accountLogin, owner),
        eq(githubAppInstallations.publisherId, params.publisherId),
        eq(githubAppInstallations.status, "active"),
      )
    : and(
        eq(githubAppInstallations.accountLogin, owner),
        eq(githubAppInstallations.status, "active"),
      );

  const rows = await db
    .select({
      installationId: githubAppInstallations.installationId,
      publisherId: githubAppInstallations.publisherId,
      accountLogin: githubAppInstallations.accountLogin,
      updatedAt: githubAppInstallations.updatedAt,
    })
    .from(githubAppInstallations)
    .where(whereClause)
    .orderBy(desc(githubAppInstallations.updatedAt))
    .limit(1);

  return rows[0] ?? null;
}

function getCachedInstallationToken(installationId: number) {
  const cached = installationTokenCache.get(installationId);
  if (!cached) return null;
  if (cached.expiresAt <= Date.now()) {
    installationTokenCache.delete(installationId);
    return null;
  }
  return cached.token;
}

function setCachedInstallationToken(installationId: number, token: string) {
  installationTokenCache.set(installationId, {
    token,
    expiresAt: Date.now() + INSTALLATION_TOKEN_TTL_MS,
  });
}

export async function getGitHubInstallationTokenForOwner(
  params: Omit<ResolveGitHubApiAuthParams, "visibilityIntent" | "githubInstallationToken">,
): Promise<{ installationId: number; token: string } | null> {
  const installation = await findInstallationForOwner({
    env: params.env,
    repoOwner: params.repoOwner,
    publisherId: params.publisherId,
  });
  if (!installation) return null;

  const cached = getCachedInstallationToken(installation.installationId);
  if (cached) {
    return {
      installationId: installation.installationId,
      token: cached,
    };
  }

  const token = await createGitHubInstallationToken(
    params.env as Bindings,
    installation.installationId,
  );
  setCachedInstallationToken(installation.installationId, token);
  return {
    installationId: installation.installationId,
    token,
  };
}

export async function resolveGitHubApiAuth(
  params: ResolveGitHubApiAuthParams,
): Promise<ResolvedGitHubApiAuth> {
  if (params.githubInstallationToken) {
    return {
      kind: "installation",
      token: params.githubInstallationToken,
      headers: buildBearerHeaders(params.userAgent, params.githubInstallationToken),
      rateLimitBucketKey: `installation:explicit:${params.repoOwner.toLowerCase()}`,
      capabilities: {
        canReadPrivate: true,
        canReadUninstalledPublic: true,
        canWriteContents: true,
      },
    };
  }

  try {
    if ("DB" in params.env && params.env.DB) {
      const installation = await getGitHubInstallationTokenForOwner({
        env: params.env,
        repoOwner: params.repoOwner,
        repoName: params.repoName,
        publisherId: params.publisherId,
        userAgent: params.userAgent,
      });
      if (installation) {
        return {
          kind: "installation",
          token: installation.token,
          headers: buildBearerHeaders(params.userAgent, installation.token),
          rateLimitBucketKey: `installation:${installation.installationId}`,
          capabilities: {
            canReadPrivate: true,
            canReadUninstalledPublic: true,
            canWriteContents: true,
          },
        };
      }
    }
  } catch (error) {
    console.warn(
      `[github-auth] installation token resolution failed for ${params.repoOwner}/${params.repoName || ""}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  const oauthAppCredentials =
    params.visibilityIntent === "public_only"
      ? resolveOAuthAppCredentials(params.env)
      : null;

  if (oauthAppCredentials) {
    return {
      kind: "oauth_app",
      token: oauthAppCredentials.clientId,
      headers: buildBasicHeaders(
        params.userAgent,
        oauthAppCredentials.clientId,
        oauthAppCredentials.clientSecret,
      ),
      rateLimitBucketKey: `oauth_app:${oauthAppCredentials.clientId}`,
      capabilities: {
        canReadPrivate: false,
        canReadUninstalledPublic: true,
        canWriteContents: false,
      },
    };
  }

  if (params.env.GITHUB_SYNC_TOKEN) {
    return {
      kind: "legacy_sync_token",
      token: params.env.GITHUB_SYNC_TOKEN,
      headers: buildBearerHeaders(params.userAgent, params.env.GITHUB_SYNC_TOKEN),
      rateLimitBucketKey: "legacy_sync_token",
      capabilities: {
        canReadPrivate: true,
        canReadUninstalledPublic: true,
        canWriteContents: false,
      },
    };
  }

  return {
    kind: "anonymous",
    headers: buildBaseHeaders(params.userAgent),
    rateLimitBucketKey: "anonymous",
    capabilities: {
      canReadPrivate: false,
      canReadUninstalledPublic: false,
      canWriteContents: false,
    },
  };
}

export async function getGitHubPublicReadAuth(
  params: Omit<ResolveGitHubApiAuthParams, "visibilityIntent">,
) {
  return resolveGitHubApiAuth({
    ...params,
    visibilityIntent: "public_only",
  });
}

export function observeGitHubApiResponse(params: {
  auth: ResolvedGitHubApiAuth;
  endpointFamily: string;
  repoOwner: string;
  response: Response;
}) {
  const remaining = params.response.headers.get("x-ratelimit-remaining");
  const reset = params.response.headers.get("x-ratelimit-reset");
  const message =
    `[github-api] auth_kind=${params.auth.kind} endpoint_family=${params.endpointFamily} ` +
    `repo_owner=${params.repoOwner.toLowerCase()} status=${params.response.status} ` +
    `x_ratelimit_remaining=${remaining ?? "-"} x_ratelimit_reset=${reset ?? "-"}`;

  if (params.auth.kind === "anonymous") {
    console.warn(message);
    return;
  }

  if (
    params.response.status >= 500 ||
    (params.response.status === 403 && remaining === "0") ||
    (params.auth.kind === "installation" &&
      (params.response.status === 403 || params.response.status === 404))
  ) {
    console.warn(message);
    return;
  }

  if (params.auth.kind === "oauth_app" && params.response.status === 403) {
    console.warn(message);
    return;
  }

  console.info(message);
}
