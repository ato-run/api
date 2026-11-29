import type { Bindings } from "../bindings";

const GITHUB_API_BASE = "https://api.github.com";

export type GitHubInstallation = {
  id: number;
  account: {
    id: number;
    login: string;
    type: string;
  };
  repository_selection?: "all" | "selected";
  suspended_at?: string | null;
};

export type GitHubInstallationRepository = {
  id: number;
  name: string;
  full_name: string;
  private: boolean;
  html_url: string;
  default_branch: string;
  owner: {
    id: number;
    login: string;
    type: string;
  };
};

export type BootstrapWorkflowResult = {
  branch: string;
  pullRequestNumber: number;
  pullRequestUrl: string;
  workflowPath: string;
};

type GitHubAppConfig = {
  appId: string;
  appSlug: string;
  privateKeyPem: string;
};

function normalizePrivateKey(value: string): string {
  const unescaped = value.replace(/\\n/g, "\n").trim();
  if (
    (unescaped.startsWith('"') && unescaped.endsWith('"')) ||
    (unescaped.startsWith("'") && unescaped.endsWith("'"))
  ) {
    return unescaped.slice(1, -1).trim();
  }
  return unescaped;
}

function getGitHubAppConfig(env: Bindings): GitHubAppConfig {
  if (
    !env.GITHUB_APP_ID ||
    !env.GITHUB_APP_SLUG ||
    !env.GITHUB_APP_PRIVATE_KEY
  ) {
    throw new Error(
      "GitHub App is not configured. Set GITHUB_APP_ID, GITHUB_APP_SLUG, and GITHUB_APP_PRIVATE_KEY.",
    );
  }
  return {
    appId: env.GITHUB_APP_ID,
    appSlug: env.GITHUB_APP_SLUG,
    privateKeyPem: normalizePrivateKey(env.GITHUB_APP_PRIVATE_KEY),
  };
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function base64UrlEncodeString(value: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(value));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.byteLength;
  }
  return out;
}

function encodeDerLength(length: number): Uint8Array {
  if (length < 128) return Uint8Array.of(length);

  const octets: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    octets.unshift(remaining & 0xff);
    remaining = remaining >> 8;
  }
  return Uint8Array.of(0x80 | octets.length, ...octets);
}

function encodeDer(tag: number, value: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(tag), encodeDerLength(value.byteLength), value);
}

function decodePemToDer(
  pem: string,
): { label: string; der: Uint8Array } {
  const match = pem.match(
    /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]+?)-----END \1-----/,
  );
  const label = match?.[1]?.trim() ?? "PRIVATE KEY";
  const body = (match?.[2] ?? pem).replace(/\s+/g, "");

  if (!body || !/^[A-Za-z0-9+/=]+$/.test(body)) {
    throw new Error(
      "Invalid GitHub App private key format. Use PEM PRIVATE KEY or RSA PRIVATE KEY.",
    );
  }

  let raw: string;
  try {
    raw = atob(body);
  } catch {
    throw new Error(
      "Invalid GitHub App private key encoding. Ensure PEM content is base64 encoded.",
    );
  }

  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i);
  }
  return { label, der: bytes };
}

const RSA_ALGORITHM_IDENTIFIER = Uint8Array.of(
  0x30,
  0x0d,
  0x06,
  0x09,
  0x2a,
  0x86,
  0x48,
  0x86,
  0xf7,
  0x0d,
  0x01,
  0x01,
  0x01,
  0x05,
  0x00,
);

function wrapPkcs1RsaToPkcs8(pkcs1: Uint8Array): Uint8Array {
  const version = Uint8Array.of(0x02, 0x01, 0x00);
  const privateKey = encodeDer(0x04, pkcs1);
  return encodeDer(
    0x30,
    concatBytes(version, RSA_ALGORITHM_IDENTIFIER, privateKey),
  );
}

function pemToPkcs8Bytes(pem: string): Uint8Array {
  const { label, der } = decodePemToDer(pem);
  if (label === "PRIVATE KEY") {
    return der;
  }
  if (label === "RSA PRIVATE KEY") {
    return wrapPkcs1RsaToPkcs8(der);
  }
  throw new Error(
    `Unsupported GitHub App private key type: ${label}. Use PRIVATE KEY or RSA PRIVATE KEY.`,
  );
}

export const __githubAppInternals = {
  normalizePrivateKey,
  decodePemToDer,
  pemToPkcs8Bytes,
  wrapPkcs1RsaToPkcs8,
};

async function createGitHubAppJwt(env: Bindings): Promise<string> {
  const config = getGitHubAppConfig(env);
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "RS256", typ: "JWT" };
  const payload = {
    iat: now - 60,
    exp: now + 9 * 60,
    iss: config.appId,
  };
  const encodedHeader = base64UrlEncodeString(JSON.stringify(header));
  const encodedPayload = base64UrlEncodeString(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const pkcs8 = pemToPkcs8Bytes(config.privateKeyPem);
  const pkcs8Buffer = pkcs8.buffer.slice(
    pkcs8.byteOffset,
    pkcs8.byteOffset + pkcs8.byteLength,
  ) as ArrayBuffer;
  const key = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8Buffer,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256",
    },
    false,
    ["sign"],
  );
  const signatureBuffer = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    key,
    new TextEncoder().encode(signingInput),
  );
  const signature = base64UrlEncodeBytes(new Uint8Array(signatureBuffer));
  return `${signingInput}.${signature}`;
}

function githubAuthHeaders(jwt: string): HeadersInit {
  return {
    Authorization: `Bearer ${jwt}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "ato-store-github-app",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

function githubInstallationHeaders(token: string): HeadersInit {
  return {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "ato-store-github-app",
    "X-GitHub-Api-Version": "2022-11-28",
  };
}

export function getGitHubAppInstallUrl(env: Bindings, state?: string): string {
  const config = getGitHubAppConfig(env);
  const url = new URL(
    `https://github.com/apps/${encodeURIComponent(config.appSlug)}/installations/new`,
  );
  if (state) {
    url.searchParams.set("state", state);
  }
  return url.toString();
}

export async function fetchGitHubInstallation(
  env: Bindings,
  installationId: number,
): Promise<GitHubInstallation> {
  const jwt = await createGitHubAppJwt(env);
  const response = await fetch(
    `${GITHUB_API_BASE}/app/installations/${installationId}`,
    {
      headers: githubAuthHeaders(jwt),
    },
  );
  if (!response.ok) {
    throw new Error(`GitHub installation lookup failed (${response.status})`);
  }
  return (await response.json()) as GitHubInstallation;
}

export async function createGitHubInstallationToken(
  env: Bindings,
  installationId: number,
): Promise<string> {
  const jwt = await createGitHubAppJwt(env);
  const response = await fetch(
    `${GITHUB_API_BASE}/app/installations/${installationId}/access_tokens`,
    {
      method: "POST",
      headers: {
        ...githubAuthHeaders(jwt),
        "Content-Type": "application/json",
      },
      body: "{}",
    },
  );
  if (!response.ok) {
    throw new Error(
      `GitHub installation token creation failed (${response.status})`,
    );
  }
  const payload = (await response.json()) as { token?: string };
  if (!payload.token) {
    throw new Error("GitHub installation token response is missing token");
  }
  return payload.token;
}

export async function listGitHubInstallationRepositories(
  env: Bindings,
  installationId: number,
): Promise<{
  totalCount: number;
  repositories: GitHubInstallationRepository[];
}> {
  const token = await createGitHubInstallationToken(env, installationId);

  const repositories: GitHubInstallationRepository[] = [];
  let page = 1;
  let totalCount = 0;

  // 100件ページングで最大10ページまで取得（上限 1000 件）
  while (page <= 10) {
    const response = await fetch(
      `${GITHUB_API_BASE}/installation/repositories?per_page=100&page=${page}`,
      {
        headers: githubInstallationHeaders(token),
      },
    );

    if (!response.ok) {
      throw new Error(
        `GitHub installation repositories lookup failed (${response.status})`,
      );
    }

    const payload = (await response.json()) as {
      total_count?: number;
      repositories?: GitHubInstallationRepository[];
    };

    const pageRepositories = payload.repositories ?? [];
    totalCount = payload.total_count ?? totalCount;
    repositories.push(...pageRepositories);

    if (pageRepositories.length < 100) break;
    if (totalCount > 0 && repositories.length >= totalCount) break;
    page += 1;
  }

  return {
    totalCount,
    repositories,
  };
}

function sanitizeYamlValue(value: string): string {
  return value.replace(/[^a-z0-9_-]/g, "-").replace(/^-+|-+$/g, "");
}

function buildWorkflowTemplate(capsuleSlug: string): string {
  const safeSlug = sanitizeYamlValue(capsuleSlug);
  return `name: Capsule Build
on:
  push:
    tags:
      - "v*"
  workflow_dispatch:

permissions:
  contents: read
  id-token: write

jobs:
  publish:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Build and publish capsule
        uses: capsule-dev/capsule-build-action@v1
        with:
          capsule_slug: ${safeSlug}
`;
}

async function githubApiRequest<T>(params: {
  method: "GET" | "POST" | "PUT";
  token: string;
  path: string;
  body?: unknown;
  allowedStatus?: number[];
}): Promise<{ status: number; payload: T | null }> {
  const response = await fetch(`${GITHUB_API_BASE}${params.path}`, {
    method: params.method,
    headers: {
      ...githubInstallationHeaders(params.token),
      ...(params.body ? { "Content-Type": "application/json" } : {}),
    },
    body: params.body ? JSON.stringify(params.body) : undefined,
  });

  const allowed = params.allowedStatus ?? [200, 201];
  if (!allowed.includes(response.status)) {
    throw new Error(`GitHub API request failed (${response.status})`);
  }

  if (response.status === 204) {
    return { status: response.status, payload: null };
  }
  return {
    status: response.status,
    payload: (await response.json()) as T,
  };
}

export async function dispatchGitHubWorkflow(params: {
  env: Bindings;
  installationId: number;
  owner: string;
  repo: string;
  workflowId: string;
  ref: string;
}): Promise<void> {
  const token = await createGitHubInstallationToken(
    params.env,
    params.installationId,
  );
  await githubApiRequest({
    method: "POST",
    token,
    path: `/repos/${encodeURIComponent(params.owner)}/${encodeURIComponent(params.repo)}/actions/workflows/${encodeURIComponent(params.workflowId)}/dispatches`,
    body: {
      ref: params.ref,
    },
    allowedStatus: [204],
  });
}

export async function bootstrapGitHubWorkflowPullRequest(params: {
  env: Bindings;
  installationId: number;
  owner: string;
  repo: string;
  defaultBranch?: string;
  capsuleSlug: string;
}): Promise<BootstrapWorkflowResult> {
  const token = await createGitHubInstallationToken(
    params.env,
    params.installationId,
  );

  const repoPayload = await githubApiRequest<{
    default_branch: string;
  }>({
    method: "GET",
    token,
    path: `/repos/${params.owner}/${params.repo}`,
  });

  const defaultBranch = params.defaultBranch || repoPayload.payload?.default_branch;
  if (!defaultBranch) {
    throw new Error("GitHub repository default branch could not be resolved");
  }

  const refPayload = await githubApiRequest<{
    object: { sha: string };
  }>({
    method: "GET",
    token,
    path: `/repos/${params.owner}/${params.repo}/git/ref/heads/${encodeURIComponent(defaultBranch)}`,
  });
  const baseSha = refPayload.payload?.object?.sha;
  if (!baseSha) {
    throw new Error("GitHub default branch reference SHA could not be resolved");
  }

  const branch = `ato/bootstrap-capsule-${Date.now().toString(36)}`;
  await githubApiRequest({
    method: "POST",
    token,
    path: `/repos/${params.owner}/${params.repo}/git/refs`,
    body: {
      ref: `refs/heads/${branch}`,
      sha: baseSha,
    },
    allowedStatus: [201],
  });

  const workflowPath = ".github/workflows/capsule-build.yml";
  let existingSha: string | undefined;
  try {
    const existingFile = await githubApiRequest<{ sha?: string }>({
      method: "GET",
      token,
      path: `/repos/${params.owner}/${params.repo}/contents/${workflowPath}?ref=${encodeURIComponent(branch)}`,
      allowedStatus: [200],
    });
    existingSha = existingFile.payload?.sha;
  } catch {
    existingSha = undefined;
  }

  const workflowContent = buildWorkflowTemplate(params.capsuleSlug);
  await githubApiRequest({
    method: "PUT",
    token,
    path: `/repos/${params.owner}/${params.repo}/contents/${workflowPath}`,
    body: {
      message: "chore(ato): bootstrap ato build workflow",
      content: btoa(workflowContent),
      branch,
      ...(existingSha ? { sha: existingSha } : {}),
    },
    allowedStatus: [200, 201],
  });

  const pull = await githubApiRequest<{
    number: number;
    html_url: string;
  }>({
    method: "POST",
    token,
    path: `/repos/${params.owner}/${params.repo}/pulls`,
    body: {
      title: "chore: bootstrap ato build workflow",
      head: branch,
      base: defaultBranch,
      body: "This PR bootstraps the Capsule build workflow using `capsule-dev/capsule-build-action@v1`.",
    },
    allowedStatus: [201],
  });

  if (!pull.payload?.number || !pull.payload.html_url) {
    throw new Error("GitHub pull request response is invalid");
  }

  return {
    branch,
    pullRequestNumber: pull.payload.number,
    pullRequestUrl: pull.payload.html_url,
    workflowPath,
  };
}
