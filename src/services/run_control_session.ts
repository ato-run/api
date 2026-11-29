import type { Bindings } from "../bindings";
import { signCompactHmac } from "./compact_hmac";
import { deriveRunnerControlVerificationKey } from "./run_control_keys";

const RUN_CONTROL_PATH = "/.well-known/ato/control";

export function controlUrlForBaseUrl(baseUrl: string): string | null {
  try {
    const url = new URL(baseUrl);
    if (
      (url.protocol !== "http:" && url.protocol !== "https:") ||
      url.username ||
      url.password
    ) {
      return null;
    }
    url.pathname = RUN_CONTROL_PATH;
    url.search = "";
    url.hash = "";
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    return url.toString();
  } catch {
    return null;
  }
}

export function controlUrlForRun(urlsJson: string): string | null {
  let urls: unknown;
  try {
    urls = JSON.parse(urlsJson) as unknown;
  } catch {
    return null;
  }
  if (!Array.isArray(urls)) return null;
  // Prefer the authenticated app-proxy URL. Activation deliberately removes
  // the raw Runner `ready` URL from client projections; the proxy multiplexes
  // this reserved path to the same Runner without exposing its origin.
  const ready = urls.find(
    (value): value is { kind: unknown; url: unknown } =>
      value !== null &&
      typeof value === "object" &&
      !Array.isArray(value) &&
      "kind" in value &&
      "url" in value &&
      ((value as { kind: unknown }).kind === "app" ||
        (value as { kind: unknown }).kind === "surface" ||
        (value as { kind: unknown }).kind === "ready") &&
      typeof (value as { url: unknown }).url === "string",
  );
  if (!ready) return null;
  return controlUrlForBaseUrl((ready as { url: string }).url);
}

export async function mintRunControlCredential(
  env: Bindings,
  input: {
    sessionId: string;
    runId: string;
    leaseId: string;
    runnerId: string;
    protocol: string;
    port: string;
    lifetimeSeconds: number;
    nowSeconds?: number;
  },
): Promise<{ credential: string; expiresAt: string }> {
  const rootSecret = env.RUN_CONTROL_SESSION_ROOT_SECRET;
  if (!rootSecret || rootSecret.length < 32) {
    throw new Error("Run control session root is unavailable");
  }
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const verificationKey = await deriveRunnerControlVerificationKey(
    rootSecret,
    input.runnerId,
  );
  const expiresAtSeconds = now + input.lifetimeSeconds;
  const credential = await signCompactHmac(verificationKey, {
    v: 1,
    session_id: input.sessionId,
    run_id: input.runId,
    lease_id: input.leaseId,
    runner_id: input.runnerId,
    protocol: input.protocol,
    port: input.port,
    expires_at: expiresAtSeconds,
  });
  return {
    credential,
    expiresAt: new Date(expiresAtSeconds * 1000).toISOString(),
  };
}

/**
 * HTTP proxy-origin assertion — the proof a Runner's slot ingress uses to
 * tell "the app proxy already authenticated and authorized this request" from
 * a direct hit on the slot hostname. The slot port is reachable from the
 * internet through the runner's ingress (Caddy/tunnel), so without this the
 * instance host's auth boundary is bypassable by dialling the slot host
 * directly.
 *
 * Same compact-HMAC envelope and the same per-runner derived key as the
 * Run-control credential: one key, two scoped protocols. Claims are bound to
 * (run_id, lease_id, runner_id); the Runner's gate verifies all three against
 * the lease it is serving plus expiry. There is no replay cache: one
 * assertion lives at most TTL seconds and only ever opens the Run it names.
 *
 * The header is minted per proxied request, never persisted, and the app
 * proxy strips any client-supplied copy before it can be injected.
 */
export const RUN_HTTP_ASSERTION_HEADER = "x-ato-run-assertion";
export const RUN_HTTP_ASSERTION_TTL_SECONDS = 60;

/**
 * Mint one short-lived HTTP proxy assertion for (run, lease, runner).
 *
 * Returns `null` when the control plane has no Run-control root secret.
 * Callers MUST treat that as a refusal for any Runner with a public ingress
 * (see resolveRunnerForwardAssertion in ./runner_ingress_scope): such a
 * Runner's slot host is reachable from the internet, so forwarding without
 * the header would bypass its gate. Only a self-host Runner with no public
 * ingress may be dialled without it.
 */
export async function mintRunnerHttpAssertion(
  env: Bindings,
  input: {
    runId: string;
    leaseId: string;
    runnerId: string;
    nowSeconds?: number;
  },
): Promise<string | null> {
  const rootSecret = env.RUN_CONTROL_SESSION_ROOT_SECRET;
  if (!rootSecret || rootSecret.length < 32) return null;
  const verificationKey = await deriveRunnerControlVerificationKey(
    rootSecret,
    input.runnerId,
  );
  const now = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  return signCompactHmac(verificationKey, {
    v: 1,
    kind: "http",
    run_id: input.runId,
    lease_id: input.leaseId,
    runner_id: input.runnerId,
    exp: now + RUN_HTTP_ASSERTION_TTL_SECONDS,
    jti: crypto.randomUUID(),
  });
}

/** A private component observation, using the existing per-Runner execution key.
 * Only the validator path may mint this proof after matching the original K.
 * Never fall back to an unsigned request when this key is unavailable.
 */
export async function mintRunnerObservationAssertion(
  env: Bindings,
  input: {
    runId: string;
    leaseId: string;
    runnerId: string;
    port: string;
    path: string;
  },
): Promise<string | null> {
  if (
    !input.port ||
    !input.path.startsWith("/") ||
    input.path.startsWith("//") ||
    /[\x00-\x20\x7f#]/.test(input.path)
  )
    return null;
  const key = await runnerHttpAssertionKey(env, input.runnerId);
  if (!key) return null;
  return signCompactHmac(key, {
    v: 1,
    kind: "observation",
    run_id: input.runId,
    lease_id: input.leaseId,
    runner_id: input.runnerId,
    port: input.port,
    method: "GET",
    path: input.path,
    exp: Math.floor(Date.now() / 1000) + RUN_HTTP_ASSERTION_TTL_SECONDS,
    jti: crypto.randomUUID(),
  });
}

/**
 * The verification key a Runner needs to gate its slot ingress, delivered in
 * the lease claim. `null` when no root secret is configured.
 *
 * The claim routes never deliver a lease to a Runner with a public ingress in
 * that state (503 surface_assertion_unavailable). A self-host Runner without
 * a public ingress still receives `null` and keeps its gate off: that is the
 * documented compatibility carve-out, not an invitation to mint nothing for
 * an externally reachable Surface.
 */
export async function runnerHttpAssertionKey(
  env: Bindings,
  runnerId: string,
): Promise<string | null> {
  const rootSecret = env.RUN_CONTROL_SESSION_ROOT_SECRET;
  if (!rootSecret || rootSecret.length < 32) return null;
  return deriveRunnerControlVerificationKey(rootSecret, runnerId);
}
