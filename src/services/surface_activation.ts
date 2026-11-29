export const SURFACE_ACTIVATION_CAPABILITY = "surface-activation-v2";
export const SURFACE_ACTIVATION_VERSION = "2";
export const SURFACE_ACTIVATION_PROBE_TIMEOUT_MS = 3_000;

export function runnerSupportsSurfaceActivationV2(
  capabilitiesJson: string | null | undefined,
): boolean {
  if (!capabilitiesJson) return false;
  try {
    const parsed: unknown = JSON.parse(capabilitiesJson);
    return (
      Array.isArray(parsed) && parsed.includes(SURFACE_ACTIVATION_CAPABILITY)
    );
  } catch {
    return false;
  }
}

export type SurfaceActivationProbeResult =
  | { ok: true; url: string }
  | {
      ok: false;
      error:
        | "surface_probe_invalid_path"
        | "surface_probe_timeout"
        | "surface_probe_failed"
        /** The startup URL answered, but not the way the route requires. */
        | "startup_probe_unmet";
      status?: number;
    };

export function surfaceActivationProbeUrl(
  readyUrl: string,
  healthcheckPath: string | null | undefined,
): string | null {
  const path = healthcheckPath?.trim() || "/";
  // A scheme-relative path could escape the already validated runner origin.
  if (!path.startsWith("/") || path.startsWith("//")) return null;
  try {
    const ready = new URL(readyUrl);
    const probe = new URL(path, ready);
    return probe.origin === ready.origin ? probe.toString() : null;
  } catch {
    return null;
  }
}

/**
 * Verify the public control-plane-to-runner path before a surface is activated.
 * Redirects are never followed, so an allowed runner origin cannot steer this
 * probe across the SSRF boundary — but a 3xx response itself proves the surface
 * is alive and routing (apps that bounce "/" to a login or index page are
 * healthy). Only response headers are awaited; no body is read.
 */
export async function probeSurfaceActivation(
  readyUrl: string,
  healthcheckPath: string | null | undefined,
  fetchImpl: typeof fetch = fetch,
  timeoutMs: number = SURFACE_ACTIVATION_PROBE_TIMEOUT_MS,
  /** Extra headers for the probe — e.g. the proxy-origin assertion a gated
   *  Runner ingress requires before it forwards anything, this probe
   *  included. */
  extraHeaders?: Record<string, string>,
): Promise<SurfaceActivationProbeResult> {
  const url = surfaceActivationProbeUrl(readyUrl, healthcheckPath);
  if (!url) return { ok: false, error: "surface_probe_invalid_path" };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(
      new Request(url, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          accept: "*/*",
          "cache-control": "no-cache",
          "x-ato-surface-probe": SURFACE_ACTIVATION_VERSION,
          ...extraHeaders,
        },
      }),
    );
    void response.body?.cancel().catch(() => undefined);
    return response.ok || (response.status >= 300 && response.status < 400)
      ? { ok: true, url }
      : { ok: false, error: "surface_probe_failed", status: response.status };
  } catch {
    return {
      ok: false,
      error: controller.signal.aborted
        ? "surface_probe_timeout"
        : "surface_probe_failed",
    };
  } finally {
    clearTimeout(timer);
  }
}
