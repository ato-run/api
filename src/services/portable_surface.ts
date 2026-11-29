import {
  startupBodyLimit,
  type ProcessStartup,
  type StartupJsonCondition,
  type StartupJsonScalar,
} from "./process_startup";
import {
  surfaceActivationProbeUrl,
  type SurfaceActivationProbeResult,
} from "./surface_activation";

const PORTABLE_SURFACE_PROBE_TIMEOUT_MS = 5_000;
const PORTABLE_SURFACE_PROBE_MAX_BYTES = 2 * 1024 * 1024;

/**
 * The D startup requirement a surface probe has to meet, when the route
 * declares one. It is a physical preparation signal: it says when the
 * application has started, never whether K holds.
 */
export type PortableStartupProbe = Pick<
  ProcessStartup,
  "path" | "expect_status" | "json" | "max_body_bytes"
>;

/** Unlike launch readiness, opening an HTML app must finish its response body. */
export async function probePortableSurface(
  readyUrl: string,
  path: string,
  fetchImpl: typeof fetch = fetch,
  extraHeaders?: Record<string, string>,
): Promise<SurfaceActivationProbeResult> {
  const url = surfaceActivationProbeUrl(readyUrl, path);
  if (!url) return { ok: false, error: "surface_probe_invalid_path" };
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    PORTABLE_SURFACE_PROBE_TIMEOUT_MS,
  );
  try {
    const response = await fetchImpl(
      new Request(url, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          accept: "*/*",
          "cache-control": "no-cache",
          ...extraHeaders,
        },
      }),
    );
    // Redirects are never followed (SSRF boundary), but a 3xx response itself
    // proves the surface is alive and routing — e.g. apps that bounce "/" to a
    // login page. There is no body to verify on a redirect.
    if (response.status >= 300 && response.status < 400) {
      void response.body?.cancel().catch(() => undefined);
      return { ok: true, url };
    }
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      return {
        ok: false,
        error: "surface_probe_failed",
        status: response.status,
      };
    }
    if (!response.body) return { ok: false, error: "surface_probe_failed" };
    const reader = response.body.getReader();
    let size = 0;
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        size += chunk.value.byteLength;
        if (size > PORTABLE_SURFACE_PROBE_MAX_BYTES) {
          return { ok: false, error: "surface_probe_failed" };
        }
      }
    } finally {
      void reader.cancel().catch(() => undefined);
    }
    return size > 0
      ? { ok: true, url }
      : { ok: false, error: "surface_probe_failed" };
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

/** RFC 6901 pointer lookup. A missing segment is "not yet", never an error. */
function resolveJsonPointer(document: unknown, pointer: string): unknown {
  if (pointer === "") return document;
  let current: unknown = document;
  for (const raw of pointer.slice(1).split("/")) {
    const segment = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (Array.isArray(current)) {
      if (!/^(0|[1-9][0-9]*)$/.test(segment)) return undefined;
      current = current[Number(segment)];
    } else if (typeof current === "object" && current !== null) {
      if (!Object.prototype.hasOwnProperty.call(current, segment)) {
        return undefined;
      }
      current = (current as Record<string, unknown>)[segment];
    } else {
      return undefined;
    }
  }
  return current;
}

function sameJsonScalar(found: unknown, expected: StartupJsonScalar): boolean {
  // Type-sensitive on purpose: 100 and "100" are different answers.
  if (typeof expected === "boolean") return found === expected;
  if (typeof expected === "number") return found === expected;
  return typeof found === "string" && found === expected;
}

function startupJsonSatisfied(
  document: unknown,
  condition: StartupJsonCondition,
): boolean {
  const found = resolveJsonPointer(document, condition.pointer);
  if (condition.gte !== undefined) {
    if (typeof condition.gte !== "number") return false;
    return typeof found === "number" && found >= condition.gte;
  }
  if (condition.equals !== undefined) {
    return sameJsonScalar(found, condition.equals);
  }
  return false;
}

/**
 * Probe a route's declared startup URL instead of its user URL.
 *
 * SiYuan is the motivating shape: `/` answers 200 while the kernel is still
 * indexing, and `/api/system/bootProgress` reports `data.progress`. The user
 * URL is what K observes; this probe only decides whether the surface is
 * usable yet.
 */
export async function probePortableStartup(
  readyUrl: string,
  startup: PortableStartupProbe,
  fetchImpl: typeof fetch = fetch,
  extraHeaders?: Record<string, string>,
): Promise<SurfaceActivationProbeResult> {
  const url = surfaceActivationProbeUrl(readyUrl, startup.path);
  if (!url) return { ok: false, error: "surface_probe_invalid_path" };
  const controller = new AbortController();
  const timer = setTimeout(
    () => controller.abort(),
    PORTABLE_SURFACE_PROBE_TIMEOUT_MS,
  );
  try {
    const response = await fetchImpl(
      new Request(url, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          accept: "*/*",
          "cache-control": "no-cache",
          ...extraHeaders,
        },
      }),
    );
    const status = response.status;
    const statusReady =
      startup.expect_status !== undefined
        ? status === startup.expect_status
        : status >= 200 && status < 300;
    if (!statusReady) {
      void response.body?.cancel().catch(() => undefined);
      return { ok: false, error: "startup_probe_unmet", status };
    }
    if (!startup.json) {
      void response.body?.cancel().catch(() => undefined);
      return { ok: true, url };
    }
    if (!response.body) {
      return { ok: false, error: "startup_probe_unmet", status };
    }
    const limit = startupBodyLimit(startup);
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let size = 0;
    let oversized = false;
    try {
      for (;;) {
        const chunk = await reader.read();
        if (chunk.done) break;
        size += chunk.value.byteLength;
        // A body past its declared bound is a refusal, not a longer wait.
        if (size > limit) {
          oversized = true;
          break;
        }
        chunks.push(chunk.value);
      }
    } finally {
      void reader.cancel().catch(() => undefined);
    }
    if (oversized) {
      return { ok: false, error: "startup_probe_unmet", status };
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    let document: unknown;
    try {
      document = JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      return { ok: false, error: "startup_probe_unmet", status };
    }
    return startupJsonSatisfied(document, startup.json)
      ? { ok: true, url }
      : { ok: false, error: "startup_probe_unmet", status };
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

export type PortableSurfaceStatus =
  | {
      status: "starting" | "ready";
      run_id: string | null;
      lease_id: string | null;
    }
  | {
      status: "failed";
      run_id: string | null;
      lease_id: string | null;
      reason: string;
    };

/** Surface availability is Run-scoped and never part of the Contract receipt. */
export async function evaluatePortableSurface(
  input: {
    runId: string | null;
    leaseId: string | null;
    route: {
      runId: string;
      leaseId: string | null;
      localEndpoint: string;
    } | null;
    surfacePath: string | null;
    /** The route's D startup requirement, probed instead of the user URL. */
    startup?: PortableStartupProbe | null;
  },
  probe: (
    url: string,
    path: string,
  ) => Promise<SurfaceActivationProbeResult> = probePortableSurface,
  startupProbe: (
    url: string,
    startup: PortableStartupProbe,
  ) => Promise<SurfaceActivationProbeResult> = probePortableStartup,
): Promise<PortableSurfaceStatus> {
  const identity = { run_id: input.runId, lease_id: input.leaseId };
  if (!input.runId && !input.leaseId) {
    return { status: "ready", ...identity };
  }
  if (!input.runId || !input.leaseId) {
    return { status: "failed", ...identity, reason: "surface_run_missing" };
  }
  if (!input.route) return { status: "starting", ...identity };
  if (
    input.route.runId !== input.runId ||
    input.route.leaseId !== input.leaseId
  ) {
    return { status: "failed", ...identity, reason: "surface_route_mismatch" };
  }
  // A declared startup replaces the user URL for this verdict. The boot
  // progress is not K: K is still observed by the Rust receipt, and it still
  // requires the user URL to answer.
  let result: SurfaceActivationProbeResult;
  if (input.startup) {
    result = await startupProbe(input.route.localEndpoint, input.startup);
  } else if (input.surfacePath) {
    result = await probe(input.route.localEndpoint, input.surfacePath);
  } else {
    return { status: "failed", ...identity, reason: "surface_report_missing" };
  }
  return result.ok
    ? { status: "ready", ...identity }
    : { status: "failed", ...identity, reason: result.error };
}
