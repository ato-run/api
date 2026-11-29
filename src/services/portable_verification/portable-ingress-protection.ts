/**
 * Active ingress-protection verification.
 *
 * The slot port of a Run is reachable from the internet through the Runner's
 * ingress. The only thing standing between that URL and the application is the
 * `x-ato-run-assertion` gate the app proxy uses to prove it already
 * authenticated and authorized the request. A publication whose Run exposes
 * such a URL must therefore PROVE the gate, not assume it:
 *
 *   1. no assertion                     -> 401/403 (the direct hit is refused)
 *   2. an assertion this API minted     -> the application answers
 *   3. the same assertion, tampered     -> 401/403
 *   4. a correctly signed, expired one  -> 401/403
 *   5. a correctly signed, other lease  -> 401/403
 *
 * Checks 3-5 are the ones a gate that only looks for "an assertion is present"
 * would wrongly accept. Everything is recorded as a structured document: check
 * ids, outcomes and observed statuses. The probed origin is stored as a digest,
 * never as a hostname or address, and no assertion is ever persisted.
 *
 * The probe needs the exact status of each response, which is why it issues the
 * request itself instead of reusing the readiness probe (that one only reports
 * "ok"/"not ok" and is left untouched for its existing callers).
 *
 * A configuration with no directly reachable slot URL records
 * `not_applicable` explicitly; the publication gate then rests on the
 * authenticated app proxy instead of pretending it was probed.
 */

import type { Bindings } from "../../bindings";
import {
  mintRunnerHttpAssertion,
  RUN_HTTP_ASSERTION_HEADER,
  RUN_HTTP_ASSERTION_TTL_SECONDS,
} from "../run_control_session";
import {
  surfaceActivationProbeUrl,
  type SurfaceActivationProbeResult,
} from "../surface_activation";
import { sha256Digest } from "../static_web/contract";
import {
  classifyRunUrls,
  PORTABLE_INGRESS_CHECK_IDS,
} from "./portable-verification-evidence";
import type { PortableIngressEvidenceDocument } from "./portable-verification-evidence";

const INGRESS_PROBE_TIMEOUT_MS = 5_000;
/** Lease identity used for check 5. It only has to differ from the served lease;
 * it is never a real lease and never touches the database. */
const OTHER_LEASE_PROBE_ID = "lease_probe_other";

type Check = PortableIngressEvidenceDocument["checks"][number];

type ProbeOutcome =
  | { observed: true; status: number }
  | { observed: false; code: string };

function tampered(token: string): string {
  const separator = token.lastIndexOf(".");
  if (separator <= 0) return token;
  const signature = token.slice(separator + 1);
  const last = signature.slice(-1);
  return `${token.slice(0, separator + 1)}${signature.slice(0, -1)}${
    last === "0" ? "1" : "0"
  }`;
}

/** One unauthenticated-by-design probe: the assertions are the only credential
 * and every one of them is short-lived and single-purpose. */
async function probe(
  publicUrl: string,
  path: string,
  assertion: string | null,
  fetchImpl: typeof fetch,
): Promise<ProbeOutcome> {
  const target = surfaceActivationProbeUrl(publicUrl, path);
  if (!target) return { observed: false, code: "probe_invalid_path" };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), INGRESS_PROBE_TIMEOUT_MS);
  try {
    const response = await fetchImpl(
      new Request(target, {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          accept: "*/*",
          "cache-control": "no-cache",
          ...(assertion ? { [RUN_HTTP_ASSERTION_HEADER]: assertion } : {}),
        },
      }),
    );
    void response.body?.cancel().catch(() => undefined);
    return { observed: true, status: response.status };
  } catch {
    return {
      observed: false,
      code: controller.signal.aborted ? "probe_timeout" : "ingress_unreachable",
    };
  } finally {
    clearTimeout(timer);
  }
}

/** A direct hit must be refused by authentication, not merely be "not 2xx". */
function isAuthRejection(outcome: ProbeOutcome): boolean {
  return outcome.observed && (outcome.status === 401 || outcome.status === 403);
}

/** The application answered: anything the gate forwarded, except an auth
 * rejection or a server error from the ingress itself. */
function reachedApplication(outcome: ProbeOutcome): boolean {
  return (
    outcome.observed &&
    outcome.status < 500 &&
    outcome.status !== 401 &&
    outcome.status !== 403
  );
}

function check(
  id: Check["id"],
  expectation: "reject" | "reach",
  outcome: ProbeOutcome,
): Check {
  const passed =
    expectation === "reject"
      ? isAuthRejection(outcome)
      : reachedApplication(outcome);
  return {
    id,
    outcome: passed ? "passed" : "failed",
    observed_status: outcome.observed ? outcome.status : null,
    ...(passed
      ? {}
      : {
          code: !outcome.observed
            ? outcome.code
            : expectation === "reject"
              ? "ingress_gate_open"
              : "assertion_rejected",
        }),
  };
}

export interface PortableIngressProtectionResult {
  status: "passed" | "failed" | "not_applicable";
  document: PortableIngressEvidenceDocument;
}

/**
 * Run the five probes for one verification attempt and return the structured
 * record. Persisting it is the caller's job (it owns the attempt and env).
 */
export async function verifyPortableIngressProtection(
  env: Bindings,
  input: {
    runId: string;
    leaseId: string;
    runnerId: string;
    urlsJson: string | null;
    /** The declared Surface path to open, e.g. "/". */
    surfacePath: string | null;
    nowSeconds?: number;
    fetchImpl?: typeof fetch;
  },
): Promise<PortableIngressProtectionResult> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const { surface, publicUrl } = classifyRunUrls(input.urlsJson);
  if (surface !== "public_ingress" || !publicUrl) {
    return {
      status: "not_applicable",
      document: {
        schema: "ato.portable-ingress-protection-evidence/1",
        run_id: input.runId,
        lease_id: input.leaseId,
        runner_id: input.runnerId,
        ingress_sha256: null,
        surface_class: "proxy_authenticated",
        checks: [],
        outcome: "not_applicable",
      },
    };
  }
  const ingressSha256 = await sha256Digest(new URL(publicUrl).origin);
  const path =
    input.surfacePath && input.surfacePath.startsWith("/")
      ? input.surfacePath
      : "/";
  const nowSeconds = input.nowSeconds ?? Math.floor(Date.now() / 1000);
  const [valid, expired, otherLease] = await Promise.all([
    mintRunnerHttpAssertion(env, {
      runId: input.runId,
      leaseId: input.leaseId,
      runnerId: input.runnerId,
      nowSeconds,
    }),
    mintRunnerHttpAssertion(env, {
      runId: input.runId,
      leaseId: input.leaseId,
      runnerId: input.runnerId,
      nowSeconds: nowSeconds - RUN_HTTP_ASSERTION_TTL_SECONDS - 5,
    }),
    mintRunnerHttpAssertion(env, {
      runId: input.runId,
      leaseId: OTHER_LEASE_PROBE_ID,
      runnerId: input.runnerId,
      nowSeconds,
    }),
  ]);
  const base = {
    schema: "ato.portable-ingress-protection-evidence/1" as const,
    run_id: input.runId,
    lease_id: input.leaseId,
    runner_id: input.runnerId,
    ingress_sha256: ingressSha256,
    surface_class: "public_ingress" as const,
  };
  if (!valid || !expired || !otherLease) {
    // No root secret means no Runner can hold the key either, so no gate is
    // enforcing. That is not "not applicable": it is an unproven gate.
    return {
      status: "failed",
      document: {
        ...base,
        checks: PORTABLE_INGRESS_CHECK_IDS.map((id) => ({
          id,
          outcome: "not_run" as const,
          observed_status: null,
          code: "assertion_unavailable",
        })),
        outcome: "failed",
      },
    };
  }
  const [unasserted, asserted, forged, stale, foreign] = await Promise.all([
    probe(publicUrl, path, null, fetchImpl),
    probe(publicUrl, path, valid, fetchImpl),
    probe(publicUrl, path, tampered(valid), fetchImpl),
    probe(publicUrl, path, expired, fetchImpl),
    probe(publicUrl, path, otherLease, fetchImpl),
  ]);
  const checks: Check[] = [
    check("unasserted_direct", "reject", unasserted),
    check("api_assertion", "reach", asserted),
    check("tampered_assertion", "reject", forged),
    check("expired_assertion", "reject", stale),
    check("other_lease_assertion", "reject", foreign),
  ];
  const passed = checks.every((entry) => entry.outcome === "passed");
  return {
    status: passed ? "passed" : "failed",
    document: { ...base, checks, outcome: passed ? "passed" : "failed" },
  };
}
