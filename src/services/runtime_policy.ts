/**
 * Hosted runtime policy — the TypeScript mirror of the Rust authority
 * `ato/lib/formation/src/runtime_policy.rs` (PR-A, CVE-2026-111497).
 *
 * The Rust module is the source of truth. This file carries the same tables so
 * a hosted start can refuse a stored Derivation whose pinned Node runtime is
 * affected, without re-implementing authoring resolution:
 *
 * - it does NOT resolve versions, re-run the Rust verifier, evaluate Contract K,
 *   or check an image/receipt;
 * - it asks one question only: "is the exact Node version stored in this
 *   Derivation a patched release?" Non-exact or unknown input is refused as
 *   `runtime_version_unverifiable` (fail closed, never "assume patched").
 *
 * `src/tests/runtime-policy.test.ts` pins these tables and the Rust file path so
 * drift between the two authorities fails a test instead of silently widening
 * the gate.
 */

export const CVE_2026_111497 = "CVE-2026-111497";

/** Newly provisioned / executable Node releases (authoring catalog). */
export const PATCHED_NODE_RELEASES = ["22.23.4", "24.22.1"] as const;

/** EOL majors whose every release is structurally affected. */
export const AFFECTED_NODE_MAJORS = [18, 20] as const;

/** Patched lower bounds per LTS major, matching the Rust module. */
export const PATCHED_NODE_FLOORS: ReadonlyArray<readonly [number, string]> = [
  [22, "22.23.4"],
  [24, "24.22.1"],
  [26, "26.12.1"],
];

export type NodeRuntimeVerdict = "patched" | "not_patched" | "unverifiable";

export type RuntimePolicyFailure = {
  ok: false;
  error: "runtime_version_not_patched" | "runtime_version_unverifiable";
  message: string;
};

export type RuntimePolicyResult = { ok: true } | RuntimePolicyFailure;

/** One requirement as stored in `compute_schema_process_realizations`. */
export type RuntimeRequirementLike = {
  name?: unknown;
  version?: unknown;
  resolution?: unknown;
};

/**
 * A route-wide runtime map (`route.runtimes`, services[].runtimes) or the
 * stored runtime-requirement array. Only `node` is inspected.
 */
export type RuntimeDeclaration =
  | Record<string, string>
  | ReadonlyArray<RuntimeRequirementLike>;

const EXACT_VERSION = /^v?(\d+)\.(\d+)\.(\d+)$/;

/**
 * Exact `major.minor.patch` only. A leading `v` is accepted (the Rust module
 * accepts it too). Ranges, tags, suffixes, and unknown majors are
 * `unverifiable`, never `patched`.
 */
export function nodeRuntimeVerdict(version: string): NodeRuntimeVerdict {
  const parsed = parseExactVersion(version);
  if (!parsed) return "unverifiable";
  const [major, minor, patch] = parsed;
  if ((AFFECTED_NODE_MAJORS as readonly number[]).includes(major)) {
    return "not_patched";
  }
  const floor = PATCHED_NODE_FLOORS.find(
    ([floorMajor]) => floorMajor === major,
  );
  if (!floor) return "unverifiable";
  const floorParsed = parseExactVersion(floor[1]);
  if (!floorParsed) return "unverifiable";
  const [, floorMinor, floorPatch] = floorParsed;
  if (minor > floorMinor || (minor === floorMinor && patch >= floorPatch)) {
    return "patched";
  }
  return "not_patched";
}

/**
 * Gate the Node declarations of one Derivation (route-wide and/or stored
 * runtime requirements). No Node declaration means `{ ok: true }`: this policy
 * only refuses what it can see, and the Rust admission gate remains the
 * authority for what the worker actually executes.
 */
export function derivationRuntimeGate(
  runtimes: RuntimeDeclaration | null | undefined,
): RuntimePolicyResult {
  if (!runtimes) return { ok: true };
  const versions: Array<string | null> = [];
  if (Array.isArray(runtimes)) {
    for (const requirement of runtimes as ReadonlyArray<RuntimeRequirementLike>) {
      if (requirement?.name !== "node") continue;
      versions.push(
        typeof requirement.version === "string" ? requirement.version : null,
      );
    }
  } else {
    const record = runtimes as Record<string, string | undefined>;
    if (Object.prototype.hasOwnProperty.call(record, "node")) {
      versions.push(typeof record.node === "string" ? record.node : null);
    }
  }
  return gateVersions(versions);
}

/**
 * Any literal `/opt/ato/toolchains/node/<version>` reference in a filesystem
 * string: a PATH value, an env value, or one argv entry.
 *
 * Deliberately literal. TypeScript cannot resolve symlinks, so a PATH entry
 * that is a symlink to an affected toolchain is caught only if the affected
 * literal itself appears; this gate refuses what it can PROVE, and the Rust
 * admission path remains the authority for what actually executes. Unknown
 * version segments ("current", "latest") flow into `nodeRuntimeVerdict` and are
 * fail-closed as `runtime_version_unverifiable`.
 */
const NODE_TOOLCHAIN_REFERENCE = /\/opt\/ato\/toolchains\/node\/([^/:\s]+)/g;

/** The Node toolchain versions a filesystem string names (literal only). */
export function toolchainNodeVersionsIn(value: string): string[] {
  const versions: string[] = [];
  for (const match of value.matchAll(NODE_TOOLCHAIN_REFERENCE)) {
    versions.push(match[1]);
  }
  return versions;
}

/**
 * Gate one filesystem string for affected toolchain Node references.
 *
 * PATH values may contain several colon-separated entries; the extraction is
 * position-independent, so an affected literal anywhere in the value (including
 * inside a symlink-like path such as `/opt/ato/toolchains/node/20.20.2/bin/node`
 * reached from another PATH entry) is refused.
 */
export function toolchainPathRuntimeGate(
  value: string | null | undefined,
): RuntimePolicyResult {
  if (typeof value !== "string" || value.length === 0) return { ok: true };
  return gateVersions(toolchainNodeVersionsIn(value));
}

/**
 * Gate the ABSOLUTE argv entries of one realization/route.
 *
 * A stored argv can point straight at a provisioned toolchain binary even when
 * the runtime requirements and PATH say nothing about Node. Only absolute
 * entries are inspected — a relative path is resolved against a workspace the
 * gate cannot see, and guessing would be worse than not claiming.
 */
export function argvRuntimeGate(
  argv: ReadonlyArray<string> | null | undefined,
): RuntimePolicyResult {
  if (!argv) return { ok: true };
  const versions: Array<string | null> = [];
  for (const entry of argv) {
    if (typeof entry !== "string" || !entry.startsWith("/")) continue;
    versions.push(...toolchainNodeVersionsIn(entry));
  }
  return gateVersions(versions);
}

/**
 * Gate env-map values for affected toolchain Node references.
 *
 * At minimum PATH is a launch input the Runner honours, but any value can name
 * the toolchain literal; scanning all values is the fail-closed reading and
 * does not depend on knowing which variable a given executor consumes.
 */
export function envRuntimeGate(
  env: Record<string, string> | null | undefined,
): RuntimePolicyResult {
  if (!env) return { ok: true };
  const versions: Array<string | null> = [];
  for (const value of Object.values(env)) {
    if (typeof value !== "string") continue;
    versions.push(...toolchainNodeVersionsIn(value));
  }
  return gateVersions(versions);
}

/**
 * Defense in depth for stored schemas whose runtime requirements are missing or
 * incomplete: the projected `publicEnv.PATH` names the exact Node toolchain
 * directory the Runner would put on PATH. Extract those versions and gate them
 * with the same table. A PATH without a Node toolchain entry is allowed.
 */
export function publicEnvRuntimeGate(
  publicEnv: Record<string, string> | null | undefined,
): RuntimePolicyResult {
  const path = publicEnv?.PATH;
  if (typeof path !== "string") return { ok: true };
  return toolchainPathRuntimeGate(path);
}

/** The route/service (and argv/env) shape the policy gate needs. */
export type PortableRoutePolicyInput = {
  runtimes?: Record<string, string> | null;
  argv?: ReadonlyArray<string> | null;
  env?: Record<string, string> | null;
  services?: ReadonlyArray<{
    runtimes?: Record<string, string> | null;
    argv?: ReadonlyArray<string> | null;
    env?: Record<string, string> | null;
  }> | null;
};

/**
 * Gate a portable route descriptor: route-wide runtimes/argv/env plus every
 * service's own runtimes/argv/env. This is a start/import gate only — it does
 * not resolve versions, evaluate Contract K, or check any receipt.
 */
export function portableRouteRuntimeGate(
  route: PortableRoutePolicyInput | null | undefined,
): RuntimePolicyResult {
  if (!route) return { ok: true };
  const gates: RuntimePolicyResult[] = [
    derivationRuntimeGate(route.runtimes),
    argvRuntimeGate(route.argv),
    envRuntimeGate(route.env),
  ];
  for (const service of route.services ?? []) {
    gates.push(
      derivationRuntimeGate(service.runtimes),
      argvRuntimeGate(service.argv),
      envRuntimeGate(service.env),
    );
  }
  const failed = gates.find((gate) => !gate.ok);
  return failed ?? { ok: true };
}

function gateVersions(
  versions: ReadonlyArray<string | null>,
): RuntimePolicyResult {
  let firstUnverifiable: RuntimePolicyFailure | null = null;
  for (const version of versions) {
    if (version === null) {
      firstUnverifiable ??= unverifiable(
        "the stored Derivation declares a node runtime without an exact version",
      );
      continue;
    }
    const verdict = nodeRuntimeVerdict(version);
    if (verdict === "not_patched") return notPatched(version);
    if (verdict === "unverifiable") {
      firstUnverifiable ??= unverifiable(version);
    }
  }
  return firstUnverifiable ?? { ok: true };
}

function notPatched(version: string): RuntimePolicyFailure {
  return {
    ok: false,
    error: "runtime_version_not_patched",
    message:
      `Node ${version} is affected by ${CVE_2026_111497} and is not a patched release. ` +
      `Refusing the hosted start. Patched releases: ${PATCHED_NODE_RELEASES.join(", ")}; ` +
      `patched floors: ${floorText()}; 18.x/20.x are EOL and always affected. ` +
      "Rebuild the Derivation against a patched runtime.",
  };
}

function unverifiable(version: string): RuntimePolicyFailure {
  return {
    ok: false,
    error: "runtime_version_unverifiable",
    message:
      `Node runtime ${JSON.stringify(version)} is not an exact major.minor.patch declaration, ` +
      `so this hosted start cannot prove it is patched for ${CVE_2026_111497}. ` +
      "Refusing fail-closed. Patched releases: " +
      `${PATCHED_NODE_RELEASES.join(", ")} (${floorText()}).`,
  };
}

function floorText(): string {
  return PATCHED_NODE_FLOORS.map(
    ([major, floor]) => `${major}.x >= ${floor}`,
  ).join(", ");
}

function parseExactVersion(version: string): [number, number, number] | null {
  const match = EXACT_VERSION.exec(version);
  if (!match) return null;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}
