/**
 * Hardware Binding Layer (RFCs: hardware-contract-registry / snapshot-codec-registry,
 * ato-api PR 3/5).
 *
 * Compatibility helpers for `hwc.*` (hardware restore compatibility) and `asc.*`
 * (snapshot codec) — deliberately asymmetric:
 *
 *   - hardware: NULL/unreported ⇒ legacy_passthrough (defers to the unmodified
 *     runner_class_id equality check; never flag-days).
 *   - codec: NULL/unreported/invalid ⇒ fail-closed, no passthrough, ever — a
 *     runner that never advertised a codec cannot be assumed able to decode it
 *     (this is a physical impossibility, not a degraded-but-working fallback).
 *
 * Both `hardwareContractsAdvertisedJson` and `snapshotCodecsAdvertisedJson`
 * (schema.ts) share the same 3-state parse below (never collapsed to a bare
 * `string[]` the way the older `parseSupportedLeaseKinds` does — that
 * collapse is exactly the bug this design avoids: NULL/never-reported and
 * "reported but broken" must stay distinguishable from "reported empty").
 */

export type HardwareContractsAdvertisement =
  | { kind: "legacy_unreported" } // column NULL — agent has never reported
  | { kind: "advertised"; contracts: string[] } // explicitly reported (may be empty)
  | { kind: "invalid_advertisement" }; // column has a value but it's broken JSON/non-array

export function parseHardwareContractsAdvertised(
  raw: string | null | undefined,
): HardwareContractsAdvertisement {
  if (raw == null) return { kind: "legacy_unreported" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { kind: "invalid_advertisement" }; // broken JSON — never collapsed to legacy_unreported
  }
  return Array.isArray(parsed)
    ? { kind: "advertised", contracts: parsed.filter((v): v is string => typeof v === "string") }
    : { kind: "invalid_advertisement" };
}

export type HardwareCompat =
  | { compatible: true; mode: "contract_match" | "legacy_passthrough" }
  | { compatible: false; reason: "contract_not_supported" };

/**
 * Hardware compatibility for one candidate runner. Callers (e.g.
 * `selectRunnerForLeaseKind`) group candidates by `mode` and MUST prefer
 * `contract_match` over `legacy_passthrough` — this function only classifies,
 * it does not rank; ranking is the selection layer's responsibility.
 */
export function snapshotHardwareCompatible(
  snapshot: { hardwareContractId: string | null },
  runner: { hardwareContractsAdvertisedJson: string | null },
): HardwareCompat {
  if (snapshot.hardwareContractId == null) {
    // No named contract declared — defer to the unmodified runner_class_id
    // equality check (unchanged legacy behavior, never flag-days).
    return { compatible: true, mode: "legacy_passthrough" };
  }
  const advertisement = parseHardwareContractsAdvertised(runner.hardwareContractsAdvertisedJson);
  if (advertisement.kind === "legacy_unreported") {
    return { compatible: true, mode: "legacy_passthrough" };
  }
  if (advertisement.kind === "invalid_advertisement") {
    // fail-closed: a contract-bearing snapshot must never treat "broken" as
    // "unreported" — that would silently legacy-passthrough to a runner whose
    // actual capability is unknown.
    return { compatible: false, reason: "contract_not_supported" };
  }
  return advertisement.contracts.includes(snapshot.hardwareContractId)
    ? { compatible: true, mode: "contract_match" }
    : { compatible: false, reason: "contract_not_supported" };
}

export type CodecCompat =
  | { compatible: true }
  | { compatible: false; reason: "codec_not_supported" };

/**
 * Codec compatibility for one candidate runner. No passthrough, ever — see
 * module doc. `snapshotCodecId == null` should not occur post-flag-day (every
 * newly sealed/rebuilt artifact carries one), but is still treated fail-closed
 * defensively rather than assumed "raw/universal".
 */
export function snapshotCodecCompatible(
  snapshot: { snapshotCodecId: string | null },
  runner: { snapshotCodecsAdvertisedJson: string | null },
): CodecCompat {
  if (snapshot.snapshotCodecId == null) {
    return { compatible: false, reason: "codec_not_supported" };
  }
  const advertisement = parseHardwareContractsAdvertised(runner.snapshotCodecsAdvertisedJson);
  if (advertisement.kind !== "advertised") {
    // legacy_unreported AND invalid_advertisement are BOTH fail-closed here —
    // unlike hardware, there is no legacy fallback a runner can decode against.
    return { compatible: false, reason: "codec_not_supported" };
  }
  return advertisement.contracts.includes(snapshot.snapshotCodecId)
    ? { compatible: true }
    : { compatible: false, reason: "codec_not_supported" };
}
