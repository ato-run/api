/**
 * Resource lanes (canonical vocabulary, ratified in #53 / decision-of-record
 * docs/research/managed-cloud-state-separation.md §5). A lane is a PRODUCT
 * concept — the shape of the execution environment — not a resource SKU:
 *  - `microvm-burst`    : fresh ephemeral burst compute (Fly microvm, stateless/source).
 *  - `workspace-worker` : durable-state host + restartable session compute (#57).
 *  - `dedicated-runner` : a dedicated/always-on execution environment, incl.
 *                         GPU / high-performance (the Hetzner CX33 hosted runner, #98).
 *
 * The earlier Phase-1 names `cpu-alwayson` / `gpu-burst` leaked resource form
 * (cpu/gpu) into the lane axis and broke once GPU-always-on or CPU-burst appear;
 * they are RETIRED. They are no longer valid values — `normalizeResourceLane`
 * reads any legacy string (e.g. persisted rows, old clients) and maps it onto
 * the canonical set. We never rewrite stored values; we normalize on read/ingest.
 */
export type ResourceLane =
  | "microvm-burst"
  | "workspace-worker"
  | "dedicated-runner";

export const RESOURCE_LANES: readonly ResourceLane[] = [
  "microvm-burst",
  "workspace-worker",
  "dedicated-runner",
] as const;

/**
 * Read-only backcompat aliases (#53). Retired Phase-1 lane names are accepted
 * on ingest and persisted rows, mapped to the canonical lane. GPU and always-on
 * both fold into `dedicated-runner` per the §5 decision (GPU is a resource
 * attribute within a lane, not a lane of its own).
 */
const LEGACY_LANE_ALIASES: Record<string, ResourceLane> = {
  "cpu-alwayson": "dedicated-runner",
  "gpu-burst": "dedicated-runner",
};

/**
 * Coerce any lane string (canonical, retired alias, or unknown) to a canonical
 * `ResourceLane`. Unknown values fail safe to `microvm-burst` (the most
 * conservative, stateless burst lane) so a stray/forward value can never break
 * a read. Use this wherever a lane crosses an untrusted boundary: HTTP input and
 * values read back from the DB.
 */
export function normalizeResourceLane(
  raw: string | null | undefined,
): ResourceLane {
  if (raw && (RESOURCE_LANES as readonly string[]).includes(raw)) {
    return raw as ResourceLane;
  }
  if (raw && raw in LEGACY_LANE_ALIASES) {
    return LEGACY_LANE_ALIASES[raw];
  }
  return "microvm-burst";
}

/** Lane strings accepted on INPUT (canonical + retired aliases). Stored value is
 *  always normalized to canonical via {@link normalizeResourceLane}. */
export const ACCEPTED_LANE_INPUTS: readonly string[] = [
  ...RESOURCE_LANES,
  ...Object.keys(LEGACY_LANE_ALIASES),
] as const;
