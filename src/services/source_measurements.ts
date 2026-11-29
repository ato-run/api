/** Expanded full-archive observations, never inferred from compressed length. */
export const CURRENT_FORMATION_SOURCE_RESOLVERS = [
  "ato.source-resolver.v1",
  "ato.source-resolver.v2",
] as const;

export const SOURCE_MEASUREMENT_LIMITS = {
  files: 50_000,
  uncompressedBytes: 512 * 1024 * 1024,
} as const;

export type SourceMeasurements = {
  observed_file_count: number;
  observed_uncompressed_bytes: number;
};

/** Mirrors the current Rust verified-archive default limits. Missing means a
 * legacy producer, not zero. Count includes regular files and contained
 * symlinks; bytes count regular-file content only, over the full archive. */
export function parseSourceMeasurements(input: {
  observed_file_count?: unknown;
  observed_uncompressed_bytes?: unknown;
}): SourceMeasurements | null {
  const count = input.observed_file_count,
    bytes = input.observed_uncompressed_bytes;
  if (count === undefined && bytes === undefined) return null;
  if (
    typeof count !== "number" ||
    !Number.isSafeInteger(count) ||
    count < 0 ||
    Object.is(count, -0) ||
    count > SOURCE_MEASUREMENT_LIMITS.files ||
    typeof bytes !== "number" ||
    !Number.isSafeInteger(bytes) ||
    bytes < 0 ||
    Object.is(bytes, -0) ||
    bytes > SOURCE_MEASUREMENT_LIMITS.uncompressedBytes ||
    (count === 0 && bytes !== 0)
  )
    throw new Error("source_measurements_invalid");
  return { observed_file_count: count, observed_uncompressed_bytes: bytes };
}
