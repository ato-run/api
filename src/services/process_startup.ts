/** DTO transport of Rust-owned startup requirements, independent of Contract K. */
import { z } from "zod";

export function abiVersion(value: string): number[] | null {
  if (!/^\d+\.\d+(?:\.\d+)?$/.test(value)) return null;
  const parts = value.split(".").map(Number);
  return parts.every((part) => Number.isInteger(part) && part <= 65535)
    ? [...parts, ...Array(3 - parts.length).fill(0)]
    : null;
}
export function abiCovers(have: string, want: string): boolean {
  const a = abiVersion(have),
    b = abiVersion(want);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return true;
}
const version = z
  .string()
  .max(32)
  .refine((v) => abiVersion(v) !== null);
export const processAbiSchema = z
  .object({ glibc_min: version, glibcxx_min: version })
  .strict();
export type ProcessAbi = z.infer<typeof processAbiSchema>;
/** How many body bytes a startup probe may read when the route states no bound. */
export const DEFAULT_STARTUP_BODY_MAX_BYTES = 64 * 1024;
export const MAX_STARTUP_BODY_BYTES = 1024 * 1024;

/** A JSON scalar a startup condition compares against. Floats and booleans
 *  as a minimum are refused: a readiness threshold is a discrete integer. */
export const startupJsonScalarSchema = z.union([
  z.boolean(),
  z.number().int().min(Number.MIN_SAFE_INTEGER).max(Number.MAX_SAFE_INTEGER),
  z.string().max(256),
]);
export type StartupJsonScalar = z.infer<typeof startupJsonScalarSchema>;

export const startupJsonConditionSchema = z
  .object({
    /** RFC 6901 JSON Pointer; the empty pointer names the whole body. */
    pointer: z
      .string()
      .max(512)
      .refine(
        (v) =>
          v === "" ||
          (v.startsWith("/") && !/[\x00-\x1f\x7f]/.test(v)),
      ),
    gte: startupJsonScalarSchema.optional(),
    equals: startupJsonScalarSchema.optional(),
  })
  .strict()
  .superRefine((condition, context) => {
    // Exactly one comparison: "at least 100 AND equals \"ok\"" has no defined
    // meaning for a scalar, and silently picking one is worse than refusing.
    if ((condition.gte === undefined) === (condition.equals === undefined)) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "a startup condition states exactly one comparison",
        path: ["gte"],
      });
    }
    if (
      condition.gte !== undefined &&
      (typeof condition.gte !== "number" ||
        !Number.isInteger(condition.gte) ||
        condition.gte < 0)
    ) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "a minimum must be a non-negative integer",
        path: ["gte"],
      });
    }
  });
export type StartupJsonCondition = z.infer<typeof startupJsonConditionSchema>;

export const processStartupSchema = z
  .object({
    port: z.string().min(1).max(160),
    path: z
      .string()
      .min(1)
      .max(1024)
      .refine(
        (v) =>
          v.startsWith("/") &&
          !v.startsWith("//") &&
          !/[\\\x00-\x1f\x7f#]/.test(v),
      ),
    timeout_ms: z.number().int().min(1).max(300000),
    abi: processAbiSchema.optional(),
    /** The exact status that counts as started; absent means any 2xx. */
    expect_status: z.number().int().min(100).max(599).optional(),
    /** A condition on the bounded response body. */
    json: startupJsonConditionSchema.optional(),
    /** Bound on the bytes read to evaluate `json`. */
    max_body_bytes: z.number().int().min(1).max(MAX_STARTUP_BODY_BYTES).optional(),
  })
  .strict()
  .superRefine((startup, context) => {
    // A size bound with nothing to read is a requirement nothing enforces.
    if (startup.max_body_bytes !== undefined && startup.json === undefined) {
      context.addIssue({
        code: z.ZodIssueCode.custom,
        message: "max_body_bytes requires a json condition",
        path: ["max_body_bytes"],
      });
    }
  });
export type ProcessStartup = z.infer<typeof processStartupSchema>;

export const PROCESS_STARTUP_RUNTIME_FEATURE =
  "runtime_feature=process_startup_v1";
/** A Runner advertising this evaluates a JSON startup condition instead of
 *  accepting any 2xx. Without it the condition would be silently dropped. */
export const STARTUP_JSON_RUNTIME_FEATURE =
  "runtime_feature=startup_json_v1";
/** A Runner advertising this honours an exact startup status. */
export const STARTUP_STATUS_RUNTIME_FEATURE =
  "runtime_feature=startup_expect_status_v1";

/**
 * The Runner capabilities a route's `startup` requires.
 *
 * Fail-closed: a conditional startup is not just "a longer timeout". A Runner
 * that does not advertise the feature would treat any 2xx as ready and report
 * a still-loading application as started, so it must not be given the route.
 */
export function startupRunnerCapabilities(startup?: ProcessStartup): string[] {
  if (!startup) return [];
  return [
    PROCESS_STARTUP_RUNTIME_FEATURE,
    ...(startup.json ? [STARTUP_JSON_RUNTIME_FEATURE] : []),
    ...(startup.expect_status !== undefined
      ? [STARTUP_STATUS_RUNTIME_FEATURE]
      : []),
  ];
}

/** The body bound a startup probe must use, defaulted and never unbounded. */
export function startupBodyLimit(
  startup?: { max_body_bytes?: number } | null,
): number {
  return Math.min(
    startup?.max_body_bytes ?? DEFAULT_STARTUP_BODY_MAX_BYTES,
    MAX_STARTUP_BODY_BYTES,
  );
}
