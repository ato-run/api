import { z } from "zod";

/** Wire bounds only. Rust owns the Adapter catalog and Contract semantics. */
export const MAX_NATIVE_LAUNCH_DECLARATION_BYTES = 256 * 1024;

function boundedJson(value: unknown): boolean {
  try {
    const visit = (item: unknown, depth: number): boolean => {
      if (depth > 32) return false;
      if (
        item === null ||
        typeof item === "string" ||
        typeof item === "boolean"
      )
        return true;
      if (typeof item === "number") return Number.isFinite(item);
      if (Array.isArray(item))
        return item.every((child) => visit(child, depth + 1));
      return (
        typeof item === "object" &&
        item !== null &&
        Object.values(item).every((child) => visit(child, depth + 1))
      );
    };
    return (
      visit(value, 0) &&
      new TextEncoder().encode(JSON.stringify(value)).byteLength <=
        MAX_NATIVE_LAUNCH_DECLARATION_BYTES
    );
  } catch {
    return false;
  }
}

// Preserve the validator's declaration unchanged; do not implement a second
// catalog validator in TypeScript or derive an expected K answer from a Run.
export const nativeAdapterWireSchema = z
  .record(z.string(), z.unknown())
  .refine(boundedJson, "native Adapter exceeds JSON wire bounds");
export const nativePortWireSchema = z
  .array(z.record(z.string(), z.unknown()))
  .max(128)
  .refine(boundedJson, "Native ports exceed JSON wire bounds");

export const nativeLaunchDeclarationSchema = z
  .object({
    derivation_ref: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    adapter: nativeAdapterWireSchema,
    ports: nativePortWireSchema.optional(),
  })
  .strict()
  .refine(boundedJson, "native launch declaration exceeds JSON wire bounds");
export type NativeLaunchDeclaration = z.infer<
  typeof nativeLaunchDeclarationSchema
>;
