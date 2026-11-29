/**
 * Home Widgets — Application-owned presentation metadata.
 *
 * A Widget is a standalone child Surface OF an Application, never an
 * independent Capsule, Instance, Run, or data store. The Application declares
 * its widgets in `ato.presentation.json` (schema `ato.presentation@1`), a
 * NON-SEMANTIC authoring file:
 *
 *   - it is never written into `capsule.toml`;
 *   - it is never an input to Contract/Derivation canonicalization
 *     (CapsuleId = H(canonical(BoundContract)) takes no source files);
 *   - it may ride along in a `.capsule` export, but is excluded from the
 *     CapsuleId computation.
 *
 * This module owns the file's shape, its validation, and the read path that
 * resolves a schema's widgets through `formation_results` without ever
 * opening the source archive (so every viewer entitled to an Instance —
 * owner, editor, or an Added App's holder — gets the same answer).
 */
import { eq } from "drizzle-orm";
import { z } from "zod";

import { createDb } from "../../db";
import {
  computeSchemaWidgetSources,
  formationResults,
} from "../../db/schema";

export const PRESENTATION_PATH = "ato.presentation.json";
export const PRESENTATION_SCHEMA = "ato.presentation@1";
/** The descriptor is metadata, not content: anything larger is ignored. */
export const PRESENTATION_MAX_BYTES = 64 * 1024;
/** One Application needs no more than this many Home surfaces. */
export const PRESENTATION_MAX_WIDGETS = 20;

export type WidgetSize = "small" | "medium";

export interface WidgetDefinition {
  id: string;
  name: string;
  /** One line for the "Add to Home" row. Null when the author wrote none. */
  description: string | null;
  /** Surface-root-relative path, e.g. `/widgets/pending`. Never absolute. */
  path: string;
  sizes: WidgetSize[];
  defaultSize: WidgetSize;
}

const widgetIdSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_-]{0,63}$/);

const widgetPathSchema = z.string().refine(isSafeWidgetPath, {
  message: "widget_path_invalid",
});

/**
 * A widget path is resolved against the Application Surface root:
 * `instance.app_url + widget.path`. It must stay inside that root, so
 * absolute URLs, schemes, escapes and encodings are all refused here —
 * before anything is ever joined or rendered.
 */
export function isSafeWidgetPath(path: unknown): path is string {
  if (typeof path !== "string") return false;
  if (path.length < 2 || path.length > 200) return false;
  if (!path.startsWith("/")) return false;
  // Charset first: no scheme (`:`), no encoding (`%`), no escapes (`\`),
  // no whitespace or controls. `%` is refused because URL parsing
  // percent-decodes dot segments, so `%2e%2e` could smuggle `..`.
  if (!/^\/[A-Za-z0-9._\-/]*$/.test(path)) return false;
  if (path.endsWith("/")) return false;
  // Index 0 is the empty string before the leading `/`; any other empty
  // segment is a `//`, and `.` / `..` are escapes.
  const segments = path.split("/");
  for (let i = 1; i < segments.length; i++) {
    const segment = segments[i];
    if (segment === "" || segment === "." || segment === "..") return false;
  }
  return true;
}

const widgetSchema = z
  .object({
    id: widgetIdSchema,
    name: z.string().trim().min(1).max(80),
    description: z.string().trim().min(1).max(140).optional(),
    path: widgetPathSchema,
    sizes: z.array(z.enum(["small", "medium"])).min(1).max(2),
    default_size: z.enum(["small", "medium"]),
  })
  .strict()
  .refine((w) => new Set(w.sizes).size === w.sizes.length, {
    message: "widget_sizes_duplicate",
    path: ["sizes"],
  })
  .refine((w) => w.sizes.includes(w.default_size), {
    message: "widget_default_size_unsupported",
    path: ["default_size"],
  })
  .transform((w) => ({
    id: w.id,
    name: w.name,
    description: w.description ?? null,
    path: w.path,
    sizes: [...w.sizes] as WidgetSize[],
    defaultSize: w.default_size,
  }));

const presentationSchema = z
  .object({
    schema: z.literal(PRESENTATION_SCHEMA),
    widgets: z.array(widgetSchema).max(PRESENTATION_MAX_WIDGETS),
  })
  .strict()
  .refine((p) => new Set(p.widgets.map((w) => w.id)).size === p.widgets.length, {
    message: "widget_ids_duplicate",
    path: ["widgets"],
  })
  .transform((p) => p.widgets);

/**
 * The STORED shape: `widgetSchema`'s output (`defaultSize`, trimmed names).
 * Stored rows are re-validated on every read — never trusted — because they
 * predate any validation change and must fail closed to "no widgets".
 */
const storedWidgetSchema = z
  .object({
    id: widgetIdSchema,
    name: z.string().min(1).max(80),
    description: z.string().max(140).nullable().optional(),
    path: widgetPathSchema,
    sizes: z.array(z.enum(["small", "medium"])).min(1).max(2),
    defaultSize: z.enum(["small", "medium"]),
  })
  .strict()
  .refine((w) => w.sizes.includes(w.defaultSize), {
    message: "widget_default_size_unsupported",
  })
  .transform((w) => ({
    id: w.id,
    name: w.name,
    description: w.description ?? null,
    path: w.path,
    sizes: [...w.sizes] as WidgetSize[],
    defaultSize: w.defaultSize,
  }));

/** Minimal structural view of a source-tree file. */
export interface PresentationSourceFile {
  path: string;
  bytes: Uint8Array;
}

/**
 * Extract validated widget definitions from an in-memory source tree.
 * NEVER throws and NEVER fails its caller: a missing, oversized, unreadable
 * or invalid descriptor means "this Application declares no widgets".
 * Formation must not depend on presentation metadata.
 */
export function extractWidgetDefinitions(
  files: PresentationSourceFile[],
): WidgetDefinition[] {
  try {
    const file = files.find((f) => f.path === PRESENTATION_PATH);
    if (!file || file.bytes.length > PRESENTATION_MAX_BYTES) return [];
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(file.bytes);
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/u.test(text)) return [];
    const parsed = presentationSchema.safeParse(JSON.parse(text));
    if (!parsed.success) return [];
    return parsed.data;
  } catch {
    return [];
  }
}

/**
 * Persist the extracted definitions for one Formation request. Best-effort:
 * storage failure degrades to "no widgets", never to a failed request.
 */
export async function saveWidgetSourceForJob(
  db: ReturnType<typeof createDb>,
  input: {
    jobId: string;
    computeId: string;
    files: PresentationSourceFile[];
  },
): Promise<void> {
  try {
    const widgets = extractWidgetDefinitions(input.files);
    await db
      .insert(computeSchemaWidgetSources)
      .values({
        jobId: input.jobId,
        computeId: input.computeId,
        widgetsJson: JSON.stringify(widgets),
      })
      .onConflictDoNothing();
  } catch {
    // Presentation is decoration. A request that builds is never failed here.
  }
}

/**
 * The widget declarations of one ComputeSchema revision.
 *
 * Resolved through `formation_results` (job -> schema), NOT from the source
 * archive: this is readable by everyone entitled to the Instance, including
 * an Added App's holder who owns no source. Defensive parse throughout —
 * stored rows predate any validation change.
 */
export async function widgetsForSchema(
  db: ReturnType<typeof createDb>,
  schemaId: string,
): Promise<WidgetDefinition[]> {
  try {
    const [row] = await db
      .select({ widgetsJson: computeSchemaWidgetSources.widgetsJson })
      .from(formationResults)
      .innerJoin(
        computeSchemaWidgetSources,
        eq(computeSchemaWidgetSources.jobId, formationResults.jobId),
      )
      .where(eq(formationResults.computeSchemaId, schemaId))
      .limit(1);
    if (!row) return [];
    const parsed = z.array(storedWidgetSchema).safeParse(JSON.parse(row.widgetsJson));
    if (!parsed.success) return [];
    return parsed.data;
  } catch {
    return [];
  }
}

/**
 * Join `instance.app_url` with a validated widget path.
 * Returns null for anything that is not an `https:` URL on the expected
 * shape, or whose widget path fails validation — the caller renders the
 * unavailable state instead of a best-effort URL.
 */
export function resolveWidgetUrl(
  appUrl: string,
  widgetPath: string,
): string | null {
  try {
    if (!isSafeWidgetPath(widgetPath)) return null;
    const base = new URL(appUrl);
    if (base.protocol !== "https:") return null;
    const url = new URL(widgetPath, base);
    // The join must not have escaped the Application Surface root.
    if (url.origin !== base.origin) return null;
    if (!url.pathname.startsWith(base.pathname)) return null;
    return url.toString();
  } catch {
    return null;
  }
}
