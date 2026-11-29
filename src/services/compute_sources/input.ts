import { z } from "zod";
import { dataPorts } from "../data_resources/ports";
import { githubUrlSchema } from "../github_repository_input";
import { isContainedSubdirectory } from "../formation/contract_v1";

export const SOURCE_LIMITS = {
  files: 512,
  pathBytes: 512,
  fileBytes: 4 * 1024 * 1024,
  totalBytes: 16 * 1024 * 1024,
  zipBytes: 8 * 1024 * 1024,
  expansionRatio: 100,
} as const;

const iconSchema = z.union([
  z.object({ upload_id: z.string().min(1).max(128) }).strict(),
  z.object({ path: z.string().min(1).max(SOURCE_LIMITS.pathBytes) }).strict(),
]);
export const sourceMetadataSchema = z
  .object({
    title: z.string().trim().min(1).max(120),
    icon: iconSchema.optional(),
  })
  .strict();
/** Source selection only. Runtime observations remain unverified until Rust
 * Formation/Contract authority produces their evidence. No credential fields. */
export const githubFormationSourceSchema = z
  .object({
    kind: z.literal("github"),
    url: z
      .string()
      .max(2048)
      .refine((value) => githubUrlSchema.safeParse(value).success),
    ref: z
      .string()
      .trim()
      .min(1)
      .max(256)
      .refine((value) => !/[\x00-\x20\x7f\\]/.test(value))
      .optional(),
    subdirectory: z
      .string()
      .max(512)
      .refine((value) => {
        if (!isContainedSubdirectory(value)) return false;
        try {
          return value === "" || normalizeSourcePath(value) === value;
        } catch {
          return false;
        }
      })
      .default(""),
    // Explicit allowlist, never expanded from repository inspection or inference.
    requested_outputs: z
      .array(
        z.enum([
          "static_web",
          "process_workspace",
          "oci_image",
          // #1570: a capsule/2 portable-application bundle (wire v3).
          "portable_application",
        ]),
      )
      .min(1)
      .max(3)
      .refine((value) => new Set(value).size === value.length),
    // Reference an accepted producer job; a global archive digest is not proof
    // of ownership. Its evidence is checked again before any Formation write.
    source_archive_job_id: z
      .string()
      .regex(/^fjob_[A-Za-z0-9_-]{1,120}$/)
      .optional(),
    materialization_job_id: z
      .string()
      .regex(/^job_[A-Za-z0-9_-]{1,120}$/)
      .optional(),
  })
  .strict();

export const sourceArchiveCreationSchema = z
  .object({
    source: githubFormationSourceSchema.omit({
      requested_outputs: true,
      materialization_job_id: true,
      source_archive_job_id: true,
    }),
  })
  .strict();

export const sourceCreationSchema = z
  .object({
    source: z.discriminatedUnion("kind", [
      githubFormationSourceSchema,
      z
        .object({
          kind: z.literal("files"),
          files: z
            .array(
              z
                .object({
                  path: z.string().min(1).max(SOURCE_LIMITS.pathBytes),
                  content: z.string().max(SOURCE_LIMITS.fileBytes),
                })
                .strict(),
            )
            .min(1)
            .max(SOURCE_LIMITS.files),
        })
        .strict(),
      z
        .object({
          kind: z.literal("zip"),
          upload_id: z.string().min(1).max(128),
        })
        .strict(),
      z
        .object({
          kind: z.literal("archive"),
          upload_id: z.string().min(1).max(128),
          expected_archive_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
        })
        .strict(),
    ]),
    metadata: sourceMetadataSchema,
    /** Explicit private-only admission; never creates a publication approval. */
    admission_mode: z.literal("private_isolated").optional(),
    /** Untrusted agent proposal, parsed and evaluated only by Rust Formation. */
    proposed_manifest_toml: z.string().min(1).max(65536).optional(),
    data_ports: dataPorts.optional(),
    // #1570: the explicit Derivation selection for a capsule/2 job that
    // declares more than one. Forwarded verbatim as `authoring.derivation_ref`;
    // v1 jobs never receive this key.
    derivation_ref: z
      .string()
      .regex(/^sha256:[0-9a-f]{64}$/)
      .optional(),
  })
  .strict();
export const sourceVersionSchema = sourceCreationSchema.extend({
  from_schema_id: z.string().min(1).max(128),
  metadata: sourceMetadataSchema
    .partial()
    .extend({
      icon: iconSchema.nullable().optional(),
    })
    .optional(),
});

export class SourceInputError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "SourceInputError";
  }
}
export interface SourceFile {
  path: string;
  bytes: Uint8Array;
}
const encoder = new TextEncoder();

/** Shared for text input and decoded archive entries; no filesystem access. */
export function normalizeSourcePath(input: string): string {
  if (
    !input ||
    /[\\\u0000-\u001f\u007f]/u.test(input) ||
    input.startsWith("/") ||
    /^[A-Za-z]:/u.test(input)
  ) {
    throw new SourceInputError("source_path_invalid");
  }
  const segments = input.normalize("NFC").split("/");
  if (segments.includes(".."))
    throw new SourceInputError("source_path_traversal");
  const normalized = segments
    .filter((segment) => segment && segment !== ".")
    .join("/");
  if (
    !normalized ||
    encoder.encode(normalized).length > SOURCE_LIMITS.pathBytes
  )
    throw new SourceInputError("source_path_invalid");
  const sensitive = normalized.toLowerCase().split("/");
  if (
    sensitive.some(
      (segment) =>
        /^(?:\.git|\.ssh|\.aws|\.azure|\.gnupg|\.npmrc|\.netrc|\.pypirc|id_rsa|id_dsa|id_ecdsa|id_ed25519|credentials(?:\.[a-z0-9_-]+)?)$/u.test(
          segment,
        ) || /^\.env(?:\.|$)/u.test(segment),
    ) ||
    /\.(?:pem|key|p12|pfx)$/iu.test(normalized)
  ) {
    throw new SourceInputError("source_secret_file");
  }
  return normalized;
}

export function normalizeSourceFiles(
  files: readonly SourceFile[],
  options: { preserveStandaloneHtmlPath?: boolean } = {},
): SourceFile[] {
  if (!files.length || files.length > SOURCE_LIMITS.files)
    throw new SourceInputError("source_file_count_limit");
  const seen = new Set<string>();
  let total = 0;
  const result = files.map((file) => {
    const path = normalizeSourcePath(file.path);
    if (seen.has(path)) throw new SourceInputError("source_duplicate_path");
    seen.add(path);
    total += file.bytes.byteLength;
    if (
      file.bytes.byteLength > SOURCE_LIMITS.fileBytes ||
      total > SOURCE_LIMITS.totalBytes
    )
      throw new SourceInputError("source_size_limit");
    return { path, bytes: file.bytes.slice() };
  });
  for (const path of seen) {
    const parts = path.split("/");
    for (let i = 1; i < parts.length; i++)
      if (seen.has(parts.slice(0, i).join("/")))
        throw new SourceInputError("source_path_collision");
  }
  // A standalone HTML document has the same public entry point as a folder.
  if (
    !options.preserveStandaloneHtmlPath &&
    result.length === 1 &&
    /\.html?$/iu.test(result[0].path)
  )
    result[0].path = "index.html";
  return result.sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : 0,
  );
}

export function normalizeTextSource(
  files: readonly { path: string; content: string }[],
): SourceFile[] {
  return normalizeSourceFiles(
    files.map((file) => {
      // TextEncoder would silently replace lone surrogates; refuse lossy input.
      if (
        /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(
          file.content,
        )
      )
        throw new SourceInputError("source_invalid_utf8");
      return { path: file.path, bytes: encoder.encode(file.content) };
    }),
  );
}

export const SOURCE_READ_LIMITS = {
  files: 128,
  fileBytes: 256 * 1024,
  totalBytes: 512 * 1024,
  paths: 128,
  jsonBytes: 768 * 1024,
} as const;
export const SOURCE_LOCAL_EDIT_LIMITS = {
  editsPerFile: 64,
  totalEdits: 512,
  editBytes: 16 * 1024 * 1024,
  requestBytes: 24 * 1024 * 1024,
  searchWorkBytes: 256 * 1024 * 1024,
  readDefaultBytes: 16 * 1024,
  readMaxBytes: 64 * 1024,
  readDefaultLines: 80,
  readMaxLines: 400,
  readJsonBytes: 96 * 1024,
  searchJsonBytes: 256 * 1024,
  previewDiffBytes: 32 * 1024,
  previewJsonBytes: 256 * 1024,
} as const;
export const sourceReadSchema = z
  .object({
    compute_schema_id: z.string().min(1).max(128),
    paths: z
      .array(z.string().max(SOURCE_LIMITS.pathBytes))
      .max(SOURCE_READ_LIMITS.paths)
      .optional(),
  })
  .strict();

const sourcePatchChangeSchema = z.discriminatedUnion("op", [
  z
    .object({
      path: z.string().min(1).max(SOURCE_LIMITS.pathBytes),
      op: z.literal("upsert"),
      content: z.string().max(SOURCE_LIMITS.fileBytes),
    })
    .strict(),
  z
    .object({
      path: z.string().min(1).max(SOURCE_LIMITS.pathBytes),
      op: z.literal("delete"),
    })
    .strict(),
  z
    .object({
      path: z.string().min(1).max(SOURCE_LIMITS.pathBytes),
      op: z.literal("replace_text"),
      expected_file_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
      edits: z
        .array(
          z
            .object({
              old_text: z.string().min(1).max(SOURCE_LIMITS.fileBytes),
              new_text: z.string().max(SOURCE_LIMITS.fileBytes),
            })
            .strict(),
        )
        .min(1)
        .max(SOURCE_LOCAL_EDIT_LIMITS.totalEdits),
    })
    .strict(),
]);
export const sourcePatchSchema = z
  .object({
    compute_id: z.string().min(1).max(128),
    from_schema_id: z.string().min(1).max(128),
    expected_source_digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
    changes: z.array(sourcePatchChangeSchema).min(1).max(SOURCE_LIMITS.files),
    metadata: sourceVersionSchema.shape.metadata.optional(),
    idempotency_key: z
      .string()
      .min(1)
      .max(128)
      .regex(/^[\x21-\x7e]+$/),
  })
  .strict();
export const sourcePatchRequestSchema = sourcePatchSchema.omit({
  idempotency_key: true,
});
export const sourcePatchPreviewSchema = sourcePatchRequestSchema.omit({
  metadata: true,
});
export type SourcePatchChange = z.infer<typeof sourcePatchChangeSchema>;
export const sourceSearchSchema = z
  .object({
    compute_schema_id: z.string().min(1).max(128),
    queries: z.array(z.string().min(1).max(200)).min(1).max(8),
    paths: z
      .array(z.string().max(SOURCE_LIMITS.pathBytes))
      .max(SOURCE_READ_LIMITS.paths)
      .optional(),
    limit_per_query: z.number().int().min(1).max(20).optional(),
    case_sensitive: z.boolean().optional(),
  })
  .strict();

export const sourceFileWindowReadSchema = z
  .object({
    compute_schema_id: z.string().min(1).max(128),
    path: z.string().min(1).max(SOURCE_LIMITS.pathBytes),
    start_line: z.number().int().min(1).optional(),
    line_count: z
      .number()
      .int()
      .min(1)
      .max(SOURCE_LOCAL_EDIT_LIMITS.readMaxLines)
      .optional(),
    cursor: z.string().min(1).max(2048).optional(),
    max_bytes: z
      .number()
      .int()
      .min(1)
      .max(SOURCE_LOCAL_EDIT_LIMITS.readMaxBytes)
      .optional(),
  })
  .strict()
  .refine((value) => !(value.cursor && value.start_line !== undefined), {
    message: "cursor and start_line are mutually exclusive",
    path: ["cursor"],
  });

const sourceDigestSchema = z.string().regex(/^sha256:[0-9a-f]{64}$/);
export const sourceFileWindowOutputSchema = z
  .object({
    compute_schema_id: z.string(),
    source_digest: sourceDigestSchema,
    path: z.string(),
    file_digest: sourceDigestSchema,
    file_size: z.number().int().nonnegative(),
    content: z.string(),
    start_byte: z.number().int().nonnegative(),
    end_byte: z.number().int().nonnegative(),
    start_line: z.number().int().min(1),
    end_line: z.number().int().min(1),
    starts_mid_line: z.boolean(),
    ends_mid_line: z.boolean(),
    truncated: z.boolean(),
    next_cursor: z.string().optional(),
  })
  .strict();

const sourceSearchMatchOutputSchema = z
  .object({
    path: z.string(),
    file_digest: sourceDigestSchema,
    line: z.number().int().min(1),
    start_byte: z.number().int().nonnegative(),
    end_byte: z.number().int().nonnegative(),
    snippet: z.string(),
    read_cursor: z.string(),
  })
  .strict();
export const sourceSearchOutputSchema = z
  .object({
    source_digest: sourceDigestSchema,
    results: z.array(
      z
        .object({
          query: z.string(),
          matches: z.array(sourceSearchMatchOutputSchema),
          truncated: z.boolean(),
        })
        .strict(),
    ),
    truncated: z.boolean(),
  })
  .strict();

export const sourcePatchPreviewOutputSchema = z
  .object({
    status: z.literal("valid"),
    base_source_digest: sourceDigestSchema,
    result_source_digest: sourceDigestSchema,
    changed_files: z.array(
      z
        .object({
          path: z.string(),
          before_digest: sourceDigestSchema.nullable(),
          after_digest: sourceDigestSchema.nullable(),
          bytes_before: z.number().int().nonnegative(),
          bytes_after: z.number().int().nonnegative(),
          edits_applied: z.number().int().nonnegative(),
        })
        .strict(),
    ),
    diff: z.string(),
    diff_truncated: z.boolean(),
    formation_started: z.literal(false),
  })
  .strict();

export const sourcePatchCreateOutputSchema = z
  .object({
    compute_id: z.string(),
    formation_job_id: z.string(),
  })
  .strict();
