import { and, desc, eq } from "drizzle-orm";
import { ulid } from "ulid";

import type { Database } from "../db";
import {
  capabilitySnapshots,
  recipes,
  sourceImports,
  sourceRecipeBindings,
  sourceSnapshots,
  type Recipe,
  type SourceImport,
  type SourceRecipeBinding,
  type SourceSnapshot,
} from "../db/schema";
import { blake3DigestLabel } from "./hash";
import { normalizeGitHubRepoUrl } from "./github_source";

const TEXT_ENCODER = new TextEncoder();
const MAX_EXCERPT_LENGTH = 1200;
const MAX_JSON_LENGTH = 4000;

const SECRET_VALUE_PATTERNS = [
  /sk-[A-Za-z0-9_-]{16,}/g,
  /gh[pousr]_[A-Za-z0-9_]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/g,
];

const SECRET_KEY_PATTERN =
  /(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key)/i;

export type SourceImportInput = {
  sourceUrlNormalized: string;
  repoNamespace?: string | null;
  repoName?: string | null;
  revisionId: string;
  sourceTreeHash: string;
  subdir?: string | null;
  importSource: "desktop" | "web" | "cli";
  createdByUserId?: string | null;
};

export type AttemptInput = {
  importStatus: "pending" | "inferred" | "running" | "verified" | "failed";
  errorClass?: string | null;
  errorExcerpt?: string | null;
  runReceiptJson?: unknown;
  verificationJson?: unknown;
};

export type SubmitWorkingRecipeInput = {
  recipeToml: string;
  origin: "in_repo" | "inference" | "manual";
  trustLevel?: "upstream" | "official" | "community" | "generated" | "private";
  targetLabel?: string | null;
  platformOs?: string | null;
  platformArch?: string | null;
  selectorJson?: unknown;
  runReceiptJson?: unknown;
  verificationJson?: unknown;
  capabilities?: {
    network?: string | null;
    fsWrites?: string | null;
    sideEffects?: string | null;
    secretsRequired?: boolean | null;
    requiredEnv?: string[];
    services?: unknown[];
  } | null;
  createdByUserId?: string | null;
};

export type SourceImportCreateResult = {
  sourceImport: SourceImport;
  sourceSnapshot: SourceSnapshot;
  deduped: boolean;
};

export type SubmitWorkingRecipeResult = {
  sourceImport: SourceImport;
  sourceSnapshot: SourceSnapshot;
  recipe: Recipe;
  binding: SourceRecipeBinding;
  recipeReused: boolean;
  bindingReused: boolean;
};

function hashString(input: string): string {
  return blake3DigestLabel(TEXT_ENCODER.encode(input));
}

export function redactSecretText(input: string): string {
  let output = input;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    output = output.replace(pattern, "[REDACTED]");
  }
  output = output.replace(
    /(=|:)\s*["']?([^"'\s]{24,})["']?/g,
    (match, sep: string, value: string) => {
      if (/[A-Za-z]/.test(value) && /\d/.test(value)) {
        return `${sep} [REDACTED]`;
      }
      return match;
    },
  );
  return output;
}

export function redactExcerpt(input: string | null | undefined): string | null {
  if (!input) return null;
  return redactSecretText(input).slice(0, MAX_EXCERPT_LENGTH);
}

function stableJson(value: unknown): string {
  if (value === null || value === undefined) return "{}";
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableJson).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${stableJson(record[key])}`)
    .join(",")}}`;
}

export function sanitizeJson(value: unknown, fallback = "{}"): string {
  if (value === null || value === undefined) return fallback;
  try {
    const redacted = redactSecretText(stableJson(value));
    return redacted.slice(0, MAX_JSON_LENGTH);
  } catch {
    return fallback;
  }
}

function isPlaceholderSecretValue(value: string): boolean {
  const trimmed = value.trim();
  return (
    trimmed === "" ||
    trimmed === "..." ||
    /^<[^>]+>$/.test(trimmed) ||
    /^\$\{[A-Z0-9_]+\}$/.test(trimmed) ||
    /^env:[A-Z0-9_]+$/.test(trimmed) ||
    /^\{\{[a-zA-Z0-9_.]+\}\}$/.test(trimmed) ||   // Mustache template: {{env.PG_PASSWORD}}, {{deps.db.runtime_exports.X}}
    /^[A-Z][A-Z0-9_]{2,}$/.test(trimmed) ||
    /^(changeme|change-me|redacted|required)$/i.test(trimmed)
  );
}

export function findRecipeSecretFinding(recipeToml: string): string | null {
  for (const pattern of SECRET_VALUE_PATTERNS) {
    pattern.lastIndex = 0;
    if (pattern.test(recipeToml)) {
      return "recipe_contains_secret_value";
    }
  }

  const lines = recipeToml.split(/\r?\n/);
  for (const line of lines) {
    const match = line.match(/^\s*([A-Za-z0-9_.-]+)\s*=\s*["']([^"']+)["']/);
    if (!match) continue;
    const [, key, value] = match;
    if (SECRET_KEY_PATTERN.test(key) && !isPlaceholderSecretValue(value)) {
      return "recipe_contains_secret_assignment";
    }
  }

  return null;
}

function normalizeSubdir(subdir: string | null | undefined): string {
  const value = (subdir || ".").trim();
  return value === "" ? "." : value.replace(/^\/+|\/+$/g, "") || ".";
}

export function normalizeSourceInput(input: SourceImportInput) {
  const normalized = normalizeGitHubRepoUrl(input.sourceUrlNormalized);
  const repoNamespace = (input.repoNamespace || normalized.owner).toLowerCase();
  const repoName = (input.repoName || normalized.repo).toLowerCase();
  return {
    sourceUrlNormalized: normalized.normalizedUrl,
    repoNamespace,
    repoName,
    revisionId: input.revisionId.trim(),
    sourceTreeHash: input.sourceTreeHash.trim(),
    subdir: normalizeSubdir(input.subdir),
    importSource: input.importSource,
    createdByUserId: input.createdByUserId || null,
  };
}

function sourceImportIdempotencyKey(
  input: ReturnType<typeof normalizeSourceInput>,
) {
  return hashString(
    [
      "source-import",
      input.sourceUrlNormalized,
      input.revisionId,
      input.sourceTreeHash,
      input.subdir,
      input.importSource,
      input.createdByUserId || "",
    ].join("\n"),
  );
}

function submitIdempotencySelector(params: {
  sourceUrlNormalized: string;
  revisionId: string;
  subdir: string;
  recipeHash: string;
  platformOs: string;
  platformArch: string;
  targetLabel: string | null;
}) {
  return {
    source_url_normalized: params.sourceUrlNormalized,
    revision_id: params.revisionId,
    subdir: params.subdir,
    recipe_hash: params.recipeHash,
    platform_os: params.platformOs,
    platform_arch: params.platformArch,
    target_label: params.targetLabel,
  };
}

export async function createSourceImport(
  db: Database,
  input: SourceImportInput,
): Promise<SourceImportCreateResult> {
  const normalized = normalizeSourceInput(input);

  let [sourceSnapshot] = await db
    .select()
    .from(sourceSnapshots)
    .where(
      and(
        eq(sourceSnapshots.sourceUrlNormalized, normalized.sourceUrlNormalized),
        eq(sourceSnapshots.revisionId, normalized.revisionId),
        eq(sourceSnapshots.sourceTreeHash, normalized.sourceTreeHash),
        eq(sourceSnapshots.subdir, normalized.subdir),
      ),
    )
    .limit(1);

  if (!sourceSnapshot) {
    const id = ulid();
    await db.insert(sourceSnapshots).values({
      id,
      repoNamespace: normalized.repoNamespace,
      repoName: normalized.repoName,
      sourceUrlNormalized: normalized.sourceUrlNormalized,
      revisionId: normalized.revisionId,
      sourceTreeHash: normalized.sourceTreeHash,
      subdir: normalized.subdir,
    });
    [sourceSnapshot] = await db
      .select()
      .from(sourceSnapshots)
      .where(eq(sourceSnapshots.id, id))
      .limit(1);
  }

  const idempotencyKey = sourceImportIdempotencyKey(normalized);
  const existing = await db
    .select()
    .from(sourceImports)
    .where(eq(sourceImports.idempotencyKey, idempotencyKey))
    .limit(1);
  if (existing[0]) {
    return { sourceImport: existing[0], sourceSnapshot, deduped: true };
  }

  const importId = ulid();
  await db.insert(sourceImports).values({
    id: importId,
    sourceSnapshotId: sourceSnapshot.id,
    importSource: normalized.importSource,
    importStatus: "pending",
    createdByUserId: normalized.createdByUserId,
    idempotencyKey,
  });

  const [sourceImport] = await db
    .select()
    .from(sourceImports)
    .where(eq(sourceImports.id, importId))
    .limit(1);

  return { sourceImport, sourceSnapshot, deduped: false };
}

export async function recordSourceImportAttempt(
  db: Database,
  importId: string,
  input: AttemptInput,
): Promise<SourceImport | null> {
  await db
    .update(sourceImports)
    .set({
      importStatus: input.importStatus,
      errorClass: input.errorClass || null,
      errorExcerpt: redactExcerpt(input.errorExcerpt),
      runReceiptJson: sanitizeJson(input.runReceiptJson),
      verificationJson: sanitizeJson(input.verificationJson),
      updatedAt: new Date().toISOString(),
    })
    .where(eq(sourceImports.id, importId));

  const [row] = await db
    .select()
    .from(sourceImports)
    .where(eq(sourceImports.id, importId))
    .limit(1);
  return row || null;
}

export async function submitWorkingRecipe(
  db: Database,
  importId: string,
  input: SubmitWorkingRecipeInput,
): Promise<SubmitWorkingRecipeResult | null> {
  const secretFinding = findRecipeSecretFinding(input.recipeToml);
  if (secretFinding) {
    throw new Error(secretFinding);
  }

  const [sourceImport] = await db
    .select()
    .from(sourceImports)
    .where(eq(sourceImports.id, importId))
    .limit(1);
  if (!sourceImport) return null;

  const [sourceSnapshot] = await db
    .select()
    .from(sourceSnapshots)
    .where(eq(sourceSnapshots.id, sourceImport.sourceSnapshotId))
    .limit(1);
  if (!sourceSnapshot) return null;

  const recipeHash = hashString(input.recipeToml);
  const platformOs = input.platformOs || "any";
  const platformArch = input.platformArch || "any";
  const targetLabel = input.targetLabel || null;

  let recipeReused = true;
  let [recipe] = await db
    .select()
    .from(recipes)
    .where(eq(recipes.recipeHash, recipeHash))
    .limit(1);
  if (!recipe) {
    recipeReused = false;
    const recipeId = ulid();
    await db.insert(recipes).values({
      id: recipeId,
      authorPublisherId: null,
      createdByUserId: input.createdByUserId || null,
      origin: input.origin,
      trustLevel: input.trustLevel || "generated",
      recipeToml: input.recipeToml,
      recipeHash,
      targetLabel,
      platformOs,
      platformArch,
    });
    [recipe] = await db
      .select()
      .from(recipes)
      .where(eq(recipes.id, recipeId))
      .limit(1);
  }

  const selectorJson = sanitizeJson(
    input.selectorJson ??
      submitIdempotencySelector({
        sourceUrlNormalized: sourceSnapshot.sourceUrlNormalized,
        revisionId: sourceSnapshot.revisionId,
        subdir: sourceSnapshot.subdir,
        recipeHash,
        platformOs,
        platformArch,
        targetLabel,
      }),
  );

  let bindingReused = true;
  let [binding] = await db
    .select()
    .from(sourceRecipeBindings)
    .where(
      and(
        eq(
          sourceRecipeBindings.sourceUrlNormalized,
          sourceSnapshot.sourceUrlNormalized,
        ),
        eq(sourceRecipeBindings.recipeId, recipe.id),
        eq(sourceRecipeBindings.selectorJson, selectorJson),
      ),
    )
    .limit(1);
  if (!binding) {
    bindingReused = false;
    const bindingId = ulid();
    await db.insert(sourceRecipeBindings).values({
      id: bindingId,
      sourceUrlNormalized: sourceSnapshot.sourceUrlNormalized,
      sourceSnapshotId: sourceSnapshot.id,
      recipeId: recipe.id,
      selectorJson,
      bindingStatus: "verified",
      smokeStatus: "passed",
      verificationJson: sanitizeJson(input.verificationJson),
    });
    [binding] = await db
      .select()
      .from(sourceRecipeBindings)
      .where(eq(sourceRecipeBindings.id, bindingId))
      .limit(1);
  } else if (
    binding.bindingStatus !== "verified" ||
    binding.smokeStatus !== "passed"
  ) {
    await db
      .update(sourceRecipeBindings)
      .set({
        bindingStatus: "verified",
        smokeStatus: "passed",
        verificationJson: sanitizeJson(input.verificationJson),
        updatedAt: new Date().toISOString(),
      })
      .where(eq(sourceRecipeBindings.id, binding.id));
    [binding] = await db
      .select()
      .from(sourceRecipeBindings)
      .where(eq(sourceRecipeBindings.id, binding.id))
      .limit(1);
  }

  if (input.capabilities) {
    await db.insert(capabilitySnapshots).values({
      id: ulid(),
      recipeId: recipe.id,
      sourceImportId: sourceImport.id,
      network: input.capabilities.network ?? null,
      fsWrites: input.capabilities.fsWrites ?? null,
      sideEffects: input.capabilities.sideEffects ?? null,
      secretsRequired: input.capabilities.secretsRequired ?? null,
      requiredEnvJson: sanitizeJson(input.capabilities.requiredEnv ?? [], "[]"),
      servicesJson: sanitizeJson(input.capabilities.services ?? [], "[]"),
    });
  }

  await db
    .update(sourceImports)
    .set({
      recipeId: recipe.id,
      bindingId: binding.id,
      importStatus: "verified",
      errorClass: null,
      errorExcerpt: null,
      runReceiptJson: sanitizeJson(input.runReceiptJson),
      verificationJson: sanitizeJson(input.verificationJson),
      updatedAt: new Date().toISOString(),
    })
    .where(eq(sourceImports.id, sourceImport.id));

  const [updatedImport] = await db
    .select()
    .from(sourceImports)
    .where(eq(sourceImports.id, sourceImport.id))
    .limit(1);

  return {
    sourceImport: updatedImport,
    sourceSnapshot,
    recipe,
    binding,
    recipeReused,
    bindingReused,
  };
}

export type ResolveBindingInput = {
  sourceUrlNormalized: string;
  revisionId: string;
  sourceTreeHash?: string | null;
  subdir?: string | null;
  platformOs: string;
  platformArch: string;
  targetLabel?: string | null;
};

export type ResolveBindingResult = {
  binding: SourceRecipeBinding;
  recipe: Recipe;
  sourceSnapshot: SourceSnapshot;
};

/// Resolve a verified recipe binding for the given source + platform.
///
/// Resolution priority:
/// 1. Exact source_snapshot match + same platform + verified/passed
/// 2. Same source URL + same revision + same platform + verified/passed
/// 3. Same source URL + selector JSON match + same platform + verified/passed
/// 4. platform_os=any / platform_arch=any, verified/passed
/// 5. None (null)
export async function resolveBinding(
  db: Database,
  input: ResolveBindingInput,
): Promise<ResolveBindingResult | null> {
  const normalized = normalizeGitHubRepoUrl(input.sourceUrlNormalized);
  if (!normalized) return null;

  const sourceUrl = normalized.normalizedUrl;
  const revId = input.revisionId;
  const subdir = (input.subdir ?? ".").trim() || ".";
  const platformOs = (input.platformOs ?? "any").trim() || "any";
  const platformArch = (input.platformArch ?? "any").trim() || "any";
  const targetLabel = input.targetLabel?.trim() || null;

  // Priority 1: exact snapshot + same platform
  if (input.sourceTreeHash) {
    const [snapshot] = await db
      .select()
      .from(sourceSnapshots)
      .where(
        and(
          eq(sourceSnapshots.sourceUrlNormalized, sourceUrl),
          eq(sourceSnapshots.revisionId, revId),
          eq(sourceSnapshots.sourceTreeHash, input.sourceTreeHash),
          eq(sourceSnapshots.subdir, subdir),
        ),
      )
      .limit(1);
    if (snapshot) {
      const binding = await findBestBinding(db, sourceUrl, snapshot.id, null, platformOs, platformArch);
      if (binding) {
        const recipe = await findRecipeForBinding(db, binding);
        if (recipe) return { binding, recipe, sourceSnapshot: snapshot };
      }
    }
  }

  // Priority 2: same source URL + same revision + same platform
  const [snapshot] = await db
    .select()
    .from(sourceSnapshots)
    .where(
      and(
        eq(sourceSnapshots.sourceUrlNormalized, sourceUrl),
        eq(sourceSnapshots.revisionId, revId),
      ),
    )
    .limit(1);
  if (snapshot) {
    const binding = await findBestBinding(db, sourceUrl, snapshot.id, null, platformOs, platformArch);
    if (binding) {
      const recipe = await findRecipeForBinding(db, binding);
      if (recipe) return { binding, recipe, sourceSnapshot: snapshot };
    }
  }

  // Priority 3: same source URL + selector_match + same platform
  const binding = await findBestBinding(db, sourceUrl, null, null, platformOs, platformArch);
  if (binding) {
    const recipe = await findRecipeForBinding(db, binding);
    if (recipe) {
      const [ss] = binding.sourceSnapshotId
        ? await db.select().from(sourceSnapshots).where(eq(sourceSnapshots.id, binding.sourceSnapshotId)).limit(1)
        : await db.select().from(sourceSnapshots).where(eq(sourceSnapshots.sourceUrlNormalized, sourceUrl)).limit(1);
      if (ss) return { binding, recipe, sourceSnapshot: ss };
    }
  }

  // Priority 4: platform_os=any + platform_arch=any, verified/passed
  const anyBinding = await findBestBinding(db, sourceUrl, null, null, "any", "any");
  if (anyBinding) {
    const recipe = await findRecipeForBinding(db, anyBinding);
    if (recipe) {
      const [ss] = anyBinding.sourceSnapshotId
        ? await db.select().from(sourceSnapshots).where(eq(sourceSnapshots.id, anyBinding.sourceSnapshotId)).limit(1)
        : await db.select().from(sourceSnapshots).where(eq(sourceSnapshots.sourceUrlNormalized, sourceUrl)).limit(1);
      if (ss) return { binding: anyBinding, recipe, sourceSnapshot: ss };
    }
  }

  return null;
}

async function findBestBinding(
  db: Database,
  sourceUrl: string,
  snapshotId: string | null,
  _selectorMatch: string | null,
  platformOs: string,
  platformArch: string,
): Promise<SourceRecipeBinding | null> {
  const conditions = [
    eq(sourceRecipeBindings.bindingStatus, "verified"),
    eq(sourceRecipeBindings.smokeStatus, "passed"),
    eq(sourceRecipeBindings.sourceUrlNormalized, sourceUrl),
  ];
  if (snapshotId) {
    conditions.push(eq(sourceRecipeBindings.sourceSnapshotId, snapshotId));
  }

  // We filter by platform at the recipe level.
  // Get all matching bindings, join with recipes, filter by platform.
  const rows = await db
    .select({ binding: sourceRecipeBindings, recipe: recipes })
    .from(sourceRecipeBindings)
    .innerJoin(recipes, eq(sourceRecipeBindings.recipeId, recipes.id))
    .where(and(...conditions))
    .orderBy(desc(sourceRecipeBindings.createdAt));

  // Prefer exact platform match
  for (const row of rows) {
    if (row.recipe.platformOs === platformOs && row.recipe.platformArch === platformArch) {
      return row.binding;
    }
  }

  // Fallback: any platform match
  for (const row of rows) {
    if (row.recipe.platformOs === platformOs || row.recipe.platformOs === "any") {
      if (row.recipe.platformArch === platformArch || row.recipe.platformArch === "any") {
        return row.binding;
      }
    }
  }

  return null;
}

async function findRecipeForBinding(
  db: Database,
  binding: SourceRecipeBinding,
): Promise<Recipe | null> {
  const [recipe] = await db
    .select()
    .from(recipes)
    .where(eq(recipes.id, binding.recipeId))
    .limit(1);
  return recipe ?? null;
}
