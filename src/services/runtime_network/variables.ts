/** Owner-scoped metadata and encrypted values. Only a fenced Runtime redeems values. */
import { z } from "zod";
import { ulid } from "ulid";
import { decryptSecret, encryptSecret } from "../secret_crypto";

const bounded = z.string().min(1).max(512);
export const VariableRequirementSchema = z
  .strictObject({
    name: z.string().regex(/^[A-Z][A-Z0-9_]{0,63}$/),
    kind: z.enum(["signing_secret", "service_credential", "configuration"]),
    purpose: bounded,
    service: bounded.optional(),
    endpoint: bounded.optional(),
    account: bounded.optional(),
    tenant: bounded.optional(),
    resource: z.string().regex(/^[A-Za-z0-9._:-]{1,256}$/),
    operation: z.enum(["read", "write", "create", "execute", "bind"]),
    phase: z.enum(["dependencies", "build", "runtime"]),
    secret: z.boolean(),
    artifact_embedding: z.boolean().default(false),
    temporary: z.boolean().default(false),
  })
  .superRefine((r, c) => {
    if (
      /^(LD_|DYLD_|ATO_)/.test(r.name) ||
      [
        "PATH",
        "HOME",
        "TMPDIR",
        "PYTHONPATH",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
      ].includes(r.name)
    )
      c.addIssue({ code: "custom", message: "reserved_variable" });
    if (
      r.temporary &&
      (r.kind !== "signing_secret" ||
        !r.secret ||
        r.service ||
        r.endpoint ||
        r.account ||
        r.tenant)
    )
      c.addIssue({
        code: "custom",
        message: "temporary_variable_cannot_authenticate_external_service",
      });
    if (r.secret && r.artifact_embedding)
      c.addIssue({
        code: "custom",
        message: "secret_artifact_embedding_unsupported",
      });
  });
export type VariableRequirement = z.infer<typeof VariableRequirementSchema>;
export const VariableMetadataSchema = z
  .strictObject({
    requirement: VariableRequirementSchema,
    applications: z
      .array(z.string().regex(/^sha256:[a-f0-9]{64}$/))
      .min(1)
      .max(32),
    reuse: z.enum(["this_formation", "reusable"]),
    formation_id: z.string().min(1).max(256).optional(),
    expires_at_ms: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  })
  .superRefine((m, c) => {
    if ((m.reuse === "this_formation") !== !!m.formation_id)
      c.addIssue({ code: "custom", message: "formation_scope_required" });
    if (m.reuse === "reusable" && m.requirement.temporary)
      c.addIssue({
        code: "custom",
        message: "temporary_binding_is_formation_only",
      });
  });
export type VariableMetadata = z.infer<typeof VariableMetadataSchema>;
type Row = {
  id: string;
  metadata_json: string;
  formation_id: string | null;
  expires_at_ms: number;
  revoked_at_ms: number | null;
};
export class VariableResolutionError extends Error {
  constructor(
    public code: string,
    public required: unknown[] = [],
  ) {
    super(code);
  }
}
export function matchesVariable(
  m: VariableMetadata,
  r: VariableRequirement,
  application: string,
  search: string,
  now: number,
): boolean {
  return (
    m.expires_at_ms > now &&
    m.applications.includes(application) &&
    (m.reuse === "reusable" || m.formation_id === search) &&
    (
      [
        "name",
        "kind",
        "service",
        "endpoint",
        "account",
        "tenant",
        "resource",
        "operation",
        "phase",
        "secret",
        "temporary",
      ] as const
    ).every((k) => m.requirement[k] === r[k]) &&
    (!r.artifact_embedding || m.requirement.artifact_embedding)
  );
}
export async function registerVariable(
  db: D1Database,
  master: string,
  owner: string,
  metadata: VariableMetadata,
  value: string,
  now: number,
  id = ulid(),
  preserveExistingTemporary = false,
) {
  metadata = VariableMetadataSchema.parse(metadata);
  if (!master)
    throw new VariableResolutionError("credential_store_unconfigured");
  if (!value || value.length > 16384 || value.includes("\0"))
    throw new VariableResolutionError("variable_value_invalid");
  if (metadata.expires_at_ms <= now)
    throw new VariableResolutionError("variable_already_expired");
  const stored = async () => {
    const row = await db
      .prepare(
        "SELECT m.owner_user_id,m.metadata_json,m.revoked_at_ms,v.encrypted_value FROM formation_variable_metadata m LEFT JOIN formation_variable_values v ON v.credential_id=m.id WHERE m.id=?",
      )
      .bind(id)
      .first<{
        owner_user_id: string;
        metadata_json: string;
        revoked_at_ms: number | null;
        encrypted_value: string | null;
      }>();
    if (!row) return null;
    if (
      row.owner_user_id !== owner ||
      row.metadata_json !== JSON.stringify(metadata)
    )
      throw new VariableResolutionError("variable_registration_conflict");
    if (row.revoked_at_ms !== null || !row.encrypted_value)
      throw new VariableResolutionError("variable_revoked");
    if (!preserveExistingTemporary || !metadata.requirement.temporary) {
      let previous: string;
      try {
        previous = await decryptSecret(master, row.encrypted_value);
      } catch {
        throw new VariableResolutionError("credential_store_unavailable");
      }
      if (previous !== value)
        throw new VariableResolutionError("variable_registration_conflict");
    }
    return { id, metadata };
  };
  const prior = await stored();
  if (prior) return prior;
  const ciphertext = await encryptSecret(master, value);
  await db.batch([
    db
      .prepare(
        "INSERT OR IGNORE INTO formation_variable_metadata(id,owner_user_id,metadata_json,formation_id,expires_at_ms,created_at_ms) VALUES (?,?,?,?,?,?)",
      )
      .bind(
        id,
        owner,
        JSON.stringify(metadata),
        metadata.formation_id ?? null,
        metadata.expires_at_ms,
        now,
      ),
    db
      .prepare(
        "INSERT OR IGNORE INTO formation_variable_values(credential_id,encrypted_value) SELECT ?,? WHERE EXISTS (SELECT id FROM formation_variable_metadata WHERE id=? AND owner_user_id=? AND revoked_at_ms IS NULL)",
      )
      .bind(id, ciphertext, id, owner),
  ]);
  return (
    (await stored()) ??
    Promise.reject(
      new VariableResolutionError("variable_registration_unavailable"),
    )
  );
}

export async function registrationId(
  owner: string,
  requestId: string,
): Promise<string> {
  if (!/^[A-Za-z0-9_-]{16,128}$/.test(requestId))
    throw new VariableResolutionError("variable_request_id_invalid");
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(JSON.stringify([owner, requestId])),
  );
  return (
    "input_" +
    Array.from(new Uint8Array(digest), (b) =>
      b.toString(16).padStart(2, "0"),
    ).join("")
  );
}

function missingReason(
  rows: Awaited<ReturnType<typeof listVariables>>,
  r: VariableRequirement,
  application: string,
  search: string,
  now: number,
  assigned?: string,
) {
  const relevant = rows.filter((v) =>
    assigned ? v.id === assigned : v.metadata.requirement.name === r.name,
  );
  const scoped = relevant.filter((v) =>
    matchesVariable(
      { ...v.metadata, expires_at_ms: Number.MAX_SAFE_INTEGER },
      r,
      application,
      search,
      now,
    ),
  );
  if (scoped.some((v) => v.revoked_at_ms !== null)) return "revoked";
  if (scoped.some((v) => v.metadata.expires_at_ms <= now)) return "expired";
  return relevant.length ? "scope_mismatch" : "no_available_binding";
}
export async function listVariables(db: D1Database, owner: string) {
  const rows = await db
    .prepare(
      "SELECT id,metadata_json,formation_id,expires_at_ms,revoked_at_ms FROM formation_variable_metadata WHERE owner_user_id=? ORDER BY id",
    )
    .bind(owner)
    .all<Row>();
  return rows.results.map((r) => ({
    id: r.id,
    metadata: VariableMetadataSchema.parse(JSON.parse(r.metadata_json)),
    revoked_at_ms: r.revoked_at_ms,
  }));
}
export async function revokeVariable(
  db: D1Database,
  owner: string,
  id: string,
  now: number,
) {
  await db.batch([
    db
      .prepare(
        "DELETE FROM formation_variable_values WHERE credential_id IN (SELECT id FROM formation_variable_metadata WHERE id=? AND owner_user_id=?)",
      )
      .bind(id, owner),
    db
      .prepare(
        "UPDATE formation_variable_metadata SET revoked_at_ms=? WHERE id=? AND owner_user_id=?",
      )
      .bind(now, id, owner),
  ]);
}
export async function cleanupFormationVariables(
  db: D1Database,
  owner: string,
  search: string,
  now: number,
) {
  const rows = await db
    .prepare(
      "SELECT id FROM formation_variable_metadata WHERE owner_user_id=? AND formation_id=? AND revoked_at_ms IS NULL",
    )
    .bind(owner, search)
    .all<{ id: string }>();
  for (const r of rows.results) await revokeVariable(db, owner, r.id, now);
}
export async function resolveVariables(
  db: D1Database,
  master: string,
  owner: string,
  search: string,
  application: string,
  derivation: string,
  requirements: VariableRequirement[],
  deadline: number,
  now: number,
  temporaryDeadline = deadline,
) {
  const started = performance.now();
  const current = () => now + Math.floor(performance.now() - started);
  const checkDeadline = () => {
    if (current() >= deadline)
      throw new VariableResolutionError("search_deadline_exceeded");
  };
  if (!master)
    throw new VariableResolutionError("credential_store_unconfigured");
  if (now >= deadline)
    throw new VariableResolutionError("search_deadline_exceeded");
  requirements = z.array(VariableRequirementSchema).max(32).parse(requirements);
  const selected: { r: VariableRequirement; id: string }[] = [];
  const required: unknown[] = [];
  for (const r of requirements) {
    checkDeadline();
    const assigned = await db
      .prepare(
        "SELECT credential_id AS id FROM formation_variable_assignments WHERE owner_user_id=? AND search_id=? AND derivation_ref=? AND name=? AND phase=?",
      )
      .bind(owner, search, derivation, r.name, r.phase)
      .first<{ id: string }>();
    let rows = await listVariables(db, owner);
    checkDeadline();
    let candidates = rows.filter(
      (v) =>
        v.revoked_at_ms === null &&
        matchesVariable(v.metadata, r, application, search, current()),
    );
    if (assigned) candidates = candidates.filter((v) => v.id === assigned.id);
    if (!assigned && candidates.length === 0 && r.temporary) {
      const stable = await crypto.subtle.digest(
        "SHA-256",
        new TextEncoder().encode(
          JSON.stringify([owner, search, application, r]),
        ),
      );
      const id =
        "temporary_" +
        Array.from(new Uint8Array(stable), (b) =>
          b.toString(16).padStart(2, "0"),
        ).join("");
      // An existing expired/revoked value is missing input, never a new
      // automatic registration with a later round's deadline.
      if (!rows.some((v) => v.id === id)) {
        const bytes = crypto.getRandomValues(new Uint8Array(32));
        const value = Array.from(bytes, (b) =>
          b.toString(16).padStart(2, "0"),
        ).join("");
        await registerVariable(
          db,
          master,
          owner,
          {
            requirement: r,
            applications: [application],
            reuse: "this_formation",
            formation_id: search,
            expires_at_ms: temporaryDeadline,
          },
          value,
          now,
          id,
          true,
        );
      }
      rows = await listVariables(db, owner);
      checkDeadline();
      candidates = rows.filter(
        (v) =>
          v.id === id &&
          v.revoked_at_ms === null &&
          matchesVariable(v.metadata, r, application, search, current()),
      );
    }
    if (candidates.length !== 1) {
      required.push({
        requirement: r,
        reason:
          candidates.length > 1
            ? "ambiguous_scope"
            : missingReason(
                rows,
                r,
                application,
                search,
                current(),
                assigned?.id,
              ),
        candidates: candidates.map((v) => ({ id: v.id, metadata: v.metadata })),
        obtain:
          r.kind === "service_credential"
            ? "Register an authorized service credential with matching application, resource, operation and phase."
            : "Provide the required configuration, selecting this Formation or reusable scope.",
      });
      continue;
    }
    const id = candidates[0].id;
    checkDeadline();
    await db
      .prepare(
        "INSERT OR IGNORE INTO formation_variable_assignments VALUES (?,?,?,?,?,?)",
      )
      .bind(owner, search, derivation, r.name, r.phase, id)
      .run();
    const chosen = await db
      .prepare(
        "SELECT credential_id AS id FROM formation_variable_assignments WHERE owner_user_id=? AND search_id=? AND derivation_ref=? AND name=? AND phase=?",
      )
      .bind(owner, search, derivation, r.name, r.phase)
      .first<{ id: string }>();
    if (chosen?.id !== id)
      throw new VariableResolutionError("variable_assignment_conflict");
    selected.push({ r, id });
  }
  if (required.length)
    throw new VariableResolutionError("needs_input", required);
  const resolved = [];
  for (const { r, id } of selected) {
    checkDeadline();
    const row = await db
      .prepare(
        "SELECT v.encrypted_value FROM formation_variable_values v JOIN formation_variable_metadata m ON m.id=v.credential_id WHERE m.id=? AND m.owner_user_id=? AND m.revoked_at_ms IS NULL AND m.expires_at_ms>?",
      )
      .bind(id, owner, current())
      .first<{ encrypted_value: string }>();
    if (!row)
      throw new VariableResolutionError("needs_input", [
        { requirement: r, reason: "expired_or_revoked" },
      ]);
    let value: string;
    try {
      value = await decryptSecret(master, row.encrypted_value);
    } catch {
      throw new VariableResolutionError("credential_store_unavailable");
    }
    checkDeadline();
    resolved.push({
      name: r.name,
      phase: r.phase,
      grant_ref: "formation-variable:" + id,
      value,
      artifact_embedding: r.artifact_embedding,
      rebuild_required: r.phase !== "runtime",
    });
  }
  checkDeadline();
  for (const { r, id } of selected) {
    const live = await db
      .prepare(
        "SELECT expires_at_ms,revoked_at_ms FROM formation_variable_metadata WHERE id=? AND owner_user_id=?",
      )
      .bind(id, owner)
      .first<{ expires_at_ms: number; revoked_at_ms: number | null }>();
    checkDeadline();
    if (!live || live.revoked_at_ms !== null || live.expires_at_ms <= current())
      throw new VariableResolutionError("needs_input", [
        {
          requirement: r,
          reason: live?.revoked_at_ms !== null ? "revoked" : "expired",
        },
      ]);
  }
  checkDeadline();
  return resolved;
}
