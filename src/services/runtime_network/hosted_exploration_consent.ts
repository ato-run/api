/** Owner confirmation of the exact immutable Search reviewed by the user.
 * Internal service only: owner and clock must come from authenticated server
 * context. Confirmation alone never starts a worker or grants execution. */
import { sql } from "drizzle-orm";
import { createDb } from "../../db";
import { hostedBudgetBinding } from "./hosted_driver_lease";
import { z } from "zod";
import { hostedProviderName } from "./hosted_prepared_request";

const refPattern = /^sha256:[0-9a-f]{64}$/;
async function digest(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return `sha256:${Array.from(hash, (b) => b.toString(16).padStart(2, "0")).join("")}`;
}
type Frozen = { frozen_json: string };

/** A hosted Search exists before its owner has reviewed it. Do not consume
 * a proposal round's short timeout while that review is still on screen.
 * Other Search entry points retain their existing scheduling semantics. */
export async function hostedReviewPending(db: ReturnType<typeof createDb>, owner: string, search: string) {
  const rows = await db.all(sql`SELECT 1 FROM hosted_exploration_preparations p
    WHERE p.owner_user_id=${owner} AND p.search_id=${search} AND p.status='prepared'
      AND NOT EXISTS (SELECT 1 FROM hosted_exploration_consents g
        WHERE g.owner_user_id=p.owner_user_id AND g.search_id=p.search_id AND g.status='active')`);
  return rows.length > 0;
}
const previewShape = z.object({
  base_contract:z.record(z.unknown()),
  browser_contract:z.unknown().optional(),
  policy:z.object({budget:z.unknown(),exploration:z.object({
    max_provider_calls:z.number(),max_provider_cost_usd_micros:z.number(),
    max_provider_input_tokens:z.number(),max_provider_output_tokens:z.number(),
  }).passthrough()}).passthrough(),
}).passthrough();
const sourceShape = z.object({source_archive_origin:z.object({source_selection:z.object({
  kind:z.literal("git_hub"),owner:z.string(),repository:z.string(),resolved_commit_sha:z.string(),subdirectory:z.string(),
}).passthrough()}).passthrough()}).passthrough();

/** Show exactly what the owner will confirm, without exposing binding values. */
export async function hostedExplorationPreview(db:D1Database,owner:string,search:string) {
  const row=await db.prepare(`SELECT s.frozen_json,s.deadline_at,r.id,r.request_json FROM runtime_network_searches s
    JOIN satisfy_requests r ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
    WHERE s.owner_user_id=? AND s.search_id=? AND r.status='running'
      AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=s.owner_user_id)`)
    .bind(owner,search).first<{frozen_json:string;deadline_at:string;id:string;request_json:string}>();
  if (!row) throw new Error("hosted_consent_not_found");
  const frozen=previewShape.safeParse(JSON.parse(row.frozen_json));
  const request=sourceShape.safeParse(JSON.parse(row.request_json));
  if (!frozen.success || !request.success) throw new Error("hosted_consent_ineligible");
  const source=request.data.source_archive_origin.source_selection, exploration=frozen.data.policy.exploration;
  const provider=hostedProviderName(exploration);
  return {search_id:search,satisfy_id:row.id,preview_ref:await digest(row.frozen_json),deadline_at:row.deadline_at,
    source:{owner:source.owner,repository:source.repository,commit:source.resolved_commit_sha,subdirectory:source.subdirectory},
    contract:frozen.data.base_contract,browser_contract:frozen.data.browser_contract ?? null,budget:frozen.data.policy.budget,
    provider_limits:{provider,max_calls:exploration.max_provider_calls,max_cost_usd_micros:exploration.max_provider_cost_usd_micros,
      max_input_tokens:exploration.max_provider_input_tokens,max_output_tokens:exploration.max_provider_output_tokens}};
}

/** Opaque preview version, not a user-facing ContractRef or an authority grant. */
export async function hostedExplorationPreviewRef(db: D1Database, owner: string, search: string): Promise<string> {
  const row = await db.prepare("SELECT frozen_json FROM runtime_network_searches s WHERE owner_user_id=? AND search_id=? AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=s.owner_user_id)")
    .bind(owner,search).first<Frozen>();
  if (!row?.frozen_json) throw new Error("hosted_consent_not_found");
  return digest(row.frozen_json);
}

/** Confirmation applies only to a single owned, running, GitHub-origin Search
 * and to the exact frozen bytes whose preview version the owner accepted. */
export async function confirmHostedExploration(db: D1Database, input: {
  owner: string; search: string; satisfyId: string; previewRef: string; now: Date;
}) {
  if (!refPattern.test(input.previewRef) || !Number.isFinite(input.now.getTime())) throw new Error("hosted_consent_invalid");
  const frozen = await db.prepare("SELECT frozen_json FROM runtime_network_searches WHERE owner_user_id=? AND search_id=?")
    .bind(input.owner,input.search).first<Frozen>();
  if (!frozen?.frozen_json) throw new Error("hosted_consent_not_found");
  if (await digest(frozen.frozen_json) !== input.previewRef) throw new Error("hosted_consent_preview_changed");
  const hostedBinding = await hostedBudgetBinding(input.owner,input.search);
  const now = input.now.toISOString();
  const rows = await createDb(db).all(sql`INSERT INTO hosted_exploration_consents(owner_user_id,search_id,satisfy_id,frozen_json,status,created_at)
    SELECT s.owner_user_id,s.search_id,r.id,s.frozen_json,'active',${now}
      FROM runtime_network_searches s JOIN satisfy_requests r
        ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
      WHERE s.owner_user_id=${input.owner} AND s.search_id=${input.search} AND r.id=${input.satisfyId}
        AND r.status='running' AND s.deadline_at>${now} AND s.frozen_json=${frozen.frozen_json}
        AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=s.owner_user_id)
        AND json_type(s.frozen_json,'$.policy.exploration')='object'
        AND json_extract(s.frozen_json,'$.policy.exploration.provider_budget_binding_ref')=${hostedBinding}
        AND json_type(s.frozen_json,'$.candidates')='array' AND json_array_length(s.frozen_json,'$.candidates')=0
        AND NOT EXISTS (SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests ar ON ar.id=a.satisfy_id
          WHERE ar.requested_by_user_id=s.owner_user_id AND ar.search_id=s.search_id)
        AND NOT EXISTS (SELECT 1 FROM satisfy_proposal_rounds p WHERE p.owner_user_id=s.owner_user_id
          AND p.search_id=s.search_id AND p.status!='open')
        AND json_extract(r.request_json,'$.source_archive_origin.source_selection.kind')='git_hub'
        AND json_extract(r.request_json,'$.source.archive_digest') IS NOT NULL
        AND json_extract(r.request_json,'$.source.archive_digest')=json_extract(s.frozen_json,'$.initial_source.archive_digest')
        AND json_extract(r.request_json,'$.source.closure_ref')=json_extract(s.frozen_json,'$.initial_source.closure_ref')
    ON CONFLICT(owner_user_id,search_id) DO NOTHING RETURNING status`);
  if (rows.length) return {created:true};
  const previous = await db.prepare(`SELECT g.satisfy_id,g.frozen_json,g.status,r.status AS request_status,s.deadline_at
    FROM hosted_exploration_consents g JOIN satisfy_requests r ON r.id=g.satisfy_id AND r.requested_by_user_id=g.owner_user_id AND r.search_id=g.search_id
    JOIN runtime_network_searches s ON s.owner_user_id=g.owner_user_id AND s.search_id=g.search_id
    WHERE g.owner_user_id=? AND g.search_id=?
      AND NOT EXISTS (SELECT 1 FROM account_deletions deleted WHERE deleted.user_id=g.owner_user_id)
      AND json_extract(r.request_json,'$.source_archive_origin.source_selection.kind')='git_hub'
      AND json_extract(r.request_json,'$.source.archive_digest')=json_extract(s.frozen_json,'$.initial_source.archive_digest')
      AND json_extract(r.request_json,'$.source.closure_ref')=json_extract(s.frozen_json,'$.initial_source.closure_ref')`)
    .bind(input.owner,input.search).first<{satisfy_id:string;frozen_json:string;status:string;request_status:string;deadline_at:string}>();
  if (previous?.status === "active" && previous.request_status === "running" && previous.deadline_at > now &&
      previous.satisfy_id === input.satisfyId && previous.frozen_json === frozen.frozen_json)
    return {created:false};
  throw new Error(previous ? "hosted_consent_conflict" : "hosted_consent_ineligible");
}

/** Revocation fences future hosted actions; already-sent effects may continue. */
export async function revokeHostedExploration(db: D1Database, owner: string, search: string, now: Date) {
  if (!Number.isFinite(now.getTime())) throw new Error("hosted_consent_invalid");
  const result = await db.prepare("UPDATE hosted_exploration_consents SET status='revoked',revoked_at=? WHERE owner_user_id=? AND search_id=? AND status='active'")
    .bind(now.toISOString(),owner,search).run();
  return {revoked:result.meta.changes === 1};
}
