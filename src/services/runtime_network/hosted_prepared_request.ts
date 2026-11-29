/** Validate the pinned Worker's proposed first-profile request before storage.
 * The Worker alone proves source membership from the verified archive; the
 * common Rust authority remains responsible for K and Search semantics. */
import { z } from "zod";
import { SourceSatisfyRequestSchema } from "./protocol";
import { hostedBudgetBinding } from "./hosted_driver_lease";
import { runSearchAuthority, validateFrozenContract } from "./receipt_authority";
import { frozenSearchJson } from "./search_state";
import type { SourceArchiveOrigin } from "./source_archive_intake";

export const HOSTED_PLAN={max_calls:1,input_token_cap:32768,output_token_cap:1024,input_price:3_000_000,output_price:15_000_000,ceiling_usd_micros:113664} as const;
// Conservatively include the 1-hour cache-write rate and the documented 5%
// BYOK surcharge, even though this profile does not request prompt caching.
export const HOSTED_OPENROUTER_PLAN={...HOSTED_PLAN,input_price:6_300_000,output_price:15_750_000,ceiling_usd_micros:222567} as const;
export const HOSTED_PROVIDER={provider:"anthropic",model:"claude-sonnet-4-6",endpoint:"https://api.anthropic.com",
  prompt_version:"ato.formation-candidate-producer-prompt/3",max_output_tokens:1024,timeout_ms:30000} as const;
export const HOSTED_OPENROUTER_PROVIDER={...HOSTED_PROVIDER,provider:"openrouter",model:"anthropic/claude-sonnet-4.6",endpoint:"https://openrouter.ai"} as const;
export const HOSTED_PROMPT_DIGEST="sha256:3b214bbf4e90ddcefa50746ecc21e024f31210a80924386bbe086eddc3d5e87e";
export function hostedProviderName(exploration:unknown):"anthropic"|"openrouter"|null {
  for(const [provider,plan] of [[HOSTED_PROVIDER,HOSTED_PLAN],[HOSTED_OPENROUTER_PROVIDER,HOSTED_OPENROUTER_PLAN]] as const) {
    const result=runSearchAuthority({operation:"validate_provider_journal",plans:[plan],exploration,plan_index:0,
      provider_config:provider,prompt_digest:HOSTED_PROMPT_DIGEST,history:[],next:null});
    if(result.status==="provider_journal_validated")return provider.provider;
  }
  return null;
}
const intentSchema=z.object({path:z.string().min(1).max(512).regex(/^\/[A-Za-z0-9/_~.%-]*$/),status:z.literal(200)}).strict();
const contractSchema=z.object({schema:z.literal("ato.contract/1"),requirements:z.tuple([z.object({id:z.literal("root"),verifier:z.literal("ato.contract.http@1"),
  port:z.literal("app.http"),method:z.literal("GET"),path:z.string(),status:z.literal(200)}).strict()])}).strict();
const budget={max_attempts:1,mode:"first_pass",deadline_seconds:600,max_transfer_bytes:16*1024*1024,max_expanded_bytes:128*1024*1024,max_stored_bytes:128*1024*1024};
const proposalPolicy={max_proposal_rounds:1,max_proposals:1,timeout_ms:30000,allow_source_text:true,max_source_bytes:16384};
const same=(a:unknown,b:unknown)=>JSON.stringify(a)===JSON.stringify(b);
function refuse():never {throw new Error("hosted_preparation_request_refused");}

export async function validateHostedPreparedRequest(raw:unknown,scope:{owner:string;search:string;intent:unknown;origin:SourceArchiveOrigin}) {
  const intent=intentSchema.safeParse(scope.intent),parsed=SourceSatisfyRequestSchema.safeParse(raw);
  if(!intent.success || !parsed.success)return refuse();
  const request=parsed.data,contract=contractSchema.safeParse(request.base_contract),d=scope.origin.result.archive_descriptor;
  if(!contract.success || contract.data.requirements[0].path!==intent.data.path || request.search_id!==scope.search ||
      request.browser_contract!==undefined || request.authorized_derivations.length!==0 || request.runtime_constraint.kind!=="any" ||
      Object.keys(request.bindings).length!==0 || request.policy.network!=="denied" || !request.policy.allow_managed ||
      request.policy.generation || request.policy.decision || !request.policy.proposal || !request.policy.exploration ||
      !("content_ref" in request.source) || request.source.content_ref!==d.source_archive_digest ||
      request.source.archive_digest!==d.source_archive_digest || request.source.archive_bytes!==d.size_bytes || request.source.closure_ref!==d.source_closure_ref)
    return refuse();
  const b=request.budget;
  if(b.max_attempts!==budget.max_attempts || b.mode!==budget.mode || b.deadline_seconds!==budget.deadline_seconds ||
      b.max_transfer_bytes!==budget.max_transfer_bytes || b.max_expanded_bytes!==budget.max_expanded_bytes || b.max_stored_bytes!==budget.max_stored_bytes)
    return refuse();
  const p=request.policy.proposal,plan=p.execution_plan;
  if(!plan || plan.runtime_port_operations!==true || (plan.private_process_no_build!==undefined && plan.private_process_no_build!==true) ||
      plan.source_oci!==undefined || !same(plan.toolchains,{python:"3.12.7"}) ||
      p.modifiable_derivation_refs.length || Object.keys(p.source_domain.entrypoints).length || Object.keys(p.source_domain.modules).length ||
      p.python_http_process!==null || p.node_static_workspace!==undefined || !same(p.policy,proposalPolicy))return refuse();
  const e=request.policy.exploration;
  const httpBind={authority:[{phase:"runtime",protocol:"ato.http@1",resource:"app.http",operation:"bind"}]};
  // Keep old already-prepared empty ceilings valid; the new profile grants
  // only the fixed Contract's isolated inbound Port, never egress.
  if(e.formation.max_rounds!==1 || e.formation.max_retries!==0 || !(same(e.ceiling,{}) || same(e.ceiling,httpBind)) || e.max_provider_calls!==1 || e.max_inspections!==0 ||
      ![HOSTED_PLAN.ceiling_usd_micros,HOSTED_OPENROUTER_PLAN.ceiling_usd_micros].includes(e.max_provider_cost_usd_micros as 113664|222567) || e.max_provider_input_tokens!==HOSTED_PLAN.input_token_cap ||
      e.max_provider_output_tokens!==HOSTED_PLAN.output_token_cap || e.provider_budget_binding_ref!==await hostedBudgetBinding(scope.owner,scope.search) ||
      e.decision_provider_configuration_ref || e.reasoning || (e.max_network_transfer_bytes??0)!==0 || (e.max_network_transfer_bytes_per_attempt??0)!==0)
    return refuse();
  if(validateFrozenContract(request).status!=="accepted")return refuse();
  if(!hostedProviderName(e))return refuse();
  frozenSearchJson(request);
  return request;
}
