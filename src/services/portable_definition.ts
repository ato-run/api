/**
 * The accepted portable-application admission row.
 *
 * The query that produces it lives next to the publication rules
 * (services/curation/portable-definition.ts); the row shape is shared with the
 * publication evidence, so the declaration lives in core rather than in the
 * commercial curation module.
 */
export interface PortableDefinition {
  import_id: string;
  bundle_id: string;
  bundle_sha256: string;
  root_contract_ref: string;
  selected_derivation_ref: string;
  verification_receipt_json: string;
  run_id: string;
  lease_id: string;
  verification_attempt_id: string;
  ready_execution_evidence_json: string;
  validator_report_json: string;
  transport_digest: string;
  bundle_contract_ref: string;
  application_ref: string;
  derivation_refs_json: string;
  format_version: number;
  profile: string;
  instance_id: string;
  compute_id: string;
  compute_schema_id: string;
}
