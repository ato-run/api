-- GENERATED FILE. DO NOT EDIT.
-- The SQLite schema of the self-hosted Coordinator: the tables, indexes,
-- triggers and views reached by the modules of the self-hosted bundle.
-- Derived from schema/schema.sql for the modules of the self-hosted bundle.
-- Regenerate with: pnpm schema:selfhost

CREATE TABLE `account` (
	`id` text PRIMARY KEY NOT NULL,
	`accountId` text NOT NULL,
	`providerId` text NOT NULL,
	`userId` text NOT NULL,
	`accessToken` text,
	`refreshToken` text,
	`idToken` text,
	`accessTokenExpiresAt` integer,
	`refreshTokenExpiresAt` integer,
	`scope` text,
	`password` text,
	`createdAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL,
	`updatedAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL
);

CREATE TABLE account_deletions (
 user_id TEXT PRIMARY KEY,
 requested_at TEXT NOT NULL,
 completed_at TEXT,
 image_keys_json TEXT NOT NULL
);

CREATE TABLE "activities" (
  id TEXT PRIMARY KEY NOT NULL,
  host_user_id TEXT,
  template_id TEXT,
  template_version INTEGER,
  source_kind TEXT,
  source_post_id TEXT,
  source_share_id TEXT,
  source_computation_ref TEXT,
  originating_run_id TEXT,
  participation_mode TEXT NOT NULL,
  layout TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting',
  starts_at TEXT,
  ended_at TEXT,
  expires_at TEXT NOT NULL,
  end_reason TEXT,
  experience_url TEXT NOT NULL DEFAULT '',
  experience_origin TEXT NOT NULL DEFAULT '',
  experience_manifest_digest TEXT NOT NULL DEFAULT '',
  bridge_protocol TEXT NOT NULL DEFAULT '',
  event_seq INTEGER NOT NULL DEFAULT 0,
  root_run_id TEXT NOT NULL,
  root_actor_id TEXT NOT NULL,
  composition_version INTEGER NOT NULL DEFAULT 1,
  owner_kind TEXT NOT NULL,
  owner_principal_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CONSTRAINT activities_source_union_ck CHECK (
    (
      source_kind = 'capsule_continuation' AND
      source_post_id IS NOT NULL AND source_share_id IS NOT NULL AND
      source_computation_ref IS NOT NULL AND
      template_id IS NULL AND template_version IS NULL
    ) OR (
      source_kind IS NULL AND source_post_id IS NULL AND
      source_share_id IS NULL AND source_computation_ref IS NULL AND
      originating_run_id IS NULL AND
      template_id IN (
        'tobu-tobu-girl-dx',
        'browser-runner-static-v0',
        'browser-runner-external-v0'
      ) AND template_version = 1
    )
  ),
  CONSTRAINT activities_source_share_ck CHECK (
    source_share_id IS NULL OR
    (length(source_share_id) = 68 AND source_share_id GLOB 'cps_[0-9a-f]*')
  ),
  CONSTRAINT activities_source_computation_ck CHECK (
    source_computation_ref IS NULL OR
    (length(source_computation_ref) = 71 AND source_computation_ref GLOB 'blake3:[0-9a-f]*')
  ),
  CONSTRAINT activities_participation_mode_ck CHECK (
    participation_mode IN ('parallel_runs', 'parallel_local_runs', 'shared_hosted_run')
  ),
  CONSTRAINT activities_layout_ck CHECK (layout = 'split_horizontal'),
  CONSTRAINT activities_status_ck CHECK (status IN ('waiting', 'live', 'ended')),
  CONSTRAINT activities_end_reason_ck CHECK (
    end_reason IS NULL OR end_reason IN ('user', 'timeout', 'host_reload', 'host_disconnect')
  ),
  CONSTRAINT activities_owner_ck CHECK (
    (owner_kind = 'user' AND host_user_id IS NOT NULL AND owner_principal_id = host_user_id) OR
    (owner_kind = 'participation' AND host_user_id IS NULL)
  ),
  CONSTRAINT activities_composition_version_ck CHECK (composition_version >= 1),
  CONSTRAINT activities_event_seq_ck CHECK (event_seq >= 0)
);

CREATE TABLE activity_actors (
  id TEXT PRIMARY KEY NOT NULL,
  activity_id TEXT NOT NULL,
  parent_actor_id TEXT,
  current_run_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  controller_epoch INTEGER NOT NULL DEFAULT 0,
  grant_json TEXT NOT NULL,
  grant_version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  paused_at TEXT,
  revoked_at TEXT,
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  FOREIGN KEY (parent_actor_id) REFERENCES activity_actors(id),
  CONSTRAINT activity_actors_status_ck CHECK (status IN ('active', 'paused', 'revoked')),
  CONSTRAINT activity_actors_epoch_ck CHECK (controller_epoch >= 0),
  CONSTRAINT activity_actors_grant_version_ck CHECK (grant_version >= 1),
  CONSTRAINT activity_actors_grant_json_ck CHECK (json_valid(grant_json)),
  CONSTRAINT activity_actors_display_name_ck CHECK (length(display_name) BETWEEN 1 AND 80)
);

CREATE TABLE activity_composition_connections (
  id TEXT PRIMARY KEY NOT NULL,
  activity_id TEXT NOT NULL,
  from_node_id TEXT NOT NULL,
  from_port_id TEXT NOT NULL,
  to_node_id TEXT NOT NULL,
  to_port_id TEXT NOT NULL,
  protocol_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  removed_at TEXT,
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE
);

CREATE TABLE activity_composition_members (
  activity_id TEXT NOT NULL,
  node_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  actor_id TEXT,
  role TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  ended_at TEXT,
  PRIMARY KEY (activity_id, node_id),
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_id) REFERENCES activity_actors(id),
  CONSTRAINT activity_composition_members_role_ck CHECK (
    role IN ('actor', 'application', 'shared', 'support')
  ),
  CONSTRAINT activity_composition_members_status_ck CHECK (
    status IN ('active', 'ended', 'failed', 'revoked')
  )
);

CREATE TABLE activity_controller_bindings (
  id TEXT PRIMARY KEY NOT NULL,
  activity_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  issued_by_owner_principal TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_used_at TEXT,
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_id) REFERENCES activity_actors(id) ON DELETE CASCADE,
  CONSTRAINT activity_controller_bindings_token_hash_ck CHECK (length(token_hash) = 64)
);

CREATE TABLE activity_controller_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  binding_id TEXT NOT NULL,
  activity_id TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  actor_run_id TEXT NOT NULL,
  epoch INTEGER NOT NULL,
  controller_kind TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  released_at TEXT,
  fenced_at TEXT,
  expires_at TEXT NOT NULL, mcp_client_kind TEXT,
  FOREIGN KEY (binding_id) REFERENCES activity_controller_bindings(id),
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_id) REFERENCES activity_actors(id) ON DELETE CASCADE,
  CONSTRAINT activity_controller_sessions_epoch_ck CHECK (epoch >= 1),
  CONSTRAINT activity_controller_sessions_kind_ck CHECK (
    controller_kind IN ('human_web', 'codex_mcp', 'claude_mcp', 'external_mcp')
  ),
  CONSTRAINT activity_controller_sessions_status_ck CHECK (
    status IN ('active', 'released', 'fenced', 'expired', 'revoked')
  ),
  CONSTRAINT activity_controller_sessions_token_hash_ck CHECK (length(token_hash) = 64)
);

CREATE TABLE activity_participants (
  id TEXT PRIMARY KEY NOT NULL,
  activity_id TEXT NOT NULL,
  principal_kind TEXT NOT NULL,
  user_id TEXT,
  display_name TEXT NOT NULL,
  seat_index INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'joined',
  joined_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  ready_at TEXT,
  left_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')), actor_id TEXT,
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  CONSTRAINT activity_participants_principal_kind_ck CHECK (principal_kind IN ('user', 'guest')),
  CONSTRAINT activity_participants_principal_user_ck CHECK (
    (principal_kind = 'user' AND user_id IS NOT NULL) OR
    (principal_kind = 'guest' AND user_id IS NULL)
  ),
  CONSTRAINT activity_participants_display_name_ck CHECK (length(display_name) BETWEEN 1 AND 80),
  CONSTRAINT activity_participants_seat_ck CHECK (seat_index IN (0, 1)),
  CONSTRAINT activity_participants_status_ck CHECK (status IN ('joined', 'ready', 'left'))
);

CREATE TABLE "activity_run_operation_receipts" (
  id TEXT PRIMARY KEY NOT NULL,
  activity_run_id TEXT NOT NULL,
  run_seq INTEGER NOT NULL,
  operation_id TEXT NOT NULL,
  actor_participant_id TEXT,
  actor_id TEXT,
  actor_run_id TEXT,
  controller_session_id TEXT,
  controller_epoch INTEGER,
  surface_id TEXT,
  surface_epoch INTEGER,
  client_seq INTEGER NOT NULL,
  result TEXT NOT NULL,
  record_ref TEXT,
  error_code TEXT,
  applied_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  FOREIGN KEY (activity_run_id) REFERENCES activity_runs(id) ON DELETE CASCADE,
  FOREIGN KEY (actor_participant_id) REFERENCES activity_participants(id),
  FOREIGN KEY (actor_id) REFERENCES activity_actors(id),
  CONSTRAINT activity_run_operation_receipts_actor_ck CHECK (
    actor_participant_id IS NOT NULL OR actor_id IS NOT NULL
  ),
  CONSTRAINT activity_run_operation_receipts_run_seq_ck CHECK (run_seq >= 1),
  CONSTRAINT activity_run_operation_receipts_client_seq_ck CHECK (client_seq >= 0),
  CONSTRAINT activity_run_operation_receipts_result_ck CHECK (
    result IN (
      'applied', 'rejected', 'duplicate', 'applied_after_abort_requested',
      'failed', 'aborted'
    )
  )
);

CREATE TABLE activity_runs (
  id TEXT PRIMARY KEY NOT NULL,
  activity_id TEXT NOT NULL,
  slot_index INTEGER NOT NULL,
  placement TEXT NOT NULL,
  executor_participant_id TEXT,
  runner_lease_id TEXT,
  adapter_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'waiting',
  experience_url TEXT NOT NULL,
  experience_origin TEXT NOT NULL,
  experience_manifest_digest TEXT NOT NULL,
  bridge_protocol TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')), execution_run_id TEXT, node_id TEXT NOT NULL DEFAULT '', actor_id TEXT, role TEXT NOT NULL DEFAULT 'application', runner_instance_id TEXT,
  FOREIGN KEY (activity_id) REFERENCES activities(id) ON DELETE CASCADE,
  FOREIGN KEY (executor_participant_id) REFERENCES activity_participants(id),
  CONSTRAINT activity_runs_slot_ck CHECK (slot_index IN (0, 1)),
  CONSTRAINT activity_runs_placement_ck CHECK (placement IN ('participant_local', 'runner_hosted')),
  CONSTRAINT activity_runs_adapter_ck CHECK (adapter_id = 'ato.browser@1'),
  CONSTRAINT activity_runs_status_ck CHECK (
    status IN ('waiting', 'preparing', 'ready', 'live', 'ended', 'failed')
  )
);

CREATE TABLE `admin_users` (
	`id` text PRIMARY KEY NOT NULL,
	`user_id` text,
	`github_account_id` text,
	`github_login` text,
	`publisher_id` text,
	`is_active` integer DEFAULT 1 NOT NULL,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
);

CREATE TABLE adoption_cas_guard (
  ok INTEGER NOT NULL CHECK (ok = 1)
);

CREATE TABLE ai_run_grants (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL,
  budget_cost_micros INTEGER NOT NULL,
  spent_cost_micros INTEGER NOT NULL DEFAULT 0,
  spent_prompt_tokens INTEGER NOT NULL DEFAULT 0,
  spent_completion_tokens INTEGER NOT NULL DEFAULT 0,
  call_count INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE app_invites (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  access_model TEXT,
  mode TEXT NOT NULL,
  source_instance_id TEXT NOT NULL,
  source_compute_id TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  shared_with_policy TEXT NOT NULL DEFAULT 'anyone_with_link',
  permission TEXT NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
, hide_ato_branding INTEGER NOT NULL DEFAULT 0);

CREATE TABLE app_proxy_bindings (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  lease_id TEXT,
  runner_id TEXT,
  workspace_id TEXT,
  owner_user_id TEXT NOT NULL,
  host_slug TEXT NOT NULL,
  host TEXT NOT NULL,
  upstream_kind TEXT NOT NULL DEFAULT 'direct',
  upstream_url TEXT,
  state TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT
, embed_policy TEXT NOT NULL DEFAULT 'sandboxed', access_mode TEXT NOT NULL DEFAULT 'owner', principal_type TEXT NOT NULL DEFAULT 'user', surface_contract_version TEXT, surface_json TEXT);

CREATE TABLE artifacts (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  media_type TEXT,
  byte_size INTEGER NOT NULL,
  width INTEGER,
  height INTEGER,
  metadata_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),

  CONSTRAINT artifacts_kind_ck CHECK (length(kind) > 0),
  CONSTRAINT artifacts_digest_ck CHECK (instr(content_digest, ':') > 1),
  CONSTRAINT artifacts_byte_size_ck CHECK (byte_size >= 0),
  CONSTRAINT artifacts_dimensions_ck CHECK (
    (width IS NULL AND height IS NULL) OR
    (width > 0 AND height > 0)
  ),
  CONSTRAINT artifacts_metadata_json_ck CHECK (
    json_valid(metadata_json) AND json_type(metadata_json) = 'object'
  )
);

CREATE TABLE auth_session_revocations (
  token_hash TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  revoked_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE capability_snapshots (
  id TEXT PRIMARY KEY NOT NULL,
  recipe_id TEXT NOT NULL,
  source_import_id TEXT,
  network TEXT,
  fs_writes TEXT,
  side_effects TEXT,
  secrets_required INTEGER,
  required_env_json TEXT NOT NULL DEFAULT '[]',
  services_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE `capsule_access_grants` (
	`id` text PRIMARY KEY NOT NULL,
	`capsule_id` text NOT NULL,
	`user_id` text NOT NULL,
	`granted_by_user_id` text NOT NULL,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
);

CREATE TABLE capsule_authoring_local_uploads (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'uploaded', 'complete', 'expired', 'cancelled')),
  object_key TEXT NOT NULL UNIQUE,
  manifest_toml TEXT,
  manifest_digest TEXT,
  source_root TEXT NOT NULL DEFAULT '.',
  display_name TEXT NOT NULL,
  observed_file_count INTEGER NOT NULL CHECK (observed_file_count >= 0),
  observed_uncompressed_bytes INTEGER NOT NULL
    CHECK (observed_uncompressed_bytes >= 0),
  archive_digest TEXT,
  compressed_bytes INTEGER,
  uncompressed_bytes INTEGER,
  file_count INTEGER,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  completed_at TEXT
);

CREATE TABLE capsule_authoring_sessions (
  id TEXT PRIMARY KEY,
  submission_id TEXT NOT NULL,
  source_kind TEXT NOT NULL CHECK (
    source_kind IN ('git', 'local_tree', 'uploaded_archive', 'existing_capsule_config')
  ),
  state TEXT NOT NULL DEFAULT 'created' CHECK (
    state IN (
      'created', 'source_resolved', 'configuring', 'building', 'running',
      'author_verified', 'recipe_generated', 'clean_replay_verified',
      'sealed', 'published'
    )
  ),
  setup_mode TEXT CHECK (
    setup_mode IS NULL OR setup_mode IN ('suggested', 'manual', 'existing_config')
  ),
  source_revision_id TEXT,
  current_program_intent_id TEXT,
  current_source_overlay_id TEXT,
  current_clean_replay_receipt_id TEXT,
  current_ready_state_seal_id TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), source_closure_id TEXT, current_capsule_revision_id TEXT, resolution_lock_digest TEXT, current_state_diff_digest TEXT, selected_screenshot_asset_id TEXT,
  UNIQUE (submission_id)
);

CREATE TABLE capsule_bundle_validation_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  bundle_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'queued',
  agent_id TEXT,
  claim_id TEXT,
  claim_expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT,
  CONSTRAINT capsule_bundle_validation_jobs_id_ck CHECK (id GLOB 'bvj_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT capsule_bundle_validation_jobs_status_ck CHECK (status IN ('queued', 'claimed', 'completed', 'failed')),
  CONSTRAINT capsule_bundle_validation_jobs_claim_ck CHECK (
    (status = 'claimed' AND agent_id IS NOT NULL AND claim_id IS NOT NULL AND claim_expires_at IS NOT NULL) OR
    (status != 'claimed')
  )
);

CREATE TABLE "capsule_bundles" (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  transport_digest TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  storage_key TEXT NOT NULL UNIQUE,
  validation_status TEXT NOT NULL DEFAULT 'uploading',
  root_computation_ref TEXT,
  profile TEXT,
  root_contract_ref TEXT,
  application_ref TEXT,
  derivation_refs_json TEXT,
  validator_report_json TEXT,
  format_version INTEGER,
  materializations_json TEXT,
  exported_ports_json TEXT,
  required_bindings_json TEXT,
  workspace_file_count INTEGER,
  structure_json TEXT,
  object_count INTEGER,
  decoded_size INTEGER,
  claimed_parent_post_id TEXT,
  claimed_parent_root TEXT,
  parent_reachable INTEGER,
  idempotency_key TEXT,
  rejection_code TEXT,
  object_graph_id TEXT,
  upload_expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  validated_at TEXT,
  CONSTRAINT capsule_bundles_id_ck CHECK (id GLOB 'bnd_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT capsule_bundles_digest_ck CHECK (transport_digest GLOB 'sha256:[0-9a-f]*' AND length(transport_digest) = 71),
  CONSTRAINT capsule_bundles_size_ck CHECK (size_bytes > 0 AND size_bytes <= 268435456),
  CONSTRAINT capsule_bundles_status_ck CHECK (validation_status IN ('uploading', 'validating', 'ready', 'rejected')),
  CONSTRAINT capsule_bundles_root_ck CHECK (root_computation_ref IS NULL OR (root_computation_ref GLOB 'blake3:[0-9a-f]*' AND length(root_computation_ref) = 71)),
  CONSTRAINT capsule_bundles_contract_ck CHECK (root_contract_ref IS NULL OR (root_contract_ref GLOB 'sha256:[0-9a-f]*' AND length(root_contract_ref) = 71)),
  CONSTRAINT capsule_bundles_application_ck CHECK (application_ref IS NULL OR (application_ref GLOB 'sha256:[0-9a-f]*' AND length(application_ref) = 71)),
  CONSTRAINT capsule_bundles_parent_root_ck CHECK (claimed_parent_root IS NULL OR (claimed_parent_root GLOB 'blake3:[0-9a-f]*' AND length(claimed_parent_root) = 71)),
  CONSTRAINT capsule_bundles_parent_pair_ck CHECK ((claimed_parent_post_id IS NULL) = (claimed_parent_root IS NULL)),
  CONSTRAINT capsule_bundles_parent_reachable_ck CHECK (parent_reachable IS NULL OR parent_reachable IN (0, 1)),
  CONSTRAINT capsule_bundles_ready_ck CHECK (
    validation_status != 'ready' OR validated_at IS NOT NULL AND rejection_code IS NULL AND (
      format_version = 2 AND root_computation_ref IS NOT NULL AND
      materializations_json IS NOT NULL AND exported_ports_json IS NOT NULL AND
      required_bindings_json IS NOT NULL AND object_count IS NOT NULL AND
      decoded_size IS NOT NULL AND (claimed_parent_root IS NULL OR parent_reachable = 1)
      OR
      format_version = 3 AND root_computation_ref IS NULL AND
      profile = 'ato.portable-application/1' AND root_contract_ref IS NOT NULL AND
      application_ref IS NOT NULL AND derivation_refs_json IS NOT NULL AND
      validator_report_json IS NOT NULL AND object_count IS NOT NULL AND
      decoded_size IS NOT NULL AND claimed_parent_root IS NULL
      OR
      format_version = 4 AND root_computation_ref IS NULL AND
      profile = 'ato.portable-application/2' AND root_contract_ref IS NOT NULL AND
      application_ref IS NOT NULL AND derivation_refs_json IS NOT NULL AND
      validator_report_json IS NOT NULL AND object_count IS NOT NULL AND
      decoded_size IS NOT NULL AND claimed_parent_root IS NULL
    )
  ),
  CONSTRAINT capsule_bundles_rejected_ck CHECK (validation_status != 'rejected' OR rejection_code IS NOT NULL)
);

CREATE TABLE capsule_compose_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  lease_id TEXT NOT NULL UNIQUE,
  run_id TEXT NOT NULL UNIQUE,
  input_post_ids_json TEXT NOT NULL,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  output_bundle_id TEXT,
  output_post_id TEXT,
  error_code TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CONSTRAINT capsule_compose_status_ck CHECK (status IN ('queued', 'validating', 'ready', 'failed'))
);

CREATE TABLE capsule_hosted_binding_grants (
  run_id TEXT PRIMARY KEY NOT NULL,
  encrypted_payload TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE capsule_hosted_capture_attempts (
  id TEXT PRIMARY KEY NOT NULL,
  run_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN (
    'requested', 'capturing', 'uploading', 'validating', 'ready',
    'rejected', 'failed'
  )),
  captured_bundle_id TEXT UNIQUE,
  object_graph_id TEXT UNIQUE,
  child_post_id TEXT,
  error_code TEXT,
  claimed_at TEXT,
  point_captured_at TEXT,
  upload_started_at TEXT,
  validation_started_at TEXT,
  completed_at TEXT,
  queue_ms INTEGER CHECK (queue_ms IS NULL OR queue_ms >= 0),
  capture_ms INTEGER CHECK (capture_ms IS NULL OR capture_ms >= 0),
  upload_ms INTEGER CHECK (upload_ms IS NULL OR upload_ms >= 0),
  validation_ms INTEGER CHECK (validation_ms IS NULL OR validation_ms >= 0),
  total_ms INTEGER CHECK (total_ms IS NULL OR total_ms >= 0),
  capture_barrier_count INTEGER CHECK (
    capture_barrier_count IS NULL OR capture_barrier_count = 1
  ),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE capsule_hosted_sessions (
  run_id TEXT PRIMARY KEY NOT NULL,
  lease_id TEXT NOT NULL UNIQUE,
  owner_user_id TEXT NOT NULL,
  parent_post_id TEXT NOT NULL,
  parent_root TEXT NOT NULL,
  ownership_state TEXT NOT NULL DEFAULT 'temporary'
    CHECK (ownership_state IN ('temporary', 'forked')),
  forked_at TEXT,
  capture_request_id TEXT UNIQUE,
  capture_status TEXT
    CHECK (capture_status IS NULL OR capture_status IN
      ('requested', 'validating', 'ready', 'rejected')),
  captured_bundle_id TEXT,
  child_post_id TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
, continuation_visibility TEXT NOT NULL DEFAULT 'private'
  CHECK (continuation_visibility = 'private'), current_computation_ref TEXT NOT NULL DEFAULT '', current_run_seq INTEGER NOT NULL DEFAULT 0, current_head_updated_at TEXT NOT NULL DEFAULT '', current_head_operation_id TEXT, current_head_before TEXT, control_protocol_id TEXT, control_port_id TEXT, principal_kind TEXT NOT NULL DEFAULT 'user', principal_id TEXT NOT NULL DEFAULT '');

CREATE TABLE capsule_object_graph_objects (
  graph_id TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  content_ref TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  kind TEXT NOT NULL,
  references_json TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  uploaded_by_session INTEGER NOT NULL DEFAULT 0,
  stored_new_by_session INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (graph_id, content_ref),
  UNIQUE(graph_id, ordinal),
  CONSTRAINT capsule_object_graph_objects_ref_ck CHECK (content_ref GLOB 'blake3:[0-9a-f]*' AND length(content_ref) = 71),
  CONSTRAINT capsule_object_graph_objects_size_ck CHECK (size_bytes > 0 AND size_bytes <= 67108864),
  CONSTRAINT capsule_object_graph_objects_kind_ck CHECK (kind IN ('computation', 'materialization', 'record_frontier', 'segment', 'artifact', 'payload', 'metadata')),
  CONSTRAINT capsule_object_graph_objects_references_ck CHECK (json_valid(references_json)),
  CONSTRAINT capsule_object_graph_objects_uploaded_ck CHECK (uploaded_by_session IN (0, 1)),
  CONSTRAINT capsule_object_graph_objects_new_ck CHECK (stored_new_by_session IN (0, 1))
);

CREATE TABLE capsule_object_graphs (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  tenant_scope TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  root_computation_ref TEXT NOT NULL,
  index_digest TEXT NOT NULL,
  index_sha256 TEXT NOT NULL,
  index_size INTEGER NOT NULL,
  index_storage_key TEXT NOT NULL UNIQUE,
  visibility_policy TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'uploading',
  object_count INTEGER NOT NULL,
  logical_bytes INTEGER NOT NULL,
  objects_uploaded INTEGER NOT NULL DEFAULT 0,
  objects_stored_new INTEGER NOT NULL DEFAULT 0,
  unique_stored_bytes INTEGER NOT NULL DEFAULT 0,
  materializations_json TEXT NOT NULL,
  exported_ports_json TEXT NOT NULL,
  required_bindings_json TEXT NOT NULL,
  bundle_id TEXT,
  rejection_code TEXT,
  upload_expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  validated_at TEXT,
  CONSTRAINT capsule_object_graphs_id_ck CHECK (id GLOB 'cog_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT capsule_object_graphs_tenant_ck CHECK (tenant_scope GLOB '[0-9a-f]*' AND length(tenant_scope) = 64),
  CONSTRAINT capsule_object_graphs_idempotency_ck CHECK (length(idempotency_key) BETWEEN 16 AND 160),
  CONSTRAINT capsule_object_graphs_root_ck CHECK (root_computation_ref GLOB 'blake3:[0-9a-f]*' AND length(root_computation_ref) = 71),
  CONSTRAINT capsule_object_graphs_index_ck CHECK (index_digest GLOB 'blake3:[0-9a-f]*' AND length(index_digest) = 71),
  CONSTRAINT capsule_object_graphs_sha_ck CHECK (index_sha256 GLOB 'sha256:[0-9a-f]*' AND length(index_sha256) = 71),
  CONSTRAINT capsule_object_graphs_index_size_ck CHECK (index_size > 0 AND index_size <= 33554432),
  CONSTRAINT capsule_object_graphs_visibility_ck CHECK (visibility_policy IN ('private', 'public')),
  CONSTRAINT capsule_object_graphs_status_ck CHECK (status IN ('uploading', 'validating', 'ready', 'rejected', 'cancelled', 'expired')),
  CONSTRAINT capsule_object_graphs_count_ck CHECK (object_count BETWEEN 1 AND 10000),
  CONSTRAINT capsule_object_graphs_bytes_ck CHECK (logical_bytes > 0 AND logical_bytes <= 17179869184),
  CONSTRAINT capsule_object_graphs_accounting_ck CHECK (
    objects_uploaded BETWEEN 0 AND object_count AND
    objects_stored_new BETWEEN 0 AND object_count AND
    unique_stored_bytes BETWEEN 0 AND logical_bytes
  ),
  CONSTRAINT capsule_object_graphs_ready_ck CHECK (status != 'ready' OR (bundle_id IS NOT NULL AND validated_at IS NOT NULL AND rejection_code IS NULL)),
  CONSTRAINT capsule_object_graphs_rejected_ck CHECK (status != 'rejected' OR rejection_code IS NOT NULL)
);

CREATE TABLE capsule_object_validation_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  graph_id TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'queued',
  agent_id TEXT,
  claim_id TEXT,
  claim_expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT,
  CONSTRAINT capsule_object_validation_jobs_id_ck CHECK (id GLOB 'cov_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT capsule_object_validation_jobs_status_ck CHECK (status IN ('queued', 'claimed', 'completed', 'failed')),
  CONSTRAINT capsule_object_validation_jobs_claim_ck CHECK (
    (status = 'claimed' AND agent_id IS NOT NULL AND claim_id IS NOT NULL AND claim_expires_at IS NOT NULL) OR
    (status != 'claimed')
  )
);

CREATE TABLE capsule_presentation_assets (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  root_computation_ref TEXT,
  kind TEXT NOT NULL,
  content_type TEXT NOT NULL,
  transport_digest TEXT NOT NULL,
  storage_key TEXT NOT NULL,
  width INTEGER,
  height INTEGER,
  size_bytes INTEGER NOT NULL,
  sequence INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CONSTRAINT capsule_presentation_kind_ck CHECK (kind IN ('final_state', 'archive_keyframe', 'terminal_final')),
  CONSTRAINT capsule_presentation_digest_ck CHECK (transport_digest GLOB 'sha256:[0-9a-f]*' AND length(transport_digest) = 71),
  CONSTRAINT capsule_presentation_size_ck CHECK (size_bytes > 0 AND size_bytes <= 8388608),
  CONSTRAINT capsule_presentation_sequence_ck CHECK (sequence >= 0 AND sequence <= 4294967295),
  CONSTRAINT capsule_presentation_dimensions_ck CHECK (
    (width IS NULL AND height IS NULL) OR
    (width BETWEEN 1 AND 8192 AND height BETWEEN 1 AND 8192)
  )
);

CREATE TABLE capsule_revisions (
  id TEXT PRIMARY KEY,                    
  capsule_id TEXT NOT NULL,               
  
  lifecycle TEXT NOT NULL DEFAULT 'draft'
    CHECK (lifecycle IN (
      'draft', 'verifying', 'rejected',
      'publish_ready', 'awaiting_admin_approval', 'published'
    )),
  
  
  
  source_candidate_id TEXT,
  
  revision_no INTEGER NOT NULL DEFAULT 1,
  
  capsule_manifest_hash TEXT,
  execution_id TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  published_at TEXT
, source_revision_id TEXT, program_intent_id TEXT, ready_state_seal_id TEXT, capsule_program_id TEXT);

CREATE TABLE capsule_run_events (
  id TEXT PRIMARY KEY,
  capsule_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE capsule_snapshot_job_execution_contracts (
  job_id TEXT PRIMARY KEY NOT NULL REFERENCES capsule_snapshot_jobs(id) ON DELETE CASCADE,
  execution_identity_schema TEXT NOT NULL,
  execution_id TEXT NOT NULL,
  execution_contract_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE capsule_snapshot_jobs (
  id TEXT PRIMARY KEY,
  capsule_id TEXT NOT NULL,
  source_ref TEXT,
  target_label TEXT NOT NULL DEFAULT 'web',
  profile TEXT NOT NULL DEFAULT 'default',
  status TEXT NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued', 'building', 'verifying', 'sealed', 'failed')),
  requested_by TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  started_at TEXT,
  finished_at TEXT,
  error_summary TEXT,
  receipt_json TEXT
, agent_id TEXT, attempt_count INTEGER NOT NULL DEFAULT 0, resolved_source_json TEXT, claimed_at TEXT, claim_expires_at TEXT, acked_at TEXT, ack_status TEXT, failure_stage TEXT, failure_reason TEXT, updated_at TEXT, kind TEXT NOT NULL DEFAULT 'recipe', params_json TEXT, request_fingerprint TEXT, submission_attempt_id TEXT, hold_status TEXT, source_revision_id TEXT, source_materialization_id TEXT, failure_code TEXT);

CREATE TABLE capsule_snapshot_metadata (
  id TEXT PRIMARY KEY,
  capsule_id TEXT NOT NULL,
  target_label TEXT NOT NULL,
  source_revision TEXT NOT NULL DEFAULT '',

  snapshot_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (snapshot_status IN (
      'unknown', 'candidate', 'build_pending', 'build_failed',
      'restore_smoke_failed', 'ready', 'binding_required',
      'stateful_ready', 'unsupported'
    )),

  snapshot_artifact_id TEXT,
  snapshot_artifact_manifest_hash TEXT,
  snapshot_built_at TEXT,
  snapshot_builder_version TEXT,

  requires_bindings INTEGER NOT NULL DEFAULT 0 CHECK (requires_bindings IN (0, 1)),
  required_binding_names TEXT NOT NULL DEFAULT '[]',
  requires_state INTEGER NOT NULL DEFAULT 0 CHECK (requires_state IN (0, 1)),
  state_volume_names TEXT NOT NULL DEFAULT '[]',

  last_restore_smoke_status TEXT NOT NULL DEFAULT 'none'
    CHECK (last_restore_smoke_status IN ('none', 'passed', 'failed')),
  last_restore_smoke_at TEXT,
  last_failure_reason TEXT,

  
  
  
  inventory_eligibility TEXT
    CHECK (inventory_eligibility IS NULL OR inventory_eligibility IN (
      'snapshot_candidate', 'binding_snapshot_candidate',
      'stateful_snapshot_candidate', 'needs_recipe_fix',
      'unsupported_host_bound', 'dockerfile_import_candidate',
      'compose_import_candidate', 'oci_image_import_candidate',
      'oci_runtime_fallback'
    )),

  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),

  
  
  
  CHECK (
    snapshot_status NOT IN ('ready', 'binding_required', 'stateful_ready')
    OR last_restore_smoke_status = 'passed'
  )
);

CREATE TABLE capsule_snapshot_v1_metadata (
  snapshot_id TEXT PRIMARY KEY NOT NULL REFERENCES capsule_snapshots(id) ON DELETE CASCADE,
  execution_identity_schema TEXT NOT NULL,
  snapshot_manifest_schema TEXT NOT NULL,
  snapshot_manifest_id TEXT NOT NULL,
  artifact_envelope_schema TEXT NOT NULL,
  artifact_envelope_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE capsule_snapshots (
  id TEXT PRIMARY KEY,
  capsule_id TEXT NOT NULL,
  source_ref TEXT,
  target_label TEXT NOT NULL DEFAULT 'web',
  profile TEXT NOT NULL DEFAULT 'default',
  capsule_manifest_hash TEXT NOT NULL,
  execution_id TEXT,
  runner_class_id TEXT NOT NULL,
  snapshot_backend TEXT NOT NULL,
  artifact_manifest_hash TEXT NOT NULL,
  artifact_location TEXT NOT NULL,      
  healthcheck_url_path TEXT,
  no_binding_required INTEGER NOT NULL DEFAULT 1 CHECK (no_binding_required IN (0, 1)),
  public_run_eligible INTEGER NOT NULL DEFAULT 0 CHECK (public_run_eligible IN (0, 1)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  receipt_json TEXT, binding_names_json TEXT, hardware_contract_id TEXT, portability_tier TEXT, snapshot_format_id TEXT, snapshot_codec_id TEXT, `surface_requirement_json` text,
  
  
  
  CHECK (public_run_eligible = 0 OR no_binding_required = 1)
);

CREATE TABLE capsule_source_recipes (
  id TEXT PRIMARY KEY NOT NULL,
  capsule_id TEXT NOT NULL,
  source_kind TEXT NOT NULL DEFAULT 'github',
  github_owner TEXT NOT NULL,
  github_repo TEXT NOT NULL,
  commit_sha TEXT NOT NULL,
  subdirectory TEXT,
  recipe_toml TEXT,
  recipe_hash TEXT,
  recipe_origin TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE capsule_static_web_materializations (
  id                        TEXT PRIMARY KEY,                 
  capsule_id                TEXT NOT NULL,
  capsule_revision_id       TEXT NOT NULL,
  source_revision_id        TEXT,
  program_intent_id         TEXT,
  build_config_revision_id  TEXT NOT NULL,
  build_attempt_id          TEXT NOT NULL,
  producer_job_id           TEXT,
  target_label              TEXT NOT NULL,
  profile                   TEXT NOT NULL,

  plan_digest               TEXT NOT NULL,
  builder_image_digest      TEXT,
  producer_contract_version TEXT NOT NULL,

  manifest_digest           TEXT,
  manifest_r2_key           TEXT,
  receipt_digest            TEXT,
  receipt_r2_key            TEXT,

  staging_host_label        TEXT,
  production_host_label     TEXT,
  entry_path                TEXT,
  file_count                INTEGER,
  total_size_bytes          INTEGER,

  status                    TEXT NOT NULL DEFAULT 'preparing'
                            CHECK (status IN ('preparing','uploading','ready','failed','retired')),
  error_code                TEXT,
  error_message             TEXT,
  created_at                TEXT NOT NULL DEFAULT (datetime('now')),
  ready_at                  TEXT,
  updated_at                TEXT NOT NULL DEFAULT (datetime('now'))
, producer_generation INTEGER NOT NULL DEFAULT 1, closure_digest TEXT NOT NULL DEFAULT '');

CREATE TABLE capsule_submission_attempts (
  id TEXT PRIMARY KEY,                  
  submission_id TEXT NOT NULL,          
  
  
  attempt_number INTEGER NOT NULL CHECK (attempt_number >= 1),
  
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN (
    'pending',
    'building',
    'holding',
    'quiescing',
    'capturing',
    'accepting_source_available',
    'accepting_source_lost',
    'awaiting_confirm',
    'failed',
    'expired',
    'ended'
  )),
  
  source_commit TEXT NOT NULL,
  
  
  
  
  recipe_digest TEXT NOT NULL,
  
  
  execution_id TEXT,
  
  
  lease_token_hash TEXT,
  
  
  
  
  
  
  worker_claim_id TEXT,
  
  
  lease_expires_at TEXT,
  
  
  hold_expires_at TEXT,
  
  
  live_session_id TEXT,
  
  
  active_candidate_id TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
, snapshot_job_id TEXT, job_kind TEXT, quiesce_epoch INTEGER, quiesce_requested_at TEXT, quiesce_acked_at TEXT, builder_id TEXT, slot_id TEXT, guest_port INTEGER, progress_stage TEXT, progress_at TEXT, source_revision_id TEXT, source_selection_version INTEGER, confirmed_candidate_id TEXT, confirmed_source_revision_id TEXT, confirmed_execution_id TEXT, confirmed_acceptance_id TEXT, confirmed_verify_session_id TEXT, confirmed_listing_digest TEXT, submitter_confirmed_at TEXT, failure_stage TEXT, failure_code TEXT, failure_message TEXT, completed_at TEXT, confirmed_capsule_studio_version INTEGER);

CREATE TABLE capsule_submission_candidates (
  id TEXT PRIMARY KEY,                  
  attempt_id TEXT NOT NULL,             
  
  
  capture_epoch INTEGER NOT NULL CHECK (capture_epoch >= 1),
  
  
  execution_id TEXT,
  
  
  snapshot_id TEXT,
  
  
  
  
  artifact_location TEXT,
  
  captured_at TEXT,
  
  status TEXT NOT NULL DEFAULT 'reserved' CHECK (status IN (
    'reserved',
    'captured',
    'accepted',
    'confirmed',
    'published',
    'rejected',
    'discarded',
    'superseded'
  )),
  
  
  acceptance_receipt_json TEXT,
  
  accepted_at TEXT,
  
  submitter_confirmed_at TEXT,
  
  
  confirmed_verify_session_id TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')), source_revision_id TEXT,
  
  
  
  
  
  
  
  
  
  
  
  CHECK (status NOT IN ('captured', 'accepted', 'confirmed', 'published', 'rejected')
         OR (execution_id IS NOT NULL AND snapshot_id IS NOT NULL AND artifact_location IS NOT NULL AND captured_at IS NOT NULL)),
  CHECK (status NOT IN ('accepted', 'confirmed', 'published')
         OR (acceptance_receipt_json IS NOT NULL AND accepted_at IS NOT NULL)),
  CHECK (status NOT IN ('confirmed', 'published')
         OR (submitter_confirmed_at IS NOT NULL AND confirmed_verify_session_id IS NOT NULL))
);

CREATE TABLE capsule_submissions (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'submitted',
  source_json TEXT NOT NULL,
  listing_json TEXT NOT NULL,
  policy_json TEXT NOT NULL,
  runtime_preview_json TEXT NOT NULL DEFAULT '{}',
  checks_json TEXT NOT NULL DEFAULT '[]',
  asset_refs_json TEXT NOT NULL DEFAULT '[]',
  review_notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, capsule_toml_content TEXT, capsule_toml_origin TEXT, recipe_notes TEXT, is_variant INTEGER NOT NULL DEFAULT 0, published_candidate_id TEXT, launch_path TEXT, wizard_capsule_id TEXT, source_selection_version INTEGER NOT NULL DEFAULT 1, authoring_model_version INTEGER NOT NULL DEFAULT 0
  CHECK (authoring_model_version IN (0, 1)), manifest_draft_json TEXT);

CREATE TABLE capsule_tenant_cas_objects (
  tenant_scope TEXT NOT NULL,
  content_ref TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  storage_key TEXT NOT NULL UNIQUE,
  verified_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (tenant_scope, content_ref),
  CONSTRAINT capsule_tenant_cas_ref_ck CHECK (content_ref GLOB 'blake3:[0-9a-f]*' AND length(content_ref) = 71),
  CONSTRAINT capsule_tenant_cas_tenant_ck CHECK (tenant_scope GLOB '[0-9a-f]*' AND length(tenant_scope) = 64),
  CONSTRAINT capsule_tenant_cas_size_ck CHECK (size_bytes > 0 AND size_bytes <= 67108864)
);

CREATE TABLE `capsules` (
	`id` text PRIMARY KEY NOT NULL,
	`publisher_id` text NOT NULL,
	`slug` text NOT NULL,
	`name` text NOT NULL,
	`description` text DEFAULT '' NOT NULL,
	`description_markdown` text,
	`description_markdown_source` text,
	`description_markdown_updated_at` text,
	`category` text DEFAULT 'other' NOT NULL,
	`type` text DEFAULT 'app' NOT NULL,
	`homepage` text,
	`repository` text,
	`bug_tracker` text,
	`license_spdx` text,
	`price` integer DEFAULT 0 NOT NULL,
	`currency` text DEFAULT 'usd' NOT NULL,
	`stripe_product_id` text,
	`downloads` integer DEFAULT 0 NOT NULL,
	`vouches_count` integer DEFAULT 0 NOT NULL,
	`origin` text DEFAULT 'manual' NOT NULL,
	`visibility` text DEFAULT 'unlisted' NOT NULL,
	`trust_badge` text DEFAULT 'none' NOT NULL,
	`network` text,
	`fs_writes` text,
	`side_effects` text,
	`secrets_required` integer,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
, store_icon TEXT, store_cover_image TEXT, primary_category TEXT, primary_subcategory TEXT, surfaces TEXT NOT NULL DEFAULT '[]', secondary_categories TEXT NOT NULL DEFAULT '[]', store_screenshots_json TEXT, store_preview_video_url TEXT, content_quality_state TEXT, verification_state TEXT, last_verified_at TEXT, lifecycle TEXT
  CHECK (lifecycle IS NULL OR lifecycle IN ('active', 'archived', 'blocked')), current_revision_id TEXT, tags TEXT NOT NULL DEFAULT '[]', run_count INTEGER NOT NULL DEFAULT 0, moderation_status TEXT NOT NULL DEFAULT 'active'
  CHECK (moderation_status IN ('active', 'delisted')), moderation_version INTEGER NOT NULL DEFAULT 1
  CHECK (moderation_version >= 1), delisted_at TEXT, delisted_by TEXT, delist_reason TEXT, restored_at TEXT, restored_by TEXT, moderation_updated_at TEXT NOT NULL
  DEFAULT '1970-01-01T00:00:00.000Z', owner_user_id TEXT, studio_version INTEGER NOT NULL DEFAULT 1
  CHECK (studio_version >= 1));

CREATE TABLE cloud_plans (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  stripe_price_id TEXT,
  provider_default TEXT NOT NULL DEFAULT 'hetzner',
  machine_preset TEXT NOT NULL DEFAULT 'cx33',
  max_runner_instances INTEGER NOT NULL DEFAULT 1,
  max_active_sessions INTEGER NOT NULL DEFAULT 1,
  max_slots INTEGER NOT NULL DEFAULT 1,
  storage_gb INTEGER NOT NULL DEFAULT 50,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, monthly_compute_seconds_limit INTEGER, price_cents INTEGER, currency TEXT);

CREATE TABLE cloud_runner_instances (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  subscription_id TEXT,
  provider TEXT NOT NULL,
  machine_preset TEXT NOT NULL,
  region TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'provisioning',
  runner_device_id TEXT,
  provider_handle_json TEXT,
  public_base_url TEXT,
  max_slots INTEGER NOT NULL DEFAULT 1,
  last_health_at TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE cloud_usage_intervals (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  lease_id TEXT,
  run_id TEXT,
  instance_id TEXT,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  compute_seconds INTEGER,
  period_start TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, reported_at TEXT);

CREATE TABLE compute_connections (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  provider TEXT NOT NULL CHECK (provider = 'runpod'),
  provider_account_id TEXT NOT NULL,
  credential_ref TEXT,
  status TEXT NOT NULL CHECK (status IN ('active','disconnecting','disconnected')),
  credential_health TEXT NOT NULL CHECK (credential_health IN ('valid','invalid','unknown')),
  max_price_per_hour_cents INTEGER NOT NULL CHECK (max_price_per_hour_cents BETWEEN 1 AND 10000),
  max_concurrency INTEGER NOT NULL DEFAULT 1 CHECK (max_concurrency BETWEEN 1 AND 4),
  cloud_preference TEXT NOT NULL CHECK (cloud_preference IN ('COMMUNITY','SECURE')),
  revision INTEGER NOT NULL DEFAULT 1,
  idempotency_key TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  last_verified_at TEXT,
  last_error_code TEXT,
  last_reconciled_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, max_run_seconds INTEGER NOT NULL DEFAULT 1800 CHECK (max_run_seconds BETWEEN 60 AND 1800), max_pod_seconds INTEGER NOT NULL DEFAULT 3600 CHECK (max_pod_seconds BETWEEN 60 AND 3600), max_gpu_cost_cents_per_pod INTEGER CHECK (max_gpu_cost_cents_per_pod BETWEEN 1 AND 10000));

CREATE TABLE compute_display_defaults (
 compute_id TEXT PRIMARY KEY REFERENCES computes(id) ON DELETE CASCADE,
 title TEXT, has_icon INTEGER NOT NULL DEFAULT 0, icon_key TEXT, icon_type TEXT, icon_digest TEXT
);

CREATE TABLE compute_forks (
  forked_compute_id TEXT PRIMARY KEY,
  source_compute_id TEXT,
  source_schema_id TEXT,
  source_instance_id TEXT,
  dest_schema_id TEXT,
  dest_instance_id TEXT,
  acceptance_id TEXT NOT NULL,
  invite_id TEXT,
  forked_by_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE compute_instance_execution_placements (
 compute_instance_id TEXT PRIMARY KEY REFERENCES compute_instances(id) ON DELETE CASCADE,
 provider TEXT NOT NULL CHECK(provider IN ('personal_runner','managed_cloud')),
 payer_user_id TEXT NOT NULL,
 approved_by_user_id TEXT NOT NULL,
 approved_at TEXT NOT NULL,
 updated_at TEXT NOT NULL
);

CREATE TABLE compute_instance_members (
  instance_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  
  
  role TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (instance_id, user_id)
);

CREATE TABLE compute_instance_organizations (
  instance_id TEXT PRIMARY KEY NOT NULL
    REFERENCES compute_instances(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL,
  operator_user_id TEXT,
  assigned_by_user_id TEXT NOT NULL,
  assigned_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE "compute_instance_run_states" (
  run_id TEXT NOT NULL
    REFERENCES "compute_instance_runs" (run_id) ON DELETE CASCADE,
  
  
  state_key TEXT NOT NULL,
  state_slot_id TEXT NOT NULL
    REFERENCES "instance_state_slots" (id) ON DELETE CASCADE,
  
  
  writer_fence INTEGER NOT NULL,
  
  start_revision_id TEXT
    REFERENCES "instance_state_revisions" (id) ON DELETE RESTRICT,
  
  
  status TEXT NOT NULL DEFAULT 'granted',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  reclaimed_at TEXT, volume_ref TEXT,
  PRIMARY KEY (run_id, state_key),
  CHECK (writer_fence >= 0),
  CHECK (status IN ('granted', 'committed', 'released', 'aborted'))
);

CREATE TABLE "compute_instance_runs" (
  run_id TEXT PRIMARY KEY,
  compute_instance_id TEXT NOT NULL
    REFERENCES "compute_instances" (id) ON DELETE CASCADE,
  
  
  
  compute_schema_id TEXT NOT NULL
    REFERENCES "compute_schemas" (id) ON DELETE RESTRICT,
  
  
  lease_id TEXT,
  
  
  
  launch_spec_digest TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  workspace_ref TEXT
);

CREATE TABLE "compute_instances" (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  compute_id TEXT NOT NULL REFERENCES "computes" (id) ON DELETE RESTRICT,
  current_schema_id TEXT NOT NULL
    REFERENCES "compute_schemas" (id) ON DELETE RESTRICT,
  
  
  
  host_slug TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), discover_app_id TEXT, listing_title TEXT, listing_icon_url TEXT, data_access_epoch INTEGER NOT NULL DEFAULT 0, library_removed_at TEXT,
  CHECK (status IN ('active', 'deleting', 'deleted'))
);

CREATE TABLE compute_operation_catalogs (
 schema_id TEXT PRIMARY KEY REFERENCES compute_schemas(id),
 catalog_ref TEXT NOT NULL, catalog_json TEXT NOT NULL
);

CREATE TABLE compute_personalizations (
  user_id TEXT NOT NULL,
  compute_id TEXT NOT NULL,
  display_name TEXT,
  icon_color TEXT,
  icon_glyph TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), icon_image_key TEXT, icon_image_type TEXT, icon_image_digest TEXT,
  PRIMARY KEY (user_id, compute_id)
);

CREATE TABLE compute_run_contract_verifications (
  run_id TEXT PRIMARY KEY NOT NULL REFERENCES compute_instance_runs(run_id),
  lease_id TEXT NOT NULL UNIQUE REFERENCES runner_leases(id),
  compute_instance_id TEXT NOT NULL,
  compute_schema_id TEXT NOT NULL,
  formation_result_id TEXT NOT NULL REFERENCES formation_results(id),
  runner_id TEXT NOT NULL REFERENCES runner_devices(id),
  materialization_ref TEXT NOT NULL,
  source_closure_ref TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  frozen_input_json TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'unverified', 'unknown')),
  receipt_json TEXT,
  receipt_digest TEXT,
  unknown_reason TEXT,
  created_at TEXT NOT NULL,
  completed_at TEXT,
  CHECK ((status = 'pending' AND receipt_json IS NULL AND receipt_digest IS NULL AND unknown_reason IS NULL AND completed_at IS NULL)
      OR (status IN ('verified', 'unverified') AND receipt_json IS NOT NULL AND receipt_digest IS NOT NULL AND unknown_reason IS NULL AND completed_at IS NOT NULL)
      OR (status = 'unknown' AND receipt_json IS NULL AND receipt_digest IS NULL AND unknown_reason IS NOT NULL AND completed_at IS NOT NULL))
);

CREATE TABLE compute_schema_data_port_operations (
  schema_id TEXT NOT NULL,
  port_name TEXT NOT NULL,
  operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
  PRIMARY KEY (schema_id, port_name, operation),
  FOREIGN KEY (schema_id, port_name)
    REFERENCES compute_schema_data_ports(schema_id, port_name) ON DELETE CASCADE
);

CREATE TABLE compute_schema_data_port_scopes (
  schema_id TEXT NOT NULL,
  port_name TEXT NOT NULL,
  scope_mode TEXT NOT NULL CHECK (scope_mode IN ('document', 'operations')),
  PRIMARY KEY (schema_id, port_name),
  FOREIGN KEY (schema_id, port_name)
    REFERENCES compute_schema_data_ports(schema_id, port_name) ON DELETE CASCADE
);

CREATE TABLE compute_schema_data_ports (
  schema_id TEXT NOT NULL REFERENCES compute_schemas(id) ON DELETE CASCADE,
  port_name TEXT NOT NULL,
  protocol_ref TEXT NOT NULL,
  max_access TEXT NOT NULL CHECK (max_access IN ('read', 'read_write')),
  scope TEXT NOT NULL CHECK (scope IN ('instance', 'user')),
  required INTEGER NOT NULL DEFAULT 0 CHECK (required IN (0, 1)),
  PRIMARY KEY (schema_id, port_name),
  CHECK (length(port_name) BETWEEN 1 AND 128),
  CHECK (length(protocol_ref) > 0)
);

CREATE TABLE "compute_schema_kinds" (
  compute_schema_id TEXT PRIMARY KEY
    REFERENCES compute_schemas (id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  CHECK (kind IN ('static_web', 'process', 'portable_application'))
);

CREATE TABLE "compute_schema_process_realizations" (
  compute_schema_id TEXT PRIMARY KEY
    REFERENCES "compute_schemas" (id) ON DELETE CASCADE,
  
  workspace_materialization_ref TEXT NOT NULL,
  
  
  target_triple TEXT NOT NULL,
  
  
  workspace_guest_root TEXT NOT NULL,
  
  argv_json TEXT NOT NULL,
  cwd_relative TEXT NOT NULL DEFAULT '',
  public_env_json TEXT NOT NULL DEFAULT '{}',
  runtime_requirements_json TEXT NOT NULL DEFAULT '[]',
  exported_ports_json TEXT NOT NULL DEFAULT '[]',
  readiness_json TEXT NOT NULL DEFAULT '[]',
  state_slots_json TEXT NOT NULL DEFAULT '[]',
  binding_requirements_json TEXT NOT NULL DEFAULT '[]',
  
  
  formation_result_id TEXT REFERENCES formation_results (id) ON DELETE SET NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE compute_schema_widget_sources (
  job_id TEXT PRIMARY KEY,
  compute_id TEXT NOT NULL,
  widgets_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE "compute_schemas" (
  id TEXT PRIMARY KEY,
  compute_id TEXT NOT NULL REFERENCES "computes" (id) ON DELETE CASCADE,
  
  
  static_materialization_id TEXT NOT NULL,
  state_protocol TEXT NOT NULL DEFAULT 'ato.materialize.browser@1',
  created_at TEXT NOT NULL DEFAULT (datetime('now')), source_result_ref TEXT, capsule_revision_id TEXT, browser_state_write_policy TEXT
 CHECK(browser_state_write_policy IS NULL OR browser_state_write_policy='operations_only'),
  CHECK (state_protocol IN ('ato.materialize.browser@1'))
);

CREATE TABLE compute_source_requests (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
 compute_id TEXT NOT NULL, job_id TEXT NOT NULL, upload_id TEXT NOT NULL,
 status TEXT NOT NULL CHECK(status IN ('reserved','queued','failed')), error TEXT,
 title TEXT NOT NULL, icon_key TEXT, icon_type TEXT, icon_digest TEXT,
 is_new INTEGER NOT NULL, expires_at TEXT NOT NULL, collected_at TEXT
);

CREATE TABLE "computes" (
  id TEXT PRIMARY KEY,
  
  owner_user_id TEXT,
  origin_kind TEXT NOT NULL,
  
  
  
  
  origin_key TEXT,
  display_name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  CONSTRAINT computes_origin_kind_ck
    CHECK (origin_kind IN ('github_public', 'local_upload', 'fork')),
  CONSTRAINT computes_local_upload_has_no_origin_key_ck
    CHECK (origin_kind <> 'local_upload' OR origin_key IS NULL),
  CONSTRAINT computes_fork_has_no_origin_key_ck
    CHECK (origin_kind <> 'fork' OR origin_key IS NULL)
);

CREATE TABLE data_connection_requests (
  id TEXT PRIMARY KEY NOT NULL,
  instance_id TEXT NOT NULL,
  schema_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  port_name TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'approved', 'denied', 'cancelled')),
  resource_id TEXT,
  access TEXT,
  error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  resolved_at TEXT
);

CREATE TABLE data_document_heads (
  resource_id TEXT PRIMARY KEY NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  head_revision_id TEXT,
  generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (resource_id, head_revision_id) REFERENCES data_document_revisions(resource_id, id) ON DELETE RESTRICT
);

CREATE TABLE data_document_revisions (
  id TEXT PRIMARY KEY NOT NULL,
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL CHECK (revision > 0),
  generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
  parent_revision_id TEXT,
  document_json TEXT NOT NULL CHECK (json_valid(document_json)),
  content_digest TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK (byte_size BETWEEN 0 AND 1048576),
  created_by_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (byte_size = length(CAST(document_json AS BLOB))),
  CHECK (parent_revision_id IS NULL OR parent_revision_id <> id),
  FOREIGN KEY (resource_id, parent_revision_id) REFERENCES data_document_revisions(resource_id, id)
);

CREATE TABLE data_grants (
  id TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL UNIQUE,
  run_id TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  provision_id TEXT,
  reuse_generation INTEGER,
  permissions_json TEXT NOT NULL CHECK (json_valid(permissions_json)),
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'expired')),
  revoke_reason TEXT,
  
  delivery_report_json TEXT CHECK (delivery_report_json IS NULL OR json_valid(delivery_report_json)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT,
  CHECK ((provision_id IS NULL) = (reuse_generation IS NULL)),
  CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE data_personal_slots (
  instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL,
  slot TEXT NOT NULL,
  resource_id TEXT NOT NULL UNIQUE REFERENCES data_resources(id) ON DELETE RESTRICT,
  approved_schema_id TEXT NOT NULL REFERENCES compute_schemas(id) ON DELETE RESTRICT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY(instance_id,user_id,slot)
);

CREATE TABLE data_protocol_operations (
  protocol_ref TEXT NOT NULL CHECK (length(protocol_ref) BETWEEN 3 AND 200),
  operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
  semantics TEXT NOT NULL CHECK (semantics IN ('evolution', 'observation')),
  access TEXT NOT NULL CHECK (access IN ('read', 'read_write')),
  definition_json TEXT NOT NULL,
  implementation_digest TEXT NOT NULL CHECK (length(implementation_digest) > 0),
  publisher TEXT NOT NULL CHECK (length(publisher) BETWEEN 1 AND 64),
  created_at TEXT NOT NULL DEFAULT (datetime('now')), publisher_user_id TEXT, publisher_compute_id TEXT,
  PRIMARY KEY (protocol_ref, operation)
);

CREATE TABLE data_relay_envelopes (
  id TEXT PRIMARY KEY,
  origin_id TEXT NOT NULL REFERENCES data_relay_origins(id),
  user_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  origin_epoch INTEGER NOT NULL CHECK (origin_epoch >= 0),
  envelope TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'claimed', 'answered')),
  claimed_at TEXT,
  reply TEXT,
  answered_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE data_relay_origins (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL,
  origin_epoch INTEGER NOT NULL CHECK (origin_epoch >= 0),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
, data_capability TEXT, data_capability_updated_at TEXT);

CREATE TABLE data_resource_descriptions (
 resource_id TEXT PRIMARY KEY NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
 
 description TEXT,
 description_version INTEGER NOT NULL DEFAULT 1,
 updated_by_user_id TEXT NOT NULL REFERENCES user(id),
 created_at TEXT NOT NULL DEFAULT (datetime('now')),
 updated_at TEXT NOT NULL DEFAULT (datetime('now')),
 
 
 CHECK (description IS NULL OR length(description) <= 65536),
 CHECK (description_version > 0)
);

CREATE TABLE data_resource_grants (
  id TEXT PRIMARY KEY NOT NULL,
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  subject_kind TEXT NOT NULL CHECK (subject_kind IN ('user', 'instance')),
  subject_id TEXT NOT NULL,
  can_read INTEGER NOT NULL DEFAULT 0 CHECK (can_read IN (0, 1)),
  can_write INTEGER NOT NULL DEFAULT 0 CHECK (can_write IN (0, 1)),
  can_connect INTEGER NOT NULL DEFAULT 0 CHECK (can_connect IN (0, 1)),
  can_manage INTEGER NOT NULL DEFAULT 0 CHECK (can_manage IN (0, 1)),
  parent_grant_id TEXT,
  granted_by_user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  grant_epoch INTEGER NOT NULL DEFAULT 0 CHECK (grant_epoch >= 0),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), scope_kind TEXT NOT NULL DEFAULT 'document'
  CHECK (scope_kind IN ('document', 'operations')), mirrors_organization_grant_id TEXT,
  CHECK (can_write = 0 OR can_read = 1),
  CHECK (parent_grant_id IS NULL OR parent_grant_id <> id),
  FOREIGN KEY (resource_id, parent_grant_id) REFERENCES data_resource_grants(resource_id, id)
);

CREATE TABLE data_resource_invalidations (
 resource_id TEXT PRIMARY KEY NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
 version INTEGER NOT NULL DEFAULT 1,
 updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE data_resource_operation_grants (
  resource_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  operation TEXT NOT NULL CHECK (length(operation) BETWEEN 1 AND 64),
  PRIMARY KEY (grant_id, operation),
  FOREIGN KEY (resource_id, grant_id)
    REFERENCES data_resource_grants(resource_id, id) ON DELETE CASCADE
);

CREATE TABLE data_resource_operation_results (
  resource_id TEXT NOT NULL,
  actor_user_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  result_json TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision > 0),
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  PRIMARY KEY (resource_id, actor_user_id, request_id)
);

CREATE TABLE data_resource_operations (
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  actor_user_id TEXT NOT NULL,
  request_id TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  result_revision_id TEXT NOT NULL,
  result_json TEXT NOT NULL CHECK (json_valid(result_json)),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  PRIMARY KEY (resource_id, actor_user_id, request_id),
  FOREIGN KEY (resource_id, result_revision_id) REFERENCES data_document_revisions(resource_id, id) ON DELETE RESTRICT
);

CREATE TABLE data_resource_organization_grants (
  id TEXT PRIMARY KEY NOT NULL,
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL,
  can_read INTEGER NOT NULL DEFAULT 0 CHECK (can_read IN (0, 1)),
  can_write INTEGER NOT NULL DEFAULT 0 CHECK (can_write IN (0, 1)),
  can_connect INTEGER NOT NULL DEFAULT 0 CHECK (can_connect IN (0, 1)),
  can_manage INTEGER NOT NULL DEFAULT 0 CHECK (can_manage IN (0, 1)),
  granted_by_user_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  grant_epoch INTEGER NOT NULL DEFAULT 0 CHECK (grant_epoch >= 0),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (can_write = 0 OR can_read = 1)
);

CREATE TABLE data_resource_organization_owners (
  resource_id TEXT PRIMARY KEY NOT NULL
    REFERENCES data_resources(id) ON DELETE CASCADE,
  organization_id TEXT NOT NULL,
  created_by_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE data_resource_outbox (
  resource_id TEXT PRIMARY KEY NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  revision_id TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation >= 0),
  access_epoch INTEGER NOT NULL CHECK (access_epoch >= 0),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (resource_id, revision_id) REFERENCES data_document_revisions(resource_id, id) ON DELETE RESTRICT
);

CREATE TABLE data_resource_policy (
 id INTEGER PRIMARY KEY CHECK(id=1),
 quota_enabled INTEGER NOT NULL DEFAULT 0 CHECK(quota_enabled IN (0,1))
);

CREATE TABLE data_resources (
  id TEXT PRIMARY KEY NOT NULL,
  owner_kind TEXT NOT NULL CHECK (owner_kind IN ('user', 'instance')),
  owner_id TEXT NOT NULL,
  billing_user_id TEXT NOT NULL,
  lifecycle TEXT NOT NULL CHECK (lifecycle IN ('instance_bound', 'independent')),
  lifecycle_instance_id TEXT,
  protocol_ref TEXT NOT NULL,
  backend_kind TEXT NOT NULL CHECK (backend_kind IN ('legacy_browser', 'state_slot', 'document')),
  display_name TEXT,
  listing_mode TEXT NOT NULL DEFAULT 'internal' CHECK (listing_mode IN ('internal', 'listed')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'deleted')),
  access_epoch INTEGER NOT NULL DEFAULT 0 CHECK (access_epoch >= 0),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), protocol_operations_json TEXT, billing_organization_id TEXT, authority_kind TEXT NOT NULL DEFAULT 'hosted'
  CHECK (authority_kind IN ('hosted', 'relay')), relay_origin_id TEXT REFERENCES data_relay_origins(id), remote_resource_id TEXT,
  CHECK ((lifecycle = 'instance_bound' AND lifecycle_instance_id IS NOT NULL) OR
         (lifecycle = 'independent' AND lifecycle_instance_id IS NULL)),
  CHECK (owner_kind <> 'instance' OR
         (lifecycle = 'instance_bound' AND owner_id = lifecycle_instance_id)),
  CHECK (owner_kind <> 'user' OR billing_user_id = owner_id),
  CHECK (backend_kind = 'document' OR (owner_kind = 'instance' AND lifecycle = 'instance_bound'))
);

CREATE TABLE data_source_ports (
  request_id TEXT PRIMARY KEY NOT NULL REFERENCES compute_source_requests(id) ON DELETE CASCADE,
  ports_json TEXT NOT NULL CHECK(json_valid(ports_json)),
  error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE derivation_reformations (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN (
      'pending', 'accepted', 'contract_changed', 'source_changed_same_k',
      'failed', 'source_unavailable'
    )),
  compute_id TEXT NOT NULL,
  from_schema_id TEXT NOT NULL,
  
  idempotency_key TEXT NOT NULL,
  old_formation_result_id TEXT,
  old_result_digest TEXT,
  old_contract_ref TEXT,
  old_derivation_ref TEXT,
  
  
  
  old_source_closure_ref TEXT,
  
  old_job_digest TEXT,
  
  old_authoring_fingerprint TEXT,
  
  old_runtime_json TEXT,
  new_job_id TEXT,
  new_schema_id TEXT,
  new_formation_result_id TEXT,
  new_result_digest TEXT,
  new_contract_ref TEXT,
  new_derivation_ref TEXT,
  new_source_closure_ref TEXT,
  new_job_digest TEXT,
  new_authoring_fingerprint TEXT,
  new_runtime_json TEXT,
  
  
  
  difference_classification_json TEXT,
  k_equal INTEGER CHECK (k_equal IS NULL OR k_equal IN (0, 1)),
  fully_satisfied INTEGER
    CHECK (fully_satisfied IS NULL OR fully_satisfied IN (0, 1)),
  receipt_digest TEXT,
  
  ledger_ref TEXT,
  
  note TEXT,
  
  detail TEXT,
  requested_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  
  
  CHECK (
    status != 'accepted'
    OR (k_equal = 1 AND fully_satisfied = 1
        AND (old_source_closure_ref IS NULL
             OR new_source_closure_ref IS NULL
             OR old_source_closure_ref = new_source_closure_ref))
  )
);

CREATE TABLE device_sessions (
  id TEXT PRIMARY KEY NOT NULL,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('cli', 'desktop')),
  device_name TEXT,
  token_hash TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  expires_at TEXT NOT NULL,
  last_used_at TEXT,
  revoked_at TEXT
);

CREATE TABLE diagnostic_reports (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  lease_id TEXT,
  execution_id TEXT,
  capsule_id TEXT,
  capsule_ref TEXT,
  status TEXT NOT NULL DEFAULT 'ready',
  severity TEXT NOT NULL DEFAULT 'error',
  error_class TEXT,
  likely_owner TEXT,
  error_code TEXT,
  error_message TEXT,
  first_failure TEXT,
  suggested_next_action TEXT,
  chunk_sha256 TEXT,
  chunk_key TEXT,
  chunk_bytes INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  sealed_at TEXT,
  expires_at TEXT
, envelope_version TEXT, redaction_version TEXT);

CREATE TABLE formation_attempts (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES formation_jobs (id) ON DELETE CASCADE,
  
  attempt_fence INTEGER NOT NULL,
  worker_id TEXT,
  status TEXT NOT NULL DEFAULT 'running',
  error_code TEXT,
  
  error_message TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT, error_stage TEXT, claimed_by_runner_id TEXT, output_json TEXT
  CHECK (output_json IS NULL OR (json_valid(output_json) AND json_type(output_json) = 'object')),
  CHECK (attempt_fence >= 0),
  CHECK (status IN ('running', 'succeeded', 'failed', 'cancelled', 'superseded'))
);

CREATE TABLE formation_exploration_submissions (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL, attempt_id TEXT NOT NULL,
 satisfy_id TEXT NOT NULL, derivation_ref TEXT NOT NULL,
 submission_json TEXT NOT NULL CHECK(json_valid(submission_json) AND length(CAST(submission_json AS BLOB))<=262144),
 created_at TEXT NOT NULL,
 PRIMARY KEY(owner_user_id,search_id,attempt_id),
 FOREIGN KEY(attempt_id) REFERENCES satisfy_attempts(id),
 CHECK(COALESCE(json_extract(submission_json,'$.status')='k_reached_awaiting_assessment',0)),
 CHECK(COALESCE(json_extract(submission_json,'$.attempt_id')=attempt_id,0)),
 CHECK(COALESCE(json_extract(submission_json,'$.derivation_ref')=derivation_ref,0))
);

CREATE TABLE formation_functional_runs (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL,
 request_digest TEXT NOT NULL, fingerprint TEXT NOT NULL,
 registration_id TEXT NOT NULL, runtime_id TEXT NOT NULL,
 run_id TEXT NOT NULL UNIQUE, lease_id TEXT NOT NULL UNIQUE,
 grant_json TEXT NOT NULL, variable_requirements_json TEXT NOT NULL,
 application_ref TEXT NOT NULL, created_at TEXT NOT NULL,
 PRIMARY KEY(owner_user_id,search_id), UNIQUE(owner_user_id,request_digest)
);

CREATE TABLE formation_job_unknowns (
 job_id TEXT PRIMARY KEY REFERENCES formation_jobs(id) ON DELETE CASCADE,
 attempt_id TEXT NOT NULL,
 report_id TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE formation_jobs (
  id TEXT PRIMARY KEY,
  
  
  
  request_idempotency_key TEXT NOT NULL,
  requested_by_user_id TEXT NOT NULL,
  
  
  job_json TEXT NOT NULL,
  job_digest TEXT NOT NULL,
  
  formation_key TEXT,
  
  
  current_attempt_fence INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'queued',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), compute_id TEXT, capsule_revision_id TEXT,
  CHECK (current_attempt_fence >= 0),
  CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'cancelled'))
);

CREATE TABLE formation_portable_candidates (
  attempt_id TEXT PRIMARY KEY NOT NULL,
  job_id TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE formation_results (
  id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL REFERENCES formation_jobs (id) ON DELETE CASCADE,
  attempt_id TEXT NOT NULL REFERENCES formation_attempts (id) ON DELETE RESTRICT,
  attempt_fence INTEGER NOT NULL,
  
  result_json TEXT NOT NULL,
  result_digest TEXT NOT NULL,
  formation_key TEXT NOT NULL,
  source_closure_ref TEXT NOT NULL,
  compute_schema_ref TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
, compute_schema_id TEXT, source_revision_id TEXT, source_materialization_id TEXT);

CREATE TABLE formation_retained_registrations (
 id TEXT PRIMARY KEY NOT NULL,
 owner_user_id TEXT NOT NULL,
 request_digest TEXT NOT NULL,
 fingerprint TEXT NOT NULL,
 search_id TEXT NOT NULL,
 attempt_id TEXT NOT NULL,
 retained_id TEXT NOT NULL,
 compute_schema_id TEXT NOT NULL,
 permission TEXT NOT NULL CHECK(permission='functional_verification'),
 created_at TEXT NOT NULL, adapter_kind TEXT NOT NULL DEFAULT 'process' CHECK(adapter_kind IN ('process','retained_verification')), source_result_ref TEXT, source_instance_id TEXT,
 UNIQUE(owner_user_id,request_digest),
 UNIQUE(compute_schema_id)
);

CREATE TABLE formation_source_results (
 result_ref TEXT PRIMARY KEY NOT NULL,
 owner_user_id TEXT NOT NULL,
 search_id TEXT NOT NULL,
 attempt_id TEXT NOT NULL,
 source_closure_ref TEXT NOT NULL,
 contract_ref TEXT NOT NULL,
 derivation_ref TEXT NOT NULL,
 retained_id TEXT NOT NULL,
 retained_ref TEXT NOT NULL,
 runtime_id TEXT NOT NULL,
 environment_id TEXT NOT NULL,
 capability_profile_ref TEXT NOT NULL,
 target_triple TEXT NOT NULL,
 result_json TEXT NOT NULL,
 created_at TEXT NOT NULL,
 UNIQUE(owner_user_id,search_id,attempt_id)
);

CREATE TABLE formation_variable_assignments (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL, derivation_ref TEXT NOT NULL,
 name TEXT NOT NULL, phase TEXT NOT NULL,
 credential_id TEXT NOT NULL REFERENCES formation_variable_metadata(id),
 PRIMARY KEY(owner_user_id, search_id, derivation_ref, name, phase)
);

CREATE TABLE formation_variable_metadata (
 id TEXT PRIMARY KEY, owner_user_id TEXT NOT NULL REFERENCES user(id),
 metadata_json TEXT NOT NULL CHECK(json_valid(metadata_json)),
 formation_id TEXT, expires_at_ms INTEGER NOT NULL,
 revoked_at_ms INTEGER, created_at_ms INTEGER NOT NULL
);

CREATE TABLE formation_variable_requests (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL, derivation_ref TEXT NOT NULL,
 required_json TEXT NOT NULL CHECK(json_valid(required_json)), updated_at_ms INTEGER NOT NULL,
 PRIMARY KEY(owner_user_id,search_id,derivation_ref)
);

CREATE TABLE formation_variable_values (
 credential_id TEXT PRIMARY KEY REFERENCES formation_variable_metadata(id) ON DELETE CASCADE,
 encrypted_value TEXT NOT NULL
);

CREATE TABLE `github_app_installations` (
	`id` text PRIMARY KEY NOT NULL,
	`publisher_id` text NOT NULL,
	`installation_id` integer NOT NULL,
	`account_id` integer NOT NULL,
	`account_login` text NOT NULL,
	`account_type` text DEFAULT 'User' NOT NULL,
	`repository_selection` text DEFAULT 'selected' NOT NULL,
	`status` text DEFAULT 'active' NOT NULL,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
, user_id TEXT);

CREATE TABLE `github_sources` (
	`id` text PRIMARY KEY NOT NULL,
	`publisher_id` text NOT NULL,
	`repo_owner` text NOT NULL,
	`repo_name` text NOT NULL,
	`repo_url_normalized` text NOT NULL,
	`default_branch` text DEFAULT 'main' NOT NULL,
	`channel` text DEFAULT 'stable' NOT NULL,
	`visibility` text DEFAULT 'unlisted' NOT NULL,
	`verification_level` text DEFAULT 'none' NOT NULL,
	`status` text DEFAULT 'active' NOT NULL,
	`last_synced_at` text,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
);

CREATE TABLE `github_sync_runs` (
	`id` text PRIMARY KEY NOT NULL,
	`source_id` text NOT NULL,
	`trigger` text DEFAULT 'manual' NOT NULL,
	`status` text DEFAULT 'running' NOT NULL,
	`started_at` text DEFAULT (datetime('now')) NOT NULL,
	`completed_at` text,
	`target_commit_sha` text,
	`error_message` text,
	`failure_reason` text,
	`signature_failure_reason` text,
	`attempt_count` integer DEFAULT 0 NOT NULL,
	`last_attempt_at` text,
	`etag_cursor` text
);

CREATE TABLE guest_app_view_tokens (
  id TEXT PRIMARY KEY,
  binding_id TEXT NOT NULL,
  guest_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  cookie_hash TEXT UNIQUE,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
, public_trial_limit_seconds INTEGER
  CHECK (public_trial_limit_seconds IS NULL OR public_trial_limit_seconds BETWEEN 0 AND 86400), instance_id TEXT);

CREATE TABLE guest_principals (
  id TEXT PRIMARY KEY,
  ip_hash TEXT,
  user_agent_hash TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);

CREATE TABLE home_widget_placements (
  id TEXT PRIMARY KEY CHECK (id GLOB 'hwp_*' AND length(id) = 30),
  user_id TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  widget_id TEXT NOT NULL CHECK (length(widget_id) BETWEEN 1 AND 64),
  size TEXT NOT NULL DEFAULT 'small' CHECK (size IN ('small', 'medium')),
  position INTEGER NOT NULL DEFAULT 0 CHECK (position >= 0),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE hosted_exploration_consents (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  satisfy_id TEXT NOT NULL,
  frozen_json TEXT NOT NULL CHECK(json_valid(frozen_json) AND length(CAST(frozen_json AS BLOB)) <= 131072),
  status TEXT NOT NULL CHECK(status IN ('active','revoked')),
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  PRIMARY KEY(owner_user_id,search_id),
  FOREIGN KEY(owner_user_id,search_id) REFERENCES runtime_network_searches(owner_user_id,search_id),
  CHECK((status='active' AND revoked_at IS NULL) OR (status='revoked' AND revoked_at IS NOT NULL))
);

CREATE TABLE hosted_exploration_drivers (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  claimant_id TEXT NOT NULL,
  lease_holder TEXT NOT NULL,
  lease_generation INTEGER NOT NULL CHECK (lease_generation > 0),
  lease_expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL, runner_id TEXT, runner_identity_json TEXT,
  PRIMARY KEY (owner_user_id, search_id),
  FOREIGN KEY (owner_user_id, search_id)
    REFERENCES runtime_network_searches(owner_user_id, search_id)
);

CREATE TABLE hosted_exploration_preparations (
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  search_id TEXT NOT NULL,
  intent_json TEXT NOT NULL,
  origin_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','claimed','prepared','failed','cancelled')),
  claim_holder TEXT,
  claim_generation INTEGER NOT NULL DEFAULT 0,
  claim_expires_at TEXT,
  runner_id TEXT,
  runner_identity_json TEXT,
  prepared_request_json TEXT,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(owner_user_id,idempotency_key),
  UNIQUE(owner_user_id,search_id)
);

CREATE TABLE hosted_exploration_promotions (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  satisfy_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  source_archive_job_id TEXT NOT NULL,
  archive_digest TEXT NOT NULL,
  source_closure_ref TEXT NOT NULL,
  formation_job_id TEXT NOT NULL UNIQUE,
  manifest_toml TEXT NOT NULL CHECK(length(CAST(manifest_toml AS BLOB)) BETWEEN 1 AND 65536),
  created_at TEXT NOT NULL,
  PRIMARY KEY(owner_user_id,search_id)
);

CREATE TABLE hosted_provider_dispatches (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  cell TEXT NOT NULL,
  round_seq INTEGER NOT NULL,
  round_fence TEXT NOT NULL,
  body_digest TEXT NOT NULL,
  started_at TEXT NOT NULL,
  PRIMARY KEY(owner_user_id,search_id,cell),
  FOREIGN KEY(owner_user_id,search_id) REFERENCES hosted_provider_journals(owner_user_id,search_id)
);

CREATE TABLE hosted_provider_journals (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  plans_json TEXT NOT NULL CHECK(json_valid(plans_json) AND length(CAST(plans_json AS BLOB)) <= 16384),
  provider_config_json TEXT NOT NULL CHECK(json_valid(provider_config_json) AND length(CAST(provider_config_json AS BLOB)) <= 16384),
  prompt_digest TEXT NOT NULL,
  events_json TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(events_json) AND json_type(events_json)='array' AND length(CAST(events_json AS BLOB)) <= 65536),
  revision INTEGER NOT NULL DEFAULT 0 CHECK(revision >= 0),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(owner_user_id,search_id),
  FOREIGN KEY(owner_user_id,search_id) REFERENCES hosted_exploration_drivers(owner_user_id,search_id)
);

CREATE TABLE instance_access_grants (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id) ON DELETE CASCADE,
 instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
 capability TEXT NOT NULL CHECK(capability IN ('saved_data.read','operations.observe','operations.invoke')),
 catalog_ref TEXT,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 revoked_at INTEGER
, connection_id TEXT REFERENCES mcp_oauth_connections(id) ON DELETE CASCADE);

CREATE TABLE instance_access_requests (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id) ON DELETE CASCADE,
 instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
 capabilities_json TEXT NOT NULL,
 catalog_ref TEXT,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 decision TEXT CHECK(decision IN ('approved','denied')),
 decided_at INTEGER
, connection_id TEXT REFERENCES mcp_oauth_connections(id) ON DELETE CASCADE, decision_id TEXT);

CREATE TABLE instance_activity_bindings (
  instance_id TEXT PRIMARY KEY NOT NULL REFERENCES compute_instances(id),
  schema_id TEXT NOT NULL REFERENCES compute_schemas(id),
  activity_id TEXT NOT NULL UNIQUE REFERENCES activities(id),
  application_run_id TEXT NOT NULL UNIQUE REFERENCES activity_runs(id),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE "instance_assets" (
  id TEXT PRIMARY KEY CHECK (id GLOB 'ast_*' AND length(id) = 30),
  owner_user_id TEXT NOT NULL,
  created_by TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  filename TEXT NOT NULL CHECK (length(CAST(filename AS BLOB)) BETWEEN 1 AND 255),
  content_type TEXT NOT NULL CHECK (length(CAST(content_type AS BLOB)) BETWEEN 3 AND 255),
  byte_size INTEGER NOT NULL CHECK (
    byte_size BETWEEN 0 AND 52428800
    OR (purpose IS 'run_output' AND byte_size BETWEEN 1 AND 2147483648)
  ),
  checksum_sha256 TEXT CHECK (checksum_sha256 IS NULL OR (checksum_sha256 GLOB 'sha256:*' AND length(checksum_sha256) = 71)),
  purpose TEXT CHECK (purpose IS NULL OR length(purpose) BETWEEN 1 AND 64),
  status TEXT NOT NULL CHECK (status IN ('pending', 'available', 'deleted', 'expired')),
  upload_expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  completed_at INTEGER,
  deleted_at INTEGER,
  purged_at INTEGER,
  lease_id TEXT,
  run_id TEXT,
  
  checksum_attestation TEXT CHECK (checksum_attestation IS NULL OR checksum_attestation = 'runner_attested'),
  storage_receipt_json TEXT CHECK (storage_receipt_json IS NULL OR json_valid(storage_receipt_json)),
  CHECK (status != 'available' OR (completed_at IS NOT NULL AND checksum_sha256 IS NOT NULL)),
  CHECK (status != 'deleted' OR deleted_at IS NOT NULL),
  
  
  CHECK ((purpose IS 'run_output') = (lease_id IS NOT NULL AND run_id IS NOT NULL)),
  CHECK (purpose IS NOT 'run_output' OR checksum_attestation = 'runner_attested')
);

CREATE TABLE instance_creation_requests (
 id TEXT PRIMARY KEY,
 fingerprint TEXT NOT NULL,
 response_json TEXT NOT NULL
);

CREATE TABLE instance_data_bindings (
  id TEXT PRIMARY KEY NOT NULL,
  instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
  port_name TEXT NOT NULL,
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE RESTRICT,
  approved_schema_id TEXT NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('instance', 'user')),
  user_id TEXT,
  max_access TEXT NOT NULL CHECK (max_access IN ('read', 'read_write')),
  approved_by_user_id TEXT NOT NULL,
  parent_grant_id TEXT NOT NULL,
  binding_epoch INTEGER NOT NULL DEFAULT 0 CHECK (binding_epoch >= 0),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), last_used_at TEXT,
  CHECK ((scope = 'instance' AND user_id IS NULL) OR (scope = 'user' AND user_id IS NOT NULL)),
  FOREIGN KEY (approved_schema_id, port_name) REFERENCES compute_schema_data_ports(schema_id, port_name),
  FOREIGN KEY (resource_id, parent_grant_id) REFERENCES data_resource_grants(resource_id, id)
);

CREATE TABLE instance_data_grants (
 id TEXT PRIMARY KEY,
 connection_id TEXT NOT NULL REFERENCES mcp_oauth_connections(id),
 instance_id TEXT NOT NULL REFERENCES compute_instances(id),
 actor_ref TEXT NOT NULL,
 created_at INTEGER NOT NULL,
 expires_at INTEGER NOT NULL,
 revoked_at INTEGER
);

CREATE TABLE instance_data_migrations (
  id TEXT PRIMARY KEY,
  instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
  resource_id TEXT NOT NULL REFERENCES data_resources(id) ON DELETE CASCADE,
  source_protocol TEXT NOT NULL,
  source_state_revision INTEGER NOT NULL CHECK (source_state_revision >= 0),
  source_state_digest TEXT NOT NULL,
  board_digest TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('prepared','cutover','aborted')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
, cutover_revision INTEGER);

CREATE TABLE instance_derivation_adoptions (
  id TEXT PRIMARY KEY CHECK (id GLOB 'dadopt_*'),
  compute_instance_id TEXT NOT NULL,
  status TEXT NOT NULL
    CHECK (status IN ('preparing', 'snapshotting', 'drilling', 'verifying',
                      'ready', 'adopting', 'adopted', 'aborted')),
  from_import_id TEXT NOT NULL,
  from_bundle_id TEXT NOT NULL,
  from_bundle_sha256 TEXT NOT NULL,
  from_derivation_ref TEXT NOT NULL,
  from_schema_id TEXT NOT NULL,
  to_import_id TEXT,
  to_bundle_id TEXT NOT NULL,
  to_bundle_sha256 TEXT NOT NULL,
  to_derivation_ref TEXT NOT NULL,
  to_compute_id TEXT NOT NULL,
  to_schema_id TEXT NOT NULL,
  
  contract_ref TEXT NOT NULL,
  snapshot_id TEXT,
  snapshot_operation_id TEXT,
  candidate_volume_ref TEXT,
  drill_run_id TEXT,
  drill_lease_id TEXT,
  migration_run_id TEXT,
  migration_lease_id TEXT,
  receipt_ref TEXT,
  receipt_json TEXT,
  sce_json TEXT,
  effect_policy_json TEXT,
  effect_decision TEXT,
  adoption_generation INTEGER NOT NULL DEFAULT 0,
  attempt INTEGER NOT NULL DEFAULT 1 CHECK (attempt >= 1),
  failure_code TEXT,
  error TEXT,
  requested_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT
, drill_ready_at TEXT, patch_verdict_id TEXT, patch_candidate_id TEXT, patch_adoption INTEGER NOT NULL DEFAULT 0);

CREATE TABLE instance_endpoints (
  id TEXT PRIMARY KEY,
  compute_instance_id TEXT NOT NULL,
  
  
  export_name TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (compute_instance_id, export_name)
);

CREATE TABLE instance_operation_grants (
 id TEXT PRIMARY KEY, connection_id TEXT NOT NULL REFERENCES mcp_oauth_connections(id),
 instance_id TEXT NOT NULL REFERENCES compute_instances(id), schema_id TEXT NOT NULL REFERENCES compute_schemas(id),
 catalog_ref TEXT NOT NULL, actor_ref TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('observe','interact')),
 data_read INTEGER NOT NULL CHECK(data_read IN (0,1)), created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER
);

CREATE TABLE instance_operation_invocations (
 id TEXT PRIMARY KEY, principal_scope TEXT NOT NULL, user_id TEXT NOT NULL, grant_id TEXT REFERENCES instance_operation_grants(id),
 actor_ref TEXT NOT NULL, instance_id TEXT NOT NULL REFERENCES compute_instances(id), schema_id TEXT NOT NULL, catalog_ref TEXT NOT NULL,
 operation_ref TEXT NOT NULL, arguments_digest TEXT NOT NULL, fingerprint TEXT NOT NULL,
 observed_revision INTEGER, observed_generation INTEGER,
 status TEXT NOT NULL CHECK(status IN ('reserved','running','prepared','succeeded','failed','conflict','revoked')),
 result_json TEXT, receipt_json TEXT, error TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, finished_at INTEGER
, result_body_key TEXT);

CREATE TABLE instance_runtime_policies (
  compute_instance_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'on_demand'
    CHECK (mode IN ('on_demand', 'always_on')),
  desired_state TEXT NOT NULL DEFAULT 'stopped'
    CHECK (desired_state IN ('running', 'stopped')),
  generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0),
  reconcile_status TEXT NOT NULL DEFAULT 'idle'
    CHECK (reconcile_status IN (
      'idle', 'waiting', 'launching', 'starting', 'running', 'degraded'
    )),
  failure_count INTEGER NOT NULL DEFAULT 0 CHECK (failure_count >= 0),
  next_restart_at TEXT,
  healthy_since TEXT,
  last_run_id TEXT,
  last_failure_code TEXT,
  updated_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE instance_schema_updates (
  id TEXT PRIMARY KEY,
  compute_instance_id TEXT NOT NULL,
  
  
  from_schema_id TEXT NOT NULL,
  to_schema_id TEXT NOT NULL,
  
  
  
  checkpoint_state_key TEXT,
  checkpoint_revision_id TEXT,
  checkpoint_writer_epoch INTEGER,
  
  status TEXT NOT NULL DEFAULT 'in_flight',
  failure_code TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  
  
  deadline_at TEXT NOT NULL,
  CHECK (status IN ('in_flight', 'succeeded', 'failed', 'rolled_back'))
);

CREATE TABLE "instance_shared_storage" (
  compute_instance_id TEXT NOT NULL
    REFERENCES compute_instances (id) ON DELETE CASCADE,
  storage_key TEXT NOT NULL,
  
  
  value TEXT,
  byte_size INTEGER NOT NULL,
  
  revision INTEGER NOT NULL DEFAULT 1,
  
  last_write_id TEXT,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (compute_instance_id, storage_key),
  CHECK (byte_size >= 0),
  CHECK (revision >= 1),
  CHECK (value IS NOT NULL OR byte_size = 0)
);

CREATE TABLE instance_state_operations (
  instance_id TEXT NOT NULL REFERENCES instance_states(instance_id) ON DELETE CASCADE,
  operation_id TEXT NOT NULL,
  operation_digest TEXT NOT NULL,
  generation INTEGER NOT NULL,
  revision INTEGER NOT NULL,
  state_digest TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  PRIMARY KEY(instance_id, operation_id)
);

CREATE TABLE instance_state_outbox (
  instance_id TEXT NOT NULL REFERENCES instance_states(instance_id) ON DELETE CASCADE,
  revision INTEGER NOT NULL,
  generation INTEGER NOT NULL,
  source_client_id TEXT,
  PRIMARY KEY(instance_id, revision)
);

CREATE TABLE "instance_state_revisions" (
  id TEXT PRIMARY KEY,
  state_slot_id TEXT NOT NULL
    REFERENCES "instance_state_slots" (id) ON DELETE CASCADE,
  
  
  parent_revision_id TEXT
    REFERENCES "instance_state_revisions" (id) ON DELETE RESTRICT,
  
  
  artifact_ref TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  byte_size INTEGER NOT NULL,
  
  
  compute_schema_id TEXT NOT NULL,
  committed_by_run_id TEXT NOT NULL,
  
  
  commit_request_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK (byte_size >= 0)
);

CREATE TABLE "instance_state_slots" (
  id TEXT PRIMARY KEY,
  compute_instance_id TEXT NOT NULL
    REFERENCES "compute_instances" (id) ON DELETE CASCADE,
  
  
  state_key TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'ato.state.filesystem@1',
  
  
  head_revision_id TEXT
    REFERENCES "instance_state_revisions" (id) ON DELETE RESTRICT,
  
  
  
  
  writer_epoch INTEGER NOT NULL DEFAULT 0,
  
  active_writer_run_id TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), lane_protocol TEXT, resource_id TEXT REFERENCES data_resources(id) ON DELETE RESTRICT, quarantined_run_id TEXT, quarantined_fence INTEGER, quarantined_at TEXT, quarantine_reason TEXT, storage_mode TEXT NOT NULL DEFAULT 'revision'
  CHECK (storage_mode IN ('revision', 'runner_volume')),
  CHECK (writer_epoch >= 0),
  CHECK (protocol IN ('ato.state.filesystem@1'))
);

CREATE TABLE instance_state_snapshots (
  id TEXT PRIMARY KEY CHECK (id GLOB 'snap_*'),
  compute_instance_id TEXT NOT NULL,
  state_slot_id TEXT NOT NULL,
  source_volume_ref TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  
  
  state_generation INTEGER NOT NULL CHECK (state_generation >= 0),
  revision_id TEXT NOT NULL,
  object_ref TEXT NOT NULL,
  content_digest TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK (byte_size >= 0),
  format TEXT NOT NULL DEFAULT 'ato.state.filesystem@1',
  format_version INTEGER NOT NULL DEFAULT 1,
  compute_schema_id TEXT NOT NULL,
  bundle_sha256 TEXT,
  derivation_ref TEXT,
  
  status TEXT NOT NULL DEFAULT 'captured'
    CHECK (status IN ('captured', 'drilled', 'failed')),
  restore_drill_json TEXT,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
, quiescence_json TEXT);

CREATE TABLE instance_state_volume_candidates (
  candidate_volume_ref TEXT PRIMARY KEY CHECK (candidate_volume_ref GLOB 'svol_*'),
  compute_instance_id TEXT NOT NULL,
  state_slot_id TEXT NOT NULL,
  snapshot_id TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  capacity_bytes INTEGER NOT NULL CHECK (capacity_bytes > 0),
  status TEXT NOT NULL DEFAULT 'provisioning'
    CHECK (status IN ('provisioning', 'ready', 'verified', 'discarded')),
  restore_drill_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE instance_state_volume_lineage (
  id TEXT PRIMARY KEY CHECK (id GLOB 'svolgen_*'),
  compute_instance_id TEXT NOT NULL,
  state_slot_id TEXT NOT NULL,
  volume_ref TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  snapshot_id TEXT,
  adoption_id TEXT,
  reason TEXT NOT NULL CHECK (reason IN ('adoption')),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE instance_state_volume_operations (
  id TEXT PRIMARY KEY CHECK (id GLOB 'vop_*'),
  compute_instance_id TEXT NOT NULL,
  state_slot_id TEXT NOT NULL,
  volume_ref TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('checkpoint', 'restore', 'delete')),
  status TEXT NOT NULL CHECK (status IN (
    'waiting_for_stop', 'running', 'succeeded', 'failed', 'interrupted'
  )),
  
  writer_run_id TEXT NOT NULL UNIQUE,
  writer_fence INTEGER,
  lease_id TEXT,
  target_revision_id TEXT,
  result_revision_id TEXT,
  error TEXT,
  requested_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  finished_at TEXT
, recovery_hold_generation INTEGER
    CHECK (recovery_hold_generation IS NULL OR recovery_hold_generation > 0), recovery_hold_status TEXT
    CHECK (recovery_hold_status IS NULL OR recovery_hold_status IN ('active', 'released')), recovery_hold_released_at TEXT, recovery_hold_released_by TEXT);

CREATE TABLE instance_state_volume_relocations (
  operation_id TEXT PRIMARY KEY REFERENCES instance_state_volume_operations (id),
  source_volume_ref TEXT NOT NULL,
  source_runner_id TEXT NOT NULL,
  source_import_id TEXT NOT NULL,
  source_placement_json TEXT NOT NULL,
  source_checkpoint_epoch INTEGER NOT NULL CHECK (source_checkpoint_epoch >= 0)
);

CREATE TABLE instance_state_volumes (
  
  volume_ref TEXT PRIMARY KEY
    CHECK (volume_ref GLOB 'svol_[0-9A-Z]*' AND length(volume_ref) = 31),
  
  state_slot_id TEXT NOT NULL UNIQUE
    REFERENCES instance_state_slots(id) ON DELETE RESTRICT,
  
  runner_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('provisioning', 'ready', 'missing')),
  
  seed_revision_id TEXT,
  capacity_bytes INTEGER NOT NULL CHECK (capacity_bytes > 0),
  usage_bytes INTEGER CHECK (usage_bytes IS NULL OR usage_bytes >= 0),
  usage_measured_at TEXT,
  provisioned_at TEXT,
  missing_at TEXT,
  missing_reason TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, checkpoint_revision_id TEXT, checkpoint_writer_epoch INTEGER);

CREATE TABLE "instance_states" (
  instance_id TEXT PRIMARY KEY
    REFERENCES "compute_instances" (id) ON DELETE CASCADE,
  protocol TEXT NOT NULL DEFAULT 'ato.materialize.browser@1',
  
  
  revision INTEGER NOT NULL DEFAULT 0,
  
  state_json TEXT NOT NULL DEFAULT '{"local_storage":[],"version":1}',
  state_digest TEXT NOT NULL DEFAULT '',
  byte_size INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), generation INTEGER NOT NULL DEFAULT 0, operation_id TEXT, operation_digest TEXT, source_client_id TEXT, resource_id TEXT REFERENCES data_resources(id) ON DELETE RESTRICT, state_body_key TEXT, operation_commit_id TEXT,
  CHECK (protocol IN ('ato.materialize.browser@1')),
  CHECK (revision >= 0),
  CHECK (byte_size >= 0)
);

CREATE TABLE "instance_tcp_allocations" (
  id TEXT PRIMARY KEY CHECK (id GLOB 'tcp_*'),
  compute_instance_id TEXT NOT NULL,
  port_id TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  bind_ip TEXT NOT NULL,
  protocol TEXT NOT NULL DEFAULT 'tcp' CHECK (protocol = 'tcp'),
  port INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0),
  status TEXT NOT NULL DEFAULT 'allocated'
    CHECK (status IN ('allocated', 'revoked')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE instance_tcp_egress_grants (
  id TEXT PRIMARY KEY CHECK (id GLOB 'egr_*'),
  compute_instance_id TEXT NOT NULL,
  binding_id TEXT NOT NULL,
  service_id TEXT NOT NULL,
  destination_cidr TEXT NOT NULL,
  ports_json TEXT NOT NULL,
  generation INTEGER NOT NULL DEFAULT 1 CHECK (generation > 0),
  status TEXT NOT NULL DEFAULT 'disabled'
    CHECK (status IN ('disabled', 'enabled', 'revoked')),
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE (compute_instance_id, binding_id)
);

CREATE TABLE invitation (
  id TEXT PRIMARY KEY,
  organizationId TEXT NOT NULL,
  email TEXT NOT NULL,
  role TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  teamId TEXT,
  inviterId TEXT NOT NULL,
  expiresAt INTEGER NOT NULL
, createdAt INTEGER NOT NULL DEFAULT 0, workspace_id TEXT);

CREATE TABLE managed_cloud_mvp_rate_limits (
  key TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  reset_at TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE managed_cpu_canary_grants (
  id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL REFERENCES runner_devices(id),
  user_id TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE managed_cpu_canary_test_accounts (
  user_id TEXT PRIMARY KEY,
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE managed_provisions (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  capsule_id TEXT,
  provider TEXT NOT NULL,
  lane TEXT NOT NULL DEFAULT 'microvm-burst',
  region TEXT NOT NULL DEFAULT 'auto',
  isolation_profile TEXT NOT NULL DEFAULT 'standard',
  status TEXT NOT NULL DEFAULT 'pending',
  provider_handle_json TEXT,
  enrollment_id TEXT,
  runner_device_id TEXT,
  lease_id TEXT,
  metering_mode TEXT NOT NULL DEFAULT 'disabled',
  provision_started_at TEXT,
  runner_enrolled_at TEXT,
  lease_created_at TEXT,
  ready_at TEXT,
  stopped_at TEXT,
  destroyed_at TEXT,
  compute_seconds_estimated INTEGER,
  error_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, workspace_id TEXT, placement_request_json TEXT, placement_resolution_json TEXT, placement_resolution_hash TEXT, execution_id TEXT, reproducibility_class TEXT);

CREATE TABLE mcp_instance_access_grants (
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
 capability TEXT NOT NULL CHECK(capability IN ('saved_data.read')),
 created_at INTEGER NOT NULL,
 expires_at INTEGER,
 revoked_at INTEGER
);

CREATE TABLE mcp_instance_permissions (
 user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 instance_id TEXT NOT NULL REFERENCES compute_instances(id) ON DELETE CASCADE,
 access_level TEXT NOT NULL CHECK(access_level IN ('no','read','write','full')),
 created_at INTEGER NOT NULL,
 updated_at INTEGER NOT NULL,
 revoked_at INTEGER, version INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(user_id,instance_id)
);

CREATE TABLE mcp_oauth_clients (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, redirect_uris TEXT NOT NULL,
 auth_method TEXT NOT NULL, secret_hash TEXT, scopes TEXT NOT NULL,
 created_at INTEGER NOT NULL
);

CREATE TABLE mcp_oauth_codes (
 hash TEXT PRIMARY KEY, request_id TEXT NOT NULL UNIQUE REFERENCES mcp_oauth_requests(id),
 connection_id TEXT NOT NULL REFERENCES mcp_oauth_connections(id) ON DELETE CASCADE,
 expires_at INTEGER NOT NULL, used_at INTEGER, exchange_id TEXT
);

CREATE TABLE mcp_oauth_connections (
 id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES user(id) ON DELETE CASCADE,
 client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id), scopes TEXT NOT NULL,
 resource TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
 revoked_at INTEGER
);

CREATE TABLE mcp_oauth_rate_limits (
 key TEXT PRIMARY KEY, count INTEGER NOT NULL, expires_at INTEGER NOT NULL
);

CREATE TABLE mcp_oauth_requests (
 id TEXT PRIMARY KEY, client_id TEXT NOT NULL REFERENCES mcp_oauth_clients(id),
 redirect_uri TEXT NOT NULL, resource TEXT NOT NULL, scopes TEXT NOT NULL,
 challenge TEXT NOT NULL, state TEXT, expires_at INTEGER NOT NULL,
 consumed_at INTEGER,
  decision_id TEXT
);

CREATE TABLE mcp_oauth_tokens (
 hash TEXT PRIMARY KEY, connection_id TEXT NOT NULL REFERENCES mcp_oauth_connections(id) ON DELETE CASCADE,
 kind TEXT NOT NULL CHECK(kind IN ('access','refresh')), expires_at INTEGER NOT NULL,
 used_at INTEGER, exchange_id TEXT
);

CREATE TABLE member (
  id TEXT PRIMARY KEY,
  organizationId TEXT NOT NULL,
  userId TEXT NOT NULL,
  role TEXT NOT NULL,
  createdAt INTEGER NOT NULL DEFAULT (strftime('%s','now') * 1000)
);

CREATE TABLE model_objects (
  digest TEXT PRIMARY KEY CHECK (digest GLOB 'sha256:[0-9a-f]*' AND length(digest) = 71),
  byte_size INTEGER NOT NULL CHECK (byte_size > 0),
  storage_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('uploading', 'available')),
  upload_id TEXT,
  
  
  
  digest_verification TEXT NOT NULL CHECK (digest_verification IN ('worker_sha256', 'operator_attested')),
  published_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  available_at TEXT,
  CHECK ((status = 'available') = (available_at IS NOT NULL))
);

CREATE TABLE model_set_objects (
  model_set_digest TEXT NOT NULL REFERENCES model_sets(digest),
  path TEXT NOT NULL,
  object_digest TEXT NOT NULL REFERENCES model_objects(digest),
  byte_size INTEGER NOT NULL CHECK (byte_size > 0),
  PRIMARY KEY (model_set_digest, path)
);

CREATE TABLE model_sets (
  digest TEXT PRIMARY KEY CHECK (digest GLOB 'sha256:[0-9a-f]*' AND length(digest) = 71),
  manifest_json TEXT NOT NULL CHECK (json_valid(manifest_json)),
  object_count INTEGER NOT NULL CHECK (object_count > 0),
  total_bytes INTEGER NOT NULL CHECK (total_bytes > 0),
  
  label TEXT NOT NULL,
  source_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(source_json)),
  published_by TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE operation_catalog_requirements (job_id TEXT PRIMARY KEY REFERENCES formation_jobs(id));

CREATE TABLE operation_source_catalogs (
 request_id TEXT PRIMARY KEY,
 catalog_json TEXT, error TEXT
);

CREATE TABLE organization (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  logo TEXT,
  metadata TEXT,
  createdAt INTEGER NOT NULL DEFAULT (strftime('%s','now') * 1000)
);

CREATE TABLE `passkey` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text,
	`publicKey` text NOT NULL,
	`userId` text NOT NULL,
	`credentialID` text NOT NULL,
	`counter` integer DEFAULT 0 NOT NULL,
	`deviceType` text NOT NULL,
	`backedUp` integer DEFAULT 0 NOT NULL,
	`transports` text,
	`createdAt` integer,
	`aaguid` text
);

CREATE TABLE patch_adoption_verdicts (
  id TEXT PRIMARY KEY,
  candidate_id TEXT NOT NULL REFERENCES patch_candidates(id),
  schema TEXT NOT NULL CHECK (schema = 'ato.patch-adoption/1'),
  allowed INTEGER NOT NULL CHECK (allowed IN (0,1)),
  code TEXT,
  reasons_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  
  
  CHECK ((allowed = 1 AND code IS NULL) OR (allowed = 0 AND code IS NOT NULL))
);

CREATE TABLE patch_candidates (
  id TEXT PRIMARY KEY,
  application_id TEXT NOT NULL,
  release_id TEXT NOT NULL,
  frozen_contract_ref TEXT NOT NULL,
  current_derivation_ref TEXT NOT NULL,
  candidate_derivation_ref TEXT NOT NULL,
  source TEXT NOT NULL CHECK (source IN ('build','dependency-bump','base-image-digest','ai-assisted-patch')),
  source_detail TEXT,
  attempt INTEGER NOT NULL CHECK (attempt >= 1),
  proposed_at TEXT NOT NULL,
  
  immutable INTEGER NOT NULL DEFAULT 1 CHECK (immutable = 1),
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE platform_flags (
  flag TEXT PRIMARY KEY CHECK (flag GLOB '[a-z]*' AND length(flag) <= 64),
  enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
  reason TEXT NOT NULL CHECK (length(reason) >= 10),
  updated_by TEXT NOT NULL,
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE portable_application_export_jobs (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  import_id TEXT NOT NULL,
  source_bundle_id TEXT NOT NULL,
  include_saved_data INTEGER NOT NULL DEFAULT 0,
  portability_profile TEXT NOT NULL,
  expected_state_revision INTEGER,
  expected_state_generation INTEGER,
  capture_manifest_json TEXT,
  status TEXT NOT NULL DEFAULT 'capturing',
  agent_id TEXT,
  claim_id TEXT,
  claim_expires_at TEXT,
  output_bundle_id TEXT,
  failure_code TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT,
  CHECK (include_saved_data IN (0, 1)),
  CHECK (portability_profile IN ('thin', 'cached', 'offline')),
  CHECK (status IN ('capturing', 'queued', 'claimed', 'uploading', 'validating', 'ready', 'failed'))
);

CREATE TABLE portable_application_import_requests (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  selected_derivation_ref TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'preparing',
  import_id TEXT,
  failure_code TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT, placement_json TEXT NOT NULL DEFAULT '{"kind":"managed"}', session_request_json TEXT
  CHECK (session_request_json IS NULL OR json_valid(session_request_json)), private_formation_job_id TEXT,
  CONSTRAINT portable_application_import_requests_id_ck
    CHECK (id GLOB 'pir_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT portable_application_import_requests_status_ck
    CHECK (status IN ('preparing', 'ready', 'failed')),
  CONSTRAINT portable_application_import_requests_result_ck CHECK (
    status = 'preparing' AND import_id IS NULL AND failure_code IS NULL AND completed_at IS NULL
    OR status = 'ready' AND import_id IS NOT NULL AND failure_code IS NULL AND completed_at IS NOT NULL
    OR status = 'failed' AND import_id IS NULL AND failure_code IS NOT NULL AND completed_at IS NOT NULL
  )
);

CREATE TABLE portable_application_imports (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  bundle_id TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  materialization_id TEXT NOT NULL,
  bundle_sha256 TEXT NOT NULL,
  root_contract_ref TEXT NOT NULL,
  application_ref TEXT NOT NULL,
  selected_derivation_ref TEXT NOT NULL,
  verification_status TEXT NOT NULL DEFAULT 'pending',
  verification_receipt_json TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  verified_at TEXT, run_id TEXT, lease_id TEXT, workspace_materialization_ref TEXT, instance_snapshot_ref TEXT
  CHECK (instance_snapshot_ref IS NULL OR
    (instance_snapshot_ref GLOB 'sha256:[0-9a-f]*' AND length(instance_snapshot_ref) = 71)), snapshot_bindings_json TEXT
  CHECK (snapshot_bindings_json IS NULL OR json_valid(snapshot_bindings_json)), snapshot_restored_at TEXT, placement_json TEXT NOT NULL DEFAULT '{"kind":"managed"}', session_kind TEXT NOT NULL DEFAULT 'durable', expires_at TEXT, stopped_at TEXT, launch_blocked_reason TEXT
  CHECK (launch_blocked_reason IS NULL OR launch_blocked_reason = 'tcp_egress_grant_required'), binding_config_encrypted TEXT, binding_config_generation INTEGER NOT NULL DEFAULT 0, last_verified_receipt_json TEXT, last_verified_run_id TEXT, last_verified_lease_id TEXT, last_verified_at TEXT, attempt_deadline_at TEXT, verification_failure_kind TEXT
  CHECK (
    verification_failure_kind IS NULL
    OR verification_failure_kind IN ('interrupted', 'unsatisfied')
  ), public_trial_limit_seconds INTEGER
  CHECK (public_trial_limit_seconds IS NULL OR public_trial_limit_seconds BETWEEN 0 AND 86400), public_try_started_at TEXT, launch_blocked_policy_reason TEXT
  CHECK (
    launch_blocked_policy_reason IS NULL
    OR launch_blocked_policy_reason IN (
      'runtime_version_not_patched',
      'runtime_version_unverifiable'
    )
  ), active INTEGER NOT NULL DEFAULT 1, adoption_generation INTEGER NOT NULL DEFAULT 0, adopted_at TEXT, adoption_id TEXT, private_formation_job_id TEXT,
  CONSTRAINT portable_application_imports_id_ck CHECK (id GLOB 'pai_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT portable_application_imports_bundle_sha_ck CHECK (bundle_sha256 GLOB 'sha256:[0-9a-f]*' AND length(bundle_sha256) = 71),
  CONSTRAINT portable_application_imports_contract_ck CHECK (root_contract_ref GLOB 'sha256:[0-9a-f]*' AND length(root_contract_ref) = 71),
  CONSTRAINT portable_application_imports_application_ck CHECK (application_ref GLOB 'sha256:[0-9a-f]*' AND length(application_ref) = 71),
  CONSTRAINT portable_application_imports_derivation_ck CHECK (selected_derivation_ref GLOB 'sha256:[0-9a-f]*' AND length(selected_derivation_ref) = 71),
  CONSTRAINT portable_application_imports_status_ck CHECK (verification_status IN ('pending', 'verified', 'failed')),
  CONSTRAINT portable_application_imports_receipt_ck CHECK ((verification_status = 'pending' AND verification_receipt_json IS NULL AND verified_at IS NULL) OR (verification_status != 'pending' AND verification_receipt_json IS NOT NULL AND verified_at IS NOT NULL))
);

CREATE TABLE portable_application_verification_evidence (
  id TEXT PRIMARY KEY NOT NULL,
  job_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  status TEXT NOT NULL,
  bundle_sha256 TEXT NOT NULL,
  run_id TEXT,
  lease_id TEXT,
  runner_id TEXT,
  runner_build TEXT,
  evidence_json TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CONSTRAINT portable_application_verification_evidence_id_ck
    CHECK (id GLOB 'pve_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT portable_application_verification_evidence_kind_ck
    CHECK (kind IN ('ingress_protection', 'operation')),
  CONSTRAINT portable_application_verification_evidence_status_ck
    CHECK (status IN ('passed', 'failed', 'not_applicable')),
  
  CONSTRAINT portable_application_verification_evidence_ingress_status_ck
    CHECK (kind = 'ingress_protection' OR status <> 'not_applicable'),
  CONSTRAINT portable_application_verification_evidence_bundle_ck
    CHECK (bundle_sha256 GLOB 'sha256:[0-9a-f]*' AND length(bundle_sha256) = 71),
  CONSTRAINT portable_application_verification_evidence_sha256_ck
    CHECK (sha256 GLOB 'sha256:[0-9a-f]*' AND length(sha256) = 71),
  CONSTRAINT portable_application_verification_evidence_json_ck
    CHECK (json_valid(evidence_json)),
  CONSTRAINT portable_application_verification_evidence_job_fk
    FOREIGN KEY (job_id) REFERENCES portable_application_verification_jobs(id) ON DELETE CASCADE
);

CREATE TABLE "portable_application_verification_jobs" (
  id TEXT PRIMARY KEY NOT NULL,
  import_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  agent_id TEXT,
  claim_id TEXT,
  claim_expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  completed_at TEXT, verification_receipt_json TEXT, run_id TEXT, lease_id TEXT, deadline_at TEXT,
  CONSTRAINT portable_application_verification_jobs_id_ck CHECK (id GLOB 'pav_[0-9A-HJKMNP-TV-Z]*' AND length(id) = 30),
  CONSTRAINT portable_application_verification_jobs_status_ck CHECK (status IN ('queued', 'claimed', 'completed', 'failed')),
  CONSTRAINT portable_application_verification_jobs_claim_ck CHECK ((status = 'claimed' AND agent_id IS NOT NULL AND claim_id IS NOT NULL AND claim_expires_at IS NOT NULL) OR status != 'claimed')
);

CREATE TABLE portable_binding_update_grants (
  id TEXT PRIMARY KEY,
  instance_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  lease_id TEXT NOT NULL,
  binding_id TEXT NOT NULL,
  token_sha256 TEXT NOT NULL,
  config_generation INTEGER NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  rotated_at TEXT,
  FOREIGN KEY (instance_id) REFERENCES compute_instances(id) ON DELETE CASCADE,
  FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE,
  FOREIGN KEY (lease_id) REFERENCES runner_leases(id) ON DELETE CASCADE,
  UNIQUE (run_id, binding_id),
  UNIQUE (token_sha256)
);

CREATE TABLE private_process_admissions (
  job_id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  compute_id TEXT NOT NULL,
  source_archive_job_id TEXT NOT NULL,
  archive_digest TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE process_application_approvals (
 id TEXT PRIMARY KEY,
 compute_id TEXT NOT NULL,
 note TEXT,
 approved_by TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now')),
 revoked_at TEXT,
 revoked_by TEXT
);

CREATE TABLE process_approval_requests (
 id TEXT PRIMARY KEY,
 kind TEXT NOT NULL CHECK(kind IN ('source_archive')),
 digest TEXT NOT NULL CHECK(digest GLOB 'sha256:[0-9a-f]*' AND length(digest)=71),
 compute_id TEXT NOT NULL,
 requested_by_user_id TEXT NOT NULL,
 title TEXT,
 source_tree_digest TEXT,
 file_count INTEGER,
 total_bytes INTEGER,
 created_at TEXT NOT NULL DEFAULT (datetime('now')),
 last_requested_at TEXT NOT NULL
);

CREATE TABLE process_implementation_approvals (
 id TEXT PRIMARY KEY,
 kind TEXT NOT NULL CHECK(kind IN ('source_archive','realization')),
 digest TEXT NOT NULL CHECK(digest GLOB 'sha256:[0-9a-f]*' AND length(digest)=71),
 note TEXT,
 approved_by TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT (datetime('now')),
 revoked_at TEXT,
 revoked_by TEXT
);

CREATE TABLE public_invite_instances (
  id TEXT PRIMARY KEY,
  invite_id TEXT NOT NULL,
  principal_id TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  execution_owner_user_id TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
, session_id TEXT NOT NULL DEFAULT '');

CREATE TABLE `publish_events` (
	`id` text PRIMARY KEY NOT NULL,
	`capsule_id` text NOT NULL,
	`release_id` text,
	`trigger` text DEFAULT 'manual' NOT NULL,
	`source_repo` text,
	`source_commit` text,
	`workflow_run_id` text,
	`status` text DEFAULT 'received' NOT NULL,
	`rejection_reason` text,
	`idempotency_key` text,
	`created_at` text DEFAULT (datetime('now')) NOT NULL
);

CREATE TABLE `publishers` (
	`id` text PRIMARY KEY NOT NULL,
	`handle` text NOT NULL,
	`user_id` text NOT NULL,
	`github_id` integer NOT NULL,
	`author_did` text NOT NULL,
	`verified` integer DEFAULT 0 NOT NULL,
	`display_name` text,
	`description` text,
	`website_url` text,
	`created_at` text DEFAULT (datetime('now')) NOT NULL,
	`updated_at` text DEFAULT (datetime('now')) NOT NULL
, avatar_url text, official INTEGER NOT NULL DEFAULT 0, max_capsule_bytes INTEGER);

CREATE TABLE "receipts" (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  payload_digest TEXT NOT NULL,
  payload_json TEXT,
  payload_jcs_base64 TEXT,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  execution_id TEXT,
  issuer_id TEXT,
  issuer_key_id TEXT,
  signature TEXT,
  issued_at TEXT,
  verified_at TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),

  CONSTRAINT receipts_kind_ck CHECK (length(kind) > 0),
  CONSTRAINT receipts_payload_digest_ck CHECK (instr(payload_digest, ':') > 1),
  CONSTRAINT receipts_payload_encoding_ck CHECK (
    (payload_json IS NOT NULL) + (payload_jcs_base64 IS NOT NULL) = 1
  ),
  CONSTRAINT receipts_payload_json_ck CHECK (
    payload_json IS NULL OR json_valid(payload_json)
  ),
  CONSTRAINT receipts_payload_jcs_ck CHECK (
    payload_jcs_base64 IS NULL OR length(payload_jcs_base64) > 0
  ),
  CONSTRAINT receipts_subject_ck CHECK (
    length(subject_type) > 0 AND length(subject_id) > 0
  )
);

CREATE TABLE recipes (
  id TEXT PRIMARY KEY NOT NULL,
  author_publisher_id TEXT,
  created_by_user_id TEXT,
  origin TEXT NOT NULL,
  trust_level TEXT NOT NULL,
  recipe_toml TEXT NOT NULL,
  recipe_hash TEXT NOT NULL,
  target_label TEXT,
  platform_os TEXT NOT NULL DEFAULT 'any',
  platform_arch TEXT NOT NULL DEFAULT 'any',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE `release_artifacts` (
	`id` text PRIMARY KEY NOT NULL,
	`release_id` text NOT NULL,
	`source_type` text DEFAULT 'manual' NOT NULL,
	`platform_os` text DEFAULT 'any' NOT NULL,
	`platform_arch` text DEFAULT 'any' NOT NULL,
	`file_name` text NOT NULL,
	`file_ext` text DEFAULT 'capsule' NOT NULL,
	`upstream_asset_id` text,
	`upstream_url` text,
	`mirror_mode` text DEFAULT 'direct' NOT NULL,
	`mirror_key` text,
	`sha256` text,
	`blake3` text,
	`size_bytes` integer NOT NULL,
	`owner_status` text DEFAULT 'unverified' NOT NULL,
	`signature_status` text DEFAULT 'unverified' NOT NULL,
	`attestation_status` text DEFAULT 'unknown' NOT NULL,
	`provenance_status` text DEFAULT 'none' NOT NULL,
	`source_commit` text,
	`builder_identity` text,
	`publish_event_id` text,
	`created_at` text DEFAULT (datetime('now')) NOT NULL
);

CREATE TABLE `releases` (
	`id` text PRIMARY KEY NOT NULL,
	`capsule_id` text NOT NULL,
	`version` text NOT NULL,
	`artifact_key` text NOT NULL,
	`content_hash` text NOT NULL,
	`size_bytes` integer NOT NULL,
	`release_notes` text DEFAULT '' NOT NULL,
	`source_commit` text,
	`builder_identity` text,
	`manifest` text NOT NULL,
	`capabilities` text DEFAULT '[]' NOT NULL,
	`signature` text NOT NULL,
	`signature_status` text DEFAULT 'verified' NOT NULL,
	`status` text DEFAULT 'published' NOT NULL,
	`created_at` text DEFAULT (datetime('now')) NOT NULL
, capsule_revision_id TEXT);

CREATE TABLE run_execution_authorizations (
  run_id TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL UNIQUE,
  compute_instance_id TEXT NOT NULL,
  policy_generation INTEGER NOT NULL CHECK (policy_generation > 0),
  authorization_generation INTEGER NOT NULL DEFAULT 1
    CHECK (authorization_generation > 0),
  status TEXT NOT NULL DEFAULT 'active'
    CHECK (status IN ('active', 'revoked', 'expired')),
  expires_at TEXT NOT NULL,
  renewed_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE run_outputs (
  id TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  instance_id TEXT NOT NULL,
  owner_user_id TEXT NOT NULL,
  output_key TEXT NOT NULL CHECK (length(output_key) BETWEEN 1 AND 255),
  generated_at TEXT NOT NULL,
  byte_size INTEGER NOT NULL CHECK (byte_size BETWEEN 1 AND 2147483648),
  checksum_sha256 TEXT NOT NULL CHECK (checksum_sha256 GLOB 'sha256:*' AND length(checksum_sha256) = 71),
  content_type TEXT NOT NULL,
  asset_id TEXT,
  upload_id TEXT,
  save_status TEXT NOT NULL CHECK (save_status IN ('generated', 'uploading', 'saved', 'save_failed')),
  save_error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  saved_at TEXT,
  UNIQUE (lease_id, output_key),
  CHECK ((save_status = 'saved') = (saved_at IS NOT NULL AND asset_id IS NOT NULL)),
  CHECK (save_status != 'save_failed' OR save_error IS NOT NULL)
);

CREATE TABLE run_session_horizons (
  run_id TEXT PRIMARY KEY,
  lease_id TEXT NOT NULL UNIQUE,
  generation INTEGER NOT NULL DEFAULT 0 CHECK (generation >= 0),
  applied_generation INTEGER NOT NULL DEFAULT 0
    CHECK (applied_generation >= 0 AND applied_generation <= generation),
  max_duration_secs INTEGER NOT NULL
    CHECK (max_duration_secs BETWEEN 1 AND 86400),
  applied_max_duration_secs INTEGER NOT NULL
    CHECK (
      applied_max_duration_secs BETWEEN 1 AND 86400
      AND applied_max_duration_secs <= max_duration_secs
    ),
  idle_grace_secs INTEGER NOT NULL DEFAULT 0
    CHECK (idle_grace_secs BETWEEN 0 AND 300),
  serving_started_at TEXT,
  claimed_user_id TEXT,
  sign_in_granted_at TEXT,
  subscription_grant_count INTEGER NOT NULL DEFAULT 0
    CHECK (subscription_grant_count >= 0),
  sign_in_grace_begun_at TEXT,
  sign_in_grace_generation INTEGER,
  sign_in_grant_generation INTEGER,
  subscription_grace_begun_at TEXT,
  subscription_grace_generation INTEGER,
  subscription_grant_generation INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE runner_data_deletion_requests (
  id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  stores_json TEXT NOT NULL CHECK (json_valid(stores_json)),
  status TEXT NOT NULL DEFAULT 'requested' CHECK (status IN ('requested','unconfirmed'))
);

CREATE TABLE runner_data_policies (
  runner_id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  opt_in INTEGER NOT NULL DEFAULT 0 CHECK (opt_in IN (0,1)),
  log_opt_in INTEGER NOT NULL DEFAULT 0 CHECK (log_opt_in IN (0,1)),
  retention_days INTEGER CHECK (retention_days IS NULL OR (typeof(retention_days) = 'integer' AND retention_days > 0)),
  storage_backend TEXT NOT NULL DEFAULT 'local' CHECK (storage_backend IN ('local','d1','r2','d1_r2')),
  encryption_key_ref TEXT CHECK (encryption_key_ref IS NULL OR (length(encryption_key_ref) BETWEEN 3 AND 200)),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE runner_device_keys (
  id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  key_epoch INTEGER NOT NULL CHECK (key_epoch >= 1),
  public_key TEXT NOT NULL,
  algorithm TEXT NOT NULL DEFAULT 'ed25519' CHECK (algorithm IN ('ed25519')),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','rotated','revoked')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  rotated_at TEXT,
  revoked_at TEXT,
  CHECK (status <> 'active' OR (rotated_at IS NULL AND revoked_at IS NULL)),
  CHECK (status <> 'rotated' OR rotated_at IS NOT NULL),
  CHECK (status <> 'revoked' OR revoked_at IS NOT NULL)
);

CREATE TABLE runner_devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  display_name TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'connected_runner',
  os TEXT,
  arch TEXT,
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  public_base_url TEXT,
  token_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  last_seen_at TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, archived_at TEXT, agent_version TEXT, update_requested_version TEXT, update_requested_at TEXT, max_slots INTEGER, supported_lease_kinds_json TEXT NOT NULL DEFAULT '["run_source_sandbox"]', drained_at TEXT, hardware_contracts_advertised_json TEXT, snapshot_codecs_advertised_json TEXT, `supported_session_surfaces_json` text, evaluator_metadata_json TEXT, management_kind TEXT NOT NULL DEFAULT 'user_managed'
  CHECK (management_kind IN ('ato_managed', 'user_managed')), management_pool_id TEXT
  CHECK (management_pool_id IS NULL OR management_kind = 'ato_managed'), token_audience TEXT NOT NULL DEFAULT 'ato-user-runner'
  CHECK (token_audience IN ('ato-user-runner', 'ato-managed-runner')), update_target_digest TEXT, formation_worker_state TEXT, formation_worker_identity_json TEXT);

CREATE TABLE runner_enrollments (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL,
  user_id TEXT NOT NULL,
  intended_run_id TEXT NOT NULL,
  runner_kind TEXT NOT NULL DEFAULT 'hosted_runner',
  lane TEXT NOT NULL DEFAULT 'microvm-burst',
  region TEXT NOT NULL DEFAULT 'auto',
  isolation_profile TEXT NOT NULL DEFAULT 'standard',
  public_base_url TEXT,
  command_json TEXT,
  status TEXT NOT NULL DEFAULT 'issued',
  expires_at TEXT NOT NULL,
  claimed_at TEXT,
  runner_device_id TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, intended_instance_id TEXT);

CREATE TABLE runner_host_resources (
  runner_id TEXT PRIMARY KEY,
  resources_json TEXT NOT NULL,
  reported_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE runner_ingress (
  id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  
  kind TEXT NOT NULL DEFAULT 'direct_public_ip',
  
  managed_by TEXT NOT NULL DEFAULT 'ato',
  public_ip TEXT,
  base_hostname TEXT NOT NULL,
  public_base_url TEXT NOT NULL,
  max_slots INTEGER NOT NULL DEFAULT 1,
  
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
, region TEXT, notes TEXT);

CREATE TABLE runner_ingress_slots (
  id TEXT PRIMARY KEY,
  runner_ingress_id TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  slot_index INTEGER NOT NULL,
  hostname TEXT NOT NULL,
  public_url TEXT NOT NULL,
  local_url TEXT NOT NULL,
  
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);

CREATE TABLE runner_key_challenges (
  id TEXT PRIMARY KEY,
  runner_id TEXT,
  enrollment_id TEXT,
  purpose TEXT NOT NULL CHECK (purpose IN ('register','rotate')),
  nonce TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  consumed_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  CHECK ((runner_id IS NOT NULL) <> (enrollment_id IS NOT NULL))
);

CREATE TABLE runner_leases (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  runner_id TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  command_json TEXT NOT NULL,
  claimed_at TEXT,
  expires_at TEXT,
  last_status_at TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, stop_requested_at TEXT, stopped_at TEXT, consent_status TEXT, consent_ref TEXT, consent_payload_json TEXT, consent_requested_at TEXT, consent_expires_at TEXT, consent_decided_at TEXT, consent_decided_by TEXT, runtime_cpu_class TEXT, runtime_cpu_min_millis INTEGER, runtime_cpu_max_millis INTEGER, ready_local_port INTEGER, execution_evidence_json TEXT);

CREATE TABLE runner_provisions (
  
  id TEXT PRIMARY KEY,
  owner_user_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  state TEXT NOT NULL DEFAULT 'requested' CHECK (state IN (
    'requested', 'provisioning', 'waiting_runner', 'active', 'idle',
    'terminating', 'terminated', 'failed'
  )),
  
  idempotency_key TEXT NOT NULL,
  requirement_json TEXT NOT NULL,
  max_price_per_hour_cents INTEGER NOT NULL CHECK (max_price_per_hour_cents > 0),
  enrollment_id TEXT,
  
  provider_resource_id TEXT,
  provider_created_at TEXT,
  provider_region TEXT,
  resolved_sku TEXT,
  resolved_price_per_hour_cents INTEGER,
  provider_memory_mib INTEGER,
  runner_id TEXT,
  runner_registered_at TEXT,
  idle_since TEXT,
  
  hard_ttl_at TEXT,
  
  reuse_generation INTEGER NOT NULL DEFAULT 0,
  
  
  
  last_create_attempt_at TEXT,
  create_listings_since_attempt INTEGER NOT NULL DEFAULT 0,
  terminate_requested_at TEXT,
  termination_reason TEXT,
  terminated_at TEXT,
  last_reconciled_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, compute_connection_id TEXT REFERENCES compute_connections(id), connection_revision INTEGER, connection_policy_json TEXT CHECK (connection_policy_json IS NULL OR json_valid(connection_policy_json)), lifetime_started_at TEXT, drain_requested_at TEXT, save_deadline_at TEXT, drain_lease_ids_json TEXT CHECK (drain_lease_ids_json IS NULL OR json_valid(drain_lease_ids_json)), save_grace_expired_at TEXT, gpu_budget_reserved_cents INTEGER NOT NULL DEFAULT 0 CHECK (gpu_budget_reserved_cents >= 0), gpu_budget_reserved_at TEXT, gpu_budget_policy_json TEXT, gpu_budget_settled_cents INTEGER CHECK (gpu_budget_settled_cents >= 0), gpu_cost_estimated_cents INTEGER, storage_cost_estimated_cents INTEGER, network_cost_reported_cents INTEGER, termination_token_hash TEXT, requested_run_id TEXT, requested_formation_job_id TEXT);

CREATE TABLE runner_request_nonces (
  id TEXT PRIMARY KEY,
  runner_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  seen_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE runs (
  id TEXT PRIMARY KEY NOT NULL,
  capsule_id TEXT,
  preview_id TEXT,
  user_id TEXT,
  placement TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  session_id TEXT,
  app_instance_id TEXT,
  execution_id TEXT,
  reproducibility_class TEXT,
  urls_json TEXT NOT NULL DEFAULT '[]',
  source_json TEXT,
  error_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
, launch_plan_json TEXT);

CREATE TABLE runtime_availability (
  runtime_id TEXT PRIMARY KEY,
  observed_at TEXT NOT NULL,
  capacity INTEGER NOT NULL,
  current_slots INTEGER NOT NULL,
  health TEXT NOT NULL
);

CREATE TABLE runtime_capability_profiles (
  facts_ref TEXT PRIMARY KEY,
  facts_json TEXT NOT NULL,
  first_seen_at TEXT NOT NULL
);

CREATE TABLE runtime_environments (
  runtime_id TEXT NOT NULL,
  environment_id TEXT NOT NULL,
  current_facts_ref TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  advertised_at TEXT NOT NULL,
  PRIMARY KEY (runtime_id, environment_id)
);

CREATE TABLE runtime_image_index (
  id TEXT PRIMARY KEY,
  
  image_digest TEXT NOT NULL,
  
  image_reference TEXT,
  
  service_name TEXT NOT NULL DEFAULT '',
  derivation_ref TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  realization TEXT NOT NULL,
  platform TEXT,
  fully_satisfied INTEGER NOT NULL CHECK (fully_satisfied IN (0, 1)),
  receipt_schema TEXT NOT NULL,
  receipt_digest TEXT NOT NULL,
  
  receipt_json TEXT NOT NULL,
  origin_kind TEXT NOT NULL
    CHECK (origin_kind IN ('formation_acceptance', 'hosted_run_verification')),
  
  origin_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL,
  job_id TEXT,
  run_id TEXT,
  lease_id TEXT,
  compute_id TEXT,
  compute_schema_id TEXT,
  capsule_revision_id TEXT,
  sbom_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (sbom_status IN ('unknown', 'not_run', 'present')),
  scan_status TEXT NOT NULL DEFAULT 'not_run'
    CHECK (scan_status IN ('unknown', 'not_run', 'present')),
  provenance_status TEXT NOT NULL DEFAULT 'unknown'
    CHECK (provenance_status IN ('unknown', 'not_run', 'present')),
  observed_at TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE runtime_network_build_record_chunks (
  record_id TEXT NOT NULL REFERENCES runtime_network_build_records(id) ON DELETE CASCADE,
  content_ref TEXT NOT NULL,
  declared_bytes INTEGER NOT NULL CHECK(declared_bytes > 0 AND declared_bytes <= 16777216),
  object_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','uploading','uploaded')),
  PRIMARY KEY(record_id, content_ref)
);

CREATE TABLE runtime_network_build_records (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  record_ref TEXT NOT NULL,
  manifest_json TEXT NOT NULL,
  creation_attempt_id TEXT NOT NULL REFERENCES satisfy_attempts(id) ON DELETE CASCADE,
  creation_fence INTEGER NOT NULL,
  derivation_ref TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  declared_bytes INTEGER NOT NULL CHECK(declared_bytes > 0 AND declared_bytes <= 536870912),
  verified_bytes INTEGER,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','ready')),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(owner_user_id, record_ref),
  UNIQUE(creation_attempt_id, creation_fence),
  CHECK(status != 'ready' OR (verified_bytes IS NOT NULL AND verified_bytes = declared_bytes))
);

CREATE TABLE runtime_network_retained (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  retained_ref TEXT NOT NULL,
  descriptor_json TEXT NOT NULL,
  content_ref TEXT NOT NULL,
  declared_bytes INTEGER NOT NULL CHECK(declared_bytes > 0 AND declared_bytes <= 268435456),
  verified_bytes INTEGER,
  expanded_bytes INTEGER NOT NULL CHECK(expanded_bytes >= 0 AND expanded_bytes <= 536870912),
  creation_attempt_id TEXT NOT NULL REFERENCES satisfy_attempts(id),
  creation_fence INTEGER NOT NULL,
  derivation_ref TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  object_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','uploading','uploaded','ready')),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL, build_record_ref TEXT,
  UNIQUE(owner_user_id, retained_ref),
  CHECK(status != 'ready' OR (verified_bytes IS NOT NULL AND verified_bytes = declared_bytes))
);

CREATE TABLE runtime_network_searches (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  budget_version TEXT NOT NULL
    CHECK (budget_version IN ('ato.runtime-network.search-budget/0', 'legacy')),
  mode TEXT NOT NULL CHECK (mode IN ('first_pass', 'all')),
  created_at TEXT NOT NULL,
  deadline_seconds INTEGER NOT NULL CHECK (deadline_seconds > 0),
  deadline_at TEXT NOT NULL,
  max_attempts INTEGER NOT NULL,
  attempts_used INTEGER NOT NULL DEFAULT 0,
  attempts_reserved INTEGER NOT NULL DEFAULT 0,
  max_transfer_bytes INTEGER NOT NULL,
  transfer_used INTEGER NOT NULL DEFAULT 0,
  transfer_reserved INTEGER NOT NULL DEFAULT 0,
  max_expanded_bytes INTEGER NOT NULL,
  expanded_used INTEGER NOT NULL DEFAULT 0,
  expanded_reserved INTEGER NOT NULL DEFAULT 0,
  max_stored_bytes INTEGER NOT NULL,
  stored_used INTEGER NOT NULL DEFAULT 0,
  stored_reserved INTEGER NOT NULL DEFAULT 0, frozen_json TEXT, revision INTEGER NOT NULL DEFAULT 0, decisions_used INTEGER NOT NULL DEFAULT 0 CHECK (decisions_used >= 0 AND decisions_used <= 64),
  PRIMARY KEY (owner_user_id, search_id),
  CHECK (attempts_used >= 0 AND attempts_reserved >= 0
    AND attempts_used + attempts_reserved <= max_attempts),
  CHECK (transfer_used >= 0 AND transfer_reserved >= 0
    AND transfer_used + transfer_reserved <= max_transfer_bytes),
  CHECK (expanded_used >= 0 AND expanded_reserved >= 0
    AND expanded_used + expanded_reserved <= max_expanded_bytes),
  CHECK (stored_used >= 0 AND stored_reserved >= 0
    AND stored_used + stored_reserved <= max_stored_bytes)
);

CREATE TABLE runtime_network_sources (
  id TEXT PRIMARY KEY NOT NULL,
  owner_user_id TEXT NOT NULL,
  content_ref TEXT NOT NULL,
  declared_bytes INTEGER NOT NULL CHECK(declared_bytes > 0 AND declared_bytes <= 268435456),
  verified_bytes INTEGER,
  object_key TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','uploading','uploaded','ready')),
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(owner_user_id, content_ref),
  CHECK(status != 'ready' OR (verified_bytes IS NOT NULL AND verified_bytes = declared_bytes))
);

CREATE TABLE runtime_routes (
  id TEXT PRIMARY KEY,
  instance_endpoint_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  runner_id TEXT,
  lease_id TEXT,
  
  
  
  local_endpoint TEXT NOT NULL,
  
  generation INTEGER NOT NULL,
  
  
  
  
  status TEXT NOT NULL DEFAULT 'pending',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), last_request_at TEXT,
  
  
  UNIQUE (instance_endpoint_id, generation),
  
  UNIQUE (run_id, instance_endpoint_id),
  CHECK (status IN ('pending', 'ready', 'draining', 'detached')),
  CHECK (generation > 0)
);

CREATE TABLE runtime_tcp_bindings (
  allocation_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  lease_id TEXT NOT NULL,
  generation INTEGER NOT NULL CHECK (generation > 0),
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'active', 'draining', 'detached')),
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  PRIMARY KEY (allocation_id, generation),
  UNIQUE (allocation_id, run_id)
);

CREATE TABLE "satisfy_attempts" (
  id TEXT PRIMARY KEY,
  satisfy_id TEXT NOT NULL,
  candidate_id TEXT NOT NULL,
  runtime_id TEXT NOT NULL,
  environment_id TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  fence INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending', 'claimed', 'pass', 'fail', 'inconclusive', 'expired', 'unknown')),
  capability_profile_ref TEXT NOT NULL,
  agent_version TEXT NOT NULL,
  ticket_json TEXT NOT NULL,
  result_json TEXT,
  claimed_at TEXT,
  finished_at TEXT,
  unknown_at TEXT,
  unknown_reason TEXT,
  unknown_resolution_json TEXT,
  unknown_resolved_at TEXT,
  late_result_json TEXT,
  late_result_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')), reserved_transfer_bytes INTEGER NOT NULL DEFAULT 0
  CHECK (reserved_transfer_bytes >= 0), reserved_expanded_bytes INTEGER NOT NULL DEFAULT 0
  CHECK (reserved_expanded_bytes >= 0), reserved_stored_bytes INTEGER NOT NULL DEFAULT 0
  CHECK (reserved_stored_bytes >= 0), charged_expanded_bytes INTEGER
  CHECK (charged_expanded_bytes IS NULL OR charged_expanded_bytes >= 0), charged_stored_bytes INTEGER
  CHECK (charged_stored_bytes IS NULL OR charged_stored_bytes >= 0), search_revision INTEGER, reserved_network_bytes INTEGER NOT NULL DEFAULT 0 CHECK(reserved_network_bytes>=0), claim_operation_id TEXT,
  UNIQUE (satisfy_id, candidate_id),
  CHECK ((status = 'unknown') = (unknown_at IS NOT NULL AND unknown_reason IS NOT NULL)),
  CHECK ((unknown_resolved_at IS NULL) = (unknown_resolution_json IS NULL)),
  CHECK (unknown_resolved_at IS NULL OR status = 'unknown'),
  CHECK ((late_result_at IS NULL) = (late_result_json IS NULL)),
  CHECK (late_result_json IS NULL OR status = 'unknown')
);

CREATE TABLE satisfy_candidates (
  id TEXT PRIMARY KEY,
  satisfy_id TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  runtime_id TEXT NOT NULL,
  environment_id TEXT NOT NULL,
  admissible INTEGER NOT NULL,
  rank INTEGER,
  filter_reasons_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  
  UNIQUE (satisfy_id, derivation_ref, runtime_id, environment_id)
);

CREATE TABLE "satisfy_decisions" (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  seq INTEGER NOT NULL CHECK (seq >= 0),
  attempt_seq INTEGER NOT NULL DEFAULT 0,
  satisfy_id TEXT NOT NULL,
  opened_at TEXT NOT NULL,
  expires_at TEXT NOT NULL CHECK (expires_at > opened_at),
  default_choice TEXT NOT NULL,
  choices_json TEXT NOT NULL CHECK (json_valid(choices_json) AND json_array_length(choices_json) BETWEEN 2 AND 32 AND length(choices_json) <= 16384),
  outcome TEXT CHECK (outcome IN ('chosen','timeout','invalid','out_of_set','provider_error')),
  chosen_choice TEXT,
  evidence_json TEXT CHECK (evidence_json IS NULL OR (json_valid(evidence_json) AND length(evidence_json) <= 16384)),
  decided_at TEXT, proposal_seq INTEGER NOT NULL DEFAULT 0 CHECK(proposal_seq>=0),
  PRIMARY KEY (owner_user_id, search_id, seq),
  CHECK (
    (outcome IS NULL AND chosen_choice IS NULL AND decided_at IS NULL AND evidence_json IS NULL)
    OR (outcome = 'chosen' AND chosen_choice IS NOT NULL AND decided_at IS NOT NULL)
    OR (outcome IN ('timeout','invalid','out_of_set','provider_error') AND chosen_choice IS NULL AND decided_at IS NOT NULL)
  )
);

CREATE TABLE satisfy_evidence (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('candidate_refusals','attempt_failures')),
  target_ref TEXT NOT NULL,
  
  decision_seq INTEGER NOT NULL CHECK (decision_seq >= 0),
  
  search_revision INTEGER NOT NULL,
  result_json TEXT NOT NULL CHECK (json_valid(result_json) AND length(result_json) <= 16384),
  recorded_at TEXT NOT NULL,
  PRIMARY KEY (owner_user_id, search_id, kind, target_ref)
);

CREATE TABLE satisfy_generations (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  satisfy_id TEXT NOT NULL,
  search_revision INTEGER NOT NULL CHECK (search_revision >= 0),
  opened_at TEXT NOT NULL,
  expires_at TEXT NOT NULL CHECK (expires_at > opened_at),
  input_json TEXT NOT NULL CHECK (json_valid(input_json) AND length(CAST(input_json AS BLOB)) <= 16384),
  claimed_at TEXT,
  claim_revision INTEGER,
  outcome TEXT CHECK (outcome IN ('admitted','duplicate','invalid','timeout','provider_error','declined')),
  completion_revision INTEGER,
  completed_at TEXT,
  derivation_ref TEXT,
  capsule_toml TEXT CHECK (capsule_toml IS NULL OR length(CAST(capsule_toml AS BLOB)) BETWEEN 1 AND 65536),
  derivation_json TEXT CHECK (derivation_json IS NULL OR (json_valid(derivation_json) AND length(CAST(derivation_json AS BLOB)) <= 262144)),
  candidate_json TEXT CHECK (candidate_json IS NULL OR (json_valid(candidate_json) AND length(CAST(candidate_json AS BLOB)) <= 16384)),
  draft_json TEXT CHECK (draft_json IS NULL OR (json_valid(draft_json) AND length(CAST(draft_json AS BLOB)) <= 1024)),
  provenance_json TEXT CHECK (provenance_json IS NULL OR (json_valid(provenance_json) AND length(CAST(provenance_json AS BLOB)) <= 4096)),
  PRIMARY KEY (owner_user_id, search_id),
  CHECK ((claimed_at IS NULL AND claim_revision IS NULL) OR
    (claimed_at IS NOT NULL AND claim_revision IS NOT NULL AND claimed_at>=opened_at AND claimed_at<expires_at)),
  CHECK (
    (outcome IS NULL AND completion_revision IS NULL AND completed_at IS NULL
      AND derivation_ref IS NULL AND capsule_toml IS NULL AND derivation_json IS NULL
      AND candidate_json IS NULL AND draft_json IS NULL AND provenance_json IS NULL)
    OR (outcome IS NOT NULL AND completion_revision IS NOT NULL AND completed_at IS NOT NULL
      AND ((outcome = 'admitted' AND derivation_ref IS NOT NULL AND capsule_toml IS NOT NULL
        AND derivation_json IS NOT NULL AND candidate_json IS NOT NULL AND draft_json IS NOT NULL AND provenance_json IS NOT NULL)
      OR (outcome != 'admitted' AND derivation_ref IS NULL AND capsule_toml IS NULL
        AND derivation_json IS NULL AND candidate_json IS NULL)))
  )
);

CREATE TABLE "satisfy_proposal_candidates" (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL, round_seq INTEGER NOT NULL,
 ordinal INTEGER NOT NULL CHECK(ordinal BETWEEN 0 AND 3), proposal_id TEXT,
 outcome TEXT NOT NULL CHECK(outcome IN ('admitted','rejected','unsupported')),
 derivation_ref TEXT, capsule_toml TEXT CHECK(capsule_toml IS NULL OR length(CAST(capsule_toml AS BLOB)) BETWEEN 1 AND 65536), rejection_code TEXT,
 outcome_json TEXT NOT NULL CHECK(json_valid(outcome_json)), created_at TEXT NOT NULL,
 PRIMARY KEY(owner_user_id,search_id,round_seq,ordinal),
 FOREIGN KEY(owner_user_id,search_id,round_seq) REFERENCES "satisfy_proposal_rounds"(owner_user_id,search_id,round_seq),
 CHECK((outcome='admitted' AND proposal_id IS NOT NULL AND derivation_ref IS NOT NULL AND capsule_toml IS NOT NULL AND rejection_code IS NULL)
   OR (outcome!='admitted' AND proposal_id IS NULL AND derivation_ref IS NULL AND capsule_toml IS NULL))
);

CREATE TABLE "satisfy_proposal_provider_calls" (
  owner_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  round_seq INTEGER NOT NULL CHECK (round_seq >= 1),
  call_json TEXT NOT NULL CHECK (json_valid(call_json) AND length(CAST(call_json AS BLOB)) <= 1024),
  completed_at TEXT NOT NULL,
  PRIMARY KEY (owner_user_id, search_id, round_seq),
  FOREIGN KEY (owner_user_id, search_id, round_seq)
    REFERENCES satisfy_proposal_rounds(owner_user_id, search_id, round_seq),
  CHECK ((json_extract(call_json, '$.provenance.schema') = 'ato.formation-proposal-provenance/1'
    AND json_extract(call_json, '$.provenance.kind') = 'llm'
    AND json_type(call_json, '$.provenance.provider') = 'text'
    AND length(json_extract(call_json, '$.provenance.provider')) BETWEEN 1 AND 32
    AND json_type(call_json, '$.provenance.model') = 'text'
    AND length(json_extract(call_json, '$.provenance.model')) BETWEEN 1 AND 96
    AND json_type(call_json, '$.provenance.prompt_version') = 'text'
    AND length(json_extract(call_json, '$.provenance.prompt_version')) BETWEEN 1 AND 64
    AND length(CAST(json_extract(call_json, '$.provenance') AS BLOB)) <= 512) IS 1),
  CHECK ((json_type(call_json, '$.provenance.usage.input_tokens') = 'null' OR
    (json_type(call_json, '$.provenance.usage.input_tokens') = 'integer'
      AND json_extract(call_json, '$.provenance.usage.input_tokens') BETWEEN 0 AND 9007199254740991)) IS 1),
  CHECK ((json_type(call_json, '$.provenance.usage.output_tokens') = 'null' OR
    (json_type(call_json, '$.provenance.usage.output_tokens') = 'integer'
      AND json_extract(call_json, '$.provenance.usage.output_tokens') BETWEEN 0 AND 9007199254740991)) IS 1),
  CHECK (json_type(call_json, '$.provenance.estimated_cost_usd_micros') IS NULL OR
    json_type(call_json, '$.provenance.estimated_cost_usd_micros') = 'null' OR
    (json_type(call_json, '$.provenance.estimated_cost_usd_micros') = 'integer' AND
      json_extract(call_json, '$.provenance.estimated_cost_usd_micros') BETWEEN 0 AND 9007199254740991)),
  CHECK (((json_extract(call_json, '$.status') = 'success'
      AND json_type(call_json, '$.error_class') = 'null'
      AND json_type(call_json, '$.provenance.usage.input_tokens') = 'integer'
      AND json_type(call_json, '$.provenance.usage.output_tokens') = 'integer')
    OR (json_extract(call_json, '$.status') = 'timeout'
      AND json_extract(call_json, '$.error_class') = 'timeout')
    OR (json_extract(call_json, '$.status') = 'provider_error'
      AND json_extract(call_json, '$.error_class') IN
        ('transport_error','provider_refused','malformed_response','response_too_large','connect_before_send','provider_unavailable','provider_authentication','provider_configuration'))) IS 1)
);

CREATE TABLE "satisfy_proposal_rounds" (
 owner_user_id TEXT NOT NULL, search_id TEXT NOT NULL, round_seq INTEGER NOT NULL CHECK(round_seq>=1),
 satisfy_id TEXT NOT NULL, search_revision INTEGER NOT NULL CHECK(search_revision>=0),
 status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','claimed','completed','provider_error','timeout')),
 opened_at TEXT NOT NULL, expires_at TEXT NOT NULL CHECK(expires_at>opened_at),
 claimed_at TEXT, claim_revision INTEGER, claimant_id TEXT, fence TEXT,
 completed_at TEXT, completion_revision INTEGER,
 raw_output_base64 TEXT CHECK(raw_output_base64 IS NULL OR length(raw_output_base64)<=21848),
 raw_output_digest TEXT, raw_output_bytes INTEGER CHECK(raw_output_bytes IS NULL OR raw_output_bytes BETWEEN 0 AND 16384),
 provenance_json TEXT CHECK(provenance_json IS NULL OR (json_valid(provenance_json) AND length(CAST(provenance_json AS BLOB))<=512)),
 validator_json TEXT CHECK(validator_json IS NULL OR (json_valid(validator_json) AND json_type(validator_json)='array' AND json_array_length(validator_json)<=4 AND length(CAST(validator_json AS BLOB))<=524288)),
 error_class TEXT CHECK(error_class IS NULL OR error_class IN ('provider_error','timeout','invalid_output')),
 provider_call_json TEXT CHECK(provider_call_json IS NULL OR (json_valid(provider_call_json) AND length(CAST(provider_call_json AS BLOB))<=1024)), pre_dispatch_error TEXT
 CHECK(pre_dispatch_error IS NULL OR pre_dispatch_error='call_budget_exhausted'),
 PRIMARY KEY(owner_user_id,search_id,round_seq),
 CHECK((claimed_at IS NULL AND claim_revision IS NULL AND claimant_id IS NULL AND fence IS NULL)
   OR (claimed_at IS NOT NULL AND claim_revision IS NOT NULL AND claimant_id IS NOT NULL AND fence IS NOT NULL AND claimed_at>=opened_at AND claimed_at<expires_at)),
 CHECK((status IN ('open','claimed') AND completed_at IS NULL AND completion_revision IS NULL AND raw_output_base64 IS NULL AND raw_output_digest IS NULL AND raw_output_bytes IS NULL AND provenance_json IS NULL AND validator_json IS NULL AND error_class IS NULL)
   OR (status IN ('completed','provider_error','timeout') AND completed_at IS NOT NULL AND completion_revision IS NOT NULL)),
 CHECK(status!='open' OR claimed_at IS NULL), CHECK(status!='claimed' OR claimed_at IS NOT NULL),
 CHECK(status!='completed' OR (claimed_at IS NOT NULL AND raw_output_base64 IS NOT NULL AND raw_output_digest IS NOT NULL AND raw_output_bytes IS NOT NULL AND provenance_json IS NOT NULL AND validator_json IS NOT NULL AND error_class IS NULL)),
 CHECK(status NOT IN ('provider_error','timeout') OR (validator_json IS NULL AND error_class IS NOT NULL)),
 CHECK((raw_output_base64 IS NULL AND raw_output_digest IS NULL AND raw_output_bytes IS NULL AND provenance_json IS NULL)
   OR (raw_output_base64 IS NOT NULL AND raw_output_digest IS NOT NULL AND raw_output_bytes IS NOT NULL AND provenance_json IS NOT NULL))
);

CREATE TABLE "satisfy_requests" (
  id TEXT PRIMARY KEY,
  requested_by_user_id TEXT NOT NULL,
  search_id TEXT NOT NULL,
  contract_ref TEXT NOT NULL,
  base_contract_ref TEXT NOT NULL,
  request_json TEXT NOT NULL,
  source_object_key TEXT NOT NULL,
  archive_digest TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'running'
    CHECK (status IN ('running', 'satisfied', 'unsatisfied', 'exhausted', 'unknown', 'stopped')),
  stop_json TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')), termination_reason TEXT CHECK(termination_reason IN ('verified','candidates_exhausted','budget_exhausted','effect_unknown','effect_policy_refused','owner_stopped')), exploration_stop_json TEXT
 CHECK(exploration_stop_json IS NULL OR (json_valid(exploration_stop_json) AND length(CAST(exploration_stop_json AS BLOB))<=4096)),
  CHECK ((status = 'stopped') = (stop_json IS NOT NULL))
);

CREATE TABLE `session` (
	`id` text PRIMARY KEY NOT NULL,
	`expiresAt` integer NOT NULL,
	`token` text NOT NULL,
	`createdAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL,
	`updatedAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL,
	`ipAddress` text,
	`userAgent` text,
	`userId` text NOT NULL
, activeOrganizationId TEXT);

CREATE TABLE snapshot_builder_ingress_slots (
  id TEXT PRIMARY KEY,
  builder_id TEXT NOT NULL,
  slot_id TEXT NOT NULL,
  public_url TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  revoked_at TEXT
);

CREATE TABLE source_imports (
  id TEXT PRIMARY KEY NOT NULL,
  source_snapshot_id TEXT NOT NULL,
  recipe_id TEXT,
  binding_id TEXT,
  import_source TEXT NOT NULL,
  import_status TEXT NOT NULL DEFAULT 'pending',
  error_class TEXT,
  error_excerpt TEXT,
  run_receipt_json TEXT NOT NULL DEFAULT '{}',
  verification_json TEXT NOT NULL DEFAULT '{}',
  created_by_user_id TEXT,
  idempotency_key TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE source_materializations (
  id TEXT PRIMARY KEY,

  
  source_revision_id TEXT NOT NULL,

  
  
  archive_format_version TEXT NOT NULL,

  
  source_archive_digest TEXT NOT NULL,

  
  source_archive_object_key TEXT NOT NULL,

  
  
  size_bytes INTEGER NOT NULL,

  
  
  
  source_tree_digest TEXT NOT NULL,

  
  
  materialization_receipt_digest TEXT NOT NULL,
  materialization_receipt_json TEXT NOT NULL,

  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),

  CONSTRAINT source_materializations_archive_digest_ck
    CHECK (instr(source_archive_digest, ':') > 1),
  CONSTRAINT source_materializations_tree_digest_ck
    CHECK (instr(source_tree_digest, ':') > 1),
  CONSTRAINT source_materializations_receipt_digest_ck
    CHECK (instr(materialization_receipt_digest, ':') > 1),
  CONSTRAINT source_materializations_receipt_json_ck
    CHECK (json_valid(materialization_receipt_json)
           AND json_type(materialization_receipt_json) = 'object'),
  CONSTRAINT source_materializations_size_ck
    CHECK (size_bytes >= 0),

  
  
  
  
  CONSTRAINT source_materializations_object_key_ck
    CHECK (source_archive_object_key =
           'source-archives/'
           || substr(source_archive_digest, 1, instr(source_archive_digest, ':') - 1)
           || '/'
           || substr(source_archive_digest, instr(source_archive_digest, ':') + 1))
);

CREATE TABLE source_recipe_bindings (
  id TEXT PRIMARY KEY NOT NULL,
  source_url_normalized TEXT NOT NULL,
  source_snapshot_id TEXT,
  recipe_id TEXT NOT NULL,
  selector_json TEXT NOT NULL DEFAULT '{}',
  binding_status TEXT NOT NULL DEFAULT 'proposed',
  smoke_status TEXT NOT NULL DEFAULT 'unknown',
  verification_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE "source_revision_artifacts" (
  source_revision_id TEXT NOT NULL,
  artifact_id TEXT NOT NULL,
  role TEXT NOT NULL,
  format_version TEXT NOT NULL,
  receipt_id TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),

  PRIMARY KEY (source_revision_id, role, format_version),
  FOREIGN KEY (source_revision_id)
    REFERENCES "source_revisions"(id) ON DELETE RESTRICT,
  FOREIGN KEY (artifact_id)
    REFERENCES artifacts(id) ON DELETE RESTRICT,
  FOREIGN KEY (receipt_id)
    REFERENCES receipts(id) ON DELETE RESTRICT,
  CONSTRAINT source_revision_artifacts_role_ck CHECK (
    role IN ('source_archive')
  )
);

CREATE TABLE "source_revisions" (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL,
  canonical_repository TEXT NOT NULL,
  commit_algorithm TEXT NOT NULL,
  resolved_commit_sha TEXT NOT NULL,
  source_tree_digest TEXT NOT NULL,
  resolver_contract_version TEXT NOT NULL,
  source_receipt_digest TEXT NOT NULL,
  source_receipt_json TEXT NOT NULL,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),

  CONSTRAINT source_revisions_provider_ck
    CHECK (provider IN ('github','codeberg','local_archive')),
  CONSTRAINT source_revisions_commit_algorithm_ck
    CHECK (commit_algorithm IN ('sha1','sha256')),
  CONSTRAINT source_revisions_commit_len_ck
    CHECK (
      (commit_algorithm = 'sha1'   AND length(resolved_commit_sha) = 40) OR
      (commit_algorithm = 'sha256' AND length(resolved_commit_sha) = 64)
    ),
  CONSTRAINT source_revisions_commit_lower_ck
    CHECK (resolved_commit_sha = lower(resolved_commit_sha)),
  CONSTRAINT source_revisions_tree_digest_ck
    CHECK (instr(source_tree_digest, ':') > 1),
  CONSTRAINT source_revisions_receipt_digest_ck
    CHECK (instr(source_receipt_digest, ':') > 1),
  CONSTRAINT source_revisions_receipt_json_ck
    CHECK (json_valid(source_receipt_json) AND json_type(source_receipt_json) = 'object'),
  CONSTRAINT source_revisions_no_credentials_ck
    CHECK (instr(canonical_repository, '@') = 0),
  CONSTRAINT source_revisions_repo_lower_ck
    CHECK (canonical_repository = lower(canonical_repository))
);

CREATE TABLE source_snapshots (
  id TEXT PRIMARY KEY NOT NULL,
  repo_namespace TEXT NOT NULL,
  repo_name TEXT NOT NULL,
  source_url_normalized TEXT NOT NULL,
  revision_id TEXT NOT NULL,
  source_tree_hash TEXT NOT NULL,
  subdir TEXT NOT NULL DEFAULT '.',
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE static_web_blobs (
  digest                TEXT PRIMARY KEY,                    
  r2_key                TEXT NOT NULL UNIQUE,
  size_bytes            INTEGER NOT NULL,
  schema                TEXT NOT NULL DEFAULT 'ato.static-blob/v1',
  status                TEXT NOT NULL DEFAULT 'reserved'
                        CHECK (status IN ('reserved','uploading','verified','failed')),
  upload_owner_job_id   TEXT,
  upload_generation     INTEGER NOT NULL DEFAULT 0,
  verified_at           TEXT,
  last_error            TEXT,
  created_at            TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at            TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE static_web_materialization_blobs (
  materialization_id TEXT NOT NULL,
  digest             TEXT NOT NULL,           
  size_bytes         INTEGER NOT NULL,
  PRIMARY KEY (materialization_id, digest)
);

CREATE TABLE `user` (
	`id` text PRIMARY KEY NOT NULL,
	`name` text NOT NULL,
	`email` text NOT NULL,
	`stripe_customer_id` text,
	`emailVerified` integer DEFAULT 0 NOT NULL,
	`image` text,
	`createdAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL,
	`updatedAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL
);

CREATE TABLE `verification` (
	`id` text PRIMARY KEY NOT NULL,
	`identifier` text NOT NULL,
	`value` text NOT NULL,
	`expiresAt` integer NOT NULL,
	`createdAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL,
	`updatedAt` integer DEFAULT (strftime('%s','now') * 1000) NOT NULL
);

CREATE TABLE verified_routes (
  id TEXT PRIMARY KEY,
  effective_contract_ref TEXT NOT NULL,
  derivation_ref TEXT NOT NULL,
  runtime_id TEXT NOT NULL,
  environment_id TEXT NOT NULL,
  capability_profile_ref TEXT NOT NULL,
  
  agent_version TEXT NOT NULL,
  verifier_receipts_json TEXT NOT NULL,
  satisfy_id TEXT NOT NULL,
  attempt_id TEXT NOT NULL UNIQUE,
  verified_at TEXT NOT NULL DEFAULT (datetime('now'))
, retained_ref TEXT);

CREATE TABLE wake_operations (
  id TEXT PRIMARY KEY,
  instance_endpoint_id TEXT NOT NULL,
  
  
  
  run_id TEXT,
  runtime_route_id TEXT,
  generation INTEGER,
  
  status TEXT NOT NULL DEFAULT 'in_flight',
  
  
  failure_code TEXT,
  started_at TEXT NOT NULL DEFAULT (datetime('now')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  
  
  
  
  deadline_at TEXT NOT NULL,
  CHECK (status IN ('in_flight', 'succeeded', 'failed', 'timed_out'))
);

CREATE INDEX auth_session_revocations_expires_at_idx
  ON auth_session_revocations (expires_at);

CREATE INDEX capsule_snapshot_jobs_submission_attempt_idx
  ON capsule_snapshot_jobs (submission_attempt_id);

CREATE UNIQUE INDEX compute_connections_owner_idempotency
  ON compute_connections(owner_user_id,idempotency_key);

CREATE UNIQUE INDEX compute_connections_owner_provider_live
  ON compute_connections(owner_user_id,provider) WHERE status != 'disconnected';

CREATE INDEX compute_connections_reconcile ON compute_connections(status,last_reconciled_at);

CREATE INDEX compute_source_requests_expiry ON compute_source_requests(status, expires_at);

CREATE INDEX data_grants_runner ON data_grants (runner_id, status);

CREATE INDEX data_relay_envelopes_answered
  ON data_relay_envelopes(origin_id, answered_at);

CREATE INDEX data_relay_envelopes_pending
  ON data_relay_envelopes(origin_id, status, created_at);

CREATE UNIQUE INDEX data_relay_envelopes_request
  ON data_relay_envelopes(origin_id, request_id);

CREATE UNIQUE INDEX data_relay_origins_token
  ON data_relay_origins(token_hash) WHERE revoked_at IS NULL;

CREATE INDEX data_relay_origins_user ON data_relay_origins(user_id);

CREATE INDEX formation_portable_candidates_job ON formation_portable_candidates(job_id);

CREATE INDEX formation_variable_owner ON formation_variable_metadata(owner_user_id, formation_id);

CREATE UNIQUE INDEX `github_sources_repo_url_normalized_unique` ON `github_sources` (`repo_url_normalized`);

CREATE INDEX hosted_exploration_preparations_queue ON hosted_exploration_preparations(status,expires_at,created_at);

CREATE INDEX idx_activities_host_created
  ON activities(host_user_id, created_at DESC);

CREATE INDEX idx_activities_owner_created
  ON activities(owner_kind, owner_principal_id, created_at DESC);

CREATE UNIQUE INDEX idx_activities_root_actor ON activities(root_actor_id);

CREATE UNIQUE INDEX idx_activities_root_run ON activities(root_run_id);

CREATE UNIQUE INDEX idx_activities_waiting_source_mode
  ON activities(originating_run_id, participation_mode)
  WHERE source_kind = 'capsule_continuation' AND status = 'waiting';

CREATE INDEX idx_activity_actors_activity_parent
  ON activity_actors(activity_id, parent_actor_id, created_at);

CREATE UNIQUE INDEX idx_activity_actors_current_run
  ON activity_actors(current_run_id);

CREATE UNIQUE INDEX idx_activity_actors_root
  ON activity_actors(activity_id) WHERE parent_actor_id IS NULL;

CREATE UNIQUE INDEX idx_activity_composition_connections_active
  ON activity_composition_connections(
    activity_id, from_node_id, from_port_id, to_node_id, to_port_id, protocol_id
  ) WHERE removed_at IS NULL;

CREATE INDEX idx_activity_composition_connections_activity
  ON activity_composition_connections(activity_id, created_at);

CREATE INDEX idx_activity_composition_members_actor
  ON activity_composition_members(actor_id, status);

CREATE UNIQUE INDEX idx_activity_composition_members_run
  ON activity_composition_members(activity_id, run_id);

CREATE INDEX idx_activity_controller_bindings_actor
  ON activity_controller_bindings(actor_id, created_at DESC);

CREATE UNIQUE INDEX idx_activity_controller_bindings_token_hash
  ON activity_controller_bindings(token_hash);

CREATE INDEX idx_activity_controller_sessions_actor_created
  ON activity_controller_sessions(actor_id, created_at DESC);

CREATE UNIQUE INDEX idx_activity_controller_sessions_actor_epoch
  ON activity_controller_sessions(actor_id, epoch);

CREATE INDEX idx_activity_controller_sessions_mcp_client_kind
  ON activity_controller_sessions(mcp_client_kind);

CREATE UNIQUE INDEX idx_activity_controller_sessions_one_active
  ON activity_controller_sessions(actor_id) WHERE status = 'active';

CREATE UNIQUE INDEX idx_activity_controller_sessions_token_hash
  ON activity_controller_sessions(token_hash);

CREATE INDEX idx_activity_participants_activity ON activity_participants(activity_id, created_at);

CREATE UNIQUE INDEX idx_activity_participants_activity_seat ON activity_participants(activity_id, seat_index);

CREATE INDEX idx_activity_run_operation_receipts_actor
  ON activity_run_operation_receipts(actor_participant_id, applied_at);

CREATE INDEX idx_activity_run_operation_receipts_actor_identity
  ON activity_run_operation_receipts(actor_id, applied_at);

CREATE UNIQUE INDEX idx_activity_run_operation_receipts_operation
  ON activity_run_operation_receipts(activity_run_id, operation_id);

CREATE UNIQUE INDEX idx_activity_run_operation_receipts_run_seq
  ON activity_run_operation_receipts(activity_run_id, run_seq);

CREATE UNIQUE INDEX idx_activity_runs_activity_slot ON activity_runs(activity_id, slot_index);

CREATE UNIQUE INDEX idx_activity_runs_execution_run
  ON activity_runs(execution_run_id)
  WHERE execution_run_id IS NOT NULL;

CREATE INDEX idx_activity_runs_executor ON activity_runs(executor_participant_id, status);

CREATE UNIQUE INDEX idx_activity_runs_runner_instance
  ON activity_runs(runner_instance_id)
  WHERE runner_instance_id IS NOT NULL;

CREATE INDEX idx_activity_runs_runner_lease ON activity_runs(runner_lease_id);

CREATE INDEX `idx_admin_users_github_account_id` ON `admin_users` (`github_account_id`);

CREATE INDEX `idx_admin_users_github_login` ON `admin_users` (`github_login`);

CREATE INDEX `idx_admin_users_is_active` ON `admin_users` (`is_active`);

CREATE INDEX `idx_admin_users_publisher_id` ON `admin_users` (`publisher_id`);

CREATE INDEX `idx_admin_users_user_id` ON `admin_users` (`user_id`);

CREATE INDEX idx_ai_run_grants_run ON ai_run_grants (run_id);

CREATE UNIQUE INDEX idx_ai_run_grants_token ON ai_run_grants (token_hash);

CREATE INDEX idx_ai_run_grants_user ON ai_run_grants (user_id);

CREATE INDEX idx_app_invites_source
  ON app_invites (source_instance_id, created_at);

CREATE UNIQUE INDEX idx_app_invites_token ON app_invites (token_hash);

CREATE INDEX idx_app_proxy_bindings_access_mode ON app_proxy_bindings (access_mode, state);

CREATE UNIQUE INDEX idx_app_proxy_bindings_host_slug
  ON app_proxy_bindings (host_slug);

CREATE UNIQUE INDEX idx_app_proxy_bindings_live_guest_per_run
  ON app_proxy_bindings (run_id)
  WHERE access_mode = 'guest' AND state IN ('pending', 'active');

CREATE INDEX idx_app_proxy_bindings_owner_state
  ON app_proxy_bindings (owner_user_id, state);

CREATE INDEX idx_app_proxy_bindings_run
  ON app_proxy_bindings (run_id);

CREATE INDEX idx_app_proxy_bindings_runner_state
  ON app_proxy_bindings (runner_id, state);

CREATE UNIQUE INDEX idx_artifacts_kind_digest
  ON artifacts(kind, content_digest);

CREATE INDEX idx_capability_snapshots_fs_writes
  ON capability_snapshots(fs_writes);

CREATE INDEX idx_capability_snapshots_import
  ON capability_snapshots(source_import_id);

CREATE INDEX idx_capability_snapshots_network
  ON capability_snapshots(network);

CREATE INDEX idx_capability_snapshots_recipe
  ON capability_snapshots(recipe_id);

CREATE INDEX idx_capability_snapshots_secrets_required
  ON capability_snapshots(secrets_required);

CREATE INDEX idx_capability_snapshots_side_effects
  ON capability_snapshots(side_effects);

CREATE INDEX `idx_capsule_access_grants_capsule` ON `capsule_access_grants` (`capsule_id`);

CREATE UNIQUE INDEX `idx_capsule_access_grants_capsule_user` ON `capsule_access_grants` (`capsule_id`,`user_id`);

CREATE INDEX `idx_capsule_access_grants_user` ON `capsule_access_grants` (`user_id`);

CREATE INDEX idx_capsule_authoring_local_uploads_owner
  ON capsule_authoring_local_uploads(user_id, created_at DESC);

CREATE INDEX idx_capsule_authoring_sessions_state
  ON capsule_authoring_sessions(state, updated_at);

CREATE INDEX idx_capsule_bundle_validation_jobs_claim
  ON capsule_bundle_validation_jobs(status, created_at);

CREATE INDEX idx_capsule_bundles_contract
  ON capsule_bundles(root_contract_ref);

CREATE UNIQUE INDEX idx_capsule_bundles_object_graph
  ON capsule_bundles(object_graph_id) WHERE object_graph_id IS NOT NULL;

CREATE INDEX idx_capsule_bundles_owner_created
  ON capsule_bundles(owner_user_id, created_at DESC);

CREATE UNIQUE INDEX idx_capsule_bundles_owner_idempotency
  ON capsule_bundles(owner_user_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;

CREATE INDEX idx_capsule_bundles_root
  ON capsule_bundles(root_computation_ref);

CREATE INDEX idx_capsule_bundles_status_created
  ON capsule_bundles(validation_status, created_at);

CREATE UNIQUE INDEX idx_capsule_capture_one_inflight
  ON capsule_hosted_capture_attempts(run_id)
  WHERE status IN ('requested', 'capturing', 'uploading', 'validating');

CREATE INDEX idx_capsule_compose_output_bundle
  ON capsule_compose_jobs(output_bundle_id);

CREATE INDEX idx_capsule_compose_owner_created
  ON capsule_compose_jobs(owner_user_id, created_at);

CREATE INDEX idx_capsule_hosted_capture_attempts_run
  ON capsule_hosted_capture_attempts(run_id, created_at DESC);

CREATE INDEX idx_capsule_hosted_capture_attempts_status
  ON capsule_hosted_capture_attempts(status, created_at);

CREATE INDEX idx_capsule_hosted_sessions_capture
  ON capsule_hosted_sessions(capture_request_id, capture_status);

CREATE INDEX idx_capsule_hosted_sessions_owner
  ON capsule_hosted_sessions(owner_user_id, created_at);

CREATE INDEX idx_capsule_hosted_sessions_principal
  ON capsule_hosted_sessions(principal_kind, principal_id, created_at);

CREATE INDEX idx_capsule_object_graph_objects_storage
  ON capsule_object_graph_objects(storage_key);

CREATE INDEX idx_capsule_object_graphs_owner_created
  ON capsule_object_graphs(owner_user_id, created_at DESC);

CREATE UNIQUE INDEX idx_capsule_object_graphs_owner_idempotency
  ON capsule_object_graphs(owner_user_id, idempotency_key);

CREATE INDEX idx_capsule_object_graphs_status_expiry
  ON capsule_object_graphs(status, upload_expires_at);

CREATE INDEX idx_capsule_object_validation_jobs_claim
  ON capsule_object_validation_jobs(status, created_at);

CREATE INDEX idx_capsule_presentation_bundle_created
  ON capsule_presentation_assets(bundle_id, created_at);

CREATE UNIQUE INDEX idx_capsule_presentation_bundle_kind_sequence
  ON capsule_presentation_assets(bundle_id, kind, sequence);

CREATE INDEX idx_capsule_presentation_root_sequence
  ON capsule_presentation_assets(root_computation_ref, sequence);

CREATE INDEX idx_capsule_revisions_candidate ON capsule_revisions (source_candidate_id);

CREATE INDEX idx_capsule_revisions_capsule ON capsule_revisions (capsule_id);

CREATE UNIQUE INDEX idx_capsule_revisions_capsule_candidate
  ON capsule_revisions (capsule_id, source_candidate_id)
  WHERE source_candidate_id IS NOT NULL;

CREATE INDEX idx_capsule_revisions_lifecycle ON capsule_revisions (lifecycle);

CREATE UNIQUE INDEX idx_capsule_revisions_ordinal
  ON capsule_revisions(capsule_id, revision_no);

CREATE UNIQUE INDEX idx_capsule_revisions_program_identity
  ON capsule_revisions (capsule_id, capsule_program_id)
  WHERE capsule_program_id IS NOT NULL;

CREATE INDEX idx_capsule_run_events_capsule ON capsule_run_events(capsule_id);

CREATE UNIQUE INDEX idx_capsule_run_events_unique ON capsule_run_events(kind, run_id);

CREATE INDEX idx_capsule_snapshot_jobs_capsule ON capsule_snapshot_jobs (capsule_id);

CREATE INDEX idx_capsule_snapshot_jobs_claim_exp ON capsule_snapshot_jobs (claim_expires_at);

CREATE UNIQUE INDEX idx_capsule_snapshot_jobs_idem ON capsule_snapshot_jobs (capsule_id, idempotency_key);

CREATE INDEX idx_capsule_snapshot_jobs_status ON capsule_snapshot_jobs (status);

CREATE INDEX idx_capsule_snapshot_metadata_capsule
  ON capsule_snapshot_metadata (capsule_id);

CREATE INDEX idx_capsule_snapshot_metadata_status
  ON capsule_snapshot_metadata (snapshot_status);

CREATE UNIQUE INDEX idx_capsule_snapshot_metadata_unique
  ON capsule_snapshot_metadata (capsule_id, target_label, source_revision);

CREATE INDEX idx_capsule_snapshots_capsule ON capsule_snapshots (capsule_id);

CREATE INDEX idx_capsule_snapshots_capsule_target_created ON capsule_snapshots (capsule_id, target_label, created_at);

CREATE INDEX idx_capsule_source_recipes_capsule ON capsule_source_recipes(capsule_id);

CREATE INDEX idx_capsule_source_recipes_commit ON capsule_source_recipes(commit_sha);

CREATE UNIQUE INDEX idx_capsule_submission_attempt_confirmed_verify
  ON capsule_submission_attempts(confirmed_verify_session_id)
  WHERE confirmed_verify_session_id IS NOT NULL;

CREATE INDEX idx_capsule_submission_attempts_status
  ON capsule_submission_attempts (status);

CREATE UNIQUE INDEX idx_capsule_submission_attempts_submission_number
  ON capsule_submission_attempts (submission_id, attempt_number);

CREATE UNIQUE INDEX idx_capsule_submission_candidates_attempt_epoch
  ON capsule_submission_candidates (attempt_id, capture_epoch);

CREATE UNIQUE INDEX idx_capsule_submission_candidates_confirmed_verify_session
  ON capsule_submission_candidates (confirmed_verify_session_id)
  WHERE confirmed_verify_session_id IS NOT NULL;

CREATE INDEX idx_capsule_submissions_status ON capsule_submissions(status);

CREATE INDEX idx_capsule_submissions_user ON capsule_submissions(user_id);

CREATE INDEX idx_capsule_submissions_user_updated
ON capsule_submissions(user_id, updated_at DESC, id DESC);

CREATE INDEX `idx_capsules_category` ON `capsules` (`category`);

CREATE INDEX `idx_capsules_downloads` ON `capsules` (`downloads`);

CREATE INDEX `idx_capsules_fs_writes` ON `capsules` (`fs_writes`);

CREATE INDEX `idx_capsules_network` ON `capsules` (`network`);

CREATE INDEX `idx_capsules_origin` ON `capsules` (`origin`);

CREATE INDEX idx_capsules_primary_category ON capsules(primary_category);

CREATE INDEX idx_capsules_primary_subcategory ON capsules(primary_subcategory);

CREATE INDEX idx_capsules_public_moderation
  ON capsules(visibility, moderation_status);

CREATE INDEX `idx_capsules_publisher` ON `capsules` (`publisher_id`);

CREATE UNIQUE INDEX `idx_capsules_publisher_slug` ON `capsules` (`publisher_id`,`slug`);

CREATE INDEX idx_capsules_run_count ON capsules (run_count DESC, id ASC);

CREATE INDEX `idx_capsules_secrets_required` ON `capsules` (`secrets_required`);

CREATE INDEX `idx_capsules_side_effects` ON `capsules` (`side_effects`);

CREATE INDEX idx_capsules_studio_owner_updated
  ON capsules(owner_user_id, updated_at, id);

CREATE INDEX `idx_capsules_visibility` ON `capsules` (`visibility`);

CREATE INDEX `idx_capsules_vouches` ON `capsules` (`vouches_count`);

CREATE UNIQUE INDEX idx_cloud_plans_active_price_unique
  ON cloud_plans (stripe_price_id)
  WHERE status = 'active' AND stripe_price_id IS NOT NULL;

CREATE INDEX idx_cloud_plans_price ON cloud_plans (stripe_price_id);

CREATE INDEX idx_cloud_runner_instances_device
  ON cloud_runner_instances (runner_device_id);

CREATE INDEX idx_cloud_runner_instances_user ON cloud_runner_instances (user_id);

CREATE INDEX idx_cloud_runner_instances_user_status
  ON cloud_runner_instances (user_id, status);

CREATE UNIQUE INDEX idx_cloud_usage_intervals_lease
  ON cloud_usage_intervals (lease_id) WHERE lease_id IS NOT NULL;

CREATE INDEX idx_cloud_usage_intervals_unreported
  ON cloud_usage_intervals (reported_at)
  WHERE reported_at IS NULL AND ended_at IS NOT NULL;

CREATE INDEX idx_cloud_usage_intervals_user_period
  ON cloud_usage_intervals (user_id, period_start, kind);

CREATE UNIQUE INDEX idx_compute_forks_acceptance
  ON compute_forks (acceptance_id);

CREATE INDEX idx_compute_forks_source
  ON compute_forks (source_compute_id);

CREATE INDEX idx_compute_instance_members_user
  ON compute_instance_members (user_id, created_at);

CREATE INDEX idx_compute_instance_organizations_org
  ON compute_instance_organizations(organization_id);

CREATE INDEX idx_compute_instance_run_states_slot
  ON compute_instance_run_states (state_slot_id, status);

CREATE INDEX idx_compute_instance_runs_instance
  ON compute_instance_runs (compute_instance_id, created_at);

CREATE UNIQUE INDEX idx_compute_instance_runs_lease
  ON compute_instance_runs (lease_id) WHERE lease_id IS NOT NULL;

CREATE INDEX idx_compute_instances_compute
  ON compute_instances (compute_id, status);

CREATE UNIQUE INDEX idx_compute_instances_discover_owner_active
  ON compute_instances (owner_user_id, discover_app_id)
  WHERE discover_app_id IS NOT NULL
    AND status IN ('active', 'deleting');

CREATE INDEX idx_compute_instances_owner
  ON compute_instances (owner_user_id, status, created_at);

CREATE INDEX idx_compute_schema_process_result
  ON compute_schema_process_realizations (formation_result_id);

CREATE INDEX idx_compute_schemas_compute
  ON compute_schemas (compute_id, created_at);

CREATE UNIQUE INDEX idx_compute_schemas_materialization
  ON compute_schemas (compute_id, static_materialization_id);

CREATE UNIQUE INDEX idx_computes_origin_key
  ON computes (origin_key) WHERE origin_key IS NOT NULL;

CREATE UNIQUE INDEX idx_data_connection_requests_pending
  ON data_connection_requests(instance_id, user_id, port_name)
  WHERE status = 'pending';

CREATE INDEX idx_data_connection_requests_user
  ON data_connection_requests(user_id, instance_id, created_at);

CREATE INDEX idx_data_document_revisions_number ON data_document_revisions(resource_id,revision);

CREATE UNIQUE INDEX idx_data_document_revisions_resource_id ON data_document_revisions(resource_id, id);

CREATE INDEX idx_data_personal_slots_user ON data_personal_slots(user_id);

CREATE UNIQUE INDEX idx_data_resource_grants_active_subject
  ON data_resource_grants(resource_id, subject_kind, subject_id) WHERE status = 'active';

CREATE UNIQUE INDEX idx_data_resource_grants_resource_id ON data_resource_grants(resource_id, id);

CREATE INDEX idx_data_resource_grants_subject ON data_resource_grants(subject_kind, subject_id, status);

CREATE INDEX idx_data_resource_operation_grants_resource
  ON data_resource_operation_grants(resource_id, operation);

CREATE INDEX idx_data_resource_operation_results_expiry
  ON data_resource_operation_results(expires_at);

CREATE INDEX idx_data_resource_operations_expiry ON data_resource_operations(expires_at);

CREATE INDEX idx_data_resource_organization_owners_org
  ON data_resource_organization_owners(organization_id);

CREATE INDEX idx_data_resources_authority ON data_resources(authority_kind);

CREATE INDEX idx_data_resources_billing ON data_resources(billing_user_id, status);

CREATE INDEX idx_data_resources_lifecycle ON data_resources(lifecycle_instance_id, status);

CREATE INDEX idx_data_resources_owner ON data_resources(owner_kind, owner_id, status);

CREATE UNIQUE INDEX idx_data_resources_remote_pointer
  ON data_resources(relay_origin_id, remote_resource_id)
  WHERE authority_kind = 'relay' AND status = 'active';

CREATE INDEX idx_derivation_adoptions_instance
  ON instance_derivation_adoptions (compute_instance_id, created_at);

CREATE UNIQUE INDEX idx_derivation_adoptions_one_live
  ON instance_derivation_adoptions (compute_instance_id)
  WHERE status IN ('preparing', 'snapshotting', 'drilling', 'verifying',
                   'ready', 'adopting');

CREATE INDEX idx_derivation_reformations_compute
  ON derivation_reformations(compute_id, created_at DESC);

CREATE INDEX idx_derivation_reformations_job
  ON derivation_reformations(new_job_id);

CREATE UNIQUE INDEX idx_device_sessions_token_hash ON device_sessions (token_hash);

CREATE INDEX idx_device_sessions_user_active ON device_sessions (user_id, revoked_at);

CREATE INDEX idx_diag_reports_user_created
  ON diagnostic_reports(user_id, created_at);

CREATE INDEX idx_diag_reports_user_run
  ON diagnostic_reports(user_id, run_id);

CREATE INDEX idx_discover_attribution_request_compute ON compute_source_requests(compute_id,is_new);

CREATE INDEX idx_discover_attribution_request_job ON compute_source_requests(job_id,compute_id,is_new);

CREATE INDEX idx_discover_attribution_result_schema ON formation_results(compute_schema_id);

CREATE UNIQUE INDEX idx_drog_active_subject
  ON data_resource_organization_grants(resource_id, organization_id)
  WHERE status = 'active';

CREATE INDEX idx_drog_subject
  ON data_resource_organization_grants(organization_id, status);

CREATE UNIQUE INDEX idx_formation_attempts_fence
  ON formation_attempts (job_id, attempt_fence);

CREATE UNIQUE INDEX idx_formation_jobs_idempotency
  ON formation_jobs (requested_by_user_id, request_idempotency_key);

CREATE INDEX idx_formation_jobs_key
  ON formation_jobs (formation_key, status);

CREATE UNIQUE INDEX idx_formation_results_compute_schema
  ON formation_results (compute_schema_id)
  WHERE compute_schema_id IS NOT NULL;

CREATE UNIQUE INDEX idx_formation_results_job
  ON formation_results (job_id);

CREATE INDEX idx_formation_results_key
  ON formation_results (formation_key, created_at);

CREATE INDEX idx_formation_results_source_revision
  ON formation_results (source_revision_id)
  WHERE source_revision_id IS NOT NULL;

CREATE INDEX `idx_github_app_installations_account` ON `github_app_installations` (`account_login`);

CREATE UNIQUE INDEX `idx_github_app_installations_installation` ON `github_app_installations` (`installation_id`);

CREATE INDEX `idx_github_app_installations_publisher` ON `github_app_installations` (`publisher_id`);

CREATE UNIQUE INDEX `idx_github_app_installations_publisher_account` ON `github_app_installations` (`publisher_id`,`account_login`);

CREATE INDEX idx_github_app_installations_user
  ON github_app_installations (user_id, status);

CREATE INDEX `idx_github_sources_owner_repo` ON `github_sources` (`repo_owner`,`repo_name`);

CREATE INDEX `idx_github_sources_publisher` ON `github_sources` (`publisher_id`);

CREATE INDEX `idx_github_sources_status` ON `github_sources` (`status`);

CREATE INDEX `idx_github_sync_runs_source` ON `github_sync_runs` (`source_id`);

CREATE INDEX `idx_github_sync_runs_started` ON `github_sync_runs` (`started_at`);

CREATE INDEX `idx_github_sync_runs_status` ON `github_sync_runs` (`status`);

CREATE INDEX idx_guest_app_view_tokens_binding
  ON guest_app_view_tokens (binding_id, guest_id);

CREATE INDEX idx_guest_app_view_tokens_expiry
  ON guest_app_view_tokens (expires_at, consumed_at);

CREATE INDEX idx_home_widget_placements_instance ON home_widget_placements (instance_id);

CREATE UNIQUE INDEX idx_home_widget_placements_unique ON home_widget_placements (user_id, instance_id, widget_id);

CREATE INDEX idx_home_widget_placements_user ON home_widget_placements (user_id, position, id);

CREATE INDEX idx_instance_assets_instance ON instance_assets (instance_id, status, id);

CREATE INDEX idx_instance_assets_lease ON instance_assets (lease_id);

CREATE INDEX idx_instance_assets_owner ON instance_assets (owner_user_id, status);

CREATE INDEX idx_instance_assets_pending ON instance_assets (status, upload_expires_at);

CREATE INDEX idx_instance_assets_purge ON instance_assets (status, purged_at);

CREATE UNIQUE INDEX idx_instance_data_bindings_instance
  ON instance_data_bindings(instance_id, port_name) WHERE scope = 'instance' AND status = 'active';

CREATE INDEX idx_instance_data_bindings_resource ON instance_data_bindings(resource_id, status);

CREATE UNIQUE INDEX idx_instance_data_bindings_user
  ON instance_data_bindings(instance_id, port_name, user_id) WHERE scope = 'user' AND status = 'active';

CREATE INDEX idx_instance_endpoints_instance
  ON instance_endpoints (compute_instance_id);

CREATE UNIQUE INDEX idx_instance_restore_hold_active
  ON instance_state_volume_operations (compute_instance_id)
  WHERE recovery_hold_status = 'active';

CREATE UNIQUE INDEX idx_instance_restore_hold_generation
  ON instance_state_volume_operations (compute_instance_id, recovery_hold_generation)
  WHERE recovery_hold_generation IS NOT NULL;

CREATE INDEX idx_instance_runtime_policies_due
  ON instance_runtime_policies (mode, desired_state, reconcile_status, next_restart_at);

CREATE INDEX idx_instance_schema_updates_instance_started
  ON instance_schema_updates (compute_instance_id, started_at DESC);

CREATE UNIQUE INDEX idx_instance_schema_updates_single_flight
  ON instance_schema_updates (compute_instance_id)
  WHERE status = 'in_flight';

CREATE INDEX idx_instance_shared_storage_instance_updated
  ON instance_shared_storage (compute_instance_id, updated_at);

CREATE UNIQUE INDEX idx_instance_state_revisions_request
  ON instance_state_revisions (state_slot_id, commit_request_id);

CREATE INDEX idx_instance_state_revisions_slot
  ON instance_state_revisions (state_slot_id, created_at);

CREATE UNIQUE INDEX idx_instance_state_slots_key
  ON instance_state_slots (compute_instance_id, state_key);

CREATE INDEX idx_instance_state_slots_quarantined
  ON instance_state_slots (quarantined_at)
  WHERE quarantined_at IS NOT NULL;

CREATE UNIQUE INDEX idx_instance_state_slots_resource ON instance_state_slots(resource_id);

CREATE INDEX idx_instance_state_slots_writer
  ON instance_state_slots (active_writer_run_id)
  WHERE active_writer_run_id IS NOT NULL;

CREATE INDEX idx_instance_state_volumes_runner
  ON instance_state_volumes (runner_id);

CREATE UNIQUE INDEX idx_instance_states_resource ON instance_states(resource_id);

CREATE UNIQUE INDEX idx_instance_tcp_allocations_address
  ON instance_tcp_allocations (runner_id, bind_ip, protocol, port)
  WHERE status = 'allocated';

CREATE UNIQUE INDEX idx_instance_tcp_allocations_port
  ON instance_tcp_allocations (compute_instance_id, port_id);

CREATE INDEX idx_invitation_org ON invitation (organizationId);

CREATE INDEX idx_managed_cpu_canary_grants_runner_user
  ON managed_cpu_canary_grants(runner_id, user_id);

CREATE UNIQUE INDEX idx_managed_provisions_run
  ON managed_provisions (run_id);

CREATE INDEX idx_managed_provisions_user_status ON managed_provisions (user_id, status);

CREATE INDEX idx_managed_provisions_workspace
  ON managed_provisions (workspace_id);

CREATE INDEX idx_member_org_user ON member (organizationId, userId);

CREATE INDEX idx_member_user ON member (userId);

CREATE UNIQUE INDEX idx_portable_app_import_active_instance
  ON portable_application_imports (instance_id)
  WHERE active = 1;

CREATE INDEX idx_portable_app_import_attempt_deadline
  ON portable_application_imports (attempt_deadline_at)
  WHERE verification_status = 'pending';

CREATE INDEX idx_portable_app_import_instance_history
  ON portable_application_imports (instance_id, created_at);

CREATE UNIQUE INDEX idx_portable_app_import_lease
  ON portable_application_imports(lease_id) WHERE lease_id IS NOT NULL;

CREATE INDEX idx_portable_app_import_owner_bundle_derivation
  ON portable_application_imports(
    owner_user_id, bundle_id, selected_derivation_ref, created_at DESC
  );

CREATE INDEX idx_portable_app_import_public_try_expiry
  ON portable_application_imports (session_kind, expires_at)
  WHERE session_kind = 'public_try' AND stopped_at IS NULL;

CREATE UNIQUE INDEX idx_portable_app_import_request_import
  ON portable_application_import_requests(import_id)
  WHERE import_id IS NOT NULL;

CREATE UNIQUE INDEX idx_portable_app_import_request_owner_key
  ON portable_application_import_requests(owner_user_id, idempotency_key);

CREATE INDEX idx_portable_app_import_request_preparing
  ON portable_application_import_requests(status, created_at)
  WHERE status = 'preparing';

CREATE UNIQUE INDEX idx_portable_app_import_run
  ON portable_application_imports(run_id) WHERE run_id IS NOT NULL;

CREATE UNIQUE INDEX idx_portable_app_verification_jobs_active_import
  ON portable_application_verification_jobs(import_id)
  WHERE status IN ('queued', 'claimed');

CREATE INDEX idx_portable_app_verification_jobs_claim
  ON portable_application_verification_jobs(status, created_at);

CREATE INDEX idx_portable_app_verification_jobs_deadline
  ON portable_application_verification_jobs (deadline_at)
  WHERE status IN ('queued', 'claimed');

CREATE INDEX idx_portable_app_verification_jobs_import
  ON portable_application_verification_jobs(import_id);

CREATE INDEX idx_portable_application_export_claim
  ON portable_application_export_jobs(status, created_at);

CREATE INDEX idx_portable_application_export_instance
  ON portable_application_export_jobs(owner_user_id, instance_id, created_at);

CREATE UNIQUE INDEX idx_portable_application_export_output
  ON portable_application_export_jobs(output_bundle_id)
  WHERE output_bundle_id IS NOT NULL;

CREATE UNIQUE INDEX idx_portable_application_export_owner_key
  ON portable_application_export_jobs(owner_user_id, idempotency_key);

CREATE INDEX idx_portable_binding_update_grants_instance
  ON portable_binding_update_grants (instance_id, expires_at);

CREATE INDEX idx_portable_verification_evidence_job
  ON portable_application_verification_evidence(job_id, kind, created_at);

CREATE INDEX idx_portable_verification_evidence_run
  ON portable_application_verification_evidence(run_id);

CREATE INDEX idx_private_process_admissions_owner_compute
  ON private_process_admissions(owner_user_id, compute_id);

CREATE UNIQUE INDEX idx_proposal_admitted_d ON satisfy_proposal_candidates(owner_user_id,search_id,round_seq,derivation_ref) WHERE outcome='admitted';

CREATE UNIQUE INDEX idx_proposal_admitted_id ON satisfy_proposal_candidates(owner_user_id,search_id,round_seq,proposal_id) WHERE outcome='admitted';

CREATE UNIQUE INDEX idx_public_invite_instances_instance
  ON public_invite_instances (instance_id);

CREATE UNIQUE INDEX idx_public_invite_instances_principal
  ON public_invite_instances(invite_id, principal_id, session_id);

CREATE INDEX `idx_publish_events_capsule` ON `publish_events` (`capsule_id`);

CREATE UNIQUE INDEX `idx_publish_events_idempotency` ON `publish_events` (`idempotency_key`);

CREATE INDEX `idx_publish_events_release` ON `publish_events` (`release_id`);

CREATE INDEX `idx_publish_events_status` ON `publish_events` (`status`);

CREATE INDEX `idx_publishers_user_id` ON `publishers` (`user_id`);

CREATE INDEX idx_receipts_execution
  ON receipts(execution_id);

CREATE INDEX idx_receipts_subject_issued
  ON receipts(subject_type, subject_id, issued_at);

CREATE UNIQUE INDEX idx_receipts_subject_payload
  ON receipts(kind, subject_type, subject_id, payload_digest);

CREATE INDEX idx_recipes_author_publisher ON recipes(author_publisher_id);

CREATE INDEX idx_recipes_created_by_user ON recipes(created_by_user_id);

CREATE UNIQUE INDEX idx_recipes_hash ON recipes(recipe_hash);

CREATE INDEX idx_recipes_origin_trust ON recipes(origin, trust_level);

CREATE INDEX idx_recipes_platform ON recipes(platform_os, platform_arch);

CREATE INDEX `idx_release_artifacts_attestation` ON `release_artifacts` (`attestation_status`);

CREATE INDEX `idx_release_artifacts_mirror` ON `release_artifacts` (`mirror_mode`);

CREATE INDEX `idx_release_artifacts_owner` ON `release_artifacts` (`owner_status`);

CREATE INDEX `idx_release_artifacts_platform` ON `release_artifacts` (`platform_os`,`platform_arch`);

CREATE INDEX `idx_release_artifacts_release` ON `release_artifacts` (`release_id`);

CREATE UNIQUE INDEX `idx_release_artifacts_unique` ON `release_artifacts` (`release_id`,`file_name`);

CREATE UNIQUE INDEX idx_releases_capsule_revision
  ON releases (capsule_revision_id)
  WHERE capsule_revision_id IS NOT NULL;

CREATE INDEX idx_releases_capsule_revision_scope
  ON releases (capsule_id, capsule_revision_id);

CREATE UNIQUE INDEX `idx_releases_capsule_version` ON `releases` (`capsule_id`,`version`);

CREATE INDEX idx_run_contract_verifications_instance
  ON compute_run_contract_verifications(compute_instance_id, created_at);

CREATE INDEX idx_run_execution_authorizations_instance
  ON run_execution_authorizations (compute_instance_id, status);

CREATE INDEX idx_run_session_horizons_claimed_user
  ON run_session_horizons (claimed_user_id);

CREATE INDEX idx_runner_devices_drained_at ON runner_devices (drained_at);

CREATE INDEX idx_runner_devices_management_pool
  ON runner_devices(management_kind, management_pool_id, status);

CREATE UNIQUE INDEX idx_runner_devices_token_hash ON runner_devices (token_hash);

CREATE INDEX idx_runner_devices_user ON runner_devices (user_id);

CREATE INDEX idx_runner_enrollments_run ON runner_enrollments (intended_run_id);

CREATE UNIQUE INDEX idx_runner_enrollments_token_hash ON runner_enrollments (token_hash);

CREATE INDEX idx_runner_enrollments_user_status ON runner_enrollments (user_id, status);

CREATE UNIQUE INDEX idx_runner_ingress_base_hostname_live
  ON runner_ingress (base_hostname) WHERE status != 'revoked';

CREATE INDEX idx_runner_ingress_runner ON runner_ingress (runner_id);

CREATE UNIQUE INDEX idx_runner_ingress_runner_live
  ON runner_ingress (runner_id) WHERE status != 'revoked';

CREATE INDEX idx_runner_ingress_slots_ingress ON runner_ingress_slots (runner_ingress_id);

CREATE UNIQUE INDEX idx_runner_ingress_slots_ingress_slot_live
  ON runner_ingress_slots (runner_ingress_id, slot_index) WHERE status != 'revoked';

CREATE UNIQUE INDEX idx_runner_ingress_slots_public_url_live
  ON runner_ingress_slots (public_url) WHERE status != 'revoked';

CREATE INDEX idx_runner_ingress_slots_runner ON runner_ingress_slots (runner_id);

CREATE INDEX idx_runner_leases_run ON runner_leases (run_id);

CREATE INDEX idx_runner_leases_runner_status ON runner_leases (runner_id, status);

CREATE INDEX idx_runs_account_placement_status ON runs(user_id,placement,status);

CREATE INDEX idx_runs_capsule ON runs(capsule_id);

CREATE INDEX idx_runs_status ON runs(status);

CREATE INDEX idx_runs_user ON runs(user_id);

CREATE INDEX idx_runtime_image_index_contract
  ON runtime_image_index(contract_ref, image_digest);

CREATE INDEX idx_runtime_image_index_derivation
  ON runtime_image_index(derivation_ref, observed_at DESC);

CREATE INDEX idx_runtime_image_index_digest
  ON runtime_image_index(image_digest, observed_at DESC);

CREATE INDEX idx_runtime_routes_endpoint_status_generation
  ON runtime_routes (instance_endpoint_id, status, generation DESC);

CREATE INDEX idx_runtime_routes_run ON runtime_routes (run_id);

CREATE INDEX idx_runtime_routes_runner
  ON runtime_routes (runner_id, status);

CREATE INDEX idx_runtime_routes_status_last_request
  ON runtime_routes (status, last_request_at);

CREATE UNIQUE INDEX idx_runtime_tcp_bindings_one_live
  ON runtime_tcp_bindings (allocation_id)
  WHERE status IN ('pending', 'active', 'draining');

CREATE UNIQUE INDEX idx_satisfy_attempts_active ON satisfy_attempts(satisfy_id)
  WHERE status IN ('pending', 'claimed')
     OR (status = 'unknown' AND unknown_resolved_at IS NULL);

CREATE INDEX idx_satisfy_attempts_runtime ON satisfy_attempts(runtime_id, status, created_at);

CREATE INDEX idx_satisfy_attempts_satisfy ON satisfy_attempts(satisfy_id, created_at);

CREATE INDEX idx_satisfy_candidates_satisfy ON satisfy_candidates(satisfy_id, rank);

CREATE UNIQUE INDEX idx_satisfy_requests_active_search
  ON satisfy_requests(requested_by_user_id, search_id)
  WHERE status IN ('running', 'unknown');

CREATE INDEX idx_satisfy_requests_search ON satisfy_requests(requested_by_user_id, search_id);

CREATE INDEX idx_satisfy_requests_user ON satisfy_requests(requested_by_user_id, created_at);

CREATE INDEX idx_schema_widget_sources_compute ON compute_schema_widget_sources (compute_id, created_at);

CREATE UNIQUE INDEX idx_snapshot_builder_ingress_slots_live
  ON snapshot_builder_ingress_slots (builder_id, slot_id) WHERE status = 'active';

CREATE INDEX idx_snapshot_jobs_source_revision
  ON capsule_snapshot_jobs (source_revision_id);

CREATE INDEX idx_source_imports_binding ON source_imports(binding_id);

CREATE INDEX idx_source_imports_created_by_user ON source_imports(created_by_user_id);

CREATE UNIQUE INDEX idx_source_imports_idempotency
  ON source_imports(idempotency_key);

CREATE INDEX idx_source_imports_recipe ON source_imports(recipe_id);

CREATE INDEX idx_source_imports_snapshot ON source_imports(source_snapshot_id);

CREATE INDEX idx_source_imports_status ON source_imports(import_status);

CREATE UNIQUE INDEX idx_source_materializations_identity
  ON source_materializations (source_revision_id, archive_format_version);

CREATE INDEX idx_source_materializations_revision
  ON source_materializations (source_revision_id);

CREATE INDEX idx_source_recipe_bindings_recipe
  ON source_recipe_bindings(recipe_id);

CREATE INDEX idx_source_recipe_bindings_snapshot
  ON source_recipe_bindings(source_snapshot_id);

CREATE INDEX idx_source_recipe_bindings_source
  ON source_recipe_bindings(source_url_normalized);

CREATE INDEX idx_source_recipe_bindings_status
  ON source_recipe_bindings(binding_status, smoke_status);

CREATE UNIQUE INDEX idx_source_recipe_bindings_unique
  ON source_recipe_bindings(source_url_normalized, recipe_id, selector_json);

CREATE INDEX idx_source_revision_artifacts_artifact
  ON source_revision_artifacts(artifact_id);

CREATE UNIQUE INDEX idx_source_revisions_identity
  ON source_revisions (
    provider,
    canonical_repository,
    commit_algorithm,
    resolved_commit_sha,
    source_tree_digest,
    resolver_contract_version
  );

CREATE UNIQUE INDEX idx_source_snapshots_identity
  ON source_snapshots(source_url_normalized, revision_id, source_tree_hash, subdir);

CREATE INDEX idx_source_snapshots_repo
  ON source_snapshots(repo_namespace, repo_name);

CREATE INDEX idx_source_snapshots_url_revision
  ON source_snapshots(source_url_normalized, revision_id);

CREATE INDEX idx_state_snapshots_instance
  ON instance_state_snapshots (compute_instance_id, created_at);

CREATE UNIQUE INDEX idx_state_snapshots_slot_revision
  ON instance_state_snapshots (state_slot_id, revision_id);

CREATE INDEX idx_static_web_blobs_status ON static_web_blobs (status);

CREATE INDEX idx_static_web_mat_blobs_digest
  ON static_web_materialization_blobs (digest);

CREATE INDEX idx_static_web_mat_capsule
  ON capsule_static_web_materializations (capsule_id, status);

CREATE UNIQUE INDEX idx_static_web_mat_revision
  ON capsule_static_web_materializations (capsule_revision_id, build_config_revision_id, build_attempt_id);

CREATE INDEX idx_submission_attempts_source_revision
  ON capsule_submission_attempts (source_revision_id);

CREATE INDEX idx_submission_candidates_source_revision
  ON capsule_submission_candidates (source_revision_id);

CREATE INDEX idx_verified_routes_contract ON verified_routes(effective_contract_ref, verified_at);

CREATE INDEX idx_volume_candidates_instance
  ON instance_state_volume_candidates (compute_instance_id, created_at);

CREATE UNIQUE INDEX idx_volume_candidates_one_live_slot
  ON instance_state_volume_candidates (state_slot_id)
  WHERE status IN ('provisioning', 'ready', 'verified');

CREATE INDEX idx_volume_lineage_slot
  ON instance_state_volume_lineage (state_slot_id, created_at);

CREATE INDEX idx_volume_operations_instance
  ON instance_state_volume_operations (compute_instance_id, created_at);

CREATE UNIQUE INDEX idx_volume_operations_one_active
  ON instance_state_volume_operations (state_slot_id)
  WHERE status IN ('waiting_for_stop', 'running');

CREATE INDEX idx_wake_operations_endpoint_started
  ON wake_operations (instance_endpoint_id, started_at DESC);

CREATE UNIQUE INDEX idx_wake_operations_single_flight
  ON wake_operations (instance_endpoint_id)
  WHERE status = 'in_flight';

CREATE UNIQUE INDEX instance_access_grant_connection_active
 ON instance_access_grants(connection_id,instance_id,capability) WHERE revoked_at IS NULL;

CREATE INDEX instance_access_grants_connection_lookup
 ON instance_access_grants(connection_id,instance_id,expires_at);

CREATE INDEX instance_access_grants_lookup
 ON instance_access_grants(user_id,client_id,instance_id,expires_at);

CREATE INDEX instance_access_requests_owner
 ON instance_access_requests(user_id,expires_at);

CREATE UNIQUE INDEX instance_data_grant_active
 ON instance_data_grants(connection_id,instance_id) WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX instance_data_migration_active
  ON instance_data_migrations(instance_id) WHERE status IN ('prepared','cutover');

CREATE INDEX instance_data_migration_resource
  ON instance_data_migrations(resource_id);

CREATE UNIQUE INDEX instance_operation_grant_active ON instance_operation_grants(connection_id,instance_id) WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX mcp_instance_access_grant_active
 ON mcp_instance_access_grants(user_id,instance_id,capability)
 WHERE revoked_at IS NULL;

CREATE INDEX mcp_instance_access_grants_lookup
 ON mcp_instance_access_grants(user_id,instance_id,expires_at);

CREATE INDEX mcp_instance_permissions_lookup
 ON mcp_instance_permissions(user_id,instance_id,access_level,revoked_at);

CREATE INDEX mcp_oauth_connections_owner ON mcp_oauth_connections(user_id, created_at);

CREATE INDEX mcp_oauth_tokens_expiry ON mcp_oauth_tokens(expires_at);

CREATE INDEX model_set_objects_object ON model_set_objects (object_digest);

CREATE UNIQUE INDEX `passkey_credentialID_unique` ON `passkey` (`credentialID`);

CREATE UNIQUE INDEX patch_adoption_verdicts_candidate
  ON patch_adoption_verdicts (candidate_id);

CREATE UNIQUE INDEX patch_candidates_identity
  ON patch_candidates (application_id, candidate_derivation_ref, attempt);

CREATE UNIQUE INDEX process_application_approvals_live
 ON process_application_approvals(compute_id) WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX process_approval_requests_source
 ON process_approval_requests(kind,digest,compute_id);

CREATE UNIQUE INDEX process_implementation_approvals_live
 ON process_implementation_approvals(kind,digest) WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX `publishers_author_did_unique` ON `publishers` (`author_did`);

CREATE UNIQUE INDEX `publishers_github_id_unique` ON `publishers` (`github_id`);

CREATE UNIQUE INDEX `publishers_handle_unique` ON `publishers` (`handle`);

CREATE INDEX run_outputs_run ON run_outputs (run_id);

CREATE INDEX runner_data_deletion_requests_runner ON runner_data_deletion_requests (runner_id, requested_at);

CREATE INDEX runner_data_policies_owner ON runner_data_policies (owner_user_id);

CREATE INDEX runner_device_keys_runner ON runner_device_keys (runner_id);

CREATE UNIQUE INDEX runner_device_keys_runner_epoch ON runner_device_keys (runner_id, key_epoch);

CREATE INDEX runner_key_challenges_enrollment ON runner_key_challenges (enrollment_id);

CREATE UNIQUE INDEX runner_key_challenges_nonce ON runner_key_challenges (nonce);

CREATE INDEX runner_key_challenges_runner ON runner_key_challenges (runner_id, purpose);

CREATE INDEX runner_provisions_connection_state ON runner_provisions(compute_connection_id,state);

CREATE UNIQUE INDEX runner_provisions_live_formation
  ON runner_provisions(requested_formation_job_id)
  WHERE requested_formation_job_id IS NOT NULL
    AND state IN ('requested','provisioning','waiting_runner','active','idle','terminating');

CREATE UNIQUE INDEX runner_provisions_live_run ON runner_provisions(requested_run_id)
WHERE requested_run_id IS NOT NULL
AND state IN ('requested','provisioning','waiting_runner','active','idle','terminating');

CREATE UNIQUE INDEX runner_provisions_owner_idempotency
  ON runner_provisions (owner_user_id, idempotency_key);

CREATE INDEX runner_provisions_state ON runner_provisions (state);

CREATE INDEX runner_request_nonces_expires ON runner_request_nonces (expires_at);

CREATE UNIQUE INDEX runner_request_nonces_runner_nonce ON runner_request_nonces (runner_id, nonce);

CREATE UNIQUE INDEX runtime_claim_operation ON satisfy_attempts(runtime_id,claim_operation_id) WHERE claim_operation_id IS NOT NULL;

CREATE UNIQUE INDEX `session_token_unique` ON `session` (`token`);

CREATE UNIQUE INDEX `user_email_unique` ON `user` (`email`);

CREATE UNIQUE INDEX `user_stripe_customer_id_unique` ON `user` (`stripe_customer_id`);

CREATE UNIQUE INDEX ux_derivation_reformations_replay
  ON derivation_reformations(from_schema_id, idempotency_key);

CREATE UNIQUE INDEX ux_runtime_image_index_identity
  ON runtime_image_index(
    image_digest, service_name, derivation_ref, origin_kind, origin_id, attempt_id
  );

CREATE TRIGGER account_deleted_auth_guard BEFORE INSERT ON account
WHEN EXISTS (SELECT 1 FROM account_deletions WHERE user_id=NEW.userId)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_connection_guard BEFORE INSERT ON mcp_oauth_connections
WHEN EXISTS (SELECT 1 FROM account_deletions WHERE user_id=NEW.user_id)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_instance_guard BEFORE INSERT ON compute_instances
WHEN EXISTS (SELECT 1 FROM account_deletions WHERE user_id=NEW.owner_user_id)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_instance_update_guard BEFORE UPDATE ON compute_instances
WHEN NEW.status!='deleted' AND EXISTS (SELECT 1 FROM account_deletions WHERE user_id=NEW.owner_user_id)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_profile_guard BEFORE UPDATE ON user
WHEN EXISTS (SELECT 1 FROM account_deletions WHERE user_id=OLD.id)
 AND (NEW.email NOT LIKE 'deleted-%@account.invalid' OR NEW.name!='Deleted account' OR NEW.image IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_session_guard BEFORE INSERT ON session
WHEN EXISTS (SELECT 1 FROM account_deletions WHERE user_id=NEW.userId)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_state_insert_guard BEFORE INSERT ON instance_states
WHEN EXISTS (SELECT 1 FROM compute_instances i JOIN account_deletions d ON d.user_id=i.owner_user_id WHERE i.id=NEW.instance_id)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER account_deleted_state_update_guard BEFORE UPDATE ON instance_states
WHEN EXISTS (SELECT 1 FROM compute_instances i JOIN account_deletions d ON d.user_id=i.owner_user_id WHERE i.id=NEW.instance_id)
BEGIN SELECT RAISE(ABORT,'account_deleted'); END;

CREATE TRIGGER canonical_artifacts_no_delete
BEFORE DELETE ON artifacts
BEGIN
  SELECT RAISE(ABORT, 'artifacts is immutable');
END;

CREATE TRIGGER canonical_artifacts_no_update
BEFORE UPDATE ON artifacts
BEGIN
  SELECT RAISE(ABORT, 'artifacts is immutable');
END;

CREATE TRIGGER canonical_receipts_digest_guard
BEFORE INSERT ON receipts
WHEN EXISTS (
  SELECT 1
  FROM receipts AS existing
  WHERE existing.payload_digest = NEW.payload_digest
    AND (
      existing.payload_json IS NOT NEW.payload_json OR
      existing.payload_jcs_base64 IS NOT NEW.payload_jcs_base64
    )
)
BEGIN
  SELECT RAISE(ABORT, 'RECEIPT_DIGEST_CONFLICT');
END;

CREATE TRIGGER canonical_receipts_no_delete
BEFORE DELETE ON receipts
BEGIN
  SELECT RAISE(ABORT, 'receipts is immutable');
END;

CREATE TRIGGER canonical_receipts_no_update
BEFORE UPDATE ON receipts
BEGIN
  SELECT RAISE(ABORT, 'receipts is immutable');
END;

CREATE TRIGGER canonical_source_materialization_guard
BEFORE INSERT ON source_materializations
BEGIN
  SELECT RAISE(ABORT, 'SOURCE_ARTIFACT_DIGEST_CONFLICT')
  WHERE EXISTS (
    SELECT 1
    FROM artifacts
    WHERE kind = 'source_archive'
      AND content_digest = NEW.source_archive_digest
      AND (
        object_key != NEW.source_archive_object_key OR
        byte_size != NEW.size_bytes
      )
  );

  SELECT RAISE(ABORT, 'SOURCE_MATERIALIZATION_RECEIPT_CONFLICT')
  WHERE EXISTS (
    SELECT 1
    FROM receipts
    WHERE payload_digest = NEW.materialization_receipt_digest
      AND payload_json != NEW.materialization_receipt_json
  );
END;

CREATE TRIGGER canonical_source_materialization_mirror
AFTER INSERT ON source_materializations
BEGIN
  INSERT INTO artifacts (
    id, kind, content_digest, object_key, media_type,
    byte_size, metadata_json, created_at
  ) VALUES (
    'legacy_source_artifact_' || NEW.id,
    'source_archive',
    NEW.source_archive_digest,
    NEW.source_archive_object_key,
    'application/vnd.ato.source-archive',
    NEW.size_bytes,
    '{}',
    NEW.created_at
  ) ON CONFLICT(kind, content_digest) DO NOTHING;

  INSERT INTO receipts (
    id, kind, payload_digest, payload_json,
    subject_type, subject_id, verified_at, created_at
  ) VALUES (
    'legacy_source_materialization_receipt_' || NEW.id,
    'source_materialization',
    NEW.materialization_receipt_digest,
    NEW.materialization_receipt_json,
    'source_materialization',
    NEW.id,
    NEW.created_at,
    NEW.created_at
  ) ON CONFLICT(kind, subject_type, subject_id, payload_digest) DO NOTHING;

  INSERT INTO source_revision_artifacts (
    source_revision_id,
    artifact_id,
    role,
    format_version,
    receipt_id,
    created_at
  )
  SELECT
    NEW.source_revision_id,
    artifact.id,
    'source_archive',
    NEW.archive_format_version,
    receipt.id,
    NEW.created_at
  FROM artifacts AS artifact
  JOIN receipts AS receipt
    ON receipt.kind = 'source_materialization'
   AND receipt.subject_type = 'source_materialization'
   AND receipt.subject_id = NEW.id
   AND receipt.payload_digest = NEW.materialization_receipt_digest
  WHERE artifact.kind = 'source_archive'
    AND artifact.content_digest = NEW.source_archive_digest;
END;

CREATE TRIGGER canonical_source_revision_artifacts_no_delete
BEFORE DELETE ON source_revision_artifacts
BEGIN
  SELECT RAISE(ABORT, 'source_revision_artifacts is immutable');
END;

CREATE TRIGGER canonical_source_revision_artifacts_no_update
BEFORE UPDATE ON source_revision_artifacts
BEGIN
  SELECT RAISE(ABORT, 'source_revision_artifacts is immutable');
END;

CREATE TRIGGER canonical_source_revision_receipt_guard
BEFORE INSERT ON source_revisions
BEGIN
  SELECT RAISE(ABORT, 'SOURCE_RECEIPT_DIGEST_CONFLICT')
  WHERE EXISTS (
    SELECT 1
    FROM receipts
    WHERE payload_digest = NEW.source_receipt_digest
      AND payload_json != NEW.source_receipt_json
  );
END;

CREATE TRIGGER canonical_source_revision_receipt_mirror
AFTER INSERT ON source_revisions
BEGIN
  INSERT INTO receipts (
    id, kind, payload_digest, payload_json,
    subject_type, subject_id, verified_at, created_at
  ) VALUES (
    'legacy_source_receipt_' || NEW.id,
    'source_identity',
    NEW.source_receipt_digest,
    NEW.source_receipt_json,
    'source_revision',
    NEW.id,
    NEW.created_at,
    NEW.created_at
  ) ON CONFLICT(kind, subject_type, subject_id, payload_digest) DO NOTHING;
END;

CREATE TRIGGER capsule_bundles_validated_immutable_delete
BEFORE DELETE ON capsule_bundles
WHEN OLD.validation_status IN ('ready', 'rejected')
BEGIN
  SELECT RAISE(ABORT, 'validated capsule bundle is immutable');
END;

CREATE TRIGGER capsule_bundles_validated_immutable_update
BEFORE UPDATE ON capsule_bundles
WHEN OLD.validation_status IN ('ready', 'rejected')
BEGIN
  SELECT RAISE(ABORT, 'validated capsule bundle is immutable');
END;

CREATE TRIGGER capsule_hosted_capture_attempts_run_immutable
BEFORE UPDATE OF id, run_id ON capsule_hosted_capture_attempts
BEGIN
  SELECT RAISE(ABORT, 'hosted capture attempt identity is immutable');
END;

CREATE TRIGGER capsule_hosted_sessions_parent_immutable
BEFORE UPDATE OF parent_post_id, parent_root, owner_user_id, run_id, lease_id
ON capsule_hosted_sessions
BEGIN
  SELECT RAISE(ABORT, 'hosted Capsule parent identity is immutable');
END;

CREATE TRIGGER capsule_hosted_sessions_principal_insert_backfill
AFTER INSERT ON capsule_hosted_sessions
WHEN NEW.principal_kind = 'user' AND NEW.principal_id = ''
BEGIN
  UPDATE capsule_hosted_sessions
     SET principal_id = NEW.owner_user_id
   WHERE run_id = NEW.run_id;
END;

CREATE TRIGGER capsule_hosted_sessions_principal_insert_guard
BEFORE INSERT ON capsule_hosted_sessions
WHEN NOT (
  (NEW.principal_kind = 'user' AND
   (NEW.principal_id = NEW.owner_user_id OR NEW.principal_id = '')) OR
  (NEW.principal_kind = 'guest' AND
   NEW.owner_user_id = 'guest:' || NEW.principal_id)
)
BEGIN
  SELECT RAISE(ABORT, 'invalid hosted Capsule principal');
END;

CREATE TRIGGER capsule_hosted_sessions_principal_update_guard
BEFORE UPDATE OF principal_kind, principal_id, owner_user_id
ON capsule_hosted_sessions
WHEN NOT (
  (NEW.principal_kind = 'user' AND NEW.principal_id = NEW.owner_user_id) OR
  (NEW.principal_kind = 'guest' AND
   NEW.owner_user_id = 'guest:' || NEW.principal_id)
)
BEGIN
  SELECT RAISE(ABORT, 'invalid hosted Capsule principal');
END;

CREATE TRIGGER capsule_object_graphs_ready_immutable_delete
BEFORE DELETE ON capsule_object_graphs
WHEN OLD.status = 'ready'
BEGIN
  SELECT RAISE(ABORT, 'ready capsule object graph is immutable');
END;

CREATE TRIGGER capsule_object_graphs_ready_immutable_update
BEFORE UPDATE ON capsule_object_graphs
WHEN OLD.status = 'ready'
BEGIN
  SELECT RAISE(ABORT, 'ready capsule object graph is immutable');
END;

CREATE TRIGGER capsules_moderation_timestamp_after_insert
AFTER INSERT ON capsules
WHEN NEW.moderation_updated_at = '1970-01-01T00:00:00.000Z'
BEGIN
  UPDATE capsules
  SET moderation_updated_at = COALESCE(
    NEW.updated_at,
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
  )
  WHERE id = NEW.id;
END;

CREATE TRIGGER compute_connection_lease_admission
BEFORE INSERT ON runner_leases
WHEN EXISTS (
  SELECT 1 FROM runner_provisions p LEFT JOIN compute_connections c ON c.id=p.compute_connection_id
  WHERE p.runner_id=NEW.runner_id AND p.compute_connection_id IS NOT NULL
  AND (p.state NOT IN ('idle','active') OR c.id IS NULL OR c.status!='active'
    OR c.credential_health!='valid' OR p.resolved_price_per_hour_cents IS NULL
    OR p.resolved_price_per_hour_cents>c.max_price_per_hour_cents
    OR NOT EXISTS (SELECT 1 FROM platform_flags WHERE flag='compute_connections' AND enabled=1)
    OR NOT EXISTS (SELECT 1 FROM platform_flags WHERE flag='runner_provisioning' AND enabled=1)
    OR NOT EXISTS (SELECT 1 FROM platform_flags WHERE flag='runpod_provisioning' AND enabled=1))
)
BEGIN SELECT RAISE(ABORT,'compute_connection_admission_closed'); END;

CREATE TRIGGER compute_connection_lifetime_admission
BEFORE INSERT ON runner_leases
WHEN EXISTS (
  SELECT 1 FROM runner_provisions p JOIN compute_connections c ON c.id=p.compute_connection_id
  WHERE p.runner_id=NEW.runner_id AND (
    p.hard_ttl_at IS NULL OR julianday(p.hard_ttl_at) IS NULL
    OR julianday(p.hard_ttl_at)<=julianday('now')
    OR julianday(p.lifetime_started_at) IS NULL
    OR (julianday('now')-julianday(p.lifetime_started_at))*86400>=c.max_pod_seconds
    OR (julianday('now')-julianday(p.lifetime_started_at))*86400*p.max_price_per_hour_cents>=COALESCE(c.max_gpu_cost_cents_per_pod,c.max_price_per_hour_cents)*3600
  )
)
BEGIN SELECT RAISE(ABORT,'compute_connection_admission_closed'); END;

CREATE TRIGGER compute_connections_identity_immutable
BEFORE UPDATE OF owner_user_id,provider,provider_account_id ON compute_connections
WHEN NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.provider IS NOT OLD.provider
  OR NEW.provider_account_id IS NOT OLD.provider_account_id
BEGIN SELECT RAISE(ABORT,'compute connection identity is immutable'); END;

CREATE TRIGGER compute_instances_delete_resources BEFORE DELETE ON compute_instances
BEGIN
  UPDATE data_resources SET status = 'deleted', access_epoch = access_epoch + 1,
    updated_at = datetime('now')
    WHERE lifecycle = 'instance_bound' AND lifecycle_instance_id = OLD.id AND status = 'active';
END;

CREATE TRIGGER compute_instances_retire_resources AFTER UPDATE OF status ON compute_instances
WHEN NEW.status = 'deleted' AND OLD.status <> 'deleted'
BEGIN
  UPDATE data_resources SET status = 'deleted', access_epoch = access_epoch + 1,
    updated_at = datetime('now')
    WHERE lifecycle = 'instance_bound' AND lifecycle_instance_id = NEW.id AND status = 'active';
END;

CREATE TRIGGER compute_instances_revoke_data_bindings AFTER UPDATE OF status, current_schema_id ON compute_instances
WHEN NEW.status = 'deleted' OR NEW.current_schema_id <> OLD.current_schema_id
BEGIN
  UPDATE instance_data_bindings SET status = 'revoked', binding_epoch = binding_epoch + 1,
    updated_at = datetime('now') WHERE instance_id = NEW.id AND status = 'active';
END;

CREATE TRIGGER compute_provision_drain_admission
BEFORE INSERT ON runner_leases
WHEN EXISTS (SELECT 1 FROM runner_provisions p WHERE p.runner_id=NEW.runner_id AND p.drain_requested_at IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'compute_connection_admission_closed'); END;

CREATE TRIGGER compute_schema_data_port_operations_immutable
BEFORE UPDATE ON compute_schema_data_port_operations
BEGIN SELECT RAISE(ABORT, 'schema_data_port_operation_immutable'); END;

CREATE TRIGGER compute_schema_data_port_scopes_immutable
BEFORE UPDATE ON compute_schema_data_port_scopes
BEGIN SELECT RAISE(ABORT, 'schema_data_port_scope_immutable'); END;

CREATE TRIGGER compute_schema_data_ports_immutable BEFORE UPDATE ON compute_schema_data_ports
BEGIN SELECT RAISE(ABORT, 'schema_data_port_immutable'); END;

CREATE TRIGGER compute_schema_state_policy_catalog
 BEFORE INSERT ON compute_operation_catalogs
 WHEN COALESCE(json_extract(NEW.catalog_json,'$.state_write_policy'),'') IS NOT
 COALESCE((SELECT browser_state_write_policy FROM compute_schemas WHERE id=NEW.schema_id),'')
 BEGIN SELECT RAISE(ABORT,'schema_state_policy_catalog_mismatch'); END;

CREATE TRIGGER compute_schema_state_policy_immutable
 BEFORE UPDATE OF browser_state_write_policy ON compute_schemas
 WHEN NEW.browser_state_write_policy IS NOT OLD.browser_state_write_policy
 BEGIN SELECT RAISE(ABORT,'schema_state_policy_immutable'); END;

CREATE TRIGGER data_binding_insert_epoch AFTER INSERT ON instance_data_bindings
BEGIN UPDATE data_resources SET access_epoch=access_epoch+1 WHERE id=NEW.resource_id; END;

CREATE TRIGGER data_binding_update_epoch AFTER UPDATE OF status,max_access ON instance_data_bindings
WHEN NEW.status<>OLD.status OR NEW.max_access<>OLD.max_access
BEGIN UPDATE data_resources SET access_epoch=access_epoch+1 WHERE id=NEW.resource_id; END;

CREATE TRIGGER data_document_heads_active BEFORE UPDATE ON data_document_heads
WHEN NOT EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id AND r.status = 'active')
BEGIN SELECT RAISE(ABORT, 'data_resource_deleted'); END;

CREATE TRIGGER data_document_heads_backend BEFORE INSERT ON data_document_heads
WHEN NOT EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id
  AND r.backend_kind = 'document' AND r.status = 'active')
BEGIN SELECT RAISE(ABORT, 'invalid_document_resource'); END;

CREATE TRIGGER data_document_heads_remote_authority BEFORE INSERT ON data_document_heads
WHEN EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id AND r.authority_kind = 'relay')
BEGIN SELECT RAISE(ABORT, 'remote_authority_has_no_local_document'); END;

CREATE TRIGGER data_document_heads_resource_immutable BEFORE UPDATE OF resource_id ON data_document_heads
WHEN NEW.resource_id <> OLD.resource_id
BEGIN SELECT RAISE(ABORT, 'document_resource_immutable'); END;

CREATE TRIGGER data_document_revisions_backend BEFORE INSERT ON data_document_revisions
WHEN NOT EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id
  AND r.backend_kind = 'document' AND r.status = 'active')
BEGIN SELECT RAISE(ABORT, 'invalid_document_resource'); END;

CREATE TRIGGER data_document_revisions_immutable BEFORE UPDATE ON data_document_revisions
BEGIN SELECT RAISE(ABORT, 'data_document_revision_immutable'); END;

CREATE TRIGGER data_document_revisions_remote_authority BEFORE INSERT ON data_document_revisions
WHEN EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id AND r.authority_kind = 'relay')
BEGIN SELECT RAISE(ABORT, 'remote_authority_has_no_local_document'); END;

CREATE TRIGGER data_grants_scope_immutable
BEFORE UPDATE OF lease_id, run_id, instance_id, owner_user_id, runner_id, provision_id, reuse_generation, permissions_json
ON data_grants
BEGIN SELECT RAISE(ABORT, 'a data grant scope is immutable'); END;

CREATE TRIGGER data_instance_invalidation AFTER UPDATE OF data_access_epoch,current_schema_id,status ON compute_instances
BEGIN
 INSERT INTO data_resource_invalidations(resource_id)
 SELECT resource_id FROM instance_data_bindings WHERE instance_id=NEW.id
 UNION SELECT resource_id FROM data_personal_slots WHERE instance_id=NEW.id
 ON CONFLICT(resource_id) DO UPDATE SET version=version+1,updated_at=datetime('now');
END;

CREATE TRIGGER data_mcp_permission_delete AFTER DELETE ON mcp_instance_permissions
BEGIN UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=OLD.instance_id; END;

CREATE TRIGGER data_mcp_permission_insert AFTER INSERT ON mcp_instance_permissions
BEGIN UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=NEW.instance_id; END;

CREATE TRIGGER data_mcp_permission_update AFTER UPDATE OF access_level,revoked_at ON mcp_instance_permissions
BEGIN UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=NEW.instance_id; END;

CREATE TRIGGER data_membership_delete AFTER DELETE ON compute_instance_members
BEGIN
  UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=OLD.instance_id;
  UPDATE data_resources SET access_epoch=access_epoch+1 WHERE
    (owner_kind='instance' AND owner_id=OLD.instance_id) OR id IN
    (SELECT resource_id FROM data_resource_grants WHERE subject_kind='instance' AND subject_id=OLD.instance_id);
  UPDATE instance_data_bindings SET status='revoked',binding_epoch=binding_epoch+1
    WHERE instance_id=OLD.instance_id AND user_id=OLD.user_id AND status='active';
END;

CREATE TRIGGER data_membership_insert AFTER INSERT ON compute_instance_members
BEGIN
  UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=NEW.instance_id;
  UPDATE data_resources SET access_epoch=access_epoch+1 WHERE
    (owner_kind='instance' AND owner_id=NEW.instance_id) OR id IN
    (SELECT resource_id FROM data_resource_grants WHERE subject_kind='instance' AND subject_id=NEW.instance_id);
END;

CREATE TRIGGER data_membership_update AFTER UPDATE OF role ON compute_instance_members
WHEN NEW.role<>OLD.role
BEGIN
  UPDATE compute_instances SET data_access_epoch=data_access_epoch+1 WHERE id=NEW.instance_id;
  UPDATE data_resources SET access_epoch=access_epoch+1 WHERE
    (owner_kind='instance' AND owner_id=NEW.instance_id) OR id IN
    (SELECT resource_id FROM data_resource_grants WHERE subject_kind='instance' AND subject_id=NEW.instance_id);
  UPDATE instance_data_bindings SET status='revoked',binding_epoch=binding_epoch+1
    WHERE instance_id=NEW.instance_id AND user_id=NEW.user_id AND status='active' AND NEW.role NOT IN ('owner','editor');
END;

CREATE TRIGGER data_personal_slots_remote_authority BEFORE INSERT ON data_personal_slots
WHEN EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id AND r.authority_kind = 'relay')
BEGIN SELECT RAISE(ABORT, 'remote_authority_has_no_personal_slot'); END;

CREATE TRIGGER data_protocol_operations_claim_guard
BEFORE INSERT ON data_protocol_operations
BEGIN
  SELECT RAISE(ABORT, 'protocol_operation_publisher_conflict')
  WHERE EXISTS (
    SELECT 1 FROM data_protocol_operations existing
    WHERE existing.protocol_ref = NEW.protocol_ref
      AND (
        existing.publisher_user_id IS NOT NEW.publisher_user_id
        OR existing.publisher_compute_id IS NOT NEW.publisher_compute_id
        OR (
          existing.operation = NEW.operation
          AND existing.implementation_digest <> NEW.implementation_digest
        )
      )
  );
END;

CREATE TRIGGER data_protocol_operations_immutable
BEFORE UPDATE ON data_protocol_operations
BEGIN SELECT RAISE(ABORT, 'data_protocol_operation_immutable'); END;

CREATE TRIGGER data_resource_deleted_personal_link AFTER UPDATE OF status ON data_resources
WHEN NEW.status='deleted' AND OLD.status<>'deleted'
BEGIN DELETE FROM data_personal_slots WHERE resource_id=NEW.id; END;

CREATE TRIGGER data_resource_epoch_monotonic BEFORE UPDATE OF access_epoch ON data_resources
WHEN NEW.access_epoch<OLD.access_epoch
BEGIN SELECT RAISE(ABORT,'resource_epoch_regression'); END;

CREATE TRIGGER data_resource_grants_delete_epoch BEFORE DELETE ON data_resource_grants
BEGIN
  UPDATE data_resources SET access_epoch=access_epoch+1,updated_at=datetime('now') WHERE id=OLD.resource_id;
END;

CREATE TRIGGER data_resource_grants_epoch AFTER UPDATE OF
  can_read,can_write,can_connect,can_manage,status,parent_grant_id ON data_resource_grants
WHEN NEW.can_read<>OLD.can_read OR NEW.can_write<>OLD.can_write OR NEW.can_connect<>OLD.can_connect
  OR NEW.can_manage<>OLD.can_manage OR NEW.status<>OLD.status OR NEW.parent_grant_id IS NOT OLD.parent_grant_id
BEGIN
  UPDATE data_resource_grants SET grant_epoch=MAX(NEW.grant_epoch,OLD.grant_epoch+1),updated_at=datetime('now') WHERE id=NEW.id;
  UPDATE data_resources SET access_epoch=access_epoch+1,updated_at=datetime('now') WHERE id=NEW.resource_id;
END;

CREATE TRIGGER data_resource_grants_identity BEFORE UPDATE OF id,resource_id,subject_kind,subject_id ON data_resource_grants
WHEN NEW.id<>OLD.id OR NEW.resource_id<>OLD.resource_id OR NEW.subject_kind<>OLD.subject_kind OR NEW.subject_id<>OLD.subject_id
BEGIN SELECT RAISE(ABORT,'resource_grant_identity_immutable'); END;

CREATE TRIGGER data_resource_grants_mirror_revoke
AFTER UPDATE OF status ON data_resource_organization_grants
WHEN NEW.status = 'revoked' AND OLD.status <> 'revoked'
BEGIN
  UPDATE data_resource_grants
    SET status = 'revoked', grant_epoch = grant_epoch + 1, updated_at = datetime('now')
    WHERE mirrors_organization_grant_id = NEW.id AND status = 'active';
END;

CREATE TRIGGER data_resource_invalidation AFTER UPDATE OF access_epoch,status ON data_resources
WHEN NEW.access_epoch<>OLD.access_epoch OR NEW.status<>OLD.status
BEGIN
 INSERT INTO data_resource_invalidations(resource_id) VALUES (NEW.id)
 ON CONFLICT(resource_id) DO UPDATE SET version=version+1,updated_at=datetime('now');
END;

CREATE TRIGGER data_resource_operation_grants_immutable
BEFORE UPDATE ON data_resource_operation_grants
BEGIN SELECT RAISE(ABORT, 'data_resource_operation_grant_immutable'); END;

CREATE TRIGGER data_resource_organization_grants_delete_epoch
AFTER DELETE ON data_resource_organization_grants
BEGIN
  UPDATE data_resources SET access_epoch = access_epoch + 1, updated_at = datetime('now')
    WHERE id = OLD.resource_id;
END;

CREATE TRIGGER data_resource_organization_grants_epoch
AFTER INSERT ON data_resource_organization_grants
BEGIN
  UPDATE data_resources SET access_epoch = access_epoch + 1, updated_at = datetime('now')
    WHERE id = NEW.resource_id;
END;

CREATE TRIGGER data_resource_organization_grants_update_epoch
AFTER UPDATE OF can_read, can_write, can_connect, can_manage, status
ON data_resource_organization_grants
WHEN NEW.can_read <> OLD.can_read OR NEW.can_write <> OLD.can_write
  OR NEW.can_connect <> OLD.can_connect OR NEW.can_manage <> OLD.can_manage
  OR NEW.status <> OLD.status
BEGIN
  UPDATE data_resource_organization_grants
    SET grant_epoch = MAX(NEW.grant_epoch, OLD.grant_epoch + 1), updated_at = datetime('now')
    WHERE id = NEW.id;
  UPDATE data_resources SET access_epoch = access_epoch + 1, updated_at = datetime('now')
    WHERE id = NEW.resource_id;
END;

CREATE TRIGGER data_resource_organization_owner_epoch
AFTER INSERT ON data_resource_organization_owners
BEGIN
  UPDATE data_resources SET access_epoch = access_epoch + 1, updated_at = datetime('now')
    WHERE id = NEW.resource_id;
END;

CREATE TRIGGER data_resource_receipt_identity BEFORE UPDATE ON data_resource_operations
BEGIN SELECT RAISE(ABORT,'resource_receipt_immutable'); END;

CREATE TRIGGER data_resource_receipt_key_retention BEFORE DELETE ON data_resource_operations
WHEN EXISTS (SELECT 1 FROM data_resources WHERE id=OLD.resource_id AND status='active')
BEGIN SELECT RAISE(ABORT,'active_resource_receipt_key_retained'); END;

CREATE TRIGGER data_resource_revoke_bindings AFTER UPDATE OF status ON data_resources
WHEN NEW.status = 'deleted' AND OLD.status <> 'deleted'
BEGIN
  UPDATE instance_data_bindings SET status = 'revoked', binding_epoch = binding_epoch + 1,
    updated_at = datetime('now') WHERE resource_id = NEW.id AND status = 'active';
END;

CREATE TRIGGER data_resource_status_epoch AFTER UPDATE OF status ON data_resources
WHEN NEW.status<>OLD.status AND NEW.access_epoch<=OLD.access_epoch
BEGIN UPDATE data_resources SET access_epoch=OLD.access_epoch+1 WHERE id=NEW.id; END;

CREATE TRIGGER data_resources_identity_immutable BEFORE UPDATE OF
  id, owner_kind, owner_id, billing_user_id, lifecycle, lifecycle_instance_id, backend_kind, protocol_ref
ON data_resources
WHEN NEW.id IS NOT OLD.id OR NEW.owner_kind IS NOT OLD.owner_kind OR NEW.owner_id IS NOT OLD.owner_id
  OR NEW.billing_user_id IS NOT OLD.billing_user_id OR NEW.lifecycle IS NOT OLD.lifecycle
  OR NEW.lifecycle_instance_id IS NOT OLD.lifecycle_instance_id OR NEW.backend_kind IS NOT OLD.backend_kind
  OR NEW.protocol_ref IS NOT OLD.protocol_ref
BEGIN SELECT RAISE(ABORT, 'data_resource_identity_immutable'); END;

CREATE TRIGGER data_resources_instance_owner BEFORE INSERT ON data_resources
WHEN NEW.owner_kind = 'instance' AND NOT EXISTS (
  SELECT 1 FROM compute_instances ci WHERE ci.id = NEW.owner_id AND ci.owner_user_id = NEW.billing_user_id
)
BEGIN SELECT RAISE(ABORT, 'invalid_data_resource_billing_owner'); END;

CREATE TRIGGER data_resources_no_resurrection BEFORE UPDATE OF status ON data_resources
WHEN OLD.status = 'deleted' AND NEW.status <> 'deleted'
BEGIN SELECT RAISE(ABORT, 'data_resource_deleted'); END;

CREATE TRIGGER data_resources_remote_authority_immutable
BEFORE UPDATE OF authority_kind, relay_origin_id, remote_resource_id ON data_resources
WHEN NEW.authority_kind IS NOT OLD.authority_kind
  OR NEW.relay_origin_id IS NOT OLD.relay_origin_id
  OR NEW.remote_resource_id IS NOT OLD.remote_resource_id
BEGIN SELECT RAISE(ABORT, 'data_resource_authority_immutable'); END;

CREATE TRIGGER data_resources_remote_authority_insert BEFORE INSERT ON data_resources
WHEN (NEW.authority_kind = 'relay' AND (NEW.relay_origin_id IS NULL
    OR NEW.remote_resource_id IS NULL OR NEW.owner_kind <> 'user'
    OR NEW.lifecycle <> 'independent'))
  OR (NEW.authority_kind <> 'relay'
    AND (NEW.relay_origin_id IS NOT NULL OR NEW.remote_resource_id IS NOT NULL))
BEGIN SELECT RAISE(ABORT, 'invalid_remote_data_resource'); END;

CREATE TRIGGER data_source_ports_immutable BEFORE UPDATE ON data_source_ports
BEGIN SELECT RAISE(ABORT,'data_port_authoring_immutable'); END;

CREATE TRIGGER formation_result_current_attempt BEFORE INSERT ON formation_results
WHEN NOT EXISTS (
 SELECT 1 FROM formation_jobs j JOIN formation_attempts a ON a.job_id = j.id
 WHERE j.id = NEW.job_id AND a.id = NEW.attempt_id
 AND j.status = 'running' AND a.status = 'running'
 AND a.attempt_fence = NEW.attempt_fence AND j.current_attempt_fence = NEW.attempt_fence
)
BEGIN SELECT RAISE(ABORT, 'formation_attempt_not_running'); END;

CREATE TRIGGER formation_unknown_attempt_frozen BEFORE UPDATE OF status ON formation_attempts
WHEN EXISTS(SELECT 1 FROM formation_job_unknowns WHERE job_id=NEW.job_id)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER formation_unknown_immutable BEFORE UPDATE ON formation_job_unknowns
BEGIN SELECT RAISE(ABORT,'formation_effect_unknown'); END;

CREATE TRIGGER formation_unknown_job_frozen BEFORE UPDATE OF status,current_attempt_fence ON formation_jobs
WHEN EXISTS(SELECT 1 FROM formation_job_unknowns WHERE job_id=NEW.id)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER formation_unknown_no_claim BEFORE INSERT ON formation_attempts
WHEN EXISTS(SELECT 1 FROM formation_job_unknowns WHERE job_id=NEW.job_id)
BEGIN SELECT RAISE(ABORT,'formation_effect_unknown'); END;

CREATE TRIGGER formation_unknown_no_result BEFORE INSERT ON formation_results
WHEN EXISTS(SELECT 1 FROM formation_job_unknowns WHERE job_id=NEW.job_id)
BEGIN SELECT RAISE(ABORT,'formation_effect_unknown'); END;

CREATE TRIGGER hosted_exploration_account_cleanup
AFTER INSERT ON account_deletions
BEGIN
  DELETE FROM hosted_provider_dispatches WHERE owner_user_id=NEW.user_id;
  DELETE FROM hosted_provider_journals WHERE owner_user_id=NEW.user_id;
  DELETE FROM hosted_exploration_consents WHERE owner_user_id=NEW.user_id;
  DELETE FROM hosted_exploration_drivers WHERE owner_user_id=NEW.user_id;
END;

CREATE TRIGGER hosted_exploration_consent_immutable
BEFORE UPDATE ON hosted_exploration_consents
WHEN NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.search_id IS NOT OLD.search_id
 OR NEW.satisfy_id IS NOT OLD.satisfy_id OR NEW.frozen_json IS NOT OLD.frozen_json
 OR NEW.created_at IS NOT OLD.created_at OR OLD.status != 'active' OR NEW.status != 'revoked'
BEGIN
  SELECT RAISE(ABORT,'hosted_exploration_consent_immutable');
END;

CREATE TRIGGER hosted_preparation_account_cleanup AFTER INSERT ON account_deletions
BEGIN DELETE FROM hosted_exploration_preparations WHERE owner_user_id=NEW.user_id; END;

CREATE TRIGGER hosted_preparation_identity_immutable BEFORE UPDATE OF id,owner_user_id,idempotency_key,search_id,intent_json,origin_json,created_at,expires_at ON hosted_exploration_preparations
BEGIN SELECT RAISE(ABORT,'hosted_preparation_identity_immutable'); END;

CREATE TRIGGER hosted_preparation_terminal_immutable BEFORE UPDATE ON hosted_exploration_preparations
WHEN OLD.status IN ('failed','cancelled') OR (OLD.status='prepared' AND NEW.status!='cancelled')
BEGIN SELECT RAISE(ABORT,'hosted_preparation_terminal_immutable'); END;

CREATE TRIGGER hosted_promotion_account_cleanup AFTER INSERT ON account_deletions
BEGIN
  UPDATE private_process_admissions SET revoked_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE revoked_at IS NULL
    AND job_id IN (SELECT formation_job_id FROM hosted_exploration_promotions WHERE owner_user_id=NEW.user_id);
  DELETE FROM hosted_exploration_promotions WHERE owner_user_id=NEW.user_id;
END;

CREATE TRIGGER hosted_promotion_consent_revoked AFTER UPDATE OF status ON hosted_exploration_consents
WHEN NEW.status='revoked'
BEGIN
  UPDATE private_process_admissions SET revoked_at=NEW.revoked_at WHERE revoked_at IS NULL
    AND job_id IN (SELECT formation_job_id FROM hosted_exploration_promotions WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id);
END;

CREATE TRIGGER hosted_promotion_formation_admission BEFORE INSERT ON formation_jobs
WHEN (EXISTS (SELECT 1 FROM hosted_exploration_promotions p WHERE p.formation_job_id=NEW.id)
  OR (json_valid(NEW.job_json) AND json_extract(NEW.job_json,'$.policy.private_isolated')=1
    AND EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=NEW.requested_by_user_id)))
 AND NOT EXISTS (SELECT 1 FROM hosted_exploration_promotions p
   JOIN hosted_exploration_consents g ON g.owner_user_id=p.owner_user_id AND g.search_id=p.search_id
   JOIN private_process_admissions a ON a.job_id=p.formation_job_id AND a.owner_user_id=p.owner_user_id
     AND a.compute_id=NEW.compute_id AND a.source_archive_job_id=p.source_archive_job_id
     AND a.archive_digest=p.archive_digest AND a.revoked_at IS NULL
   WHERE p.formation_job_id=NEW.id AND p.owner_user_id=NEW.requested_by_user_id AND g.status='active'
     AND json_valid(NEW.job_json) AND json_extract(NEW.job_json,'$.authoring.manifest_toml')=p.manifest_toml
     AND json_extract(NEW.job_json,'$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id)
     AND json_extract(NEW.job_json,'$.source.expected_archive_digest')=p.archive_digest
     AND json_extract(NEW.job_json,'$.policy.private_isolated')=1 AND json_extract(NEW.job_json,'$.policy.network')='denied'
     AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=p.owner_user_id))
BEGIN SELECT RAISE(ABORT,'hosted_promotion_formation_refused'); END;

CREATE TRIGGER hosted_promotion_immutable BEFORE UPDATE ON hosted_exploration_promotions
BEGIN SELECT RAISE(ABORT,'hosted_promotion_immutable'); END;

CREATE TRIGGER hosted_promotion_instance_admission BEFORE INSERT ON compute_instances
WHEN EXISTS (SELECT 1 FROM formation_results f JOIN formation_jobs j ON j.id=f.job_id
  WHERE f.compute_schema_id=NEW.current_schema_id
    AND (EXISTS (SELECT 1 FROM hosted_exploration_promotions p WHERE p.formation_job_id=j.id)
      OR (json_valid(j.job_json) AND json_extract(j.job_json,'$.policy.private_isolated')=1
        AND EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=NEW.owner_user_id))))
 AND NOT EXISTS (SELECT 1 FROM formation_results f JOIN formation_jobs j ON j.id=f.job_id
   JOIN hosted_exploration_promotions p ON p.formation_job_id=j.id AND p.owner_user_id=NEW.owner_user_id
   JOIN hosted_exploration_consents g ON g.owner_user_id=p.owner_user_id AND g.search_id=p.search_id AND g.status='active'
   JOIN private_process_admissions a ON a.job_id=j.id AND a.owner_user_id=p.owner_user_id AND a.compute_id=NEW.compute_id AND a.revoked_at IS NULL
   WHERE f.compute_schema_id=NEW.current_schema_id AND j.compute_id=NEW.compute_id AND j.requested_by_user_id=NEW.owner_user_id
     AND j.status='succeeded' AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=p.owner_user_id))
BEGIN SELECT RAISE(ABORT,'hosted_promotion_instance_refused'); END;

CREATE TRIGGER hosted_promotion_private_admission BEFORE INSERT ON private_process_admissions
WHEN (EXISTS (SELECT 1 FROM hosted_exploration_promotions p WHERE p.formation_job_id=NEW.job_id)
  OR EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=NEW.owner_user_id))
 AND NOT EXISTS (SELECT 1 FROM hosted_exploration_promotions p
   JOIN hosted_exploration_consents g ON g.owner_user_id=p.owner_user_id AND g.search_id=p.search_id
   WHERE p.formation_job_id=NEW.job_id AND p.owner_user_id=NEW.owner_user_id
     AND p.source_archive_job_id=NEW.source_archive_job_id AND p.archive_digest=NEW.archive_digest
     AND g.status='active' AND NEW.revoked_at IS NULL
     AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=p.owner_user_id))
BEGIN SELECT RAISE(ABORT,'hosted_promotion_admission_refused'); END;

CREATE TRIGGER hosted_promotion_result_admission BEFORE INSERT ON formation_results
WHEN (EXISTS (SELECT 1 FROM hosted_exploration_promotions p WHERE p.formation_job_id=NEW.job_id)
  OR EXISTS (SELECT 1 FROM formation_jobs j JOIN account_deletions d ON d.user_id=j.requested_by_user_id
    WHERE j.id=NEW.job_id AND json_valid(j.job_json) AND json_extract(j.job_json,'$.policy.private_isolated')=1))
 AND NOT EXISTS (SELECT 1 FROM hosted_exploration_promotions p
   JOIN hosted_exploration_consents g ON g.owner_user_id=p.owner_user_id AND g.search_id=p.search_id
   JOIN private_process_admissions a ON a.job_id=p.formation_job_id AND a.owner_user_id=p.owner_user_id AND a.revoked_at IS NULL
   WHERE p.formation_job_id=NEW.job_id AND g.status='active' AND NEW.source_closure_ref=p.source_closure_ref
     AND json_valid(NEW.result_json) AND json_extract(NEW.result_json,'$.contract_ref')=p.contract_ref
     AND json_extract(NEW.result_json,'$.derivation_ref')=p.derivation_ref
     AND json_extract(NEW.result_json,'$.frozen_verification_input.contract_ref')=p.contract_ref
     AND json_extract(NEW.result_json,'$.frozen_verification_input.derivation_ref')=p.derivation_ref
     AND json_extract(NEW.result_json,'$.verification_receipt.contract_ref')=p.contract_ref
     AND json_extract(NEW.result_json,'$.verification_receipt.derivation_ref')=p.derivation_ref
     AND json_extract(NEW.result_json,'$.verification_receipt.execution.attempt_id')=NEW.attempt_id
     AND json_extract(NEW.result_json,'$.verification_receipt.execution.request_id')=NEW.job_id
     AND json_extract(NEW.result_json,'$.verification_receipt.fully_satisfied')=1
     AND json_extract(NEW.result_json,'$.outcomes.runtime_verification.state')='succeeded'
     AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=p.owner_user_id))
BEGIN SELECT RAISE(ABORT,'hosted_promotion_result_refused'); END;

CREATE TRIGGER hosted_promotion_selection_guard BEFORE INSERT ON hosted_exploration_promotions
WHEN NOT EXISTS (
  SELECT 1 FROM hosted_exploration_consents g
  JOIN runtime_network_searches s ON s.owner_user_id=g.owner_user_id AND s.search_id=g.search_id AND s.frozen_json=g.frozen_json
  JOIN satisfy_requests r ON r.id=g.satisfy_id AND r.requested_by_user_id=g.owner_user_id AND r.search_id=g.search_id
  JOIN formation_exploration_submissions e ON e.owner_user_id=g.owner_user_id AND e.search_id=g.search_id
    AND e.satisfy_id=r.id AND e.attempt_id=NEW.attempt_id
  JOIN satisfy_attempts a ON a.id=e.attempt_id AND a.satisfy_id=r.id AND a.status='pass'
  WHERE g.owner_user_id=NEW.owner_user_id AND g.search_id=NEW.search_id AND g.satisfy_id=NEW.satisfy_id
    AND g.status='active' AND r.status='satisfied'
    AND e.derivation_ref=NEW.derivation_ref AND json_extract(e.submission_json,'$.derivation_ref')=NEW.derivation_ref
    AND json_extract(e.submission_json,'$.contract_ref')=NEW.contract_ref
    AND json_extract(e.submission_json,'$.attempt_id')=NEW.attempt_id
    AND json_extract(r.request_json,'$.source_archive_origin.result.job_id')=NEW.source_archive_job_id
    AND json_extract(r.request_json,'$.source.archive_digest')=NEW.archive_digest
    AND json_extract(r.request_json,'$.source.closure_ref')=NEW.source_closure_ref
    AND json_extract(s.frozen_json,'$.initial_source.archive_digest')=NEW.archive_digest
    AND json_extract(s.frozen_json,'$.initial_source.closure_ref')=NEW.source_closure_ref
    AND NOT EXISTS (SELECT 1 FROM account_deletions d WHERE d.user_id=NEW.owner_user_id)
)
BEGIN SELECT RAISE(ABORT,'hosted_promotion_selection_refused'); END;

CREATE TRIGGER hosted_provider_dispatch_immutable
BEFORE UPDATE ON hosted_provider_dispatches BEGIN
  SELECT RAISE(ABORT,'hosted_provider_dispatch_immutable');
END;

CREATE TRIGGER hosted_provider_journal_append_only
BEFORE UPDATE ON hosted_provider_journals
WHEN NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.search_id IS NOT OLD.search_id
  OR NEW.plans_json IS NOT OLD.plans_json OR NEW.provider_config_json IS NOT OLD.provider_config_json
  OR NEW.prompt_digest IS NOT OLD.prompt_digest OR NEW.created_at IS NOT OLD.created_at
  OR NEW.revision != OLD.revision + 1
  OR json_array_length(NEW.events_json) != json_array_length(OLD.events_json) + 1
  OR EXISTS (SELECT 1 FROM json_each(OLD.events_json) e
    WHERE json_extract(NEW.events_json, '$[' || e.key || ']') IS NOT e.value)
  OR (SELECT count(*) FROM json_each(NEW.events_json) e
    WHERE json_extract(e.value,'$.id') = json_extract(NEW.events_json,'$[#-1].id')) != 1
BEGIN
  SELECT RAISE(ABORT, 'hosted_provider_journal_append_only');
END;

CREATE TRIGGER hosted_provider_journal_initial_state
BEFORE INSERT ON hosted_provider_journals
WHEN NEW.revision != 0 OR NEW.events_json != '[]'
BEGIN
  SELECT RAISE(ABORT, 'hosted_provider_journal_initial_state');
END;

CREATE TRIGGER instance_access_grants_instance_delete
AFTER UPDATE OF status ON compute_instances
WHEN OLD.status='active' AND NEW.status!='active'
BEGIN
 UPDATE instance_access_grants SET revoked_at=unixepoch()
 WHERE instance_id=NEW.id AND revoked_at IS NULL;
END;

CREATE TRIGGER instance_access_grants_schema_change
AFTER UPDATE OF current_schema_id ON compute_instances
WHEN OLD.current_schema_id!=NEW.current_schema_id
BEGIN
 UPDATE instance_access_grants SET revoked_at=unixepoch()
 WHERE instance_id=NEW.id AND capability IN ('operations.observe','operations.invoke') AND revoked_at IS NULL;
END;

CREATE TRIGGER instance_activity_binding_authority
BEFORE INSERT ON instance_activity_bindings
WHEN NOT EXISTS (
    SELECT 1 FROM compute_instances instance
    JOIN activities activity ON activity.id = NEW.activity_id
    JOIN activity_runs run ON run.id = NEW.application_run_id
    WHERE instance.id = NEW.instance_id AND instance.status = 'active'
      AND instance.current_schema_id = NEW.schema_id
      AND activity.host_user_id = instance.owner_user_id
      AND activity.owner_kind = 'user'
      AND activity.owner_principal_id = instance.owner_user_id
      AND activity.status IN ('waiting', 'live')
      AND run.activity_id = activity.id AND run.role = 'application'
)
BEGIN
  SELECT RAISE(ABORT, 'instance_activity_authority_changed');
END;

CREATE TRIGGER instance_data_bindings_epoch AFTER UPDATE OF max_access,status ON instance_data_bindings
WHEN NEW.max_access<>OLD.max_access OR NEW.status<>OLD.status
BEGIN
  UPDATE instance_data_bindings SET binding_epoch=MAX(NEW.binding_epoch,OLD.binding_epoch+1),updated_at=datetime('now') WHERE id=NEW.id;
END;

CREATE TRIGGER instance_data_bindings_identity BEFORE UPDATE OF
  id,instance_id,port_name,resource_id,approved_schema_id,scope,user_id,parent_grant_id ON instance_data_bindings
WHEN NEW.id<>OLD.id OR NEW.instance_id<>OLD.instance_id OR NEW.port_name<>OLD.port_name
  OR NEW.resource_id<>OLD.resource_id OR NEW.approved_schema_id<>OLD.approved_schema_id
  OR NEW.scope<>OLD.scope OR NEW.user_id IS NOT OLD.user_id OR NEW.parent_grant_id<>OLD.parent_grant_id
BEGIN SELECT RAISE(ABORT,'resource_binding_identity_immutable'); END;

CREATE TRIGGER instance_data_bindings_validate_insert BEFORE INSERT ON instance_data_bindings
WHEN NEW.status = 'active' AND NOT EXISTS (
  SELECT 1 FROM compute_instances ci
  JOIN compute_schema_data_ports p ON p.schema_id = NEW.approved_schema_id AND p.port_name = NEW.port_name
  JOIN data_resources r ON r.id = NEW.resource_id
  JOIN data_resource_grants g ON g.id = NEW.parent_grant_id AND g.resource_id = r.id
  WHERE ci.id = NEW.instance_id AND ci.status = 'active' AND ci.current_schema_id = NEW.approved_schema_id
    AND p.scope = NEW.scope AND p.protocol_ref = r.protocol_ref
    AND r.status = 'active' AND g.status = 'active' AND g.can_read = 1 AND g.can_connect = 1
    AND (NEW.max_access = 'read' OR (p.max_access = 'read_write' AND g.can_write = 1))
    AND ((NEW.scope = 'user' AND g.subject_kind = 'user' AND g.subject_id = NEW.user_id)
      OR (NEW.scope = 'instance' AND g.subject_kind = 'instance' AND g.subject_id = NEW.instance_id))
)
BEGIN SELECT RAISE(ABORT, 'invalid_data_binding'); END;

CREATE TRIGGER instance_data_bindings_validate_update BEFORE UPDATE ON instance_data_bindings
WHEN NEW.status = 'active' AND NOT EXISTS (
  SELECT 1 FROM compute_instances ci
  JOIN compute_schema_data_ports p ON p.schema_id = NEW.approved_schema_id AND p.port_name = NEW.port_name
  JOIN data_resources r ON r.id = NEW.resource_id
  JOIN data_resource_grants g ON g.id = NEW.parent_grant_id AND g.resource_id = r.id
  WHERE ci.id = NEW.instance_id AND ci.status = 'active' AND ci.current_schema_id = NEW.approved_schema_id
    AND p.scope = NEW.scope AND p.protocol_ref = r.protocol_ref
    AND r.status = 'active' AND g.status = 'active' AND g.can_read = 1 AND g.can_connect = 1
    AND (NEW.max_access = 'read' OR (p.max_access = 'read_write' AND g.can_write = 1))
    AND ((NEW.scope = 'user' AND g.subject_kind = 'user' AND g.subject_id = NEW.user_id)
      OR (NEW.scope = 'instance' AND g.subject_kind = 'instance' AND g.subject_id = NEW.instance_id))
)
BEGIN SELECT RAISE(ABORT, 'invalid_data_binding'); END;

CREATE TRIGGER instance_data_connection_revoke
AFTER UPDATE OF revoked_at ON mcp_oauth_connections
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
 UPDATE instance_data_grants SET revoked_at=unixepoch()
 WHERE connection_id=NEW.id AND revoked_at IS NULL;
END;

CREATE TRIGGER instance_operation_commit_guard BEFORE UPDATE OF revision ON instance_states
WHEN NEW.revision>OLD.revision AND EXISTS (SELECT 1 FROM instance_operation_invocations WHERE id=NEW.operation_id)
AND NOT EXISTS (SELECT 1 FROM instance_operation_invocations v JOIN instance_operation_commit_authority a ON a.id=v.id
 LEFT JOIN instance_operation_grants g ON g.id=v.grant_id
 WHERE v.id=NEW.operation_id AND v.instance_id=NEW.instance_id AND v.status='prepared'
 AND v.observed_revision=OLD.revision AND v.observed_generation=OLD.generation AND (v.grant_id IS NULL OR g.mode='interact'))
BEGIN SELECT RAISE(ABORT,'operation_commit_fenced'); END;

CREATE TRIGGER instance_operation_commit_receipt AFTER UPDATE OF revision ON instance_states
WHEN NEW.revision>OLD.revision AND EXISTS (SELECT 1 FROM instance_operation_invocations WHERE id=NEW.operation_id AND status='prepared')
BEGIN UPDATE instance_operation_invocations SET status='succeeded',finished_at=unixepoch(),receipt_json=json_object(
 'protocol','ato.instance-operation-persistence@1','instance_id',NEW.instance_id,'operation_id',NEW.operation_id,
 'revision',NEW.revision,'generation',NEW.generation,'state_digest',NEW.state_digest)
 WHERE id=NEW.operation_id AND status='prepared'; END;

CREATE TRIGGER instance_operation_grant_revoke AFTER UPDATE OF revoked_at ON instance_operation_grants
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN UPDATE instance_operation_invocations SET status='revoked',error='operation_revoked',finished_at=unixepoch()
 WHERE grant_id=NEW.id AND status IN ('reserved','running','prepared'); END;

CREATE TRIGGER instance_operation_only_state_insert
BEFORE INSERT ON instance_states
WHEN EXISTS (SELECT 1 FROM instance_operation_only_state p WHERE p.instance_id=NEW.instance_id)
AND (NEW.state_body_key IS NOT NULL OR COALESCE((
 json_valid(NEW.state_json) AND json_extract(NEW.state_json,'$.version')=1
 AND json_type(NEW.state_json,'$.local_storage')='array'
 AND json_array_length(NEW.state_json,'$.local_storage')=0
),0)=0)
BEGIN SELECT RAISE(ABORT,'instance_state_operations_required'); END;

CREATE TRIGGER instance_operation_only_state_update
BEFORE UPDATE OF state_json,state_body_key,state_digest,byte_size,protocol,instance_id,operation_commit_id ON instance_states
WHEN EXISTS (SELECT 1 FROM instance_operation_only_state p WHERE p.instance_id=OLD.instance_id OR p.instance_id=NEW.instance_id)
AND NOT EXISTS (
 SELECT 1 FROM instance_operation_invocations v
 JOIN instance_operation_commit_authority a ON a.id=v.id
 WHERE v.id=NEW.operation_id AND v.instance_id=NEW.instance_id
 AND NEW.operation_commit_id=v.id AND NEW.operation_commit_id IS NOT OLD.operation_commit_id
 AND v.status='prepared' AND v.observed_revision=OLD.revision
 AND v.observed_generation=OLD.generation
 AND NEW.revision=OLD.revision+1 AND NEW.generation=OLD.generation
 AND NEW.instance_id=OLD.instance_id AND NEW.protocol=OLD.protocol
)
BEGIN SELECT RAISE(ABORT,'instance_state_operations_required'); END;

CREATE TRIGGER instance_operation_revoke AFTER UPDATE OF revoked_at ON mcp_oauth_connections
WHEN OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL
BEGIN
 UPDATE instance_operation_grants SET revoked_at=unixepoch() WHERE connection_id=NEW.id AND revoked_at IS NULL;
 UPDATE instance_operation_invocations SET status='revoked',error='operation_revoked',finished_at=unixepoch()
 WHERE grant_id IN (SELECT id FROM instance_operation_grants WHERE connection_id=NEW.id) AND status IN ('reserved','running','prepared');
END;

CREATE TRIGGER instance_operation_schema_change AFTER UPDATE OF current_schema_id ON compute_instances
WHEN NEW.current_schema_id!=OLD.current_schema_id
BEGIN
 UPDATE instance_operation_grants SET revoked_at=unixepoch() WHERE instance_id=NEW.id AND revoked_at IS NULL;
 UPDATE instance_operation_invocations SET status='conflict',error='operation_schema_changed',finished_at=unixepoch()
 WHERE instance_id=NEW.id AND status IN ('reserved','running','prepared');
END;

CREATE TRIGGER instance_operation_success_guard BEFORE UPDATE OF status ON instance_operation_invocations
WHEN NEW.status='succeeded' AND OLD.status!='succeeded' AND NOT EXISTS (
 SELECT 1 FROM instance_operation_commit_authority a JOIN instance_states s ON s.instance_id=NEW.instance_id
 WHERE a.id=NEW.id AND ((NEW.receipt_json IS NULL AND s.revision=NEW.observed_revision AND s.generation=NEW.observed_generation)
 OR (NEW.receipt_json IS NOT NULL AND s.operation_id=NEW.id AND s.revision=NEW.observed_revision+1 AND s.generation=NEW.observed_generation)))
BEGIN SELECT RAISE(ABORT,'operation_commit_fenced'); END;

CREATE TRIGGER instance_state_schema_fence AFTER UPDATE OF current_schema_id ON compute_instances
WHEN NEW.current_schema_id != OLD.current_schema_id
BEGIN
  UPDATE instance_states SET generation = generation + 1, revision = revision + 1,
    operation_id = NULL, operation_digest = NULL, source_client_id = NULL
    WHERE instance_id = NEW.id;
END;

CREATE TRIGGER instance_state_slots_register_resource AFTER INSERT ON instance_state_slots
WHEN NEW.resource_id IS NULL
BEGIN
  INSERT INTO data_resources
    (id, owner_kind, owner_id, billing_user_id, lifecycle, lifecycle_instance_id,
     protocol_ref, backend_kind, status, created_at, updated_at)
    SELECT 'dres_' || lower(hex(randomblob(16))), 'instance', ci.id, ci.owner_user_id,
      'instance_bound', ci.id, COALESCE(NEW.lane_protocol, NEW.protocol), 'state_slot',
      CASE WHEN ci.status = 'deleted' THEN 'deleted' ELSE 'active' END , NEW.created_at, NEW.updated_at
    FROM compute_instances ci WHERE ci.id = NEW.compute_instance_id;
  UPDATE instance_state_slots SET resource_id = (SELECT id FROM data_resources WHERE rowid = last_insert_rowid())
    WHERE id = NEW.id;
END;

CREATE TRIGGER instance_state_slots_resource_insert BEFORE INSERT ON instance_state_slots
WHEN NEW.resource_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'legacy_resource_is_server_assigned'); END;

CREATE TRIGGER instance_state_slots_resource_mapping BEFORE UPDATE OF resource_id ON instance_state_slots
WHEN NEW.resource_id IS NULL OR (OLD.resource_id IS NOT NULL AND OLD.resource_id <> NEW.resource_id)
  OR NOT EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id
    AND r.backend_kind = 'state_slot' AND r.owner_kind = 'instance'
    AND r.owner_id = NEW.compute_instance_id AND r.protocol_ref = COALESCE(NEW.lane_protocol, NEW.protocol))
BEGIN SELECT RAISE(ABORT, 'invalid_slot_resource_mapping'); END;

CREATE TRIGGER instance_state_slots_retire_resource AFTER DELETE ON instance_state_slots
BEGIN
  UPDATE data_resources SET status = 'deleted', access_epoch = access_epoch + 1,
    updated_at = datetime('now') WHERE id = OLD.resource_id AND status = 'active';
END;

CREATE TRIGGER instance_state_sync_commit AFTER UPDATE OF revision ON instance_states
WHEN NEW.revision > OLD.revision
BEGIN
  INSERT INTO instance_state_operations
    (instance_id, operation_id, operation_digest, generation, revision, state_digest, byte_size)
    SELECT NEW.instance_id, NEW.operation_id, NEW.operation_digest, NEW.generation,
      NEW.revision, NEW.state_digest, NEW.byte_size WHERE NEW.operation_id IS NOT NULL;
  
  DELETE FROM instance_state_outbox WHERE instance_id = NEW.instance_id;
  INSERT INTO instance_state_outbox VALUES
    (NEW.instance_id, NEW.revision, NEW.generation, NEW.source_client_id);
END;

CREATE TRIGGER instance_states_register_resource AFTER INSERT ON instance_states
WHEN NEW.resource_id IS NULL
BEGIN
  INSERT INTO data_resources
    (id, owner_kind, owner_id, billing_user_id, lifecycle, lifecycle_instance_id,
     protocol_ref, backend_kind, status, created_at, updated_at)
    SELECT 'dres_' || lower(hex(randomblob(16))), 'instance', ci.id, ci.owner_user_id,
      'instance_bound', ci.id, NEW.protocol, 'legacy_browser',
      CASE WHEN ci.status = 'deleted' THEN 'deleted' ELSE 'active' END , ci.created_at, NEW.updated_at
    FROM compute_instances ci WHERE ci.id = NEW.instance_id;
  UPDATE instance_states SET resource_id = (SELECT id FROM data_resources WHERE rowid = last_insert_rowid())
    WHERE instance_id = NEW.instance_id;
END;

CREATE TRIGGER instance_states_resource_insert BEFORE INSERT ON instance_states
WHEN NEW.resource_id IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'legacy_resource_is_server_assigned'); END;

CREATE TRIGGER instance_states_resource_mapping BEFORE UPDATE OF resource_id ON instance_states
WHEN NEW.resource_id IS NULL OR (OLD.resource_id IS NOT NULL AND OLD.resource_id <> NEW.resource_id)
  OR NOT EXISTS (SELECT 1 FROM data_resources r WHERE r.id = NEW.resource_id
    AND r.backend_kind = 'legacy_browser' AND r.owner_kind = 'instance'
    AND r.owner_id = NEW.instance_id AND r.protocol_ref = NEW.protocol)
BEGIN SELECT RAISE(ABORT, 'invalid_browser_resource_mapping'); END;

CREATE TRIGGER instance_states_retire_resource AFTER DELETE ON instance_states
BEGIN
  UPDATE data_resources SET status = 'deleted', access_epoch = access_epoch + 1,
    updated_at = datetime('now') WHERE id = OLD.resource_id AND status = 'active';
END;

CREATE TRIGGER managed_cpu_canary_grant_insert
BEFORE INSERT ON managed_cpu_canary_grants
BEGIN
 SELECT RAISE(ABORT, 'canary_grant_not_test_account') WHERE NOT EXISTS (
   SELECT 1 FROM managed_cpu_canary_test_accounts a WHERE a.user_id=NEW.user_id);
 SELECT RAISE(ABORT, 'canary_grant_not_managed_cpu_runner') WHERE NOT EXISTS (
   SELECT 1 FROM runner_devices d WHERE d.id=NEW.runner_id AND d.management_kind='ato_managed'
     AND d.management_pool_id IN ('hetzner-cpu','hetzner-cpu-overflow'));
 SELECT RAISE(ABORT, 'canary_grant_revoked_on_create') WHERE NEW.revoked_at IS NOT NULL;
 SELECT RAISE(ABORT, 'canary_grant_lifetime') WHERE NOT (
   NEW.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ','now')
   AND NEW.expires_at <= strftime('%Y-%m-%dT%H:%M:%fZ','now','+1 hour'));
 SELECT RAISE(ABORT, 'canary_grant_already_active') WHERE EXISTS (
   SELECT 1 FROM managed_cpu_canary_grants g WHERE g.revoked_at IS NULL
     AND g.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ','now')
     AND (g.runner_id=NEW.runner_id OR g.user_id=NEW.user_id));
END;

CREATE TRIGGER managed_cpu_canary_grant_update
BEFORE UPDATE ON managed_cpu_canary_grants
BEGIN
 SELECT RAISE(ABORT, 'canary_grant_immutable') WHERE NEW.id IS NOT OLD.id
   OR NEW.runner_id IS NOT OLD.runner_id OR NEW.user_id IS NOT OLD.user_id
   OR NEW.reason IS NOT OLD.reason OR NEW.created_by IS NOT OLD.created_by
   OR NEW.expires_at IS NOT OLD.expires_at OR NEW.created_at IS NOT OLD.created_at
   OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL;
END;

CREATE TRIGGER managed_cpu_lease_capacity_insert
BEFORE INSERT ON runner_leases
WHEN NEW.status IN ('pending','claimed','preparing','needs_consent','running','ready')
 AND EXISTS (SELECT 1 FROM runner_devices d WHERE d.id=NEW.runner_id
   AND d.management_kind='ato_managed'
   AND d.management_pool_id IN ('hetzner-cpu','hetzner-cpu-overflow'))
BEGIN
 SELECT RAISE(ABORT, 'managed_cpu_runner_draining') WHERE EXISTS (SELECT 1 FROM runner_devices d WHERE d.id=NEW.runner_id
   AND (d.status!='active' OR (d.drained_at IS NOT NULL AND NOT EXISTS (
     SELECT 1 FROM managed_cpu_canary_grants g JOIN runs r ON r.id=NEW.run_id
     WHERE g.runner_id=NEW.runner_id AND g.user_id=r.user_id AND g.revoked_at IS NULL
       AND g.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ','now')))));
 SELECT RAISE(ABORT, 'managed_cpu_capacity_exhausted') WHERE (SELECT count(*) FROM runner_leases l
   WHERE l.runner_id=NEW.runner_id
     AND (l.status IN ('pending','claimed','preparing','needs_consent','running','ready') OR (l.claimed_at IS NOT NULL AND l.stopped_at IS NULL AND l.status NOT IN ('stopped','completed'))))
   >= (SELECT max(1, coalesce(d.max_slots,1)) FROM runner_devices d WHERE d.id=NEW.runner_id);
END;

CREATE TRIGGER managed_cpu_lease_capacity_reassign
BEFORE UPDATE OF runner_id, status ON runner_leases
WHEN NEW.status IN ('pending','claimed','preparing','needs_consent','running','ready')
 AND (OLD.runner_id != NEW.runner_id OR OLD.status NOT IN ('pending','claimed','preparing','needs_consent','running','ready'))
 AND EXISTS (SELECT 1 FROM runner_devices d WHERE d.id=NEW.runner_id
   AND d.management_kind='ato_managed'
   AND d.management_pool_id IN ('hetzner-cpu','hetzner-cpu-overflow'))
BEGIN
 SELECT RAISE(ABORT, 'managed_cpu_runner_draining') WHERE EXISTS (SELECT 1 FROM runner_devices d WHERE d.id=NEW.runner_id
   AND (d.status!='active' OR (d.drained_at IS NOT NULL AND NOT EXISTS (
     SELECT 1 FROM managed_cpu_canary_grants g JOIN runs r ON r.id=NEW.run_id
     WHERE g.runner_id=NEW.runner_id AND g.user_id=r.user_id AND g.revoked_at IS NULL
       AND g.expires_at > strftime('%Y-%m-%dT%H:%M:%fZ','now')))));
 SELECT RAISE(ABORT, 'managed_cpu_capacity_exhausted') WHERE (SELECT count(*) FROM runner_leases l
   WHERE l.runner_id=NEW.runner_id AND l.id != OLD.id
     AND (l.status IN ('pending','claimed','preparing','needs_consent','running','ready') OR (l.claimed_at IS NOT NULL AND l.stopped_at IS NULL AND l.status NOT IN ('stopped','completed'))))
   >= (SELECT max(1, coalesce(d.max_slots,1)) FROM runner_devices d WHERE d.id=NEW.runner_id);
END;

CREATE TRIGGER mcp_instance_access_grants_instance_delete
AFTER UPDATE OF status ON compute_instances
WHEN OLD.status='active' AND NEW.status!='active'
BEGIN
 UPDATE mcp_instance_access_grants SET revoked_at=unixepoch()
 WHERE instance_id=NEW.id AND revoked_at IS NULL;
END;

CREATE TRIGGER mcp_instance_permissions_instance_delete
AFTER UPDATE OF status ON compute_instances
WHEN OLD.status='active' AND NEW.status!='active'
BEGIN
 UPDATE mcp_instance_permissions SET revoked_at=unixepoch(),updated_at=unixepoch()
 WHERE instance_id=NEW.id AND revoked_at IS NULL;
END;

CREATE TRIGGER mcp_instance_permissions_version
AFTER UPDATE OF access_level, updated_at, revoked_at ON mcp_instance_permissions
BEGIN
 UPDATE mcp_instance_permissions SET version=OLD.version+1
 WHERE user_id=NEW.user_id AND instance_id=NEW.instance_id;
END;

CREATE TRIGGER mcp_permission_no_insert
AFTER INSERT ON mcp_instance_permissions WHEN NEW.access_level='no'
BEGIN
 UPDATE instance_operation_grants SET data_read=0 WHERE instance_id=NEW.instance_id
   AND connection_id IN (SELECT id FROM mcp_oauth_connections WHERE user_id=NEW.user_id)
   AND revoked_at IS NULL AND data_read=1;
 UPDATE mcp_instance_access_grants SET revoked_at=unixepoch()
   WHERE user_id=NEW.user_id AND instance_id=NEW.instance_id AND revoked_at IS NULL;
 UPDATE instance_access_grants SET revoked_at=unixepoch()
   WHERE user_id=NEW.user_id AND instance_id=NEW.instance_id AND capability='saved_data.read' AND revoked_at IS NULL;
 UPDATE instance_data_grants SET revoked_at=unixepoch()
   WHERE instance_id=NEW.instance_id AND revoked_at IS NULL
   AND connection_id IN (SELECT id FROM mcp_oauth_connections WHERE user_id=NEW.user_id);
END;

CREATE TRIGGER mcp_permission_no_update
AFTER UPDATE OF access_level ON mcp_instance_permissions WHEN NEW.access_level='no'
BEGIN
 UPDATE instance_operation_grants SET data_read=0 WHERE instance_id=NEW.instance_id
   AND connection_id IN (SELECT id FROM mcp_oauth_connections WHERE user_id=NEW.user_id)
   AND revoked_at IS NULL AND data_read=1;
 UPDATE mcp_instance_access_grants SET revoked_at=unixepoch()
   WHERE user_id=NEW.user_id AND instance_id=NEW.instance_id AND revoked_at IS NULL;
 UPDATE instance_access_grants SET revoked_at=unixepoch()
   WHERE user_id=NEW.user_id AND instance_id=NEW.instance_id AND capability='saved_data.read' AND revoked_at IS NULL;
 UPDATE instance_data_grants SET revoked_at=unixepoch()
   WHERE instance_id=NEW.instance_id AND revoked_at IS NULL
   AND connection_id IN (SELECT id FROM mcp_oauth_connections WHERE user_id=NEW.user_id);
END;

CREATE TRIGGER model_objects_available_immutable
BEFORE UPDATE ON model_objects WHEN OLD.status = 'available'
BEGIN SELECT RAISE(ABORT, 'an available model object is immutable'); END;

CREATE TRIGGER model_set_objects_immutable
BEFORE UPDATE ON model_set_objects
BEGIN SELECT RAISE(ABORT, 'a model set is immutable'); END;

CREATE TRIGGER model_sets_immutable
BEFORE UPDATE ON model_sets
BEGIN SELECT RAISE(ABORT, 'a model set is immutable'); END;

CREATE TRIGGER operation_catalog_immutable BEFORE UPDATE ON compute_operation_catalogs
BEGIN SELECT RAISE(ABORT,'operation_catalog_immutable'); END;

CREATE TRIGGER organization_member_leave_revoke_mirrors
AFTER DELETE ON member
BEGIN
  UPDATE data_resource_grants
    SET status = 'revoked', grant_epoch = grant_epoch + 1, updated_at = datetime('now')
    WHERE status = 'active'
      AND subject_kind = 'user'
      AND subject_id = OLD.userId
      AND mirrors_organization_grant_id IN (
        SELECT id FROM data_resource_organization_grants WHERE organization_id = OLD.organizationId
      );
END;

CREATE TRIGGER portable_application_import_request_identity_immutable
BEFORE UPDATE OF owner_user_id, idempotency_key, bundle_id, selected_derivation_ref
ON portable_application_import_requests
WHEN NEW.owner_user_id IS NOT OLD.owner_user_id
  OR NEW.idempotency_key IS NOT OLD.idempotency_key
  OR NEW.bundle_id IS NOT OLD.bundle_id
  OR NEW.selected_derivation_ref IS NOT OLD.selected_derivation_ref
BEGIN SELECT RAISE(ABORT, 'portable_import_request_identity_immutable'); END;

CREATE TRIGGER portable_application_import_request_placement_immutable
BEFORE UPDATE OF placement_json ON portable_application_import_requests
WHEN NEW.placement_json IS NOT OLD.placement_json
BEGIN SELECT RAISE(ABORT, 'portable_import_request_placement_immutable'); END;

CREATE TRIGGER portable_application_import_request_terminal
BEFORE UPDATE ON portable_application_import_requests
WHEN OLD.status IN ('ready', 'failed')
BEGIN SELECT RAISE(ABORT, 'portable_import_request_terminal'); END;

CREATE TRIGGER portable_application_snapshot_evidence_immutable
BEFORE UPDATE OF instance_snapshot_ref, snapshot_bindings_json, snapshot_restored_at
ON portable_application_imports
WHEN NEW.instance_snapshot_ref IS NOT OLD.instance_snapshot_ref
  OR NEW.snapshot_bindings_json IS NOT OLD.snapshot_bindings_json
  OR NEW.snapshot_restored_at IS NOT OLD.snapshot_restored_at
BEGIN SELECT RAISE(ABORT, 'portable_snapshot_evidence_immutable'); END;

CREATE TRIGGER portable_application_snapshot_evidence_insert
BEFORE INSERT ON portable_application_imports
WHEN (NEW.instance_snapshot_ref IS NULL) <> (NEW.snapshot_restored_at IS NULL)
  OR (NEW.instance_snapshot_ref IS NULL) <> (NEW.snapshot_bindings_json IS NULL)
BEGIN SELECT RAISE(ABORT, 'portable_snapshot_evidence_incomplete'); END;

CREATE TRIGGER private_formation_import_binding_immutable
BEFORE UPDATE OF private_formation_job_id ON portable_application_imports
WHEN OLD.private_formation_job_id IS NOT NULL AND NEW.private_formation_job_id IS NOT OLD.private_formation_job_id
BEGIN SELECT RAISE(ABORT, 'private_formation_import_binding_immutable'); END;

CREATE TRIGGER private_formation_request_binding_immutable
BEFORE UPDATE OF private_formation_job_id ON portable_application_import_requests
WHEN NEW.private_formation_job_id IS NOT OLD.private_formation_job_id
BEGIN SELECT RAISE(ABORT, 'private_formation_request_binding_immutable'); END;

CREATE TRIGGER private_process_lease_admission
BEFORE INSERT ON runner_leases
WHEN json_valid(NEW.command_json)
  AND json_extract(NEW.command_json, '$.requires_private_isolation') = 1
  AND NOT EXISTS (
    SELECT 1 FROM compute_instance_runs cr
    JOIN compute_instances i ON i.id=cr.compute_instance_id AND i.status='active'
    JOIN compute_schemas s ON s.id=cr.compute_schema_id AND s.compute_id=i.compute_id
    JOIN compute_schema_process_realizations pr ON pr.compute_schema_id=s.id
    JOIN formation_results fr ON fr.id=pr.formation_result_id AND fr.compute_schema_id=s.id
    JOIN formation_jobs j ON j.id=fr.job_id AND j.compute_id=s.compute_id
    JOIN private_process_admissions p ON p.job_id=j.id AND p.compute_id=i.compute_id
      AND p.owner_user_id=i.owner_user_id AND p.revoked_at IS NULL
    WHERE cr.run_id=NEW.run_id AND j.id=json_extract(NEW.command_json, '$.private_admission_job_id')
      AND j.status='succeeded' AND j.requested_by_user_id=i.owner_user_id
      AND json_extract(j.job_json, '$.policy.private_isolated')=1
      AND json_extract(j.job_json, '$.policy.network')='denied'
      AND json_extract(j.job_json, '$.source.expected_archive_digest')=p.archive_digest
      AND json_extract(j.job_json, '$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id)
  )
  AND NOT EXISTS (
    SELECT 1 FROM compute_instance_runs cr
    JOIN compute_instances i ON i.id=cr.compute_instance_id AND i.status='active'
    JOIN portable_application_imports a ON a.instance_id=i.id AND a.owner_user_id=i.owner_user_id AND a.active=1
    JOIN capsule_bundles b ON b.id=a.bundle_id AND b.owner_user_id=i.owner_user_id
      AND b.transport_digest=a.bundle_sha256 AND b.root_contract_ref=a.root_contract_ref
    JOIN formation_portable_candidates c ON c.bundle_id=b.id AND c.derivation_ref=a.selected_derivation_ref
    JOIN formation_results fr ON fr.attempt_id=c.attempt_id AND fr.job_id=c.job_id
    JOIN formation_attempts fa ON fa.id=fr.attempt_id AND fa.job_id=fr.job_id
    JOIN formation_jobs j ON j.id=fr.job_id
    JOIN private_process_admissions p ON p.job_id=j.id AND p.compute_id=j.compute_id
      AND p.owner_user_id=i.owner_user_id AND p.revoked_at IS NULL
    WHERE cr.run_id=NEW.run_id AND j.id=json_extract(NEW.command_json, '$.private_admission_job_id')
      AND (a.private_formation_job_id IS NULL OR a.private_formation_job_id=j.id)
      AND json_extract(NEW.command_json, '$.session_surface.kind')='pixel_stream'
      AND a.selected_derivation_ref=json_extract(NEW.command_json, '$.portable_derivation_ref')
      AND j.status='succeeded' AND fa.status='succeeded'
      AND fr.attempt_fence=fa.attempt_fence AND fr.attempt_fence=j.current_attempt_fence
      AND j.requested_by_user_id=i.owner_user_id
      AND json_extract(j.job_json, '$.policy.private_isolated')=1
      AND json_extract(j.job_json, '$.policy.network')='denied'
      AND json_extract(j.job_json, '$.source.expected_archive_digest')=p.archive_digest
      AND json_extract(j.job_json, '$.source.archive_ref')=('formation-source-archive:' || p.source_archive_job_id)
  )
BEGIN
  SELECT RAISE(ABORT, 'private_process_admission_revoked');
END;

CREATE TRIGGER runner_provision_lifetime_start_immutable
BEFORE UPDATE OF lifetime_started_at ON runner_provisions
WHEN OLD.lifetime_started_at IS NOT NULL AND NEW.lifetime_started_at IS NOT OLD.lifetime_started_at
BEGIN SELECT RAISE(ABORT,'provision lifetime start is immutable'); END;

CREATE TRIGGER runner_provisions_connection_immutable
BEFORE UPDATE OF compute_connection_id,connection_revision,connection_policy_json ON runner_provisions
WHEN NEW.compute_connection_id IS NOT OLD.compute_connection_id
  OR NEW.connection_revision IS NOT OLD.connection_revision
  OR NEW.connection_policy_json IS NOT OLD.connection_policy_json
BEGIN SELECT RAISE(ABORT,'provision compute connection is immutable'); END;

CREATE TRIGGER runner_provisions_owner_immutable
BEFORE UPDATE OF owner_user_id ON runner_provisions
WHEN NEW.owner_user_id IS NOT OLD.owner_user_id
BEGIN
  SELECT RAISE(ABORT, 'runner_provisions.owner_user_id is immutable');
END;

CREATE TRIGGER runtime_claim_operation_immutable BEFORE UPDATE OF claim_operation_id ON satisfy_attempts
WHEN OLD.claim_operation_id IS NOT NULL AND NEW.claim_operation_id IS NOT OLD.claim_operation_id
BEGIN SELECT RAISE(ABORT,'claim_operation_write_once'); END;

CREATE TRIGGER source_request_enqueue_guard BEFORE INSERT ON formation_jobs
WHEN NEW.request_idempotency_key LIKE 'sreq_%' AND NOT EXISTS (
 SELECT 1 FROM compute_source_requests r WHERE r.id = NEW.request_idempotency_key
 AND r.user_id = NEW.requested_by_user_id AND r.compute_id = NEW.compute_id
 AND r.job_id = NEW.id AND r.status IN ('reserved','queued')
 AND julianday(r.expires_at) > julianday('now')
)
BEGIN SELECT RAISE(ABORT, 'source_request_expired'); END;

CREATE TRIGGER trg_capsule_run_events_increment
AFTER INSERT ON capsule_run_events
BEGIN
  UPDATE capsules SET run_count = run_count + 1 WHERE id = NEW.capsule_id;
END;

CREATE TRIGGER trg_decision_attempt_seq_fixed BEFORE UPDATE ON satisfy_decisions
WHEN NEW.attempt_seq IS NOT OLD.attempt_seq
BEGIN SELECT RAISE(ABORT,'decision_closed'); END;

CREATE TRIGGER trg_decision_blocks_issue BEFORE INSERT ON satisfy_attempts
WHEN EXISTS (
  SELECT 1 FROM satisfy_decisions d JOIN satisfy_requests r
    ON r.search_id = d.search_id AND r.requested_by_user_id = d.owner_user_id
  WHERE r.id = NEW.satisfy_id AND d.outcome IS NULL)
  OR EXISTS (
  SELECT 1 FROM satisfy_requests r JOIN satisfy_decisions d
    ON d.owner_user_id = r.requested_by_user_id AND d.search_id = r.search_id
  WHERE r.id = NEW.satisfy_id
    AND d.seq = (
      SELECT max(d2.seq) FROM satisfy_decisions d2
      WHERE d2.owner_user_id = d.owner_user_id AND d2.search_id = d.search_id)
    AND d.outcome = 'chosen'
    AND EXISTS (
      SELECT 1 FROM json_each(d.choices_json) j
      WHERE json_extract(j.value, '$.choice_id') = d.chosen_choice
        AND (
          json_extract(j.value, '$.action.kind') = 'stop'
          OR (json_extract(j.value, '$.action.kind') = 'inspect'
              AND NOT EXISTS (
                SELECT 1 FROM satisfy_evidence e
                WHERE e.owner_user_id = d.owner_user_id
                  AND e.search_id = d.search_id
                  AND e.kind = json_extract(j.value, '$.action.inspection')
                  AND e.target_ref = json_extract(j.value, '$.action.target_ref'))))))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_decision_chosen_offered BEFORE UPDATE OF outcome ON satisfy_decisions
WHEN NEW.outcome = 'chosen' AND
  NOT EXISTS (SELECT 1 FROM json_each(NEW.choices_json) j WHERE json_extract(j.value, '$.choice_id') = NEW.chosen_choice)
BEGIN SELECT RAISE(ABORT, 'decision_choice_refused'); END;

CREATE TRIGGER trg_decision_deadline BEFORE UPDATE OF outcome ON satisfy_decisions
WHEN NEW.outcome IS NOT 'timeout' AND (NEW.decided_at IS NULL OR NEW.decided_at >= OLD.expires_at)
BEGIN SELECT RAISE(ABORT, 'decision_expired'); END;

CREATE TRIGGER trg_decision_open_guard BEFORE INSERT ON satisfy_decisions
WHEN NOT EXISTS (
  SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r
    ON r.search_id = s.search_id AND r.requested_by_user_id = s.owner_user_id
  WHERE s.owner_user_id = NEW.owner_user_id AND s.search_id = NEW.search_id
    AND r.id = NEW.satisfy_id AND r.status = 'running'
    AND json_extract(s.frozen_json, '$.policy.decision') IS NOT NULL
    AND s.decisions_used < json_extract(s.frozen_json, '$.policy.decision.max_decisions'))
  OR NEW.seq IS NOT (
  SELECT count(*) FROM satisfy_decisions d
  WHERE d.owner_user_id = NEW.owner_user_id AND d.search_id = NEW.search_id)
  OR NEW.attempt_seq IS NOT (
  SELECT count(*) FROM satisfy_attempts a JOIN satisfy_requests r ON r.id = a.satisfy_id
  WHERE r.requested_by_user_id = NEW.owner_user_id AND r.search_id = NEW.search_id)
  OR NEW.proposal_seq IS NOT (
 SELECT count(*) FROM satisfy_proposal_rounds p
 WHERE p.owner_user_id=NEW.owner_user_id AND p.search_id=NEW.search_id)
 OR NEW.outcome IS NOT NULL
  OR NOT EXISTS (SELECT 1 FROM json_each(NEW.choices_json) j WHERE json_extract(j.value, '$.choice_id') = NEW.default_choice)
  OR EXISTS (SELECT 1 FROM json_each(NEW.choices_json) j WHERE json_extract(j.value, '$.action.kind') IS NULL)
  OR (SELECT count(DISTINCT json_extract(j.value, '$.choice_id')) FROM json_each(NEW.choices_json) j)
     IS NOT json_array_length(NEW.choices_json)
  OR EXISTS (
    SELECT 1 FROM satisfy_decisions d
    WHERE d.owner_user_id = NEW.owner_user_id AND d.search_id = NEW.search_id
      AND d.seq = (
        SELECT max(d2.seq) FROM satisfy_decisions d2
        WHERE d2.owner_user_id = NEW.owner_user_id AND d2.search_id = NEW.search_id)
      AND (
        d.outcome IS NULL
        OR (d.outcome IS NOT 'chosen' AND (
          (EXISTS (
            SELECT 1 FROM json_each(d.choices_json) j
            WHERE json_extract(j.value, '$.choice_id') = d.default_choice
              AND json_extract(j.value, '$.action.kind') = 'escalate_to_candidate_producer')
            AND NOT EXISTS (
              SELECT 1 FROM satisfy_proposal_rounds p
              WHERE p.owner_user_id = d.owner_user_id AND p.search_id = d.search_id AND p.round_seq > d.proposal_seq))
          OR (NOT EXISTS (
            SELECT 1 FROM json_each(d.choices_json) j
            WHERE json_extract(j.value, '$.choice_id') = d.default_choice
              AND json_extract(j.value, '$.action.kind') = 'escalate_to_candidate_producer')
            AND d.attempt_seq = (
          SELECT count(*) FROM satisfy_attempts a JOIN satisfy_requests r2 ON r2.id = a.satisfy_id
          WHERE r2.requested_by_user_id = d.owner_user_id AND r2.search_id = d.search_id))))
        OR (d.outcome = 'chosen' AND EXISTS (
          SELECT 1 FROM json_each(d.choices_json) j
          WHERE json_extract(j.value, '$.choice_id') = d.chosen_choice
            AND (
              json_extract(j.value, '$.action.kind') = 'stop'
              OR (json_extract(j.value, '$.action.kind') = 'escalate_to_candidate_producer'
                  AND NOT EXISTS (
                    SELECT 1 FROM satisfy_proposal_rounds p
                    WHERE p.owner_user_id = d.owner_user_id AND p.search_id = d.search_id AND p.round_seq > d.proposal_seq))
              OR (json_extract(j.value, '$.action.kind') = 'inspect'
                  AND NOT EXISTS (
                    SELECT 1 FROM satisfy_evidence e
                    WHERE e.owner_user_id = d.owner_user_id AND e.search_id = d.search_id
                      AND e.kind = json_extract(j.value, '$.action.inspection')
                      AND e.target_ref = json_extract(j.value, '$.action.target_ref')))
              OR (json_extract(j.value, '$.action.kind') = 'attempt'
                  AND d.attempt_seq = (
                    SELECT count(*) FROM satisfy_attempts a2 JOIN satisfy_requests r3 ON r3.id = a2.satisfy_id
                    WHERE r3.requested_by_user_id = d.owner_user_id AND r3.search_id = d.search_id)
                  AND NOT EXISTS (
                    SELECT 1 FROM satisfy_attempts a3 JOIN satisfy_requests r4 ON r4.id = a3.satisfy_id
                    WHERE r4.requested_by_user_id = d.owner_user_id AND r4.search_id = d.search_id
                      AND a3.derivation_ref = json_extract(j.value, '$.action.derivation_ref')
                      AND a3.runtime_id = json_extract(j.value, '$.action.runtime_id')
                      AND a3.environment_id = json_extract(j.value, '$.action.environment_id')))
            )))))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_decision_open_revision AFTER INSERT ON satisfy_decisions BEGIN
  UPDATE runtime_network_searches SET revision = revision + 1, decisions_used = decisions_used + 1
  WHERE owner_user_id = NEW.owner_user_id AND search_id = NEW.search_id;
END;

CREATE TRIGGER trg_decision_proposal_counter_write_once BEFORE UPDATE ON satisfy_decisions
WHEN NEW.proposal_seq IS NOT OLD.proposal_seq
BEGIN SELECT RAISE(ABORT,'decision_closed'); END;

CREATE TRIGGER trg_decision_settle AFTER UPDATE OF outcome ON satisfy_decisions
WHEN OLD.outcome IS NULL AND NEW.outcome IS NOT NULL BEGIN
  UPDATE runtime_network_searches
  SET revision = revision + 1
  WHERE owner_user_id = NEW.owner_user_id AND search_id = NEW.search_id;
END;

CREATE TRIGGER trg_decision_write_once BEFORE UPDATE ON satisfy_decisions
WHEN OLD.outcome IS NOT NULL
  OR NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.search_id IS NOT OLD.search_id
  OR NEW.seq IS NOT OLD.seq OR NEW.satisfy_id IS NOT OLD.satisfy_id
  OR NEW.opened_at IS NOT OLD.opened_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.default_choice IS NOT OLD.default_choice
  OR NEW.choices_json IS NOT OLD.choices_json
BEGIN SELECT RAISE(ABORT, 'decision_closed'); END;

CREATE TRIGGER trg_evidence_chosen_guard BEFORE INSERT ON satisfy_evidence
WHEN NOT EXISTS (
  SELECT 1 FROM satisfy_decisions d
  WHERE d.owner_user_id = NEW.owner_user_id AND d.search_id = NEW.search_id
    AND d.seq = NEW.decision_seq
    AND d.seq = (
      SELECT max(d2.seq) FROM satisfy_decisions d2
      WHERE d2.owner_user_id = NEW.owner_user_id AND d2.search_id = NEW.search_id)
    AND d.outcome = 'chosen'
    AND EXISTS (
      SELECT 1 FROM json_each(d.choices_json) j
      WHERE json_extract(j.value, '$.choice_id') = d.chosen_choice
        AND json_extract(j.value, '$.action.kind') = 'inspect'
        AND json_extract(j.value, '$.action.inspection') = NEW.kind
        AND json_extract(j.value, '$.action.target_ref') = NEW.target_ref))
BEGIN SELECT RAISE(ABORT, 'evidence_not_chosen'); END;

CREATE TRIGGER trg_evidence_fresh_guard BEFORE INSERT ON satisfy_evidence
WHEN NOT EXISTS (
  SELECT 1 FROM runtime_network_searches s
  WHERE s.owner_user_id = NEW.owner_user_id AND s.search_id = NEW.search_id
    AND s.revision = NEW.search_revision
    AND EXISTS (
      SELECT 1 FROM satisfy_requests r
      WHERE r.requested_by_user_id = s.owner_user_id
        AND r.search_id = s.search_id
        AND r.status = 'running'))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_evidence_revision AFTER INSERT ON satisfy_evidence BEGIN
  UPDATE runtime_network_searches SET revision = revision + 1
  WHERE owner_user_id = NEW.owner_user_id AND search_id = NEW.search_id;
END;

CREATE TRIGGER trg_evidence_write_once BEFORE UPDATE ON satisfy_evidence
BEGIN SELECT RAISE(ABORT, 'evidence_write_once'); END;

CREATE TRIGGER trg_exploration_blocks_normal_route BEFORE INSERT ON verified_routes
WHEN EXISTS(SELECT 1 FROM satisfy_requests r WHERE r.id=NEW.satisfy_id
 AND json_extract(r.request_json,'$.policy.exploration') IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'exploration_is_not_normal_authorization'); END;

CREATE TRIGGER trg_exploration_network_budget BEFORE INSERT ON satisfy_attempts BEGIN
 SELECT RAISE(IGNORE) WHERE NOT EXISTS(
  SELECT 1 FROM satisfy_requests r JOIN runtime_network_searches s
   ON s.owner_user_id=r.requested_by_user_id AND s.search_id=r.search_id
  WHERE r.id=NEW.satisfy_id AND (
   (json_extract(s.frozen_json,'$.policy.exploration') IS NULL AND NEW.reserved_network_bytes=0 AND json_extract(NEW.ticket_json,'$.exploration') IS NULL)
   OR
   (json_extract(s.frozen_json,'$.policy.exploration') IS NOT NULL
    AND json_extract(NEW.ticket_json,'$.exploration.search_id')=r.search_id
    AND json_extract(NEW.ticket_json,'$.exploration.network_transfer_bytes')=NEW.reserved_network_bytes
    AND json_extract(NEW.ticket_json,'$.exploration.ceiling')=json_extract(s.frozen_json,'$.policy.exploration.ceiling')
    AND NEW.reserved_network_bytes<=COALESCE(json_extract(s.frozen_json,'$.policy.exploration.max_network_transfer_bytes_per_attempt'),0)
    AND NEW.reserved_network_bytes+(SELECT COALESCE(SUM(a.reserved_network_bytes),0) FROM satisfy_attempts a
      JOIN satisfy_requests rr ON rr.id=a.satisfy_id WHERE rr.requested_by_user_id=r.requested_by_user_id
       AND rr.search_id=r.search_id AND (a.status='pending' OR a.claimed_at IS NOT NULL))
      <=COALESCE(json_extract(s.frozen_json,'$.policy.exploration.max_network_transfer_bytes'),0)
   )
  )
 );
END;

CREATE TRIGGER trg_exploration_network_fixed BEFORE UPDATE OF reserved_network_bytes ON satisfy_attempts
BEGIN SELECT RAISE(ABORT,'exploration_network_reservation_fixed'); END;

CREATE TRIGGER trg_exploration_submission_guard BEFORE INSERT ON formation_exploration_submissions
WHEN NOT EXISTS(SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id=a.satisfy_id
 JOIN runtime_network_searches s ON s.owner_user_id=r.requested_by_user_id AND s.search_id=r.search_id
 WHERE a.id=NEW.attempt_id AND a.satisfy_id=NEW.satisfy_id AND a.status='pass'
 AND a.derivation_ref=NEW.derivation_ref AND r.requested_by_user_id=NEW.owner_user_id
 AND r.search_id=NEW.search_id AND json_extract(s.frozen_json,'$.policy.exploration') IS NOT NULL)
BEGIN SELECT RAISE(ABORT,'exploration_submission_refused'); END;

CREATE TRIGGER trg_exploration_submission_no_delete BEFORE DELETE ON formation_exploration_submissions
BEGIN SELECT RAISE(ABORT,'exploration_submission_append_only'); END;

CREATE TRIGGER trg_exploration_submission_revision AFTER INSERT ON formation_exploration_submissions BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_exploration_submission_write_once BEFORE UPDATE ON formation_exploration_submissions
BEGIN SELECT RAISE(ABORT,'exploration_submission_write_once'); END;

CREATE TRIGGER trg_formation_source_accepted_shape
BEFORE UPDATE OF output_json ON formation_attempts
WHEN NEW.output_json IS NOT NULL AND json_extract(NEW.output_json, '$.state') = 'accepted'
  AND NEW.output_json IS NOT OLD.output_json
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_invalid') WHERE
    NEW.status IS NOT 'succeeded'
    OR json_extract(OLD.output_json, '$.state') IS NOT 'reserved'
    OR json_extract(NEW.output_json, '$.binding') IS NOT json_extract(OLD.output_json, '$.binding')
    OR json_extract(NEW.output_json, '$.binding_digest') IS NOT json_extract(OLD.output_json, '$.binding_digest')
    OR json_extract(NEW.output_json, '$.upload_id') IS NOT json_extract(OLD.output_json, '$.upload_id')
    OR json_extract(NEW.output_json, '$.result.kind') IS NOT 'source_archive'
    OR json_extract(NEW.output_json, '$.result.status') IS NOT 'source_materialized'
    OR json_extract(NEW.output_json, '$.result.job_id') IS NOT NEW.job_id
    OR json_extract(NEW.output_json, '$.result.attempt_id') IS NOT NEW.id
    OR json_extract(NEW.output_json, '$.result.attempt_fence') IS NOT NEW.attempt_fence
    OR json_extract(NEW.output_json, '$.result.job_digest') IS NOT json_extract(NEW.output_json, '$.binding.job_digest')
    OR json_extract(NEW.output_json, '$.result.binding_digest') IS NOT json_extract(NEW.output_json, '$.binding_digest')
    OR json_extract(NEW.output_json, '$.result.archive_descriptor') IS NOT json_extract(NEW.output_json, '$.binding.archive_descriptor');
END;

CREATE TRIGGER trg_formation_source_no_inserted_output
BEFORE INSERT ON formation_attempts
WHEN NEW.output_json IS NOT NULL
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_requires_claim');
END;

CREATE TRIGGER trg_formation_source_no_schema
BEFORE INSERT ON formation_results
WHEN EXISTS (SELECT 1 FROM formation_jobs j WHERE j.id = NEW.job_id
  AND json_extract(j.job_json, '$.requested_outputs') = '["source_archive"]')
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_not_schema');
END;

CREATE TRIGGER trg_formation_source_output_fence
BEFORE UPDATE OF output_json ON formation_attempts
WHEN NEW.output_json IS NOT NULL AND NEW.output_json IS NOT OLD.output_json
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_context') WHERE
    json_extract(NEW.output_json, '$.kind') IS NOT 'source_archive'
    OR json_extract(NEW.output_json, '$.state') IS NULL
    OR json_extract(NEW.output_json, '$.state') NOT IN ('reserved', 'accepted', 'aborted')
    OR json_extract(NEW.output_json, '$.binding.attempt_id') IS NOT NEW.id
    OR json_extract(NEW.output_json, '$.binding.job_id') IS NOT NEW.job_id
    OR json_extract(NEW.output_json, '$.binding.attempt_fence') IS NOT NEW.attempt_fence;
  SELECT RAISE(ABORT, 'formation_source_output_stale') WHERE NOT EXISTS (
    SELECT 1 FROM formation_jobs j WHERE j.id = NEW.job_id
      AND j.status = 'running' AND j.current_attempt_fence = NEW.attempt_fence
      AND j.job_digest = json_extract(NEW.output_json, '$.binding.job_digest')
      AND json_extract(j.job_json, '$.requested_outputs') = '["source_archive"]'
      AND j.compute_id IS NULL AND j.capsule_revision_id IS NULL
      AND NOT EXISTS (SELECT 1 FROM formation_job_unknowns u WHERE u.job_id = j.id)
      AND NOT EXISTS (SELECT 1 FROM formation_results r WHERE r.job_id = j.id)
  );
  SELECT RAISE(ABORT, 'formation_source_output_not_running') WHERE OLD.status != 'running';
END;

CREATE TRIGGER trg_formation_source_output_immutable
BEFORE UPDATE OF output_json ON formation_attempts
WHEN OLD.output_json IS NOT NULL AND json_extract(OLD.output_json, '$.state') = 'accepted'
  AND NEW.output_json IS NOT OLD.output_json
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_immutable');
END;

CREATE TRIGGER trg_formation_source_output_no_delete
BEFORE DELETE ON formation_attempts
WHEN OLD.output_json IS NOT NULL AND json_extract(OLD.output_json, '$.state') = 'accepted'
BEGIN
  SELECT RAISE(ABORT, 'formation_source_output_immutable');
END;

CREATE TRIGGER trg_functional_claim_scope BEFORE UPDATE OF status ON satisfy_attempts
WHEN OLD.status='pending' AND NEW.status='claimed' AND EXISTS (
 SELECT 1 FROM satisfy_requests r JOIN formation_functional_runs f ON f.owner_user_id=r.requested_by_user_id AND f.search_id=r.search_id WHERE r.id=NEW.satisfy_id)
AND NOT EXISTS (
 SELECT 1 FROM satisfy_requests r JOIN formation_functional_runs f ON f.owner_user_id=r.requested_by_user_id AND f.search_id=r.search_id
 JOIN formation_retained_registrations g ON g.id=f.registration_id
 JOIN runtime_network_retained object ON object.id=g.retained_id AND object.owner_user_id=f.owner_user_id AND object.status='ready'
 JOIN compute_instance_runs run ON run.run_id=f.run_id AND run.lease_id=f.lease_id AND run.compute_schema_id=g.compute_schema_id
 JOIN compute_instances i ON i.id=run.compute_instance_id AND i.owner_user_id=f.owner_user_id AND i.status='active'
 JOIN runtime_environments env ON env.runtime_id=f.runtime_id AND env.environment_id=json_extract(NEW.ticket_json,'$.environment_id')
 JOIN runtime_capability_profiles facts ON facts.facts_ref=env.current_facts_ref AND json_extract(facts.facts_json,'$."formation.functional_verification.v1"')='true'
 JOIN runner_leases l ON l.id=f.lease_id AND l.runner_id=f.runtime_id AND l.status='claimed' AND l.stop_requested_at IS NULL
 JOIN compute_instance_run_states state ON state.run_id=run.run_id AND state.status='granted'
 JOIN instance_state_slots slot ON slot.id=state.state_slot_id AND slot.active_writer_run_id=run.run_id AND slot.writer_epoch=state.writer_fence AND slot.quarantined_run_id IS NULL
 WHERE r.id=NEW.satisfy_id AND NEW.runtime_id=f.runtime_id
 AND json_extract(NEW.ticket_json,'$.verification_state')=f.grant_json
 AND json_extract(NEW.ticket_json,'$.input.retained_ref')=object.retained_ref
 AND json_extract(NEW.ticket_json,'$.contract_ref')=json_extract(object.descriptor_json,'$.contract_ref')
 AND json_extract(NEW.ticket_json,'$.derivation_ref')=json_extract(object.descriptor_json,'$.derivation_ref')
)
BEGIN SELECT RAISE(ABORT,'functional_claim_scope'); END;

CREATE TRIGGER trg_functional_no_ordinary_lease BEFORE INSERT ON runner_leases
WHEN json_extract(NEW.command_json,'$.kind')='runtime_launch' AND EXISTS (
 SELECT 1 FROM compute_instance_runs r JOIN formation_retained_registrations g ON g.compute_schema_id=r.compute_schema_id
 WHERE r.run_id=NEW.run_id AND g.adapter_kind='retained_verification')
BEGIN SELECT RAISE(ABORT,'functional_normal_run_forbidden'); END;

CREATE TRIGGER trg_functional_run_immutable BEFORE UPDATE ON formation_functional_runs
BEGIN SELECT RAISE(ABORT,'functional_run_immutable'); END;

CREATE TRIGGER trg_functional_run_scope BEFORE INSERT ON formation_functional_runs
WHEN NOT EXISTS (
 SELECT 1 FROM formation_retained_registrations g
 JOIN compute_instances i ON i.current_schema_id=g.compute_schema_id AND i.owner_user_id=NEW.owner_user_id AND i.status='active'
 JOIN compute_instance_runs run ON run.run_id=NEW.run_id AND run.compute_instance_id=i.id AND run.compute_schema_id=g.compute_schema_id AND run.lease_id=NEW.lease_id
 JOIN runner_leases l ON l.id=NEW.lease_id AND l.run_id=run.run_id AND l.runner_id=NEW.runtime_id AND l.status='claimed'
 JOIN runner_devices runtime ON runtime.id=l.runner_id AND runtime.user_id=NEW.owner_user_id AND runtime.status='active' AND runtime.token_audience='ato-user-runner'
 WHERE g.id=NEW.registration_id AND g.owner_user_id=NEW.owner_user_id AND g.adapter_kind='retained_verification'
 AND json_extract(l.command_json,'$.kind')='formation_verification_state'
 AND run.launch_spec_digest=json_extract(NEW.grant_json,'$.launch_spec_digest')
 AND json_extract(NEW.grant_json,'$.launch_spec.context.run_id')=run.run_id
 AND json_extract(NEW.grant_json,'$.search_id')=NEW.search_id
)
BEGIN SELECT RAISE(ABORT,'functional_run_scope'); END;

CREATE TRIGGER trg_generation_blocks_decision BEFORE INSERT ON satisfy_decisions
WHEN EXISTS (SELECT 1 FROM satisfy_generations g WHERE g.owner_user_id=NEW.owner_user_id
  AND g.search_id=NEW.search_id AND g.outcome IS NULL)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_generation_blocks_issue BEFORE INSERT ON satisfy_attempts
WHEN EXISTS (SELECT 1 FROM satisfy_generations g JOIN satisfy_requests r
  ON r.requested_by_user_id=g.owner_user_id AND r.search_id=g.search_id
  WHERE r.id=NEW.satisfy_id AND g.outcome IS NULL)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_generation_candidate_guard BEFORE UPDATE ON satisfy_generations
WHEN NEW.outcome='admitted' AND (
  json_extract(NEW.candidate_json,'$.derivation_ref') IS NOT NEW.derivation_ref
  OR EXISTS (SELECT 1 FROM runtime_network_searches s, json_each(s.frozen_json,'$.candidates') c
    WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id
      AND json_extract(c.value,'$.derivation_ref')=NEW.derivation_ref)
  OR NOT EXISTS (
    SELECT 1 FROM runtime_network_searches s, json_each(s.frozen_json,'$.candidates') c
    WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id
      AND json_extract(c.value,'$.derivation_ref')=json_extract(s.frozen_json,'$.policy.generation.base_derivation_ref')
      AND json_extract(c.value,'$.effects') IS json_extract(NEW.candidate_json,'$.effects')
      AND json_extract(c.value,'$.requirements') IS json_extract(NEW.candidate_json,'$.requirements')
      AND json_extract(c.value,'$.provisions') IS json_extract(NEW.candidate_json,'$.provisions')
      AND json_extract(c.value,'$.materialization') IS json_extract(NEW.candidate_json,'$.materialization')))
BEGIN SELECT RAISE(ABORT,'generation_candidate_refused'); END;

CREATE TRIGGER trg_generation_claim_guard BEFORE UPDATE ON satisfy_generations
WHEN NEW.outcome IS NULL AND NOT EXISTS (
  SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r
    ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
  WHERE s.owner_user_id=OLD.owner_user_id AND s.search_id=OLD.search_id
    AND r.id=OLD.satisfy_id AND r.status='running'
    AND s.revision=NEW.claim_revision AND NEW.claim_revision=OLD.search_revision+1
    AND NEW.claimed_at>=OLD.opened_at AND NEW.claimed_at<OLD.expires_at AND NEW.claimed_at<s.deadline_at
    AND s.attempts_used+s.attempts_reserved<s.max_attempts
    AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
    AND s.stored_used+s.stored_reserved<s.max_stored_bytes
    AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes
    AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
      WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
        AND (r2.status='stopped' OR a.status IN ('pending','claimed')
          OR (a.status='unknown' AND a.unknown_resolved_at IS NULL))))
BEGIN SELECT RAISE(ABORT,'generation_stale'); END;

CREATE TRIGGER trg_generation_complete_guard BEFORE UPDATE ON satisfy_generations
WHEN NEW.outcome IS NOT NULL AND NOT EXISTS (
  SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r
    ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
  WHERE s.owner_user_id=OLD.owner_user_id AND s.search_id=OLD.search_id
    AND r.id=OLD.satisfy_id AND r.status='running' AND s.revision=NEW.completion_revision
    AND NEW.completed_at>=OLD.opened_at
    AND ((NEW.outcome='timeout' AND NEW.completed_at>=OLD.expires_at) OR (OLD.claimed_at IS NOT NULL AND NEW.completion_revision=OLD.claim_revision+1
      AND NEW.completed_at<OLD.expires_at AND NEW.completed_at<s.deadline_at
      AND s.attempts_used+s.attempts_reserved<s.max_attempts
      AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
      AND s.stored_used+s.stored_reserved<s.max_stored_bytes
      AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes))
    AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
      WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
        AND (r2.status='stopped' OR a.status IN ('pending','claimed')
          OR (a.status='unknown' AND a.unknown_resolved_at IS NULL))))
BEGIN SELECT RAISE(ABORT,'generation_stale'); END;

CREATE TRIGGER trg_generation_complete_revision AFTER UPDATE ON satisfy_generations BEGIN
  UPDATE runtime_network_searches SET revision=revision+1
  WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_generation_no_delete BEFORE DELETE ON satisfy_generations
BEGIN SELECT RAISE(ABORT,'generation_write_once'); END;

CREATE TRIGGER trg_generation_open_guard BEFORE INSERT ON satisfy_generations
WHEN NEW.outcome IS NOT NULL OR NEW.claimed_at IS NOT NULL OR NOT EXISTS (
  SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r
    ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
  WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id
    AND r.id=NEW.satisfy_id AND r.status='running' AND s.revision=NEW.search_revision
    AND json_extract(s.frozen_json,'$.policy.generation.schema')='ato.formation-generation-policy/1'
    AND json_extract(s.frozen_json,'$.policy.generation.max_generations')=1
    AND json_extract(r.request_json,'$.source.closure_ref') IS NOT NULL
    AND NEW.opened_at<s.deadline_at AND NEW.expires_at<=s.deadline_at
    AND julianday(NEW.expires_at)-julianday(NEW.opened_at) <=
      json_extract(s.frozen_json,'$.policy.generation.timeout_ms')/86400000.0 + 0.00000001
    AND s.attempts_used+s.attempts_reserved<s.max_attempts
    AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
    AND s.stored_used+s.stored_reserved<s.max_stored_bytes
    AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes
    AND EXISTS (SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r2 ON r2.id=a.satisfy_id
      WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
        AND a.derivation_ref=json_extract(s.frozen_json,'$.policy.generation.base_derivation_ref')
        AND a.status='fail'
        AND json_extract(a.result_json,'$.attestation.attempt_record')='finished'
        AND json_extract(a.result_json,'$.attestation.effects')='pure')
    AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
      WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
        AND (r2.status='stopped' OR a.status IN ('pending','claimed')
          OR (a.status='unknown' AND a.unknown_resolved_at IS NULL)))
    AND NOT EXISTS (SELECT 1 FROM satisfy_decisions d WHERE d.owner_user_id=s.owner_user_id
      AND d.search_id=s.search_id AND (d.outcome IS NULL OR
        (d.seq=(SELECT max(d2.seq) FROM satisfy_decisions d2 WHERE d2.owner_user_id=d.owner_user_id AND d2.search_id=d.search_id)
        AND ((d.outcome IS NOT 'chosen' AND d.attempt_seq=(
          SELECT count(*) FROM satisfy_attempts a JOIN satisfy_requests r2 ON r2.id=a.satisfy_id
          WHERE r2.requested_by_user_id=d.owner_user_id AND r2.search_id=d.search_id))
        OR (d.outcome='chosen' AND EXISTS (SELECT 1 FROM json_each(d.choices_json) j
          WHERE json_extract(j.value,'$.choice_id')=d.chosen_choice AND (
            json_extract(j.value,'$.action.kind')='stop'
            OR (json_extract(j.value,'$.action.kind')='inspect' AND NOT EXISTS (
              SELECT 1 FROM satisfy_evidence e WHERE e.owner_user_id=d.owner_user_id AND e.search_id=d.search_id
                AND e.kind=json_extract(j.value,'$.action.inspection') AND e.target_ref=json_extract(j.value,'$.action.target_ref')))
            OR (json_extract(j.value,'$.action.kind')='attempt' AND d.attempt_seq=(
              SELECT count(*) FROM satisfy_attempts a JOIN satisfy_requests r2 ON r2.id=a.satisfy_id
              WHERE r2.requested_by_user_id=d.owner_user_id AND r2.search_id=d.search_id)
              AND NOT EXISTS (SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r2 ON r2.id=a.satisfy_id
                WHERE r2.requested_by_user_id=d.owner_user_id AND r2.search_id=d.search_id
                  AND a.derivation_ref=json_extract(j.value,'$.action.derivation_ref')
                  AND a.runtime_id=json_extract(j.value,'$.action.runtime_id')
                  AND a.environment_id=json_extract(j.value,'$.action.environment_id')))
          ))))))))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_generation_open_revision AFTER INSERT ON satisfy_generations BEGIN
  UPDATE runtime_network_searches SET revision=revision+1
  WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_generation_write_once BEFORE UPDATE ON satisfy_generations
WHEN OLD.outcome IS NOT NULL
  OR (NEW.outcome IS NULL AND (OLD.claimed_at IS NOT NULL OR NEW.claimed_at IS NULL))
  OR (OLD.claimed_at IS NOT NULL AND (NEW.claimed_at IS NOT OLD.claimed_at OR NEW.claim_revision IS NOT OLD.claim_revision))
  OR (NEW.outcome IS NOT NULL AND (NEW.claimed_at IS NOT OLD.claimed_at OR NEW.claim_revision IS NOT OLD.claim_revision))
  OR NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.search_id IS NOT OLD.search_id
  OR NEW.satisfy_id IS NOT OLD.satisfy_id OR NEW.search_revision IS NOT OLD.search_revision
  OR NEW.opened_at IS NOT OLD.opened_at OR NEW.expires_at IS NOT OLD.expires_at
  OR NEW.input_json IS NOT OLD.input_json
BEGIN SELECT RAISE(ABORT,'generation_closed'); END;

CREATE TRIGGER trg_portable_app_import_session_insert
BEFORE INSERT ON portable_application_imports
WHEN NEW.session_kind NOT IN ('durable', 'public_try')
  OR (NEW.session_kind = 'public_try' AND (
    (COALESCE(NEW.public_trial_limit_seconds, -1) = 0 AND NEW.expires_at IS NOT NULL)
    OR (COALESCE(NEW.public_trial_limit_seconds, -1) <> 0 AND NEW.expires_at IS NULL)))
  OR (NEW.session_kind = 'durable' AND (
    NEW.expires_at IS NOT NULL OR NEW.stopped_at IS NOT NULL OR NEW.public_trial_limit_seconds IS NOT NULL))
BEGIN
  SELECT RAISE(ABORT, 'invalid portable application session lifecycle');
END;

CREATE TRIGGER trg_portable_app_import_session_update
BEFORE UPDATE OF session_kind, expires_at, stopped_at, public_trial_limit_seconds ON portable_application_imports
WHEN NEW.session_kind NOT IN ('durable', 'public_try')
  OR (NEW.session_kind = 'public_try' AND (
    (COALESCE(NEW.public_trial_limit_seconds, -1) = 0 AND NEW.expires_at IS NOT NULL)
    OR (COALESCE(NEW.public_trial_limit_seconds, -1) <> 0 AND NEW.expires_at IS NULL)))
  OR (NEW.session_kind = 'durable' AND (
    NEW.expires_at IS NOT NULL OR NEW.stopped_at IS NOT NULL OR NEW.public_trial_limit_seconds IS NOT NULL))
BEGIN
  SELECT RAISE(ABORT, 'invalid portable application session lifecycle');
END;

CREATE TRIGGER trg_proposal_blocks_decision BEFORE INSERT ON satisfy_decisions
WHEN EXISTS(SELECT 1 FROM satisfy_proposal_rounds p WHERE p.owner_user_id=NEW.owner_user_id AND p.search_id=NEW.search_id AND p.status IN ('open','claimed'))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_proposal_blocks_issue BEFORE INSERT ON satisfy_attempts
WHEN EXISTS(SELECT 1 FROM satisfy_proposal_rounds p JOIN satisfy_requests r ON r.requested_by_user_id=p.owner_user_id AND r.search_id=p.search_id
 WHERE r.id=NEW.satisfy_id AND p.status IN ('open','claimed'))
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_proposal_call_completion_guard BEFORE UPDATE ON satisfy_proposal_rounds
WHEN NEW.provider_call_json IS NOT NULL OR json_extract(NEW.provenance_json, '$.kind') = 'llm'
BEGIN
  SELECT CASE WHEN NOT ((OLD.status = 'claimed' AND OLD.provider_call_json IS NULL
    AND NEW.completed_at IS NOT NULL AND NEW.provider_call_json IS NOT NULL
    AND ((json_extract(NEW.provider_call_json, '$.status') = 'success'
      AND NEW.raw_output_base64 IS NOT NULL
      AND json_extract(NEW.provider_call_json, '$.provenance') = NEW.provenance_json
      AND (NEW.status = 'completed' OR (NEW.status = 'provider_error' AND NEW.error_class = 'invalid_output')))
    OR (json_extract(NEW.provider_call_json, '$.status') IN ('provider_error','timeout')
      AND NEW.status = json_extract(NEW.provider_call_json, '$.status')
      AND NEW.raw_output_base64 IS NULL AND NEW.provenance_json IS NULL))) IS 1)
    THEN RAISE(ABORT, 'proposal_provider_call_refused') END;
END;

CREATE TRIGGER trg_proposal_call_open_guard BEFORE INSERT ON satisfy_proposal_rounds
WHEN NEW.provider_call_json IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'proposal_provider_call_refused'); END;

CREATE TRIGGER trg_proposal_candidate_insert_guard BEFORE INSERT ON satisfy_proposal_candidates
WHEN NOT EXISTS(SELECT 1 FROM satisfy_proposal_rounds p, json_each(p.validator_json) j
 WHERE p.owner_user_id=NEW.owner_user_id AND p.search_id=NEW.search_id AND p.round_seq=NEW.round_seq AND p.status='completed'
 AND CAST(j.key AS INTEGER)=NEW.ordinal AND j.value=NEW.outcome_json AND p.completed_at=NEW.created_at
 AND json_extract(j.value,'$.status') IS NEW.outcome AND json_extract(j.value,'$.proposal_id') IS NEW.proposal_id
 AND json_extract(j.value,'$.derivation_ref') IS NEW.derivation_ref AND json_extract(j.value,'$.capsule_toml') IS NEW.capsule_toml
 AND json_extract(j.value,'$.code') IS NEW.rejection_code)
BEGIN SELECT RAISE(ABORT,'proposal_candidate_refused'); END;

CREATE TRIGGER trg_proposal_candidate_write_once BEFORE UPDATE ON satisfy_proposal_candidates BEGIN SELECT RAISE(ABORT,'proposal_write_once'); END;

CREATE TRIGGER trg_proposal_candidates_no_delete BEFORE DELETE ON satisfy_proposal_candidates BEGIN SELECT RAISE(ABORT,'proposal_append_only'); END;

CREATE TRIGGER trg_proposal_claim_guard BEFORE UPDATE ON satisfy_proposal_rounds
WHEN NEW.status='claimed' AND NOT EXISTS (SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
 WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id AND r.id=NEW.satisfy_id
 AND s.revision=NEW.claim_revision AND NEW.claimed_at<NEW.expires_at
 AND r.status='running' AND NEW.claimed_at<s.deadline_at
 AND s.attempts_used+s.attempts_reserved<s.max_attempts
 AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
 AND s.stored_used+s.stored_reserved<s.max_stored_bytes
 AND json_extract(r.request_json,'$.source.archive_bytes')>0
 AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes
 AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
  WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
    AND (r2.status='stopped' OR a.status IN ('pending','claimed') OR (a.status='unknown' AND a.unknown_resolved_at IS NULL)))
 AND NOT EXISTS (SELECT 1 FROM satisfy_generations g WHERE g.owner_user_id=s.owner_user_id AND g.search_id=s.search_id)
 AND NOT EXISTS (SELECT 1 FROM json_each(s.frozen_json,'$.candidates') c WHERE json_extract(c.value,'$.effects') NOT IN ('pure','idempotent'))
)
BEGIN SELECT RAISE(ABORT,'proposal_stale'); END;

CREATE TRIGGER trg_proposal_complete_candidates AFTER UPDATE ON satisfy_proposal_rounds
WHEN NEW.status='completed' BEGIN
 INSERT INTO satisfy_proposal_candidates(owner_user_id,search_id,round_seq,ordinal,proposal_id,outcome,derivation_ref,capsule_toml,rejection_code,outcome_json,created_at)
 SELECT NEW.owner_user_id,NEW.search_id,NEW.round_seq,CAST(j.key AS INTEGER),json_extract(j.value,'$.proposal_id'),json_extract(j.value,'$.status'),
 json_extract(j.value,'$.derivation_ref'),json_extract(j.value,'$.capsule_toml'),json_extract(j.value,'$.code'),j.value,NEW.completed_at
 FROM json_each(NEW.validator_json) j;
END;

CREATE TRIGGER trg_proposal_complete_provider_call AFTER UPDATE ON satisfy_proposal_rounds
WHEN NEW.provider_call_json IS NOT NULL
BEGIN
  INSERT INTO satisfy_proposal_provider_calls(owner_user_id, search_id, round_seq, call_json, completed_at)
  VALUES (NEW.owner_user_id, NEW.search_id, NEW.round_seq, NEW.provider_call_json, NEW.completed_at);
END;

CREATE TRIGGER trg_proposal_completion_guard BEFORE UPDATE ON satisfy_proposal_rounds
WHEN NEW.status IN ('completed','provider_error','timeout') AND NOT EXISTS (SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
 WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id AND r.id=NEW.satisfy_id
 AND s.revision=NEW.completion_revision AND NEW.completed_at>=OLD.opened_at
 AND ((NEW.status='timeout' AND NEW.completed_at>=OLD.expires_at)
 OR (OLD.status='claimed' AND NEW.completion_revision=OLD.claim_revision+1 AND NEW.completed_at>=OLD.claimed_at AND NEW.completed_at<OLD.expires_at

 AND r.status='running' AND NEW.completed_at<s.deadline_at
 AND s.attempts_used+s.attempts_reserved<s.max_attempts
 AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
 AND s.stored_used+s.stored_reserved<s.max_stored_bytes
 AND json_extract(r.request_json,'$.source.archive_bytes')>0
 AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes
 AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
  WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
    AND (r2.status='stopped' OR a.status IN ('pending','claimed') OR (a.status='unknown' AND a.unknown_resolved_at IS NULL)))
 AND NOT EXISTS (SELECT 1 FROM satisfy_generations g WHERE g.owner_user_id=s.owner_user_id AND g.search_id=s.search_id)
 AND NOT EXISTS (SELECT 1 FROM json_each(s.frozen_json,'$.candidates') c WHERE json_extract(c.value,'$.effects') NOT IN ('pure','idempotent'))
)))
BEGIN SELECT RAISE(ABORT,'proposal_stale'); END;

CREATE TRIGGER trg_proposal_open_guard BEFORE INSERT ON satisfy_proposal_rounds
WHEN NEW.status!='open' OR NOT EXISTS (SELECT 1 FROM runtime_network_searches s JOIN satisfy_requests r ON r.requested_by_user_id=s.owner_user_id AND r.search_id=s.search_id
 WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id AND r.id=NEW.satisfy_id
 AND s.revision=NEW.search_revision
 AND NEW.round_seq<=coalesce(json_extract(s.frozen_json,'$.policy.exploration.formation.max_rounds'),1)
 AND NEW.round_seq=(SELECT count(*)+1 FROM satisfy_proposal_rounds p WHERE p.owner_user_id=NEW.owner_user_id AND p.search_id=NEW.search_id)
 AND NOT EXISTS(SELECT 1 FROM satisfy_proposal_rounds p WHERE p.owner_user_id=NEW.owner_user_id AND p.search_id=NEW.search_id AND p.status IN ('open','claimed'))
 AND (json_extract(s.frozen_json,'$.policy.exploration') IS NULL OR NEW.round_seq<=json_extract(s.frozen_json,'$.policy.exploration.max_provider_calls'))
 AND json_extract(s.frozen_json,'$.policy.network')='denied'
 AND json_extract(s.frozen_json,'$.initial_source.closure_ref')=json_extract(r.request_json,'$.source.closure_ref')
 AND json_extract(s.frozen_json,'$.initial_source.archive_digest')=json_extract(r.request_json,'$.source.archive_digest')
 AND NEW.expires_at<=s.deadline_at
 AND julianday(NEW.expires_at)-julianday(NEW.opened_at)<=coalesce(json_extract(s.frozen_json,'$.policy.exploration.reasoning.round_timeout_ms'),json_extract(s.frozen_json,'$.policy.proposal.policy.timeout_ms'))/86400000.0+0.00000001

 AND r.status='running' AND NEW.opened_at<s.deadline_at
 AND s.attempts_used+s.attempts_reserved<s.max_attempts
 AND s.expanded_used+s.expanded_reserved<s.max_expanded_bytes
 AND s.stored_used+s.stored_reserved<s.max_stored_bytes
 AND json_extract(r.request_json,'$.source.archive_bytes')>0
 AND s.transfer_used+s.transfer_reserved+json_extract(r.request_json,'$.source.archive_bytes')<=s.max_transfer_bytes
 AND NOT EXISTS (SELECT 1 FROM satisfy_requests r2 LEFT JOIN satisfy_attempts a ON a.satisfy_id=r2.id
  WHERE r2.requested_by_user_id=s.owner_user_id AND r2.search_id=s.search_id
    AND (r2.status='stopped' OR a.status IN ('pending','claimed') OR (a.status='unknown' AND a.unknown_resolved_at IS NULL)))
 AND NOT EXISTS (SELECT 1 FROM satisfy_generations g WHERE g.owner_user_id=s.owner_user_id AND g.search_id=s.search_id)
 AND NOT EXISTS (SELECT 1 FROM json_each(s.frozen_json,'$.candidates') c WHERE json_extract(c.value,'$.effects') NOT IN ('pure','idempotent'))
)
BEGIN SELECT RAISE(IGNORE);
END;

CREATE TRIGGER trg_proposal_open_revision AFTER INSERT ON satisfy_proposal_rounds BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_proposal_pre_dispatch_insert_guard
 BEFORE INSERT ON satisfy_proposal_rounds
 WHEN NEW.pre_dispatch_error IS NOT NULL
 BEGIN SELECT RAISE(ABORT,'proposal_stale'); END;

CREATE TRIGGER trg_proposal_pre_dispatch_update_guard
 BEFORE UPDATE ON satisfy_proposal_rounds
 WHEN NEW.pre_dispatch_error IS NOT NULL AND (
   OLD.status!='claimed' OR OLD.pre_dispatch_error IS NOT NULL
   OR NEW.status!='provider_error' OR NEW.error_class!='provider_error'
   OR NEW.raw_output_base64 IS NOT NULL OR NEW.raw_output_digest IS NOT NULL
   OR NEW.raw_output_bytes IS NOT NULL OR NEW.provenance_json IS NOT NULL
   OR NEW.validator_json IS NOT NULL OR NEW.provider_call_json IS NOT NULL
   OR NOT EXISTS(SELECT 1 FROM runtime_network_searches s
     WHERE s.owner_user_id=NEW.owner_user_id AND s.search_id=NEW.search_id
     AND json_type(s.frozen_json,'$.policy.exploration.reasoning')='object')
 )
 BEGIN SELECT RAISE(ABORT,'proposal_stale'); END;

CREATE TRIGGER trg_proposal_provider_call_insert_guard BEFORE INSERT ON satisfy_proposal_provider_calls
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM satisfy_proposal_rounds r WHERE r.owner_user_id = NEW.owner_user_id
      AND r.search_id = NEW.search_id AND r.round_seq = NEW.round_seq
      AND r.status IN ('completed','provider_error','timeout') AND r.claimed_at IS NOT NULL
      AND r.provider_call_json = NEW.call_json AND r.completed_at = NEW.completed_at
  ) THEN RAISE(ABORT, 'proposal_provider_call_refused') END;
END;

CREATE TRIGGER trg_proposal_provider_call_no_delete BEFORE DELETE ON satisfy_proposal_provider_calls
BEGIN SELECT RAISE(ABORT, 'proposal_append_only'); END;

CREATE TRIGGER trg_proposal_provider_call_write_once BEFORE UPDATE ON satisfy_proposal_provider_calls
BEGIN SELECT RAISE(ABORT, 'proposal_write_once'); END;

CREATE TRIGGER trg_proposal_rounds_no_delete BEFORE DELETE ON satisfy_proposal_rounds BEGIN SELECT RAISE(ABORT,'proposal_append_only'); END;

CREATE TRIGGER trg_proposal_transition_guard BEFORE UPDATE ON satisfy_proposal_rounds
WHEN OLD.status NOT IN ('open','claimed') OR NEW.status='open'
 OR NEW.owner_user_id IS NOT OLD.owner_user_id OR NEW.search_id IS NOT OLD.search_id OR NEW.round_seq IS NOT OLD.round_seq
 OR NEW.satisfy_id IS NOT OLD.satisfy_id OR NEW.search_revision IS NOT OLD.search_revision
 OR NEW.opened_at IS NOT OLD.opened_at OR NEW.expires_at IS NOT OLD.expires_at
 OR (NEW.status='claimed' AND (OLD.status!='open' OR NEW.claim_revision!=OLD.search_revision+1))
 OR (NEW.status!='claimed' AND (NEW.claimed_at IS NOT OLD.claimed_at OR NEW.claim_revision IS NOT OLD.claim_revision OR NEW.claimant_id IS NOT OLD.claimant_id OR NEW.fence IS NOT OLD.fence))
 OR (OLD.status='open' AND NEW.status NOT IN ('claimed','timeout'))
BEGIN SELECT RAISE(ABORT,'proposal_stale'); END;

CREATE TRIGGER trg_proposal_update_revision AFTER UPDATE ON satisfy_proposal_rounds BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE owner_user_id=NEW.owner_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_retained_registration_immutable BEFORE UPDATE ON formation_retained_registrations
BEGIN SELECT RAISE(ABORT,'retained_registration_immutable'); END;

CREATE TRIGGER trg_retained_registration_scope BEFORE INSERT ON formation_retained_registrations
WHEN (NEW.source_instance_id IS NULL) = (NEW.source_result_ref IS NULL)
 OR NOT EXISTS (
 SELECT 1 FROM runtime_network_retained t
 JOIN satisfy_attempts a ON a.id=NEW.attempt_id AND a.id=t.creation_attempt_id
 JOIN formation_exploration_submissions e ON e.attempt_id=a.id AND e.owner_user_id=NEW.owner_user_id AND e.search_id=NEW.search_id
 JOIN runtime_network_searches search ON search.owner_user_id=NEW.owner_user_id AND search.search_id=NEW.search_id
 JOIN compute_schemas registered_schema ON registered_schema.id=NEW.compute_schema_id
 WHERE t.id=NEW.retained_id AND t.owner_user_id=NEW.owner_user_id AND t.status='ready'
 AND a.status='pass' AND json_extract(a.result_json,'$.attestation.candidate_stop')='confirmed'
 AND json_extract(a.result_json,'$.formation_attempt.outcomes.cleanup.state') IN ('succeeded','not_applicable')
 AND (
  (NEW.source_instance_id IS NOT NULL AND EXISTS (
   SELECT 1 FROM compute_instances i JOIN compute_schemas source_schema ON source_schema.id=i.current_schema_id
   JOIN formation_results source_result ON source_result.compute_schema_id=source_schema.id
   WHERE i.id=NEW.source_instance_id AND i.owner_user_id=NEW.owner_user_id AND i.status='active'
   AND registered_schema.compute_id=source_schema.compute_id
   AND registered_schema.capsule_revision_id=source_schema.capsule_revision_id
   AND registered_schema.source_result_ref IS NULL
   AND source_result.source_closure_ref=json_extract(search.frozen_json,'$.initial_source.closure_ref')
  )) OR
  (NEW.source_result_ref IS NOT NULL AND EXISTS (
   SELECT 1 FROM formation_source_results r JOIN computes c ON c.id=registered_schema.compute_id
   WHERE r.result_ref=NEW.source_result_ref AND r.owner_user_id=NEW.owner_user_id
   AND r.search_id=NEW.search_id AND r.attempt_id=NEW.attempt_id AND r.retained_id=NEW.retained_id
   AND registered_schema.source_result_ref=r.result_ref AND registered_schema.capsule_revision_id IS NULL
   AND c.owner_user_id=NEW.owner_user_id
  ))
 )
)
BEGIN SELECT RAISE(ABORT,'retained_registration_scope'); END;

CREATE TRIGGER trg_rn_attempt_transitions
  BEFORE UPDATE OF status ON satisfy_attempts
  WHEN (OLD.status = 'pending' AND NEW.status NOT IN ('pending', 'claimed', 'expired'))
    OR (OLD.status = 'claimed'
      AND NEW.status NOT IN ('claimed', 'pass', 'fail', 'inconclusive', 'unknown'))
BEGIN
  SELECT RAISE(ABORT, 'an attempt settles only from pending or claimed');
END;

CREATE TRIGGER trg_rn_build_chunk_assignment BEFORE INSERT ON runtime_network_build_record_chunks BEGIN
  SELECT RAISE(ABORT, 'build_record_attempt_authority') WHERE NOT EXISTS (
    SELECT 1 FROM runtime_network_build_records b JOIN satisfy_attempts a ON a.id=b.creation_attempt_id
      JOIN satisfy_requests r ON r.id=a.satisfy_id
    WHERE b.id=NEW.record_id AND b.status='pending' AND a.status='claimed'
      AND a.fence=b.creation_fence AND r.requested_by_user_id=b.owner_user_id AND r.status='running'
  );
END;

CREATE TRIGGER trg_rn_build_chunk_identity BEFORE UPDATE OF record_id, content_ref, declared_bytes, object_key
ON runtime_network_build_record_chunks BEGIN SELECT RAISE(ABORT, 'build_record_chunk_identity_frozen'); END;

CREATE TRIGGER trg_rn_build_chunk_uploaded BEFORE UPDATE ON runtime_network_build_record_chunks WHEN OLD.status='uploaded'
BEGIN SELECT RAISE(ABORT, 'build_record_chunk_immutable'); END;

CREATE TRIGGER trg_rn_build_record_authority BEFORE INSERT ON runtime_network_build_records BEGIN
  SELECT RAISE(ABORT, 'build_record_owner_quota') WHERE
    (SELECT count(*) FROM runtime_network_build_records WHERE owner_user_id=NEW.owner_user_id) >= 32 OR
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_build_records WHERE owner_user_id=NEW.owner_user_id)
      + (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_retained WHERE owner_user_id=NEW.owner_user_id)
      + NEW.declared_bytes > 2147483648;
  SELECT RAISE(ABORT, 'build_record_attempt_authority') WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id=a.satisfy_id
    WHERE a.id=NEW.creation_attempt_id AND a.fence=NEW.creation_fence AND a.status='claimed'
      AND r.requested_by_user_id=NEW.owner_user_id AND r.status='running'
      AND a.derivation_ref=NEW.derivation_ref
      AND a.reserved_stored_bytes >= NEW.declared_bytes
        + (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_retained WHERE creation_attempt_id=a.id)
  );
END;

CREATE TRIGGER trg_rn_build_record_identity BEFORE UPDATE OF
  owner_user_id, record_ref, manifest_json, creation_attempt_id, creation_fence,
  derivation_ref, contract_ref, declared_bytes, expires_at ON runtime_network_build_records
BEGIN SELECT RAISE(ABORT, 'build_record_identity_frozen'); END;

CREATE TRIGGER trg_rn_build_record_ready BEFORE UPDATE ON runtime_network_build_records WHEN OLD.status='ready'
BEGIN SELECT RAISE(ABORT, 'build_record_ready_immutable'); END;

CREATE TRIGGER trg_rn_build_record_ready_fence BEFORE UPDATE OF status ON runtime_network_build_records WHEN NEW.status='ready'
BEGIN
  SELECT RAISE(ABORT, 'build_record_attempt_authority') WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id=a.satisfy_id
    WHERE a.id=NEW.creation_attempt_id AND a.fence=NEW.creation_fence AND a.status='claimed'
      AND r.requested_by_user_id=NEW.owner_user_id AND r.status='running'
  );
  SELECT RAISE(ABORT, 'build_record_chunks_incomplete') WHERE
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_build_record_chunks
      WHERE record_id=NEW.id AND status='uploaded') != NEW.declared_bytes;
END;

CREATE TRIGGER trg_rn_build_record_settlement BEFORE UPDATE OF charged_stored_bytes ON satisfy_attempts
WHEN NEW.charged_stored_bytes IS NOT NULL BEGIN
  SELECT RAISE(ABORT, 'build_record_storage_charge') WHERE NEW.charged_stored_bytes <
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_build_records WHERE creation_attempt_id=NEW.id);
END;

CREATE TRIGGER trg_rn_charge_once
  BEFORE UPDATE OF charged_expanded_bytes, charged_stored_bytes ON satisfy_attempts
  WHEN NOT (OLD.status = 'claimed' AND NEW.status IN ('pass', 'fail', 'inconclusive')
    AND OLD.charged_expanded_bytes IS NULL AND OLD.charged_stored_bytes IS NULL)
BEGIN
  SELECT RAISE(ABORT, 'an attempt is charged once, by its known result');
END;

CREATE TRIGGER trg_rn_claim_before_deadline
  BEFORE UPDATE OF status ON satisfy_attempts
  WHEN OLD.status = 'pending' AND NEW.status = 'claimed'
BEGIN
  SELECT RAISE(IGNORE) WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_requests r JOIN runtime_network_searches s
        ON s.owner_user_id = r.requested_by_user_id AND s.search_id = r.search_id
      WHERE r.id = NEW.satisfy_id AND NEW.claimed_at IS NOT NULL
        AND NEW.claimed_at < s.deadline_at
  );
END;

CREATE TRIGGER trg_rn_claim_charges
  AFTER UPDATE OF status ON satisfy_attempts
  WHEN OLD.status = 'pending' AND NEW.status = 'claimed'
BEGIN
  UPDATE runtime_network_searches SET
    attempts_reserved = attempts_reserved - 1,
    attempts_used = attempts_used + 1,
    transfer_reserved = transfer_reserved - NEW.reserved_transfer_bytes,
    transfer_used = transfer_used + NEW.reserved_transfer_bytes
  WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id
      AND r.requested_by_user_id = runtime_network_searches.owner_user_id
      AND r.search_id = runtime_network_searches.search_id
  );
END;

CREATE TRIGGER trg_rn_reservation_fixed
  BEFORE UPDATE OF reserved_transfer_bytes, reserved_expanded_bytes, reserved_stored_bytes
  ON satisfy_attempts
BEGIN
  SELECT RAISE(ABORT, 'an attempt reservation is fixed at issue');
END;

CREATE TRIGGER trg_rn_result_settles
  AFTER UPDATE OF status ON satisfy_attempts
  WHEN OLD.status = 'claimed' AND NEW.status IN ('pass', 'fail', 'inconclusive', 'unknown')
BEGIN
  UPDATE runtime_network_searches SET
    expanded_reserved = expanded_reserved - NEW.reserved_expanded_bytes,
    expanded_used = expanded_used + CASE WHEN NEW.status = 'unknown' THEN NEW.reserved_expanded_bytes
      ELSE COALESCE(MIN(NEW.charged_expanded_bytes, NEW.reserved_expanded_bytes),
        NEW.reserved_expanded_bytes) END ,
    stored_reserved = stored_reserved - NEW.reserved_stored_bytes,
    stored_used = stored_used + CASE WHEN NEW.status = 'unknown' THEN NEW.reserved_stored_bytes
      ELSE COALESCE(MIN(NEW.charged_stored_bytes, NEW.reserved_stored_bytes),
        NEW.reserved_stored_bytes) END
  WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id
      AND r.requested_by_user_id = runtime_network_searches.owner_user_id
      AND r.search_id = runtime_network_searches.search_id
  );
END;

CREATE TRIGGER trg_rn_retained_build_budget BEFORE INSERT ON runtime_network_retained BEGIN
  SELECT RAISE(ABORT, 'build_record_stored_budget') WHERE
    NEW.declared_bytes + (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_build_records
      WHERE creation_attempt_id=NEW.creation_attempt_id) >
        (SELECT reserved_stored_bytes FROM satisfy_attempts WHERE id=NEW.creation_attempt_id);
  SELECT RAISE(ABORT, 'retained_owner_quota') WHERE
    NEW.declared_bytes + (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_build_records
      WHERE owner_user_id=NEW.owner_user_id)
      + (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_retained WHERE owner_user_id=NEW.owner_user_id) > 2147483648;
  SELECT RAISE(ABORT, 'build_record_not_ready') WHERE NEW.build_record_ref IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM runtime_network_build_records b WHERE b.owner_user_id=NEW.owner_user_id
      AND b.record_ref=NEW.build_record_ref AND b.creation_attempt_id=NEW.creation_attempt_id
      AND b.creation_fence=NEW.creation_fence AND b.derivation_ref=NEW.derivation_ref
      AND b.contract_ref=NEW.contract_ref AND b.status='ready'
  );
END;

CREATE TRIGGER trg_rn_retained_build_record_frozen BEFORE UPDATE OF build_record_ref ON runtime_network_retained
BEGIN SELECT RAISE(ABORT, 'retained_identity_frozen'); END;

CREATE TRIGGER trg_rn_retained_identity_frozen
BEFORE UPDATE OF owner_user_id, retained_ref, descriptor_json, content_ref, declared_bytes, expanded_bytes,
 creation_attempt_id, creation_fence, derivation_ref, contract_ref, object_key, expires_at ON runtime_network_retained
BEGIN SELECT RAISE(ABORT, 'retained_identity_frozen'); END;

CREATE TRIGGER trg_rn_retained_publication_fence BEFORE UPDATE OF status ON runtime_network_retained
WHEN NEW.status='ready'
BEGIN
  SELECT RAISE(ABORT, 'retained_attempt_authority') WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id=a.satisfy_id
    WHERE a.id=NEW.creation_attempt_id AND a.fence=NEW.creation_fence AND a.status='claimed'
      AND r.requested_by_user_id=NEW.owner_user_id AND r.status='running'
  );
END;

CREATE TRIGGER trg_rn_retained_quota BEFORE INSERT ON runtime_network_retained BEGIN
  SELECT RAISE(ABORT, 'retained_owner_quota') WHERE
    (SELECT count(*) FROM runtime_network_retained WHERE owner_user_id=NEW.owner_user_id) >= 32 OR
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_retained WHERE owner_user_id=NEW.owner_user_id) + NEW.declared_bytes > 2147483648;
  SELECT RAISE(ABORT, 'retained_attempt_authority') WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id=a.satisfy_id
    WHERE a.id=NEW.creation_attempt_id AND a.fence=NEW.creation_fence AND a.status='claimed'
      AND r.requested_by_user_id=NEW.owner_user_id AND r.status='running'
      AND a.derivation_ref=NEW.derivation_ref AND a.reserved_stored_bytes>=NEW.declared_bytes
  );
END;

CREATE TRIGGER trg_rn_retained_ready_immutable BEFORE UPDATE ON runtime_network_retained WHEN OLD.status='ready'
BEGIN SELECT RAISE(ABORT, 'retained_ready_immutable'); END;

CREATE TRIGGER trg_rn_search_budget_frozen
  BEFORE UPDATE OF owner_user_id, search_id, budget_version, mode, created_at,
    deadline_seconds, deadline_at, max_attempts, max_transfer_bytes,
    max_expanded_bytes, max_stored_bytes
  ON runtime_network_searches
BEGIN
  SELECT RAISE(ABORT, 'search_budget_frozen');
END;

CREATE TRIGGER trg_rn_source_identity_frozen
BEFORE UPDATE OF owner_user_id, content_ref, declared_bytes, object_key, expires_at ON runtime_network_sources
BEGIN SELECT RAISE(ABORT, 'source_identity_frozen'); END;

CREATE TRIGGER trg_rn_source_quota BEFORE INSERT ON runtime_network_sources BEGIN
  SELECT RAISE(ABORT, 'source_owner_quota') WHERE
    (SELECT count(*) FROM runtime_network_sources WHERE owner_user_id=NEW.owner_user_id) >= 16 OR
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_sources WHERE owner_user_id=NEW.owner_user_id) + NEW.declared_bytes > 2147483648;
  SELECT RAISE(ABORT, 'source_pending_quota') WHERE
    (SELECT count(*) FROM runtime_network_sources WHERE owner_user_id=NEW.owner_user_id AND status != 'ready') >= 4 OR
    (SELECT coalesce(sum(declared_bytes),0) FROM runtime_network_sources WHERE owner_user_id=NEW.owner_user_id AND status != 'ready') + NEW.declared_bytes > 536870912;
END;

CREATE TRIGGER trg_rn_source_ready_immutable BEFORE UPDATE ON runtime_network_sources
WHEN OLD.status='ready'
BEGIN SELECT RAISE(ABORT, 'source_ready_immutable'); END;

CREATE TRIGGER trg_rn_ticket_reserves
  AFTER INSERT ON satisfy_attempts
  WHEN NEW.status = 'pending'
BEGIN
  UPDATE runtime_network_searches SET
    attempts_reserved = attempts_reserved + 1,
    transfer_reserved = transfer_reserved + NEW.reserved_transfer_bytes,
    expanded_reserved = expanded_reserved + NEW.reserved_expanded_bytes,
    stored_reserved = stored_reserved + NEW.reserved_stored_bytes
  WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id
      AND r.requested_by_user_id = runtime_network_searches.owner_user_id
      AND r.search_id = runtime_network_searches.search_id
  );
END;

CREATE TRIGGER trg_rn_ticket_starts_pending
  BEFORE INSERT ON satisfy_attempts
  WHEN NEW.status IS NOT 'pending'
BEGIN
  SELECT RAISE(ABORT, 'a ticket is issued pending');
END;

CREATE TRIGGER trg_rn_ticket_within_budget
  BEFORE INSERT ON satisfy_attempts
  WHEN NEW.status = 'pending'
BEGIN
  SELECT RAISE(IGNORE) WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_requests r JOIN runtime_network_searches s
        ON s.owner_user_id = r.requested_by_user_id AND s.search_id = r.search_id
      WHERE r.id = NEW.satisfy_id
        AND s.budget_version = 'ato.runtime-network.search-budget/0'
        AND NEW.created_at < s.deadline_at
        AND s.attempts_used + s.attempts_reserved + 1 <= s.max_attempts
        AND s.transfer_used + s.transfer_reserved + NEW.reserved_transfer_bytes <= s.max_transfer_bytes
        AND s.expanded_used + s.expanded_reserved + NEW.reserved_expanded_bytes <= s.max_expanded_bytes
        AND s.stored_used + s.stored_reserved + NEW.reserved_stored_bytes <= s.max_stored_bytes
  );
END;

CREATE TRIGGER trg_rn_unclaimed_releases
  AFTER UPDATE OF status ON satisfy_attempts
  WHEN OLD.status = 'pending' AND NEW.status = 'expired'
BEGIN
  UPDATE runtime_network_searches SET
    attempts_reserved = attempts_reserved - 1,
    transfer_reserved = transfer_reserved - NEW.reserved_transfer_bytes,
    expanded_reserved = expanded_reserved - NEW.reserved_expanded_bytes,
    stored_reserved = stored_reserved - NEW.reserved_stored_bytes
  WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id
      AND r.requested_by_user_id = runtime_network_searches.owner_user_id
      AND r.search_id = runtime_network_searches.search_id
  );
END;

CREATE TRIGGER trg_runtime_deleted_account_no_claim
BEFORE UPDATE OF status ON satisfy_attempts
WHEN OLD.status='pending' AND NEW.status='claimed' AND EXISTS (
  SELECT 1 FROM satisfy_requests r JOIN account_deletions d ON d.user_id=r.requested_by_user_id
  WHERE r.id=NEW.satisfy_id
)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_runtime_deleted_account_no_issue
BEFORE INSERT ON satisfy_attempts
WHEN NEW.status='pending' AND EXISTS (
  SELECT 1 FROM satisfy_requests r JOIN account_deletions d ON d.user_id=r.requested_by_user_id
  WHERE r.id=NEW.satisfy_id
)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_satisfy_attempts_resolution_once
  BEFORE UPDATE OF unknown_resolution_json, unknown_resolved_at, unknown_at, unknown_reason
  ON satisfy_attempts
  WHEN OLD.unknown_resolved_at IS NOT NULL
    OR (OLD.unknown_at IS NOT NULL
        AND (NEW.unknown_at IS NOT OLD.unknown_at OR NEW.unknown_reason IS NOT OLD.unknown_reason))
BEGIN
  SELECT RAISE(ABORT, 'an unknown attempt and its resolution are written once');
END;

CREATE TRIGGER trg_satisfy_attempts_unknown_is_history
  BEFORE UPDATE OF status ON satisfy_attempts
  WHEN OLD.status = 'unknown' AND NEW.status IS NOT 'unknown'
BEGIN
  SELECT RAISE(ABORT, 'an unknown attempt stays unknown');
END;

CREATE TRIGGER trg_satisfy_no_resolution_after_stop
  BEFORE UPDATE OF unknown_resolved_at ON satisfy_attempts
  WHEN NEW.unknown_resolved_at IS NOT NULL AND EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id AND r.status = 'stopped'
  )
BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE TRIGGER trg_satisfy_resolution_releases_request
  AFTER UPDATE OF unknown_resolved_at ON satisfy_attempts
  WHEN OLD.unknown_resolved_at IS NULL AND NEW.unknown_resolved_at IS NOT NULL
BEGIN
  UPDATE satisfy_requests SET status = 'running', updated_at = NEW.unknown_resolved_at
    WHERE id = NEW.satisfy_id AND status = 'unknown'
      AND NOT EXISTS (
        SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id = a.satisfy_id
          WHERE r.requested_by_user_id = satisfy_requests.requested_by_user_id
            AND r.search_id = satisfy_requests.search_id
            AND a.status = 'unknown' AND a.unknown_resolved_at IS NULL
      );
END;

CREATE TRIGGER trg_satisfy_search_create
  BEFORE INSERT ON satisfy_requests
BEGIN
  SELECT RAISE(ABORT, 'search_stopped') WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.requested_by_user_id = NEW.requested_by_user_id
      AND r.search_id = NEW.search_id AND r.status = 'stopped'
  );
  SELECT RAISE(ABORT, 'search_effect_unknown') WHERE EXISTS (
    SELECT 1 FROM satisfy_requests r JOIN satisfy_attempts a ON a.satisfy_id = r.id
      WHERE r.requested_by_user_id = NEW.requested_by_user_id AND r.search_id = NEW.search_id
        AND a.status = 'unknown' AND a.unknown_resolved_at IS NULL
  );
  SELECT RAISE(ABORT, 'search_budget_mismatch') WHERE NOT EXISTS (
    SELECT 1 FROM runtime_network_searches s
      WHERE s.owner_user_id = NEW.requested_by_user_id AND s.search_id = NEW.search_id
        AND s.budget_version = 'ato.runtime-network.search-budget/0'
        AND json_valid(NEW.request_json)
        AND s.mode IS json_extract(NEW.request_json, '$.budget.mode')
        AND s.max_attempts IS json_extract(NEW.request_json, '$.budget.max_attempts')
        AND s.deadline_seconds IS json_extract(NEW.request_json, '$.budget.deadline_seconds')
        AND s.max_transfer_bytes IS json_extract(NEW.request_json, '$.budget.max_transfer_bytes')
        AND s.max_expanded_bytes IS json_extract(NEW.request_json, '$.budget.max_expanded_bytes')
        AND s.max_stored_bytes IS json_extract(NEW.request_json, '$.budget.max_stored_bytes')
  );
  SELECT RAISE(ABORT, 'search_deadline_exceeded') WHERE EXISTS (
    SELECT 1 FROM runtime_network_searches s
      WHERE s.owner_user_id = NEW.requested_by_user_id AND s.search_id = NEW.search_id
        AND NEW.created_at >= s.deadline_at
  );
END;

CREATE TRIGGER trg_satisfy_stopped_is_terminal
  BEFORE UPDATE ON satisfy_requests
  WHEN OLD.status = 'stopped'
BEGIN
  SELECT RAISE(ABORT, 'search_stopped');
END;

CREATE TRIGGER trg_satisfy_terminal_attempt_no_reclaim
  BEFORE UPDATE OF status ON satisfy_attempts
  WHEN NEW.status = 'claimed'
    AND OLD.status IN ('expired', 'pass', 'fail', 'inconclusive')
BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE TRIGGER trg_satisfy_ticket_claim
  BEFORE UPDATE OF status ON satisfy_attempts
  WHEN NEW.status = 'claimed' AND OLD.status = 'pending'
BEGIN
  SELECT RAISE(IGNORE) WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id AND r.status = 'running'
      AND NOT EXISTS (
        SELECT 1 FROM satisfy_requests s LEFT JOIN satisfy_attempts a ON a.satisfy_id = s.id
          WHERE s.requested_by_user_id = r.requested_by_user_id AND s.search_id = r.search_id
            AND (s.status = 'stopped' OR (a.status = 'unknown' AND a.unknown_resolved_at IS NULL))
      )
  );
END;

CREATE TRIGGER trg_satisfy_ticket_issue
  BEFORE INSERT ON satisfy_attempts
  WHEN NEW.status = 'pending'
BEGIN
  SELECT RAISE(IGNORE) WHERE NOT EXISTS (
    SELECT 1 FROM satisfy_requests r WHERE r.id = NEW.satisfy_id AND r.status = 'running'
      AND NOT EXISTS (
        SELECT 1 FROM satisfy_requests s LEFT JOIN satisfy_attempts a ON a.satisfy_id = s.id
          WHERE s.requested_by_user_id = r.requested_by_user_id AND s.search_id = r.search_id
            AND (s.status = 'stopped' OR (a.status = 'unknown' AND a.unknown_resolved_at IS NULL))
      )
  );
END;

CREATE TRIGGER trg_satisfy_unknown_blocks_transition
  BEFORE UPDATE OF status ON satisfy_requests
  WHEN NEW.status NOT IN ('unknown', 'stopped')
    AND EXISTS (SELECT 1 FROM satisfy_attempts a JOIN satisfy_requests r ON r.id = a.satisfy_id
      WHERE r.requested_by_user_id = NEW.requested_by_user_id AND r.search_id = NEW.search_id
        AND a.status = 'unknown' AND a.unknown_resolved_at IS NULL)
BEGIN
  SELECT RAISE(IGNORE);
END;

CREATE TRIGGER trg_satisfy_unknown_holds_request
  AFTER UPDATE OF status ON satisfy_attempts
  WHEN NEW.status = 'unknown' AND OLD.status != 'unknown'
BEGIN
  UPDATE satisfy_requests SET status = 'unknown', updated_at = NEW.unknown_at
    WHERE id = NEW.satisfy_id AND status = 'running';
END;

CREATE TRIGGER trg_search_action_cas BEFORE INSERT ON satisfy_attempts
WHEN NEW.search_revision IS NOT NULL AND NEW.search_revision IS NOT (
 SELECT s.revision FROM runtime_network_searches s JOIN satisfy_requests r ON r.search_id=s.search_id AND r.requested_by_user_id=s.owner_user_id WHERE r.id=NEW.satisfy_id)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_search_action_placement BEFORE INSERT ON satisfy_attempts
WHEN NEW.search_revision IS NOT NULL AND NOT EXISTS (
 SELECT 1 FROM runtime_environments e
 JOIN runner_devices d ON d.id=e.runtime_id
 JOIN runtime_availability v ON v.runtime_id=e.runtime_id
 WHERE e.runtime_id=NEW.runtime_id AND e.environment_id=NEW.environment_id
  AND e.current_facts_ref=NEW.capability_profile_ref
  AND d.status!='revoked' AND d.drained_at IS NULL
  AND v.health='ok' AND v.current_slots<v.capacity
  AND julianday(NEW.created_at)-julianday(v.observed_at)<=60.0/86400)
BEGIN SELECT RAISE(IGNORE); END;

CREATE TRIGGER trg_search_attempt_insert_revision AFTER INSERT ON satisfy_attempts BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE (owner_user_id,search_id)=(SELECT requested_by_user_id,search_id FROM satisfy_requests WHERE id=NEW.satisfy_id);
END;

CREATE TRIGGER trg_search_attempt_update_revision AFTER UPDATE ON satisfy_attempts BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE (owner_user_id,search_id)=(SELECT requested_by_user_id,search_id FROM satisfy_requests WHERE id=NEW.satisfy_id);
END;

CREATE TRIGGER trg_search_frozen_once BEFORE UPDATE OF frozen_json ON runtime_network_searches
WHEN OLD.frozen_json IS NOT NULL AND NEW.frozen_json IS NOT OLD.frozen_json
BEGIN SELECT RAISE(ABORT,'search_identity_frozen'); END;

CREATE TRIGGER trg_search_owner_cancel_pending
AFTER UPDATE OF status ON satisfy_requests
WHEN OLD.status!='stopped' AND NEW.status='stopped'
BEGIN
 UPDATE satisfy_attempts SET status='expired',finished_at=NEW.updated_at
 WHERE status='pending' AND satisfy_id IN (
   SELECT id FROM satisfy_requests WHERE requested_by_user_id=NEW.requested_by_user_id AND search_id=NEW.search_id);
END;

CREATE TRIGGER trg_search_request_identity BEFORE INSERT ON satisfy_requests
WHEN EXISTS (SELECT 1 FROM runtime_network_searches s WHERE s.owner_user_id=NEW.requested_by_user_id AND s.search_id=NEW.search_id AND s.frozen_json IS NOT NULL AND s.frozen_json IS NOT json_extract(NEW.request_json,'$.search_frozen'))
BEGIN SELECT RAISE(ABORT,'search_identity_frozen'); END;

CREATE TRIGGER trg_search_request_revision AFTER UPDATE OF status ON satisfy_requests BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE owner_user_id=NEW.requested_by_user_id AND search_id=NEW.search_id;
END;

CREATE TRIGGER trg_search_retained_revision AFTER UPDATE OF status ON runtime_network_retained WHEN NEW.status='ready' BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE (owner_user_id,search_id)=(SELECT r.requested_by_user_id,r.search_id FROM satisfy_requests r JOIN satisfy_attempts a ON a.satisfy_id=r.id WHERE a.id=NEW.creation_attempt_id);
END;

CREATE TRIGGER trg_search_route_revision AFTER INSERT ON verified_routes BEGIN
 UPDATE runtime_network_searches SET revision=revision+1 WHERE (owner_user_id,search_id)=(SELECT requested_by_user_id,search_id FROM satisfy_requests WHERE id=NEW.satisfy_id);
END;

CREATE TRIGGER trg_source_materializations_immutable
  BEFORE UPDATE ON source_materializations
BEGIN
  SELECT RAISE(ABORT, 'source_materializations is insert-only');
END;

CREATE TRIGGER trg_source_materializations_no_delete
  BEFORE DELETE ON source_materializations
BEGIN
  SELECT RAISE(ABORT, 'source_materializations rows are never deleted');
END;

CREATE TRIGGER trg_source_result_immutable BEFORE UPDATE ON formation_source_results
BEGIN SELECT RAISE(ABORT,'source_result_immutable'); END;

CREATE TRIGGER trg_source_result_scope BEFORE INSERT ON formation_source_results
WHEN NOT EXISTS (
 SELECT 1 FROM runtime_network_searches search
 JOIN formation_exploration_submissions e ON e.owner_user_id=search.owner_user_id AND e.search_id=search.search_id
 JOIN satisfy_attempts a ON a.id=e.attempt_id AND a.satisfy_id=e.satisfy_id
 JOIN satisfy_requests request ON request.id=a.satisfy_id AND request.requested_by_user_id=search.owner_user_id AND request.search_id=search.search_id
 JOIN runtime_network_retained t ON t.creation_attempt_id=a.id AND t.owner_user_id=search.owner_user_id
 JOIN runtime_capability_profiles p ON p.facts_ref=a.capability_profile_ref
 WHERE search.owner_user_id=NEW.owner_user_id AND search.search_id=NEW.search_id
 AND e.attempt_id=NEW.attempt_id AND e.derivation_ref=NEW.derivation_ref
 AND a.status='pass' AND a.runtime_id=NEW.runtime_id AND a.environment_id=NEW.environment_id
 AND a.capability_profile_ref=NEW.capability_profile_ref AND t.id=NEW.retained_id
 AND t.retained_ref=NEW.retained_ref AND t.status='ready'
 AND json_extract(a.result_json,'$.retained_ref')=NEW.retained_ref
 AND json_extract(a.result_json,'$.attestation.candidate_stop')='confirmed'
 AND json_extract(a.result_json,'$.formation_attempt.outcomes.cleanup.state') IN ('succeeded','not_applicable')
 AND json_extract(search.frozen_json,'$.initial_source.closure_ref')=NEW.source_closure_ref
 AND json_extract(search.frozen_json,'$.contract_ref')=NEW.contract_ref
 AND json_extract(NEW.result_json,'$.schema')='ato.formation-source-result/1'
 AND json_extract(NEW.result_json,'$.owner_scope')=NEW.owner_user_id
 AND json_extract(NEW.result_json,'$.search_id')=NEW.search_id
 AND json_extract(NEW.result_json,'$.attempt_id')=NEW.attempt_id
 AND json_extract(NEW.result_json,'$.source_closure_ref')=NEW.source_closure_ref
 AND json_extract(NEW.result_json,'$.contract_ref')=NEW.contract_ref
 AND json_extract(NEW.result_json,'$.derivation_ref')=NEW.derivation_ref
 AND json_extract(NEW.result_json,'$.retained_ref')=NEW.retained_ref
 AND json_extract(NEW.result_json,'$.runtime_id')=NEW.runtime_id
 AND json_extract(NEW.result_json,'$.environment_id')=NEW.environment_id
 AND json_extract(NEW.result_json,'$.capability_profile_ref')=NEW.capability_profile_ref
 AND json_extract(NEW.result_json,'$.target_triple')=NEW.target_triple
)
BEGIN SELECT RAISE(ABORT,'source_result_scope'); END;

CREATE TRIGGER trg_source_revisions_immutable
BEFORE UPDATE ON source_revisions
BEGIN
  SELECT RAISE(ABORT, 'source_revisions is insert-only');
END;

CREATE TRIGGER trg_source_revisions_no_delete
BEFORE DELETE ON source_revisions
BEGIN
  SELECT RAISE(ABORT, 'source_revisions rows are never deleted');
END;

CREATE TRIGGER trg_source_schema_basis_insert BEFORE INSERT ON compute_schemas
WHEN (NEW.capsule_revision_id IS NULL) = (NEW.source_result_ref IS NULL)
 OR (NEW.source_result_ref IS NOT NULL AND NOT EXISTS (
   SELECT 1 FROM formation_source_results r JOIN computes c ON c.id=NEW.compute_id
   WHERE r.result_ref=NEW.source_result_ref AND r.owner_user_id=c.owner_user_id
 ))
BEGIN SELECT RAISE(ABORT,'source_schema_basis'); END;

CREATE TRIGGER trg_source_schema_basis_update BEFORE UPDATE OF capsule_revision_id,source_result_ref ON compute_schemas
WHEN NEW.capsule_revision_id IS NOT OLD.capsule_revision_id OR NEW.source_result_ref IS NOT OLD.source_result_ref
BEGIN SELECT RAISE(ABORT,'source_schema_basis_immutable'); END;

CREATE TRIGGER trg_source_schema_no_ordinary_lease BEFORE INSERT ON runner_leases
WHEN json_extract(NEW.command_json,'$.kind')='runtime_launch'
 AND EXISTS (
  SELECT 1 FROM compute_instances i JOIN compute_schemas s ON s.id=i.current_schema_id
  WHERE s.source_result_ref IS NOT NULL AND (i.id=json_extract(NEW.command_json,'$.compute_instance_id')
    OR EXISTS (SELECT 1 FROM compute_instance_runs r WHERE r.run_id=NEW.run_id AND r.compute_instance_id=i.id AND r.compute_schema_id=s.id))
 )
BEGIN SELECT RAISE(ABORT,'source_result_functional_only'); END;

CREATE VIEW instance_operation_commit_authority AS
 SELECT v.id FROM instance_operation_invocations v
 JOIN compute_instances i ON i.id=v.instance_id
 JOIN compute_operation_catalogs catalog ON catalog.schema_id=i.current_schema_id
 LEFT JOIN instance_operation_grants g ON g.id=v.grant_id
 LEFT JOIN mcp_oauth_connections c ON c.id=g.connection_id
 WHERE i.status='active'
 AND i.current_schema_id=v.schema_id AND catalog.catalog_ref=v.catalog_ref
 AND v.expires_at>unixepoch()
 AND (
   i.owner_user_id=v.user_id
   OR (
     v.grant_id IS NULL
     AND v.principal_scope='human:'||v.user_id
     AND v.actor_ref='actor:human:'||v.user_id
     AND EXISTS (
       SELECT 1 FROM compute_instance_members m
       WHERE m.instance_id=i.id AND m.user_id=v.user_id
         AND m.role IN ('owner','editor')
     )
   )
 )
 AND (
   (v.grant_id IS NULL AND v.principal_scope='human:'||v.user_id)
   OR (
     g.instance_id=v.instance_id AND v.principal_scope='connection:'||g.connection_id
     AND g.revoked_at IS NULL AND g.expires_at>unixepoch()
     AND g.schema_id=v.schema_id AND g.catalog_ref=v.catalog_ref
     AND c.user_id=v.user_id AND c.revoked_at IS NULL AND c.expires_at>unixepoch()
   )
 );

CREATE VIEW instance_operation_only_state AS
 SELECT i.id AS instance_id FROM compute_instances i
 JOIN compute_schemas s ON s.id=i.current_schema_id
 WHERE s.browser_state_write_policy='operations_only';

CREATE VIEW owned_state_volume_maintenance_targets AS
WITH owner_operations AS (
  SELECT operation.id AS operation_id, operation.kind, operation.runner_id,
    operation.requested_by AS owner_user_id, operation.volume_ref, operation.recovery_hold_status,
    operation.target_revision_id, operation.writer_run_id,
    instance.id AS instance_id, app.id AS import_id, app.placement_json,
    slot.id AS slot_id, slot.active_writer_run_id, slot.head_revision_id, slot.writer_epoch,
    volume.volume_ref AS active_volume_ref, volume.runner_id AS active_runner_id,
    volume.status AS active_volume_status, volume.checkpoint_writer_epoch, volume.checkpoint_revision_id
  FROM instance_state_volume_operations operation
  JOIN compute_instances instance ON instance.id = operation.compute_instance_id
    AND instance.owner_user_id = operation.requested_by AND instance.status = 'active'
  JOIN instance_state_slots slot ON slot.id = operation.state_slot_id
    AND slot.compute_instance_id = instance.id AND slot.storage_mode = 'runner_volume' AND slot.quarantined_at IS NULL
  JOIN instance_state_volumes volume ON volume.state_slot_id = slot.id
  JOIN portable_application_imports app ON app.instance_id = instance.id
    AND app.owner_user_id = instance.owner_user_id AND app.session_kind = 'durable' AND app.active = 1
)
SELECT operation_id, runner_id, owner_user_id, volume_ref, instance_id, NULL AS candidate_capacity_bytes
FROM owner_operations
WHERE active_volume_ref = volume_ref AND active_runner_id = runner_id AND active_volume_status <> 'missing'
  AND CASE WHEN json_valid(placement_json) THEN
    json_extract(placement_json, '$.kind') = 'user_runner'
    AND json_extract(placement_json, '$.runner_id') = runner_id ELSE 0 END
UNION ALL
SELECT operation.operation_id, operation.runner_id, operation.owner_user_id,
  operation.volume_ref, operation.instance_id, candidate.capacity_bytes
FROM owner_operations operation
JOIN instance_state_volume_relocations relocation ON relocation.operation_id = operation.operation_id
  AND relocation.source_import_id = operation.import_id AND relocation.source_placement_json = operation.placement_json
  AND relocation.source_volume_ref = operation.active_volume_ref AND relocation.source_runner_id = operation.active_runner_id
  AND relocation.source_checkpoint_epoch = operation.checkpoint_writer_epoch
JOIN instance_state_volume_candidates candidate ON candidate.candidate_volume_ref = operation.volume_ref
  AND candidate.runner_id = operation.runner_id AND candidate.status = 'provisioning'
  AND candidate.state_slot_id = operation.slot_id AND candidate.compute_instance_id = operation.instance_id
JOIN instance_state_snapshots snapshot ON snapshot.id = candidate.snapshot_id
  AND snapshot.revision_id = operation.target_revision_id AND snapshot.revision_id = operation.head_revision_id
WHERE operation.kind = 'restore' AND operation.recovery_hold_status = 'active'
  AND operation.active_volume_status = 'ready' AND operation.checkpoint_revision_id = operation.target_revision_id
  AND ((operation.active_writer_run_id IS NULL AND operation.writer_epoch = relocation.source_checkpoint_epoch)
    OR (operation.active_writer_run_id = operation.writer_run_id AND operation.writer_epoch = relocation.source_checkpoint_epoch + 1));
