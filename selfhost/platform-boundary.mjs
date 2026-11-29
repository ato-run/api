// The self-hosted distribution is the open-source Coordinator. It must build
// and run without the commercial platform, so platform-only code may not enter
// its bundle. Both lists are checked on every build (see build.mjs): the
// bundled module graph against PLATFORM_ONLY_MODULES and the emitted text
// against PLATFORM_ONLY_TEXT.
//
// A path is matched as a prefix, relative to the repository root. Add an area
// here in the same change that removes its last import from the core, so the
// edge cannot come back unnoticed.
export const PLATFORM_ONLY_MODULES = [
  // Platform-only modules live here by convention.
  "src/platform/",
  // Hosted Worker entries and operator consoles.
  "src/index.ts",
  "src/admin_worker.ts",
  "src/admin/",
  "src/managed_secret_admin_entrypoint.ts",
  "src/oauth_providers.ts",
  "src/routes/admin",
  "src/services/admin_api_bridge.ts",
  "src/services/admin_analytics.ts",
  "src/services/admin_browser_sessions.ts",
  "src/services/admin_redaction.ts",
  "src/services/cloudflare_access.ts",
  "src/services/cloudflare_dns.ts",
  "src/services/error_notify.ts",
  "src/services/runner_admin.ts",
  "src/services/runner_ingress_admin.ts",
  "src/services/workload_admin.ts",
  // Purchase, billing, plans and paid previews.
  "src/services/cloud_entitlements.ts",
  "src/services/paid_account_grants.ts",
  "src/services/pro_release_policy.ts",
  "src/routes/billing.ts",
  "src/routes/entitlements.ts",
  "src/services/billing_usage",
  "src/services/cloud_subscriptions.ts",
  "src/services/cloud_usage.ts",
  "src/services/cloud_usage_ledger.ts",
  "src/services/launch_payments.ts",
  "src/services/preview_payments.ts",
  "src/services/stripe_customer.ts",
  // Waitlist, beta administration and business inquiries.
  "src/routes/beta_",
  "src/routes/business_inquiries.ts",
  "src/services/beta_",
  "src/services/waitlist_admin.ts",
  "src/services/turnstile.ts",
  // Hosted sign-up gates and email delivery: the closed-beta invitation
  // admission gate and its Resend dispatch. The self-hosted Coordinator sends
  // its own sign-in codes (selfhost/app.ts) and has no admission gate.
  "src/services/email_otp.ts",
  // Managed compute fleet and provider accounts.
  "src/services/managed_provisioning.ts",
  "src/services/managed_reconcile.ts",
  "src/services/managed_workspaces.ts",
  "src/services/provider_adapter.ts",
  "src/services/providers/fly_provider.ts",
  "src/services/providers/hetzner_cloud_provider.ts",
  "src/routes/managed_",
  "src/routes/compute_provisions.ts",
  "src/routes/runner_provisions.ts",
  "src/services/cloud_runner_",
  "src/services/fly_machines/",
  "src/services/legacy_fly_mvp/",
  "src/services/managed_cloud_mvp_cleanup.ts",
  "src/services/managed_runner",
  "src/services/runpod_balance_monitor.ts",
  // Managed placement, provision evidence and the Formation GPU provider now
  // live in src/platform/ (covered above). These modules left the self-hosted
  // bundle with them and may not come back.
  "src/services/compute_provision_status.ts",
  "src/services/formation/gpu_runtime.ts",
  "src/services/managed_cpu_pool.ts",
  "src/services/on_demand_placement.ts",
  // The fleet canary grants, the operator-managed embedding relay and the
  // managed secret broker are operator services of the hosted fleet. Core
  // reaches them only through the placement, embedding and secret-binding
  // ports, so they left the self-hosted bundle with their call sites.
  "src/services/managed_cpu_canary.ts",
  "src/services/managed_embedding_network.ts",
  "src/services/managed_secret_",
  // Public Store, Capsule Hub, feed, search and moderation.
  "src/routes/capsule_posts.ts",
  "src/routes/capsules.ts",
  "src/routes/curation.ts",
  "src/routes/discover_apps.ts",
  "src/routes/discover_creator.ts",
  "src/routes/hub_capsules.ts",
  "src/routes/management_mcp.ts",
  "src/routes/publish.ts",
  "src/routes/publishers.ts",
  "src/routes/search.ts",
  "src/routes/showcase_feed.ts",
  "src/services/capsule_moderation.ts",
  "src/services/capsule_pipeline/",
  "src/services/curation/",
  // Every Discover service and its helpers (listing projections, engagement,
  // usage, publication authority, analytics retention). The open-source
  // Coordinator has no public catalogue; core reaches the catalogue only
  // through the PublicListingPort.
  "src/services/discover_",
  "src/services/hub_",
  "src/services/public_feed_provider.ts",
  "src/services/recommended_diversity.ts",
  "src/services/search/",
  "src/services/store_",
  // Analytics collection and the public playground.
  "src/routes/telemetry.ts",
  "src/routes/playground.ts",
  "src/services/telemetry.ts",
  "src/services/analytics_common.ts",
  // ato.run public rooms and NPC chat (the app proxy's platform lanes in
  // src/platform/app_proxy_lanes.ts are covered by "src/platform/").
  "src/app_adapters/",
  "src/services/npc_chat/",
  "src/routes/public_activities.ts",
  "src/routes/public_participation.ts",
  // The app proxy's official app hosts and public Try asset lane now live in
  // src/platform/ (covered above). These are the modules that were reachable
  // only through them and are absent from the self-hosted bundle now.
  "src/services/embed_delivery.ts",
  "src/services/registered_embeds.ts",
  "src/services/lobby/access.ts",
  "src/services/lobby/api.ts",
  "src/services/lobby/cards.ts",
  "src/services/lobby/content.ts",
  "src/services/lobby/identity.ts",
  "src/services/lobby/rate_limits.ts",
  "src/services/lobby/store.ts",
  "src/services/lobby/world.ts",
  "src/services/activity_room_protocol.ts",
  "src/services/activity_termination.ts",
  "src/services/public_activity_config.ts",
  "src/services/public_entry_rendezvous.ts",
  "src/services/public_participation.ts",
  "src/services/public_participation_tokens.ts",
  "src/services/portable_capsule_dispatch.ts",
  "src/services/coop_presence/presence_core.ts",
  "src/durable_objects/public_entry_rendezvous.ts",
  // The platform's own Sandbox placement left the self-hosted bundle: core
  // asks the platformPlacement port, whose defaults are "no platform
  // placement". These modules and the deployed Sandbox worker catalogues may
  // not come back.
  "src/services/durable_sandbox_",
  "src/services/compute_runs/sandbox",
  "src/services/dynamic_state/sandbox_checkpoint.ts",
  "workers/durable-sandbox/",
  // The anonymous public trial of a public listing left the self-hosted
  // bundle: core asks the anonymousTrial port, whose defaults are "no trial
  // exists". These modules, the hosted trial routes and the deployed Sandbox
  // worker catalogues may not come back.
  "src/services/public_try_",
  "src/services/public_trial_policy.ts",
  "src/services/public_portable_trial_policy.ts",
  "src/services/portable_public_try.ts",
  "src/services/sandbox_start_limit.ts",
  "workers/",
];

// Text that never belongs in the open-source bundle: the commercial API and
// operator origins, payment-provider credentials and the purchase API. Every
// entry is specific enough that a match is a real leak, not a coincidence.
export const PLATFORM_ONLY_TEXT = [
  "api.ato.run",
  "/v1/billing",
  "/v1/credits",
  "sk_live_",
  "sk_test_",
  "whsec_",
  "STRIPE_SECRET",
  "discord.com/api/webhooks",
];

// Tables that belong to the commercial platform, not to the open-source
// Coordinator. The self-hosted schema must eventually contain none of them;
// scripts/generate-selfhost-schema.mjs uses the prefixes to report and ratchet
// the tables the bundle still reaches (KNOWN_PLATFORM_TABLE_DEBT there holds
// the current, only-shrinking set). Table names are matched by prefix; keep
// every prefix specific enough that it names only platform tables.
export const PLATFORM_ONLY_TABLES = [
  // Cloud subscriptions and entitlements. The lease usage intervals are core
  // bookkeeping (cloud_usage_intervals), not a billing table.
  "cloud_subscriptions",
  "cloud_entitlements",
  // Payment providers and billing.
  "stripe_",
  "billing_",
  "launch_payments",
  "preview_payments",
  "paid_account_",
  // Managed compute fleets and provider accounts.
  "managed_cpu_",
  "managed_runner",
  "managed_cloud_",
  "managed_secret",
  "fly_",
  "runpod_",
  // Public Store, Capsule Hub, curation, discovery and feed.
  "curation_",
  "discover_",
  "hub_",
  "store_",
  "showcase_",
  "public_activit",
  "public_participation",
  // Beta programme, waitlist, business inquiries and the playground.
  "beta_",
  "waitlist",
  "business_inquir",
  "playground",
  // Operator consoles.
  "admin_",
  // Capsule posts, lobby and NPC chat. The post access/service module is the
  // platform's: core reads and records Shares only through the capsuleShares
  // port, so the module left the self-hosted bundle with those call sites.
  "src/services/capsule_post_access.ts",
  "capsule_posts",
  "lobby_",
  "npc_",
];

/**
 * Platform-only modules and text found in a bundle.
 * @param {{ inputs: Record<string, unknown> }} metafile esbuild metafile
 * @param {string} text the emitted bundle
 * @returns {string[]} sorted findings; empty when the bundle is clean
 */
export function platformViolations(metafile, text) {
  const found = new Set();
  for (const path of Object.keys(metafile.inputs)) {
    if (PLATFORM_ONLY_MODULES.some((prefix) => path.startsWith(prefix)))
      found.add(path);
  }
  for (const marker of PLATFORM_ONLY_TEXT) {
    if (text.includes(marker)) found.add(`bundle contains ${marker}`);
  }
  return [...found].sort();
}

/**
 * One shortest import chain from an entry point to every platform-only module
 * in a bundle.
 *
 * `metafile.inputs[path].imports` is the module graph esbuild recorded. An
 * entry point is an input nobody imports, or one the caller names in
 * `entryPoints` for a build whose entry is itself imported by another module.
 * The walk is breadth-first from those roots, so every chain names the fewest
 * hops the recorded graph has.
 *
 * @param {{ inputs: Record<string, { imports?: { path: string }[] }> }} metafile esbuild metafile
 * @param {string[]} [entryPoints] additional roots; defaults to the inputs nobody imports
 * @returns {string[]} one `a -> b -> c` chain per platform-only input, sorted
 */
export function platformImportChains(metafile, entryPoints = []) {
  const inputs = metafile.inputs;
  const paths = Object.keys(inputs);
  const imported = new Set();
  for (const path of paths) {
    for (const dependency of inputs[path].imports ?? [])
      if (dependency.path in inputs) imported.add(dependency.path);
  }
  const roots = paths.filter(
    (path) => entryPoints.includes(path) || !imported.has(path),
  );
  /** @type {Map<string, string[]>} */
  const chainTo = new Map();
  const queue = [];
  for (const root of roots) {
    chainTo.set(root, [root]);
    queue.push(root);
  }
  for (let index = 0; index < queue.length; index += 1) {
    const path = queue[index];
    for (const dependency of inputs[path].imports ?? []) {
      const next = dependency.path;
      if (!(next in inputs) || chainTo.has(next)) continue;
      chainTo.set(next, [...chainTo.get(path), next]);
      queue.push(next);
    }
  }
  return paths
    .filter((path) =>
      PLATFORM_ONLY_MODULES.some((prefix) => path.startsWith(prefix)),
    )
    .map((path) => (chainTo.get(path) ?? [path]).join(" -> "))
    .sort();
}
