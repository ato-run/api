/**
 * The runner-provisioning vocabulary the core Coordinator shares with the
 * commercial provisioners.
 *
 * A provision is decided in core — admission, placement and the host the
 * machine must satisfy — and executed by a provider adapter on the platform
 * side. Both sides speak the same ProvisionCommand and RunnerRequirement, so
 * they live here instead of in either side's module: the open-source
 * Coordinator may not import a platform module (selfhost/platform-boundary.mjs
 * enforces that), and the platform imports these types from core.
 */

/** Reference-only command the provisioned runner will execute once enrolled. */
export type ProvisionCommand =
  | {
      kind: "run_source_sandbox";
      source_url: string;
      capsule_slug: string;
    }
  | {
      /** Immutable portable Capsule input. The assigned runner downloads the
       * bytes through its lease-scoped API endpoint; no R2 key or secret rides
       * this command. */
      kind: "portable_capsule_v2";
      bundle_id: string;
      transport_digest: string;
      expected_root_computation_ref: string;
      run_id: string;
      session_id: string;
      exported_port_id: string;
      surface_contract_version: "1";
      session_surface: Record<string, unknown>;
      accepted_session_surfaces: Array<Record<string, unknown>>;
    };

/**
 * Host resources a provisioned Runner must have. Mirrors the Derivation's host
 * requirement; every number is a lower bound and an absent field is
 * unconstrained. Provider, GPU model, region and price are NOT expressible
 * here — those are placement policy, decided above this interface.
 */
export interface RunnerRequirement {
  os: "linux";
  arch: "x86_64" | "aarch64";
  accelerators?: { vendor: "nvidia"; count: number; minVramMib: number }[];
  minMemoryMib?: number;
  minScratchMib?: number;
  processAbi?: import("./process_startup").ProcessAbi;
}
