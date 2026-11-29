/**
 * The event kinds the open-source Coordinator's own paths record through the
 * core side-events port (src/core/platform_ports.ts SideEvent). The hosted
 * platform adds its analytics vocabulary by declaration merging in
 * src/platform/types/telemetry.ts, so core code can only pass the kinds it
 * actually produces.
 */
export interface TelemetryEventKindMap {
  capsule_created: true;
  capsule_interactive: true;
  fork_shared: true;
  launch_failed: true;
  launch_ready: true;
  launch_started: true;
  live_session_started: true;
  repo_import_completed: true;
  repo_import_failed: true;
  snapshot_created: true;
  snapshot_failed: true;
}

export type TelemetryEventKind = keyof TelemetryEventKindMap;
