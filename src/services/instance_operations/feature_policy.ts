import type { Bindings } from "../../bindings";
import { envFlagOn } from "../env_flags";
import { isInstanceAssetsEnabled } from "../instance_assets/service";

export const INSTANCE_MCP_TOOL_FEATURES = {
  list_instance_data: "saved_data",
  get_instance_data: "saved_data",
  request_instance_data_access: "saved_data",
  observe_instance: "operation",
  list_instance_operations: "operation",
  invoke_instance_operation: "operation",
  get_instance_operation: "operation",
  request_instance_access: "consent",
  get_instance_access_request: "consent",
  read_instance_data_port: "data_port",
  mutate_instance_data_port: "data_port",
  request_instance_asset_upload: "assets",
  complete_instance_asset_upload: "assets",
  get_instance_asset: "assets",
  list_instance_assets: "assets",
  delete_instance_asset: "assets",
} as const;

export type InstanceMcpToolName = keyof typeof INSTANCE_MCP_TOOL_FEATURES;

export const INSTANCE_MCP_TOOL_NAMES: ReadonlySet<string> = new Set(
  Object.keys(INSTANCE_MCP_TOOL_FEATURES),
);

export function isInstanceOperationEnabled(env: Bindings): boolean {
  return envFlagOn(env.INSTANCE_OPERATION_BRIDGE_ENABLED);
}

export function isDataPortEnabled(env: Bindings): boolean {
  // Preserve the existing Data Resource rollout contract. Its other entry
  // points also require the explicit string value "true".
  return env.DATA_RESOURCES_ENABLED === "true";
}

type ToolAvailability =
  | { available: true }
  | { available: false; error: string };

/**
 * Decide whether one management MCP tool is offered by this service.
 *
 * The same decision is used for discovery and dispatch. Consent is public in
 * discovery, but a concrete request is checked against every capability so a
 * mixed Saved Data + Operation request fails as a whole.
 */
export function instanceMcpToolAvailability(
  env: Bindings,
  toolName: string,
  args?: Record<string, unknown>,
): ToolAvailability {
  const feature =
    INSTANCE_MCP_TOOL_FEATURES[toolName as InstanceMcpToolName] ?? null;
  if (feature === "operation" && !isInstanceOperationEnabled(env))
    return { available: false, error: "instance_operation_bridge_disabled" };
  if (feature === "data_port" && !isDataPortEnabled(env))
    return { available: false, error: "data_resources_disabled" };
  if (feature === "assets" && !isInstanceAssetsEnabled(env))
    return { available: false, error: "instance_assets_disabled" };
  if (
    toolName === "request_instance_access" &&
    args &&
    Array.isArray(args.capabilities) &&
    args.capabilities.some(
      (capability) =>
        typeof capability === "string" && capability.startsWith("operations."),
    ) &&
    !isInstanceOperationEnabled(env)
  )
    return { available: false, error: "instance_operation_bridge_disabled" };
  return { available: true };
}
