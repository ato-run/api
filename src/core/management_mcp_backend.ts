/**
 * The canonical management MCP of the running distribution.
 *
 * The per-Instance MCP alias on an app host (src/services/
 * instance_operations/gateway.ts) is a thin, accounted forwarder: it
 * authenticates the canonical Bearer, pins instance_id, drops the tools an
 * Instance alias may not reach and forwards the JSON-RPC body to whatever
 * management MCP server this distribution serves for `/v1/mcp`.
 *
 * Core must not know which distribution that is. The hosted Worker serves
 * src/routes/management_mcp.ts; a self-hosted Coordinator composes its own
 * smaller server in selfhost/mcp.ts. Each installs the router and its
 * tools/list catalog here once at startup, and the forwarder reads the
 * installed value at call time. A distribution that installs nothing answers
 * the alias with an ordinary not-found refusal.
 *
 * The catalog type is management_mcp_core.ts's, the declarations both
 * distributions share, never a concrete entry's.
 */
import type { Hono } from "hono";
import type { AppEnv } from "../bindings";
import type { managementMcpToolCatalog } from "../routes/management_mcp_core";

/** One tools/list entry, exactly as managementMcpToolCatalog builds it. */
export type ManagementMcpToolCatalog = ReturnType<
  typeof managementMcpToolCatalog
>;

/** The management MCP server a distribution serves for `/v1/mcp`. */
export interface ManagementMcpBackend {
  /** The router that handles the canonical `POST /v1/mcp`. */
  routes: Hono<AppEnv>;
  /** The tools/list catalog that router offers. */
  tools: ManagementMcpToolCatalog;
}

let installed: ManagementMcpBackend | null = null;

/** The backend in effect. Read at call time, never captured at module load. */
export function managementMcpBackend(): ManagementMcpBackend | null {
  return installed;
}

/**
 * Install the distribution's canonical management MCP. Called once by an entry
 * before it serves a request, next to installPlatformPorts.
 */
export function installManagementMcpBackend(
  backend: ManagementMcpBackend,
): void {
  installed = backend;
}
