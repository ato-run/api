import { z } from "zod";
import type { Bindings } from "../../bindings";
import {
  managementMcpBackend,
  type ManagementMcpToolCatalog,
} from "../../core/management_mcp_backend";
import { authenticate, challenge } from "../management_oauth/core";
import { OperationError } from "./declaration";
import {
  OPERATION_BRIDGE_REQUEST_MAX_BYTES,
  readBoundedBody,
  SizeLimitError,
} from "../instance_limits";
import { INSTANCE_MCP_TOOL_NAMES } from "./feature_policy";
/** An alias of the canonical management resource, bound to one host Instance.
 * A canonical /v1/mcp access token is required; no app cookie is accepted or
 * token ever forwarded to app content/Executor. OAuth audience stays canonical. */
export async function handleInstanceMcp(
  request: Request,
  env: Bindings,
  instanceId: string,
) {
  try {
    const token = /^Bearer (\S+)$/i.exec(
      request.headers.get("authorization") ?? "",
    )?.[1];
    if (!token || !(await authenticate(env, token)))
      return Response.json(
        { error: "invalid_token" },
        {
          status: 401,
          headers: {
            "WWW-Authenticate": challenge(env),
            "cache-control": "no-store",
          },
        },
      );
    // The canonical management MCP this distribution serves. A self-hosted
    // Coordinator installs none: its app-host surface refuses the alias path
    // before the proxy, so an authenticated request that reaches here without
    // one is asking for a surface this installation does not serve.
    const backend = managementMcpBackend();
    if (!backend)
      return Response.json(
        { error: "not_found" },
        { status: 404, headers: { "cache-control": "no-store" } },
      );
    if (request.method !== "POST")
      return new Response(null, { status: 405, headers: { allow: "POST" } });
    const rpcError = (
      id: string | number | null,
      code: number,
      message: string,
    ) =>
      Response.json(
        { jsonrpc: "2.0", id, error: { code, message } },
        {
          headers: { "cache-control": "no-store" },
        },
      );
    const text = new TextDecoder().decode(
      await readBoundedBody(
        request.body,
        OPERATION_BRIDGE_REQUEST_MAX_BYTES,
        "mcp_request_too_large",
        request.headers.get("content-length"),
      ),
    );
    let decoded: unknown;
    try {
      decoded = JSON.parse(text);
    } catch {
      return rpcError(null, -32700, "Parse error");
    }
    const parsed = z
      .object({
        jsonrpc: z.literal("2.0"),
        id: z.union([z.string(), z.number().finite(), z.null()]).optional(),
        method: z.string(),
        params: z.record(z.unknown()).optional(),
      })
      .strict()
      .safeParse(decoded);
    if (!parsed.success) return rpcError(null, -32600, "Invalid Request");
    const raw = parsed.data;
    if (raw.id === undefined) return new Response(null, { status: 202 });
    if (raw.method === "tools/call") {
      if (
        typeof raw.params?.name !== "string" ||
        !INSTANCE_MCP_TOOL_NAMES.has(raw.params.name)
      )
        return rpcError(raw.id, -32602, "instance_gateway_tool_forbidden");
      const args = raw.params.arguments ?? {};
      if (!args || typeof args !== "object" || Array.isArray(args))
        return rpcError(raw.id, -32602, "Invalid tool arguments");
      if (
        Object.hasOwn(args, "instance_id") &&
        (args as Record<string, unknown>).instance_id !== instanceId
      )
        return rpcError(raw.id, -32602, "instance_gateway_target_mismatch");
      raw.params.arguments = { ...args, instance_id: instanceId };
    }
    const headers = new Headers(request.headers);
    headers.delete("content-length");
    headers.delete("cookie");
    headers.set("content-type", "application/json");
    const response = await backend.routes.request(
      new Request(new URL("/", env.PUBLIC_API_ORIGIN), {
        method: "POST",
        headers,
        body: JSON.stringify(raw),
      }),
      undefined,
      env,
    );
    if (raw.method !== "tools/list") return response;
    const result = await response.json<{
      result?: { tools: ManagementMcpToolCatalog };
    }>();
    if (result.result)
      result.result.tools = result.result.tools
        .filter((t) => INSTANCE_MCP_TOOL_NAMES.has(t.name))
        .map((t) => {
          if (!("properties" in t.inputSchema)) return t;
          const { instance_id, ...properties } = t.inputSchema.properties ?? {};
          return {
            ...t,
            inputSchema: {
              ...t.inputSchema,
              properties,
              required: t.inputSchema.required?.filter(
                (k) => k !== "instance_id",
              ),
            },
          };
        });
    return Response.json(result, {
      status: response.status,
      headers: { "cache-control": "no-store" },
    });
  } catch (error) {
    if (error instanceof SizeLimitError)
      return Response.json(
        { error: error.code, ...error.details },
        { status: 413, headers: { "cache-control": "no-store" } },
      );
    return Response.json(
      {
        error:
          error instanceof OperationError ? error.code : "invalid_mcp_request",
      },
      { status: error instanceof OperationError ? error.status : 400 },
    );
  }
}
