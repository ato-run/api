import { z } from "zod";
import type { Bindings } from "../../bindings";
import { isSameOriginRequest } from "../../middleware/same_origin";
import {
  requireOperations,
  listOperations,
  invokeOperation,
  getInvocation,
} from "../instance_operations/service";
import { OperationError } from "../instance_operations/declaration";
import { DataResourceError } from "../data_resources/contract";
import {
  OPERATION_BRIDGE_REQUEST_MAX_BYTES,
  readBoundedBody,
  SizeLimitError,
} from "../instance_limits";
export async function handleInstanceOperationBridge(
  request: Request,
  env: Bindings,
  instanceId: string,
  userId: string,
  role: string,
): Promise<Response> {
  try {
    requireOperations(env);
    // The service rechecks live membership; this delivery role is only an
    // early gate. Commit authority also checks membership in the transaction.
    if (role !== "owner" && role !== "editor")
      throw new OperationError("instance_access_required", 403);
    const path = new URL(request.url).pathname,
      p = { userId };
    if (request.method === "GET" && path === "/__ato/operations")
      return Response.json(await listOperations(env, p, instanceId));
    const match = /^\/__ato\/operations\/invocations\/([^/]+)$/.exec(path);
    if (request.method === "GET" && match)
      return Response.json(await getInvocation(env, p, instanceId, match[1]));
    if (request.method === "POST" && path === "/__ato/operations/invoke") {
      if (!isSameOriginRequest(request.url, request.headers))
        throw new OperationError("origin_forbidden", 403);
      const raw = JSON.parse(
        new TextDecoder().decode(
          await readBoundedBody(
            request.body,
            OPERATION_BRIDGE_REQUEST_MAX_BYTES,
            "operation_request_too_large",
            request.headers.get("content-length"),
          ),
        ),
      );
      const input = z
        .object({
          operation_ref: z.string(),
          arguments: z.unknown(),
          idempotency_key: z.string(),
        })
        .strict()
        .parse(raw);
      return Response.json(await invokeOperation(env, p, instanceId, input));
    }
    return Response.json({ error: "not_found" }, { status: 404 });
  } catch (error) {
    if (error instanceof SizeLimitError)
      return Response.json(
        { error: error.code, ...error.details },
        { status: 413, headers: { "cache-control": "no-store" } },
      );
    // A DataResource refusal is a real answer (revoked grant, unavailable
    // Resource, protocol pin mismatch) and must not be flattened into a generic
    // 400: the app and the operator both need the code and its status.
    const typed =
      error instanceof OperationError
        ? { code: error.code, status: error.status, details: error.details }
        : error instanceof DataResourceError
          ? { code: error.code, status: error.status, details: undefined }
          : null;
    return Response.json(
      {
        error: typed?.code ?? "invalid_operation_request",
        ...(typed?.details ?? {}),
      },
      {
        status: typed?.status ?? 400,
        headers: { "cache-control": "no-store" },
      },
    );
  }
}
