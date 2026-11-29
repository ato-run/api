/**
 * The Executor's wire protocol, shared by the hosted Executor Worker and the
 * self-hosted local Executor. Both entries answer the same `/invoke` and
 * `/validate` requests with the same framing, status codes and error bodies,
 * so this module owns the parsing and response shaping instead of either
 * entry copying it.
 *
 * This module holds no engine itself: the caller passes the QuickJS module the
 * invocation should run in.
 */
import type { QuickJSWASMModule } from "quickjs-emscripten";
import {
  EXECUTOR_INPUT_MAX_BYTES,
  EXECUTOR_INVOCATION_CONTENT_TYPE,
  EXECUTOR_OUTPUT_CONTENT_TYPE,
  OperationError,
  type ExecutorOutputHeader,
  OP_LIMITS,
} from "./declaration";
import { executeIsolatedParts, executeIsolatedText } from "./executor";
import type { ExecutionBundle } from "./catalog";
import { readBoundedBody, SizeLimitError, textPartsStream } from "../instance_limits";

/** One arguments payload, one state payload and one bundle. */
export const EXECUTOR_REQUEST_MAX_BYTES =
  EXECUTOR_INPUT_MAX_BYTES + OP_LIMITS.bundleBytes;

export type ExecutorRequestHeader = {
  bundle: ExecutionBundle;
  validate_only?: boolean;
};

/** One parsed request: the header and the serialized input the guest parses. */
export type ExecutorInvocation = {
  header: ExecutorRequestHeader;
  /** Kept as text until the guest parses it, so the host holds no parsed copy. */
  input: string;
  framed: boolean;
};

/**
 * Parses the body of an Executor request. The framed form is
 * `<header JSON>\n<input JSON>`; the unframed form is a JSON body carrying
 * `{...header, input}`.
 */
export function parseExecutorInvocation(
  text: string,
  contentType: string | null,
): ExecutorInvocation {
  let header: ExecutorRequestHeader;
  let input: string;
  const framed =
    contentType?.startsWith(EXECUTOR_INVOCATION_CONTENT_TYPE) === true;
  if (framed) {
    const split = text.indexOf("\n");
    if (split < 0) throw new OperationError("operation_executor_rejected", 422);
    header = JSON.parse(text.slice(0, split)) as ExecutorRequestHeader;
    input = text.slice(split + 1);
  } else {
    const body = JSON.parse(text) as ExecutorRequestHeader & {
      input: unknown;
    };
    header = body;
    input = JSON.stringify(body.input);
  }
  return { header, input, framed };
}

/** Reads one request body as text, bounded exactly like the hosted Worker. */
export async function readExecutorText(
  body: ReadableStream<Uint8Array> | null,
  contentLength: string | null,
): Promise<string> {
  return new TextDecoder().decode(
    await readBoundedBody(
      body,
      EXECUTOR_REQUEST_MAX_BYTES,
      "executor_input_limit",
      contentLength,
    ),
  );
}

/**
 * Runs one parsed invocation and returns the Executor's response. An invalid
 * guest result throws one of the errors `executorErrorResponse` maps.
 */
export function executorResponse(
  engine: QuickJSWASMModule,
  invocation: ExecutorInvocation,
): Response {
  if (invocation.framed && invocation.header.validate_only !== true) {
    const parts = executeIsolatedParts(
      engine,
      invocation.header.bundle,
      invocation.input,
    );
    const outputHeader: ExecutorOutputHeader = {
      shape_ok: parts.shapeOk,
      has_result: parts.hasResult,
      result_bytes: parts.resultBytes,
      operations_bytes: parts.operationsBytes,
    };
    return new Response(
      textPartsStream([
        JSON.stringify(outputHeader),
        "\n",
        parts.resultJson,
        "\n",
        parts.operationsJson,
      ]),
      { headers: { "content-type": EXECUTOR_OUTPUT_CONTENT_TYPE } },
    );
  }
  const output = executeIsolatedText(
    engine,
    invocation.header.bundle,
    invocation.input,
    invocation.header.validate_only === true,
  );
  return new Response(textPartsStream(['{"output":', output, "}"]), {
    headers: { "content-type": "application/json" },
  });
}

/** The status and error body every Executor failure answers with. */
export function executorErrorResponse(error: unknown): Response {
  const known =
    error instanceof OperationError || error instanceof SizeLimitError;
  const code = known ? error.code : "operation_executor_rejected";
  const details =
    error instanceof SizeLimitError
      ? error.details
      : error instanceof OperationError
        ? error.details
        : undefined;
  const status =
    (error instanceof OperationError && error.status === 413) ||
    error instanceof SizeLimitError
      ? 413
      : 422;
  return Response.json(
    { error: code, ...(details ? { details } : {}) },
    { status },
  );
}

/** Reads and runs one Executor request. */
export async function handleExecutorRequest(
  engine: QuickJSWASMModule | Promise<QuickJSWASMModule>,
  request: Request,
): Promise<Response> {
  try {
    const text = await readExecutorText(
      request.body,
      request.headers.get("content-length"),
    );
    return executorResponse(
      await engine,
      parseExecutorInvocation(text, request.headers.get("content-type")),
    );
  } catch (error) {
    return executorErrorResponse(error);
  }
}

/** Runs one invocation whose body the caller already holds as text. */
export async function handleExecutorText(
  engine: QuickJSWASMModule | Promise<QuickJSWASMModule>,
  text: string,
  contentType: string | null,
): Promise<Response> {
  try {
    return executorResponse(
      await engine,
      parseExecutorInvocation(text, contentType),
    );
  } catch (error) {
    return executorErrorResponse(error);
  }
}
