/**
 * The self-hosted Coordinator has no Cloudflare service binding for the
 * isolated instance-operation Executor. This module provides the same
 * `fetch` surface an `INSTANCE_OPERATION_EXECUTOR` binding exposes, answering
 * `/invoke` and `/validate` requests exactly like the hosted Executor Worker.
 *
 * Isolation: every invocation runs in a fresh `node:worker_threads` thread. A
 * thread per call is deliberate: it keeps a runaway guest off the API's event
 * loop, gives each invocation a fresh QuickJS engine with no shared mutable
 * state, and lets a timeout or crash be handled by terminating the thread
 * without pooling lifecycle to get wrong. QuickJS initialization costs a few
 * milliseconds, which a Task Board operation does not notice.
 */
import { Worker } from "node:worker_threads";
import { URL as NodeURL, fileURLToPath } from "node:url";
import type { Bindings } from "../src/bindings";
import { OperationError } from "../src/services/instance_operations/declaration";
import { executorBudget } from "../src/services/instance_operations/executor";
import {
  executorErrorResponse,
  parseExecutorInvocation,
  readExecutorText,
} from "../src/services/instance_operations/executor_request";
import { utf8Bytes } from "../src/services/instance_limits";

/** The `fetch` surface an Executor binding is called through. */
type ExecutorFetch = NonNullable<
  Bindings["INSTANCE_OPERATION_EXECUTOR"]
>["fetch"];
export type LocalOperationExecutor = { fetch: ExecutorFetch };

export type LocalOperationExecutorOptions = {
  /** The compiled invocation thread; defaults to the sibling build output. */
  workerPath?: string;
  /** Time the thread gets after the guest's own wall budget before termination. */
  graceMs?: number;
  /** V8 limits for one invocation thread. */
  resourceLimits?: { maxOldGenerationSizeMb?: number };
};

/** One invocation thread never needs more than this; the guest heap is separate. */
const DEFAULT_RESOURCE_LIMITS = { maxOldGenerationSizeMb: 128 };
/** How long past the guest's own budget the thread may take to answer. */
const DEFAULT_GRACE_MS = 250;

type ExecutorThreadAnswer = {
  status: number;
  headers: Array<[string, string]>;
  body: string;
};

/** The failure the hosted Executor answers a guest timeout with. */
const executorFailure = () =>
  executorErrorResponse(new OperationError("operation_executor_rejected", 422));

function responseFromAnswer(answer: ExecutorThreadAnswer): Response {
  return new Response(answer.body, {
    status: answer.status,
    headers: answer.headers,
  });
}

/**
 * Runs one invocation in a fresh thread and terminates it as soon as it
 * answers, exceeds its outer deadline or dies. A crashed thread is an Executor
 * error response, never an exception in the API process.
 */
function invokeInThread(
  workerPath: string,
  job: { text: string; contentType: string | null },
  timeoutMs: number,
  resourceLimits: { maxOldGenerationSizeMb: number },
): Promise<Response> {
  return new Promise((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const worker = new Worker(workerPath, {
      workerData: job,
      resourceLimits,
    });
    const finish = (response: Response) => {
      if (settled) return;
      settled = true;
      if (timer !== undefined) clearTimeout(timer);
      void worker.terminate().catch(() => undefined);
      resolve(response);
    };
    timer = setTimeout(() => finish(executorFailure()), timeoutMs);
    worker.once("message", (answer: ExecutorThreadAnswer) =>
      finish(responseFromAnswer(answer)),
    );
    worker.once("error", () => finish(executorFailure()));
    worker.once("exit", () => finish(executorFailure()));
  });
}

type ExecutorFetchInput = Parameters<ExecutorFetch>[0];
type ExecutorFetchInit = Parameters<ExecutorFetch>[1];
type RequestParts = {
  body: ReadableStream<Uint8Array> | null;
  contentType: string | null;
  contentLength: string | null;
};

/**
 * Normalizes the service-binding call shape. Callers pass either a URL and
 * init (the data port) or a URL and a streamed body (the Instance operation
 * path); a `Response` wrapper turns any body into the stream the shared
 * reader consumes without needing undici's `duplex` option.
 */
function requestParts(
  input: ExecutorFetchInput,
  init: ExecutorFetchInit,
): RequestParts {
  if (input instanceof Request && init === undefined)
    return {
      body: input.body,
      contentType: input.headers.get("content-type"),
      contentLength: input.headers.get("content-length"),
    };
  const headers = new Headers(init?.headers);
  const raw = init?.body;
  return {
    body:
      raw == null
        ? input instanceof Request
          ? input.body
          : null
        : new Response(raw as ConstructorParameters<typeof Response>[0]).body,
    contentType: headers.get("content-type"),
    contentLength: headers.get("content-length"),
  };
}

/**
 * The local stand-in for the hosted Executor service binding.
 *
 * The guest gets the same wall budget `executor.ts` computes; the thread gets
 * that budget plus a fixed grace before it is terminated and the timeout error
 * is answered.
 */
export function createLocalOperationExecutor(
  options: LocalOperationExecutorOptions = {},
): LocalOperationExecutor {
  const workerPath =
    options.workerPath ??
    fileURLToPath(new NodeURL("./operation-executor-worker.mjs", import.meta.url));
  const graceMs = options.graceMs ?? DEFAULT_GRACE_MS;
  const resourceLimits = {
    ...DEFAULT_RESOURCE_LIMITS,
    ...options.resourceLimits,
  };
  const fetch: ExecutorFetch = async (input, init) => {
    try {
      const request = requestParts(input, init);
      const text = await readExecutorText(request.body, request.contentLength);
      const invocation = parseExecutorInvocation(text, request.contentType);
      const budget = executorBudget(utf8Bytes(invocation.input));
      return await invokeInThread(
        workerPath,
        { text, contentType: request.contentType },
        budget.wallMs + graceMs,
        resourceLimits,
      );
    } catch (error) {
      return executorErrorResponse(error);
    }
  };
  return { fetch };
}

/** The environment additions that turn on Data Resources and their Executor. */
export type LocalExecutorEnvironment =
  | Record<string, never>
  | {
      DATA_RESOURCES_ENABLED: "true";
      INSTANCE_OPERATION_BRIDGE_ENABLED: "true";
      INSTANCE_OPERATION_EXECUTOR: LocalOperationExecutor;
    };

/**
 * The operator's `ATO_DATA_RESOURCES=on` is the only switch: without it this
 * returns no keys at all and the env handed to the app is unchanged.
 */
export function dataResourceEnvironment(
  environment: { ATO_DATA_RESOURCES?: string | undefined },
  createExecutor: () => LocalOperationExecutor = createLocalOperationExecutor,
): LocalExecutorEnvironment {
  if (environment.ATO_DATA_RESOURCES !== "on") return {};
  return {
    DATA_RESOURCES_ENABLED: "true",
    INSTANCE_OPERATION_BRIDGE_ENABLED: "true",
    INSTANCE_OPERATION_EXECUTOR: createExecutor(),
  };
}
