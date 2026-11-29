/**
 * One local Executor invocation, run in its own `node:worker_threads` thread.
 *
 * `selfhost/build.mjs` emits this beside `server.mjs`; the Coordinator's local
 * Executor spawns one thread per invocation, so the QuickJS engine and the
 * guest code always live off the API's event loop and a runaway guest is stopped
 * by terminating the thread. The request handling is the same shared module the
 * hosted Executor Worker uses.
 */
import { parentPort, workerData } from "node:worker_threads";
import {
  newQuickJSWASMModule,
  newVariant,
  RELEASE_SYNC,
} from "quickjs-emscripten";
import wasm from "../.tmp/operation-executor-engine.wasm";
import {
  executorErrorResponse,
  handleExecutorText,
} from "../src/services/instance_operations/executor_request";

/** What the spawning thread sends; the request body already read as text. */
type InvocationJob = { text: string; contentType: string | null };
/** What it answers; the parent turns this back into a `Response`. */
type InvocationAnswer = {
  status: number;
  headers: Array<[string, string]>;
  body: string;
};

const port = parentPort;
if (!port) throw new Error("the operation executor thread needs a parent port");
// The engine is created inside the thread, so the Wasm instance and every
// guest runtime belong to the invocation, not to the API process.
const engine = newQuickJSWASMModule(newVariant(RELEASE_SYNC, { wasmModule: wasm }));
const job = workerData as InvocationJob;
const answer = async (response: Response): Promise<void> => {
  port.postMessage({
    status: response.status,
    headers: [...response.headers],
    body: await response.text(),
  } satisfies InvocationAnswer);
};
try {
  await answer(await handleExecutorText(engine, job.text, job.contentType));
} catch {
  // The shared handler answers every request error; this only guards the
  // transfer back, where an unthrown failure would leave the parent waiting.
  await answer(executorErrorResponse(new Error("operation_executor_rejected")));
}
