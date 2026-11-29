/** This module is loaded only by the binding-free Executor Worker or tests. */
import type { QuickJSWASMModule } from "quickjs-emscripten";
import {
  EXECUTOR_INPUT_MAX_BYTES,
  EXECUTOR_OUTPUT_MAX_BYTES,
  OperationError,
} from "./declaration";
import { resolveModule, type ExecutionBundle } from "./catalog";
import { MIB, sizeLimitDetails, utf8Bytes } from "../instance_limits";
export const EXECUTOR_LIMITS = {
  /** Guest heap for an empty invocation; grows with the serialized input. */
  baseMemoryBytes: 16 * 1024 * 1024,
  /** Heap per input byte: the JSON text, its parsed form and the output. */
  memoryPerInputByte: 3,
  stackBytes: 256 * 1024,
  /** Wall budget for an empty invocation; grows with the serialized input. */
  wallMs: 100,
  wallMsPerMiB: 40,
  interruptPolls: 128,
  interruptPollsPerMiB: 64,
};
export { EXECUTOR_INPUT_MAX_BYTES, EXECUTOR_OUTPUT_MAX_BYTES };
export function executorBudget(inputBytes: number) {
  const mib = inputBytes / MIB;
  return {
    memoryBytes: Math.ceil(
      EXECUTOR_LIMITS.baseMemoryBytes +
        inputBytes * EXECUTOR_LIMITS.memoryPerInputByte,
    ),
    wallMs: Math.ceil(
      EXECUTOR_LIMITS.wallMs + mib * EXECUTOR_LIMITS.wallMsPerMiB,
    ),
    interruptPolls: Math.ceil(
      EXECUTOR_LIMITS.interruptPolls +
        mib * EXECUTOR_LIMITS.interruptPollsPerMiB,
    ),
  };
}
/**
 * The API admits arguments and state against their own limits before calling
 * the Executor; re-serializing each field here would cost another copy of a
 * 50 MiB payload, so the Executor bounds only the combined input.
 */
function checkInput(serialized: string): number {
  const total = utf8Bytes(serialized);
  if (total > EXECUTOR_INPUT_MAX_BYTES)
    throw new OperationError(
      "operation_input_limit",
      413,
      sizeLimitDetails(EXECUTOR_INPUT_MAX_BYTES, total),
    );
  return total;
}
export function executeIsolated(
  engine: QuickJSWASMModule,
  bundle: ExecutionBundle,
  input: unknown,
  validateOnly = false,
): unknown {
  return JSON.parse(
    executeIsolatedText(engine, bundle, JSON.stringify(input), validateOnly),
  );
}
/**
 * Runs one invocation from its serialized input and returns the serialized
 * output. The Executor Worker uses this form so a large payload crosses the
 * host as text once, rather than being parsed and re-serialized around the
 * guest.
 */
export function executeIsolatedText(
  engine: QuickJSWASMModule,
  bundle: ExecutionBundle,
  serialized: string,
  validateOnly = false,
): string {
  return run(engine, bundle, serialized, validateOnly, "whole").whole;
}
export type ExecutorOutputParts = {
  /** `{operations: [...], result?: ...}` with no other keys. */
  shapeOk: boolean;
  hasResult: boolean;
  resultJson: string;
  operationsJson: string;
  resultBytes: number;
  operationsBytes: number;
};
/**
 * Serializes the result and the state operations separately so the API can
 * enforce the result limit from a byte count, before parsing either part.
 */
export function executeIsolatedParts(
  engine: QuickJSWASMModule,
  bundle: ExecutionBundle,
  serialized: string,
): ExecutorOutputParts {
  return run(engine, bundle, serialized, false, "parts").parts!;
}
function run(
  engine: QuickJSWASMModule,
  bundle: ExecutionBundle,
  serialized: string,
  validateOnly: boolean,
  mode: "whole" | "parts",
): { whole: string; parts?: ExecutorOutputParts } {
  const inputBytes = checkInput(serialized);
  const budget = executorBudget(inputBytes);
  const runtime = engine.newRuntime(),
    context = runtime.newContext();
  let ticks = 0;
  const deadline = Date.now() + budget.wallMs;
  runtime.setMemoryLimit(budget.memoryBytes);
  runtime.setMaxStackSize(EXECUTOR_LIMITS.stackBytes);
  runtime.setInterruptHandler(
    () => ++ticks > budget.interruptPolls || Date.now() > deadline,
  );
  runtime.setModuleLoader(
    (name) => {
      if (!Object.hasOwn(bundle.modules, name))
        throw new Error("module_not_in_bundle");
      return bundle.modules[name];
    },
    (base, name) => (name === "__entry__" ? name : resolveModule(base, name)),
  );
  function evaluate(
    code: string,
    path: string,
    type: "global" | "module" = "global",
  ) {
    const handle = context.evalCode(code, path, { type });
    if (handle.error) {
      const message = context.dump(handle.error);
      handle.dispose();
      if (
        message &&
        typeof message === "object" &&
        (message as { message?: unknown }).message === "output_limit"
      )
        throw new OperationError(
          "operation_output_limit",
          413,
          sizeLimitDetails(EXECUTOR_OUTPUT_MAX_BYTES),
        );
      throw new OperationError("operation_executor_rejected", 422);
    }
    handle.dispose();
  }
  try {
    // No host functions are installed. Guest globals cannot access the Worker's
    // fetch, environment, filesystem, OAuth or database. Disable ambient entropy
    // before loading any untrusted module, including top-level code.
    evaluate(
      `for (const key of ['Date','performance','crypto','fetch','WebSocket','XMLHttpRequest','setTimeout','setInterval','console','WebAssembly','SharedArrayBuffer','Atomics']) Object.defineProperty(globalThis,key,{value:undefined,writable:false,configurable:false});Object.defineProperty(Math,'random',{value:undefined,writable:false,configurable:false});`,
      "policy.js",
    );
    const value = context.newString(serialized);
    context.setProp(context.global, "__invocation_json", value);
    value.dispose();
    const serializeWhole = `const text=JSON.stringify(output);if(typeof text!=='string'||text.length>${EXECUTOR_OUTPUT_MAX_BYTES})throw new Error('output_limit');
   globalThis.__result_json=text;`;
    const serializeParts = `const shape=!!output&&typeof output==='object'&&!Array.isArray(output)&&Array.isArray(output.operations)&&Object.keys(output).every(k=>k==='operations'||k==='result');
   const has=shape&&output.result!==undefined;
   const r=shape?JSON.stringify(has?output.result:null):'null';const o=shape?JSON.stringify(output.operations):'[]';
   if(typeof r!=='string'||typeof o!=='string')throw new Error('invalid_output');
   if(r.length+o.length>${EXECUTOR_OUTPUT_MAX_BYTES})throw new Error('output_limit');
   globalThis.__result_json=r;globalThis.__operations_json=o;globalThis.__shape=shape?(has?2:1):0;`;
    // The guest length check is a UTF-16 lower bound that stops a runaway
    // stringify early; the byte-accurate check below is authoritative.
    evaluate(
      `import {${bundle.export} as execute} from ${JSON.stringify("./" + bundle.module)};
   if(typeof execute!=="function")throw new Error("export_not_function");
   const output=${validateOnly ? "{validated:true}" : "execute(JSON.parse(globalThis.__invocation_json))"};
   globalThis.__invocation_json=undefined;
   if(output && typeof output.then==='function')throw new Error('async_not_supported');
   ${mode === "parts" ? serializeParts : serializeWhole}`,
      "entry.js",
      "module",
    );
    const read = (name: string) => {
      const handle = context.getProp(context.global, name);
      try {
        return context.getString(handle);
      } finally {
        handle.dispose();
      }
    };
    const outputLimit = (bytes: number) => {
      if (bytes > EXECUTOR_OUTPUT_MAX_BYTES)
        throw new OperationError(
          "operation_output_limit",
          413,
          sizeLimitDetails(EXECUTOR_OUTPUT_MAX_BYTES, bytes),
        );
    };
    if (mode === "whole") {
      const whole = read("__result_json");
      outputLimit(utf8Bytes(whole));
      return { whole };
    }
    const resultJson = read("__result_json");
    const operationsJson = read("__operations_json");
    const shapeHandle = context.getProp(context.global, "__shape");
    const shape = context.getNumber(shapeHandle);
    shapeHandle.dispose();
    const resultBytes = utf8Bytes(resultJson);
    const operationsBytes = utf8Bytes(operationsJson);
    outputLimit(resultBytes + operationsBytes);
    return {
      whole: "",
      parts: {
        shapeOk: shape > 0,
        hasResult: shape === 2,
        resultJson,
        operationsJson,
        resultBytes,
        operationsBytes,
      },
    };
  } finally {
    context.dispose();
    runtime.dispose();
  }
}
