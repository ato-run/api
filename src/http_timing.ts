/** Opt-in diagnostic correlation. Never records SQL, parameters, URLs or principals. */
const TRACE_PARAM = "__ato_trace";
const traces = new WeakMap<object, HttpTiming>();
const statementTargets = new WeakMap<object, D1PreparedStatement>();

export function startupTrace(request: Request) {
  const url = new URL(request.url);
  const id = url.searchParams.get(TRACE_PARAM);
  const attempt = Number(url.searchParams.get("__ato_attempt") ?? "1");
  return id &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id) &&
    Number.isSafeInteger(attempt) &&
    attempt > 0 &&
    attempt <= 10000
    ? { id, attempt }
    : null;
}

type Span = {
  name: string;
  start_ms: number;
  duration_ms: number;
  operation?: string;
};
export class HttpTiming {
  readonly start = performance.now();
  readonly requestId = crypto.randomUUID();
  readonly spans: Span[] = [];
  queries = 0;
  calls = 0;
  constructor(readonly trace: { id: string; attempt: number }) {}
  record(name: string, start: number, operation?: string) {
    if (this.spans.length < 64)
      this.spans.push({
        name,
        start_ms: start - this.start,
        duration_ms: performance.now() - start,
        ...(operation ? { operation } : {}),
      });
  }
  async measure<T>(name: string, task: () => Promise<T>): Promise<T> {
    const start = performance.now();
    try {
      return await task();
    } finally {
      this.record(name, start);
    }
  }
  point(name: string) {
    this.record(name, performance.now());
  }
  response(response: Response, request: Request, allowedOrigins: string[]) {
    // WebSocket upgrade Responses cannot be reconstructed with the normal constructor.
    if (response.status === 101) return response;
    const total = performance.now() - this.start;
    const headers = new Headers(response.headers);
    const server = [
      headers.get("Server-Timing"),
      `ato_total;dur=${total.toFixed(1)}`,
      `ato_trace;desc="${this.trace.id}"`,
      `ato_request;desc="${this.requestId}"`,
      `ato_queries;desc="${this.queries}"`,
      `ato_db_calls;desc="${this.calls}"`,
      ...this.spans
        .filter((s) => s.name !== "db")
        .map((s) => `ato_${s.name};dur=${s.duration_ms.toFixed(1)}`),
    ]
      .filter(Boolean)
      .join(", ");
    headers.set("Server-Timing", server);
    headers.set("Timing-Allow-Origin", allowedOrigins.join(", "));
    headers.set("Cache-Control", "private, no-store");
    const kind = new URL(request.url).pathname.includes("/discover/")
      ? "startup"
      : "document";
    console.debug(
      "[ato:http-timing]",
      JSON.stringify({
        trace_id: this.trace.id,
        attempt: this.trace.attempt,
        request_id: this.requestId,
        kind,
        status: response.status,
        total_ms: total,
        queries: this.queries,
        db_calls: this.calls,
        spans: this.spans,
      }),
    );
    return new Response(response.body, {
      status: response.status,
      statusText: response.statusText,
      headers,
    });
  }
}

/** Preserve method receivers and unwrap statements at D1 batch/session boundaries. */
export function timedDatabase(d1: D1Database, timing: HttpTiming): D1Database {
  const statement = (raw: D1PreparedStatement): D1PreparedStatement => {
    const wrapped = new Proxy(raw, {
      get(target, key) {
        if (key === "bind")
          return (...args: unknown[]) => statement(target.bind(...args));
        const value = Reflect.get(target, key, target);
        if (typeof value !== "function") return value;
        if (["all", "first", "run", "raw"].includes(String(key)))
          return async (...args: unknown[]) => {
            const start = performance.now();
            timing.queries++;
            timing.calls++;
            try {
              return await value.apply(target, args);
            } finally {
              timing.record("db", start, String(key));
            }
          };
        return value.bind(target);
      },
    });
    statementTargets.set(wrapped, raw);
    return wrapped;
  };
  const wrap = <T extends object>(raw: T): T => {
    const wrapped = new Proxy(raw, {
      get(target, key) {
        const value: unknown = Reflect.get(target, key, target);
        if (typeof value !== "function") return value;
        if (key === "prepare")
          return (query: string) => statement(value.call(target, query));
        if (key === "withSession")
          return (...args: unknown[]) => wrap(value.apply(target, args));
        if (key === "batch")
          return async (items: D1PreparedStatement[]) => {
            const start = performance.now();
            timing.queries += items.length;
            timing.calls++;
            try {
              return await value.call(
                target,
                items.map((item) => statementTargets.get(item) ?? item),
              );
            } finally {
              timing.record("db", start, "batch");
            }
          };
        return value.bind(target);
      },
    });
    traces.set(wrapped, timing);
    return wrapped;
  };
  return wrap(d1);
}

export function httpTiming(d1: D1Database) {
  return traces.get(d1);
}
export function timeRequest<T>(
  d1: D1Database,
  name: string,
  task: () => Promise<T>,
) {
  return httpTiming(d1)?.measure(name, task) ?? task();
}
