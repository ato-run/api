export const INSTANCE_OPERATION_BRIDGE_PATH = "/__ato/operation-bridge-v1.js";
export const INSTANCE_OPERATION_BRIDGE_JS = String.raw`(function(){
  if (window.atoInstanceOperations) return;
  var base = '/__ato/operations';
  function failure(code, status, details) {
    var error = new Error(code);
    error.name = 'InstanceOperationError';
    error.code = code;
    error.status = status;
    error.details = details || {};
    if (details && details.invocation_id) error.invocation_id = details.invocation_id;
    return error;
  }
  async function json(path, body, key) {
    var init = { credentials: 'same-origin', cache: 'no-store' };
    if (body !== undefined) {
      init.method = 'POST';
      init.headers = { 'content-type': 'application/json' };
      init.body = body;
    }
    var recovery = window.__atoAuthRecovery;
    var policy = body === undefined ? { retry: 'read' } : { retry: 'replayable', key: key };
    var response = await (recovery ? recovery.fetch(path, init, policy) : fetch(path, init));
    var value = await response.json();
    if (!response.ok) throw failure(value.error || 'operation_failed', response.status, value);
    return value;
  }
  function list() { return json(base); }
  function get(id) { return json(base + '/invocations/' + encodeURIComponent(id)); }
  function request(operationRef, args, key) {
    if (!key) throw failure('idempotency_key_required', null);
    // Freeze bytes before the first await. A retry must not read edited form data.
    var body = JSON.stringify({ operation_ref: operationRef, arguments: args, idempotency_key: key });
    var current = null, running = null;
    async function run() {
      if (!current) current = await json(base + '/invoke', body, key);
      while (['reserved', 'running', 'prepared'].includes(current.status)) {
        if (typeof current.invocation_id !== 'string') throw failure('operation_invalid_response', null);
        await new Promise(function(resolve) { setTimeout(resolve, 500); });
        current = await get(current.invocation_id);
      }
      if (current.status !== 'succeeded') {
        throw failure(current.error || current.status || 'operation_invalid_response', null, current);
      }
      // A failed view refresh must not disguise an already committed operation.
      try {
        if (window.__atoInstanceState) await window.__atoInstanceState.sync({ requireSuccess: true });
      } catch (_) {
        throw failure('operation_state_sync_failed', null, current);
      }
      return current;
    }
    return Object.freeze({
      operation_ref: operationRef,
      idempotency_key: key,
      invoke: function() {
        if (!running) running = run().finally(function() { running = null; });
        return running;
      }
    });
  }
  async function prepare(id, args, key) {
    if (!key) throw failure('idempotency_key_required', null);
    var frozen = JSON.stringify(args);
    if (frozen === undefined) throw failure('operation_invalid_arguments', null);
    var input = JSON.parse(frozen);
    var element = typeof document !== 'undefined' && document.getElementById('__ato_schema_v1');
    var observed = element && JSON.parse(element.textContent).schema_id;
    var catalog = await list();
    if (observed && catalog.schema_id !== observed) throw failure('stale_schema', 409);
    var operation = catalog.operations.find(function(op) { return op.id === id; });
    if (!operation) throw failure('operation_not_found', 404);
    return request(operation.operation_ref, input, key);
  }
  Object.defineProperty(window, 'atoInstanceOperations', { value: Object.freeze({
    list: list,
    get: get,
    prepare: prepare,
    invoke: async function(operationRef, args, key) { return request(operationRef, args, key).invoke(); }
  }) });
})();`;
