export const DATA_PORTS_BRIDGE_PATH = "/__ato/data-ports/bridge-v1.js";
export const DATA_PORTS_BRIDGE_JS = String.raw`(function(){
  if (window.atoDataPorts) return;
  var base = '/__ato/data-ports';
  function failure(code, status) {
    var error = new Error(code);
    error.name = 'AtoDataPortError';
    error.code = code;
    error.status = status || null;
    return error;
  }
  async function json(path, init) {
    var response = await fetch(path, Object.assign({ credentials: 'same-origin', cache: 'no-store' }, init));
    var value = await response.json();
    if (!response.ok) throw failure(value.error || 'data_port_failed', response.status);
    return value;
  }
  function requirements() { return json(base); }
  function request(port, operation, args, key) {
    if (!key) throw failure('idempotency_key_required');
    var body = JSON.stringify({ operation: operation, arguments: args, idempotency_key: key });
    var running = null;
    function run() {
      if (!running)
        running = json(base + '/' + encodeURIComponent(port) + '/invoke', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: body
        }).finally(function(){ running = null; });
      return running;
    }
    return Object.freeze({ port: port, operation: operation, invoke: run });
  }
  Object.defineProperty(window, 'atoDataPorts', {
    value: Object.freeze({
      requirements: requirements,
      request: request,
      invoke: function(port, operation, args, key) { return request(port, operation, args, key).invoke(); }
    })
  });
})();`;