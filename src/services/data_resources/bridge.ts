export const DATA_BRIDGE_PATH = "/__ato/data-v1.js";
/** The private mirror and frozen retries live only in this JS realm. */
export const DATA_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  if (window.__atoDataRuntime) return;
  var schema;
  try { schema = JSON.parse(document.getElementById("__ato_schema_v1").textContent).schema_id; } catch (_) { return; }
  var actor = null, generation = 0, mirrors = new Map(), pending = new Map(), subscriptions = new Set();
  function clone(value) { return JSON.parse(JSON.stringify(value)); }
  function clear(reason) {
    generation++; actor = null; mirrors.clear(); pending.clear();
    subscriptions.forEach(function(stop){stop();}); subscriptions.clear();
    window.dispatchEvent(new CustomEvent("ato:data-reset", { detail: { reason: reason } }));
  }
  function fail(code, status) { var error = new Error(code); error.code = code; error.status = status; return error; }
  async function call(path, method, body, policy) {
    var start = generation;
    var init = { method: method, credentials: "same-origin", cache: "no-store",
      headers: { "content-type": "application/json", "x-ato-observed-schema": schema },
      body: body === undefined ? undefined : JSON.stringify(body) };
    var recovery = window.__atoAuthRecovery;
    var response = await (recovery ? recovery.fetch(path, init, policy || { retry: "read" }) : fetch(path, init));
    var value = await response.json();
    if (!response.ok) {
      if ([401,403,404].includes(response.status) || ["data_actor_changed","stale_data_schema"].includes(value.error)) clear(value.error);
      throw fail(value.error || "data_request_failed", response.status);
    }
    if (start !== generation) throw fail("data_context_changed", 409);
    if (value.actor_fence) {
      if (actor && actor !== value.actor_fence) { clear("data_actor_changed"); throw fail("data_actor_changed", 409); }
      actor = value.actor_fence;
    }
    return value;
  }
  function path(slot) { return slot.startsWith("port:") ? "/__ato/data/ports/" + encodeURIComponent(slot.slice(5)) : "/__ato/data/personal/" + encodeURIComponent(slot); }
  function remember(key, value) {
    var old = mirrors.get(key);
    if (!old || old.resource_id !== value.resource_id || value.generation > old.generation ||
      (value.generation === old.generation && value.revision >= old.revision)) mirrors.set(key, clone(value));
    return clone(mirrors.get(key));
  }
  async function read(slot) {
    // Opening resolves-or-creates by (actor, instance, slot), so the slot is its idempotency key.
    var value = slot.startsWith("port:") ? await call(path(slot),"GET") : await call(path(slot) + "/open", "POST", actor ? {actor_fence:actor} : {}, { retry: "replayable", key: path(slot) });
    return remember(slot, value);
  }
  async function transmit(slot, frozen) {
    var receipt = await call(path(slot) + "/operations", "POST", frozen, { retry: "replayable", key: frozen.operation_id });
    if (pending.get(slot) === frozen) pending.delete(slot);
    var previous = mirrors.get(slot);
    if (previous && receipt.revision > previous.revision) mirrors.set(slot, Object.assign({}, previous, receipt, {document:clone(frozen.changes.value)}));
    return receipt;
  }
  async function mutate(slot, changes, options) {
    options = options || {};
    if (pending.has(slot)) throw fail("data_operation_pending_use_retry",409);
    var snapshot = options.expected || await read(slot);
    var frozen = clone({ operation_id:options.operation_id || crypto.randomUUID(), actor_fence:snapshot.actor_fence,
      expected_revision:snapshot.revision, expected_generation:snapshot.generation, access:snapshot.access, changes:changes });
    pending.set(slot,frozen);
    try { return await transmit(slot,frozen); }
    catch (error) { if (error.status && error.status < 500) pending.delete(slot); error.operation_id=frozen.operation_id; throw error; }
  }
  async function retry(slot) {
    var frozen=pending.get(slot);
    if (!frozen) throw fail("no_pending_data_operation",409);
    if (actor !== frozen.actor_fence) { clear("data_actor_changed"); throw fail("data_actor_changed",409); }
    return transmit(slot,frozen);
  }
  async function subscribe(slot, listener, onError) {
    var stopped=false, socket=null, reconnect=null, poll=null, delivered=null, backoff=500;
    function stop(){stopped=true;if(socket)socket.close();clearTimeout(reconnect);clearInterval(poll);subscriptions.delete(stop);}
    function emit(value){if(stopped)return;if(!delivered||value.resource_id!==delivered.resource_id||value.generation>delivered.generation||(value.generation===delivered.generation&&value.revision>delivered.revision)){delivered=value;listener(clone(value));}}
    async function refresh(){try{emit(await read(slot));}catch(error){if(onError)onError(error);}}
    async function connect(){
      if(stopped)return;
      try { var snapshot=await read(slot);if(stopped)return;emit(snapshot);
        var url=new URL(path(slot)+"/subscribe",location.href);url.protocol=url.protocol==='https:'?'wss:':'ws:';url.searchParams.set('schema',schema);
        socket=new WebSocket(url);
        socket.onopen=function(){backoff=500;refresh();};
        socket.onmessage=function(event){try{var n=JSON.parse(event.data);if(n.resource_id===snapshot.resource_id&&Number.isSafeInteger(n.revision)&&Number.isSafeInteger(n.generation)&&(!delivered||n.generation>delivered.generation||(n.generation===delivered.generation&&n.revision>delivered.revision)))refresh();}catch(error){if(onError)onError(error);}};
        socket.onclose=function(event){if(event.code===4003){clear('data_access_revoked');return;}if(!stopped){reconnect=setTimeout(connect,backoff);backoff=Math.min(backoff*2,10000);}};
      }catch(error){if(onError)onError(error);if(!stopped){reconnect=setTimeout(connect,backoff);backoff=Math.min(backoff*2,10000);}}
    }
    subscriptions.add(stop);poll=setInterval(refresh,15000);await connect();return stop;
  }
  window.personalData = Object.freeze({read:read,mutate:mutate,retry:retry,clear:clear,subscribe:subscribe});
  window.ato = window.ato || {};
  window.ato.personalData = window.personalData;
  window.ato.data = Object.freeze({
    requirements:function(){return call("/__ato/data/requirements","GET");},
    open:async function(port){
      var key="port:"+port; await read(key);
      return Object.freeze({read:function(){return read(key);},mutate:function(changes,options){return mutate(key,changes,options);},retry:function(){return retry(key);},subscribe:function(listener,onError){return subscribe(key,listener,onError);},
      /* What the connected data says it is. Prose for a person to read, not a
         schema this runtime enforces; it may be absent, and may not match. */
      description:function(){return call(path(key)+"/description","GET");}});
    }
  });
  window.__atoDataRuntime = Object.freeze({call:call,remember:remember,clear:clear});
  window.addEventListener("pagehide",function(){clear("page_hidden");});
  document.addEventListener("visibilitychange",function(){
    if(document.visibilityState === "visible" && actor) call("/__ato/data/context","GET").catch(function(){clear("data_context_unavailable");});
  });
})();
`;

export function injectDataBridge(html: string): string {
  return html.replace(
    /(<script src="\/__ato\/instance-state-bridge-v1\.js[^"]*"><\/script>)/,
    '$1<script src="' + DATA_BRIDGE_PATH + '"></script>',
  );
}
