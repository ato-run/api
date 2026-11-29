import { surfaceControlBridgeJs } from "./surface_control_asset";
import { appNavigationBridgeJs } from "./navigation_asset";
/** Host-managed InstanceState sync. Browser localStorage is a mirror; D1 is truth. */
const INSTANCE_STATE_BRIDGE_TEMPLATE = String.raw`
(function () {
  "use strict";
  if (window.__atoInstanceState) return;
  var STATE_ELEMENT_ID = "__ato_instance_state_v1";
  var SCHEMA_ELEMENT_ID = "__ato_schema_v1";
  var OBSERVED_SCHEMA_HEADER = "x-ato-observed-schema";
  var ENDPOINT = "/__ato/instance-state/local-storage";
  var PROTOCOL = "ato.browser-instance-state@1";
  var CONTROL_PROTOCOL = "ato.instance-state-control@1";
  var STATE_VERSION = 1;
  var BATCH_MS = 150;
  var storage;
  try { storage = window.localStorage; } catch (_) { return; }
  function documentJson(id) {
    try { return JSON.parse(document.getElementById(id).textContent); } catch (_) { return null; }
  }
  var injected = documentJson(STATE_ELEMENT_ID);
  if (!storage || !injected || injected.version !== 1 || !Array.isArray(injected.local_storage)) return;
  var schema = documentJson(SCHEMA_ELEMENT_ID);
  var observedSchema = schema && schema.schema_id;
  var meta = documentJson("__ato_state_sync_v1") || { revision: 0, generation: 0 };
  if (meta.persistence === "session") {
    Object.defineProperty(window, "__atoInstanceState", { value: Object.freeze({
      version: STATE_VERSION, persistence: "session",
      flush: function () { return Promise.resolve(true); },
      sync: function () { return Promise.resolve(); },
      subscribe: function () { return function () {}; }
    }) });
    return; // Native browser storage belongs only to this fresh trial origin.
  }
  var revision = meta.revision;
  var generation = meta.generation;
  var clientId = crypto.randomUUID(); // per document, never shared via local/session storage
  var rawGet = storage.getItem.bind(storage), rawSet = storage.setItem.bind(storage);
  var rawRemove = storage.removeItem.bind(storage), rawKey = storage.key.bind(storage);
  var pending = [], active = null, sending = false, operationOnly = false, batchTimer = null;
  var syncing = null, syncMustSucceed = false, syncAgain = false, socket = null, backoff = 500;
  var subscribers = [], stale = false, full = false, synthetic = false;
  var consecutiveFailures = 0, noticeShown = false, staleNoticeShown = false, fullNoticeShown = false;
  var confirmed = entriesMap(injected.local_storage);
  // Auth recovery (when the host injected it) holds a 401 until the session is
  // back; the batch keeps its operation_id, so a replay is recognized.
  function guardedFetch(url, init, policy) {
    var recovery = window.__atoAuthRecovery;
    return recovery ? recovery.fetch(url, init, policy) : fetch(url, init);
  }
  var snapshot = readSnapshot();
  applyMirror(confirmed, false);

  function entriesMap(entries) {
    var result = Object.create(null);
    entries.forEach(function (entry) { result[entry.key] = entry.value; });
    return result;
  }
  function readSnapshot() {
    var result = Object.create(null);
    for (var i = 0; i < storage.length; i++) {
      var key = rawKey(i); if (key !== null) result[key] = rawGet(key);
    }
    return result;
  }
  function notify(detail) {
    subscribers.slice().forEach(function (cb) {
      try { cb(detail); } catch (error) { console.warn("InstanceState subscriber failed", error); }
    });
  }
  function applyMirror(next, remote) {
    var before = readSnapshot();
    var keys = Object.keys(Object.assign(Object.create(null), before, next));
    var changed = [];
    keys.forEach(function (key) {
      if (before[key] === next[key]) return;
      if (next[key] === undefined) rawRemove(key); else rawSet(key, next[key]);
      changed.push(key);
    });
    // Update comparison state BEFORE dispatching any application callbacks.
    snapshot = readSnapshot();
    if (!remote || !changed.length) return;
    synthetic = true;
    try {
      changed.forEach(function (key) {
        window.dispatchEvent(new StorageEvent("storage", { key: key,
          oldValue: before[key] === undefined ? null : before[key],
          newValue: next[key] === undefined ? null : next[key], storageArea: storage, url: location.href }));
      });
    } finally { synthetic = false; }
    notify({ source: "remote", revision: revision, generation: generation, state_key: "local_storage" });
  }
  function applyOperations(map, operations) {
    operations.forEach(function (op) {
      if (op.kind === "clear") Object.keys(map).forEach(function (key) { delete map[key]; });
      else if (op.kind === "remove") delete map[op.key];
      else map[op.key] = op.value;
    });
  }
  function renderMirror() {
    var next = Object.assign(Object.create(null), confirmed);
    if (active) applyOperations(next, active.operations);
    applyOperations(next, pending);
    applyMirror(next, true);
  }
  function enqueue(op) {
    if (stale || full || operationOnly) return;
    if (op.kind === "clear") pending = [op];
    else {
      pending = pending.filter(function (item) { return item.kind === "clear" || item.key !== op.key; });
      pending.push(op);
    }
    scheduleFlush();
  }
  function reconcileSnapshot() {
    var current = readSnapshot();
    Object.keys(current).forEach(function (key) {
      if (snapshot[key] !== current[key]) enqueue({ kind: "set", key: key, value: current[key] });
    });
    Object.keys(snapshot).forEach(function (key) {
      if (!(key in current)) enqueue({ kind: "remove", key: key });
    });
    snapshot = current;
  }
  // Storage is a WebIDL named-property object. Patch the prototype, not own
  // properties (real browsers can turn those into persisted string keys).
  var proto = Object.getPrototypeOf(storage);
  ["setItem", "removeItem", "clear"].forEach(function (name) {
    var original = proto[name];
    Object.defineProperty(proto, name, { configurable: true, writable: true, enumerable: false, value: function () {
      if (this !== storage) return original.apply(this, arguments);
      // Capture only the mutation this document made. Scanning all keys here
      // could claim a sibling tab's write before its storage event arrives.
      var key = name === "clear" ? null : String(arguments[0]);
      var before = key === null ? null : rawGet(key);
      var result = original.apply(this, arguments);
      if (name === "clear") { snapshot = readSnapshot(); enqueue({ kind: "clear" }); }
      else {
        var after = rawGet(key);
        if (after === null) delete snapshot[key]; else snapshot[key] = after;
        if (before !== after) enqueue(after === null ? { kind: "remove", key: key } : { kind: "set", key: key, value: after });
      }
      return result;
    }});
  });
  // A different document owns native storage mutations. Adopt its mirror,
  // never upload those changes a second time. Property assignments in this
  // document are still detected by the snapshot poll.
  window.addEventListener("storage", function (event) {
    if (synthetic || event.storageArea !== storage) return;
    if (event.key === null) snapshot = readSnapshot();
    else {
      var current = rawGet(event.key);
      if (current === null) delete snapshot[event.key]; else snapshot[event.key] = current;
    }
    notify({ source: "storage", revision: revision, generation: generation, state_key: "local_storage" });
  });
  function scheduleFlush() {
    if (batchTimer !== null || stale || full) return;
    batchTimer = setTimeout(function () { batchTimer = null; flushNow(false); }, consecutiveFailures ? Math.min(30000, 500 * Math.pow(2, consecutiveFailures)) : BATCH_MS);
  }
  function flushNow(unloading) {
    if (stale || full || operationOnly || sending) return Promise.resolve(false);
    reconcileSnapshot();
    if (!active && pending.length) {
      active = { protocol: PROTOCOL, operation_id: crypto.randomUUID(), source_client_id: clientId,
        generation: generation, operations: pending };
      pending = [];
    }
    if (!active) return Promise.resolve(true);
    var batch = active;
    sending = true;
    var headers = { "content-type": "application/json" };
    if (observedSchema) headers[OBSERVED_SCHEMA_HEADER] = observedSchema;
    var body = JSON.stringify(batch);
    // WebKit rejects keepalive bodies over ~64 KiB while the server accepts up
    // to 16 MiB of browser state, so only unload beacons may use keepalive and
    // only when the body fits well inside the transport budget. A normal save
    // must never use keepalive or large boards silently stop persisting.
    var init = { method: "POST", credentials: "same-origin", cache: "no-store",
      headers: headers, body: body };
    var bodyBytes = new TextEncoder().encode(body).byteLength;
    if (!!unloading && bodyBytes <= 60000) init.keepalive = true;
    return guardedFetch(ENDPOINT, init,
      { retry: "replayable", key: batch.operation_id }).then(function (response) {
      return response.json().then(function (body) {
        if (active !== batch) return false; // reset discarded this generation during the request
        if (body.error === "stale_generation") {
          active = null; pending = []; return syncState().then(function () { return false; });
        }
        if (body.error === "instance_state_operations_required") {
          active = null; pending = []; operationOnly = true;
          return syncState().then(function () {
            showNotice();
            var notice = document.getElementById("__ato-instance-state-notice");
            if (notice) notice.textContent = "This app saves through declared operations. Reload the app.";
            return false;
          });
        }
        if (body.error === "stale_schema") {
          active = null; pending = []; stale = true; showStaleNotice(); return false;
        }
        if (response.status === 507) { full = true; showFullNotice(); return false; }
        if (!response.ok) throw new Error(body.error || "save_failed");
        active = null;
        revision = Math.max(revision, body.revision);
        consecutiveFailures = 0; hideNotice();
        return syncState().then(function () { return true; });
      });
    }).catch(function () {
      consecutiveFailures++;
      if (consecutiveFailures >= 3) showNotice();
      return false; // retain exact batch and operation_id, separate from new local edits
    }).finally(function () {
      sending = false;
      if (active || pending.length) scheduleFlush();
    });
  }
  function syncState(requireSuccess) {
    if (stale) return requireSuccess === true ? Promise.reject(new Error("stale_schema")) : Promise.resolve();
    if (syncing) {
      // A post-commit refresh must not settle on a read started before commit.
      if (requireSuccess === true) return syncing.catch(function () {}).then(function () { return syncState(true); });
      syncAgain = true; return syncing;
    }
    syncMustSucceed = requireSuccess === true;
    syncing = guardedFetch(ENDPOINT, { credentials: "same-origin", cache: "no-store" }, { retry: "read" }).then(function (res) {
      if (!res.ok) throw new Error("state_sync_failed");
      return res.json();
    }).then(function (body) {
      if (body.schema_id !== observedSchema) {
        active = null; pending = []; stale = true; showStaleNotice();
        if (syncMustSucceed) throw new Error("stale_schema");
        return;
      }
      if (body.generation < generation || body.revision < revision) return;
      if (body.generation > generation) {
        active = null; pending = []; generation = body.generation;
        // Do not capture old mirror differences as operations in the new generation.
      } else reconcileSnapshot();
      revision = body.revision;
      confirmed = entriesMap(body.state.local_storage);
      renderMirror();
    }).catch(function (error) { if (syncMustSucceed) throw error; /* polling and reconnect recover missed notifications */ })
      .finally(function () {
        syncing = null; syncMustSucceed = false;
        if (syncAgain) { syncAgain = false; syncState(); }
      });
    return syncing;
  }
  function connect() {
    if (stale) return;
    try {
      socket = new WebSocket((location.protocol === "https:" ? "wss://" : "ws://") +
        location.host + "/__ato/app-room/connect", ["ato.app-room.v1"]);
    } catch (_) { setTimeout(connect, backoff); return; }
    socket.onopen = function () { backoff = 500; syncState(); };
    socket.onmessage = function (event) {
      var msg; try { msg = JSON.parse(event.data); } catch (_) { return; }
      if (msg.kind === "state_changed" && msg.state_key === "local_storage" &&
          (msg.generation > generation || msg.revision > revision)) syncState();
    };
    socket.onclose = function (event) {
      socket = null;
      if (event.code === 4003) { stale = true; active = null; pending = []; return; }
      setTimeout(connect, backoff); backoff = Math.min(backoff * 2, 15000);
    };
    socket.onerror = function () { if (socket) socket.close(); };
  }
  Object.defineProperty(window, "__atoInstanceState", { value: Object.freeze({
    version: STATE_VERSION, flush: function () { return flushNow(false); }, sync: function (options) { return syncState(!!(options && options.requireSuccess)); },
    subscribe: function (cb) {
      subscribers.push(cb);
      return function () { subscribers = subscribers.filter(function (item) { return item !== cb; }); };
    }
  }) });
  // A framing Ato UI may request one explicit persistence fence before it asks
  // the control plane to export saved data. The allow-list is generated from
  // the same environment setting as CSP frame-ancestors; no referrer is
  // available because both the PWA and this response intentionally suppress
  // it. No state bytes cross postMessage.
  var allowedParentOrigins = "__ATO_ALLOWED_PARENT_ORIGINS__";
  function flushForExport(attempt) {
    if (attempt >= 200) return Promise.resolve(false);
    reconcileSnapshot();
    if (sending) {
      return new Promise(function (resolve) {
        setTimeout(function () { resolve(flushForExport(attempt + 1)); }, 50);
      });
    }
    return flushNow(false).then(function (ok) {
      if (!ok) return false;
      reconcileSnapshot();
      if (active || pending.length || sending) return flushForExport(attempt + 1);
      return true;
    });
  }
  window.addEventListener("message", function (event) {
    var message = event.data;
    if (allowedParentOrigins.indexOf(event.origin) < 0 || event.source !== window.parent ||
        !message || message.protocol !== CONTROL_PROTOCOL || message.type !== "flush" ||
        typeof message.request_id !== "string") return;
    flushForExport(0).then(function (ok) {
      window.parent.postMessage({ protocol: CONTROL_PROTOCOL, type: "flush-result",
        request_id: message.request_id, ok: ok, revision: revision, generation: generation }, event.origin);
    });
  });
  setInterval(reconcileSnapshot, 1000);
  setInterval(syncState, 30000);
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") { syncState(); scheduleFlush(); }
    else flushNow(true);
  });
  window.addEventListener("pagehide", function () { flushNow(true); });
  window.addEventListener("online", function () { syncState(); scheduleFlush(); });
  syncState(); connect();
  function showNotice() {
    if (noticeShown) return;
    noticeShown = true;
    try {
      var notice = document.createElement("div");
      notice.id = "__ato-instance-state-notice";
      notice.textContent = "Changes are not being saved";
      notice.setAttribute("role", "status");
      notice.style.cssText = [
        "position:fixed",
        "z-index:2147483647",
        "left:50%",
        "bottom:16px",
        "transform:translateX(-50%)",
        "max-width:calc(100vw - 32px)",
        "padding:8px 14px",
        "border-radius:8px",
        "background:#1f2937",
        "color:#fff",
        "font:500 13px/1.4 system-ui,-apple-system,sans-serif",
        "box-shadow:0 4px 16px rgba(0,0,0,.24)",
        "pointer-events:none",
      ].join(";");
      (document.body || document.documentElement).appendChild(notice);
    } catch (error) {
      /* Nothing to attach to yet; the next failure will try again. */
    }
  }

  function hideNotice() {
    if (!noticeShown) return;
    noticeShown = false;
    try {
      var notice = document.getElementById("__ato-instance-state-notice");
      if (notice && notice.parentNode) notice.parentNode.removeChild(notice);
    } catch (error) {
      /* Already gone. */
    }
  }

  function showFullNotice() {
    if (fullNoticeShown) return;
    fullNoticeShown = true;
    try {
      var notice = document.createElement("div");
      notice.id = "__ato-instance-state-full";
      notice.textContent =
        "Your storage is full. Delete some saved data to keep saving.";
      notice.setAttribute("role", "status");
      notice.style.cssText = [
        "position:fixed",
        "z-index:2147483647",
        "left:50%",
        "bottom:16px",
        "transform:translateX(-50%)",
        "max-width:calc(100vw - 32px)",
        "padding:8px 14px",
        "border-radius:8px",
        "background:#7c2d12",
        "color:#fff",
        "font:500 13px/1.4 system-ui,-apple-system,sans-serif",
        "box-shadow:0 4px 16px rgba(0,0,0,.24)",
        "pointer-events:none",
      ].join(";");
      (document.body || document.documentElement).appendChild(notice);
    } catch (error) {
      /* Nothing to attach to yet. */
    }
  }

  function showStaleNotice() {
    if (staleNoticeShown) return;
    staleNoticeShown = true;
    try {
      var notice = document.createElement("div");
      notice.id = "__ato-instance-state-stale";
      notice.textContent = "A new version of this app is available. Reload to continue saving.";
      notice.setAttribute("role", "status");
      notice.style.cssText = [
        "position:fixed",
        "z-index:2147483647",
        "left:50%",
        "bottom:16px",
        "transform:translateX(-50%)",
        "max-width:calc(100vw - 32px)",
        "padding:8px 14px",
        "border-radius:8px",
        "background:#7c2d12",
        "color:#fff",
        "font:500 13px/1.4 system-ui,-apple-system,sans-serif",
        "box-shadow:0 4px 16px rgba(0,0,0,.24)",
        "pointer-events:none",
      ].join(";");
      (document.body || document.documentElement).appendChild(notice);
    } catch (error) {
      /* Nothing to attach to yet. */
    }
  }
})();
`;

/** Render the bridge with the exact parent origins admitted by app-proxy CSP. */
export function instanceStateBridgeJs(parentOrigins: string[]): string {
  return (
    surfaceControlBridgeJs(parentOrigins) +
    appNavigationBridgeJs(parentOrigins) +
    INSTANCE_STATE_BRIDGE_TEMPLATE.replace(
      '"__ATO_ALLOWED_PARENT_ORIGINS__"',
      JSON.stringify(parentOrigins),
    )
  );
}

/** Default rendering retained for contract tests and non-proxy consumers. */
export const INSTANCE_STATE_BRIDGE_JS = instanceStateBridgeJs([
  "https://ato.run",
  "https://stg-app.ato.run",
]);
