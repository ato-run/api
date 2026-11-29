/** Cooperative, bounded document parking. This does not suspend a Run or grant access. */
export const SURFACE_RETENTION_JS = String.raw`(function () {
  "use strict";
  if (window.__atoRetention) return;
  var held = false, blocked = null, activeFetches = 0, activeXhrs = 0, expiry = null;
  var native = {
    fetch: window.fetch.bind(window), raf: window.requestAnimationFrame.bind(window),
    cancel: window.cancelAnimationFrame.bind(window), timeout: window.setTimeout.bind(window),
    clear: window.clearTimeout.bind(window), interval: window.setInterval.bind(window)
  };
  var frames = new Map(), timers = new Map(), sockets = new Set(), serial = -1;
  window.requestAnimationFrame = function (callback) {
    var id = serial--, item = { callback: callback, handle: null };
    frames.set(id, item);
    if (!held) item.handle = native.raf(function (at) { frames.delete(id); callback(at); });
    return id;
  };
  window.cancelAnimationFrame = function (id) {
    var item = frames.get(id);
    if (!item) return native.cancel(id);
    if (item.handle !== null) native.cancel(item.handle);
    frames.delete(id);
  };
  function arm(id, item) {
    item.started = performance.now();
    item.handle = native.timeout(function () {
      item.handle = null;
      if (!item.interval) timers.delete(id);
      item.callback.apply(window, item.args);
      if (item.interval && timers.has(id) && !held) { item.remaining = item.delay; arm(id, item); }
    }, item.remaining);
  }
  function timer(callback, delay, interval, args) {
    // String timers are not part of the cooperative suspension contract.
    if (typeof callback !== "function") { blocked = "string_timer"; return (interval ? native.interval : native.timeout)(callback, delay); }
    var id = serial--;
    var item = { callback: callback, args: args, delay: Math.max(0, Number(delay) || 0),
      interval: interval, handle: null, remaining: Math.max(0, Number(delay) || 0), started: performance.now() };
    timers.set(id, item); if (!held) arm(id, item); return id;
  }
  window.setTimeout = function (callback, delay) { return timer(callback, delay, false, Array.prototype.slice.call(arguments, 2)); };
  window.setInterval = function (callback, delay) { return timer(callback, delay, true, Array.prototype.slice.call(arguments, 2)); };
  window.clearTimeout = window.clearInterval = function (id) {
    var item = timers.get(id);
    if (!item) return native.clear(id);
    if (item.handle !== null) native.clear(item.handle); timers.delete(id);
  };
  window.fetch = function () {
    if (held) return Promise.reject(new DOMException("Surface is parked", "AbortError"));
    activeFetches++;
    return native.fetch.apply(window, arguments).finally(function () { activeFetches--; });
  };
  if (window.WebSocket) window.WebSocket = new Proxy(window.WebSocket, { construct: function (Target, args) {
    if (held) throw new DOMException("Surface is parked", "InvalidStateError");
    var socket = Reflect.construct(Target, args); sockets.add(socket);
    socket.addEventListener("close", function () { sockets.delete(socket); }); return socket;
  }});
  if (window.XMLHttpRequest) window.XMLHttpRequest = new Proxy(window.XMLHttpRequest, { construct: function (Target, args) {
    if (held) throw new DOMException("Surface is parked", "InvalidStateError");
    var xhr = Reflect.construct(Target, args), sending = false, send = xhr.send.bind(xhr);
    function finished() { if (sending) { sending = false; activeXhrs--; } }
    xhr.addEventListener("loadend", finished);
    xhr.send = function () {
      if (held) throw new DOMException("Surface is parked", "InvalidStateError");
      if (!sending) { sending = true; activeXhrs++; }
      try { return send.apply(xhr, arguments); } catch (error) { finished(); throw error; }
    };
    return xhr;
  }});
  // Work in separate contexts or persistent streams cannot be frozen here.
  ["Worker", "SharedWorker", "EventSource", "RTCPeerConnection"].forEach(function (name) {
    if (window[name]) window[name] = new Proxy(window[name], { construct: function (Target, args) {
      if (held) throw new DOMException("Surface is parked", "InvalidStateError");
      blocked = name; return Reflect.construct(Target, args);
    }});
  });
  window.addEventListener("message", function (event) {
    if (held && event.data?.type !== "ato.session-control.v1") event.stopImmediatePropagation();
  }, true);
  if (navigator.sendBeacon) {
    var beacon = navigator.sendBeacon.bind(navigator);
    navigator.sendBeacon = function () { return held ? false : beacon.apply(navigator, arguments); };
  }
  window.__atoRetention = {
    diagnostics: function () { return { active_fetches: activeFetches, active_xhrs: activeXhrs, unsupported_context: blocked }; },
    park: async function () {
      var contract = window.atoStartup && window.atoStartup.retention;
      if (held || !contract) throw new Error("Surface not retainable");
      if (blocked) throw new Error("Unsupported surface context");
      if (activeFetches || activeXhrs) throw new Error("Surface busy");
      if (document.querySelector("iframe")) throw new Error("Nested surface");
      var bytes = contract.memoryBytes();
      // A complete 3D world includes decoded texture and GPU copies. Keep the
      // smaller budget unless the browser reports at least 8 GiB of memory.
      var budget = navigator.deviceMemory >= 8 ? 536870912 : 268435456;
      if (!Number.isFinite(bytes) || bytes <= 0 || bytes > budget) throw new Error("Retention budget exceeded");
      await contract.suspend();
      // A callback may have started work while suspension was being prepared.
      if (activeFetches || activeXhrs) throw new Error("Surface busy");
      held = true;
      frames.forEach(function (item) { if (item.handle !== null) native.cancel(item.handle); item.handle = null; });
      timers.forEach(function (item) {
        if (item.handle !== null) { native.clear(item.handle); item.remaining = Math.max(0, item.remaining - (performance.now() - item.started)); }
        item.handle = null;
      });
      sockets.forEach(function (socket) { socket.close(1000, "Surface parked"); });
      expiry = native.timeout(function () { location.replace("about:blank"); }, 30000);
      return bytes;
    },
    restore: async function () {
      if (!held) throw new Error("Surface is not parked");
      // Use the captured fetch while app fetch/timers remain suspended. Live authority is mandatory.
      var response = await native.fetch("/__ato/app-view/refresh", { method: "POST", credentials: "same-origin", cache: "no-store" });
      if (response.status !== 204) throw new Error("Surface authority expired");
      await window.atoStartup.retention.resume();
      native.clear(expiry); expiry = null; held = false;
      timers.forEach(function (item, id) { arm(id, item); });
      frames.forEach(function (item, id) {
        item.handle = native.raf(function (at) { frames.delete(id); item.callback(at); });
      });
    }
  };
})();
`;
