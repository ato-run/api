import { SURFACE_RETENTION_JS } from "./surface_retention_asset";
/** Host-managed document/audio/focus suspension; never changes the Run lease. */
export function surfaceControlBridgeJs(parentOrigins: string[]): string {
  return (
    SURFACE_RETENTION_JS +
    String.raw`(function () {
  "use strict";
  if (window.__atoSurfaceControl) return;
  window.__atoSurfaceControl = true;
  var origins = ${JSON.stringify(parentOrigins)};
  var paused = false, media = new Set(), contexts = new Set(), running = new Set();
  var proto = window.HTMLMediaElement && window.HTMLMediaElement.prototype;
  var play = proto && proto.play;
  if (play) proto.play = function () {
    if (paused) { media.add(this); return Promise.resolve(); }
    return play.apply(this, arguments);
  };
  document.addEventListener("play", function (event) {
    if (paused && event.target instanceof HTMLMediaElement) {
      media.add(event.target); event.target.pause();
    }
  }, true);
  ["AudioContext", "webkitAudioContext"].forEach(function (name) {
    var Original = window[name];
    if (!Original) return;
    window[name] = new Proxy(Original, { construct: function (Target, args) {
      var context = Reflect.construct(Target, args);
      contexts.add(context);
      var resume = context.resume.bind(context);
      context.__atoResume = resume;
      context.resume = function () {
        if (paused) { running.add(context); return Promise.resolve(); }
        return resume();
      };
      if (paused && context.state === "running") { running.add(context); context.suspend(); }
      return context;
    }});
  });
  ["keydown", "keyup", "pointerdown", "pointerup", "wheel"].forEach(function (name) {
    window.addEventListener(name, function (event) {
      if (paused) { event.preventDefault(); event.stopImmediatePropagation(); }
    }, { capture: true, passive: false });
  });
  var queue = Promise.resolve();
  window.addEventListener("message", function (event) {
    var data = event.data;
    if (event.source !== window.parent || origins.indexOf(event.origin) < 0 || !data ||
        data.type !== "ato.session-control.v1" || data.scope !== "surface" || typeof data.request_id !== "string" ||
        ["pause", "resume", "park", "restore"].indexOf(data.action) < 0) return;
    queue = queue.then(async function () {
      var ok = true;
      var memoryBytes;
      var reason;
      try {
        if (data.action === "pause" || data.action === "park") {
          // Nested frames need their own protocol; do not claim their audio is suspended.
          if (document.querySelector("iframe")) throw new Error("Nested surface");
          paused = true;
          if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
          if (document.pointerLockElement) document.exitPointerLock();
          document.querySelectorAll("audio,video").forEach(function (element) {
            if (!element.paused) { media.add(element); element.pause(); }
          });
          await Promise.all(Array.from(contexts).map(function (context) {
            if (context.state === "running") { running.add(context); return context.suspend(); }
          }));
          if (data.action === "park") memoryBytes = await window.__atoRetention.park();
        } else {
          if (data.action === "restore") await window.__atoRetention.restore();
          paused = false;
          await Promise.all(Array.from(running).map(function (context) {
            return context.state !== "closed" ? context.__atoResume() : undefined;
          }));
          running.clear();
          media.forEach(function (element) { if (element.isConnected) play.call(element).catch(function () {}); });
          media.clear();
        }
      } catch (error) {
        ok = false;
        var reasons = { "Surface not retainable": "not_ready_or_unsupported", "Unsupported surface context": "unsupported_context", "Retention budget exceeded": "memory_budget",
          "Surface busy": "busy", "Surface authority expired": "authority_expired", "Nested surface": "nested_surface" };
        reason = reasons[error?.message] || "suspension_failed";
      }
      event.source.postMessage({ type: "ato.session-control.v1.ack", action: data.action,
        scope: "surface", request_id: data.request_id, ok: ok, memory_bytes: memoryBytes, reason: reason }, event.origin);
    });
  });
})();
`
  );
}
