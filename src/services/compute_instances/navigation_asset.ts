/** Navigation belongs to the embedded browsing context, never to the PWA. */
export function appNavigationBridgeJs(parentOrigins: string[]): string {
  return String.raw`(function () {
  "use strict";
  if (window.__atoAppNavigation) return;
  window.__atoAppNavigation = true;
  var origins = ${JSON.stringify(parentOrigins)};
  var channel = null, parentOrigin = null;
  var navigation = window.navigation;
  function safeUrl(value) {
    try {
      var url = new URL(value, location.href);
      var path = decodeURIComponent(url.pathname);
      if (url.origin !== location.origin || !/^https?:$/.test(url.protocol) ||
          url.username || url.password || /^\/__ato(?:\/|$)/.test(path)) return null;
      return url;
    } catch (_) { return null; }
  }
  function publish() {
    if (!channel) return;
    var url = new URL(location.href);
    ["app_view_token", "token", "access_token", "authorization", "code"].forEach(function (key) { url.searchParams.delete(key); });
    window.parent.postMessage({ type: "ato.app-navigation.v1.state", channel: channel,
      url: url.href, can_back: !!(navigation && navigation.canGoBack),
      can_forward: !!(navigation && navigation.canGoForward) }, parentOrigin);
  }
  window.addEventListener("message", function (event) {
    var data = event.data;
    if (event.source !== window.parent || origins.indexOf(event.origin) < 0 || !data ||
        data.type !== "ato.app-navigation.v1" || typeof data.channel !== "string") return;
    if (data.action === "connect") { channel = data.channel; parentOrigin = event.origin; publish(); if (typeof document !== "undefined" && document.readyState !== "loading") signalRendered(); return; }
    if (data.channel !== channel || event.origin !== parentOrigin) return;
    if (data.action === "back" && navigation && navigation.canGoBack) navigation.back();
    else if (data.action === "forward" && navigation && navigation.canGoForward) navigation.forward();
    else if (data.action === "reload") location.reload();
    else if (data.action === "navigate" && typeof data.url === "string") {
      var url = safeUrl(data.url);
      if (url) location.assign(url.href);
    }
  });
  ["popstate", "hashchange", "pageshow"].forEach(function (name) { window.addEventListener(name, publish); });
  if (navigation) navigation.addEventListener("currententrychange", publish);
  // pushState/replaceState are used by apps on browsers without Navigation API.
  ["pushState", "replaceState"].forEach(function (name) {
    var original = history[name];
    history[name] = function () { var result = original.apply(history, arguments); publish(); return result; };
  });

  // Two signals the host needs before 'load':
  //  - hello: this script exists. A parent whose first 'connect' arrived
  //    before parsing reaches us gets an answer instead of waiting for load.
  //  - rendered: the document has parsed and painted its first frame. The
  //    host may stop covering the app here; third-party images and ads can
  //    keep 'load' pending for seconds after the app is usable.
  // Neither carries app data, and both are addressed only to the configured
  // parent origins.
  function signal(type) {
    var message = { type: "ato.app-navigation.v1." + type };
    var origin = parentOrigin;
    if (!origin && typeof document !== "undefined") {
      try { origin = new URL(document.referrer).origin; } catch (_) {}
    }
    if (!origin && location.ancestorOrigins) origin = location.ancestorOrigins[0];
    if (!origin || origins.indexOf(origin) < 0 || window.parent === window) return;
    try { window.parent.postMessage(message, origin); } catch (_) {}
  }
  function signalRendered() {
    if (window.requestAnimationFrame) {
      window.requestAnimationFrame(function () { signal("rendered"); });
    } else {
      signal("rendered");
    }
  }
  function announce() { signal("hello"); signalRendered(); }
  // Wait for the document to exist: the VM harnesses that evaluate this
  // script provide only window/location/history, and a page without a
  // document has nothing to reveal.
  if (typeof document !== "undefined") {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", announce);
    else announce();
  }
})();
`;
}
