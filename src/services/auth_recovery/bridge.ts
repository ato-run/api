/**
 * Instance-host auth recovery: the one place an App document learns that its
 * ato.run session ended, and the one place it waits for it to come back.
 *
 * Every host-managed bridge (InstanceState, `window.storage`, Saved Data,
 * Operations) sends its authenticated requests through
 * `window.__atoAuthRecovery.fetch`. A 401 that carries
 * `x-ato-auth-recovery: required` comes from the host's authentication gate,
 * which runs before any handler, so it proves the request was NOT applied.
 * That header is the only thing that starts recovery.
 *
 * ## What never enters this document
 *
 * The App's own JavaScript shares this realm, so nothing here touches a
 * session token, a WebAuthn ceremony or a credential. Sign-in happens only on
 * the first-party shell origin: in the Ato PWA that frames this App (it owns
 * its own dialog), or in a first-party popup when the App is a top-level tab.
 * Messages from either are hints; the host re-reads `/__ato/auth/status`
 * before anything is retried.
 *
 * ## Single flight
 *
 * One recovery per document. Every 401 that arrives while one is in flight
 * joins the same Promise, so ten failing requests open one dialog.
 *
 * ## Retry
 *
 * - `{ retry: "read" }` — GET/HEAD, or a read carried over POST that the
 *   caller marks `readOnly: true`; retried once after recovery.
 * - `{ retry: "replayable", key }` — a mutation whose body carries a stable
 *   idempotency key (`write_id`, `operation_id`, `idempotency_key`). Retried
 *   once with the identical request, so the key is reused, never re-minted.
 * - anything else — recovery is started, the 401 is returned, no retry.
 *
 * An explicit sign-out or a revoked session ends recovery without a challenge
 * and without a retry.
 */

import { hasRuntimeScript } from "../compute_instances/runtime_script_tags";

export const AUTH_RECOVERY_BRIDGE_PATH = "/__ato/auth-recovery-v1.js";
export const AUTH_RECOVERY_STATUS_PATH = "/__ato/auth/status";
export const AUTH_RECOVERY_CALLBACK_PATH = "/__ato/auth/recovered";
export const AUTH_RECOVERY_GATE_HEADER = "x-ato-auth-recovery";

const BRIDGE_TAG = `<script src="${AUTH_RECOVERY_BRIDGE_PATH}"></script>`;

/** The first-party shell that owns sign-in, or null when none is configured. */
export function authRecoveryShellOrigin(
  siteUrl: string | undefined,
): string | null {
  if (!siteUrl) return null;
  try {
    const url = new URL(siteUrl);
    const local = url.hostname === "localhost" || url.hostname === "127.0.0.1";
    if (url.protocol !== "https:" && !(local && url.protocol === "http:")) {
      return null;
    }
    if (url.username || url.password) return null;
    return url.origin;
  } catch {
    return null;
  }
}

/**
 * Parser-blocking and FIRST, so it captures `fetch` before application code
 * can replace it. Bridges look it up lazily, so their own order is irrelevant.
 */
export function injectAuthRecovery(html: string, tag = BRIDGE_TAG): string {
  if (hasRuntimeScript(html, AUTH_RECOVERY_BRIDGE_PATH)) return html;
  const lower = html.toLowerCase();
  const script = lower.indexOf("<script");
  const head = lower.indexOf("</head>");
  const at = script !== -1 ? script : head !== -1 ? head : 0;
  return html.slice(0, at) + tag + html.slice(at);
}

/** The shell origin is baked into the served asset, never read from the page. */
export function authRecoveryBridgeJs(shellOrigin: string | null): string {
  const literal = JSON.stringify(shellOrigin);
  return AUTH_RECOVERY_BRIDGE_JS.replace("__ATO_SHELL_ORIGIN__", () => literal);
}

const AUTH_RECOVERY_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  if (window.__atoAuthRecovery) return;
  var SHELL_ORIGIN = __ATO_SHELL_ORIGIN__;
  var STATUS_PATH = "/__ato/auth/status";
  var CALLBACK_PATH = "/__ato/auth/recovered";
  var GATE_HEADER = "x-ato-auth-recovery";
  var CHANNEL_NAME = "ato-auth-recovery";
  var PROTOCOL = "ato.auth-recovery@1";
  var POPUP_NAME = "ato_auth_recovery";
  var TERMINAL_RECHECK_MS = 10000;
  var SHELL_ACK_MS = 1500;
  var nativeFetch = window.fetch.bind(window);
  var parentWindow = window.parent !== window ? window.parent : null;
  var inflight = null;
  var terminal = null;
  var terminalAt = 0;

  function probe() {
    return nativeFetch(STATUS_PATH, {
      credentials: "same-origin",
      cache: "no-store",
      headers: { accept: "application/json" },
    }).then(function (response) {
      return response.ok ? response.json() : null;
    }).then(function (body) {
      var state = body && body.state;
      return ["signed_in", "expired", "signed_out", "revoked", "forbidden"].indexOf(state) >= 0
        ? state : "unavailable";
    }).catch(function () { return "unavailable"; });
  }

  function recover() {
    if (inflight) return inflight;
    if (terminal && Date.now() - terminalAt < TERMINAL_RECHECK_MS) {
      return Promise.resolve(terminal);
    }
    var run = probe().then(function (state) {
      if (state === "signed_in") { terminal = null; return "recovered"; }
      if (state !== "expired") { remember(state); return state; }
      return challenge();
    });
    inflight = run;
    var settle = function () { if (inflight === run) inflight = null; };
    run.then(settle, settle);
    return run;
  }

  function remember(state) {
    if (state === "signed_out" || state === "revoked" || state === "forbidden") {
      terminal = state;
      terminalAt = Date.now();
    }
  }

  function signInUrl(mode) {
    var params = new URLSearchParams({ mode: mode });
    if (mode === "tab") params.set("return", location.pathname + location.search + location.hash);
    var next = location.origin + CALLBACK_PATH + "#" + params.toString();
    return SHELL_ORIGIN + "/sign-in?next=" + encodeURIComponent(next);
  }

  function challenge() {
    return new Promise(function (resolve) {
      var done = false, checking = false, shellAccepted = false;
      var popup = null, channel = null, poll = null, popupWatch = null, ackTimer = null;
      var ui = overlay({ start: start, openInTab: openInTab });

      function finish(state) {
        if (done) return;
        done = true;
        clearInterval(poll); clearInterval(popupWatch); clearTimeout(ackTimer);
        window.removeEventListener("message", onMessage);
        window.removeEventListener("focus", check);
        document.removeEventListener("visibilitychange", onVisibility);
        if (channel) { try { channel.close(); } catch (_) {} }
        if (popup) { try { if (!popup.closed) popup.close(); } catch (_) {} }
        ui.remove();
        remember(state);
        resolve(state);
      }
      function check() {
        if (done || checking) return;
        checking = true;
        probe().then(function (state) {
          checking = false;
          if (state === "signed_in") finish("recovered");
          else if (state === "signed_out" || state === "revoked" || state === "forbidden") finish(state);
        });
      }
      function onVisibility() { if (document.visibilityState === "visible") check(); }
      function askShell() {
        if (!parentWindow || !SHELL_ORIGIN) return false;
        try { parentWindow.postMessage({ protocol: PROTOCOL, type: "request" }, SHELL_ORIGIN); }
        catch (_) { return false; }
        return true;
      }
      function onMessage(event) {
        if (!parentWindow || event.source !== parentWindow || event.origin !== SHELL_ORIGIN) return;
        var data = event.data;
        if (!data || data.protocol !== PROTOCOL) return;
        if (data.type === "ack") {
          shellAccepted = true;
          clearTimeout(ackTimer);
          ui.render("shell");
        } else if (data.type === "result") {
          if (data.state === "recovered" || data.state === "signed_out" || data.state === "revoked") check();
          else ui.render("prompt");
        }
      }
      function start() {
        if (shellAccepted && askShell()) { ui.render("shell"); return; }
        if (!SHELL_ORIGIN) { ui.render("unavailable"); return; }
        try { popup = window.open(signInUrl("popup"), POPUP_NAME, "popup=yes,width=480,height=720"); }
        catch (_) { popup = null; }
        if (!popup) { ui.render("blocked", signInUrl("popup")); return; }
        ui.render("popup");
        clearInterval(popupWatch);
        popupWatch = setInterval(function () {
          var closed = true;
          try { closed = popup.closed; } catch (_) { closed = false; }
          if (!closed) return;
          clearInterval(popupWatch);
          popup = null;
          check();
          if (!done) ui.render("prompt");
        }, 700);
      }
      function openInTab() {
        location.assign(signInUrl("tab"));
      }

      window.addEventListener("message", onMessage);
      window.addEventListener("focus", check);
      document.addEventListener("visibilitychange", onVisibility);
      if (typeof BroadcastChannel === "function") {
        try {
          channel = new BroadcastChannel(CHANNEL_NAME);
          channel.onmessage = function (event) {
            if (event.data && event.data.type === "signed-in") check();
          };
        } catch (_) { channel = null; }
      }
      // Polling is authoritative; the channel only makes it faster.
      poll = setInterval(check, channel ? 4000 : 1500);
      if (askShell()) {
        ui.render("shell");
        ackTimer = setTimeout(function () { if (!shellAccepted && !done) ui.render("prompt"); }, SHELL_ACK_MS);
      } else {
        ui.render("prompt");
      }
    });
  }

  function overlay(actions) {
    var host = document.createElement("ato-auth-recovery");
    host.setAttribute("style", "all:initial;position:fixed;inset:0;z-index:2147483647;");
    var root = host.attachShadow ? host.attachShadow({ mode: "closed" }) : host;
    var style = document.createElement("style");
    style.textContent = [
      ".scrim{position:fixed;inset:0;display:flex;align-items:center;justify-content:center;padding:16px;",
      "background:rgba(15,23,42,.45);font:14px/1.45 system-ui,-apple-system,'Segoe UI',sans-serif;color:#0f172a}",
      ".card{box-sizing:border-box;width:min(360px,100%);background:#fff;border-radius:14px;padding:20px;",
      "box-shadow:0 12px 40px rgba(15,23,42,.25);display:grid;gap:12px}",
      "h2{margin:0;font-size:16px;font-weight:600}p{margin:0;color:#334155}",
      "button,a{font:inherit;border-radius:10px;padding:10px 14px;text-align:center;cursor:pointer;text-decoration:none}",
      ".primary{border:0;background:#0f172a;color:#fff}.primary[disabled]{opacity:.55;cursor:default}",
      ".secondary{border:1px solid #cbd5e1;background:#fff;color:#0f172a}",
      "@media (prefers-color-scheme:dark){.card{background:#0f172a;color:#f8fafc}p{color:#cbd5e1}",
      ".primary{background:#f8fafc;color:#0f172a}.secondary{background:#0f172a;color:#f8fafc;border-color:#334155}}",
    ].join("");
    var scrim = document.createElement("div");
    scrim.className = "scrim";
    var card = document.createElement("div");
    card.className = "card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-labelledby", "ato-auth-recovery-title");
    scrim.appendChild(card);
    root.appendChild(style);
    root.appendChild(scrim);
    // Keep the App inert underneath without touching its DOM or its state.
    ["pointerdown", "mousedown", "click", "keydown", "touchstart", "wheel"].forEach(function (type) {
      host.addEventListener(type, function (event) { event.stopPropagation(); });
    });
    (document.documentElement || document.body).appendChild(host);

    function el(tag, className, text) {
      var node = document.createElement(tag);
      if (className) node.className = className;
      if (text) node.textContent = text;
      return node;
    }
    function render(view, href) {
      card.textContent = "";
      var title = el("h2", "", "Session expired");
      title.id = "ato-auth-recovery-title";
      card.appendChild(title);
      var focus = null;
      if (view === "shell") {
        card.appendChild(el("p", "", "Sign in again in Ato to continue."));
      } else if (view === "popup") {
        card.appendChild(el("p", "", "Finish signing in in the ato.run window."));
        var waiting = el("button", "primary", "Waiting for sign-in…");
        waiting.disabled = true;
        card.appendChild(waiting);
      } else if (view === "blocked") {
        card.appendChild(el("p", "", "The sign-in window was blocked."));
        var link = el("a", "primary", "Open sign-in");
        link.href = href;
        link.target = "ato_auth_recovery";
        link.addEventListener("click", function () { render("popup"); });
        card.appendChild(link);
        var here = el("button", "secondary", "Sign in in this tab");
        here.addEventListener("click", actions.openInTab);
        card.appendChild(here);
        focus = link;
      } else if (view === "unavailable") {
        card.appendChild(el("p", "", "Sign-in is not available here. Reload the app after signing in."));
      } else {
        card.appendChild(el("p", "", "Sign in to ato.run to continue where you left off."));
        var button = el("button", "primary", "Continue");
        button.addEventListener("click", function () {
          button.disabled = true;
          actions.start();
        });
        card.appendChild(button);
        focus = button;
      }
      if (focus) { try { focus.focus(); } catch (_) {} }
    }
    return {
      render: render,
      remove: function () { if (host.parentNode) host.parentNode.removeChild(host); },
    };
  }

  function guardedFetch(input, init, policy) {
    var method = String((init && init.method) || "GET").toUpperCase();
    var retry = !!policy && (
      (policy.retry === "read" && (method === "GET" || method === "HEAD" || policy.readOnly === true)) ||
      (policy.retry === "replayable" && typeof policy.key === "string" && policy.key.length > 0)
    );
    return nativeFetch(input, init).then(function (response) {
      if (response.status !== 401 || response.headers.get(GATE_HEADER) !== "required") return response;
      if (!retry) { recover(); return response; }
      return recover().then(function (outcome) {
        return outcome === "recovered" ? nativeFetch(input, init) : response;
      });
    });
  }

  Object.defineProperty(window, "__atoAuthRecovery", {
    value: Object.freeze({ fetch: guardedFetch }),
    configurable: false,
    enumerable: false,
    writable: false,
  });
})();
`;

/**
 * The page a first-party sign-in returns to. It is served on the App's own
 * origin so a BroadcastChannel reaches the waiting App document; it carries
 * nothing secret, and the waiting document re-checks status regardless.
 */
export const WORKSPACE_INVITE_PATH = "/__ato/workspace-invites/accept";
export const AUTH_RECOVERY_CALLBACK_HTML = String.raw`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><link rel="icon" href="data:"><title>Signed in</title></head>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;font:15px/1.5 system-ui,-apple-system,sans-serif">
<p id="message" role="status">Signed in. Returning to the app…</p>
<script>
(function () {
  var params = new URLSearchParams(location.hash.slice(1));
  try { history.replaceState(null, "", location.pathname); } catch (_) {}
  try {
    var channel = new BroadcastChannel("ato-auth-recovery");
    channel.postMessage({ type: "signed-in" });
    channel.close();
  } catch (_) {}
  if (params.get("mode") === "tab") {
    var raw = params.get("return") || "/";
    var target = "/";
    var unsafe = false;
    for (var i = 0; i < raw.length; i += 1) {
      var code = raw.charCodeAt(i);
      if (code <= 32 || code === 92) { unsafe = true; break; }
    }
    if (!unsafe && raw.charAt(0) === "/" && raw.charAt(1) !== "/") {
      try {
        var url = new URL(raw, location.origin);
        if (url.origin === location.origin &&
            (url.pathname.indexOf("/__ato/") !== 0 || url.pathname === "${WORKSPACE_INVITE_PATH}")) {
          target = url.pathname + url.search + url.hash;
        }
      } catch (_) {}
    }
    location.replace(target);
    return;
  }
  window.close();
  setTimeout(function () {
    document.getElementById("message").textContent = "Signed in. Close this window to return to the app.";
  }, 400);
})();
</script>
</body></html>`;
