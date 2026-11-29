/**
 * PR5 — COOP Presence bridge, served by the instance host.
 *
 * Separate asset from the InstanceState bridge: presence is ephemeral and
 * lossy, state is persistent and CAS-guarded. Never mix the two lanes.
 *
 * v0 sends: pointer (viewport-normalized), click ping, focus bool, typing bool.
 * v0 never sends: input values, keys, passwords, clipboard, files.
 */
export const COOP_PRESENCE_BRIDGE_PATH = "__ato/coop-presence-v1.js";

export const COOP_PRESENCE_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  var WS_PATH = "/__ato/coop-presence";
  var COALESCE_MS = 100;
  var PROTOCOL = "ato.coop-presence@1";

  function readSchemaId() {
    try {
      var el = document.getElementById("__ato_schema_v1");
      if (el && el.textContent) {
        var parsed = JSON.parse(el.textContent);
        if (parsed && typeof parsed.schema_id === "string") return parsed.schema_id;
      }
    } catch (e) {}
    return "";
  }

  var schemaId = readSchemaId();
  var sessionId = "";
  try {
    var bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    sessionId = Array.from(bytes, function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  } catch (e) {
    sessionId = String(Date.now()) + "-" + String(Math.random()).slice(2);
  }

  // Overlay: Shadow DOM so app CSS cannot restyle or query our nodes.
  var host = document.createElement("div");
  host.id = "__ato-coop-presence";
  host.style.cssText = "position:fixed;inset:0;pointer-events:none;z-index:2147483647;";
  var root = null;
  try {
    root = host.attachShadow({ mode: "closed" });
  } catch (e) {
    return;
  }
  function mount() {
    try {
      (document.body || document.documentElement).appendChild(host);
    } catch (e) {}
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount, { once: true });
  } else {
    mount();
  }

  var peers = Object.create(null);
  function peerEl(id, color, label) {
    var el = peers[id];
    if (el) {
      // A move creates the peer before a later typing signal. Keep the same
      // cursor node, but refresh its presentation so typing is actually
      // visible instead of only moving an unchanged "peer" label.
      if (el.lastChild) el.lastChild.textContent = label;
      return el;
    }
    var wrap = document.createElement("div");
    wrap.setAttribute("data-peer", id);
    wrap.style.cssText = "position:fixed;left:0;top:0;pointer-events:none;transition:transform 120ms linear;";
    var dot = document.createElement("div");
    dot.style.cssText = "width:12px;height:12px;border-radius:50%;background:" + color + ";box-shadow:0 0 0 2px #fff;";
    var tag = document.createElement("div");
    tag.textContent = label;
    tag.style.cssText = "margin-top:2px;font:500 11px/1.2 system-ui,sans-serif;background:#111827;color:#fff;padding:2px 6px;border-radius:6px;white-space:nowrap;";
    wrap.appendChild(dot);
    wrap.appendChild(tag);
    root.appendChild(wrap);
    peers[id] = wrap;
    return wrap;
  }
  function placePeer(id, color, label, x, y) {
    var el = peerEl(id, color, label);
    el.style.transform = "translate(" + Math.round(x * window.innerWidth) + "px," + Math.round(y * window.innerHeight) + "px)";
    el.style.opacity = "1";
  }
  function removePeer(id) {
    var el = peers[id];
    if (el && el.parentNode) el.parentNode.removeChild(el);
    delete peers[id];
  }
  function ripple(x, y, color) {
    try {
      var el = document.createElement("div");
      el.style.cssText = "position:fixed;left:0;top:0;width:18px;height:18px;margin:-9px 0 0 -9px;border-radius:50%;border:2px solid " + color + ";pointer-events:none;transition:opacity 400ms,transform 400ms;";
      el.style.transform = "translate(" + Math.round(x * window.innerWidth) + "px," + Math.round(y * window.innerHeight) + "px) scale(1)";
      root.appendChild(el);
      requestAnimationFrame(function () {
        el.style.opacity = "0";
        el.style.transform = "translate(" + Math.round(x * window.innerWidth) + "px," + Math.round(y * window.innerHeight) + "px) scale(1.8)";
      });
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 450);
    } catch (e) {}
  }

  var ws = null;
  var seq = 0;
  var stale = false;
  function showStaleBanner() {
    try {
      var banner = document.createElement("div");
      banner.textContent = "A new version of this app is available. Reload to keep collaborating.";
      banner.setAttribute("role", "status");
      banner.style.cssText = "position:fixed;left:50%;top:12px;transform:translateX(-50%);background:#7c2d12;color:#fff;font:500 13px/1.4 system-ui,sans-serif;padding:8px 14px;border-radius:8px;pointer-events:none;";
      root.appendChild(banner);
    } catch (e) {}
  }
  function envelope(payload) {
    seq += 1;
    return JSON.stringify({
      protocol: PROTOCOL,
      observed_schema_id: schemaId,
      timestamp: Date.now(),
      seq: seq,
      payload: payload,
    });
  }
  function send(payload) {
    if (!ws || ws.readyState !== 1 || stale) return;
    try { ws.send(envelope(payload)); } catch (e) {}
  }
  function connect(delay) {
    if (stale) return;
    setTimeout(function () {
      try {
        var url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + WS_PATH;
        ws = new WebSocket(url);
        ws.onmessage = function (event) {
          var msg = null;
          try { msg = JSON.parse(event.data); } catch (e) { return; }
          if (!msg || typeof msg !== "object") return;
          if (msg.kind === "stale") {
            stale = true;
            try { ws.close(); } catch (e) {}
            showStaleBanner();
            return;
          }
          if (msg.kind === "presence" && msg.payload) {
            var p = msg.payload;
            var id = msg.participant_session_id || "peer";
            var color = "#4f69bd";
            var label = "peer";
            if (p.type === "move" && typeof p.x === "number" && typeof p.y === "number") {
              placePeer(id, color, label, p.x, p.y);
            } else if (p.type === "click_ping") {
              ripple(p.x, p.y, color);
            } else if (p.type === "typing" && p.typing) {
              placePeer(id, color, label + " typing…", 0.05, 0.05);
            }
            return;
          }
          if (msg.kind === "leave" && msg.participant_session_id) {
            removePeer(msg.participant_session_id);
          }
        };
        ws.onclose = function () {
          if (!stale) connect(Math.min((delay || 1000) * 2, 15000));
        };
      } catch (e) {
        connect(Math.min((delay || 1000) * 2, 15000));
      }
    }, delay || 0);
  }

  // Capture: mouse/pen pointer only (touch visualizes as tap ping below).
  var lastSent = 0;
  var queued = null;
  var timer = null;
  function queueMove(x, y) {
    queued = { x: x, y: y };
    if (timer !== null) return;
    var wait = Math.max(0, COALESCE_MS - (Date.now() - lastSent));
    timer = setTimeout(function () {
      timer = null;
      if (!queued) return;
      lastSent = Date.now();
      send({ type: "move", x: queued.x, y: queued.y });
      queued = null;
    }, wait);
  }
  document.addEventListener("pointermove", function (event) {
    if (event.pointerType !== "mouse" && event.pointerType !== "pen") return;
    var w = window.innerWidth || 1;
    var h = window.innerHeight || 1;
    queueMove(Math.min(1, Math.max(0, event.clientX / w)), Math.min(1, Math.max(0, event.clientY / h)));
  }, { passive: true, capture: true });
  document.addEventListener("pointerdown", function (event) {
    var w = window.innerWidth || 1;
    var h = window.innerHeight || 1;
    var x = Math.min(1, Math.max(0, event.clientX / w));
    var y = Math.min(1, Math.max(0, event.clientY / h));
    send({ type: "click_ping", x: x, y: y });
  }, { passive: true, capture: true });
  document.addEventListener("touchstart", function (event) {
    try {
      var t = event.touches && event.touches[0];
      if (!t) return;
      var w = window.innerWidth || 1;
      var h = window.innerHeight || 1;
      send({ type: "click_ping", x: Math.min(1, Math.max(0, t.clientX / w)), y: Math.min(1, Math.max(0, t.clientY / h)) });
    } catch (e) {}
  }, { passive: true, capture: true });

  // Focus: kind only, never selectors/values.
  document.addEventListener("focusin", function (event) {
    var t = event.target;
    var kind = "other";
    try {
      var tag = (t && t.tagName ? String(t.tagName).toLowerCase() : "");
      if (tag === "input" || tag === "textarea" || tag === "select") kind = "input";
      else if (t && t.isContentEditable) kind = "text";
    } catch (e) {}
    send({ type: "focus", focused: true, kind: kind });
  }, { capture: true });
  document.addEventListener("focusout", function () {
    send({ type: "focus", focused: false, kind: "other" });
  }, { capture: true });

  // Typing: boolean only. Never in password fields — not even the boolean.
  var typingTimer = null;
  function isPasswordTarget(t) {
    try {
      return t && t.tagName && String(t.tagName).toLowerCase() === "input" && String(t.type || "").toLowerCase() === "password";
    } catch (e) { return false; }
  }
  document.addEventListener("input", function (event) {
    if (isPasswordTarget(event.target)) return;
    send({ type: "typing", typing: true });
    if (typingTimer) clearTimeout(typingTimer);
    typingTimer = setTimeout(function () { send({ type: "typing", typing: false }); }, 1500);
  }, { capture: true });

  connect(0);
})();
`;
