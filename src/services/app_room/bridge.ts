/**
 * App Room v0 — the injected client SDK (`/__ato/app-room-v1.js`).
 *
 * This advanced ops/reducer SDK is opt-in. Standard localStorage state sync
 * connects independently through InstanceState Bridge and uses the same Room
 * transport without creating a checkpoint slot.
 *
 * Responsibilities the SDK owns (per the RFC's responsibility split):
 *   - cursor management, gap-blocked ordered application, pending buffering;
 *   - the recovery poll (last-event loss has no later message to notice it
 *     with, so the head is COMPARED, not inferred: 30s, visibilitychange,
 *     and always once per (re)connect);
 *   - explicit resync whenever the epoch moved or the gap fell outside the
 *     retained suffix — never a partial guess;
 *   - confirmed-vs-pending separation: `publish()` resolves only on server
 *     acceptance; optimistic application and the deterministic reducer are
 *     the APP's contract, and the SDK hands back confirmed order only.
 *
 * The room guarantees total order + idempotent delivery. Semantic conflicts
 * (`setCount(1)` twice) are app design; prefer incremental ops.
 */
export const APP_ROOM_BRIDGE_PATH = "__ato/app-room-v1.js";

const APP_ROOM_BRIDGE_TAG = `<script src="/${APP_ROOM_BRIDGE_PATH}?sdk=2" defer></script>`;

/**
 * Injects the App Room SDK tag into a served entry document. Opt-in by
 * design: the script defines `window.__atoAppRoom` and connects ONLY when the
 * app calls `join()`. An app that never calls it is entirely untouched.
 */
export function injectAppRoom(html: string): string {
  html = html.replace(
    /<script\b[^>]*\bsrc\s*=\s*["'][^"']*__ato\/app-room-v1\.js(?:\?[^"']*)?["'][^>]*>\s*<\/script>/gi,
    "",
  );
  const lower = html.toLowerCase();
  const script = lower.indexOf("<script");
  const index = script !== -1 ? script : lower.indexOf("</head>");
  const at = index !== -1 ? index : 0;
  return html.slice(0, at) + APP_ROOM_BRIDGE_TAG + html.slice(at);
}

export const APP_ROOM_BRIDGE_JS = String.raw`
(function () {
  "use strict";
  if (window.__atoAppRoom) return;
  var PROTOCOL = "ato.app-room@1";
  var SUBPROTOCOL = "ato.app-room.v1";
  var BASE = "/__ato/app-room";
  var SYNC_POLL_MS = 30000;
  var MEMBER_TTL_MS = 20000;
  var MAX_BACKOFF_MS = 15000;

  function schemaId() {
    try {
      var el = document.getElementById("__ato_schema_v1");
      if (el && el.textContent) {
        var parsed = JSON.parse(el.textContent);
        if (parsed && typeof parsed.schema_id === "string") return parsed.schema_id;
      }
    } catch (e) {}
    return "";
  }

  var SCHEMA_ID = schemaId();
  var api = {
    joined: false,
    closed: false,
    ws: null,
    roomEpoch: 0,
    appliedCursor: 0,
    minAvailable: 0,
    pending: [],          // events that arrived ahead of their predecessor
    fetching: false,
    backoff: 500,
    status: "idle",
    members: {},          // principal_id -> participant + lastSeen
    self: null,
    role: null,
    openPosting: false,   // owner-opened public posting; viewers may mutate, never seal
    cbs: { event: [], checkpoint: [], presence: [], reset: [], status: [] },
    syncTimer: null,
    expireTimer: null,
    inflight: {},          // operation_id -> {resolve,reject}
  };

  function emit(channel, payload) {
    var list = api.cbs[channel] || [];
    for (var i = 0; i < list.length; i++) {
      try { list[i](payload); } catch (e) { /* app reducer faults must not kill the room */ }
    }
  }

  function setStatus(status) {
    if (api.status === status) return;
    api.status = status;
    emit("status", { type: status });
  }

  function rest(method, path, body) {
    return fetch(BASE + path, {
      method: method,
      credentials: "same-origin",
      headers: Object.assign(
        { "content-type": "application/json" },
        SCHEMA_ID ? { "x-ato-observed-schema": SCHEMA_ID } : {}
      ),
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (json) {
        return { ok: res.ok, status: res.status, json: json };
      });
    });
  }

  function uuid() {
    try {
      if (crypto.randomUUID) return crypto.randomUUID();
      var b = new Uint8Array(16); crypto.getRandomValues(b);
      b[6] = (b[6] & 15) | 64; b[8] = (b[8] & 63) | 128;
      var h = Array.from(b, function (x) { return x.toString(16).padStart(2, "0"); }).join("");
      return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20);
    } catch (e) {
      return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, function (c) {
        var r = Math.random() * 16 | 0;
        return (c === "x" ? r : (r & 3) | 8).toString(16);
      });
    }
  }

  // ── Ordered, gap-blocked application ──────────────────────────────────

  function applyEvent(ev) {
    if (ev.seq <= api.appliedCursor) return; // duplicate
    if (ev.seq === api.appliedCursor + 1) {
      api.appliedCursor = ev.seq;
      if (ev.kind === "checkpoint") emit("checkpoint", ev);
      else if (ev.kind === "op") emit("event", ev);
      drainPending();
      return;
    }
    // Gap: hold it. Never guess past a hole.
    api.pending.push(ev);
    api.pending.sort(function (a, b) { return a.seq - b.seq; });
    catchUp();
  }

  function drainPending() {
    var progressed = true;
    while (progressed && api.pending.length > 0) {
      progressed = false;
      var next = api.pending[0];
      if (next.seq === api.appliedCursor + 1) {
        api.pending.shift();
        api.appliedCursor = next.seq;
        if (next.kind === "checkpoint") emit("checkpoint", next);
        else if (next.kind === "op") emit("event", next);
        progressed = true;
      }
    }
  }

  function needResync() {
    // A gap the retained suffix can no longer fill (or an epoch we do not
    // belong to) is resolved by an EXPLICIT resync, never by guessing.
    return bootstrap();
  }

  var fetchQueued = false;
  function catchUp() {
    if (api.fetching || fetchQueued) return;
    fetchQueued = true;
    setTimeout(function () {
      fetchQueued = false;
      if (api.closed) return;
      api.fetching = true;
      rest("GET", "/events?after=" + api.appliedCursor).then(function (res) {
        api.fetching = false;
        if (!res.ok || api.closed) return;
        var j = res.json || {};
        if (typeof j.room_epoch === "number" && j.room_epoch !== api.roomEpoch) {
          needResync();
          return;
        }
        if (typeof j.min_available_cursor === "number") {
          api.minAvailable = j.min_available_cursor;
          if (api.appliedCursor + 1 < api.minAvailable) {
            needResync();
            return;
          }
        }
        var events = Array.isArray(j.events) ? j.events : [];
        for (var i = 0; i < events.length; i++) applyEvent(events[i]);
        reconcileHead(j.high_water_cursor);
      }).catch(function () {
        api.fetching = false;
      });
    }, 50);
  }

  function reconcileHead(head) {
    if (typeof head !== "number") return;
    if (head > api.appliedCursor) {
      // The head moved ahead of what we hold and no event carried us there
      // (the last-broadcast-loss case). Ask for the range.
      catchUp();
    }
  }

  // ── Bootstrap / resync ────────────────────────────────────────────────

  function bootstrap() {
    return rest("GET", "/bootstrap").then(function (res) {
      if (!res.ok) {
        setStatus("unavailable");
        return null;
      }
      var j = res.json || {};
      api.roomEpoch = typeof j.room_epoch === "number" ? j.room_epoch : 0;
      api.pending = [];
      api.appliedCursor = 0;
      // Even without a sealed checkpoint, rebuilding the confirmed suffix
      // starts from an empty reducer state. Apps clear it in onReset.
      emit("reset", { room_epoch: api.roomEpoch, reason: "resync" });
      var cp = j.checkpoint;
      if (cp && j.checkpoint_payload !== null && j.checkpoint_payload !== undefined) {
        api.appliedCursor = cp.base_cursor || 0;
        emit("checkpoint", {
          kind: "checkpoint",
          seq: cp.seq,
          base_cursor: cp.base_cursor,
          room_epoch: cp.room_epoch,
          state_schema_id: cp.state_schema_id,
          content_digest: cp.content_digest,
          byte_size: cp.byte_size,
          revision_id: cp.revision_id,
          payload: j.checkpoint_payload,
        });
      }
      var events = Array.isArray(j.events) ? j.events : [];
      for (var i = 0; i < events.length; i++) applyEvent(events[i]);
      if (typeof j.min_available_cursor === "number") api.minAvailable = j.min_available_cursor;
      api.openPosting = j.open_posting === true;
      setStatus("connected");
      return j;
    });
  }

  // ── Socket ────────────────────────────────────────────────────────────

  function connectSocket() {
    if (api.closed) return;
    setStatus("connecting");
    var url = (location.protocol === "https:" ? "wss://" : "ws://") + location.host + BASE + "/connect";
    var ws;
    try {
      ws = new WebSocket(url, [SUBPROTOCOL]);
    } catch (e) {
      reconnect();
      return;
    }
    api.ws = ws;
    ws.onopen = function () {
      api.backoff = 500;
      setStatus("connected");
      // The recovery hatch, always once per (re)connect.
      try { ws.send(JSON.stringify({ type: "sync" })); } catch (e) {}
    };
    ws.onmessage = function (event) {
      var msg = null;
      try { msg = JSON.parse(event.data); } catch (e) { return; }
      if (!msg || typeof msg !== "object") return;
      if (msg.kind === "hello") {
        api.self = msg.self || null;
        api.role = msg.role || null;
        api.openPosting = msg.open_posting === true;
        if (typeof msg.room_epoch === "number" && msg.room_epoch !== api.roomEpoch) {
          api.roomEpoch = msg.room_epoch;
          needResync();
          return;
        }
        if (typeof msg.high_water_cursor === "number") reconcileHead(msg.high_water_cursor);
        if (typeof msg.min_available_cursor === "number") api.minAvailable = msg.min_available_cursor;
        if (msg.checkpoint && api.appliedCursor + 1 < (msg.checkpoint.base_cursor || 0)) {
          needResync();
        }
        return;
      }
      if (msg.kind === "snapshot") {
        var fresh = {};
        var list = Array.isArray(msg.participants) ? msg.participants : [];
        for (var i = 0; i < list.length; i++) {
          fresh[list[i].principal_id] = Object.assign({ lastSeen: Date.now() }, list[i]);
        }
        api.members = fresh;
        emit("presence", { type: "roster", participants: rosterList() });
        return;
      }
      if (msg.kind === "join") {
        if (msg.participant && msg.participant.principal_id) {
          api.members[msg.participant.principal_id] = Object.assign(
            { lastSeen: Date.now() }, msg.participant);
          emit("presence", { type: "roster", participants: rosterList() });
        }
        return;
      }
      // A participant renamed themselves: same member, new label.
      if (msg.kind === "participant") {
        var known = msg.participant && api.members[msg.participant.principal_id];
        if (known) {
          Object.assign(known, msg.participant, { lastSeen: Date.now() });
          emit("presence", { type: "roster", participants: rosterList() });
        }
        return;
      }
      if (msg.kind === "leave") {
        if (msg.principal_id && api.members[msg.principal_id]) {
          delete api.members[msg.principal_id];
          emit("presence", { type: "roster", participants: rosterList() });
        }
        return;
      }
      if (msg.kind === "presence" && msg.payload) {
        var member = api.members[msg.principal_id];
        if (member) {
          member.presence = msg.payload;
          member.lastSeen = Date.now();
          if (msg.payload.type === "typing") member.typing = msg.payload.typing;
        }
        emit("presence", {
          type: "signal",
          principal_id: msg.principal_id,
          display_name: msg.display_name,
          animal_emoji: msg.animal_emoji,
          color: msg.color,
          role: msg.role,
          payload: msg.payload,
        });
        return;
      }
      if (msg.kind === "ephemeral" && msg.ephemeral) {
        var ephMember = api.members[msg.principal_id];
        if (ephMember) {
          ephMember.ephemeral = msg.ephemeral;
          ephMember.lastSeen = Date.now();
        }
        emit("presence", {
          type: "ephemeral",
          principal_id: msg.principal_id,
          display_name: msg.display_name,
          animal_emoji: msg.animal_emoji,
          color: msg.color,
          role: msg.role,
          ephemeral: msg.ephemeral,
        });
        return;
      }
      if (msg.kind === "event" && msg.event) {
        var ev = msg.event;
        if (typeof ev.room_epoch === "number" && ev.room_epoch !== api.roomEpoch) {
          api.roomEpoch = ev.room_epoch;
          needResync();
          return;
        }
        applyEvent(ev);
        return;
      }
      if (msg.kind === "sync") {
        if (typeof msg.room_epoch === "number" && msg.room_epoch !== api.roomEpoch) {
          api.roomEpoch = msg.room_epoch;
          needResync();
          return;
        }
        if (typeof msg.min_available_cursor === "number") {
          api.minAvailable = msg.min_available_cursor;
          if (api.appliedCursor + 1 < api.minAvailable) { needResync(); return; }
        }
        if (typeof msg.high_water_cursor === "number") reconcileHead(msg.high_water_cursor);
        return;
      }
      if (msg.kind === "checkpoint_requested") {
        emit("status", { type: "checkpoint_requested" });
        return;
      }
      if (msg.kind === "reset") {
        if (typeof msg.room_epoch === "number") api.roomEpoch = msg.room_epoch;
        emit("reset", { room_epoch: msg.room_epoch });
        needResync();
        return;
      }
    };
    ws.onclose = function (event) {
      api.ws = null;
      if (api.closed) return;
      if (event && event.code === 4003) {
        setStatus("revoked");
        return; // authority gone; reconnecting will not restore it
      }
      reconnect();
    };
    ws.onerror = function () {
      try { ws.close(); } catch (e) {}
    };
  }

  function reconnect() {
    if (api.closed) return;
    setStatus("offline");
    var delay = api.backoff;
    api.backoff = Math.min(api.backoff * 2, MAX_BACKOFF_MS);
    setTimeout(function () {
      if (!api.closed) connectSocket();
    }, delay);
  }

  function startTimers() {
    if (api.syncTimer) clearInterval(api.syncTimer);
    api.syncTimer = setInterval(function () {
      if (api.ws && api.ws.readyState === 1) {
        try { api.ws.send(JSON.stringify({ type: "sync" })); } catch (e) {}
      }
    }, SYNC_POLL_MS);
    document.addEventListener("visibilitychange", function () {
      if (document.visibilityState === "visible" && api.ws && api.ws.readyState === 1) {
        try { api.ws.send(JSON.stringify({ type: "sync" })); } catch (e) {}
      }
    });
    if (api.expireTimer) clearInterval(api.expireTimer);
    api.expireTimer = setInterval(function () {
      var now = Date.now();
      var changed = false;
      for (var id in api.members) {
        if (now - (api.members[id].lastSeen || 0) > MEMBER_TTL_MS) {
          delete api.members[id];
          changed = true;
        }
      }
      if (changed) emit("presence", { type: "roster", participants: rosterList() });
    }, 1000);
  }

  function rosterList() {
    return Object.keys(api.members).map(function (id) { return api.members[id]; });
  }

  var publicApi = {};
  // ── Public API ────────────────────────────────────────────────────────

  publicApi.join = function () {
    if (api.joined) return Promise.resolve({ ok: true, already: true });
    api.joined = true;
    api.closed = false;
    return bootstrap().then(function (boot) {
      if (boot === null) { api.joined = false; return { ok: false, error: "unavailable" }; }
      connectSocket();
      startTimers();
      return { ok: true, room_epoch: api.roomEpoch };
    });
  };

  publicApi.close = function () {
    api.closed = true;
    api.joined = false;
    if (api.syncTimer) clearInterval(api.syncTimer);
    if (api.expireTimer) clearInterval(api.expireTimer);
    if (api.ws) { try { api.ws.close(); } catch (e) {} api.ws = null; }
    setStatus("closed");
  };

  publicApi.publish = function (op, explicitId) {
    if (!api.joined) return Promise.reject(new Error("not_joined"));
    // An app may supply the operation id itself — that is what makes
    // optimistic application possible BEFORE the send resolves: the id is
    // known up front, so the confirmed event can be correlated back to the
    // pending op.
    var operationId =
      typeof explicitId === "string" && /^[0-9a-fA-F-]{36}$/.test(explicitId)
        ? explicitId
        : uuid();
    var body = {
      protocol: PROTOCOL,
      operation_id: operationId,
      room_epoch: api.roomEpoch,
      state_schema_id: SCHEMA_ID,
      op: op,
    };
    var attempt = 0;
    function send() {
      if (body.room_epoch !== api.roomEpoch) return Promise.reject(new Error("stale_epoch"));
      return rest("POST", "/mutate", body).then(function (res) {
        if (body.room_epoch !== api.roomEpoch) throw new Error("stale_epoch");
        if (res.ok) {
          return { seq: res.json.seq, replay: !!res.json.replay, operation_id: operationId };
        }
        // Idempotency makes network retries safe; protocol refusals do not
        // get one. A moved epoch or a stale schema needs a resync first.
        if (res.status >= 500 && attempt < 3) {
          attempt += 1;
          return new Promise(function (r) { setTimeout(r, 500 * attempt); }).then(send);
        }
        if (res.json && res.json.error === "epoch_moved") {
          api.roomEpoch = res.json.room_epoch;
          return needResync().then(function () {
            var err = new Error("stale_epoch"); err.code = "stale_epoch"; throw err;
          });
        }
        var err = new Error(res.json && res.json.error ? res.json.error : "mutate_failed");
        err.status = res.status;
        err.code = res.json && res.json.error;
        throw err;
      }).catch(function (e) {
        if (e instanceof TypeError && attempt < 3) {
          // Network failure: the same operation_id is answered idempotently.
          attempt += 1;
          return new Promise(function (r) { setTimeout(r, 500 * attempt); }).then(send);
        }
        throw e;
      });
    }
    return send();
  };

  publicApi.checkpoint = function (payload) {
    if (!api.joined) return Promise.reject(new Error("not_joined"));
    var body = {
      protocol: PROTOCOL,
      operation_id: uuid(),
      room_epoch: api.roomEpoch,
      state_schema_id: SCHEMA_ID,
      base_cursor: api.appliedCursor,
      payload: typeof payload === "function" ? payload() : (payload === undefined ? {} : payload),
    };
    var retried = false;
    function send() {
      if (body.room_epoch !== api.roomEpoch) return Promise.reject(new Error("stale_epoch"));
      return rest("POST", "/checkpoint", body).then(function (res) {
        if (body.room_epoch !== api.roomEpoch) throw new Error("stale_epoch");
        if (res.ok) return { seq: res.json.seq, revision_id: res.json.revision_id || null };
        if (res.json && res.json.error === "base_cursor_moved" && !retried && typeof payload === "function") {
          // Another actor moved the head between our sync and our seal:
          // absorb their ops, recompute, retry once.
          retried = true;
          return needResync().then(function (boot) {
            if (!boot) throw new Error("resync_failed");
            if (body.room_epoch !== api.roomEpoch) throw new Error("stale_epoch");
            body.base_cursor = api.appliedCursor;
            // Callback reads app's CONFIRMED state after checkpoint + suffix
            // callbacks above have rebuilt it. Never relabel a stale payload.
            body.payload = payload();
            body.operation_id = uuid();
            return send();
          });
        }
        if (res.json && res.json.error === "epoch_moved") {
          api.roomEpoch = res.json.room_epoch;
          return needResync().then(function () {
            var err = new Error("stale_epoch"); err.code = "stale_epoch"; throw err;
          });
        }
        var err = new Error(res.json && res.json.error ? res.json.error : "checkpoint_failed");
        err.status = res.status;
        err.code = res.json && res.json.error;
        throw err;
      });
    }
    return send();
  };

  publicApi.sendPresence = function (payload) {
    if (api.ws && api.ws.readyState === 1) {
      try { api.ws.send(JSON.stringify({ type: "presence", payload: payload })); } catch (e) {}
    }
  };

  // Generic ephemeral app-state: envelope validated server-side, payload
  // opaque to the room. scope narrows delivery (same-scope sockets only);
  // omit it to reach everyone. ttlMs bounds how long the server keeps the
  // message for snapshots (default 5000, max 60000).
  publicApi.sendEphemeral = function (kind, scope, payload, ttlMs) {
    if (api.ws && api.ws.readyState === 1) {
      try {
        api.ws.send(JSON.stringify({
          type: "ephemeral",
          kind: kind,
          scope: scope === undefined ? null : scope,
          payload: payload,
          ttl_ms: ttlMs === undefined ? null : ttlMs,
        }));
      } catch (e) {}
    }
  };

  // Owner-only room behaviour. Viewers may post when open, but sealing
  // (checkpoint/export/reset) stays with owner+editor by construction.
  publicApi.setOpenPosting = function (open) {
    return rest("POST", "/config", { open_posting: !!open }).then(function (res) {
      if (!res.ok) {
        var err = new Error(res.json && res.json.error ? res.json.error : "config_failed");
        err.status = res.status;
        err.code = res.json && res.json.error;
        throw err;
      }
      api.openPosting = res.json.open_posting === true;
      return { open_posting: api.openPosting };
    });
  };

  publicApi.onEvent = function (cb) { api.cbs.event.push(cb); };
  publicApi.onCheckpoint = function (cb) { api.cbs.checkpoint.push(cb); };
  publicApi.onPresence = function (cb) { api.cbs.presence.push(cb); };
  publicApi.onReset = function (cb) { api.cbs.reset.push(cb); };
  publicApi.onStatus = function (cb) { api.cbs.status.push(cb); };
  publicApi.sync = needResync;
  publicApi.cursor = function () { return api.appliedCursor; };
  publicApi.roomEpoch = function () { return api.roomEpoch; };
  publicApi.peers = rosterList;
  publicApi.self = function () { return api.self; };
  publicApi.role = function () { return api.role; };
  publicApi.openPosting = function () { return api.openPosting; };
  publicApi.status = function () { return api.status; };

  window.__atoAppRoom = publicApi;
})();
`;
