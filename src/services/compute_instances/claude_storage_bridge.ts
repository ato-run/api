/**
 * Claude Artifact `window.storage` compatibility bridge.
 *
 * Kept separate from the localStorage bridge so neither API can enumerate,
 * clear or overwrite the other's namespace. Injected as a parser-blocking
 * script before application code by `delivery.ts`.
 *
 * ## The base revision, and why it is not "the newest revision we know"
 *
 * `window.storage.set(key, value, shared)` has no expected-revision argument,
 * and Claude compatibility means it never grows one. The fence therefore has
 * to be supplied here — and the only correct value is THE REVISION THIS PAGE
 * WAS LAST HANDED FOR THIS KEY, not the newest revision this client has
 * observed.
 *
 * The difference is the whole point:
 *
 *     get(k)          -> r1, handed to the app
 *     app starts editing from r1
 *     (anything that observes r2 without giving it to the app)
 *     set(k, value-derived-from-r1)
 *
 * Stamping that write with r2 would present a document built from r1 as a
 * legitimate successor to r2 — the silent lost update this fence exists to
 * stop, performed by the fence itself. So `delivered` is written in exactly
 * one place, `deliverToApp`, and ONLY from a value that is being returned to
 * application code. Any future background poll or prefetch must read through
 * a path that does not touch it.
 *
 * The honest limit of that rule: if the app itself re-reads a key and then
 * writes a value computed from an earlier read, the base advances and the
 * write is accepted. No platform can see which read a value derived from. The
 * contract is "the last value this key handed YOUR code", and it is stated
 * that way rather than pretended to be more.
 *
 * ## Retrying is not resolving
 *
 * A transport failure is retried with the SAME write id, so a write that
 * committed and lost its response is recognized rather than applied twice or
 * reported as a conflict against itself. A conflict is never retried: the
 * Promise rejects, the application decides, and this bridge never re-runs an
 * app's merge for it.
 */

export const CLAUDE_STORAGE_BRIDGE_PATH = "__ato/claude-storage-bridge-v1.js";

export const CLAUDE_STORAGE_BRIDGE_JS = String.raw`
(function () {
  "use strict";

  var ENDPOINT = "/__ato/instance-state/claude-storage";
  var PROTOCOL = "ato.browser.instance-state/claude-storage@1";
  var SCHEMA_ELEMENT_ID = "__ato_schema_v1";
  var OBSERVED_SCHEMA_HEADER = "x-ato-observed-schema";
  var REVISION_HEADER = "x-ato-storage-revision";
  var TRANSPORT_RETRIES = 3;

  /**
   * key -> the revision this page was last HANDED for it.
   *
   * Written only by deliverToApp. Never from a background read.
   */
  var delivered = Object.create(null);

  function deliverToApp(key, revision, payload) {
    if (typeof revision === "number" && revision >= 0) delivered[key] = revision;
    return payload;
  }

  function baseRevisionFor(key) {
    return Object.prototype.hasOwnProperty.call(delivered, key)
      ? delivered[key]
      : null;
  }

  function writeId() {
    try {
      if (window.crypto && typeof window.crypto.randomUUID === "function")
        return window.crypto.randomUUID().replace(/-/g, "");
    } catch (error) {
      /* fall through */
    }
    var bytes = "";
    for (var i = 0; i < 4; i++)
      bytes += Math.floor(Math.random() * 0x100000000).toString(36);
    return (bytes + Date.now().toString(36)).slice(0, 64);
  }

  function unsupportedScope() {
    var error = new Error(
      "window.storage personal scope is not supported; pass shared=true",
    );
    error.code = "claude_storage_scope_unsupported";
    return Promise.reject(error);
  }

  function observedSchema() {
    try {
      var element = document.getElementById(SCHEMA_ELEMENT_ID);
      if (!element || !element.textContent) return null;
      var parsed = JSON.parse(element.textContent);
      return parsed && typeof parsed.schema_id === "string"
        ? parsed.schema_id
        : null;
    } catch (error) {
      return null;
    }
  }

  function failure(payload, status) {
    var code =
      payload && typeof payload.error === "string"
        ? payload.error
        : "claude_storage_request_failed";
    var error = new Error(
      payload && typeof payload.message === "string" ? payload.message : code,
    );
    error.code = code;
    error.status = status;
    if (payload && typeof payload.current_revision === "number")
      error.currentRevision = payload.current_revision;
    return error;
  }

  /** Worth another attempt with the same write id; a refusal is not. */
  function retryableStatus(status) {
    return status === 429 || status === 502 || status === 503 || status === 504;
  }

  function send(body, attempt) {
    var headers = { "content-type": "application/json" };
    var schema = observedSchema();
    if (schema) headers[OBSERVED_SCHEMA_HEADER] = schema;
    var init = {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      headers: headers,
      body: JSON.stringify(body),
    };
    // get/list are reads carried over POST; set/delete replay the same
    // write_id, so a retry after auth recovery can never apply twice.
    var policy = body.write_id
      ? { retry: "replayable", key: body.write_id }
      : { retry: "read", readOnly: true };
    var recovery = window.__atoAuthRecovery;
    return (recovery ? recovery.fetch(ENDPOINT, init, policy) : window.fetch(ENDPOINT, init))
      .then(
        function (response) {
          if (!response.ok && retryableStatus(response.status) && attempt < TRANSPORT_RETRIES)
            return backoff(attempt).then(function () {
              return send(body, attempt + 1);
            });
          var revisionHeader = response.headers.get(REVISION_HEADER);
          var revision = revisionHeader === null ? null : Number(revisionHeader);
          return response
            .json()
            .catch(function () {
              return { error: "claude_storage_invalid_response" };
            })
            .then(function (payload) {
              if (!response.ok) throw failure(payload, response.status);
              return { payload: payload, revision: revision };
            });
        },
        function (networkError) {
          // The request may or may not have committed. Replaying the same
          // write id is what makes either outcome safe.
          if (attempt >= TRANSPORT_RETRIES) throw networkError;
          return backoff(attempt).then(function () {
            return send(body, attempt + 1);
          });
        },
      );
  }

  function backoff(attempt) {
    return new Promise(function (resolve) {
      window.setTimeout(resolve, 100 * Math.pow(2, attempt));
    });
  }

  // Trial-only metadata is host-injected before app code. Its unique origin
  // and tab storage isolate this namespace; no trial data is sent to D1.
  function isSessionOnly() {
    // The parser-blocking storage SDK may precede the metadata element.
    // Read it when app code calls the API, after host metadata was parsed.
    try {
      return JSON.parse(document.getElementById("__ato_state_sync_v1").textContent).persistence === "session";
    } catch (_) { return false; }
  }
  var SESSION_KEY = "__ato_trial_claude_storage_v1";
  function sessionRequest(operation, fields) {
    return Promise.resolve().then(function () {
      var values = Object.assign(Object.create(null), JSON.parse(window.sessionStorage.getItem(SESSION_KEY) || "{}"));
      var key = String(fields.key), record = values[key];
      var revision = record ? record.revision : 0;
      var payload;
      if (operation === "list") {
        var prefix = String(fields.prefix);
        payload = { keys: Object.keys(values).filter(function (name) {
          return values[name].value !== null && name.indexOf(prefix) === 0;
        }).sort(), prefix: prefix, shared: true };
      } else if (operation === "get") {
        payload = { key: key, value: record ? record.value : null, shared: true };
      } else {
        if (fields.expected_revision !== null && fields.expected_revision !== revision)
          throw failure({ error: "claude_storage_conflict", current_revision: revision }, 409);
        var deleted = !!record && record.value !== null;
        values[key] = { value: operation === "delete" ? null : String(fields.value), revision: ++revision };
        window.sessionStorage.setItem(SESSION_KEY, JSON.stringify(values));
        payload = operation === "delete" ? { key: key, deleted: deleted, shared: true }
          : { key: key, value: values[key].value, shared: true };
      }
      return { payload: payload, revision: revision };
    });
  }
  function request(operation, fields, shared) {
    if (shared !== true) return unsupportedScope();
    if (isSessionOnly()) return sessionRequest(operation, fields);
    return send(
      Object.assign({ protocol: PROTOCOL, operation: operation, shared: true }, fields),
      0,
    );
  }

  var api = {
    get: function (key, shared) {
      return request("get", { key: key }, shared).then(function (result) {
        return deliverToApp(String(key), result.revision, result.payload);
      });
    },
    set: function (key, value, shared) {
      var name = String(key);
      return request(
        "set",
        {
          key: key,
          value: value,
          expected_revision: baseRevisionFor(name),
          write_id: writeId(),
        },
        shared,
      ).then(function (result) {
        // The page now holds what it just wrote.
        return deliverToApp(name, result.revision, result.payload);
      });
    },
    delete: function (key, shared) {
      var name = String(key);
      return request(
        "delete",
        {
          key: key,
          expected_revision: baseRevisionFor(name),
          write_id: writeId(),
        },
        shared,
      ).then(function (result) {
        return deliverToApp(name, result.revision, result.payload);
      });
    },
    list: function (prefix, shared) {
      return request(
        "list",
        { prefix: prefix === undefined ? "" : prefix },
        shared,
      ).then(function (result) {
        return result.payload;
      });
    },
  };

  try {
    Object.defineProperty(window, "storage", {
      value: Object.freeze(api),
      configurable: false,
      enumerable: false,
      writable: false,
    });
  } catch (error) {
    // Fail closed. A page-provided object must not be partially augmented and
    // accidentally treated as the Ato state API.
  }
})();
`;
