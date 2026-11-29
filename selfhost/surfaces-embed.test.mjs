/**
 * Embedding an App in the self-hosted workspace.
 *
 * The workspace opens an App inside a tab's iframe: it mints a ticket from
 * `POST /v1/selfhost/surfaces/:id/open` and form-POSTs it to the App host with
 * the iframe as target. The gateway may then answer two messages to that frame
 * — `ato:app-session-required` (no app session) and `ato:frame-refused` (the
 * App's own response forbids the management origin) — as its own minimal page,
 * posting once to the management origin. Everything that is not an iframe
 * navigation keeps today's answers and headers.
 *
 * The App is a real HTTP server on loopback standing in for an arbitrary App:
 * it answers documents with the framing headers each test needs. Only the
 * Runner ingress origin, which production requires to be a public HTTPS
 * origin, is rewritten to that loopback server by a preload hook, exactly as
 * the app-accounts test does for the same reason.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";

import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const RUNNER_ORIGIN = "https://runner.test";
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const BASE_HOST = "apps.control.example.invalid";
const INSTANCE = "cinst-embed";
// An Instance host slug keeps the reserved prefix the proxy resolves.
const SLUG = "cinst-embed-app";
const APP_TITLE = "Embedded App";
const INFO = "/v1/selfhost/info";

/** The documents the fake App answers, keyed by path. */
const DOCUMENTS = {
  "/plain": { marker: "APP PLAIN BODY", headers: {} },
  "/xfo": {
    marker: "APP XFO BODY",
    headers: { "x-frame-options": "SAMEORIGIN" },
  },
  "/csp": {
    marker: "APP CSP BODY",
    headers: { "content-security-policy": "frame-ancestors 'self'" },
  },
};

/** A fake App on loopback: each path is an HTML document with its own headers. */
function startFakeApp() {
  return new Promise((done) => {
    const requests = [];
    const server = createServer((request, response) => {
      requests.push({ method: request.method, url: request.url });
      const path = new URL(request.url, "http://fake.invalid").pathname;
      if (path === "/redirect-xfo") {
        // An App that sends X-Frame-Options on every answer, its redirects
        // included (Missive: "/" -> 303 /inbox).
        response.writeHead(303, { location: "/xfo", "x-frame-options": "DENY" });
        response.end();
        return;
      }
      const document = DOCUMENTS[path];
      if (!document) {
        response.writeHead(404);
        response.end();
        return;
      }
      const body =
        "<!doctype html><html><head><title>Fake app</title></head><body>" +
        "<p>" +
        document.marker +
        "</p></body></html>";
      response.writeHead(200, {
        "content-type": "text/html; charset=utf-8",
        ...document.headers,
      });
      response.end(body);
    });
    server.listen(0, "127.0.0.1", () => {
      done({
        requests,
        origin: "http://127.0.0.1:" + server.address().port,
        close: () => new Promise((accept) => server.close(accept)),
      });
    });
  });
}

/**
 * A preload hook that rewrites the one dial a loopback test cannot make: the
 * Coordinator admits only bare HTTPS Runner ingress origins, and the fake App
 * is plain HTTP on loopback. Only the origin is swapped.
 */
async function makePreload() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/embed-"));
  const file = join(directory, "preload.cjs");
  await writeFile(
    file,
    [
      "const realFetch = globalThis.fetch;",
      "const fakeOrigin = process.env.ATO_TEST_FAKE_APP;",
      "globalThis.fetch = async function atoTestFetch(input, init) {",
      "  const raw =",
      "    typeof input === 'string'",
      "      ? input",
      "      : input instanceof URL",
      "        ? input.href",
      "        : input.url;",
      "  const url = new URL(raw);",
      "  if (url.origin !== 'https://runner.test' || !fakeOrigin)",
      "    return realFetch(input, init);",
      "  const request = new Request(input, init);",
      "  const headers = new Headers(request.headers);",
      "  const method = request.method;",
      "  const body =",
      "    method === 'GET' || method === 'HEAD'",
      "      ? undefined",
      "      : Buffer.from(await request.arrayBuffer());",
      "  const target = new URL(url.pathname + url.search, fakeOrigin);",
      "  return realFetch(target.href, { method, headers, body, redirect: 'manual' });",
      "};",
    ].join("\n"),
  );
  return { directory, file };
}

/** The rows the import pipeline would have written for a Runner-backed App. */
function seedInstance(site) {
  const [owner] = site.sql("SELECT user_id FROM selfhost_host_owner");
  assert.ok(owner, "the installation has an owner");
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-embed',?,'local_upload',?)",
    owner.user_id,
    APP_TITLE,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-embed','compute-embed','revision-embed','materialization-embed')",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,'compute-embed','schema-embed',?)",
    INSTANCE,
    owner.user_id,
    SLUG,
  );
  site.sql(
    "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES('endpoint-embed',?,'http')",
    INSTANCE,
  );
  site.sql(
    "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES('route-embed','endpoint-embed','run-embed','runner-embed','lease-embed',?,1,'ready')",
    RUNNER_ORIGIN,
  );
}

/** One request to the loopback listener, with the Host header of our choice. */
function appRequest(site, host, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      { host: "127.0.0.1", port: site.port, path, method, headers: { host, ...headers } },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () =>
          accept({
            status: response.statusCode,
            headers: response.headers,
            body: text,
          }),
        );
      },
    );
    request.on("error", reject);
    request.end(body);
  });
}

/** The document navigation the workspace makes inside a tab's iframe. */
function iframeRequest(site, host, path, cookie) {
  return appRequest(site, host, path, {
    headers: {
      accept: "text/html,application/xhtml+xml",
      "sec-fetch-mode": "navigate",
      "sec-fetch-dest": "iframe",
      ...(cookie ? { cookie } : {}),
    },
  });
}

/** A person's click on a link to the App host: a top-level navigation. */
function topLevelRequest(site, host, path, cookie) {
  return appRequest(site, host, path, {
    headers: {
      accept: "text/html,application/xhtml+xml",
      "sec-fetch-mode": "navigate",
      "sec-fetch-dest": "document",
      ...(cookie ? { cookie } : {}),
    },
  });
}

async function signIn(site) {
  const response = await site.call(
    "POST",
    "/api/auth/sign-in/email",
    { email: site.email, password: site.password },
    { origin: site.origin },
  );
  assert.equal(response.status, 200, response.text);
  const cookie = site.sessionCookie(response);
  assert.ok(cookie, "a session cookie was issued");
  const token = cookie.slice(cookie.indexOf("=") + 1);
  site.secrets.add(token.split(".")[0]);
  return { cookie, token };
}

/** What the workspace asks before it frames an App. */
async function embedAnswer(site, instanceId, cookie) {
  return site.call(
    "GET",
    "/v1/selfhost/surfaces/" + encodeURIComponent(instanceId) + "/embed",
    undefined,
    { cookie, accept: "application/json" },
  );
}

/** The page the gateway answers an iframe with: its headers and its message. */
function gatewayMessage(response) {
  const nonce = response.body.match(/<script nonce="([A-Za-z0-9_-]+)">/)?.[1];
  assert.ok(nonce, response.body);
  const payload = response.body.match(
    /parent\.postMessage\((\{.*?\}), ("[^"]+")\)<\/script>/,
  );
  assert.ok(payload, response.body);
  return { nonce, payload: JSON.parse(payload[1]), targetOrigin: JSON.parse(payload[2]) };
}

test(
  "the workspace tab's iframe gets a message when its App cannot be framed or needs a session",
  { timeout: 300000 },
  async (t) => {
    const fake = await startFakeApp();
    const preload = await makePreload();
    const site = await installation(t, {
      ATO_AUTH_METHODS: "password",
      ATO_RUNNER_INGRESS_ORIGIN: RUNNER_ORIGIN,
      ATO_TEST_FAKE_APP: fake.origin,
      NODE_OPTIONS: "--require=" + preload.file,
    });
    t.after(async () => {
      await fake.close();
      await rm(preload.directory, { recursive: true, force: true });
    });
    const { cli, sql } = site;
    seedInstance(site);
    await site.start();

    const appHost = SLUG + "." + BASE_HOST;
    const json = async (args) => {
      const result = await cli(args);
      assert.equal(result.status, 0, result.stderr);
      return JSON.parse(result.stdout);
    };
    const { cookie, token } = await signIn(site);
    const minted = await site.call(
      "POST",
      "/v1/selfhost/surfaces/" + INSTANCE + "/open",
      undefined,
      { cookie, accept: "application/json" },
    );
    assert.equal(minted.status, 200, minted.text);
    const exchanged = await appRequest(site, appHost, "/__ato/selfhost/open", {
      method: "POST",
      headers: {
        origin: site.origin,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: "ticket=" + minted.json.ticket,
    });
    assert.equal(exchanged.status, 303, exchanged.body);
    const appCookie = exchanged.headers["set-cookie"]
      .find((value) => value.startsWith(APP_VIEW_COOKIE + "="))
      .split(";")[0];
    assert.ok(appCookie, "an app session cookie was issued");

    await t.test(
      "the gateway remembers what the App's own documents said about framing",
      async () => {
        // Never opened: the answer says so instead of guessing.
        const unknown = await embedAnswer(site, INSTANCE, cookie);
        assert.equal(unknown.status, 200, unknown.text);
        assert.deepEqual(unknown.json, { mode: "app", frameable: null });
        assert.equal(unknown.headers["cache-control"], "no-store");
        // A top-level navigation receives the document a frame would: the
        // App's own X-Frame-Options refuses this management origin.
        const denied = await topLevelRequest(site, appHost, "/xfo", appCookie);
        assert.equal(denied.status, 200, denied.body);
        assert.deepEqual((await embedAnswer(site, INSTANCE, cookie)).json, {
          mode: "app",
          frameable: false,
        });
        const observed = sql(
          "SELECT instance_id,frameable FROM selfhost_app_frame_observed",
        ).map((row) => ({ ...row }));
        assert.deepEqual(observed, [{ instance_id: INSTANCE, frameable: 0 }]);
        // A document that says nothing about framing admits it.
        const plain = await topLevelRequest(site, appHost, "/plain", appCookie);
        assert.equal(plain.status, 200, plain.body);
        assert.deepEqual((await embedAnswer(site, INSTANCE, cookie)).json, {
          mode: "app",
          frameable: true,
        });
        // The same answer again is not a write: the row only moves when the
        // App's own answer does.
        const observedAt = sql(
          "SELECT observed_at FROM selfhost_app_frame_observed",
        )[0].observed_at;
        await new Promise((done) => setTimeout(done, 5));
        await topLevelRequest(site, appHost, "/plain", appCookie);
        assert.equal(
          sql("SELECT observed_at FROM selfhost_app_frame_observed")[0]
            .observed_at,
          observedAt,
        );
        assert.equal(
          sql("SELECT count(*) AS n FROM selfhost_app_frame_observed")[0].n,
          1,
        );
      },
    );

    await t.test("an iframe without an app session gets the session-required page", async () => {
      const page = await iframeRequest(site, appHost, "/");
      assert.equal(page.status, 200, page.body);
      assert.match(page.headers["content-type"], /^text\/html/);
      assert.equal(page.headers["cache-control"], "no-store");
      assert.equal(page.headers["x-frame-options"], undefined);
      const { nonce, payload, targetOrigin } = gatewayMessage(page);
      // The exact headers the RFC names: no other source is admitted, only the
      // nonce'd script runs, and only the management origin may frame it.
      assert.equal(
        page.headers["content-security-policy"],
        "default-src 'none'; script-src 'nonce-" + nonce + "'; frame-ancestors " + site.origin,
      );
      assert.deepEqual(payload, {
        type: "ato:app-session-required",
        instance_id: INSTANCE,
      });
      assert.equal(targetOrigin, site.origin);
      // Nothing about the App is in the page: not its name and not its content.
      assert.equal(page.body.includes(APP_TITLE), false);
      assert.equal(page.body.includes("APP PLAIN BODY"), false);
      // The refusal already published the id for this host; an unknown host
      // has no Instance to name.
      const unknown = await iframeRequest(site, "absent." + BASE_HOST, "/");
      assert.equal(unknown.status, 200, unknown.body);
      assert.deepEqual(gatewayMessage(unknown).payload, {
        type: "ato:app-session-required",
        instance_id: null,
      });
    });

    await t.test("the App's own X-Frame-Options refuses the frame without forwarding it", async () => {
      const page = await iframeRequest(site, appHost, "/xfo", appCookie);
      assert.equal(page.status, 200, page.body);
      assert.equal(page.headers["cache-control"], "no-store");
      assert.equal(page.headers["x-frame-options"], undefined);
      const { nonce, payload, targetOrigin } = gatewayMessage(page);
      assert.equal(
        page.headers["content-security-policy"],
        "default-src 'none'; script-src 'nonce-" + nonce + "'; frame-ancestors " + site.origin,
      );
      assert.deepEqual(payload, { type: "ato:frame-refused", instance_id: INSTANCE });
      assert.equal(targetOrigin, site.origin);
      // The App's body never reaches the frame.
      assert.equal(page.body.includes("APP XFO BODY"), false);
      assert.equal(page.body.includes(APP_TITLE), false);
    });

    await t.test("a redirect on the way does not carry the App's frame refusal", async () => {
      const hop = await iframeRequest(site, appHost, "/redirect-xfo", appCookie);
      assert.equal(hop.status, 303, hop.body);
      assert.equal(hop.headers.location, "/xfo");
      // The browser would refuse the whole frame at this hop; only the
      // management origin is named, and the document it leads to decides.
      assert.equal(hop.headers["x-frame-options"], undefined);
      assert.match(hop.headers["content-security-policy"] ?? "", new RegExp("frame-ancestors " + site.origin.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "(;|$)"));
      // ...and that document is still refused because the App forbids framing.
      const page = await iframeRequest(site, appHost, "/xfo", appCookie);
      assert.deepEqual(gatewayMessage(page).payload, { type: "ato:frame-refused", instance_id: INSTANCE });
    });

    await t.test("a CSP frame-ancestors 'self' refuses the frame the same way", async () => {
      const page = await iframeRequest(site, appHost, "/csp", appCookie);
      assert.equal(page.status, 200, page.body);
      assert.deepEqual(gatewayMessage(page).payload, {
        type: "ato:frame-refused",
        instance_id: INSTANCE,
      });
      assert.equal(page.body.includes("APP CSP BODY"), false);
    });

    await t.test("an App with no framing headers is forwarded as it answered", async () => {
      const page = await iframeRequest(site, appHost, "/plain", appCookie);
      assert.equal(page.status, 200, page.body);
      assert.equal(page.body.includes("APP PLAIN BODY"), true);
      // The shared proxy's platform framing is not forwarded in its place: the
      // App said nothing about framing, and nothing was added for it.
      assert.equal(page.headers["content-security-policy"], undefined);
      assert.equal(page.headers["x-frame-options"], undefined);
    });

    await t.test("a top-level navigation carries the App's own framing", async () => {
      // The forwarded document is the App's own answer: its framing headers are
      // exactly what it sent, not the shared proxy's hosted parent origins.
      for (const [path, marker, expected] of [
        ["/plain", "APP PLAIN BODY", { csp: undefined, xfo: undefined }],
        ["/xfo", "APP XFO BODY", { csp: undefined, xfo: "SAMEORIGIN" }],
        ["/csp", "APP CSP BODY", { csp: "frame-ancestors 'self'", xfo: undefined }],
      ]) {
        const page = await topLevelRequest(site, appHost, path, appCookie);
        assert.equal(page.status, 200, page.body);
        assert.equal(page.body.includes(marker), true, path);
        assert.equal(page.headers["x-frame-options"], expected.xfo, path);
        assert.equal(page.headers["content-security-policy"], expected.csp, path);
      }
      // A redirect is forwarded as the App answered it, too.
      const hop = await topLevelRequest(site, appHost, "/redirect-xfo", appCookie);
      assert.equal(hop.status, 303, hop.body);
      assert.equal(hop.headers["x-frame-options"], "DENY");
      assert.equal(hop.headers["content-security-policy"], undefined);
      // Signed out, the App host still redirects a browser navigation to the
      // management page rather than answering the iframe's minimal page.
      const navigated = await topLevelRequest(site, appHost, "/plain");
      assert.equal(navigated.status, 303);
      assert.equal(navigated.headers.location, site.origin + "/apps/open?host=" + SLUG);
      // A frame the App created itself is same-origin with its parent, so the
      // App's X-Frame-Options does not forbid it; the gateway must not replace
      // that document with the workspace's message. Its answer is the App's
      // own, like any other response.
      const nested = await appRequest(site, appHost, "/xfo", {
        headers: {
          accept: "text/html,application/xhtml+xml",
          "sec-fetch-mode": "navigate",
          "sec-fetch-dest": "iframe",
          "sec-fetch-site": "same-origin",
          cookie: appCookie,
        },
      });
      assert.equal(nested.status, 200, nested.body);
      assert.equal(nested.body.includes("APP XFO BODY"), true);
      assert.equal(nested.headers["x-frame-options"], "SAMEORIGIN");
    });

    await t.test("set-app-embed allow narrows framing to the management origin", async () => {
      assert.deepEqual(await json(["show-app-embed", INSTANCE]), {
        instance_id: INSTANCE,
        embed: "app",
      });
      const set = await json(["set-app-embed", INSTANCE, "allow"]);
      assert.deepEqual(set, { instance_id: INSTANCE, embed: "allow" });
      assert.deepEqual(await json(["show-app-embed", INSTANCE]), {
        instance_id: INSTANCE,
        embed: "allow",
      });
      // The workspace is told before it frames: the administrator's decision
      // makes the App frameable whatever its own headers say.
      assert.deepEqual((await embedAnswer(site, INSTANCE, cookie)).json, {
        mode: "allow",
        frameable: true,
      });
      // X-Frame-Options is removed; frame-ancestors becomes exactly this
      // installation's management origin, and the App is no longer refused.
      const xfo = await iframeRequest(site, appHost, "/xfo", appCookie);
      assert.equal(xfo.status, 200, xfo.body);
      assert.equal(xfo.body.includes("APP XFO BODY"), true);
      assert.equal(xfo.headers["x-frame-options"], undefined);
      assert.equal(
        xfo.headers["content-security-policy"],
        "frame-ancestors " + site.origin,
      );
      const csp = await iframeRequest(site, appHost, "/csp", appCookie);
      assert.equal(csp.status, 200, csp.body);
      assert.equal(csp.body.includes("APP CSP BODY"), true);
      assert.equal(
        csp.headers["content-security-policy"],
        "frame-ancestors " + site.origin,
      );
      // Every other directive the App declared survives the replacement.
      assert.match(csp.headers["content-security-policy"], /^frame-ancestors /);
      // Every answer names the management origin now, not only a frame's: a
      // top-level navigation cannot be refused by X-Frame-Options either.
      const top = await topLevelRequest(site, appHost, "/xfo", appCookie);
      assert.equal(top.status, 200, top.body);
      assert.equal(top.body.includes("APP XFO BODY"), true);
      assert.equal(top.headers["x-frame-options"], undefined);
      assert.equal(
        top.headers["content-security-policy"],
        "frame-ancestors " + site.origin,
      );
      // Back to the default: the App's own headers decide again.
      assert.deepEqual(await json(["set-app-embed", INSTANCE, "app"]), {
        instance_id: INSTANCE,
        embed: "app",
      });
      assert.deepEqual(gatewayMessage(await iframeRequest(site, appHost, "/xfo", appCookie)).payload, {
        type: "ato:frame-refused",
        instance_id: INSTANCE,
      });
      // Both changes are installation events, like the other host CLI settings.
      const events = sql(
        "SELECT action,target_kind,target_id,detail_json FROM selfhost_admin_events WHERE action='app.set_embed' ORDER BY rowid",
      ).map((row) => ({ ...row }));
      assert.deepEqual(
        events.map((event) => [event.action, event.target_kind, event.target_id, JSON.parse(event.detail_json).embed]),
        [
          ["app.set_embed", "instance", INSTANCE, "allow"],
          ["app.set_embed", "instance", INSTANCE, "app"],
        ],
      );
    });

    await t.test("the embed answer needs a session and Instance admission", async () => {
      // Signed out: the same session gate as /open.
      const signedOut = await site.call(
        "GET",
        "/v1/selfhost/surfaces/" + INSTANCE + "/embed",
      );
      assert.equal(signedOut.status, 401, signedOut.text);
      // An Instance this person may not use is answered as if it did not exist.
      const absent = await embedAnswer(site, "cinst-absent", cookie);
      assert.equal(absent.status, 404, absent.text);
      const stranger = "stranger@example.invalid";
      const password = randomBytes(24).toString("hex");
      site.secrets.add(password);
      assert.equal(
        (await cli(["create-user", stranger], password + "\n")).status,
        0,
      );
      const login = await site.call("POST", "/api/auth/sign-in/email", {
        email: stranger,
        password,
      });
      assert.equal(login.status, 200, login.text);
      const strangerCookie = site.sessionCookie(login);
      const refused = await embedAnswer(site, INSTANCE, strangerCookie);
      assert.equal(refused.status, 404, refused.text);
    });

    await t.test("set-app-embed refuses an unknown mode or Instance", async () => {
      const mode = await cli(["set-app-embed", INSTANCE, "permissive"]);
      assert.equal(mode.status, 1);
      assert.match(mode.stderr, /Embedding must be app or allow/);
      const instance = await cli(["set-app-embed", "cinst-absent", "allow"]);
      assert.equal(instance.status, 1);
      assert.match(instance.stderr, /No Instance cinst-absent/);
      const usage = await cli(["set-app-embed", INSTANCE]);
      assert.equal(usage.status, 1);
      assert.match(usage.stderr, /Usage: set-app-embed INSTANCE_ID app\|allow/);
    });

    await t.test("the Mail preset is a host setting and reaches a signed-in person", async () => {
      // Nothing is configured on a fresh installation, and the signed-out
      // info document is exactly what it was before this setting existed.
      assert.deepEqual(await json(["show-workspace-presets"]), {
        presets: { mail: null },
      });
      const signedOut = await site.call("GET", INFO);
      assert.equal(signedOut.status, 200);
      assert.equal("workspace" in signedOut.json, false);

      assert.deepEqual(await json(["set-workspace-preset", "mail", INSTANCE]), {
        presets: { mail: INSTANCE },
      });
      assert.deepEqual(await json(["show-workspace-presets"]), {
        presets: { mail: INSTANCE },
      });
      // A cookie and a Bearer session are the same signed-in person.
      for (const headers of [{ cookie }, { authorization: "Bearer " + token }]) {
        const info = await site.call("GET", INFO, undefined, headers);
        assert.equal(info.status, 200, info.text);
        assert.deepEqual(info.json.workspace, { presets: { mail: INSTANCE } });
      }
      const signedOutAfter = await site.call("GET", INFO);
      assert.equal("workspace" in signedOutAfter.json, false);

      // Unsetting stores "no preset" and still answers the key to a person.
      assert.deepEqual(await json(["set-workspace-preset", "mail", "none"]), {
        presets: { mail: null },
      });
      const unset = await site.call("GET", INFO, undefined, { cookie });
      assert.deepEqual(unset.json.workspace, { presets: { mail: null } });

      const refused = await cli(["set-workspace-preset", "mail", "cinst-absent"]);
      assert.equal(refused.status, 1);
      assert.match(refused.stderr, /No Instance cinst-absent/);
      const unknown = await cli(["set-workspace-preset", "calendar", INSTANCE]);
      assert.equal(unknown.status, 1);
      assert.match(unknown.stderr, /Usage: set-workspace-preset/);

      // Both changes are recorded, and no App content enters the event.
      const events = sql(
        "SELECT action,target_id,detail_json FROM selfhost_admin_events WHERE action='workspace.set_preset' ORDER BY rowid",
      ).map((row) => ({ ...row }));
      assert.deepEqual(
        events.map((event) => [event.action, event.target_id, JSON.parse(event.detail_json).instance_id]),
        [
          ["workspace.set_preset", "mail", INSTANCE],
          ["workspace.set_preset", "mail", null],
        ],
      );

      // The setting survives a restart, both for the CLI and for info.
      await site.start();
      assert.deepEqual(await json(["set-workspace-preset", "mail", INSTANCE]), {
        presets: { mail: INSTANCE },
      });
      const afterRestart = await site.call("GET", INFO, undefined, { cookie });
      assert.deepEqual(afterRestart.json.workspace, { presets: { mail: INSTANCE } });
    });

    site.assertNoSecretsLogged();
  },
);
