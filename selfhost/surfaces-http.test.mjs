/**
 * Opening an App from an HTTP client, and what a refused app-host request
 * answers now.
 *
 * A browser still gets the auto-submitting ticket form. A client that asks for
 * `Accept: application/json` gets the same ticket as data (`exchange_url`,
 * `ticket`, `expires_at`) and posts it to the exchange exactly as the form
 * does — the exchange's own checks do not move. A request the gateway refuses
 * on an app host for want of an app session carries a body, and the set of
 * refused requests and their status codes is unchanged.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { installation } from "./auth-harness.mjs";

const INSTANCE = "cinst-open";
const HOST_SLUG = "openslug";

function seedStaticInstance(site, ownerUserId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES('compute-open',?,'local_upload','Open App')",
    ownerUserId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES('schema-open','compute-open','portable:open-bundle','portable_static_open')",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,'compute-open','schema-open',?)",
    INSTANCE,
    ownerUserId,
    HOST_SLUG,
  );
}

function signIn(site, address, password) {
  return site.call("POST", "/api/auth/sign-in/email", { email: address, password });
}

/** One request to the loopback listener, with the Host header of our choice. */
function request(site, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      { host: "127.0.0.1", port: site.port, path, method, headers },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () =>
          accept({ status: response.statusCode, headers: response.headers, body: text }),
        );
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

test("an HTTP client opens an App with the same ticket, and a refusal explains itself", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  seedStaticInstance(site, owner);
  await site.start();
  const login = await signIn(site, site.email, site.password);
  assert.equal(login.status, 200, login.text);
  const cookie = site.sessionCookie(login);
  const appHost = HOST_SLUG + ".apps." + site.host;
  const openPath = "/v1/selfhost/surfaces/" + INSTANCE + "/open";
  const exchange = (ticket, host = appHost) =>
    request(site, "/__ato/selfhost/open", {
      method: "POST",
      headers: {
        host,
        origin: site.origin,
        "content-type": "application/x-www-form-urlencoded",
      },
      body: "ticket=" + ticket,
    });

  await t.test(
    "the browser receives a loading page and the auto-submitting form",
    async () => {
      const opened = await call("POST", openPath, undefined, { cookie });
      assert.equal(opened.status, 200, opened.text);
      assert.match(opened.headers["content-type"], /^text\/html/);
      // The ticket and the form target are exactly what the exchange expects.
      assert.match(
        opened.text,
        /action="https:\/\/[a-z0-9-]+\.apps\.[^"]+\/__ato\/selfhost\/open"/,
      );
      assert.match(opened.text, /name=ticket value="[A-Za-z0-9_-]{43}"/);
      // A minimal loading state: the App's name and a CSS spinner, no assets.
      assert.match(opened.text, /<title>Opening Open App<\/title>/);
      assert.match(opened.text, /<p>Opening Open App…<\/p>/);
      assert.match(opened.text, /class=spinner role=status/);
      assert.match(
        opened.text,
        /@keyframes turn\{to\{transform:rotate\(360deg\)\}\}/,
      );
      assert.doesNotMatch(opened.text, /<img|<link|<script[^>]+src=/);
      // The only button is for a browser without JavaScript. Nothing is shown
      // while the page waits: the ticket is good once, so posting it a second
      // time while the app starts would only be refused.
      assert.match(
        opened.text,
        /<noscript><button type=submit>Open app<\/button><\/noscript><\/form>/,
      );
      assert.equal(opened.text.match(/<button/g)?.length, 1);
      assert.doesNotMatch(opened.text, /class=slow|animation:show/);
      // The auto-submit script is the same one, under the nonce the CSP names.
      const nonce = opened.text.match(
        /<script nonce="([A-Za-z0-9_-]+)">document\.forms\[0\]\.submit\(\)<\/script>/,
      );
      assert.ok(nonce, opened.text);
      // The inline CSS is admitted by that same nonce; nothing is widened with
      // 'unsafe-inline' and the other directives do not move. frame-ancestors
      // is this management origin ('self') so a workspace tab can post this
      // same page into its own iframe; no other site may frame it.
      const csp = opened.headers["content-security-policy"];
      assert.match(csp, new RegExp("script-src 'nonce-" + nonce[1] + "'"));
      assert.match(csp, new RegExp("style-src 'nonce-" + nonce[1] + "'"));
      assert.match(
        csp,
        /default-src 'none'; base-uri 'none'; frame-ancestors 'self';/,
      );
      // The redirect chain after the form may pass through this Coordinator's
      // OpenID authorize endpoint (an OIDC app), so its origin is the only
      // other destination admitted.
      const formAction = csp.match(/form-action ([^;]+)/)?.[1].trim().split(/\s+/);
      assert.equal(formAction?.length, 2, csp);
      assert.match(formAction[0], /^https:\/\/[a-z0-9-]+\.apps\./);
      assert.equal(formAction[1], site.origin);
      assert.doesNotMatch(csp, /unsafe-inline/);
      assert.equal(opened.headers["cache-control"], "no-store");
      assert.equal(opened.headers["referrer-policy"], "strict-origin");
    },
  );

  await t.test("Accept: application/json returns the same ticket as data", async () => {
    const opened = await call("POST", openPath, undefined, {
      cookie,
      accept: "application/json",
    });
    assert.equal(opened.status, 200, opened.text);
    assert.deepEqual(Object.keys(opened.json).sort(), [
      "exchange_url",
      "expires_at",
      "ticket",
    ]);
    assert.equal(
      opened.json.exchange_url,
      "https://" + appHost + "/__ato/selfhost/open",
    );
    assert.match(opened.json.ticket, /^[A-Za-z0-9_-]{43}$/);
    const expires = Date.parse(opened.json.expires_at);
    assert.ok(expires > Date.now() && expires <= Date.now() + 61_000);
    // The same ticket exchanges through the same form-encoded POST.
    const accepted = await exchange(opened.json.ticket);
    assert.equal(accepted.status, 303, accepted.body);
    assert.equal(accepted.headers.location, "/");
    const [setCookie] = accepted.headers["set-cookie"];
    assert.match(setCookie, /^__Host-ato_app_view=/);
    // A ticket works once, exactly as before.
    assert.equal((await exchange(opened.json.ticket)).status, 403);
  });

  await t.test(
    "the exchange still refuses a missing, null or foreign Origin",
    async () => {
      // The HTML page becoming frameable is the only widening: the exchange
      // keeps requiring this management origin, so no other page can turn a
      // ticket it somehow saw into an app session.
      for (const origin of [undefined, "null", "https://evil.example.invalid"]) {
        const headers = {
          host: appHost,
          "content-type": "application/x-www-form-urlencoded",
        };
        if (origin !== undefined) headers.origin = origin;
        const refused = await request(site, "/__ato/selfhost/open", {
          method: "POST",
          headers,
          body: "ticket=" + "A".repeat(43),
        });
        assert.equal(refused.status, 403, String(origin));
        assert.equal(refused.body, "");
      }
    },
  );

  await t.test("the Open route still requires a session and app access", async () => {
    assert.equal((await call("POST", openPath)).status, 401);
    const stranger = "stranger@example.invalid";
    const password = randomBytes(24).toString("hex");
    site.secrets.add(password);
    assert.equal(
      (await site.cli(["create-user", stranger], password + "\n")).status,
      0,
    );
    const strangerLogin = await signIn(site, stranger, password);
    const strangerCookie = site.sessionCookie(strangerLogin);
    const refused = await call("POST", openPath, undefined, {
      cookie: strangerCookie,
      accept: "application/json",
    });
    assert.equal(refused.status, 404, refused.text);
    const crossOrigin = await call("POST", openPath, undefined, {
      cookie,
      origin: "https://evil.example.invalid",
      accept: "application/json",
    });
    assert.equal(crossOrigin.status, 403, crossOrigin.text);
  });

  await t.test("a refused app-host request answers in the shape the client reads", async () => {
    const json = await request(site, "/", {
      headers: { host: appHost, accept: "*/*" },
    });
    assert.equal(json.status, 403);
    assert.deepEqual(JSON.parse(json.body), {
      error: "app_session_required",
      open: site.origin + "/v1/selfhost/surfaces/" + INSTANCE + "/open",
    });
    assert.match(json.headers["content-type"], /^application\/json/);
    const html = await request(site, "/", {
      headers: {
        host: appHost,
        accept: "text/html,application/xhtml+xml",
        "sec-fetch-mode": "cors",
        "sec-fetch-dest": "empty",
      },
    });
    assert.equal(html.status, 403);
    assert.match(html.headers["content-type"], /^text\/html/);
    assert.match(html.body, /^<!doctype html>/);
    assert.match(html.body, /This app must be opened from Ato\./);
    assert.match(html.body, new RegExp('href="' + site.origin + '/"'));
  });

  await t.test("which requests are refused, and how, is unchanged", async () => {
    // A real browser navigation still goes to the management origin's page.
    const navigated = await request(site, "/", {
      headers: {
        host: appHost,
        accept: "text/html,application/xhtml+xml,*/*;q=0.8",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
      },
    });
    assert.equal(navigated.status, 303);
    assert.equal(
      navigated.headers.location,
      site.origin + "/apps/open?host=" + HOST_SLUG,
    );
    // A cross-origin mutation is still the bare refusal, not this answer.
    const crossOrigin = await request(site, "/", {
      method: "POST",
      headers: {
        host: appHost,
        origin: "https://elsewhere.example.invalid",
        "content-type": "application/json",
      },
      body: "{}",
    });
    assert.equal(crossOrigin.status, 403);
    assert.equal(crossOrigin.body, "");
    // An app host that names no App keeps the same refusal status and code.
    const unknown = await request(site, "/", {
      headers: { host: "absent.apps." + site.host, accept: "application/json" },
    });
    assert.equal(unknown.status, 403);
    assert.deepEqual(JSON.parse(unknown.body), { error: "app_session_required" });
  });

  site.assertNoSecretsLogged();
});
