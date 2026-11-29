/**
 * The App's icon on a self-hosted app host.
 *
 * Ato injects `<link rel="icon" href="/__ato/app-icon" />` into the document a
 * viewer receives on an app host. Until this lane existed, the gateway refused
 * every `/__ato/*` path of a Runner-backed App before the app-session check,
 * so the link the page carried answered 404 — a broken favicon on every App.
 *
 * The icon is platform presentation, not an App runtime lane: it is resolved
 * from the OWNER's personalization exactly as hosted (uploaded → listing →
 * generated) and served by the shared route, so it never dials the Runner and
 * works while the App is stopped. The tests below drive the real Coordinator
 * for the end-to-end path, and the bundled gateway for the one assertion a
 * loopback process cannot make: that the Runner is never dialled.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

import { buildSelfhost } from "./build.mjs";
import { fileBucket } from "./files.mjs";
import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const coordinatorScript = resolve("dist/selfhost/server.mjs");
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const BASE_HOST = "apps.control.example.invalid";
// An origin no Runner of this installation listens on. The icon must answer
// without ever dialling it.
const RUNNER_INGRESS = "https://runner.example.invalid";

// Two real 1×1 GIF89a pictures. The legacy GIF lane stores the bytes as they
// are, so the picture a viewer must get back is byte-identical.
const GIF_A = Buffer.from(
  "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7",
  "base64",
);
const GIF_B = Buffer.from(
  "R0lGODlhAQABAIAAAP8AAAAAACH5BAAAAAAALAAAAAABAAEAAAICTAEAOw==",
  "base64",
);
const DIGEST_A = createHash("sha256").update(GIF_A).digest("hex");
const DIGEST_B = createHash("sha256").update(GIF_B).digest("hex");

const RUNNER_APP = {
  compute: "app-icon-runner",
  schema: "schema-icon-runner",
  instance: "cinst-icon-runner",
  host: "cinst-icon-runner",
  title: "Runner App",
};
const STATIC_APP = {
  compute: "app-icon-static",
  schema: "schema-icon-static",
  instance: "cinst-icon-static",
  host: "cinst-icon-static",
  title: "Static App",
};
const GENERATED_APP = {
  compute: "app-icon-generated",
  schema: "schema-icon-generated",
  instance: "cinst-icon-generated",
  host: "cinst-icon-generated",
  title: "Generated Icon App",
};

/** The rows the import pipeline would have written. */
function seedApp(site, ownerUserId, app, { staticApp }) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload',?)",
    app.compute,
    ownerUserId,
    app.title,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    app.schema,
    app.compute,
    staticApp ? "portable:icon-bundle" : "revision-icon-runner",
    staticApp ? "portable_static_icon" : "materialization-icon-runner",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    app.instance,
    ownerUserId,
    app.compute,
    app.schema,
    app.host,
  );
}

/** One request to the loopback listener, with the Host header of our choice. */
function appRequest(site, host, path, { method = "GET", headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const request = httpRequest(
      { host: "127.0.0.1", port: site.port, path, method, headers: { host, ...headers } },
      (response) => {
        const chunks = [];
        response.on("data", (chunk) => chunks.push(chunk));
        response.on("end", () =>
          accept({
            status: response.statusCode,
            headers: response.headers,
            body: Buffer.concat(chunks),
          }),
        );
      },
    );
    request.on("error", reject);
    request.end(body);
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
  return cookie;
}

/** Open one App the way the management page does, and keep its app session. */
async function openApp(site, sessionCookie, app) {
  const appHost = app.host + "." + BASE_HOST;
  const minted = await site.call(
    "POST",
    "/v1/selfhost/surfaces/" + app.instance + "/open",
    undefined,
    { cookie: sessionCookie, accept: "application/json" },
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
  assert.equal(exchanged.status, 303, exchanged.body.toString("utf8"));
  const line = exchanged.headers["set-cookie"].find((value) =>
    value.startsWith(APP_VIEW_COOKIE + "="),
  );
  assert.ok(line, JSON.stringify(exchanged.headers["set-cookie"]));
  return { appHost, cookie: line.split(";")[0] };
}

test(
  "the App icon answers on a self-hosted app host, without the Runner",
  { timeout: 240000 },
  async (t) => {
    const site = await installation(t, {
      ATO_AUTH_METHODS: "password",
      ATO_RUNNER_INGRESS_ORIGIN: RUNNER_INGRESS,
    });
    const [owner] = site.sql("SELECT user_id FROM selfhost_host_owner");
    assert.ok(owner);
    seedApp(site, owner.user_id, RUNNER_APP, { staticApp: false });
    seedApp(site, owner.user_id, STATIC_APP, { staticApp: true });
    // Nothing uploaded: this App's icon is the generated one.
    seedApp(site, owner.user_id, GENERATED_APP, { staticApp: true });

    const iconA = join(site.root, "icon-a.gif");
    const iconB = join(site.root, "icon-b.gif");
    await writeFile(iconA, GIF_A);
    await writeFile(iconB, GIF_B);
    for (const app of [RUNNER_APP, STATIC_APP]) {
      const installed = await site.cli([
        "set-app-icon",
        app.compute,
        "--icon",
        iconA,
      ]);
      assert.equal(installed.status, 0, installed.stderr);
    }

    // A person outside the App with a grant-shaped session: the gateway must
    // refuse them like any other request, icon or not.
    const strangerPassword = randomBytes(24).toString("hex");
    site.secrets.add(strangerPassword);
    const created = await site.cli(
      ["create-user", "stranger@example.invalid"],
      strangerPassword + "\n",
    );
    assert.equal(created.status, 0, created.stderr);
    const [stranger] = site.sql(
      "SELECT id FROM user WHERE email=?",
      "stranger@example.invalid",
    );
    assert.ok(stranger);
    const strangerCookie = randomBytes(32).toString("base64url");
    const now = Date.now();
    site.sql(
      "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)",
      "session-icon-stranger",
      now + 3_600_000,
      "token-icon-stranger",
      now,
      now,
      stranger.id,
    );
    site.sql(
      "INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)",
      "ticket-icon-stranger",
      createHash("sha256").update(strangerCookie).digest("hex"),
      RUNNER_APP.instance,
      "session-icon-stranger",
      now + 60_000,
      now + 3_600_000,
    );

    await site.start();
    const sessionCookie = await signIn(site);
    const opened = {};
    for (const app of [RUNNER_APP, STATIC_APP, GENERATED_APP])
      opened[app.instance] = await openApp(site, sessionCookie, app);

    /** One icon request on the App's own host, as the injected link makes it. */
    const iconRequest = (app, options = {}) =>
      appRequest(site, opened[app.instance].appHost, "/__ato/app-icon", {
        method: options.method ?? "GET",
        headers: {
          accept: "image/*",
          cookie: opened[app.instance].cookie,
          ...(options.headers ?? {}),
        },
      });

    await t.test(
      "a Runner-backed App's icon is served without the App being started",
      async () => {
        const response = await iconRequest(RUNNER_APP);
        assert.equal(response.status, 200, response.body.toString("utf8"));
        // The hosted route's bytes and headers, not a second implementation.
        assert.equal(response.headers["content-type"], "image/gif");
        assert.equal(response.headers["x-content-type-options"], "nosniff");
        assert.equal(response.headers["cache-control"], "private, max-age=60");
        assert.equal(response.headers.etag, '"' + DIGEST_A + '"');
        assert.ok(response.body.equals(GIF_A));
        // No Runner route and no Run: the icon was answered by the platform,
        // so the unreachable ingress above was never dialled.
        assert.equal(site.sql("SELECT COUNT(*) AS n FROM runtime_routes")[0].n, 0);
        assert.equal(site.sql("SELECT COUNT(*) AS n FROM runs")[0].n, 0);
        // HEAD agrees with GET on the status and every header; the body is
        // omitted.
        const head = await iconRequest(RUNNER_APP, { method: "HEAD" });
        assert.equal(head.status, 200);
        assert.equal(head.headers["content-type"], response.headers["content-type"]);
        assert.equal(head.headers.etag, response.headers.etag);
        assert.equal(
          head.headers["cache-control"],
          response.headers["cache-control"],
        );
        assert.equal(head.body.length, 0);
      },
    );

    await t.test("a Static Web App gets the same icon", async () => {
      const response = await iconRequest(STATIC_APP);
      assert.equal(response.status, 200, response.body.toString("utf8"));
      assert.equal(response.headers["content-type"], "image/gif");
      assert.equal(response.headers.etag, '"' + DIGEST_A + '"');
      assert.ok(response.body.equals(GIF_A));
    });

    await t.test(
      "an App with no uploaded icon gets the generated one",
      async () => {
        const response = await iconRequest(GENERATED_APP);
        assert.equal(response.status, 200, response.body.toString("utf8"));
        assert.equal(response.headers["content-type"], "image/svg+xml");
        const svg = response.body.toString("utf8");
        assert.match(svg, /^<svg /);
        assert.match(svg, /aria-label="App"/);
        const head = await iconRequest(GENERATED_APP, { method: "HEAD" });
        assert.equal(head.status, 200);
        assert.equal(head.headers["content-type"], "image/svg+xml");
        assert.equal(head.body.length, 0);
      },
    );

    await t.test(
      "without an app session the icon is refused like any other request",
      async () => {
        const refused = await appRequest(
          site,
          opened[RUNNER_APP.instance].appHost,
          "/__ato/app-icon",
          { headers: { accept: "application/json" } },
        );
        assert.equal(refused.status, 403);
        assert.match(refused.headers["content-type"], /^application\/json/);
        assert.doesNotMatch(refused.headers["content-type"], /^image\//);
        const body = JSON.parse(refused.body.toString("utf8"));
        assert.deepEqual(body, {
          error: "app_session_required",
          open:
            site.origin +
            "/v1/selfhost/surfaces/" +
            RUNNER_APP.instance +
            "/open",
        });
        // The same answer any ordinary request gets without a session.
        const ordinary = await appRequest(
          site,
          opened[RUNNER_APP.instance].appHost,
          "/",
          { headers: { accept: "application/json" } },
        );
        assert.equal(ordinary.status, 403);
        assert.deepEqual(JSON.parse(ordinary.body.toString("utf8")), body);
        assert.ok(!refused.body.equals(GIF_A));
      },
    );

    await t.test(
      "a viewer who may not use the Instance gets the same refusal",
      async () => {
        const refused = await appRequest(
          site,
          opened[RUNNER_APP.instance].appHost,
          "/__ato/app-icon",
          {
            headers: {
              accept: "image/*",
              cookie: APP_VIEW_COOKIE + "=" + strangerCookie,
            },
          },
        );
        assert.equal(refused.status, 403);
        assert.match(refused.headers["content-type"], /^application\/json/);
        assert.doesNotMatch(refused.headers["content-type"], /^image\//);
        assert.deepEqual(JSON.parse(refused.body.toString("utf8")), {
          error: "app_session_required",
          open:
            site.origin +
            "/v1/selfhost/surfaces/" +
            RUNNER_APP.instance +
            "/open",
        });
      },
    );

    await t.test(
      "changing the owner's icon changes the response on the next request",
      async () => {
        const changed = await site.cli([
          "set-app-icon",
          RUNNER_APP.compute,
          "--icon",
          iconB,
        ]);
        assert.equal(changed.status, 0, changed.stderr);
        const response = await iconRequest(RUNNER_APP);
        assert.equal(response.status, 200, response.body.toString("utf8"));
        assert.equal(response.headers.etag, '"' + DIGEST_B + '"');
        assert.ok(response.body.equals(GIF_B));
        // The unversioned href is why the hosted cache is short rather than
        // long: the next request already carries the new picture.
        assert.equal(response.headers["cache-control"], "private, max-age=60");
        // The other App still serves the picture its owner chose.
        const unchanged = await iconRequest(STATIC_APP);
        assert.ok(unchanged.body.equals(GIF_A));
        const head = await iconRequest(RUNNER_APP, { method: "HEAD" });
        assert.equal(head.headers.etag, response.headers.etag);
        assert.equal(head.body.length, 0);
      },
    );

    await t.test(
      "every other /__ato path keeps today's refusal",
      async () => {
        const appHost = opened[RUNNER_APP.instance].appHost;
        for (const path of ["/__ato/og-image", "/__ato/data-v1.js"]) {
          const refused = await appRequest(site, appHost, path, {
            headers: {
              accept: "image/*",
              cookie: opened[RUNNER_APP.instance].cookie,
            },
          });
          assert.equal(refused.status, 404, path);
          assert.equal(refused.body.toString("utf8"), "404 Not Found");
          assert.doesNotMatch(refused.headers["content-type"] ?? "", /^image\//);
        }
        // Only GET/HEAD of the icon are let past the namespace refusal.
        const posted = await appRequest(site, appHost, "/__ato/app-icon", {
          method: "POST",
          headers: {
            cookie: opened[RUNNER_APP.instance].cookie,
            origin: site.origin,
            "content-type": "application/json",
            accept: "application/json",
          },
          body: "{}",
        });
        assert.equal(posted.status, 404);
      },
    );

    site.assertNoSecretsLogged();
  },
);

/**
 * The gateway source, bundled on its own. The App proxy is exercised without
 * the network by replacing the final Runner dial, exactly as the app-identity
 * suite does — so "the icon never dials the Runner" can be an actual capture
 * rather than an inference from the status code.
 */
async function gatewayBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/icon-"));
  const entry = join(directory, "icon-entry.mjs");
  await writeFile(
    entry,
    [
      "export { selfhostSurfaces } from " +
        JSON.stringify(join(root, "selfhost/surfaces.ts")) +
        ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) +
        ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  const bundle = await import(
    pathToFileURL(join(output, "icon-entry.mjs")).href
  );
  return { bundle, directory };
}

test(
  "the icon path never reaches the Runner's dial",
  { timeout: 180000 },
  async (t) => {
    const site = await installation(t);
    const { bundle, directory } = await gatewayBundle();
    t.after(() => rm(directory, { recursive: true, force: true }));
    const { db, controlSecret } = bundle.openStorage(site.env.ATO_DATA_DIR);
    const ownerId = db.prepare("SELECT id FROM user").get().id;
    db.prepare(
      "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Runner App')",
    ).run(RUNNER_APP.compute, ownerId);
    db.prepare(
      "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    ).run(
      RUNNER_APP.schema,
      RUNNER_APP.compute,
      "revision-icon-runner",
      "materialization-icon-runner",
    );
    db.prepare(
      "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    ).run(
      RUNNER_APP.instance,
      ownerId,
      RUNNER_APP.compute,
      RUNNER_APP.schema,
      RUNNER_APP.host,
    );

    const iconFile = join(site.root, "icon.gif");
    await writeFile(iconFile, GIF_A);
    const installed = await new Promise((accept) => {
      const child = spawn(
        process.execPath,
        [coordinatorScript, "set-app-icon", RUNNER_APP.compute, "--icon", iconFile],
        { env: site.env, stdio: ["ignore", "pipe", "pipe"] },
      );
      let stderr = "";
      child.stderr.on("data", (data) => (stderr += data));
      child.once("close", (status) => accept({ status, stderr }));
    });
    assert.equal(installed.status, 0, installed.stderr);

    const now = Date.now();
    db.prepare(
      "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)",
    ).run("session-icon", now + 3_600_000, "token-icon", now, now, ownerId);
    const cookie = randomBytes(32).toString("base64url");
    db.prepare(
      "INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)",
    ).run(
      "ticket-icon",
      createHash("sha256").update(cookie).digest("hex"),
      RUNNER_APP.instance,
      "session-icon",
      now + 60_000,
      now + 3_600_000,
    );

    const env = {
      APP_ENV: "selfhost",
      DB: bundle.localDatabase(db),
      ASSETS_BUCKET: fileBucket(join(site.env.ATO_DATA_DIR, "assets")),
      PUBLIC_API_ORIGIN: site.origin,
      PUBLIC_APP_ORIGIN: site.origin,
      AUTH_COOKIE_PREFIX: site.cookiePrefix,
      ALLOWED_ORIGINS: site.origin,
      TRUSTED_APP_ORIGINS: site.origin,
      BETTER_AUTH_SECRET: "selfhost-app-icon-test-secret-0123456789",
      RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
      APP_PROXY_BASE_HOST: BASE_HOST,
    };
    const dialled = [];
    const surfaces = bundle.selfhostSurfaces(
      env,
      BASE_HOST,
      [RUNNER_INGRESS],
      async (outbound) => {
        dialled.push(outbound);
        return new Response("upstream", {
          status: 200,
          headers: { "content-type": "text/plain" },
        });
      },
    );
    const context = { waitUntil: (promise) => promise.catch(() => {}) };
    const request = (path, extra = {}) =>
      new Request("https://" + RUNNER_APP.host + "." + BASE_HOST + path, {
        headers: {
          accept: "image/*",
          cookie: APP_VIEW_COOKIE + "=" + cookie,
          ...extra,
        },
      });

    const response = await surfaces.fetch(request("/__ato/app-icon"), context);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("content-type"), "image/gif");
    assert.ok(Buffer.from(await response.arrayBuffer()).equals(GIF_A));
    assert.equal(dialled.length, 0, "the icon request dialled the Runner");

    // Every other /__ato path is still refused by the namespace rule, and
    // that refusal does not dial either.
    const other = await surfaces.fetch(request("/__ato/og-image"), context);
    assert.equal(other.status, 404);
    assert.equal(dialled.length, 0);

    // HEAD is answered from the same place, and still does not dial.
    const head = await surfaces.fetch(
      new Request(
        "https://" + RUNNER_APP.host + "." + BASE_HOST + "/__ato/app-icon",
        {
          method: "HEAD",
          headers: {
            accept: "image/*",
            cookie: APP_VIEW_COOKIE + "=" + cookie,
          },
        },
      ),
      context,
    );
    assert.equal(head.status, 200);
    assert.equal(head.headers.get("content-type"), "image/gif");
    assert.equal(await head.text(), "");
    assert.equal(dialled.length, 0);
  },
);
