/**
 * Sharing an App with another person, and keeping an identity-enabled app's
 * own cookies tied to one viewer and one account.
 *
 * Everything runs in this process through the largest real part of the path:
 * a real app request (the app-view cookie, the grant join, the owner/member
 * admission, handleAppProxy, the route resolution and the outbound Request
 * builder), with only the final dial to the Runner captured. The ticket and
 * exchange routes are the real Hono handlers on the same surfaces object.
 *
 * The CLI runs as the real built process against the same installation, so
 * what these tests configure is what the gateway reads.
 */
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import test from "node:test";
import { buildSelfhost } from "./build.mjs";
import { installation } from "./auth-harness.mjs";

const root = resolve(".");
const coordinatorScript = resolve("dist/selfhost/server.mjs");
const APP_VIEW_COOKIE = "__Host-ato_app_view";
const BASE_HOST = "apps.control.example.invalid";
const INGRESS = "https://runner.example.invalid";
const INSTANCE_ID = "inst-mail";
const HOST_SLUG = "cinst-mail";
const MEMBER_EMAIL = "member@example.invalid";
const OUTSIDER_EMAIL = "outsider@example.invalid";
const OWNER_ACCOUNT = "owner-account";
const MEMBER_ACCOUNT = "member-account";

/**
 * The gateway source, bundled so a test can drive the real handlers. The
 * bundle carries the affinity module too, so the expected binding can be
 * computed independently of the response the gateway produced.
 */
async function gatewayBundle() {
  await mkdir(join(root, ".tmp"), { recursive: true });
  const directory = await mkdtemp(join(root, ".tmp/members-"));
  const entry = join(directory, "members-entry.mjs");
  await writeFile(
    entry,
    [
      "export { selfhostSurfaces } from " +
        JSON.stringify(join(root, "selfhost/surfaces.ts")) +
        ";",
      "export { selfhostApp } from " +
        JSON.stringify(join(root, "selfhost/app.ts")) +
        ";",
      "export { openStorage, localDatabase } from " +
        JSON.stringify(join(root, "selfhost/sqlite.mjs")) +
        ";",
      "export { APP_BINDING_COOKIE, computeAppBinding } from " +
        JSON.stringify(join(root, "selfhost/app-binding.ts")) +
        ";",
    ].join("\n"),
  );
  const output = join(directory, "bundle");
  await buildSelfhost({
    entryPoint: entry,
    outputDir: output,
    metafilePath: undefined,
  });
  const bundle = await import(pathToFileURL(join(output, "members-entry.mjs")).href);
  return { bundle, directory };
}

/** A refusal is non-zero, one line of explanation, and no throw site. */
function assertRefused(result, pattern) {
  assert.notEqual(result.status, 0, result.stdout || result.stderr);
  assert.match(result.stderr, pattern);
  assert.doesNotMatch(result.stderr, /^\s+at\s/m);
  const lines = result.stderr
    .split("\n")
    .filter((line) => line.trim())
    .filter((line) => !/ExperimentalWarning|--trace-warnings/.test(line));
  assert.equal(lines.length, 1, "expected one line: " + JSON.stringify(result.stderr));
}

/** Every Set-Cookie line of one response, however the runtime exposes them. */
function setCookies(response) {
  const headers = response.headers;
  if (typeof headers.getSetCookie === "function") return headers.getSetCookie();
  const joined = headers.get("set-cookie");
  return joined ? [joined] : [];
}

function cookieLine(response, name) {
  return setCookies(response).find((line) => line.startsWith(name + "="));
}

function lineName(line) {
  return line.slice(0, line.indexOf("="));
}

function lineValue(line) {
  return line.slice(line.indexOf("=") + 1, line.indexOf(";") === -1 ? undefined : line.indexOf(";"));
}

function parseCookieHeader(header) {
  const cookies = new Map();
  for (const part of (header ?? "").split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const at = trimmed.indexOf("=");
    if (at < 1) continue;
    cookies.set(trimmed.slice(0, at).trim(), trimmed.slice(at + 1).trim());
  }
  return cookies;
}

/** Cookies a browser would hold for one app host. */
function cookieJar() {
  const values = new Map();
  return {
    store(response) {
      for (const line of setCookies(response)) {
        const pair = line.split(";")[0];
        const at = pair.indexOf("=");
        if (at < 1) continue;
        const name = pair.slice(0, at).trim();
        const value = pair.slice(at + 1).trim();
        const expiry = line
          .split(";")
          .slice(1)
          .find((attribute) => /^\s*max-age\s*=/i.test(attribute));
        const maxAge = expiry ? Number(expiry.split("=")[1]) : null;
        if (maxAge === 0 || value === "") values.delete(name);
        else values.set(name, value);
      }
      return this;
    },
    header() {
      return [...values].map(([name, value]) => name + "=" + value).join("; ");
    },
    has: (name) => values.has(name),
    get: (name) => values.get(name),
    set(name, value) {
      values.set(name, value);
      return this;
    },
    delete(name) {
      values.delete(name);
      return this;
    },
  };
}

test(
  "app members and an app's cookie binding",
  { timeout: 300000 },
  async (t) => {
    const site = await installation(t, { ATO_AUTH_METHODS: "password" });
    const { bundle, directory } = await gatewayBundle();
    const memberPassword = randomBytes(24).toString("hex");
    const outsiderPassword = randomBytes(24).toString("hex");
    site.secrets.add(memberPassword);
    site.secrets.add(outsiderPassword);

    // The real CLI, against the installation the harness created.
    const createdMember = await site.cli(
      ["create-user", MEMBER_EMAIL],
      memberPassword + "\n",
    );
    const createdOutsider = await site.cli(
      ["create-user", OUTSIDER_EMAIL],
      outsiderPassword + "\n",
    );
    assert.equal(createdMember.status, 0, createdMember.stderr);
    assert.equal(createdOutsider.status, 0, createdOutsider.stderr);

    const { db, authSecret, controlSecret } = bundle.openStorage(
      site.env.ATO_DATA_DIR,
    );
    const owner = site.sql("SELECT id, email FROM user WHERE email=?", site.email)[0];
    const member = site.sql("SELECT id, email FROM user WHERE email=?", MEMBER_EMAIL)[0];
    const outsider = site.sql("SELECT id, email FROM user WHERE email=?", OUTSIDER_EMAIL)[0];
    assert.ok(owner && member && outsider);

    const now = Date.now();
    db.prepare(
      "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload','Mail')",
    ).run("app-mail", owner.id);
    db.prepare(
      "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    ).run("schema-mail", "app-mail", "revision-mail", "materialization-mail");
    db.prepare(
      "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    ).run(INSTANCE_ID, owner.id, "app-mail", "schema-mail", HOST_SLUG);
    db.prepare(
      "INSERT INTO instance_endpoints(id,compute_instance_id,export_name) VALUES(?,?,?)",
    ).run("endpoint-mail", INSTANCE_ID, "http");
    db.prepare(
      "INSERT INTO runtime_routes(id,instance_endpoint_id,run_id,runner_id,lease_id,local_endpoint,generation,status) VALUES(?,?,?,?,?,?,?,?)",
    ).run("route-mail", "endpoint-mail", "run-mail", "runner-mail", "lease-mail", INGRESS, 1, "ready");

    /**
     * A real Better Auth session and the cookie a browser would carry. The
     * value is the same signed token better-auth issues, presented under both
     * cookie names an installation can be configured with; verification is
     * the production code's.
     */
    function seedSession(userId, id) {
      const token = randomBytes(32).toString("base64url");
      const expiresAt = now + 3_600_000;
      db.prepare(
        "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)",
      ).run(id, expiresAt, token, now, now, userId);
      const signature = createHmac("sha256", authSecret)
        .update(token)
        .digest("base64");
      const value = encodeURIComponent(token + "." + signature);
      return (
        site.cookiePrefix + ".session_token=" + value +
        "; __Secure-" + site.cookiePrefix + ".session_token=" + value
      );
    }

    const ownerSession = { id: "session-owner", cookie: seedSession(owner.id, "session-owner") };
    const memberSession = { id: "session-member", cookie: seedSession(member.id, "session-member") };
    const outsiderSession = { id: "session-outsider", cookie: seedSession(outsider.id, "session-outsider") };

    /** The short-lived app-view grant the Open exchange would issue. */
    function seedGrant(sessionId, cookie, expiresAt = now + 3_600_000) {
      db.prepare(
        "INSERT INTO selfhost_surface_grants(ticket_hash,cookie_hash,instance_id,session_id,ticket_expires,expires) VALUES(?,?,?,?,?,?)",
      ).run(
        "ticket-" + randomBytes(8).toString("hex"),
        createHash("sha256").update(cookie).digest("hex"),
        INSTANCE_ID,
        sessionId,
        now - 1,
        expiresAt,
      );
    }
    const newViewCookie = () => randomBytes(32).toString("base64url");
    const ownerView = newViewCookie();
    const memberView = newViewCookie();
    seedGrant(ownerSession.id, ownerView);
    seedGrant(memberSession.id, memberView);

    const env = {
      APP_ENV: "selfhost",
      DB: bundle.localDatabase(db),
      PUBLIC_API_ORIGIN: site.origin,
      PUBLIC_APP_ORIGIN: site.origin,
      AUTH_COOKIE_PREFIX: site.cookiePrefix,
      ALLOWED_ORIGINS: site.origin,
      TRUSTED_APP_ORIGINS: site.origin,
      BETTER_AUTH_SECRET: authSecret,
      RUN_CONTROL_SESSION_ROOT_SECRET: controlSecret,
      APP_PROXY_BASE_HOST: BASE_HOST,
      RUNNER_OWNER_CONTROLS_ENABLED: "true",
    };
    // The installation's own Better Auth instance resolves the seeded
    // sessions: building the server's app installs it on the bindings, as it
    // does in the running Coordinator.
    bundle.selfhostApp(env, BASE_HOST);
    // What the app receives instead of calling the real Runner.
    const captured = [];
    let upstream = () =>
      new Response("upstream", {
        status: 200,
        headers: { "content-type": "text/plain" },
      });
    const ctx = { waitUntil: (promise) => promise.catch(() => {}) };
    const surfaces = bundle.selfhostSurfaces(
      env,
      BASE_HOST,
      [INGRESS],
      async (outbound) => {
        captured.push(outbound);
        return upstream();
      },
    );
    const appUrl = (path) => "https://" + HOST_SLUG + "." + BASE_HOST + path;
    /** One page load of the Instance, carrying a cookie jar and app cookies. */
    async function appRequest({ view, jar, extraCookies = "", headers = {} }) {
      captured.length = 0;
      const parts = [];
      if (view) parts.push(APP_VIEW_COOKIE + "=" + view);
      if (extraCookies) parts.push(extraCookies);
      if (jar && jar.header()) parts.push(jar.header());
      const request = new Request(appUrl("/inbox"), {
        headers: { ...(parts.length ? { cookie: parts.join("; ") } : {}), ...headers },
      });
      const response = await surfaces.fetch(request, ctx);
      return { response, outbound: captured[0] ?? null };
    }
    /** The ticket route, called as the signed-in person. */
    function controlCall(session) {
      return surfaces.control.fetch(
        new Request(site.origin + "/" + INSTANCE_ID + "/open", {
          method: "POST",
          headers: { origin: site.origin, cookie: session.cookie },
        }),
        env,
        ctx,
      );
    }
    async function exchange(ticket) {
      return surfaces.fetch(
        new Request(appUrl("/__ato/selfhost/open"), {
          method: "POST",
          headers: {
            origin: site.origin,
            "content-type": "application/x-www-form-urlencoded",
          },
          body: "ticket=" + ticket,
        }),
        ctx,
      );
    }
    const run = (args, input) => site.cli(args, input);

    try {
      /** The identity delivery every later gateway test runs under. */
      const setIdentity = await run([
        "set-app-identity",
        INSTANCE_ID,
        "--mode",
        "headers",
        "--account-header",
        "X-Ato-Account",
        "--email-header",
        "X-Ato-Email",
        "--auto-account",
        "none",
      ]);
      assert.equal(setIdentity.status, 0, setIdentity.stderr);
      const ownerLink = await run([
        "link-app-account",
        INSTANCE_ID,
        "--user",
        site.email,
        "--account",
        OWNER_ACCOUNT,
      ]);
      assert.equal(ownerLink.status, 0, ownerLink.stderr);
      const memberLink = await run([
        "link-app-account",
        INSTANCE_ID,
        "--user",
        MEMBER_EMAIL,
        "--account",
        MEMBER_ACCOUNT,
      ]);
      assert.equal(memberLink.status, 0, memberLink.stderr);

      await t.test(
        "create-user adds a person who can sign in, but never a host administrator",
        async () => {
          assert.equal(createdMember.stdout.trim().split("\n").length, 1);
          assert.match(createdMember.stdout, new RegExp(MEMBER_EMAIL));
          assert.match(createdOutsider.stdout, new RegExp(OUTSIDER_EMAIL));
          assert.deepEqual(
            { ...site.sql("SELECT email, emailVerified FROM user WHERE id=?", member.id)[0] },
            { email: MEMBER_EMAIL, emailVerified: 1 },
          );
          assert.equal(
            site.sql(
              "SELECT count(*) AS n FROM account WHERE userId=? AND providerId='credential'",
              member.id,
            )[0].n,
            1,
          );
          // The owner is still the one administrator, and the new people are
          // ordinary users with no admin_users row.
          assert.equal(site.sql("SELECT count(*) AS n FROM admin_users")[0].n, 1);
          assert.equal(
            site.sql(
              "SELECT count(*) AS n FROM admin_users WHERE user_id IN (?,?)",
              member.id,
              outsider.id,
            )[0].n,
            0,
          );
          // A duplicate address fails cleanly, for a new user and the owner.
          assertRefused(
            await run(["create-user", MEMBER_EMAIL], memberPassword + "\n"),
            /already has that email address/,
          );
          assertRefused(
            await run(["create-user", site.email], memberPassword + "\n"),
            /already has that email address/,
          );
          // The password rule is create-owner's, on stdin.
          assertRefused(
            await run(["create-user", "new@example.invalid"], "short\n"),
            /Password must be one line/,
          );
          assert.equal(site.sql("SELECT count(*) AS n FROM admin_users")[0].n, 1);
          assert.equal(
            site.sql("SELECT count(*) AS n FROM user WHERE email='new@example.invalid'")[0].n,
            0,
          );
        },
      );

      await t.test(
        "add-app-member, remove-app-member and list-app-members use the members service",
        async () => {
          const initial = JSON.parse((await run(["list-app-members", INSTANCE_ID])).stdout);
          assert.deepEqual(initial, {
            instance_id: INSTANCE_ID,
            owner: { email: site.email, role: "owner" },
            members: [],
          });
          const added = await run([
            "add-app-member",
            INSTANCE_ID,
            "--user",
            MEMBER_EMAIL,
          ]);
          assert.equal(added.status, 0, added.stderr);
          assert.deepEqual(JSON.parse(added.stdout), {
            instance_id: INSTANCE_ID,
            email: MEMBER_EMAIL,
            role: "editor",
          });
          // The row is the members service's own row, with its columns.
          assert.deepEqual(
            {
              ...site.sql(
                "SELECT instance_id, user_id, role FROM compute_instance_members WHERE instance_id=? AND user_id=?",
                INSTANCE_ID,
                member.id,
              )[0],
            },
            { instance_id: INSTANCE_ID, user_id: member.id, role: "editor" },
          );
          assert.deepEqual(
            JSON.parse((await run(["list-app-members", INSTANCE_ID])).stdout),
            {
              instance_id: INSTANCE_ID,
              owner: { email: site.email, role: "owner" },
              members: [{ email: MEMBER_EMAIL, role: "editor" }],
            },
          );
          const refusals = [
            [["add-app-member", INSTANCE_ID, "--user", MEMBER_EMAIL], /already a member/],
            [["add-app-member", INSTANCE_ID, "--user", site.email], /owner already uses that Instance/],
            [["add-app-member", "inst-nowhere", "--user", MEMBER_EMAIL], /No Instance inst-nowhere/],
            [["add-app-member", INSTANCE_ID, "--user", "nobody@example.invalid"], /No user has that email address/],
            [["add-app-member", INSTANCE_ID], /--user is required/],
            [["add-app-member", INSTANCE_ID, "--role", "editor"], /Unknown option --role/],
            [["remove-app-member", INSTANCE_ID, "--user", OUTSIDER_EMAIL], /not a member/],
            [["remove-app-member", INSTANCE_ID, "--user", "nobody@example.invalid"], /No user has that email address/],
            [["remove-app-member", INSTANCE_ID, "--user", site.email], /owner cannot be removed/],
            [["remove-app-member", "inst-nowhere", "--user", MEMBER_EMAIL], /No Instance inst-nowhere/],
            [["list-app-members", "inst-nowhere"], /No Instance inst-nowhere/],
            [["list-app-members", INSTANCE_ID, "extra"], /Unknown option extra/],
          ];
          for (const [args, pattern] of refusals)
            assertRefused(await run(args), pattern);
          const removed = await run([
            "remove-app-member",
            INSTANCE_ID,
            "--user",
            MEMBER_EMAIL,
          ]);
          assert.equal(removed.status, 0, removed.stderr);
          assert.deepEqual(JSON.parse(removed.stdout), {
            instance_id: INSTANCE_ID,
            email: MEMBER_EMAIL,
          });
          assert.equal(
            site.sql(
              "SELECT count(*) AS n FROM compute_instance_members WHERE instance_id=?",
              INSTANCE_ID,
            )[0].n,
            0,
          );
          assert.deepEqual(
            JSON.parse((await run(["list-app-members", INSTANCE_ID])).stdout).members,
            [],
          );
        },
      );

      await t.test(
        "a person the host adds opens the App as themselves, and losing the grant ends it",
        async () => {
          // Not a member yet: the ticket route answers as it does for an App
          // the person cannot open.
          assert.equal((await controlCall(outsiderSession)).status, 404);
          const added = await run([
            "add-app-member",
            INSTANCE_ID,
            "--user",
            MEMBER_EMAIL,
          ]);
          assert.equal(added.status, 0, added.stderr);
          assert.equal((await controlCall(outsiderSession)).status, 404);

          // The member gets a ticket, opens the App with it, and reaches the
          // Runner as the member — through the member's own linked account.
          const ticketResponse = await controlCall(memberSession);
          const ticketBody = await ticketResponse.text();
          assert.equal(ticketResponse.status, 200, ticketBody);
          const ticket = /name=ticket value="([A-Za-z0-9_-]{43})"/.exec(ticketBody)?.[1];
          assert.ok(ticket, "the Open page carried a ticket");
          const opened = await exchange(ticket);
          assert.equal(opened.status, 303);
          const viewLine = cookieLine(opened, APP_VIEW_COOKIE);
          assert.ok(viewLine, "the exchange issued the app-view cookie");
          const view = lineValue(viewLine);
          // A ticket works once.
          assert.equal((await exchange(ticket)).status, 403);

          const jar = cookieJar();
          const reached = await appRequest({ view, jar });
          assert.equal(reached.response.status, 200);
          assert.ok(reached.outbound, "the gateway never reached the upstream");
          assert.equal(reached.outbound.headers.get("x-ato-account"), MEMBER_ACCOUNT);
          assert.equal(reached.outbound.headers.get("x-ato-email"), MEMBER_EMAIL);
          assert.notEqual(reached.outbound.headers.get("x-ato-account"), OWNER_ACCOUNT);
          // Identity delivery is on, so this first request binds the viewer's
          // app cookies to the member and the member's account.
          const bindingLine = cookieLine(reached.response, bundle.APP_BINDING_COOKIE);
          assert.ok(bindingLine);
          assert.equal(
            lineValue(bindingLine),
            await bundle.computeAppBinding(controlSecret, {
              instanceId: INSTANCE_ID,
              userId: member.id,
              account: MEMBER_ACCOUNT,
            }),
          );
          jar.store(reached.response);

          // Membership is re-checked per request: removing it stops the very
          // next request, even with a still-issued app-view cookie.
          assert.equal(
            (await run(["remove-app-member", INSTANCE_ID, "--user", MEMBER_EMAIL])).status,
            0,
          );
          assert.equal((await appRequest({ view, jar })).response.status, 403);
          // Adding it back makes the same cookie work again on the next one.
          assert.equal(
            (await run(["add-app-member", INSTANCE_ID, "--user", MEMBER_EMAIL])).status,
            0,
          );
          assert.equal((await appRequest({ view, jar })).response.status, 200);

          // The owner keeps opening the App exactly as before.
          assert.equal((await controlCall(ownerSession)).status, 200);
        },
      );

      await t.test(
        "an identity-enabled app's cookies stay tied to one viewer and one account",
        async () => {
          assert.ok(controlSecret.length >= 32);
          const plainUpstream = () =>
            new Response("upstream", {
              status: 200,
              headers: { "content-type": "text/plain" },
            });
          const expectedMemberBinding = await bundle.computeAppBinding(
            controlSecret,
            {
              instanceId: INSTANCE_ID,
              userId: member.id,
              account: MEMBER_ACCOUNT,
            },
          );

          // (1) No binding yet: every app cookie is removed from the request,
          // expired by name in the response, and the binding is issued.
          const jar = cookieJar();
          upstream = plainUpstream;
          const first = await appRequest({
            view: memberView,
            jar,
            extraCookies: "sid=old; theme=dark; bad name=1",
          });
          assert.equal(first.response.status, 200);
          assert.equal(
            first.outbound.headers.get("cookie"),
            null,
            "no app cookie may reach the app under an unknown binding",
          );
          const expired = setCookies(first.response).filter((line) =>
            /;\s*max-age=0\b/i.test(line),
          );
          assert.deepEqual(expired.map(lineName).sort(), ["sid", "theme"]);
          for (const line of expired)
            assert.match(
              line,
              /^(?:sid|theme)=; Max-Age=0; Path=\/; Secure; HttpOnly; SameSite=Lax$/,
            );
          const firstBinding = cookieLine(first.response, bundle.APP_BINDING_COOKIE);
          assert.ok(firstBinding, "the gateway issued its binding cookie");
          assert.match(
            firstBinding,
            /; Path=\/; Max-Age=\d+; HttpOnly; Secure; SameSite=Lax$/,
          );
          assert.doesNotMatch(firstBinding, /;\s*domain=/i);
          // The cookie lives exactly as long as the grant that admitted the
          // request (one hour, seeded above).
          const maxAge = /; Max-Age=(\d+)/.exec(firstBinding)?.[1];
          assert.ok(
            Number(maxAge) > 3000 && Number(maxAge) <= 3600,
            "binding Max-Age is the remaining grant lifetime: " + maxAge,
          );
          assert.equal(lineValue(firstBinding), expectedMemberBinding);
          jar.store(first.response);

          // (1b) No binding (it ran out with its grant) and the app answers the
          // cookie-less request by issuing a cookie of a dropped name — Grist's
          // sign-in redirect sets its session holding the OIDC state. That new
          // cookie must survive: no expiry for it may follow the app's own.
          {
            const lapsed = cookieJar();
            upstream = () =>
              new Response(null, {
                status: 302,
                headers: {
                  location: "/oauth2/authorize",
                  "set-cookie": "sid=fresh; Path=/; HttpOnly; SameSite=Lax",
                },
              });
            const signIn = await appRequest({
              view: memberView,
              jar: lapsed,
              extraCookies: "sid=old; theme=dark",
            });
            assert.equal(signIn.outbound.headers.get("cookie"), null);
            assert.deepEqual(
              setCookies(signIn.response)
                .filter((line) => /;\s*max-age=0\b/i.test(line))
                .map(lineName),
              ["theme"],
              "only the dropped cookie the app did not set again is expired",
            );
            lapsed.set("sid", "old").set("theme", "dark");
            lapsed.store(signIn.response);
            assert.equal(lapsed.get("sid"), "fresh");
            assert.equal(lapsed.get("theme"), undefined);
          }

          // (2) The binding matches: nothing is dropped and the app's own
          // Set-Cookie in this response survives as the new binding's cookie.
          upstream = () =>
            new Response("upstream", {
              status: 200,
              headers: {
                "content-type": "text/plain",
                "set-cookie": "sid=new; Path=/; HttpOnly; SameSite=Lax",
              },
            });
          const second = await appRequest({ view: memberView, jar });
          assert.equal(second.response.status, 200);
          assert.equal(second.outbound.headers.get("cookie"), null);
          assert.equal(
            setCookies(second.response).filter((line) => /;\s*max-age=0\b/i.test(line)).length,
            0,
          );
          assert.equal(cookieLine(second.response, bundle.APP_BINDING_COOKIE), undefined);
          jar.store(second.response);
          assert.equal(jar.get("sid"), "new");

          // (3) Still matching: the app's cookies are forwarded unchanged, and
          // the gateway's binding cookie never goes to the app.
          upstream = plainUpstream;
          const third = await appRequest({ view: memberView, jar });
          assert.equal(third.response.status, 200);
          const forwarded = parseCookieHeader(third.outbound.headers.get("cookie"));
          assert.equal(forwarded.get("sid"), "new");
          assert.equal(forwarded.has(bundle.APP_BINDING_COOKIE), false);
          assert.equal(
            setCookies(third.response).filter((line) => /;\s*max-age=0\b/i.test(line)).length,
            0,
          );

          // (4) The same jar used by another viewer: the app cookies belong to
          // the previous viewer, so they are dropped and re-bound.
          const otherViewer = await appRequest({ view: ownerView, jar });
          assert.equal(otherViewer.response.status, 200);
          assert.equal(otherViewer.outbound.headers.get("cookie"), null);
          assert.deepEqual(
            setCookies(otherViewer.response)
              .filter((line) => /;\s*max-age=0\b/i.test(line))
              .map(lineName),
            ["sid"],
          );
          const otherBinding = cookieLine(
            otherViewer.response,
            bundle.APP_BINDING_COOKIE,
          );
          assert.ok(otherBinding);
          assert.notEqual(lineValue(otherBinding), expectedMemberBinding);
          assert.equal(
            lineValue(otherBinding),
            await bundle.computeAppBinding(controlSecret, {
              instanceId: INSTANCE_ID,
              userId: owner.id,
              account: OWNER_ACCOUNT,
            }),
          );
          jar.store(otherViewer.response);
          assert.equal(jar.get("sid"), undefined);

          // (5) Unlinking the viewer's account changes the expected binding
          // (the account is now empty), so the app's cookies are dropped again.
          assert.equal(
            (await run(["unlink-app-account", INSTANCE_ID, "--user", MEMBER_EMAIL])).status,
            0,
          );
          jar.set(bundle.APP_BINDING_COOKIE, expectedMemberBinding).set("sid", "new");
          const unlinked = await appRequest({ view: memberView, jar });
          assert.equal(unlinked.response.status, 200);
          assert.equal(unlinked.outbound.headers.get("cookie"), null);
          assert.equal(unlinked.outbound.headers.get("x-ato-account"), null);
          assert.deepEqual(
            setCookies(unlinked.response)
              .filter((line) => /;\s*max-age=0\b/i.test(line))
              .map(lineName),
            ["sid"],
          );
          assert.equal(
            lineValue(cookieLine(unlinked.response, bundle.APP_BINDING_COOKIE)),
            await bundle.computeAppBinding(controlSecret, {
              instanceId: INSTANCE_ID,
              userId: member.id,
              account: "",
            }),
          );
          jar.store(unlinked.response);

          // (6) With delivery off, there is no binding and the app's cookies
          // are forwarded exactly as the browser sent them.
          const setNone = await run(["set-app-identity", INSTANCE_ID, "--mode", "none"]);
          assert.equal(setNone.status, 0, setNone.stderr);
          const none = await appRequest({
            view: memberView,
            jar,
            extraCookies: "sid=keep",
          });
          assert.equal(none.response.status, 200);
          assert.equal(
            parseCookieHeader(none.outbound.headers.get("cookie")).get("sid"),
            "keep",
          );
          assert.equal(
            parseCookieHeader(none.outbound.headers.get("cookie")).has(
              bundle.APP_BINDING_COOKIE,
            ),
            false,
          );
          assert.equal(cookieLine(none.response, bundle.APP_BINDING_COOKIE), undefined);
          assert.equal(
            setCookies(none.response).filter((line) => /;\s*max-age=0\b/i.test(line)).length,
            0,
          );

          // (7) The app cannot mint the gateway's binding cookie: an app
          // Set-Cookie under that name is dropped, its other cookies stay.
          const setHeaders = await run(["set-app-identity", INSTANCE_ID, "--mode", "headers"]);
          assert.equal(setHeaders.status, 0, setHeaders.stderr);
          const appHeaders = new Headers({ "content-type": "text/plain" });
          appHeaders.append("set-cookie", "sid=app; Path=/");
          appHeaders.append(
            "set-cookie",
            bundle.APP_BINDING_COOKIE + "=evil; Path=/; Secure; HttpOnly",
          );
          upstream = () =>
            new Response("upstream", { status: 200, headers: appHeaders });
          const appCookie = await appRequest({ view: memberView, jar });
          assert.equal(appCookie.response.status, 200);
          const responseCookies = setCookies(appCookie.response);
          assert.ok(responseCookies.some((line) => line.startsWith("sid=app")));
          assert.ok(!responseCookies.some((line) => line.includes("evil")));
          jar.store(appCookie.response);
          assert.notEqual(jar.get(bundle.APP_BINDING_COOKIE), "evil");
        },
      );
    } finally {
      db.close();
      await rm(directory, { recursive: true, force: true });
    }
  },
);
