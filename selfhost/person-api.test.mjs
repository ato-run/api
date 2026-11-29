/**
 * The signed-in person's API and the account hand-over.
 *
 * /v1/selfhost/me is the document a person (or their Harness) reads to learn
 * who they are, what they were told to do, which teams they are in and which
 * Apps they may open; it is also where they set their own password and name
 * and end their own sessions. The administrator hands the account over with a
 * single-use setup code and never learns the password the person sets.
 *
 * These tests drive the real Coordinator over its listening sockets, as the
 * other self-host tests do.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { randomBytes } from "node:crypto";
import { request as httpRequest } from "node:http";
import { installation } from "./auth-harness.mjs";

const ADMIN = "/v1/selfhost/admin";
const ME = "/v1/selfhost/me";
const INSTANCE = "cinst-me";
const TEAM_INSTANCE = "cinst-team";

/**
 * Rows an Instance needs, with the Static Web App marker so the Open route
 * issues a ticket without a Runner ingress. Ownership and membership are the
 * only things the Library and the gateway read here.
 */
function seedInstance(site, instanceId, hostSlug, ownerUserId) {
  site.sql(
    "INSERT INTO computes(id,owner_user_id,origin_kind,display_name) VALUES(?,?,'local_upload',?)",
    "compute-" + instanceId,
    ownerUserId,
    "App " + instanceId,
  );
  site.sql(
    "INSERT INTO compute_schemas(id,compute_id,capsule_revision_id,static_materialization_id) VALUES(?,?,?,?)",
    "schema-" + instanceId,
    "compute-" + instanceId,
    "portable:test-bundle",
    "portable_static_test",
  );
  site.sql(
    "INSERT INTO compute_instances(id,owner_user_id,compute_id,current_schema_id,host_slug) VALUES(?,?,?,?,?)",
    instanceId,
    ownerUserId,
    "compute-" + instanceId,
    "schema-" + instanceId,
    hostSlug,
  );
}

function signIn(site, address, password, extra = {}) {
  return site.call("POST", "/api/auth/sign-in/email", {
    email: address,
    password,
    ...extra,
  });
}

/**
 * A plain HTTP client: no Origin, no Cookie and no Sec-Fetch-Site, exactly as
 * a Harness or curl would send. The session travels as a Bearer token.
 */
function plainCall(site, method, path, { headers = {}, body } = {}) {
  return new Promise((accept, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: site.port,
        path,
        method,
        headers: { host: site.host, ...headers },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk) => (text += chunk));
        response.on("end", () => {
          let json = null;
          try {
            json = JSON.parse(text);
          } catch {}
          accept({
            status: response.statusCode,
            headers: response.headers,
            text,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    req.end(
      body === undefined
        ? undefined
        : typeof body === "string"
          ? body
          : JSON.stringify(body),
    );
  });
}

/** The code and address the CLI prints for issue-setup-code. */
function printedSetup(printed) {
  assert.equal(printed.status, 0, printed.stderr);
  const match = printed.stdout.match(
    /\n {2}(https:\/\/\S+)\n[\s\S]+\n {2}([A-Za-z0-9_-]{43})\n/,
  );
  assert.ok(match, printed.stdout);
  return { url: new URL(match[1]), code: match[2] };
}

test("a person reads their account, instructions, teams and Apps, and names their sessions", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email: ownerEmail, password: ownerPassword } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  seedInstance(site, INSTANCE, INSTANCE, owner);
  seedInstance(site, TEAM_INSTANCE, TEAM_INSTANCE, owner);
  await site.start();
  const adminLogin = await signIn(site, ownerEmail, ownerPassword);
  assert.equal(adminLogin.status, 200, adminLogin.text);
  const adminCookie = site.sessionCookie(adminLogin);
  const asAdmin = (method, path, body, headers = {}) =>
    call(method, ADMIN + path, body, { cookie: adminCookie, ...headers });

  const personEmail = "alex@example.invalid";
  const instructions = "# Alex\n\n渉外担当。見込み客の発見、メール、CRM。\n値引きは約束しない。";
  const org = (await asAdmin("POST", "/organizations", {
    name: "Support",
    owner_user_id: owner,
  })).json.organization;
  const created = await site.cli([
    "create-user",
    personEmail,
    "--no-password",
    "--name",
    "Alex",
    "--title",
    "渉外担当",
    "--org",
    org.id + ":member",
  ]);
  assert.equal(created.status, 0, created.stderr);
  const person = sql("SELECT id FROM user WHERE email=?", personEmail)[0];

  /** Hand the account over and return the Bearer token and its session. */
  async function handOver(label) {
    const issued = await asAdmin("POST", "/users/" + person.id + "/setup-code");
    assert.equal(issued.status, 201, issued.text);
    assert.deepEqual(Object.keys(issued.json).sort(), [
      "code",
      "expires_at",
      "url",
    ]);
    const exchanged = await plainCall(site, "POST", "/v1/selfhost/auth/setup", {
      headers: { "content-type": "application/json" },
      body: { code: issued.json.code, ...(label ? { session_label: label } : {}) },
    });
    assert.equal(exchanged.status, 200, exchanged.text);
    return exchanged;
  }

  let token;

  await t.test("unauthenticated callers are refused", async () => {
    assert.deepEqual((await call("GET", ME)).json, { error: "auth_required" });
    assert.deepEqual(
      (await plainCall(site, "GET", ME, { headers: {} })).json,
      { error: "auth_required" },
    );
  });

  await t.test("the administrator sets instructions and only their size is recorded", async () => {
    const viaCli = await site.cli(
      ["set-user-instructions", personEmail],
      instructions,
    );
    assert.equal(viaCli.status, 0, viaCli.stderr);
    assert.deepEqual(JSON.parse(viaCli.stdout), {
      email: personEmail,
      has_instructions: true,
      length: instructions.length,
    });
    const listed = await asAdmin("GET", "/users");
    const entry = listed.json.users.find((user) => user.id === person.id);
    assert.equal(entry.has_instructions, true);
    assert.equal(JSON.stringify(listed.json).includes("# Alex"), false);
    assert.equal("instructions" in entry, false);
    const tooBig = await site.cli(
      ["set-user-instructions", personEmail],
      "x".repeat(32 * 1024 + 1),
    );
    assert.notEqual(tooBig.status, 0);
    assert.match(tooBig.stderr, /at most 32 KiB/);
    const wrong = await site.cli(["set-user-instructions", personEmail, "--clear", "x"]);
    assert.notEqual(wrong.status, 0);
    assert.match(wrong.stderr, /Usage: set-user-instructions/);
    // The same service through the administrator's REST API.
    const put = (body) => asAdmin("PUT", "/users/" + person.id + "/instructions", body);
    const replaced = await put({ instructions: instructions + "\n追加の指示。" });
    assert.equal(replaced.status, 200, replaced.text);
    assert.equal(replaced.json.user.id, person.id);
    assert.equal("instructions" in replaced.json.user, false);
    assert.equal(
      (await asAdmin("GET", "/users")).json.users.find((user) => user.id === person.id).has_instructions,
      true,
    );
    const restored = await put({ instructions });
    assert.equal(restored.status, 200, restored.text);
    assert.deepEqual(
      (await put({ instructions: null })).status,
      200,
    );
    assert.equal(
      (await asAdmin("GET", "/users")).json.users.find((user) => user.id === person.id).has_instructions,
      false,
    );
    assert.deepEqual((await put({ instructions })).status, 200);
    const unknown = await put({ instructions, extra: true });
    assert.deepEqual([unknown.status, unknown.json], [400, { error: "invalid_request" }]);
    const multibyte = await put({ instructions: "あ".repeat(11_000) });
    assert.deepEqual([multibyte.status, multibyte.json], [
      400,
      { error: "invalid_instructions" },
    ]);
    assert.deepEqual((await asAdmin("PUT", "/users/nobody/instructions", { instructions })).json, {
      error: "user_not_found",
    });
    const events = sql(
      "SELECT actor_user_id,actor_session_id,detail_json FROM selfhost_admin_events WHERE action='user.set_instructions' ORDER BY created_at,rowid",
    ).map((row) => ({ ...row }));
    assert.ok(events.length >= 4);
    // The CLI has no session; the administrator's REST calls have one.
    assert.deepEqual(
      [events[0].actor_user_id, events[0].actor_session_id],
      [null, null],
    );
    for (const event of events.slice(1)) {
      assert.equal(event.actor_user_id, owner);
      assert.ok(event.actor_session_id, "a REST instruction change records the session");
    }
    for (const event of events) {
      assert.match(event.detail_json, /^{"length":\d+}$/);
      assert.equal(event.detail_json.includes("# Alex"), false);
      assert.equal(event.detail_json.includes("追加の指示"), false);
    }
  });

  await t.test("a setup code is issued once and exchanged for a session and a token", async () => {
    assert.deepEqual((await call("GET", "/v1/selfhost/info")).json.sign_in, {
      methods: ["password"],
      password: "/api/auth/sign-in/email",
      setup: "/v1/selfhost/auth/setup",
    });
    const printed = printedSetup(
      await site.cli(["issue-setup-code", personEmail], undefined, {}, true),
    );
    site.secrets.add(printed.code);
    assert.equal(printed.url.origin, site.origin);
    assert.equal(printed.url.pathname, "/setup");
    assert.equal(printed.url.hash, "#code=" + printed.code);
    const rows = sql("SELECT code_hash FROM selfhost_setup_codes");
    assert.equal(rows.length, 1);
    assert.notEqual(rows[0].code_hash, printed.code);
    assert.equal(rows[0].code_hash.length, 64);
    const exchanged = await plainCall(site, "POST", "/v1/selfhost/auth/setup", {
      headers: { "content-type": "application/json" },
      body: { code: printed.code, session_label: "Alex laptop" },
    });
    assert.equal(exchanged.status, 200, exchanged.text);
    const cookie = exchanged.headers["set-cookie"].find((line) =>
      line.startsWith(site.cookiePrefix + ".session_token="),
    );
    assert.ok(cookie, "the exchange sets the session cookie");
    assert.match(cookie, /HttpOnly/);
    token = exchanged.json.token;
    site.secrets.add(decodeURIComponent(token));
    assert.ok(token.length > 20);
    assert.deepEqual(Object.keys(exchanged.json).sort(), [
      "account",
      "expires_at",
      "token",
    ]);
    assert.equal(exchanged.json.account.id, person.id);
    assert.equal(exchanged.json.account.email, personEmail);
    assert.match(exchanged.json.expires_at, /^\d{4}-/);
    // The code is consumed: the second exchange answers like an unknown one.
    const again = await plainCall(site, "POST", "/v1/selfhost/auth/setup", {
      headers: { "content-type": "application/json" },
      body: { code: printed.code },
    });
    assert.deepEqual([again.status, again.json], [
      400,
      { error: "invalid_setup_code" },
    ]);
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_setup_codes")[0].n, 0);
    // The issue and use events name the actors and never the code.
    const events = sql(
      "SELECT actor_user_id,actor_session_id,action,detail_json FROM selfhost_admin_events WHERE action LIKE 'user.%setup%' ORDER BY created_at,rowid",
    ).map((row) => ({ ...row }));
    assert.equal(events.length, 2);
    assert.equal(events[0].action, "user.issue_setup_code");
    // This code was issued by the CLI, which has neither actor nor session.
    assert.deepEqual(
      [events[0].actor_user_id, events[0].actor_session_id],
      [null, null],
    );
    assert.equal(events[1].action, "user.setup_code_use");
    assert.equal(events[1].actor_user_id, person.id);
    assert.ok(events[1].actor_session_id);
    for (const event of events) {
      assert.equal(event.detail_json.includes(printed.code), false);
      assert.equal(event.detail_json.includes(token), false);
    }
  });

  await t.test("/me describes the person, their teams, Apps, session and links", async () => {
    const me = await plainCall(site, "GET", ME, {
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(me.status, 200, me.text);
    assert.deepEqual(Object.keys(me.json).sort(), [
      "account",
      "apps",
      "links",
      "session",
      "teams",
    ]);
    assert.deepEqual(Object.keys(me.json.account).sort(), [
      "email",
      "id",
      "instructions",
      "is_admin",
      "name",
      "title",
    ]);
    assert.equal(me.json.account.id, person.id);
    assert.equal(me.json.account.email, personEmail);
    assert.equal(me.json.account.name, "Alex");
    assert.equal(me.json.account.title, "渉外担当");
    assert.equal(me.json.account.is_admin, false);
    assert.equal(me.json.account.instructions, instructions);
    assert.deepEqual(me.json.teams, [
      { id: org.id, name: "Support", role: "member" },
    ]);
    assert.deepEqual(me.json.apps, [], "an App the person cannot open is not listed");
    assert.equal(me.json.session.label, "Alex laptop");
    assert.ok(me.json.session.id);
    assert.match(me.json.session.created_at, /^\d{4}-/);
    assert.match(me.json.session.expires_at, /^\d{4}-/);
    assert.deepEqual(me.json.links, {
      open_app: "/v1/selfhost/surfaces/{instance_id}/open",
      sessions: "/v1/selfhost/me/sessions",
      info: "/v1/selfhost/info",
    });
  });

  await t.test("the administrator hands over without ever seeing the password", async () => {
    const password = randomBytes(24).toString("hex");
    site.secrets.add(password);
    const set = await plainCall(site, "POST", ME + "/password", {
      headers: {
        authorization: "Bearer " + token,
        "content-type": "application/json",
      },
      body: { new_password: password },
    });
    assert.equal(set.status, 200, set.text);
    assert.deepEqual(set.json, { status: true });
    // The administrator's list never carries it, and the person can sign in.
    assert.equal(JSON.stringify((await asAdmin("GET", "/users")).json).includes(password), false);
    const login = await signIn(site, personEmail, password);
    assert.equal(login.status, 200, login.text);
    // That sign-in was the check; end it so the session list below is exactly
    // the two the person opened deliberately.
    assert.equal(
      (
        await call("POST", "/api/auth/sign-out", {}, {
          cookie: site.sessionCookie(login),
        })
      ).status,
      200,
    );
    const changed = await plainCall(site, "POST", ME + "/password", {
      headers: {
        authorization: "Bearer " + token,
        "content-type": "application/json",
      },
      body: {
        current_password: password,
        new_password: (password + "x").slice(0, 40),
      },
    });
    assert.equal(changed.status, 200, changed.text);
  });

  await t.test("Apps are exactly what the gateway admits", async () => {
    // A member sees the App in /me and can open it.
    assert.equal(
      (await asAdmin("POST", "/apps/" + INSTANCE + "/members", {
        user_id: person.id,
      })).status,
      201,
    );
    let me = await plainCall(site, "GET", ME, {
      headers: { authorization: "Bearer " + token },
    });
    assert.deepEqual(
      me.json.apps.map((app) => [app.instance_id, app.role, app.team]),
      [[INSTANCE, "editor", null]],
    );
    const app = me.json.apps[0];
    assert.deepEqual(Object.keys(app).sort(), [
      "app_account",
      "app_passwords",
      "app_url",
      "instance_id",
      "name",
      "protocol_endpoints",
      "role",
      "team",
    ]);
    // With no provisioning path configured there is nothing to provision and
    // no account resolved, so the App's protocol credentials are unavailable.
    assert.equal(app.app_account, null);
    assert.equal(app.app_passwords, false);
    assert.deepEqual(app.protocol_endpoints, []);
    assert.equal(app.name, "App " + INSTANCE);
    assert.equal(app.app_url, "https://" + INSTANCE + ".apps." + site.host + "/");
    const open = await call(
      "POST",
      "/v1/selfhost/surfaces/" + INSTANCE + "/open",
      undefined,
      { authorization: "Bearer " + token, origin: site.origin },
    );
    assert.equal(open.status, 200, open.text);
    // A team's App appears with its team while the share is live …
    const shared = await asAdmin("PUT", "/apps/" + TEAM_INSTANCE + "/organization", {
      organization_id: org.id,
    });
    assert.equal(shared.status, 200, shared.text);
    me = await plainCall(site, "GET", ME, {
      headers: { authorization: "Bearer " + token },
    });
    assert.deepEqual(
      me.json.apps
        .map((app) => [app.instance_id, app.role, app.team])
        .sort((a, b) => String(a[0]).localeCompare(String(b[0]))),
      [
        [INSTANCE, "editor", null],
        [TEAM_INSTANCE, "editor", { id: org.id, name: "Support" }],
      ],
    );
    const teamOpen = await call(
      "POST",
      "/v1/selfhost/surfaces/" + TEAM_INSTANCE + "/open",
      undefined,
      { authorization: "Bearer " + token, origin: site.origin },
    );
    assert.equal(teamOpen.status, 200, teamOpen.text);
    // … and disappears with it.
    await asAdmin("DELETE", "/apps/" + TEAM_INSTANCE + "/organization");
    await asAdmin("DELETE", "/apps/" + INSTANCE + "/members/" + person.id);
    me = await plainCall(site, "GET", ME, {
      headers: { authorization: "Bearer " + token },
    });
    assert.deepEqual(me.json.apps, []);
    const refusedOpen = await call(
      "POST",
      "/v1/selfhost/surfaces/" + INSTANCE + "/open",
      undefined,
      { authorization: "Bearer " + token, origin: site.origin },
    );
    assert.equal(refusedOpen.status, 404, refusedOpen.text);
  });

  await t.test("a person names, lists and ends only their own sessions", async () => {
    const second = await handOver("Hermes (host-b)");
    assert.equal(second.status, 200, second.text);
    const secondToken = second.json.token;
    site.secrets.add(decodeURIComponent(secondToken));
    const list = await plainCall(site, "GET", ME + "/sessions", {
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(list.status, 200, list.text);
    assert.equal(list.json.sessions.length, 2);
    for (const session of list.json.sessions)
      assert.deepEqual(Object.keys(session).sort(), [
        "created_at",
        "current",
        "expires_at",
        "id",
        "label",
      ]);
    const labels = list.json.sessions.map((session) => session.label).sort();
    assert.deepEqual(labels, ["Alex laptop", "Hermes (host-b)"]);
    assert.equal(
      list.json.sessions.filter((session) => session.current).length,
      1,
    );
    const other = list.json.sessions.find((session) => !session.current);
    const renamed = await plainCall(
      site,
      "PATCH",
      ME + "/sessions/current",
      {
        headers: {
          authorization: "Bearer " + secondToken,
          "content-type": "application/json",
        },
        body: { label: "DSH" },
      },
    );
    assert.equal(renamed.status, 200, renamed.text);
    assert.equal(renamed.json.session.label, "DSH");
    const afterRename = await plainCall(site, "GET", ME + "/sessions", {
      headers: { authorization: "Bearer " + token },
    });
    assert.deepEqual(
      afterRename.json.sessions.map((session) => session.label).sort(),
      ["Alex laptop", "DSH"],
    );
    // The current session cannot become unnamed by another person's session.
    const tooLong = await plainCall(site, "PATCH", ME + "/sessions/current", {
      headers: {
        authorization: "Bearer " + token,
        "content-type": "application/json",
      },
      body: { label: "x".repeat(81) },
    });
    assert.deepEqual([tooLong.status, tooLong.json], [
      400,
      { error: "invalid_label" },
    ]);
    // One person cannot end another person's session.
    const otherPassword = randomBytes(24).toString("hex");
    site.secrets.add(otherPassword);
    assert.equal(
      (
        await site.cli(
          ["create-user", "other@example.invalid"],
          otherPassword + "\n",
        )
      ).status,
      0,
    );
    const otherLogin = await signIn(site, "other@example.invalid", otherPassword);
    const otherCookie = site.sessionCookie(otherLogin);
    const otherMe = await call("GET", ME, undefined, { cookie: otherCookie });
    assert.equal(otherMe.status, 200, otherMe.text);
    const trespass = await plainCall(
      site,
      "DELETE",
      ME + "/sessions/" + otherMe.json.session.id,
      { headers: { authorization: "Bearer " + token } },
    );
    assert.deepEqual([trespass.status, trespass.json], [
      404,
      { error: "not_found" },
    ]);
    assert.equal(
      (await call("GET", ME, undefined, { cookie: otherCookie })).status,
      200,
      "the other person's session is untouched",
    );
    // Their own other session is removed, with its name, and stops working.
    const removed = await plainCall(site, "DELETE", ME + "/sessions/" + other.id, {
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(removed.status, 204, removed.text);
    const remaining = await plainCall(site, "GET", ME + "/sessions", {
      headers: { authorization: "Bearer " + token },
    });
    assert.equal(remaining.json.sessions.length, 1);
    assert.equal(remaining.json.sessions[0].label, "Alex laptop");
    assert.equal(
      (
        await plainCall(site, "GET", ME, {
          headers: { authorization: "Bearer " + secondToken },
        })
      ).status,
      401,
    );
  });

  await t.test("a sign-in may name its session, and a suspended person is refused /me", async () => {
    // A fresh process clears Better Auth's in-memory sign-in limiter, which
    // counts every attempt from this installation.
    await site.stop();
    await site.start();
    const personPassword = randomBytes(24).toString("hex");
    site.secrets.add(personPassword);
    assert.equal(
      (
        await site.cli(
          ["create-user", "named@example.invalid"],
          personPassword + "\n",
        )
      ).status,
      0,
    );
    const login = await signIn(site, "named@example.invalid", personPassword, {
      session_label: "Hermes (host-b)",
    });
    assert.equal(login.status, 200, login.text);
    const cookie = site.sessionCookie(login);
    const sessions = await call("GET", ME + "/sessions", undefined, { cookie });
    assert.equal(sessions.status, 200, sessions.text);
    assert.deepEqual(
      sessions.json.sessions.map((session) => session.label),
      ["Hermes (host-b)"],
    );
    const invalid = await signIn(site, "named@example.invalid", personPassword, {
      session_label: "x".repeat(81),
    });
    assert.deepEqual([invalid.status, invalid.json], [
      400,
      { error: "invalid_label" },
    ]);
    // Suspend the person while their session cookie is still live: /me reads
    // the suspension on every request.
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES((SELECT id FROM user WHERE email=?),?)",
      "named@example.invalid",
      new Date().toISOString(),
    );
    const refused = await call("GET", ME, undefined, { cookie });
    assert.deepEqual([refused.status, refused.json], [
      403,
      { error: "account_suspended" },
    ]);
  });

  site.assertNoSecretsLogged();
});

test("setup codes are single-use, replaceable, expiring and refused for suspended people", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email: ownerEmail, password: ownerPassword } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  await site.start();
  const adminLogin = await signIn(site, ownerEmail, ownerPassword);
  const adminCookie = site.sessionCookie(adminLogin);
  const asAdmin = (method, path, body, headers = {}) =>
    call(method, ADMIN + path, body, { cookie: adminCookie, ...headers });
  const personEmail = "handover@example.invalid";
  assert.equal((await site.cli(["create-user", personEmail, "--no-password"])).status, 0);
  const person = sql("SELECT id FROM user WHERE email=?", personEmail)[0];

  const exchange = (code, headers = {}) =>
    plainCall(site, "POST", "/v1/selfhost/auth/setup", {
      headers: { "content-type": "application/json", ...headers },
      body: { code },
    });
  const refusedAlike = (response) =>
    assert.deepEqual([response.status, response.json], [
      400,
      { error: "invalid_setup_code" },
    ]);

  await t.test("the CLI prints one code and the address a person opens", async () => {
    const printed = printedSetup(
      await site.cli(
        ["issue-setup-code", personEmail, "--ttl-hours", "1"],
        undefined,
        {},
        true,
      ),
    );
    site.secrets.add(printed.code);
    assert.equal(printed.url.hash, "#code=" + printed.code);
    const [row] = sql("SELECT expires_at FROM selfhost_setup_codes");
    const remaining = row.expires_at - Date.now();
    assert.ok(remaining > 3_300_000 && remaining <= 3_600_000);
    assert.match(
      (await site.cli(["issue-setup-code", personEmail, "--ttl-hours", "0"])).stderr,
      /1-168 hours/,
    );
    assert.match(
      (await site.cli(["issue-setup-code", personEmail, "--ttl-hours", "169"])).stderr,
      /1-168 hours/,
    );
    assert.match(
      (await site.cli(["issue-setup-code", personEmail, "extra"])).stderr,
      /Usage: issue-setup-code/,
    );
    assert.match(
      (await site.cli(["issue-setup-code", "nobody@example.invalid"])).stderr,
      /No user has that email address/,
    );
  });

  await t.test("issuing again invalidates the earlier code", async () => {
    const first = printedSetup(
      await site.cli(["issue-setup-code", personEmail], undefined, {}, true),
    );
    const second = printedSetup(
      await site.cli(["issue-setup-code", personEmail], undefined, {}, true),
    );
    site.secrets.add(first.code);
    site.secrets.add(second.code);
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_setup_codes")[0].n, 1);
    refusedAlike(await exchange(first.code));
    assert.equal((await exchange(second.code)).status, 200);
  });

  await t.test("an expired, unknown or malformed code is refused alike", async () => {
    const expired = printedSetup(
      await site.cli(["issue-setup-code", personEmail], undefined, {}, true),
    );
    site.secrets.add(expired.code);
    sql("UPDATE selfhost_setup_codes SET expires_at=?", Date.now() - 1);
    refusedAlike(await exchange(expired.code));
    refusedAlike(await exchange(randomBytes(32).toString("base64url")));
    refusedAlike(await exchange("short"));
    refusedAlike(await plainCall(site, "POST", "/v1/selfhost/auth/setup", {
      headers: { "content-type": "application/json" },
      body: { code: 12345 },
    }));
    const crossSite = await exchange(expired.code, {
      origin: "https://evil.example.invalid",
    });
    assert.deepEqual([crossSite.status, crossSite.json], [
      403,
      { error: "origin_rejected" },
    ]);
    assert.equal(
      (await plainCall(site, "GET", "/v1/selfhost/info")).status,
      200,
      "the public description needs no session",
    );
  });

  await t.test("the REST issue answers 201 and refuses a suspended person", async () => {
    const issued = await asAdmin("POST", "/users/" + person.id + "/setup-code", {
      ttl_hours: 2,
    });
    assert.equal(issued.status, 201, issued.text);
    assert.deepEqual(Object.keys(issued.json).sort(), [
      "code",
      "expires_at",
      "url",
    ]);
    site.secrets.add(issued.json.code);
    assert.match(issued.json.url, new RegExp("^" + site.origin + "/setup#code="));
    const invalid = await asAdmin("POST", "/users/" + person.id + "/setup-code", {
      ttl_hours: 0,
    });
    assert.deepEqual([invalid.status, invalid.json], [
      400,
      { error: "invalid_request" },
    ]);
    assert.deepEqual(
      (await asAdmin("POST", "/users/nobody/setup-code")).json,
      { error: "user_not_found" },
    );
    const suspended = await asAdmin("POST", "/users/" + person.id + "/suspend");
    assert.equal(suspended.status, 200, suspended.text);
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_setup_codes")[0].n, 0, "suspension ends the outstanding code");
    const refused = await asAdmin("POST", "/users/" + person.id + "/setup-code");
    assert.deepEqual([refused.status, refused.json], [
      409,
      { error: "account_suspended" },
    ]);
    assert.match(
      (await site.cli(["issue-setup-code", personEmail])).stderr,
      /suspended account cannot be handed over/,
    );
    await asAdmin("POST", "/users/" + person.id + "/resume");
  });

  await t.test("a code issued before a suspension gets no session", async () => {
    const issued = await asAdmin("POST", "/users/" + person.id + "/setup-code");
    assert.equal(issued.status, 201);
    site.secrets.add(issued.json.code);
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      person.id,
      new Date().toISOString(),
    );
    refusedAlike(await exchange(issued.json.code));
    assert.equal(sql("SELECT count(*) AS n FROM session WHERE userId=?", person.id)[0].n, 0);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", person.id);
  });

  // The unused codes were shown to the operator and appear nowhere else.
  site.assertNoSecretsLogged();
});

test("a person sets a first password and changes it with the current one", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call, sql, email: ownerEmail, password: ownerPassword } = site;
  const owner = sql("SELECT user_id FROM selfhost_host_owner")[0].user_id;
  await site.start();
  const adminLogin = await signIn(site, ownerEmail, ownerPassword);
  const adminCookie = site.sessionCookie(adminLogin);
  const asAdmin = (method, path, body) =>
    call(method, ADMIN + path, body, { cookie: adminCookie });
  const personEmail = "password@example.invalid";
  assert.equal((await site.cli(["create-user", personEmail, "--no-password"])).status, 0);
  const person = sql("SELECT id FROM user WHERE email=?", personEmail)[0];
  const issued = await asAdmin("POST", "/users/" + person.id + "/setup-code");
  const exchanged = await plainCall(site, "POST", "/v1/selfhost/auth/setup", {
    headers: { "content-type": "application/json" },
    body: { code: issued.json.code },
  });
  assert.equal(exchanged.status, 200, exchanged.text);
  const token = exchanged.json.token;
  site.secrets.add(decodeURIComponent(token));
  let currentPassword;
  const setPassword = (body) =>
    plainCall(site, "POST", ME + "/password", {
      headers: {
        authorization: "Bearer " + token,
        "content-type": "application/json",
      },
      body,
    });

  await t.test("no credential yet: no current password is required", async () => {
    const short = await setPassword({ new_password: "x".repeat(11) });
    assert.deepEqual([short.status, short.json], [
      400,
      { error: "invalid_password" },
    ]);
    const long = await setPassword({ new_password: "x".repeat(129) });
    assert.deepEqual([long.status, long.json], [
      400,
      { error: "invalid_password" },
    ]);
    const first = randomBytes(24).toString("hex");
    site.secrets.add(first);
    currentPassword = first;
    const set = await setPassword({ new_password: first });
    assert.equal(set.status, 200, set.text);
    assert.equal(
      sql("SELECT count(*) AS n FROM account WHERE userId=? AND providerId='credential'", person.id)[0].n,
      1,
    );
    assert.equal((await signIn(site, personEmail, first)).status, 200);
  });

  await t.test("a credential exists: the current password is required and checked", async () => {
    const current = currentPassword;
    const login = await signIn(site, personEmail, current);
    assert.equal(login.status, 200);
    const change = (body) =>
      plainCall(site, "POST", ME + "/password", {
        headers: {
          authorization: "Bearer " + token,
          "content-type": "application/json",
        },
        body,
      });
    const missing = await change({ new_password: randomBytes(24).toString("hex") });
    assert.deepEqual([missing.status, missing.json], [
      400,
      { error: "current_password_required" },
    ]);
    const wrong = await change({
      current_password: "definitely-not-the-password",
      new_password: randomBytes(24).toString("hex"),
    });
    assert.deepEqual([wrong.status, wrong.json], [
      400,
      { error: "invalid_current_password" },
    ]);
    const next = randomBytes(24).toString("hex");
    site.secrets.add(next);
    const changed = await change({
      current_password: current,
      new_password: next,
    });
    assert.equal(changed.status, 200, changed.text);
    // A fresh process clears Better Auth's in-memory sign-in limiter, which
    // counts every attempt: this subtest needs three more than the window.
    await site.stop();
    await site.start();
    const old = await signIn(site, personEmail, current);
    assert.notEqual(old.status, 200);
    assert.equal((await signIn(site, personEmail, next)).status, 200);
    // Changing the password leaves this person's other sessions working.
    const otherLogin = await signIn(site, personEmail, next);
    const otherCookie = site.sessionCookie(otherLogin);
    assert.equal((await call("GET", ME, undefined, { cookie: otherCookie })).status, 200);
    // The administrator can no longer read a password out of anything.
    assert.equal(
      JSON.stringify((await asAdmin("GET", "/users")).json).includes(next),
      false,
    );
  });

  await t.test("a suspended person cannot set a password", async () => {
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      person.id,
      new Date().toISOString(),
    );
    const refused = await setPassword({ new_password: randomBytes(24).toString("hex") });
    assert.deepEqual([refused.status, refused.json], [
      403,
      { error: "account_suspended" },
    ]);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", person.id);
  });

  site.assertNoSecretsLogged();
});

test("the installation describes its sign-in without a session and without secrets", { timeout: 180000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password" });
  const { call } = site;
  await site.start();
  await t.test("the default name is Ato", async () => {
    const info = await call("GET", "/v1/selfhost/info");
    assert.equal(info.status, 200);
    assert.deepEqual(info.json, {
      name: "Ato",
      sign_in: {
        methods: ["password"],
        password: "/api/auth/sign-in/email",
        setup: "/v1/selfhost/auth/setup",
      },
      me: "/v1/selfhost/me",
      api: {
        setup: {
          method: "POST",
          path: "/v1/selfhost/auth/setup",
          body: {
            code: "string",
            session_label: "string, optional, at most 80 characters",
          },
          returns: "token (use as Authorization: Bearer), expires_at, account",
        },
        me: { path: "/v1/selfhost/me" },
        session_label: {
          method: "PATCH",
          path: "/v1/selfhost/me/sessions/current",
          body: { label: "string" },
        },
        password: {
          method: "POST",
          path: "/v1/selfhost/me/password",
          body: {
            new_password: "string",
            current_password: "string, when the account already has one",
          },
        },
        app_passwords: {
          path: "/v1/selfhost/me/apps/{instance_id}/app-passwords",
        },
        mcp: {
          path: "/v1/mcp",
          auth: "Authorization: Bearer <session token>",
        },
      },
      library: { add_sources: [{ kind: "import" }] },
    });
  });
  await t.test("the branding names it and no secret is exposed", async () => {
    assert.equal(
      (await site.cli(["set-branding", "--name", "Example Org"])).status,
      0,
    );
    const info = await call("GET", "/v1/selfhost/info");
    assert.equal(info.json.name, "Example Org");
    assert.deepEqual(Object.keys(info.json).sort(), [
      "api",
      "library",
      "me",
      "name",
      "sign_in",
    ]);
    for (const secret of site.secrets)
      assert.equal(info.text.includes(secret), false);
    // The word "token" now describes what setup returns; a credential value is
    // still what must never appear.
    assert.doesNotMatch(info.text, /eyJ[A-Za-z0-9_-]{10,}/);
  });
  site.assertNoSecretsLogged();
});
