import assert from "node:assert/strict";
import test from "node:test";
import { networkInterfaces } from "node:os";
import { installation } from "./auth-harness.mjs";
import { assertLocalOnly, authConfig } from "./auth-config.mjs";

const ENTER = "/v1/selfhost/auth/no-auth";
const local = (port) => "http://localhost:" + port;

test("no_auth is accepted only for a machine-local installation", () => {
  assert.deepEqual(authConfig({ ATO_AUTH_METHODS: "no_auth" }).auto, ["no_auth"]);
  for (const methods of ["no_auth,password", "passkey,no_auth", "no_auth,local_pairing"])
    assert.throws(() => authConfig({ ATO_AUTH_METHODS: methods }), /no_auth cannot be combined/);
  const none = { peers: [] };
  assertLocalOnly({ listenHost: "127.0.0.1", originHost: "localhost", proxy: none });
  assertLocalOnly({ listenHost: "::1", originHost: "[::1]", proxy: none });
  for (const [input, message] of [
    [{ listenHost: "0.0.0.0", originHost: "localhost", proxy: none }, /HOST to be a loopback address/],
    [{ listenHost: "::", originHost: "localhost", proxy: none }, /HOST to be a loopback address/],
    [{ listenHost: "192.168.1.10", originHost: "localhost", proxy: none }, /HOST to be a loopback address/],
    [{ listenHost: "localhost", originHost: "localhost", proxy: none }, /HOST to be a loopback address/],
    [{ listenHost: "127.0.0.1", originHost: "ato.home.arpa", proxy: none }, /ATO_PUBLIC_ORIGIN to name localhost/],
    [{ listenHost: "127.0.0.1", originHost: "localhost.example.com", proxy: none }, /ATO_PUBLIC_ORIGIN to name localhost/],
    [{ listenHost: "127.0.0.1", originHost: "localhost", proxy: { socket: "/run/p.sock", peers: [] } }, /trusted reverse proxy/],
    [{ listenHost: "127.0.0.1", originHost: "localhost", proxy: { peers: ["10.0.0.2"] } }, /trusted reverse proxy/],
  ]) assert.throws(() => assertLocalOnly(input), message);
});

test("without sign-in the local owner is the only user", { timeout: 120000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "no_auth" }, { origin: local });
  const { call, sql, origin, email } = site;
  const lan = Object.values(networkInterfaces()).flat()
    .find((item) => item.family === "IPv4" && !item.internal)?.address;

  await t.test("startup refuses anything reachable from elsewhere", async () => {
    for (const [overrides, message] of [
      [{ HOST: "0.0.0.0" }, /no_auth requires HOST to be a loopback address/],
      ...(lan ? [[{ HOST: lan }, /no_auth requires HOST to be a loopback address/]] : []),
      [{ ATO_PUBLIC_ORIGIN: "https://ato.home.arpa" }, /no_auth requires ATO_PUBLIC_ORIGIN to name localhost/],
      [{ ATO_AUTH_METHODS: "no_auth,password" }, /no_auth cannot be combined/],
      [{ ATO_AUTH_METHODS: "password,no_auth" }, /no_auth cannot be combined/],
      [{ ATO_TRUSTED_PROXY_SOCKET: site.root + "/p.sock" }, /trusted reverse proxy/],
    ]) {
      const result = await site.cli([], undefined, overrides);
      assert.notEqual(result.status, 0, JSON.stringify(overrides));
      assert.match(result.stderr, message);
      assert.doesNotMatch(result.stdout, /listening/);
    }
  });

  await site.start();

  await t.test("a request without a session is not the owner by itself", async () => {
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json, { methods: ["no_auth"], auto: ["no_auth"] });
    assert.equal((await call("GET", "/v1/runners")).status, 401);
    assert.equal((await call("POST", "/api/auth/sign-in/email", { email, password: site.password })).status, 404);
  });

  let session;
  await t.test("the local page enters as the owner with the usual session", async () => {
    const done = await call("POST", ENTER);
    assert.equal(done.status, 200, done.text);
    const line = done.headers["set-cookie"].find((value) => value.startsWith("ato-local.session_token="));
    assert.match(line, /; Path=\/; HttpOnly; SameSite=Lax$/i);
    assert.doesNotMatch(line, /domain=/i);
    session = site.sessionCookie(done);
    assert.ok(await site.signedIn(session));
    const who = await call("GET", "/api/auth/get-session", undefined, { cookie: session });
    assert.equal(who.json.user.email, email);
    assert.equal(sql("SELECT method FROM selfhost_session_methods")[0].method, "no_auth");
  });

  await t.test("Host and Origin checks stay in force", async () => {
    for (const from of ["https://evil.example.invalid", "http://localhost:1", "http://127.0.0.1:" + site.port, "null", ""]) {
      const refused = await call("POST", ENTER, undefined, { origin: from });
      assert.equal(refused.status, 403, from);
      assert.equal(site.sessionCookie(refused), undefined);
    }
    // A cross-site page cannot act with the owner's cookie either.
    const forged = await call("POST", "/api/auth/sign-out", undefined, { cookie: session, origin: "https://evil.example.invalid" });
    assert.equal(forged.status, 403);
    assert.ok(await site.signedIn(session));
    const crossSite = await call("POST", ENTER, undefined, { origin: "", "sec-fetch-site": "cross-site" });
    assert.equal(crossSite.status, 403);
    // A name that merely resolves to this machine is not this installation.
    for (const name of ["evil.example.invalid:" + site.port, "127.0.0.1:" + site.port, "localhost:1"]) {
      const rebound = await call("POST", ENTER, undefined, { host: name, origin: "http://" + name });
      assert.equal(rebound.status, 421, name);
    }
    assert.equal((await call("GET", ENTER)).status, 404);
  });

  await t.test("a second user ends the single-owner arrangement", async () => {
    sql("INSERT INTO user (id,name,email,emailVerified) VALUES ('u2','other','other@example.invalid',1)");
    const refused = await call("POST", ENTER);
    assert.deepEqual([refused.status, refused.json], [401, { error: "not_authenticated" }]);
    await site.stop();
    const result = await site.cli([]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /no_auth requires exactly one user/);
    sql("DELETE FROM user WHERE id='u2'");
  });

  await t.test("a suspended owner is refused a session", async () => {
    await site.start();
    const [owner] = sql("SELECT id FROM user");
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      owner.id,
      new Date().toISOString(),
    );
    const refused = await call("POST", ENTER);
    assert.deepEqual([refused.status, refused.json], [403, { error: "account_suspended" }]);
    assert.equal(site.sessionCookie(refused), undefined);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", owner.id);
    assert.equal((await call("POST", ENTER)).status, 200);
  });

  await t.test("a host that turns the method off ends its sessions", async () => {
    await site.start({ ATO_AUTH_METHODS: "password" });
    assert.equal((await call("POST", ENTER)).status, 404);
    assert.equal(await site.signedIn(session), false);
    const done = await call("POST", "/api/auth/sign-in/email", { email, password: site.password });
    assert.equal(done.status, 200);
  });

  site.assertNoSecretsLogged();
});
