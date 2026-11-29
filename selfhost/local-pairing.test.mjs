import assert from "node:assert/strict";
import test from "node:test";
import { createHash, randomBytes } from "node:crypto";
import { installation } from "./auth-harness.mjs";

const EXCHANGE = "/v1/selfhost/auth/pairing";

test("a code from the host signs a browser in once", { timeout: 120000 }, async (t) => {
  // No mail server and no other sign-in method.
  const site = await installation(t, { ATO_AUTH_METHODS: "local_pairing" });
  const { call, sql, origin, email } = site;
  const exchange = (code, headers) => call("POST", EXCHANGE, { code }, headers);
  const refusedAlike = (response) =>
    assert.deepEqual([response.status, response.json, site.sessionCookie(response)],
      [401, { error: "invalid_code" }, undefined]);
  async function pair(address = email) {
    const result = await site.cli(["pair", address], undefined, {}, true);
    assert.equal(result.status, 0, result.stderr);
    const [, url, code] = result.stdout.match(/\n {2}(https:\/\/\S+)\n[\s\S]+\n {2}(\S+)\n/);
    site.secrets.add(code);
    return { url: new URL(url), code };
  }

  await t.test("the host prints a short-lived address for a registered user", async () => {
    const { url, code } = await pair();
    assert.equal(url.origin, origin);
    assert.equal(url.pathname, "/pair");
    assert.equal(url.search, "");
    // The code is in the fragment, which a browser never sends to a server.
    assert.equal(url.hash, "#" + code);
    assert.equal(Buffer.from(code, "base64url").length, 32);
    const rows = sql("SELECT code_hash, expires_at FROM selfhost_pairing_codes");
    assert.equal(rows.length, 1);
    assert.equal(rows[0].code_hash, createHash("sha256").update(code).digest("hex"));
    const remaining = rows[0].expires_at - Date.now();
    assert.ok(remaining > 290_000 && remaining <= 300_000);
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_pairing_codes WHERE code_hash LIKE ?", `%${code}%`)[0].n, 0);
    const unknown = await site.cli(["pair", "nobody@example.invalid"]);
    assert.notEqual(unknown.status, 0);
    assert.match(unknown.stderr, /No user has that email address/);
    const disabled = await site.cli(["pair", email], undefined, { ATO_AUTH_METHODS: "password" });
    assert.match(disabled.stderr, /local_pairing is not enabled/);
    assert.match((await site.cli(["pair"])).stderr, /Usage: pair USER_EMAIL/);
  });

  await site.start();

  await t.test("the code exchanges for the usual session, once", async () => {
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json, { methods: ["local_pairing"] });
    const { code } = await pair();
    // Loading pages, including the address itself, consumes nothing.
    for (const path of ["/pair", "/v1/selfhost/auth/pairing", "/v1/selfhost/auth/pairing?code=" + code])
      assert.notEqual((await call("GET", path)).status, 200, path);
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_pairing_codes")[0].n, 1);
    const done = await exchange(code);
    assert.equal(done.status, 200, done.text);
    assert.deepEqual(done.json, { success: true });
    const line = done.headers["set-cookie"].find((value) => value.startsWith("__Host-ato.session_token="));
    assert.match(line, /; Path=\/; HttpOnly; Secure; SameSite=Lax$/i);
    assert.doesNotMatch(line, /domain=/i);
    assert.ok(await site.signedIn(site.sessionCookie(done)));
    assert.equal(sql("SELECT method FROM selfhost_session_methods")[0].method, "local_pairing");
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_pairing_codes")[0].n, 0);
    refusedAlike(await exchange(code));
  });

  await t.test("an expired or replaced code is refused", async () => {
    const expired = await pair();
    sql("UPDATE selfhost_pairing_codes SET expires_at=?", Date.now() - 1);
    refusedAlike(await exchange(expired.code));
    assert.equal(sql("SELECT count(*) AS n FROM selfhost_pairing_codes")[0].n, 0);
    const first = await pair();
    const second = await pair();
    refusedAlike(await exchange(first.code));
    assert.equal((await exchange(second.code)).status, 200);
  });

  await t.test("only this site's own page can exchange a code", async () => {
    site.resetLimits();
    const { code } = await pair();
    assert.equal((await exchange(code, { origin: "https://evil.example.invalid" })).status, 403);
    assert.equal((await exchange(code, { origin: "https://mail.apps." + site.host })).status, 403);
    assert.equal((await exchange(code, { origin: "" })).status, 403);
    for (const malformed of [undefined, "", code + "x", code.slice(1), 12345, { code }])
      refusedAlike(await exchange(malformed));
    assert.equal((await exchange(code)).status, 200);
  });

  await t.test("wrong codes are limited per client and overall", async () => {
    site.resetLimits();
    const { code } = await pair();
    const guess = () => exchange(randomBytes(32).toString("base64url"));
    for (let attempt = 0; attempt < 10; attempt++) refusedAlike(await guess());
    const limited = await guess();
    assert.equal(limited.status, 429);
    assert.ok(Number(limited.headers["retry-after"]) >= 1);
    // Even the right code waits once the limit is reached.
    assert.equal((await exchange(code)).status, 429);
    // Other clients share one allowance for the whole installation.
    sql("DELETE FROM managed_cloud_mvp_rate_limits WHERE key LIKE 'selfhost_pairing:ip:%'");
    sql("UPDATE managed_cloud_mvp_rate_limits SET count=30 WHERE key='selfhost_pairing:all'");
    assert.equal((await exchange(code)).status, 429);
    site.resetLimits();
    assert.equal((await exchange(code)).status, 200);
  });

  await t.test("a suspended person is refused a pairing session", async () => {
    const [owner] = sql("SELECT id FROM user");
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      owner.id,
      new Date().toISOString(),
    );
    const { code } = await pair();
    const refused = await exchange(code);
    assert.deepEqual([refused.status, refused.json], [403, { error: "account_suspended" }]);
    assert.equal(site.sessionCookie(refused), undefined);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", owner.id);
    const { code: next } = await pair();
    assert.equal((await exchange(next)).status, 200);
  });

  await t.test("a host that did not enable pairing has no exchange route", async () => {
    await site.start({ ATO_AUTH_METHODS: "password" });
    assert.equal((await exchange(randomBytes(32).toString("base64url"))).status, 404);
  });

  // The codes were shown to the operator and appear nowhere else.
  assert.ok(site.secrets.size > 5);
  site.assertNoSecretsLogged();
});
