import assert from "node:assert/strict";
import test from "node:test";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import { cookieJar, installation } from "./auth-harness.mjs";

const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
const sha256 = (bytes) => createHash("sha256").update(bytes).digest();

/** Just enough CBOR for an attestation object and a COSE key. */
function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
  };
  if (typeof value === "number")
    return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === "string")
    return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  const entries = value instanceof Map ? [...value] : Object.entries(value);
  return Buffer.concat([
    head(5, entries.length),
    ...entries.flatMap(([key, item]) => [cbor(key), cbor(item)]),
  ]);
}

/**
 * A software authenticator: one ES256 credential created in this process. The
 * site it reports (`origin`) and the relying party it signs for (`rpId`) are
 * arguments, so a test can play a browser on another site.
 */
function authenticator() {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const jwk = publicKey.export({ format: "jwk" });
  const id = randomBytes(32);
  let counter = 0;
  const clientData = (type, challenge, origin) =>
    Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  return {
    id: b64(id),
    register({ challenge }, origin, rpId) {
      const key = cbor(
        new Map([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, Buffer.from(jwk.x, "base64url")],
          [-3, Buffer.from(jwk.y, "base64url")],
        ]),
      );
      const authData = Buffer.concat([
        sha256(rpId),
        Buffer.from([0x45, 0, 0, 0, 0]),
        Buffer.alloc(16),
        Buffer.from([0, id.length]),
        id,
        key,
      ]);
      return {
        id: b64(id),
        rawId: b64(id),
        type: "public-key",
        authenticatorAttachment: "platform",
        clientExtensionResults: {},
        response: {
          clientDataJSON: b64(clientData("webauthn.create", challenge, origin)),
          attestationObject: b64(cbor({ fmt: "none", attStmt: {}, authData })),
          transports: ["internal"],
        },
      };
    },
    assert({ challenge }, origin, rpId) {
      counter += 1;
      const authData = Buffer.concat([
        sha256(rpId),
        Buffer.from([0x05, 0, 0, counter >> 8, counter & 255]),
      ]);
      const client = clientData("webauthn.get", challenge, origin);
      return {
        id: b64(id),
        rawId: b64(id),
        type: "public-key",
        authenticatorAttachment: "platform",
        clientExtensionResults: {},
        response: {
          clientDataJSON: b64(client),
          authenticatorData: b64(authData),
          signature: b64(
            sign("sha256", Buffer.concat([authData, sha256(client)]), privateKey),
          ),
        },
      };
    },
  };
}

const routes = [
  ["GET", "/api/auth/passkey/generate-authenticate-options"],
  ["POST", "/api/auth/passkey/verify-authentication"],
  ["GET", "/api/auth/passkey/list-user-passkeys"],
  ["GET", "/api/auth/passkey/generate-register-options"],
  ["POST", "/api/auth/passkey/verify-registration"],
  ["POST", "/api/auth/passkey/delete-passkey"],
];

test("a registered person signs in with a passkey", { timeout: 120000 }, async (t) => {
  const site = await installation(t, { ATO_AUTH_METHODS: "password,passkey" });
  const { call, origin, host, email, password, sql } = site;
  const appOrigin = "https://mail.apps." + host;
  await site.start();

  async function passwordSession() {
    const response = await call("POST", "/api/auth/sign-in/email", { email, password });
    assert.equal(response.status, 200, response.text);
    return site.sessionCookie(response);
  }
  /** Ask for registration options; the jar keeps the challenge cookie. */
  async function registration(session) {
    const jar = cookieJar();
    const options = await call("GET", "/api/auth/passkey/generate-register-options",
      undefined, { cookie: session });
    assert.equal(options.status, 200, options.text);
    jar.store(options);
    return { options: options.json, cookie: session + "; " + jar.header() };
  }
  async function challenge() {
    const jar = cookieJar();
    const options = await call("GET", "/api/auth/passkey/generate-authenticate-options");
    assert.equal(options.status, 200, options.text);
    jar.store(options);
    return { options: options.json, cookie: jar.header() };
  }
  const verify = (response, cookie, headers = {}) =>
    call("POST", "/api/auth/passkey/verify-authentication", { response }, { cookie, ...headers });
  const device = authenticator();
  let session;

  await t.test("the screen learns the method and options name the management host", async () => {
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json.methods, ["password", "passkey"]);
    const anonymous = await call("GET", "/api/auth/passkey/generate-register-options");
    assert.equal(anonymous.status, 401);
    session = await passwordSession();
    const { options } = await registration(session);
    assert.equal(options.rp.id, host);
    assert.equal(options.attestation, "none");
  });

  await t.test("a credential created on another site is not registered", async () => {
    for (const [from, rp] of [
      ["https://evil.example.invalid", host],
      [appOrigin, host],
      [appOrigin, "mail.apps." + host],
      [origin, "apps." + host],
    ]) {
      const { options, cookie } = await registration(session);
      const refused = await call("POST", "/api/auth/passkey/verify-registration",
        { response: authenticator().register(options, from, rp) }, { cookie });
      assert.equal(refused.status, 400, `${from} ${rp}`);
      assert.deepEqual(refused.json, { error: "passkey_registration_failed" });
    }
    // The browser's own Origin header is checked before anything else.
    const { options, cookie } = await registration(session);
    const crossSite = await call("POST", "/api/auth/passkey/verify-registration",
      { response: device.register(options, origin, host) }, { cookie, origin: appOrigin });
    assert.equal(crossSite.status, 403);
    assert.equal(sql("SELECT count(*) AS n FROM passkey")[0].n, 0);
  });

  await t.test("a signed-in person registers a passkey", async () => {
    const { options, cookie } = await registration(session);
    const done = await call("POST", "/api/auth/passkey/verify-registration",
      { response: device.register(options, origin, host), name: "Test key" }, { cookie });
    assert.equal(done.status, 200, done.text);
    const rows = sql("SELECT p.credentialID, p.name, u.email FROM passkey p JOIN user u ON u.id=p.userId");
    assert.deepEqual(rows.map((row) => ({ ...row })), [
      { credentialID: device.id, name: "Test key", email },
    ]);
    // The same challenge cannot register a second credential.
    const replay = await call("POST", "/api/auth/passkey/verify-registration",
      { response: authenticator().register(options, origin, host) }, { cookie });
    assert.equal(replay.status, 400);
    const listed = await call("GET", "/api/auth/passkey/list-user-passkeys", undefined, { cookie: session });
    assert.equal(listed.status, 200);
    assert.equal(listed.json.length, 1);
  });

  await t.test("the passkey signs in and issues the usual session cookie", async () => {
    const { options, cookie } = await challenge();
    assert.equal(options.rpId, host);
    const done = await verify(device.assert(options, origin, host), cookie);
    assert.equal(done.status, 200, done.text);
    const line = done.headers["set-cookie"].find((value) => value.startsWith("__Host-ato.session_token="));
    assert.match(line, /; Path=\/; HttpOnly; Secure; SameSite=Lax$/i);
    assert.doesNotMatch(line, /domain=/i);
    assert.ok(await site.signedIn(site.sessionCookie(done)));
    // A used challenge is spent.
    const replay = await verify(device.assert(options, origin, host), cookie);
    assert.equal(replay.status, 401);
  });

  await t.test("an assertion made for another site is refused", async () => {
    for (const [from, rp] of [
      ["https://evil.example.invalid", host],
      [appOrigin, host],
      [appOrigin, "mail.apps." + host],
      [origin, "mail.apps." + host],
    ]) {
      const { options, cookie } = await challenge();
      const refused = await verify(device.assert(options, from, rp), cookie);
      assert.equal(refused.status, 401, `${from} ${rp}`);
      assert.deepEqual(refused.json, { error: "invalid_passkey" });
      assert.equal(site.sessionCookie(refused), undefined);
    }
    const { options, cookie } = await challenge();
    const crossSite = await verify(device.assert(options, origin, host), cookie, { origin: appOrigin });
    assert.equal(crossSite.status, 403);
    // A credential nobody registered answers like a wrong one.
    const unknown = await challenge();
    const stranger = await verify(authenticator().assert(unknown.options, origin, host), unknown.cookie);
    assert.deepEqual([stranger.status, stranger.json], [401, { error: "invalid_passkey" }]);
    // Without the challenge cookie there is nothing to verify against.
    const bare = await challenge();
    assert.equal((await verify(device.assert(bare.options, origin, host), "")).status, 401);
  });

  await t.test("changing credentials needs a recent sign-in", async () => {
    const stale = await passwordSession();
    sql("UPDATE session SET createdAt=createdAt-600000 WHERE token=?",
      decodeURIComponent(stale.split("=")[1]).split(".")[0]);
    assert.ok(await site.signedIn(stale));
    const id = sql("SELECT id FROM passkey")[0].id;
    for (const [method, path, body] of [
      ["GET", "/api/auth/passkey/generate-register-options"],
      ["POST", "/api/auth/passkey/verify-registration", { response: {} }],
      ["POST", "/api/auth/passkey/delete-passkey", { id }],
    ]) {
      const refused = await call(method, path, body, { cookie: stale });
      assert.deepEqual([refused.status, refused.json], [403, { error: "reauthentication_required" }], path);
    }
    assert.equal((await call("POST", "/api/auth/passkey/delete-passkey", { id })).status, 401);
    assert.equal(sql("SELECT count(*) AS n FROM passkey")[0].n, 1);
  });

  await t.test("a person cannot remove someone else's passkey", async () => {
    sql("INSERT INTO user (id,name,email,emailVerified) VALUES ('u2','other','other@example.invalid',1)");
    sql("INSERT INTO passkey (id,publicKey,userId,credentialID,deviceType) VALUES ('pk2','AA','u2','cred2','singleDevice')");
    const refused = await call("POST", "/api/auth/passkey/delete-passkey", { id: "pk2" },
      { cookie: session });
    assert.equal(refused.status, 404);
    assert.equal(sql("SELECT count(*) AS n FROM passkey WHERE id='pk2'")[0].n, 1);
    sql("DELETE FROM passkey WHERE id='pk2'");
    sql("DELETE FROM user WHERE id='u2'");
  });

  await t.test("a removed passkey no longer signs in", async () => {
    const id = sql("SELECT id FROM passkey")[0].id;
    const removed = await call("POST", "/api/auth/passkey/delete-passkey", { id },
      { cookie: session });
    assert.equal(removed.status, 200, removed.text);
    assert.equal(sql("SELECT count(*) AS n FROM passkey")[0].n, 0);
    const { options, cookie } = await challenge();
    const refused = await verify(device.assert(options, origin, host), cookie);
    assert.deepEqual([refused.status, refused.json], [401, { error: "invalid_passkey" }]);
  });

  await t.test("the host removes a person's passkeys", async () => {
    const fresh = session;
    const { options, cookie } = await registration(fresh);
    const other = authenticator();
    assert.equal((await call("POST", "/api/auth/passkey/verify-registration",
      { response: other.register(options, origin, host) }, { cookie })).status, 200);
    await site.stop();
    const removed = await site.cli(["remove-user-passkeys", email]);
    assert.equal(removed.status, 0, removed.stderr);
    assert.match(removed.stdout, /Removed 1 passkey/);
    await site.start();
    assert.equal(await site.signedIn(fresh), false);
    const next = await challenge();
    assert.equal((await verify(other.assert(next.options, origin, host), next.cookie)).status, 401);
  });

  await t.test("sign-in attempts are limited per client address", async () => {
    site.resetLimits();
    let last;
    for (let attempt = 0; attempt < 31; attempt++)
      last = await verify({ id: "x" }, "");
    assert.equal(last.status, 429);
    assert.ok(Number(last.headers["retry-after"]) >= 1);
    site.resetLimits();
  });

  await t.test("a suspended person is refused a passkey session", async () => {
    // A fresh process clears Better Auth's in-memory sign-in limiter, then a
    // fresh credential is registered on the password session.
    await site.start();
    session = await passwordSession();
    const { options, cookie } = await registration(session);
    const fresh = authenticator();
    assert.equal(
      (await call("POST", "/api/auth/passkey/verify-registration",
        { response: fresh.register(options, origin, host) }, { cookie })).status,
      200,
    );
    const [owner] = sql("SELECT id FROM user WHERE email=?", email);
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      owner.id,
      new Date().toISOString(),
    );
    const next = await challenge();
    const refused = await verify(fresh.assert(next.options, origin, host), next.cookie);
    assert.deepEqual([refused.status, refused.json], [401, { error: "invalid_passkey" }]);
    assert.equal(site.sessionCookie(refused), undefined);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", owner.id);
    const again = await challenge();
    assert.equal((await verify(fresh.assert(again.options, origin, host), again.cookie)).status, 200);
  });

  await t.test("a host that did not enable passkeys has no passkey routes", async () => {
    await site.start({ ATO_AUTH_METHODS: "password" });
    const cookie = await passwordSession();
    for (const [method, path] of routes) {
      const response = await call(method, path, method === "GET" ? undefined : {}, { cookie });
      assert.equal(response.status, 404, path);
    }
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json.methods, ["password"]);
  });

  site.assertNoSecretsLogged();
});
