import assert from "node:assert/strict";
import test from "node:test";
import { once } from "node:events";
import { createServer } from "node:http";
import { generateKeyPairSync } from "node:crypto";
import { networkInterfaces } from "node:os";
import { spawn } from "node:child_process";
import { writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { SignJWT } from "jose";
import { installation } from "./auth-harness.mjs";
import { authConfig } from "./auth-config.mjs";

const SIGN_IN = "/v1/selfhost/auth/trusted-proxy";
const CLIENT = "x-ato-client-address";

/**
 * Stands in for the Tailscale daemon's local API on a Unix socket. `peers`
 * maps a tailnet address to the WhoIs answer; `queries` records what was asked.
 */
async function fakeTailscaled(path) {
  const state = { peers: new Map(), queries: [], other: 0 };
  const server = createServer((req, res) => {
    const url = new URL(req.url, "http://daemon");
    if (req.headers.host !== "local-tailscaled.sock" || url.pathname !== "/localapi/v0/whois") {
      state.other += 1;
      res.writeHead(url.pathname === "/localapi/v0/status" ? 200 : 404).end("{}");
      return;
    }
    const address = url.searchParams.get("addr");
    state.queries.push(address);
    const answer = state.peers.get(address) ?? state.peers.get(address.replace(/:\d+$/, ""));
    if (!answer) return res.writeHead(404).end("no match for IP:port");
    res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(answer));
  });
  server.listen(path);
  await once(server, "listening");
  return { ...state, state, close: () => new Promise((done) => server.close(done)) };
}
const person = (login) => ({
  Node: { ID: 7, Name: "laptop.tail.example.", Addresses: ["100.64.0.5/32"] },
  UserProfile: { ID: 11, LoginName: login, DisplayName: "A person" },
});
const taggedNode = {
  Node: { ID: 8, Name: "ci.tail.example.", Tags: ["tag:ci"] },
  UserProfile: { ID: 12, LoginName: "tagged-devices", DisplayName: "Tagged Devices" },
};

const whoisSettings = (root) => ({
  ATO_AUTH_METHODS: "password,trusted_proxy",
  ATO_AUTH_AUTO_METHODS: "trusted_proxy",
  ATO_TRUSTED_PROXY_SOCKET: join(root, "p.sock"),
  ATO_TRUSTED_PROXY_PROVIDER: "tailscale",
  ATO_TRUSTED_PROXY_VERIFY: "tailscale_whois",
  ATO_TRUSTED_PROXY_TAILSCALE_SOCKET: join(root, "t.sock"),
  ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: "X-Ato-Client-Address",
});

test("network identity settings fail closed", () => {
  const base = whoisSettings("/run/ato");
  const without = (...keys) => Object.fromEntries(Object.entries(base).filter(([key]) => !keys.includes(key)));
  assert.equal(authConfig(base).proxy.identity.verify, "tailscale_whois");
  // The client address alone is usable for rate limits without the method.
  assert.deepEqual(
    authConfig({ ATO_TRUSTED_PROXY_SOCKET: "/run/ato/p.sock", ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: "X-Client" }).proxy,
    { socket: "/run/ato/p.sock", peers: [], clientAddressHeader: "x-client", identity: null },
  );
  for (const [env, message] of [
    [without("ATO_TRUSTED_PROXY_SOCKET"), /requires ATO_TRUSTED_PROXY_SOCKET or ATO_TRUSTED_PROXY_PEERS/],
    [without("ATO_TRUSTED_PROXY_SOCKET", "ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER"), /trusted_proxy requires ATO_TRUSTED_PROXY_SOCKET or ATO_TRUSTED_PROXY_PEERS/],
    [{ ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: "X-Client" }, /CLIENT_ADDRESS_HEADER requires/],
    [without("ATO_TRUSTED_PROXY_PROVIDER"), /PROVIDER must be/],
    [{ ...base, ATO_TRUSTED_PROXY_PROVIDER: "Tail Scale" }, /PROVIDER must be/],
    [without("ATO_TRUSTED_PROXY_VERIFY"), /VERIFY must be header, jwt or tailscale_whois/],
    [{ ...base, ATO_TRUSTED_PROXY_VERIFY: "vpn" }, /VERIFY must be/],
    [without("ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER"), /tailscale_whois requires/],
    [without("ATO_TRUSTED_PROXY_TAILSCALE_SOCKET"), /TAILSCALE_SOCKET must be an absolute path/],
    [{ ...base, ATO_TRUSTED_PROXY_TAILSCALE_SOCKET: "tailscaled.sock" }, /absolute path/],
    [{ ...base, ATO_TRUSTED_PROXY_SOCKET: "p.sock" }, /absolute path/],
    [{ ...base, ATO_TRUSTED_PROXY_IDENTITY_HEADER: "X-User" }, /IDENTITY_HEADER set while ATO_TRUSTED_PROXY_VERIFY is tailscale_whois/],
    [{ ...base, ATO_TRUSTED_PROXY_PEERS: "10.0.0.0/8" }, /exact IP addresses/],
    [{ ...base, ATO_TRUSTED_PROXY_PEERS: "caddy" }, /exact IP addresses/],
    [{ ...base, ATO_TRUSTED_PROXY_PEERS: "127.0.0.1" }, /cannot trust a loopback address/],
    [{ ...base, ATO_TRUSTED_PROXY_PEERS: "::1" }, /cannot trust a loopback address/],
    [{ ...base, ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: "Cookie" }, /must be a request header name/],
    [{ ...base, ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: "X-Ato-Client-IP" }, /must be a request header name/],
    [{ ...base, ATO_AUTH_METHODS: "password", ATO_AUTH_AUTO_METHODS: "" }, /PROVIDER.* set while trusted_proxy is not enabled/],
    [{ ...base, ATO_AUTH_AUTO_METHODS: "password" }, /cannot be tried automatically/],
    [{ ...without("ATO_TRUSTED_PROXY_TAILSCALE_SOCKET"), ATO_TRUSTED_PROXY_VERIFY: "header" }, /IDENTITY_HEADER must be a request header name/],
    [{ ...without("ATO_TRUSTED_PROXY_TAILSCALE_SOCKET"), ATO_TRUSTED_PROXY_VERIFY: "header",
      ATO_TRUSTED_PROXY_IDENTITY_HEADER: "X-Ato-Client-Address" }, /must differ/],
    [{ ...without("ATO_TRUSTED_PROXY_TAILSCALE_SOCKET"), ATO_TRUSTED_PROXY_VERIFY: "jwt",
      ATO_TRUSTED_PROXY_JWT_HEADER: "X-Assertion" }, /JWT_ISSUER is required/],
    [{ ...without("ATO_TRUSTED_PROXY_TAILSCALE_SOCKET"), ATO_TRUSTED_PROXY_VERIFY: "jwt",
      ATO_TRUSTED_PROXY_JWT_HEADER: "X-Assertion", ATO_TRUSTED_PROXY_JWT_ISSUER: "https://idp.example.invalid",
      ATO_TRUSTED_PROXY_JWT_AUDIENCE: "ato", ATO_TRUSTED_PROXY_JWT_KEYS_FILE: "/nonexistent/keys.json" }, /could not be read/],
  ]) assert.throws(() => authConfig(env), message);
});

test("a linked network identity signs in through the trusted proxy", { timeout: 120000 }, async (t) => {
  const site = await installation(t, whoisSettings);
  const { call, sql, origin, host, email, env } = site;
  const proxy = { socketPath: env.ATO_TRUSTED_PROXY_SOCKET };
  const daemon = await fakeTailscaled(env.ATO_TRUSTED_PROXY_TAILSCALE_SOCKET);
  t.after(() => daemon.close());
  const laptop = "100.64.0.5:51234";
  // The tailnet login is not the Ato email address.
  const login = "alice@github";
  daemon.state.peers.set(laptop, person(login));
  const signIn = (address, via = proxy, headers = {}) =>
    call("POST", SIGN_IN, undefined, { ...(address ? { [CLIENT]: address } : {}), ...headers }, via);
  const refusedAlike = (response) =>
    assert.deepEqual([response.status, response.json, site.sessionCookie(response)],
      [401, { error: "not_authenticated" }, undefined]);

  await t.test("startup refuses the method without a trusted source", async () => {
    for (const [overrides, message] of [
      [{ ATO_TRUSTED_PROXY_SOCKET: undefined }, /requires ATO_TRUSTED_PROXY_SOCKET or ATO_TRUSTED_PROXY_PEERS/],
      [{ ATO_TRUSTED_PROXY_SOCKET: undefined, ATO_TRUSTED_PROXY_PEERS: "127.0.0.1" }, /cannot trust a loopback address/],
      [{ ATO_TRUSTED_PROXY_CLIENT_ADDRESS_HEADER: undefined }, /tailscale_whois requires/],
    ]) {
      const result = await site.cli([], undefined, overrides);
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, message);
      assert.doesNotMatch(result.stdout, /listening/);
    }
  });

  await t.test("the host links identities to users", async () => {
    const usage = await site.cli(["link-identity", email, "tailscale"]);
    assert.notEqual(usage.status, 0);
    assert.match(usage.stderr, /Usage: link-identity USER_EMAIL PROVIDER SUBJECT/);
    for (const [args, message] of [
      [["nobody@example.invalid", "tailscale", login], /No user has that email address/],
      [[email, "Tail Scale", login], /PROVIDER must be/],
      [[email, "tailscale", " padded "], /SUBJECT must be/],
    ]) {
      const refused = await site.cli(["link-identity", ...args]);
      assert.notEqual(refused.status, 0);
      assert.match(refused.stderr, message);
    }
    assert.equal((await site.cli(["link-identity", email, "tailscale", login])).status, 0);
    const again = await site.cli(["link-identity", email, "tailscale", login]);
    assert.match(again.stderr, /already linked/);
    const listed = await site.cli(["list-identities"]);
    assert.deepEqual(JSON.parse(listed.stdout), [{ email, provider: "tailscale", subject: login }]);
  });

  await site.start();

  await t.test("the sign-in screen learns which method to try by itself", async () => {
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json,
      { methods: ["password", "trusted_proxy"], auto: ["trusted_proxy"] });
  });

  let session;
  await t.test("the linked identity gets the usual session", async () => {
    const done = await signIn(laptop);
    assert.equal(done.status, 200, done.text);
    assert.deepEqual(done.json, { success: true });
    const line = done.headers["set-cookie"].find((value) => value.startsWith("__Host-ato.session_token="));
    assert.match(line, /; Path=\/; HttpOnly; Secure; SameSite=Lax$/i);
    assert.doesNotMatch(line, /domain=/i);
    assert.match(line, /Max-Age=2592000/);
    session = site.sessionCookie(done);
    assert.ok(await site.signedIn(session, proxy));
    assert.deepEqual(daemon.state.queries, [laptop]);
    const recorded = sql("SELECT m.method, m.provider, m.subject, u.email FROM selfhost_session_methods m JOIN session s ON s.id=m.session_id JOIN user u ON u.id=s.userId");
    assert.deepEqual(recorded.map((row) => ({ ...row })),
      [{ method: "trusted_proxy", provider: "tailscale", subject: login, email }]);
    // The session records the person's address, not the proxy's.
    assert.equal(sql("SELECT ipAddress FROM session")[0].ipAddress, "100.64.0.5");
  });

  await t.test("an identity nobody linked gets the sign-in screen", async () => {
    daemon.state.peers.set("100.64.0.6", person("mallory@github"));
    refusedAlike(await signIn("100.64.0.6:40000"));
    // The same address as the user's Ato email is still not a link.
    daemon.state.peers.set("100.64.0.7", person(email));
    refusedAlike(await signIn("100.64.0.7:40000"));
    // Another provider's link for the same subject does not count either.
    sql("INSERT INTO selfhost_identity_links VALUES ('headscale','carol@corp',(SELECT id FROM user),0)");
    daemon.state.peers.set("100.64.0.8", person("carol@corp"));
    refusedAlike(await signIn("100.64.0.8:40000"));
    // Not on the tailnet, no address, and a malformed address.
    refusedAlike(await signIn("203.0.113.9:40000"));
    refusedAlike(await signIn(undefined));
    refusedAlike(await signIn("100.64.0.5:51234, 100.64.0.5:51234"));
  });

  await t.test("a tagged node is not a person", async () => {
    daemon.state.peers.set("100.64.0.9", taggedNode);
    sql("INSERT INTO selfhost_identity_links VALUES ('tailscale','tagged-devices',(SELECT id FROM user),0)");
    refusedAlike(await signIn("100.64.0.9:40000"));
    // Tags disqualify even an answer that names the linked person.
    daemon.state.peers.set("100.64.0.10", { ...person(login), Node: { Tags: ["tag:ci"] } });
    refusedAlike(await signIn("100.64.0.10:40000"));
  });

  await t.test("a connection that bypasses the proxy carries no identity", async () => {
    const asked = daemon.state.queries.length;
    // Straight to the API's TCP port with the header the proxy would set.
    refusedAlike(await signIn(laptop, {}));
    assert.equal(daemon.state.queries.length, asked, "an untrusted peer triggered a lookup");
    // The proxy's own header repeated by the client is not trusted either.
    const repeated = await new Promise((accept, reject) => {
      import("node:http").then(({ request }) => {
        const req = request({ socketPath: proxy.socketPath, path: SIGN_IN, method: "POST",
          headers: [["host", host], ["origin", origin], [CLIENT, laptop], [CLIENT, laptop]] },
        (res) => { res.resume(); res.on("end", () => accept(res.statusCode)); });
        req.on("error", reject);
        req.end();
      });
    });
    assert.equal(repeated, 401);
    assert.equal(daemon.state.queries.length, asked);
  });

  await t.test("only this site's own page can ask for a session", async () => {
    assert.equal((await signIn(laptop, proxy, { origin: "https://evil.example.invalid" })).status, 403);
    assert.equal((await signIn(laptop, proxy, { origin: "https://mail.apps." + host })).status, 403);
    assert.equal((await signIn(laptop, proxy, { origin: "" })).status, 403);
    assert.equal((await call("GET", SIGN_IN, undefined, { [CLIENT]: laptop }, proxy)).status, 404);
  });

  await t.test("an application host neither reads nor honours the identity", async () => {
    const asked = daemon.state.queries.length;
    const appHost = "mail.apps." + host;
    const response = await signIn(laptop, proxy, { host: appHost, origin: "https://" + appHost });
    assert.notEqual(response.status, 200);
    assert.equal(site.sessionCookie(response), undefined);
    assert.equal(daemon.state.queries.length, asked);
    // The management session cookie is equally useless there.
    const page = await call("GET", "/", undefined, { host: appHost, cookie: session, [CLIENT]: laptop }, proxy);
    assert.notEqual(page.status, 200);
  });

  await t.test("the person's address, not the proxy's, keys the rate limits", async () => {
    site.resetLimits();
    await signIn("100.64.0.6:40001");
    await signIn("198.51.100.77:1", {});
    const keys = sql("SELECT key FROM managed_cloud_mvp_rate_limits ORDER BY key").map((row) => row.key);
    assert.deepEqual(keys, ["selfhost_trusted_proxy:ip:100.64.0.6", "selfhost_trusted_proxy:ip:127.0.0.1"]);
    let last;
    for (let attempt = 0; attempt < 60; attempt++) last = await signIn("100.64.0.6:40001");
    assert.equal(last.status, 429);
    // Another person behind the same proxy is unaffected.
    assert.equal((await signIn(laptop)).status, 200);
    site.resetLimits();
  });

  const age = (cookie) => sql(
    "UPDATE selfhost_session_methods SET checked_at=checked_at-301000 WHERE session_id=(SELECT id FROM session WHERE token=?)",
    decodeURIComponent(cookie.split("=")[1]).split(".")[0]);

  await t.test("the identity is confirmed again on a bounded interval", async () => {
    const asked = daemon.state.queries.length;
    // Within the interval a request costs no lookup.
    assert.ok(await site.signedIn(session, proxy));
    assert.equal(daemon.state.queries.length, asked);
  });

  await t.test("a session whose identity can no longer be confirmed ends", async () => {
    // Due for confirmation, and this request names no client address.
    age(session);
    assert.equal(await site.signedIn(session, proxy), false);
    const fresh = async () => site.sessionCookie(await signIn(laptop));
    const live = (cookie) => call("GET", "/v1/runners", undefined, { cookie, [CLIENT]: laptop }, proxy);

    // Still vouched for: the session continues and the check is recorded.
    let cookie = await fresh();
    age(cookie);
    const asked = daemon.state.queries.length;
    assert.equal((await live(cookie)).status, 200);
    assert.equal(daemon.state.queries.length, asked + 1);
    assert.equal((await live(cookie)).status, 200);
    assert.equal(daemon.state.queries.length, asked + 1);

    // The device now belongs to someone else on the tailnet.
    age(cookie);
    daemon.state.peers.set(laptop, person("mallory@github"));
    assert.equal((await live(cookie)).status, 401);
    daemon.state.peers.set(laptop, person(login));
    assert.equal((await live(cookie)).status, 401, "an ended session stays ended");

    // The device left the tailnet.
    cookie = await fresh();
    age(cookie);
    daemon.state.peers.delete(laptop);
    assert.equal((await live(cookie)).status, 401);
    daemon.state.peers.set(laptop, person(login));

    // The session is presented on a connection that bypasses the proxy.
    cookie = await fresh();
    age(cookie);
    assert.equal(await site.signedIn(cookie), false);
    assert.equal((await live(cookie)).status, 401);
  });

  await t.test("a revoked link ends its sessions", async () => {
    const live = (cookie) => call("GET", "/v1/runners", undefined, { cookie, [CLIENT]: laptop }, proxy);
    // Removed underneath a running session: gone at the next confirmation.
    let cookie = site.sessionCookie(await signIn(laptop));
    sql("DELETE FROM selfhost_identity_links WHERE provider='tailscale' AND subject=?", login);
    assert.equal((await live(cookie)).status, 200);
    age(cookie);
    assert.equal((await live(cookie)).status, 401);
    refusedAlike(await signIn(laptop));

    // Removed by the host command: gone immediately, while the server runs.
    assert.equal((await site.cli(["link-identity", email, "tailscale", login])).status, 0);
    cookie = site.sessionCookie(await signIn(laptop));
    const password = await call("POST", "/api/auth/sign-in/email", { email, password: site.password });
    const other = site.sessionCookie(password);
    assert.equal((await live(cookie)).status, 200);
    const wrong = await site.cli(["unlink-identity", email, "tailscale", "someone-else"]);
    assert.match(wrong.stderr, /not linked to that user/);
    assert.equal((await site.cli(["unlink-identity", email, "tailscale", login])).status, 0);
    assert.equal((await live(cookie)).status, 401);
    assert.ok(await site.signedIn(other), "a session from another method is untouched");
    refusedAlike(await signIn(laptop));
  });

  await t.test("the relay process answers WhoIs and nothing else", async () => {
    const relaySocket = join(site.root, "w.sock");
    const relay = spawn(process.execPath, [resolve("dist/selfhost/whois-proxy.mjs")], {
      env: { PATH: process.env.PATH, ATO_WHOIS_LISTEN_SOCKET: relaySocket,
        ATO_WHOIS_TAILSCALE_SOCKET: env.ATO_TRUSTED_PROXY_TAILSCALE_SOCKET },
      stdio: ["ignore", "pipe", "inherit"],
    });
    t.after(() => relay.kill());
    await once(relay.stdout, "data");
    const ask = (path) => call("GET", path, undefined, { host: "local-tailscaled.sock" }, { socketPath: relaySocket });
    const who = await ask("/localapi/v0/whois?addr=" + encodeURIComponent(laptop));
    assert.deepEqual(who.json, { UserProfile: { LoginName: login }, Node: { Tags: [] } });
    assert.equal((await ask("/localapi/v0/whois?addr=100.64.0.9")).status, 404);
    const before = daemon.state.other;
    for (const path of ["/localapi/v0/status", "/localapi/v0/prefs", "/localapi/v0/serve-config",
      "/localapi/v0/whois?addr=100.64.0.5&x=1", "/localapi/v0/whois?addr=..%2Fstatus", "/localapi/v0/whois/../status"])
      assert.equal((await ask(path)).status, 404, path);
    assert.equal((await call("POST", "/localapi/v0/whois?addr=100.64.0.5", {}, {}, { socketPath: relaySocket })).status, 404);
    assert.equal(daemon.state.other, before, "the relay forwarded something other than WhoIs");

    // The Coordinator works the same against the relay.
    assert.equal((await site.cli(["link-identity", email, "tailscale", login])).status, 0);
    await site.start({ ATO_TRUSTED_PROXY_TAILSCALE_SOCKET: relaySocket });
    const done = await signIn(laptop);
    assert.equal(done.status, 200, done.text);
    refusedAlike(await signIn("100.64.0.9:40000"));
  });

  await t.test("a host that stops enabling the method ends its sessions", async () => {
    const cookie = site.sessionCookie(await signIn(laptop));
    assert.ok(await site.signedIn(cookie, proxy));
    const off = Object.fromEntries(Object.keys(env)
      .filter((key) => key.startsWith("ATO_TRUSTED_PROXY_") && !/SOCKET$|ADDRESS_HEADER$/.test(key) || key === "ATO_AUTH_AUTO_METHODS")
      .map((key) => [key, undefined]));
    await site.start({ ...off, ATO_AUTH_METHODS: "password", ATO_TRUSTED_PROXY_TAILSCALE_SOCKET: undefined });
    assert.equal((await signIn(laptop)).status, 404);
    assert.equal(await site.signedIn(cookie, proxy), false);
    assert.deepEqual((await call("GET", "/v1/selfhost/auth")).json, { methods: ["password"] });
  });

  await t.test("a suspended identity is refused a proxy session", async () => {
    await site.start();
    const [owner] = sql("SELECT id FROM user WHERE email=?", email);
    sql(
      "INSERT INTO selfhost_user_suspensions(user_id,suspended_at) VALUES(?,?)",
      owner.id,
      new Date().toISOString(),
    );
    const refused = await signIn(laptop);
    assert.deepEqual([refused.status, refused.json], [403, { error: "account_suspended" }]);
    assert.equal(site.sessionCookie(refused), undefined);
    sql("DELETE FROM selfhost_user_suspensions WHERE user_id=?", owner.id);
    assert.equal((await signIn(laptop)).status, 200);
  });

  site.assertNoSecretsLogged();
});

test("an identity header counts only from the trusted proxy", { timeout: 120000 }, async (t) => {
  const site = await installation(t, (root) => ({
    ATO_AUTH_METHODS: "trusted_proxy",
    ATO_TRUSTED_PROXY_SOCKET: join(root, "p.sock"),
    ATO_TRUSTED_PROXY_PROVIDER: "corp-ztna",
    ATO_TRUSTED_PROXY_VERIFY: "header",
    ATO_TRUSTED_PROXY_IDENTITY_HEADER: "X-Verified-User",
  }));
  const { call, env, email } = site;
  const proxy = { socketPath: env.ATO_TRUSTED_PROXY_SOCKET };
  assert.equal((await site.cli(["link-identity", email, "corp-ztna", "emp-00417"])).status, 0);
  await site.start();
  const signIn = (subject, via) => call("POST", SIGN_IN, undefined, { "x-verified-user": subject }, via);
  const done = await signIn("emp-00417", proxy);
  assert.equal(done.status, 200, done.text);
  assert.ok(await site.signedIn(site.sessionCookie(done), proxy));
  assert.equal((await signIn("emp-00418", proxy)).status, 401);
  assert.equal((await signIn(email, proxy)).status, 401);
  assert.equal((await signIn("EMP-00417", proxy)).status, 401);
  // The same header on the API's own port is ignored.
  assert.equal((await signIn("emp-00417", {})).status, 401);
  // Without the header there is nobody to sign in.
  assert.equal((await call("POST", SIGN_IN, undefined, {}, proxy)).status, 401);
  site.assertNoSecretsLogged();
});

test("an exact peer address can be the trusted source", { timeout: 120000 }, async (t) => {
  const local = Object.values(networkInterfaces()).flat()
    .find((item) => item.family === "IPv4" && !item.internal)?.address;
  if (!local) return t.skip("this machine has no non-loopback IPv4 address");
  const site = await installation(t, {
    HOST: "0.0.0.0",
    ATO_AUTH_METHODS: "trusted_proxy",
    ATO_TRUSTED_PROXY_PEERS: local,
    ATO_TRUSTED_PROXY_PROVIDER: "corp-ztna",
    ATO_TRUSTED_PROXY_VERIFY: "header",
    ATO_TRUSTED_PROXY_IDENTITY_HEADER: "X-Verified-User",
  });
  assert.equal((await site.cli(["link-identity", site.email, "corp-ztna", "emp-00417"])).status, 0);
  await site.start();
  const { request } = await import("node:http");
  const signIn = (address) => new Promise((accept, reject) => {
    const req = request({ host: address, port: site.port, path: SIGN_IN, method: "POST",
      headers: { host: site.host, origin: site.origin, "x-verified-user": "emp-00417" } },
    (res) => { res.resume(); res.on("end", () => accept(res.statusCode)); });
    req.on("error", reject);
    req.end();
  });
  // Connecting to the machine's own address makes that address the peer.
  assert.equal(await signIn(local), 200);
  assert.equal(await signIn("127.0.0.1"), 401);
});

test("a signed identity is verified offline against local keys", { timeout: 120000 }, async (t) => {
  const issuer = "https://idp.example.invalid";
  const audience = "ato-control";
  const trusted = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const stranger = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const site = await installation(t, (root) => ({
    ATO_AUTH_METHODS: "trusted_proxy",
    ATO_TRUSTED_PROXY_SOCKET: join(root, "p.sock"),
    ATO_TRUSTED_PROXY_PROVIDER: "access",
    ATO_TRUSTED_PROXY_VERIFY: "jwt",
    ATO_TRUSTED_PROXY_JWT_HEADER: "X-Identity-Assertion",
    ATO_TRUSTED_PROXY_JWT_ISSUER: issuer,
    ATO_TRUSTED_PROXY_JWT_AUDIENCE: audience,
    ATO_TRUSTED_PROXY_JWT_KEYS_FILE: join(root, "jwks.json"),
  }));
  const { call, env, email } = site;
  const proxy = { socketPath: env.ATO_TRUSTED_PROXY_SOCKET };
  const subject = "user-7f3a";
  await writeFile(env.ATO_TRUSTED_PROXY_JWT_KEYS_FILE,
    JSON.stringify({ keys: [{ ...trusted.publicKey.export({ format: "jwk" }), kid: "k1" }] }));
  const now = Math.floor(Date.now() / 1000);
  async function token(claims = {}, { key = trusted.privateKey, alg = "ES256", kid = "k1" } = {}) {
    const value = await new SignJWT({ sub: subject, email: "someone@idp.example.invalid", ...claims })
      .setProtectedHeader(kid ? { alg, kid } : { alg })
      .setIssuer(claims.iss ?? issuer)
      .setAudience(claims.aud ?? audience)
      .setIssuedAt(now)
      .setExpirationTime(claims.exp ?? now + 300)
      .sign(key);
    site.secrets.add(value);
    return value;
  }
  const signIn = (assertion, via = proxy) =>
    call("POST", SIGN_IN, undefined, assertion === undefined ? {} : { "x-identity-assertion": assertion }, via);

  await t.test("startup refuses keys that are not public", async () => {
    const privateFile = join(site.root, "private.json");
    await writeFile(privateFile, JSON.stringify({ keys: [trusted.privateKey.export({ format: "jwk" })] }));
    const symmetric = join(site.root, "oct.json");
    await writeFile(symmetric, JSON.stringify({ keys: [{ kty: "oct", k: "c2VjcmV0" }] }));
    const empty = join(site.root, "empty.json");
    await writeFile(empty, JSON.stringify({ keys: [] }));
    for (const [file, message] of [
      [privateFile, /public keys only/], [symmetric, /RSA, EC or OKP public keys/], [empty, /no verification key/],
      [join(site.root, "absent.json"), /could not be read/],
    ]) {
      const result = await site.cli([], undefined, { ATO_TRUSTED_PROXY_JWT_KEYS_FILE: file });
      assert.notEqual(result.status, 0);
      assert.match(result.stderr, message);
    }
  });

  assert.equal((await site.cli(["link-identity", email, "access", subject])).status, 0);
  await site.start();

  await t.test("a valid token for a linked subject signs in", async () => {
    const done = await signIn(await token());
    assert.equal(done.status, 200, done.text);
    assert.ok(await site.signedIn(site.sessionCookie(done), proxy));
    // Small clock differences between the proxy and this host are tolerated.
    assert.equal((await signIn(await token({ exp: now - 30 }))).status, 200);
    assert.equal((await signIn(await token({ nbf: now + 30 }))).status, 200);
  });

  await t.test("every other token is refused alike", async () => {
    const hs256 = await new SignJWT({ sub: subject }).setProtectedHeader({ alg: "HS256" })
      .setIssuer(issuer).setAudience(audience).setExpirationTime(now + 300)
      .sign(Buffer.from(trusted.publicKey.export({ format: "pem", type: "spki" })));
    const unsigned = [{ alg: "none" }, { sub: subject, iss: issuer, aud: audience, exp: now + 300 }]
      .map((part) => Buffer.from(JSON.stringify(part)).toString("base64url")).join(".") + ".";
    const noExpiry = await new SignJWT({ sub: subject }).setProtectedHeader({ alg: "ES256", kid: "k1" })
      .setIssuer(issuer).setAudience(audience).sign(trusted.privateKey);
    const valid = await token();
    for (const [name, assertion] of [
      ["wrong issuer", await token({ iss: "https://other-idp.example.invalid" })],
      ["wrong audience", await token({ aud: "another-app" })],
      ["expired", await token({ exp: now - 600 })],
      ["not yet valid", await token({ nbf: now + 600 })],
      ["signed by another key", await token({}, { key: stranger.privateKey })],
      ["another key type", await token({}, { key: rsa.privateKey, alg: "RS256" })],
      ["public key used as an HMAC secret", hs256],
      ["unsigned", unsigned],
      ["no expiry", noExpiry],
      ["altered payload", valid.split(".").map((part, index) => index === 1
        ? Buffer.from(JSON.stringify({ sub: subject, iss: issuer, aud: audience, exp: now + 9999 })).toString("base64url") : part).join(".")],
      ["unlinked subject", await token({ sub: "user-0000" })],
      ["email claim equal to the Ato address", await token({ sub: "user-0000", email })],
      ["not a token", "emp-00417"],
      ["absent", undefined],
    ]) {
      const refused = await signIn(assertion);
      assert.deepEqual([refused.status, refused.json], [401, { error: "not_authenticated" }], name);
    }
    // A valid token that did not come through the proxy is not accepted.
    assert.equal((await signIn(valid, {})).status, 401);
  });

  await t.test("the configured claim and PEM keys are honoured", async () => {
    const pem = join(site.root, "keys.pem");
    await writeFile(pem, rsa.publicKey.export({ format: "pem", type: "spki" }));
    assert.equal((await site.cli(["link-identity", email, "access", "alice@idp.example.invalid"])).status, 0);
    await site.start({ ATO_TRUSTED_PROXY_JWT_KEYS_FILE: pem, ATO_TRUSTED_PROXY_JWT_SUBJECT_CLAIM: "email" });
    const rs = { key: rsa.privateKey, alg: "RS256", kid: null };
    assert.equal((await signIn(await token({ email: "alice@idp.example.invalid" }, rs))).status, 200);
    assert.equal((await signIn(await token({}, rs))).status, 401);
    assert.equal((await signIn(await token({ email: "alice@idp.example.invalid" }))).status, 401);
  });

  site.assertNoSecretsLogged();
});
